"""Where the database encryption key lives.

CortexDF has no application login yet -- an app-level password is Phase 2, and
is deliberately out of scope for this phase. So there is nothing an
investigator types that a key could be derived from. Instead:

  * a random **256-bit key** is generated once per installation, and
  * it is stored in the **operating system's credential store** -- on Windows
    that is Credential Manager (``keyring``'s ``WinVaultKeyring`` backend),
    whose entries are DPAPI-protected and readable only by the Windows account
    that created them.

The consequence, stated plainly because it belongs in the project report:

    **The database is encrypted at rest. The key is protected by the OS user
    account, not by an application password.** Anyone who can log in as this
    Windows user -- or run code as them -- can read the database. What this
    defends against is an attacker who obtains the *file*: a stolen or
    decommissioned disk, a backup, a copied ``data/`` folder, a cloud-synced
    directory. It does not defend against a compromised logged-in session.
    Binding the key to something the investigator knows is Phase 2's job.

**One key per data folder.** The Credential Manager entry name includes a hash
of the data folder, so two installations under the same Windows user -- the
source tree's ``data/`` and the packaged exe's ``%LOCALAPPDATA%\\CortexDF\\data``
-- hold two independent keys. Deleting or resetting one can never make the
other unreadable. The first release filed a single, unscoped entry; a folder
whose *existing encrypted database* opens with that legacy key adopts it
(copied to the scoped name, the legacy entry left in place). A folder with no
encrypted database never adopts it -- it always gets a fresh key.

The key is never written to a file, never stored in the database it protects,
and deliberately **not** kept in ``~/.cortexdf/`` beside the Ed25519 signing
key -- that directory is a plain-file store, which is exactly what this is
meant to avoid.

``CORTEXDF_DB_KEY`` overrides the credential store with a literal 64-hex key.
That exists for the test suite (so it can run the whole suite against an
encrypted database without touching the real user's Credential Manager) and as
a documented recovery path. It is not how the application is meant to run: an
environment variable is visible to every process of the user.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union

__all__ = [
    "KeyStoreUnavailable",
    "StoreStatus",
    "KEY_ENV_VAR",
    "ACCOUNT",
    "LEGACY_ACCOUNT",
    "service_name",
    "account_for",
    "keyring_backend_name",
    "keystore_available",
    "get_key",
    "create_key",
    "get_or_create_key",
    "delete_key",
    "status",
    "new_key",
]

DEFAULT_SERVICE = "CortexDF"
LEGACY_ACCOUNT = "database-encryption-key"
ACCOUNT = LEGACY_ACCOUNT            # kept for callers that predate scoping
KEY_ENV_VAR = "CORTEXDF_DB_KEY"
SERVICE_ENV_VAR = "CORTEXDF_KEYRING_SERVICE"

_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")

PathLike = Union[str, Path]


class KeyStoreUnavailable(RuntimeError):
    """No usable OS credential store, or no key that can be used safely."""


@dataclass(frozen=True)
class StoreStatus:
    """How the case store was actually opened -- attached to the CaseManager by
    ``app.main.open_case_store`` so the UI can disclose a plaintext store
    instead of leaving that fact in a ``print()`` a windowed exe never shows."""

    production: bool
    encrypted: bool
    note: str
    db_path: str
    #: Set when startup had to repair something before the store would open --
    #: currently only an orphaned ``-wal``/``-shm`` pair (see
    #: ``app.db.encryption.quarantine_orphan_sidecars``). The UI discloses it,
    #: because a silent repair of the case store is not a thing an investigator
    #: should have to find out about from a log file.
    recovery_note: Optional[str] = None


def service_name() -> str:
    """The Credential Manager "service" the key is filed under.

    Overridable via ``CORTEXDF_KEYRING_SERVICE`` so tests can use a throwaway
    namespace instead of the real user's stored key.
    """
    return os.environ.get(SERVICE_ENV_VAR) or DEFAULT_SERVICE


def account_for(data_root: Optional[PathLike]) -> str:
    """The Credential Manager account for a data folder.

    ``None`` -> the legacy, unscoped account (pre-scoping behaviour). Otherwise
    ``database-encryption-key:<16 hex>`` from the folder's normalised absolute
    path, so the same folder always maps to the same entry however it is
    spelled, and different folders never collide.
    """
    if data_root is None:
        return LEGACY_ACCOUNT
    norm = os.path.normcase(os.path.realpath(os.path.abspath(str(data_root))))
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
    return f"{LEGACY_ACCOUNT}:{digest}"


def new_key() -> str:
    """A fresh random 256-bit key, hex-encoded (what SQLCipher's ``x'..'``
    literal wants). ``secrets`` -> the OS CSPRNG."""
    return secrets.token_bytes(32).hex()


def _keyring():
    try:
        import keyring  # type: ignore
    except Exception:
        return None
    return keyring


def keyring_backend_name() -> Optional[str]:
    """Dotted class name of the active ``keyring`` backend, or ``None``."""
    kr = _keyring()
    if kr is None:
        return None
    try:
        backend = kr.get_keyring()
    except Exception:       # pragma: no cover - environment dependent
        return None
    cls = type(backend)
    return f"{cls.__module__}.{cls.__qualname__}"


def keystore_available() -> bool:
    """True when a real credential store is usable.

    ``keyring`` always resolves *something*; when nothing real is present it
    installs ``backends.fail.Keyring``, which raises on every call. Treat that
    (and a chainer with no viable backend) as "unavailable" rather than
    discovering it at the first write.
    """
    name = keyring_backend_name()
    if name is None:
        return False
    return not (name.startswith("keyring.backends.fail.")
                or name.startswith("keyring.backends.chainer."))


def _env_key() -> Optional[str]:
    raw = (os.environ.get(KEY_ENV_VAR) or "").strip()
    if not raw:
        return None
    if not _KEY_RE.match(raw):
        raise KeyStoreUnavailable(
            f"{KEY_ENV_VAR} is set but is not a 64-character hex key"
        )
    return raw.lower()


def _require_store():
    kr = _keyring()
    if kr is None or not keystore_available():
        raise KeyStoreUnavailable(
            "no OS credential store is available (pip install keyring)"
        )
    return kr


def get_key(data_root: Optional[PathLike] = None) -> Optional[str]:
    """The key stored for ``data_root`` (legacy entry when None), or None."""
    env = _env_key()
    if env is not None:
        return env
    kr = _require_store()
    try:
        value = kr.get_password(service_name(), account_for(data_root))
    except Exception as exc:    # pragma: no cover - environment dependent
        raise KeyStoreUnavailable(f"credential store read failed: {exc}") from exc
    if not value:
        return None
    value = value.strip().lower()
    if not _KEY_RE.match(value):
        raise KeyStoreUnavailable(
            "the stored database key is not a 64-character hex key -- refusing "
            "to guess. Investigate before continuing; the database cannot be "
            "opened without the original key."
        )
    return value


def _store(data_root: Optional[PathLike], key: str) -> str:
    kr = _require_store()
    try:
        kr.set_password(service_name(), account_for(data_root), key)
    except Exception as exc:    # pragma: no cover - environment dependent
        raise KeyStoreUnavailable(f"credential store write failed: {exc}") from exc
    # read back: a store that silently drops the value is worse than none
    if get_key(data_root) != key:
        raise KeyStoreUnavailable(
            "the credential store did not return the key that was just written"
        )
    return key


def create_key(data_root: Optional[PathLike] = None) -> str:
    """Generate a key and store it. Refuses to overwrite an existing one --
    that would make the current database permanently unreadable."""
    if _env_key() is not None:
        raise KeyStoreUnavailable(
            f"{KEY_ENV_VAR} is set; refusing to write a key to the credential store"
        )
    if get_key(data_root) is not None:
        raise KeyStoreUnavailable(
            "a database key already exists for this installation -- refusing to "
            "replace it (that would make the existing database unreadable)"
        )
    return _store(data_root, new_key())


def _opens(db_path: Path, key: str) -> bool:
    """Read-only probe: does ``key`` open the encrypted database at ``db_path``?"""
    from app.db.connection import Database, database_errors

    db = Database(db_path, encryption_key=key, allow_production_data=True)
    try:
        db.query_one("SELECT COUNT(*) FROM sqlite_master")
        return True
    except database_errors():
        return False
    finally:
        db.close()


def get_or_create_key(
    data_root: Optional[PathLike] = None,
    *,
    db_path: Optional[PathLike] = None,
) -> str:
    """The key for this data folder, generating and storing one on first use.

    With ``db_path`` given and an **already-encrypted** database there but no
    key filed for this folder yet, the legacy unscoped key is adopted only if
    it demonstrably opens that database. If nothing opens it, this refuses --
    minting a new key could never open that file, and would only hide the
    problem.
    """
    existing = get_key(data_root)
    if existing is not None:
        return existing
    if data_root is not None and db_path is not None:
        from app.db.encryption import file_state

        if file_state(db_path) == "encrypted":
            legacy = get_key(None)
            if legacy is not None and _opens(Path(db_path), legacy):
                return _store(data_root, legacy)
            raise KeyStoreUnavailable(
                "an encrypted database already exists in this folder but no key "
                "stored for this Windows account opens it -- refusing to create a "
                "new one (it could never open that database)"
            )
    return create_key(data_root)


def delete_key(data_root: Optional[PathLike] = None) -> bool:
    """Remove the stored key. Returns False if there was nothing to remove.

    Destructive: without the key the encrypted database cannot be opened by
    anyone, including its owner. Only used by tests and an explicit reset.
    """
    if _env_key() is not None:
        return False
    kr = _keyring()
    if kr is None or not keystore_available():
        return False
    try:
        kr.delete_password(service_name(), account_for(data_root))
        return True
    except Exception:
        return False


def status(data_root: Optional[PathLike] = None) -> dict:
    """Diagnostics for the report / a support question -- never the key itself."""
    from app.db.connection import sqlcipher_available, sqlcipher_version

    backend = keyring_backend_name()
    try:
        present = get_key(data_root) is not None
        error = None
    except KeyStoreUnavailable as exc:
        present, error = False, str(exc)
    return {
        "sqlcipher_available": sqlcipher_available(),
        "sqlcipher_version": sqlcipher_version(),
        "keyring_backend": backend,
        "keystore_available": keystore_available(),
        "key_present": present,
        "key_source": ("environment" if _env_key() else "credential store"),
        "service": service_name(),
        "account": account_for(data_root),
        "error": error,
    }
