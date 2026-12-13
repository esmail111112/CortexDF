"""Ed25519 signing for ``.cortexdf`` export bundles.

The keypair is created on first use and stored **outside the case data tree**
(default ``~/.cortexdf/``), per the project brief's "keys stored outside the
case folder" requirement. Tests pass an explicit ``key_dir``.

What a signature proves -- and what it does NOT:
  * It proves the bundle was produced by *this CortexDF installation* and has
    not been altered since (the private key never leaves this machine).
  * It is **not** third-party verifiable. There is no CA, no published key, no
    revocation. A recipient can compare the embedded public-key fingerprint to
    a fingerprint they already trust ("same installation as last time"), but the
    signature alone does not chain to any external trust root. A real
    cross-organisation PKI is out of scope for this project.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

__all__ = [
    "default_key_dir",
    "ensure_keypair",
    "load_public_key",
    "sign",
    "verify",
    "fingerprint",
    "SigningError",
]

_PRIV_NAME = "signing_key.pem"
_PUB_NAME = "signing_key.pub"


class SigningError(RuntimeError):
    pass


def default_key_dir() -> Path:
    return Path.home() / ".cortexdf"


def _restrict_windows_acl(path: Path) -> None:
    """Best-effort: drop inherited ACEs and grant only the current user.

    Windows ignores the POSIX mode bits ``os.open`` / ``chmod`` set, so on
    Windows the private key would otherwise inherit the (fairly open) ACL of the
    user-profile directory. ``icacls`` is a built-in tool; it is called with a
    fixed argument list (never a shell string). Any failure is swallowed -- the
    key still exists, just with the inherited ACL, which on a single-user
    desktop is already user + SYSTEM + Administrators.
    """
    if sys.platform != "win32":
        return
    user = os.environ.get("USERNAME")
    if not user:
        return
    try:
        from app.core import proc

        proc.run(
            ["icacls", str(path), "/inheritance:r",
             "/grant:r", f"{user}:F"],
            capture_output=True, timeout=10, check=False,
        )
    except Exception:  # pragma: no cover - platform / environment dependent
        pass


def _write_private_key(priv_path: Path, key: Ed25519PrivateKey) -> None:
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),   # see module docstring / security notes
    )
    # Create with 0o600 *atomically* (O_EXCL) so there is no window where the
    # key file exists with default permissions. On POSIX this is the real
    # protection; on Windows the mode is advisory and _restrict_windows_acl
    # does the actual tightening.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(priv_path, flags, 0o600)
    try:
        os.write(fd, pem)
    finally:
        os.close(fd)
    try:
        priv_path.chmod(0o600)
    except OSError:  # pragma: no cover - platform dependent
        pass
    _restrict_windows_acl(priv_path)


def ensure_keypair(key_dir: Optional[Path] = None) -> Ed25519PrivateKey:
    """Return this installation's signing key, generating it on first use.

    The Ed25519 private key comes straight from
    :meth:`Ed25519PrivateKey.generate` (OpenSSL's CSPRNG); nothing seeds or
    substitutes it. It is written 0o600 / O_EXCL and, on Windows, has its ACL
    restricted to the current user. It is stored **unencrypted** -- see the
    security notes: the threat model treats local filesystem access as
    game-over, mitigated by OS disk encryption, not by a key passphrase.
    """
    key_dir = Path(key_dir) if key_dir else default_key_dir()
    key_dir.mkdir(parents=True, exist_ok=True)
    priv_path = key_dir / _PRIV_NAME

    if priv_path.exists():
        try:
            return serialization.load_pem_private_key(
                priv_path.read_bytes(), password=None
            )  # type: ignore[return-value]
        except Exception as exc:  # pragma: no cover - corrupt key file
            raise SigningError(f"could not load signing key at {priv_path}: {exc}")

    key = Ed25519PrivateKey.generate()
    _write_private_key(priv_path, key)
    (key_dir / _PUB_NAME).write_bytes(_public_pem(key.public_key()))
    return key


def load_public_key(pem: bytes) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(pem)  # type: ignore[return-value]


def _public_pem(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_pem(key: Ed25519PrivateKey) -> bytes:
    return _public_pem(key.public_key())


def sign(key: Ed25519PrivateKey, data: bytes) -> bytes:
    return key.sign(data)


def verify(pub: Ed25519PublicKey, signature: bytes, data: bytes) -> bool:
    try:
        pub.verify(signature, data)
        return True
    except InvalidSignature:
        return False


def fingerprint(pub_pem: bytes) -> str:
    """Short, stable id for a public key: first 16 hex of SHA-256 of the PEM."""
    return hashlib.sha256(pub_pem).hexdigest()[:16]
