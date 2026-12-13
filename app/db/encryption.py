"""One-time conversion of an existing plaintext database to SQLCipher.

This machine (and any installation predating encryption) already has a real,
populated plaintext ``data/cortexdf.db``. Converting it is a data-touching
operation on irreplaceable case data, so it follows the same discipline as
every other one in this project -- back up first, verify the result against the
source *before* believing it, and never delete the original automatically:

  1. checkpoint and fold the WAL into the main file, so nothing lives only in
     ``-wal`` when the file is copied;
  2. copy the plaintext file to a timestamped backup and re-hash the copy;
  3. snapshot every table's row count plus a content probe (the last
     chain-of-custody ``event_hash`` when that table exists -- the strongest
     single value in this schema);
  4. ``sqlcipher_export()`` into a temporary encrypted file;
  5. open the encrypted file **with the key** and re-take the snapshot;
  6. only if the two snapshots are identical, atomically replace the original;
  7. leave the backup on disk and report its path. Nothing here deletes it --
     archiving or removing it is a human decision.

If any step fails the original file is untouched and the temporary output is
discarded.
"""

from __future__ import annotations

import os
import re
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Optional, Union

from app.core.hashing import sha256_file
from app.core.utils import utcnow_iso
from app.db.connection import DatabaseEncryptionError, _sqlcipher, sqlcipher_available
from app.paths import guard_data_path

__all__ = [
    "SQLITE_MAGIC",
    "MigrationResult",
    "SidecarCheck",
    "file_state",
    "is_plaintext_database",
    "is_encrypted_database",
    "encrypt_database",
    "quarantine_orphan_sidecars",
    "wal_mismatch_reason",
    "SIDECAR_SUFFIXES",
    "ORPHAN_SUFFIX",
]

SQLITE_MAGIC = b"SQLite format 3\x00"
BACKUP_SUFFIX = ".plaintext-backup"
#: SQLite's two companion files. Both belong to one specific main database file.
SIDECAR_SUFFIXES = ("-wal", "-shm")
ORPHAN_SUFFIX = ".orphaned"
_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")

PathLike = Union[str, Path]
ProgressHook = Callable[[str], None]


@dataclass
class MigrationResult:
    ok: bool
    message: str
    db_path: Path
    backup_path: Optional[Path] = None
    rows_before: Dict[str, int] = field(default_factory=dict)
    rows_after: Dict[str, int] = field(default_factory=dict)
    probe_before: Optional[str] = None
    probe_after: Optional[str] = None
    duration_s: float = 0.0
    converted: bool = False

    @property
    def total_rows(self) -> int:
        return sum(self.rows_after.values() or self.rows_before.values())


# ------------------------------------------------------------------ inspection
def file_state(path: PathLike) -> str:
    """``'missing'`` / ``'empty'`` / ``'plaintext'`` / ``'encrypted'``.

    A SQLCipher file has no magic of its own -- page 1 is ciphertext -- so
    "encrypted" here means "exists, non-empty, and does not start with the
    SQLite magic". That is exactly the discrimination the caller needs.
    """
    p = Path(path)
    if not p.exists():
        return "missing"
    if p.stat().st_size == 0:
        return "empty"
    with open(p, "rb") as fh:
        head = fh.read(len(SQLITE_MAGIC))
    return "plaintext" if head == SQLITE_MAGIC else "encrypted"


def is_plaintext_database(path: PathLike) -> bool:
    return file_state(path) == "plaintext"


def is_encrypted_database(path: PathLike) -> bool:
    return file_state(path) == "encrypted"


# ------------------------------------------------------------------ snapshot
def _user_tables(conn) -> list:
    return [
        r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    ]


def _snapshot(conn) -> tuple[Dict[str, int], Optional[str]]:
    """Per-table row counts + a content probe.

    The probe is the last ``Chain_Of_Custody`` row's ``event_hash``: in this
    schema that value covers the whole hash-chained audit trail, so if it
    survives the conversion byte-for-byte the copy is real, not just
    same-shaped.
    """
    counts: Dict[str, int] = {}
    tables = _user_tables(conn)
    for t in tables:
        # table names come from sqlite_master, not from user input
        counts[t] = int(conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0])
    probe = None
    if "Chain_Of_Custody" in counts and counts["Chain_Of_Custody"]:
        row = conn.execute(
            "SELECT event_hash FROM Chain_Of_Custody "
            "ORDER BY event_id DESC LIMIT 1"
        ).fetchone()
        probe = row[0] if row else None
    return counts, probe


def _checkpoint_plaintext(path: Path) -> None:
    """Fold any ``-wal`` content into the main file so a file copy is complete."""
    import sqlite3

    conn = sqlite3.connect(str(path), isolation_level=None)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()


def _drop_sidecars(path: Path) -> None:
    for suffix in SIDECAR_SUFFIXES:
        side = Path(str(path) + suffix)
        if side.exists():
            try:
                side.unlink()
            except OSError:
                pass


# ------------------------------------------------- orphaned -wal / -shm
@dataclass(frozen=True)
class SidecarCheck:
    """Outcome of :func:`quarantine_orphan_sidecars`."""

    quarantined: bool
    moved: Dict[str, str] = field(default_factory=dict)  # original -> kept-at
    message: str = ""
    #: The open error, when the sidecars were *not* the cause and were put back.
    blocking_error: Optional[str] = None


_WAL_MAGICS = (0x377F0682, 0x377F0683)
_WAL_HEADER = 32
_FRAME_HEADER = 24
#: Safety valve on the frame scan. Page 1 is almost always the first frame.
_MAX_FRAMES_SCANNED = 100_000


def _db_page_size(path: Path) -> Optional[int]:
    """Page size from the SQLite header, or ``None`` if it cannot be read.

    Only meaningful for a plaintext file -- an encrypted header is ciphertext,
    which is why the caller only uses this in the plaintext direction.
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(20)
    except OSError:         # pragma: no cover - defensive
        return None
    if len(head) < 20 or not head.startswith(SQLITE_MAGIC):
        return None
    raw = int.from_bytes(head[16:18], "big")
    return 65536 if raw == 1 else raw


def _first_page_one_frame(wal: Path) -> tuple[Optional[int], Optional[bytes]]:
    """``(wal_page_size, first 16 bytes of the frame holding page 1)``.

    Either element is ``None`` when the WAL is empty, truncated or malformed --
    in which case the caller must conclude nothing at all.
    """
    try:
        size = wal.stat().st_size
        if size < _WAL_HEADER:
            return None, None
        with open(wal, "rb") as fh:
            header = fh.read(_WAL_HEADER)
            magic = int.from_bytes(header[0:4], "big")
            page_size = int.from_bytes(header[8:12], "big")
            if magic not in _WAL_MAGICS:
                return None, None
            if page_size <= 0 or page_size & (page_size - 1):
                return page_size or None, None      # not a power of two
            stride = _FRAME_HEADER + page_size
            frames = (size - _WAL_HEADER) // stride
            for index in range(min(frames, _MAX_FRAMES_SCANNED)):
                fh.seek(_WAL_HEADER + index * stride)
                frame = fh.read(_FRAME_HEADER)
                if len(frame) < _FRAME_HEADER:
                    break
                if int.from_bytes(frame[0:4], "big") == 1:
                    return page_size, fh.read(len(SQLITE_MAGIC))
            return page_size, None
    except OSError:         # pragma: no cover - defensive
        return None, None


def wal_mismatch_reason(db_path: PathLike) -> Optional[str]:
    """Why the ``-wal`` beside ``db_path`` cannot belong to it, or ``None``.

    Reads a few kilobytes and opens nothing. That restraint is deliberate and
    was forced by measurement: *attempting* to open a database whose WAL came
    from elsewhere can make SQLite recover that WAL and checkpoint its pages
    into the main file on close -- in a lab reproduction the main database grew
    from 466,944 to 487,424 bytes and changed hash, destroyed by nothing more
    than being opened. So the decision is taken from the file headers, before
    any driver touches the pair.

    Two mismatches are provable from the format alone:

    * **cipher state.** A WAL frame for page 1 carries the database header. If
      the main file is plaintext that frame must start with the SQLite magic,
      and if the main file is encrypted it must not. The real incident was
      exactly this: a plaintext main file under a SQLCipher WAL.
    * **page size.** SQLite requires the WAL's page size to equal the
      database's. Different values cannot be the same database.

    Anything else -- a WAL from a different *plaintext* database of the same
    page size -- is indistinguishable from a legitimate un-checkpointed WAL in
    the file format itself, so this returns ``None`` and nothing is touched.
    Guessing there would risk discarding committed transactions.
    """
    p = Path(db_path)
    wal = Path(str(p) + "-wal")
    if not wal.exists():
        return None
    state = file_state(p)
    if state not in ("plaintext", "encrypted"):
        return None

    wal_page_size, page_one_head = _first_page_one_frame(wal)
    if wal_page_size is None:
        return None                       # malformed or empty: conclude nothing

    if state == "plaintext":
        db_page_size = _db_page_size(p)
        if db_page_size and db_page_size != wal_page_size:
            return (f"the -wal is written for {wal_page_size}-byte pages but "
                    f"the database uses {db_page_size}-byte pages")

    if page_one_head is None or len(page_one_head) < len(SQLITE_MAGIC):
        return None                       # no page-1 frame: conclude nothing

    wal_is_plaintext = page_one_head == SQLITE_MAGIC
    if state == "plaintext" and not wal_is_plaintext:
        return ("the database file is plaintext SQLite but its -wal holds an "
                "encrypted page 1 — they are two different databases")
    if state == "encrypted" and wal_is_plaintext:
        return ("the database file is encrypted but its -wal holds a plaintext "
                "page 1 — they are two different databases")
    return None


def quarantine_orphan_sidecars(
    path: PathLike,
    *,
    allow_production_data: bool = False,
) -> SidecarCheck:
    """Move aside a ``-wal`` / ``-shm`` pair proven not to belong to ``path``.

    Why this exists
    ---------------
    ``cortexdf.db`` and its ``-wal`` are one unit. If the main file is replaced
    -- restoring a backup by hand, unpacking an older copy over the folder, a
    half-finished conversion -- while its ``-wal`` is left behind, the pair no
    longer matches. SQLite does not shrug that off: the leftover WAL is
    structurally valid, so it is *recovered*, and the database then reads as
    whatever the WAL says. The open fails with the thoroughly unhelpful
    ``file is not a database`` and the application cannot start at all -- no
    window, no dashboard, and a modal error dialog that looks like a hang.
    That is exactly the state one real installation was found in: a 392 KB
    plaintext database under a 1.6 MB SQLCipher-encrypted WAL.

    Worse, the damage is not limited to failing to start. Attempting the open
    can make SQLite checkpoint the foreign WAL's pages into the main file --
    measured in a lab reproduction as the main database growing from 466,944 to
    487,424 bytes with a changed hash. Every launch attempt risks corrupting
    the case store a little further, which is why this runs **first**, before
    anything opens the file, and decides from the file headers alone.

    How it decides -- provably, never by guessing
    ---------------------------------------------
    :func:`wal_mismatch_reason` only returns a reason when the format itself
    contradicts the pairing (cipher state of page 1, or page size). Anything it
    cannot prove is left strictly alone -- above all an ordinary
    un-checkpointed WAL after a crash, whose committed transactions must be
    replayed, not discarded.

    Nothing is ever deleted: the files are renamed with an ``.orphaned-<stamp>``
    suffix and left on disk for a human to inspect or remove.
    """
    p = Path(path)
    guard_data_path(p, allow_production_data=allow_production_data, what="db path")

    state = file_state(p)
    if state in ("missing", "empty"):
        return SidecarCheck(False, message=f"no database to check ({state})")

    present = [s for s in SIDECAR_SUFFIXES if Path(str(p) + s).exists()]
    if not present:
        return SidecarCheck(False, message="no -wal/-shm beside the database")

    reason = wal_mismatch_reason(p)
    if reason is None:
        return SidecarCheck(
            False,
            message="the -wal/-shm are consistent with this database; left "
                    "untouched")

    stamp = utcnow_iso().replace(":", "").replace("-", "").replace(".", "_")
    moved: Dict[str, str] = {}
    try:
        for suffix in present:
            src = Path(str(p) + suffix)
            if not src.exists():        # pragma: no cover - race with the shell
                continue
            dst = src.with_name(f"{src.name}{ORPHAN_SUFFIX}-{stamp}")
            os.replace(src, dst)
            moved[str(src)] = str(dst)
    except OSError as exc:
        # e.g. another process still holds the file open on Windows. Put back
        # whatever moved and report honestly; forcing it is not worth the risk.
        _restore(moved)
        return SidecarCheck(
            False, message=f"could not move the sidecar files aside ({exc})",
            blocking_error=str(exc))

    names = ", ".join(Path(s).name for s in moved)
    return SidecarCheck(
        True, moved=moved,
        message=(
            f"{names} did not belong to this database — {reason}. They have "
            f"been renamed aside (nothing deleted) so the database can open."
        ),
    )


def _restore(moved: Dict[str, str]) -> None:
    """Undo a partial or unhelpful quarantine. Best effort, never raises."""
    for src, dst in moved.items():
        try:
            os.replace(dst, src)
        except OSError:     # pragma: no cover - defensive
            pass


# ------------------------------------------------------------------ conversion
def encrypt_database(
    path: PathLike,
    key_hex: str,
    *,
    backup_dir: Optional[PathLike] = None,
    progress: Optional[ProgressHook] = None,
    allow_production_data: bool = False,
) -> MigrationResult:
    """Convert the plaintext database at ``path`` to SQLCipher, in place.

    Returns a :class:`MigrationResult`. ``converted`` is False (and ``ok`` True)
    when there was nothing to do -- the file is already encrypted, or missing /
    empty, in which case the caller simply creates a fresh encrypted database.
    """
    started = time.perf_counter()
    p = Path(path)
    guard_data_path(p, allow_production_data=allow_production_data, what="db path")

    def say(msg: str) -> None:
        if progress is not None:
            progress(msg)

    if not _KEY_RE.match(key_hex or ""):
        raise DatabaseEncryptionError(
            "key must be a raw 256-bit key as 64 hex characters")
    if not sqlcipher_available():
        raise DatabaseEncryptionError(
            "SQLCipher is not installed (pip install sqlcipher3-wheels)")

    state = file_state(p)
    if state in ("missing", "empty"):
        return MigrationResult(
            ok=True, converted=False, db_path=p,
            message=f"no existing database to convert ({state}); "
                    "a new encrypted one will be created")
    if state == "encrypted":
        return MigrationResult(
            ok=True, converted=False, db_path=p,
            message="database is already encrypted")

    driver = _sqlcipher()
    raw_key = f"\"x'{key_hex}'\""
    stamp = utcnow_iso().replace(":", "").replace("-", "").replace(".", "_")
    backup_root = Path(backup_dir) if backup_dir else p.parent
    backup_root.mkdir(parents=True, exist_ok=True)
    backup = backup_root / f"{p.name}{BACKUP_SUFFIX}-{stamp}"
    tmp_out = p.parent / f"{p.name}.encrypting-{os.getpid()}-{stamp}.tmp"

    try:
        # 1. fold the WAL in so the file we copy is the whole database
        say("checkpointing the write-ahead log…")
        _checkpoint_plaintext(p)

        # 2. back up, and verify the backup is a real copy
        say(f"backing up to {backup.name}…")
        shutil.copy2(p, backup)
        if backup.stat().st_size != p.stat().st_size or \
                sha256_file(backup) != sha256_file(p):
            raise DatabaseEncryptionError(
                "the backup copy does not match the original -- aborting before "
                "touching the database")

        # 3. snapshot the plaintext database
        say("reading source row counts…")
        src = driver.connect(str(p))
        try:
            rows_before, probe_before = _snapshot(src)
        finally:
            src.close()

        # 4. export into a temporary encrypted file
        say(f"encrypting {sum(rows_before.values()):,} rows…")
        if tmp_out.exists():
            tmp_out.unlink()
        conv = driver.connect(str(p))
        try:
            conv.execute(f"ATTACH DATABASE ? AS encrypted KEY {raw_key}", (str(tmp_out),))
            conv.execute("SELECT sqlcipher_export('encrypted')")
            conv.execute("DETACH DATABASE encrypted")
        finally:
            conv.close()

        # 5. verify the encrypted copy by reading it back through the key
        say("verifying the encrypted copy…")
        if file_state(tmp_out) != "encrypted":
            raise DatabaseEncryptionError(
                "the converted file still looks like plaintext -- aborting")
        check = driver.connect(str(tmp_out))
        try:
            check.execute(f"PRAGMA key = {raw_key}")
            rows_after, probe_after = _snapshot(check)
            integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            check.close()

        if integrity != "ok":
            raise DatabaseEncryptionError(
                f"integrity_check on the encrypted copy returned {integrity!r}")
        if rows_after != rows_before:
            differing = sorted(
                t for t in set(rows_before) | set(rows_after)
                if rows_before.get(t) != rows_after.get(t)
            )
            raise DatabaseEncryptionError(
                "row counts differ after encryption: "
                + ", ".join(f"{t} {rows_before.get(t)}->{rows_after.get(t)}"
                            for t in differing))
        if probe_before != probe_after:
            raise DatabaseEncryptionError(
                "the chain-of-custody probe value changed during encryption")

        # 6. only now swap it in
        say("replacing the database…")
        _drop_sidecars(p)
        os.replace(tmp_out, p)
        _drop_sidecars(p)

        return MigrationResult(
            ok=True, converted=True, db_path=p, backup_path=backup,
            rows_before=rows_before, rows_after=rows_after,
            probe_before=probe_before, probe_after=probe_after,
            duration_s=time.perf_counter() - started,
            message=(
                f"encrypted {sum(rows_after.values()):,} rows across "
                f"{len(rows_after)} tables; plaintext backup kept at {backup}"
            ),
        )
    except BaseException:
        # the original is untouched at every point before os.replace
        if tmp_out.exists():
            try:
                tmp_out.unlink()
            except OSError:
                pass
        raise
