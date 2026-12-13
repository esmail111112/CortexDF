"""Regression: a ``-wal`` that belongs to a *different* database must not brick startup.

The incident this covers
------------------------
An installation was found with a 392 KB **plaintext** ``cortexdf.db`` sitting
under a 1.6 MB **SQLCipher-encrypted** ``cortexdf.db-wal`` (394 structurally
valid frames, final commit size 5039 pages -- a ~20.6 MB database that was not
this file). SQLite does not ignore a well-formed WAL: it recovers it, reads
ciphertext as page 1, and reports ``file is not a database``. Startup therefore
threw before the main window was ever constructed -- no dashboard at all -- and
the process then sat on a modal error dialog, which reads exactly like a hang.

Two properties are load-bearing and each has tests below:

1. **Never open the pair to find out.** Measurement during this fix showed that
   merely attempting the open can make SQLite checkpoint the foreign WAL into
   the main file (466,944 -> 487,424 bytes, hash changed) -- corrupting the case
   store by looking at it. The detection therefore reads headers only.
2. **Never discard a WAL that might be legitimate.** An ordinary
   un-checkpointed WAL holds committed transactions. Only a mismatch the file
   format *proves* -- cipher state of page 1, or page size -- counts.
"""

from __future__ import annotations

import shutil
import sqlite3
import struct
from pathlib import Path

import pytest

from app.db.connection import Database, sqlcipher_available
from app.db.encryption import (
    ORPHAN_SUFFIX,
    SQLITE_MAGIC,
    file_state,
    quarantine_orphan_sidecars,
    wal_mismatch_reason,
)
from app.db.migrations import migrate

requires_sqlcipher = pytest.mark.skipif(
    not sqlcipher_available(),
    reason="SQLCipher (sqlcipher3-wheels) is not installed in this environment",
)

KEY = "c" * 64
_seq = {"n": 0}


# ------------------------------------------------------------------ helpers
def _make_store(path: Path, *, encrypted: bool = False, rows: int = 1) -> None:
    """A real, migrated, checkpointed store -- plaintext or SQLCipher."""
    db = Database(path, encryption_key=KEY if encrypted else None)
    migrate(db)
    for n in range(rows):
        db.execute(
            "INSERT INTO Cases_Metadata (case_id, title, description, "
            "investigator_name, created_at, status) VALUES (?, 't', 'd', 'inv', "
            "'2026-09-01T00:00:00.000000Z', 'OPEN')",
            (f"CASE-2026-{n:04d}",),
        )
    db.connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()


def _capture_wal(tmp_path: Path, *, encrypted: bool) -> tuple[bytes, bytes]:
    """``(-wal, -shm)`` bytes of a completely unrelated database.

    Captured while that database is still open -- closing the last connection
    checkpoints the WAL away.
    """
    _seq["n"] += 1
    other = tmp_path / f"other{_seq['n']}" / "unrelated.db"
    other.parent.mkdir(parents=True, exist_ok=True)
    db = Database(other, encryption_key=KEY if encrypted else None)
    migrate(db)
    for n in range(200):
        db.execute(
            "INSERT INTO Cases_Metadata (case_id, title, description, "
            "investigator_name, created_at, status) VALUES (?, 't', 'd', 'inv', "
            "'2026-09-01T00:00:00.000000Z', 'OPEN')",
            (f"CASE-2026-{n:04d}",),
        )
    wal = Path(str(other) + "-wal").read_bytes()
    shm = Path(str(other) + "-shm").read_bytes()
    db.close()
    assert len(wal) > 32
    return wal, shm


def _plant(main_db: Path, wal: bytes, shm: bytes) -> None:
    Path(str(main_db) + "-wal").write_bytes(wal)
    Path(str(main_db) + "-shm").write_bytes(shm)


def _sha(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


# ------------------------------------------------- 1. the regression itself
@requires_sqlcipher
def test_encrypted_wal_over_plaintext_db_is_recognised_and_quarantined(tmp_path):
    """The exact shape of the real incident."""
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    _make_store(db_path)
    _plant(db_path, *_capture_wal(tmp_path, encrypted=True))

    assert file_state(db_path) == "plaintext"
    reason = wal_mismatch_reason(db_path)
    assert reason is not None
    assert "encrypted page 1" in reason

    check = quarantine_orphan_sidecars(db_path)

    assert check.quarantined is True
    assert {Path(s).name for s in check.moved} == {
        "cortexdf.db-wal", "cortexdf.db-shm"}
    # the store is readable again, with its own data intact
    con = sqlite3.connect(str(db_path))
    try:
        assert con.execute("SELECT case_id FROM Cases_Metadata").fetchall() == [
            ("CASE-2026-0000",)]
    finally:
        con.close()


@requires_sqlcipher
def test_plaintext_wal_over_encrypted_db_is_recognised(tmp_path):
    """The mirror image -- an encrypted store under a plaintext WAL."""
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    _make_store(db_path, encrypted=True)
    _plant(db_path, *_capture_wal(tmp_path, encrypted=False))

    assert file_state(db_path) == "encrypted"
    reason = wal_mismatch_reason(db_path)
    assert reason is not None and "plaintext page 1" in reason
    assert quarantine_orphan_sidecars(db_path).quarantined is True


def test_page_size_mismatch_is_proof_enough(tmp_path):
    """SQLite requires the WAL's page size to equal the database's."""
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    _make_store(db_path)
    wal, shm = _capture_wal(tmp_path, encrypted=False)
    # rewrite the WAL header's page-size field to something the db cannot use
    doctored = wal[:8] + struct.pack(">I", 8192) + wal[12:]
    _plant(db_path, doctored, shm)

    reason = wal_mismatch_reason(db_path)
    assert reason is not None and "8192-byte pages" in reason
    assert quarantine_orphan_sidecars(db_path).quarantined is True


@requires_sqlcipher
def test_nothing_is_deleted_and_the_bytes_are_kept_intact(tmp_path):
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    _make_store(db_path)
    wal, shm = _capture_wal(tmp_path, encrypted=True)
    _plant(db_path, wal, shm)

    check = quarantine_orphan_sidecars(db_path)
    assert check.quarantined is True

    kept = sorted(p.name for p in db_path.parent.glob(f"*{ORPHAN_SUFFIX}-*"))
    assert len(kept) == 2, kept
    moved = {Path(src).name: Path(dst) for src, dst in check.moved.items()}
    assert moved["cortexdf.db-wal"].read_bytes() == wal
    assert moved["cortexdf.db-shm"].read_bytes() == shm


@requires_sqlcipher
def test_detection_does_not_modify_the_database_file(tmp_path):
    """The property that forced the header-only design: looking must not damage.

    Opening such a pair was measured to grow and rewrite the main file. Reading
    headers must leave it byte-identical.
    """
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    _make_store(db_path)
    _plant(db_path, *_capture_wal(tmp_path, encrypted=True))

    before = _sha(db_path)
    wal_before = _sha(Path(str(db_path) + "-wal"))
    assert wal_mismatch_reason(db_path) is not None
    assert _sha(db_path) == before
    assert _sha(Path(str(db_path) + "-wal")) == wal_before


# --------------------------------------- 2. the half that must NOT regress
def test_a_legitimate_uncheckpointed_wal_is_left_alone(tmp_path):
    """A crash-left WAL holds committed data. Quarantining it would lose rows."""
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    db = Database(db_path)
    migrate(db)
    db.execute(
        "INSERT INTO Cases_Metadata (case_id, title, description, "
        "investigator_name, created_at, status) VALUES ('CASE-2026-0007', 't', "
        "'d', 'inv', '2026-09-01T00:00:00.000000Z', 'OPEN')"
    )
    wal = Path(str(db_path) + "-wal")
    shm = Path(str(db_path) + "-shm")
    # snapshot the live sidecars, then put them back after closing -- the state
    # a killed process leaves behind
    wal_bytes, shm_bytes = wal.read_bytes(), shm.read_bytes()
    assert len(wal_bytes) > 32
    db.close()
    wal.write_bytes(wal_bytes)
    shm.write_bytes(shm_bytes)

    assert wal_mismatch_reason(db_path) is None
    check = quarantine_orphan_sidecars(db_path)

    assert check.quarantined is False
    assert check.moved == {}
    assert wal.read_bytes() == wal_bytes
    assert list(db_path.parent.glob(f"*{ORPHAN_SUFFIX}-*")) == []
    # and the committed row is still reachable once SQLite replays the WAL
    con = sqlite3.connect(str(db_path))
    try:
        assert con.execute(
            "SELECT case_id FROM Cases_Metadata").fetchall() == [("CASE-2026-0007",)]
    finally:
        con.close()


@requires_sqlcipher
def test_an_encrypted_stores_own_wal_is_left_alone(tmp_path):
    """Same guarantee on the encrypted side -- ciphertext WAL, ciphertext db."""
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    db = Database(db_path, encryption_key=KEY)
    migrate(db)
    db.execute(
        "INSERT INTO Cases_Metadata (case_id, title, description, "
        "investigator_name, created_at, status) VALUES ('CASE-2026-0009', 't', "
        "'d', 'inv', '2026-09-01T00:00:00.000000Z', 'OPEN')"
    )
    wal_bytes = Path(str(db_path) + "-wal").read_bytes()
    shm_bytes = Path(str(db_path) + "-shm").read_bytes()
    db.close()
    _plant(db_path, wal_bytes, shm_bytes)

    assert wal_mismatch_reason(db_path) is None
    assert quarantine_orphan_sidecars(db_path).quarantined is False


def test_a_foreign_plaintext_wal_is_deliberately_not_guessed_at(tmp_path):
    """Documents the limit of the check, rather than pretending it has none.

    A WAL from another *plaintext* database with the same page size is
    indistinguishable from a legitimate one in the file format. Guessing would
    risk discarding committed transactions, so nothing is touched.
    """
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    _make_store(db_path)
    _plant(db_path, *_capture_wal(tmp_path, encrypted=False))
    assert wal_mismatch_reason(db_path) is None
    assert quarantine_orphan_sidecars(db_path).quarantined is False


def test_no_sidecars_present_is_a_no_op(tmp_path):
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    _make_store(db_path)
    check = quarantine_orphan_sidecars(db_path)
    assert check.quarantined is False
    assert "no -wal/-shm" in check.message


def test_missing_database_is_a_no_op(tmp_path):
    check = quarantine_orphan_sidecars(tmp_path / "nothing-here.db")
    assert check.quarantined is False
    assert "no database" in check.message


@pytest.mark.parametrize("junk", [b"", b"short", b"x" * 64, b"\x00" * 4096])
def test_a_malformed_wal_makes_no_claim(tmp_path, junk):
    """Garbage in the -wal is not evidence of anything; conclude nothing."""
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    _make_store(db_path)
    Path(str(db_path) + "-wal").write_bytes(junk)
    assert wal_mismatch_reason(db_path) is None
    assert quarantine_orphan_sidecars(db_path).quarantined is False


def test_a_wal_with_no_page_one_frame_makes_no_claim(tmp_path):
    """Only a page-1 frame carries the header that proves cipher state."""
    db_path = tmp_path / "store" / "cortexdf.db"
    db_path.parent.mkdir(parents=True)
    _make_store(db_path)
    wal, shm = _capture_wal(tmp_path, encrypted=False)
    page_size = struct.unpack(">I", wal[8:12])[0]
    stride = 24 + page_size
    out = bytearray(wal)
    for index in range((len(wal) - 32) // stride):      # renumber away from page 1
        off = 32 + index * stride
        if struct.unpack(">I", out[off:off + 4])[0] == 1:
            out[off:off + 4] = struct.pack(">I", 999)
    _plant(db_path, bytes(out), shm)
    assert wal_mismatch_reason(db_path) is None


# ------------------------------------------- 3. the application-level path
@requires_sqlcipher
def test_open_case_store_recovers_and_discloses(tmp_path, monkeypatch):
    """``app.main.open_case_store`` on the broken store: opens, migrates, says so."""
    import app.main as main
    import app.paths as paths

    root = tmp_path / "casestore"
    root.mkdir()
    db_path = root / "cortexdf.db"
    _make_store(db_path)
    _plant(db_path, *_capture_wal(tmp_path, encrypted=True))
    assert file_state(db_path) == "plaintext"

    # production semantics against an isolated root: PRODUCTION_DATA_ROOT is
    # pointed here so the guard behaves exactly as it does for the real store.
    monkeypatch.setattr(paths, "PRODUCTION_DATA_ROOT", root)
    monkeypatch.setattr(main, "DATA_ROOT", root)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setenv("CORTEXDF_KEYRING_SERVICE", f"CortexDF-test-{tmp_path.name}")

    db, manager = main.open_case_store(root, production=True)
    try:
        assert manager.store_status.recovery_note
        assert "did not belong to this database" in manager.store_status.recovery_note
        # and the pending migrations really were applied afterwards
        from app.db.migrations import applied_versions, discover_migrations

        assert len(applied_versions(db)) == len(discover_migrations())
        assert manager.case_dashboard()          # the dashboard query runs
    finally:
        db.close()
        from app.core import db_key

        try:
            db_key.delete_key(root)
        except Exception:       # pragma: no cover - cleanup only
            pass


def test_a_healthy_store_reports_no_recovery(tmp_path):
    """The normal path must stay silent -- no banner on an ordinary launch."""
    import app.main as main

    root = tmp_path / "casestore"
    root.mkdir()
    db, manager = main.open_case_store(root, production=False)
    try:
        assert manager.store_status.recovery_note is None
    finally:
        db.close()


def test_quarantine_refuses_the_real_production_tree():
    """The standing data guard applies here too -- this function moves files."""
    from app.paths import PRODUCTION_DATA_ROOT, ProductionDataError

    with pytest.raises(ProductionDataError):
        quarantine_orphan_sidecars(PRODUCTION_DATA_ROOT / "cortexdf.db")


def test_copying_a_store_without_its_sidecars_is_the_safe_way(tmp_path):
    """Documents the operational rule the incident came down to.

    Copying ``cortexdf.db`` on its own, with the ``-wal`` left behind, is what
    produces the broken pair. Copying all three, or neither, is fine.
    """
    a = tmp_path / "a" / "cortexdf.db"
    a.parent.mkdir(parents=True)
    _make_store(a)
    b = tmp_path / "b" / "cortexdf.db"
    b.parent.mkdir(parents=True)
    shutil.copy2(a, b)
    assert quarantine_orphan_sidecars(b).quarantined is False
    con = sqlite3.connect(str(b))
    try:
        assert con.execute(
            "SELECT COUNT(*) FROM Cases_Metadata").fetchone()[0] == 1
    finally:
        con.close()


def test_sqlite_magic_is_what_the_check_keys_on():
    """Guard the constant the whole cipher-state test rests on."""
    assert SQLITE_MAGIC == b"SQLite format 3\x00"
