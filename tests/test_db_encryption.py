"""At-rest encryption: SQLCipher wiring, the OS key store, and the one-time
plaintext -> encrypted migration.

Everything runs in ``tmp_path``. The credential-store tests namespace themselves
via ``CORTEXDF_KEYRING_SERVICE`` so they never read, write or delete the real
installation's key.
"""

from __future__ import annotations

import sqlite3
import uuid

import pytest

from app.core import db_key
from app.core.models import AcquisitionInput
from app.db.connection import (
    Database,
    DatabaseEncryptionError,
    database_errors,
    sqlcipher_available,
    sqlcipher_version,
)
from app.db.encryption import (
    SQLITE_MAGIC,
    encrypt_database,
    file_state,
    is_encrypted_database,
    is_plaintext_database,
)
from app.db.migrations import migrate

requires_sqlcipher = pytest.mark.skipif(
    not sqlcipher_available(),
    reason="SQLCipher (sqlcipher3-wheels) is not installed in this environment",
)

KEY = "a" * 64
OTHER_KEY = "b" * 64


# ------------------------------------------------------------------ env
def test_environment_reports_sqlcipher_state_honestly():
    """Whatever the answer, it must be a definite one -- the app branches on it."""
    available = sqlcipher_available()
    assert isinstance(available, bool)
    assert (sqlcipher_version() is not None) == available


# ------------------------------------------------------------------ wiring
@requires_sqlcipher
def test_encrypted_round_trip(tmp_path):
    path = tmp_path / "c.db"
    db = Database(path, encryption_key=KEY)
    assert db.is_encrypted is True
    migrate(db)
    db.execute("INSERT INTO Cases_Metadata (case_id, title, description, "
               "investigator_name, created_at, status) "
               "VALUES ('CASE-2026-0001', 't', 'd', 'inv', "
               "'2026-01-01T00:00:00.000000Z', 'OPEN')")
    db.close()

    # the file on disk is not a readable SQLite database
    assert path.read_bytes()[:16] != SQLITE_MAGIC
    assert is_encrypted_database(path)

    reopened = Database(path, encryption_key=KEY)
    row = reopened.query_one("SELECT title FROM Cases_Metadata WHERE case_id = ?",
                             ("CASE-2026-0001",))
    assert row["title"] == "t"
    assert dict(row) == {"title": "t"}          # Row API parity with sqlite3.Row
    reopened.close()


@requires_sqlcipher
def test_wrong_key_fails_cleanly_without_touching_the_file(tmp_path):
    path = tmp_path / "c.db"
    db = Database(path, encryption_key=KEY)
    migrate(db)
    db.close()
    before = path.read_bytes()

    wrong = Database(path, encryption_key=OTHER_KEY)
    with pytest.raises(database_errors()):
        wrong.query_one("SELECT COUNT(*) FROM Cases_Metadata")
    wrong.close()

    # no silent corruption, no truncation, no plaintext rewrite
    assert path.read_bytes() == before
    # and the real key still opens it
    ok = Database(path, encryption_key=KEY)
    assert ok.query_one("SELECT COUNT(*) FROM schema_migrations")[0] > 0
    ok.close()


@requires_sqlcipher
def test_missing_key_does_not_silently_fall_back_to_plaintext(tmp_path):
    path = tmp_path / "c.db"
    db = Database(path, encryption_key=KEY)
    migrate(db)
    db.close()

    plain = Database(path)                       # no key -> stdlib driver
    assert plain.is_encrypted is False
    with pytest.raises(sqlite3.DatabaseError):
        plain.query_one("SELECT COUNT(*) FROM Cases_Metadata")
    plain.close()


def test_key_must_be_a_raw_256_bit_hex_key(tmp_path):
    for bad in ("", "hunter2", "z" * 64, "a" * 63, "a" * 65):
        with pytest.raises(DatabaseEncryptionError):
            Database(tmp_path / "c.db", encryption_key=bad)


@requires_sqlcipher
def test_full_manager_stack_works_on_an_encrypted_database(tmp_path, make_file):
    """Repositories, the migration runner and the custody chain over SQLCipher."""
    from app.core.case_manager import CaseManager

    root = tmp_path / "data"
    root.mkdir()
    db = Database(root / "cortexdf.db", encryption_key=KEY)
    migrate(db)
    m = CaseManager(db, root, actor="tester")
    case = m.create_case("encrypted case", "", "inv")
    ev = m.import_evidence(case.case_id, make_file(8192, name="m.raw"), "RAM",
                           AcquisitionInput())
    ok, bad = m.verify_custody_chain()
    assert ok is True and bad is None
    assert m.verify_evidence(ev.evidence_id).passed is True
    db.close()

    # everything is still there after a close/reopen cycle
    db2 = Database(root / "cortexdf.db", encryption_key=KEY)
    m2 = CaseManager(db2, root, actor="tester")
    assert [c.case_id for c in m2.list_cases()] == [case.case_id]
    assert m2.verify_custody_chain()[0] is True
    db2.close()


# ------------------------------------------------------------------ key store
@pytest.fixture()
def isolated_keystore(monkeypatch):
    """A throwaway Credential Manager namespace -- never the real key."""
    service = f"CortexDF-test-{uuid.uuid4().hex[:12]}"
    monkeypatch.setenv(db_key.SERVICE_ENV_VAR, service)
    monkeypatch.delenv(db_key.KEY_ENV_VAR, raising=False)
    yield service
    try:
        db_key.delete_key()
    except Exception:
        pass


def test_new_key_is_a_fresh_256_bit_hex_key():
    a, b = db_key.new_key(), db_key.new_key()
    assert len(a) == 64 and int(a, 16) >= 0
    assert a != b


@pytest.mark.skipif(not db_key.keystore_available(),
                    reason="no OS credential store on this machine")
def test_key_store_create_get_delete_round_trip(isolated_keystore):
    assert db_key.get_key() is None
    created = db_key.create_key()
    assert len(created) == 64
    assert db_key.get_key() == created
    # get_or_create is idempotent -- it must never mint a second key
    assert db_key.get_or_create_key() == created
    # and creating over an existing key is refused (it would orphan the DB)
    with pytest.raises(db_key.KeyStoreUnavailable):
        db_key.create_key()
    assert db_key.delete_key() is True
    assert db_key.get_key() is None


def test_env_var_key_overrides_the_credential_store(monkeypatch):
    monkeypatch.setenv(db_key.KEY_ENV_VAR, KEY.upper())
    assert db_key.get_key() == KEY               # normalised to lower case
    assert db_key.status()["key_source"] == "environment"
    monkeypatch.setenv(db_key.KEY_ENV_VAR, "not-a-key")
    with pytest.raises(db_key.KeyStoreUnavailable):
        db_key.get_key()


def test_status_never_leaks_the_key(monkeypatch):
    monkeypatch.setenv(db_key.KEY_ENV_VAR, KEY)
    s = db_key.status()
    assert s["key_present"] is True
    assert KEY not in repr(s)


# ------------------------------------------------------------------ migration
def _plaintext_case_db(root, *, cases=3):
    """A populated plaintext database, exactly as pre-encryption installs have."""
    from app.core.case_manager import CaseManager

    root.mkdir(parents=True, exist_ok=True)
    db = Database(root / "cortexdf.db")
    migrate(db)
    m = CaseManager(db, root, actor="tester")
    for i in range(cases):
        m.create_case(f"case {i}", "desc", "inv")
    counts = {
        "cases": db.query_one("SELECT COUNT(*) FROM Cases_Metadata")[0],
        "custody": db.query_one("SELECT COUNT(*) FROM Chain_Of_Custody")[0],
    }
    probe = db.query_one(
        "SELECT event_hash FROM Chain_Of_Custody ORDER BY event_id DESC LIMIT 1")[0]
    db.close()
    return root / "cortexdf.db", counts, probe


def test_file_state_discriminates_plaintext_from_encrypted(tmp_path):
    assert file_state(tmp_path / "nope.db") == "missing"
    (tmp_path / "empty.db").write_bytes(b"")
    assert file_state(tmp_path / "empty.db") == "empty"
    path, _, _ = _plaintext_case_db(tmp_path / "d1")
    assert file_state(path) == "plaintext" and is_plaintext_database(path)


@requires_sqlcipher
def test_plaintext_to_encrypted_migration_preserves_everything(tmp_path):
    """Uses a *copy* of a populated database -- the same caution every real-data
    operation in this project takes."""
    path, counts, probe = _plaintext_case_db(tmp_path / "d")

    result = encrypt_database(path, KEY, backup_dir=tmp_path / "backups")
    assert result.ok and result.converted, result.message
    assert result.probe_before == probe and result.probe_after == probe
    assert result.rows_before == result.rows_after
    assert result.rows_after["Cases_Metadata"] == counts["cases"]
    assert result.rows_after["Chain_Of_Custody"] == counts["custody"]

    # the live file is now encrypted, and the backup is a readable plaintext copy
    assert is_encrypted_database(path)
    assert result.backup_path is not None and result.backup_path.exists()
    assert is_plaintext_database(result.backup_path)

    # content survives, and the custody chain still verifies through CaseManager
    from app.core.case_manager import CaseManager

    db = Database(path, encryption_key=KEY)
    m = CaseManager(db, path.parent, actor="tester")
    assert len(m.list_cases()) == counts["cases"]
    assert m.verify_custody_chain()[0] is True
    assert db.query_one("SELECT event_hash FROM Chain_Of_Custody "
                        "ORDER BY event_id DESC LIMIT 1")[0] == probe
    db.close()


@requires_sqlcipher
def test_migration_is_idempotent_and_skips_non_plaintext(tmp_path):
    path, _, _ = _plaintext_case_db(tmp_path / "d")
    first = encrypt_database(path, KEY, backup_dir=tmp_path / "b")
    assert first.converted is True

    again = encrypt_database(path, KEY, backup_dir=tmp_path / "b")
    assert again.ok is True and again.converted is False
    assert "already encrypted" in again.message

    missing = encrypt_database(tmp_path / "nothing.db", KEY)
    assert missing.ok is True and missing.converted is False


@requires_sqlcipher
def test_failed_migration_leaves_the_original_untouched(tmp_path, monkeypatch):
    """If verification fails the plaintext database must survive intact."""
    from app.db import encryption as enc

    path, counts, probe = _plaintext_case_db(tmp_path / "d")
    before = path.read_bytes()

    real_snapshot = enc._snapshot
    calls = {"n": 0}

    def flaky_snapshot(conn):
        calls["n"] += 1
        rows, pr = real_snapshot(conn)
        if calls["n"] == 2:                       # the post-encryption snapshot
            rows = dict(rows)
            rows["Cases_Metadata"] = rows.get("Cases_Metadata", 0) + 1
        return rows, pr

    monkeypatch.setattr(enc, "_snapshot", flaky_snapshot)
    with pytest.raises(DatabaseEncryptionError, match="row counts differ"):
        enc.encrypt_database(path, KEY, backup_dir=tmp_path / "b")

    assert path.read_bytes() == before            # untouched
    assert is_plaintext_database(path)
    assert not list(path.parent.glob("*.encrypting-*.tmp"))   # temp cleaned up


@requires_sqlcipher
def test_migration_refuses_a_bad_key(tmp_path):
    path, _, _ = _plaintext_case_db(tmp_path / "d")
    with pytest.raises(DatabaseEncryptionError):
        encrypt_database(path, "not-a-hex-key")
    assert is_plaintext_database(path)


def test_migration_respects_the_production_data_guard(tmp_path):
    """The converter takes a raw path, so it carries the same guard the
    Database constructor does."""
    from app.paths import PRODUCTION_DATA_ROOT, ProductionDataError

    with pytest.raises(ProductionDataError):
        encrypt_database(PRODUCTION_DATA_ROOT / "cortexdf.db", KEY)


# ------------------------------------------------------------------ bootstrap
def test_resolve_encryption_degrades_without_a_keystore(monkeypatch):
    """No credential store -> plaintext + a stated reason, never a crash."""
    from app import main as app_main

    monkeypatch.setattr(db_key, "keystore_available", lambda: False)
    monkeypatch.delenv(db_key.KEY_ENV_VAR, raising=False)
    key, note = app_main.resolve_encryption()
    assert key is None
    assert "NOT encrypted" in note


def test_resolve_encryption_degrades_without_sqlcipher(monkeypatch):
    from app import main as app_main
    from app.db import connection as conn_mod

    monkeypatch.setattr(conn_mod, "sqlcipher_available", lambda: False)
    key, note = app_main.resolve_encryption()
    assert key is None
    assert "SQLCipher is not installed" in note


@requires_sqlcipher
def test_resolve_encryption_returns_the_stored_key(monkeypatch):
    from app import main as app_main

    monkeypatch.setenv(db_key.KEY_ENV_VAR, KEY)
    key, note = app_main.resolve_encryption()
    assert key == KEY
    assert "encrypted at rest" in note
    assert KEY not in note                       # the note is printed at startup


@requires_sqlcipher
def test_production_store_encrypts_and_migrates_an_existing_plaintext_db(
    tmp_path, monkeypatch, capsys
):
    """The production open path -- `open_case_store(..., production=True)`, which
    is all the no-argument bootstrap form does for the real store -- driven on an
    ISOLATED root: it must convert a pre-existing plaintext database, keep its
    content, and hand back a working encrypted CaseManager.

    The bootstrap wrapper itself is deliberately NOT called here: with no
    argument it resolves to the real data/ tree, and no test may ever do that
    (see test_production_data_guard.py, which greps for exactly that call).
    """
    from app import main as app_main

    root = tmp_path / "prod"
    path, counts, probe = _plaintext_case_db(root)
    monkeypatch.setenv(db_key.KEY_ENV_VAR, KEY)

    db, manager = app_main.open_case_store(root, production=True)
    try:
        out = capsys.readouterr().out
        assert "encrypted at rest" in out
        assert "one-time encryption complete" in out
        assert db.is_encrypted is True
        assert is_encrypted_database(path)
        assert len(manager.list_cases()) == counts["cases"]
        assert manager.verify_custody_chain()[0] is True
        assert db.query_one("SELECT event_hash FROM Chain_Of_Custody "
                            "ORDER BY event_id DESC LIMIT 1")[0] == probe
    finally:
        db.close()

    # the plaintext backup is kept, not deleted
    backups = list(root.glob("cortexdf.db.plaintext-backup-*"))
    assert len(backups) == 1 and is_plaintext_database(backups[0])

    # a second launch is a no-op: already encrypted, nothing re-converted
    db2, _ = app_main.open_case_store(root, production=True)
    try:
        assert "one-time encryption complete" not in capsys.readouterr().out
        assert db2.is_encrypted is True
    finally:
        db2.close()
    assert len(list(root.glob("cortexdf.db.plaintext-backup-*"))) == 1
