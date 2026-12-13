"""One encryption key per data folder, and visible disclosure of a plaintext store.

Everything touching Credential Manager runs in a throwaway service namespace
(``CORTEXDF_KEYRING_SERVICE``) and cleans up after itself -- the real
installation's keys are never read, written or deleted here.
"""

from __future__ import annotations

import os
import uuid

import pytest

from app.core import db_key
from app.db.connection import Database, database_errors, sqlcipher_available
from app.db.encryption import file_state
from app.db.migrations import migrate

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

needs_sqlcipher = pytest.mark.skipif(
    not sqlcipher_available(), reason="SQLCipher not installed")
needs_store = pytest.mark.skipif(
    not (sqlcipher_available() and db_key.keystore_available()),
    reason="needs SQLCipher and an OS credential store")


@pytest.fixture()
def keystore(monkeypatch):
    """Throwaway Credential Manager namespace; yields a list of data roots whose
    scoped entries must be removed afterwards."""
    monkeypatch.setenv(db_key.SERVICE_ENV_VAR, f"CortexDF-test-{uuid.uuid4().hex[:12]}")
    monkeypatch.delenv(db_key.KEY_ENV_VAR, raising=False)
    roots: list = []
    yield roots
    for root in roots:
        db_key.delete_key(root)
    db_key.delete_key(None)


def _encrypted_db(root, key):
    root.mkdir(parents=True, exist_ok=True)
    db = Database(root / "cortexdf.db", encryption_key=key)
    migrate(db)
    db.close()
    return root / "cortexdf.db"


# ------------------------------------------------------------------ naming
def test_account_is_scoped_by_data_folder(tmp_path):
    a, b = db_key.account_for(tmp_path / "a"), db_key.account_for(tmp_path / "b")
    assert a != b
    assert a.startswith(db_key.LEGACY_ACCOUNT + ":")
    assert db_key.account_for(None) == db_key.LEGACY_ACCOUNT
    # the same folder, spelled differently, maps to the same entry
    assert db_key.account_for(tmp_path / "a") == db_key.account_for(
        str(tmp_path / "a" / "." / ".." / "a"))


# ------------------------------------------------------------------ keys
@needs_store
def test_two_data_folders_get_two_independent_keys(tmp_path, keystore):
    ra, rb = tmp_path / "a", tmp_path / "b"
    keystore += [ra, rb]
    ka = db_key.get_or_create_key(ra, db_path=ra / "cortexdf.db")
    kb = db_key.get_or_create_key(rb, db_path=rb / "cortexdf.db")
    assert ka != kb
    assert db_key.get_key(ra) == ka and db_key.get_key(rb) == kb
    assert db_key.get_or_create_key(ra, db_path=ra / "cortexdf.db") == ka  # idempotent


@needs_store
def test_a_fresh_folder_never_adopts_the_legacy_key(tmp_path, keystore):
    legacy = db_key.create_key(None)
    root = tmp_path / "fresh"
    keystore.append(root)
    assert db_key.get_or_create_key(root, db_path=root / "cortexdf.db") != legacy


@needs_store
def test_existing_encrypted_db_adopts_the_legacy_key_that_opens_it(tmp_path, keystore):
    legacy = db_key.create_key(None)
    root = tmp_path / "dev"
    keystore.append(root)
    db_path = _encrypted_db(root, legacy)

    assert db_key.get_or_create_key(root, db_path=db_path) == legacy
    assert db_key.get_key(root) == legacy          # now filed under the scoped name
    assert db_key.get_key(None) == legacy          # legacy entry left in place


@needs_store
def test_encrypted_db_that_no_key_opens_is_refused_not_rekeyed(tmp_path, keystore):
    db_key.create_key(None)
    root = tmp_path / "foreign"
    keystore.append(root)
    db_path = _encrypted_db(root, db_key.new_key())    # a key nobody stored
    before = db_path.read_bytes()

    with pytest.raises(db_key.KeyStoreUnavailable, match="refusing to create"):
        db_key.get_or_create_key(root, db_path=db_path)
    assert db_key.get_key(root) is None                # nothing minted
    assert db_path.read_bytes() == before              # nothing written


@needs_store
def test_production_stores_in_two_folders_are_keyed_separately(tmp_path, keystore):
    from app import main as app_main

    ra, rb = tmp_path / "a", tmp_path / "b"
    keystore += [ra, rb]
    for root in (ra, rb):
        db, manager = app_main.open_case_store(root, production=True)
        try:
            assert db.is_encrypted
            assert manager.store_status.encrypted and manager.store_status.production
        finally:
            db.close()
        assert file_state(root / "cortexdf.db") == "encrypted"
    assert db_key.get_key(ra) != db_key.get_key(rb)


# ------------------------------------------------------ never silently plaintext
@needs_sqlcipher
def test_no_keystore_on_an_encrypted_store_blocks_instead_of_writing_plaintext(
    tmp_path, monkeypatch
):
    from app import main as app_main

    root = tmp_path / "s"
    db_path = _encrypted_db(root, db_key.new_key())
    before = db_path.read_bytes()
    monkeypatch.setattr(db_key, "keystore_available", lambda: False)
    monkeypatch.delenv(db_key.KEY_ENV_VAR, raising=False)

    with pytest.raises(database_errors()):
        app_main.open_case_store(root, production=True)
    assert db_path.read_bytes() == before
    assert file_state(db_path) == "encrypted"

    msg = app_main._startup_failure_message(RuntimeError("boom"), db_path)
    assert "is encrypted" in msg and "Nothing has been changed" in msg


def test_plaintext_fallback_on_a_fresh_store_is_recorded(tmp_path, monkeypatch):
    from app import main as app_main

    monkeypatch.setattr(db_key, "keystore_available", lambda: False)
    monkeypatch.delenv(db_key.KEY_ENV_VAR, raising=False)
    db, manager = app_main.open_case_store(tmp_path / "p", production=True)
    try:
        st = manager.store_status
        assert st.production is True and st.encrypted is False
        assert "NOT encrypted" in st.note
    finally:
        db.close()


# ------------------------------------------------------------------ the window
@pytest.fixture(scope="module")
def qapp():
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from app.ui import theme

    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def test_window_warns_when_the_real_store_is_plaintext(qapp, tmp_path, monkeypatch):
    from app import main as app_main
    from app.ui.main_window import MainWindow

    monkeypatch.setattr(db_key, "keystore_available", lambda: False)
    monkeypatch.delenv(db_key.KEY_ENV_VAR, raising=False)
    db, manager = app_main.open_case_store(tmp_path / "p", production=True)
    try:
        window = MainWindow(manager)
        assert window.storage_warning_visible() is True
        assert "NOT encrypted at rest" in window._storage_banner.text()
        window.close()
    finally:
        db.close()


@needs_sqlcipher
def test_window_is_quiet_when_the_real_store_is_encrypted(qapp, tmp_path, monkeypatch):
    from app import main as app_main
    from app.ui.main_window import MainWindow

    monkeypatch.setenv(db_key.KEY_ENV_VAR, db_key.new_key())
    db, manager = app_main.open_case_store(tmp_path / "e", production=True)
    try:
        window = MainWindow(manager)
        assert window.storage_warning_visible() is False
        window.close()
    finally:
        db.close()


def test_window_is_quiet_for_non_production_stores(qapp, manager):
    """Test / scratch managers (no store_status) must not show the banner."""
    from app.ui.main_window import MainWindow

    window = MainWindow(manager)
    assert window.storage_warning_visible() is False
    window.close()
