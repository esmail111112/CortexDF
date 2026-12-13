"""Migration 023 rebuilds Evidence_Artifacts to widen its CHECK constraint.
A rebuild of the table every analysis row points at must carry every row, the
archive state, the indexes -- and the AUTOINCREMENT high-water mark, which a
plain DROP/RENAME silently loses (evidence ids name the derived-output folders,
so an id must never be handed out twice)."""

from __future__ import annotations

import shutil
import sqlite3

import pytest

from app.db.connection import Database
from app.db.migrations import MIGRATIONS_DIR, discover_migrations, migrate

_INSERT = ("INSERT INTO Evidence_Artifacts (case_id, file_name, evidence_type, source_path, "
           "stored_path, size_bytes, sha256, imported_at) VALUES (?, ?, ?, 's', 's', 1, 'h', 't')")


@pytest.fixture()
def db_at_022(tmp_path):
    old = tmp_path / "migrations_022"
    old.mkdir()
    for p in discover_migrations():
        if p.name < "023":
            shutil.copy(p, old / p.name)
    db = Database(tmp_path / "c.db")
    migrate(db, migrations_dir=old)
    c = db.connection
    c.execute("INSERT INTO Cases_Metadata (case_id, title, investigator_name, created_at) "
              "VALUES ('CASE-2026-0001', 't', 'i', 'x')")
    for i, t in enumerate(("RAM", "Disk", "Logs", "RAM")):
        c.execute(_INSERT, ("CASE-2026-0001", f"f{i}", t))
    c.execute("UPDATE Evidence_Artifacts SET archived_at = '2026-01-01T00:00:00.000000Z' "
              "WHERE evidence_id = 2")
    # the highest id is gone (as after a rolled-back import); the counter is not
    c.execute("PRAGMA foreign_keys = OFF")
    c.execute("DELETE FROM Evidence_Artifacts WHERE evidence_id = 4")
    c.execute("PRAGMA foreign_keys = ON")
    yield db
    db.close()


def test_rebuild_preserves_rows_archive_state_and_the_id_counter(db_at_022):
    c = db_at_022.connection
    before = [tuple(r) for r in c.execute("SELECT * FROM Evidence_Artifacts ORDER BY 1")]
    assert migrate(db_at_022) == ["023_network_analysis", "024_net_app_protocol"]
    after = [tuple(r) for r in c.execute("SELECT * FROM Evidence_Artifacts ORDER BY 1")]
    assert after == before
    c.execute(_INSERT, ("CASE-2026-0001", "cap.pcapng", "Network"))
    new_id = c.execute("SELECT MAX(evidence_id) FROM Evidence_Artifacts").fetchone()[0]
    assert new_id == 5                          # NOT 4: the deleted id is never reused
    assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert c.execute("PRAGMA foreign_key_check").fetchall() == []
    idx = {r[0] for r in c.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='Evidence_Artifacts'")}
    assert idx == {"idx_evidence_case", "idx_evidence_type", "idx_evidence_archived"}
    assert c.execute("SELECT COUNT(*) FROM sqlite_sequence WHERE name LIKE '%v3%'").fetchone()[0] == 0


def test_check_constraint_accepts_network_and_still_rejects_unknown_types(db_at_022):
    migrate(db_at_022)
    c = db_at_022.connection
    c.execute(_INSERT, ("CASE-2026-0001", "ok.pcap", "Network"))
    with pytest.raises(sqlite3.IntegrityError):
        c.execute(_INSERT, ("CASE-2026-0001", "bad", "Bogus"))


def test_child_tables_still_reference_the_rebuilt_table(db_at_022):
    migrate(db_at_022)
    sql = db_at_022.connection.execute(
        "SELECT sql FROM sqlite_master WHERE name = 'Net_Connections'").fetchone()[0]
    assert "REFERENCES Evidence_Artifacts(evidence_id)" in sql
    assert MIGRATIONS_DIR.joinpath("023_network_analysis.sql").is_file()
