"""Migration runner: idempotency, ordering, and resulting schema."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from app.db.connection import Database
from app.db.migrations import applied_versions, discover_migrations, migrate

EXPECTED_TABLES = {
    "Cases_Metadata",
    "Evidence_Artifacts",
    "Acquisition_Metadata",
    "Chain_Of_Custody",
    "Findings",
    "Analysis_Runs",
    "RAM_Processes",
    "RAM_Network_Connections",
    "RAM_Dlls",
    "RAM_CommandLines",
    "Disk_MFT_Entries",
    "Disk_Prefetch_Entries",
    "Disk_Registry_Entries",
    "Log_Events",
    "finding_sources",
    "Timeline_Events",
    "IOCs",
    "ioc_sources",
    "MITRE_Mappings",
    "Risk_Scores",
    "Risk_Score_Components",
    "Reports",
    "Imported_Custody_Events",
    "AI_Insights",
    "RAM_System_Info",
    "Disk_Fs_Entries",
    "Evidence_Segments",
    "Net_Capture_Info",
    "Net_Connections",
    "Net_Dns_Queries",
    "Net_Http_Requests",
    "Net_Tls_Handshakes",
    "Net_Files",
}

ALL_VERSIONS = [
    "001_initial_schema",
    "002_evidence_integrity",
    "003_findings",
    "004_analysis_runs",
    "005_ram_analysis",
    "006_disk_analysis",
    "007_log_analysis",
    "008_archive",
    "009_finding_sources",
    "010_timeline",
    "011_iocs",
    "012_mitre_and_risk",
    "013_reports",
    "014_imported_custody",
    "015_ai_insights",
    "016_ram_system_info",
    "017_disk_fs_entries",
    "018_evidence_segments",
    "019_ioc_common_flag",
    "020_ioc_case_frequency",
    "021_case_status",
    "022_ioc_standard_location",
    "023_network_analysis",
    "024_net_app_protocol",
]


def _tables(db: Database) -> set[str]:
    rows = db.query_all("SELECT name FROM sqlite_master WHERE type = 'table'")
    return {r[0] for r in rows}


def _columns(db: Database, table: str) -> dict[str, sqlite3.Row]:
    return {r["name"]: r for r in db.query_all(f"PRAGMA table_info({table})")}


def test_migration_files_are_numbered_and_ordered():
    files = discover_migrations()
    assert files, "no migration files found"
    names = [f.name for f in files]
    assert names == sorted(names)
    assert names[0].startswith("001_")


def test_migrate_creates_expected_tables(tmp_path: Path):
    db = Database(tmp_path / "c.db")
    applied = migrate(db)
    assert applied == ALL_VERSIONS
    assert EXPECTED_TABLES.issubset(_tables(db))
    db.close()


def test_migrate_is_idempotent(tmp_path: Path):
    db = Database(tmp_path / "c.db")
    first = migrate(db)
    second = migrate(db)
    assert first == ALL_VERSIONS
    assert second == []
    assert set(ALL_VERSIONS).issubset(applied_versions(db))
    db.close()


def test_archive_columns_added_nullable(tmp_path: Path):
    db = Database(tmp_path / "c.db")
    migrate(db)
    for table in ("Cases_Metadata", "Evidence_Artifacts"):
        cols = _columns(db, table)
        assert "archived_at" in cols
        assert cols["archived_at"]["notnull"] == 0  # nullable = not archived
    db.close()


def test_evidence_integrity_columns_not_null(tmp_path: Path):
    db = Database(tmp_path / "c.db")
    migrate(db)
    cols = _columns(db, "Evidence_Artifacts")
    assert {"source_path", "stored_path"}.issubset(cols)
    assert "original_path" not in cols
    assert cols["size_bytes"]["notnull"] == 1
    assert cols["sha256"]["notnull"] == 1
    db.close()


def test_foreign_keys_enforced(tmp_path: Path):
    db = Database(tmp_path / "c.db")
    migrate(db)
    try:
        db.connection.execute(
            "INSERT INTO Evidence_Artifacts "
            "(case_id, file_name, evidence_type, source_path, stored_path, "
            " size_bytes, sha256, imported_at) "
            "VALUES ('CASE-2026-0404', 'x.raw', 'RAM', 'E:/x.raw', 'data/x.raw', "
            " 10, 'abc', '2026-01-01T00:00:00.000000Z')"
        )
        raised = False
    except sqlite3.IntegrityError:
        raised = True
    assert raised, "foreign key constraint was not enforced"
    db.close()
