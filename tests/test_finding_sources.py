"""finding_sources: the generic Finding -> source-row link (migration 009).

Covers the repo, the Log Analyzer retrofit (rule findings write into it going
forward), and the one-time SQL backfill of Findings already in the DB.
"""

from __future__ import annotations

import pytest

from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.db.connection import Database
from app.db.migrations import migrate
from app.db.repositories import FindingsRepository, FindingSourcesRepository


def _mk_finding(db, **kw):
    kw.setdefault("case_id", "CASE-2026-0001")
    kw.setdefault("category", FindingCategory.LOG)
    kw.setdefault("severity", FindingSeverity.WARNING)
    kw.setdefault("title", "t")
    db.execute(
        "INSERT OR IGNORE INTO Cases_Metadata "
        "(case_id, title, investigator_name, created_at) "
        "VALUES (?, 't', 'i', '2026-01-01T00:00:00.000000Z')",
        (kw["case_id"],),
    )
    return FindingsRepository(db).add(Finding(**kw))


def test_repo_add_many_is_idempotent(db):
    f = _mk_finding(db)
    fs = FindingSourcesRepository(db)
    assert fs.add_many(f.finding_id, "Log_Events", [1, 2, 3]) == 3
    assert fs.add_many(f.finding_id, "Log_Events", [3, 4]) == 1  # 3 already linked
    assert sorted(r[1] for r in fs.for_finding(f.finding_id)) == [1, 2, 3, 4]
    assert fs.findings_for_row("Log_Events", 2) == [f.finding_id]
    assert fs.count_for_finding(f.finding_id) == 4


def test_log_analyzer_writes_finding_sources(manager, log_evidence, monkeypatch):
    from tests.conftest import install_fake_evtx
    install_fake_evtx(monkeypatch)
    summ = manager.run_log_analysis(log_evidence.evidence_id)

    rule_findings = [f for f in summ.findings if "matching event" in f.title]
    assert rule_findings
    for f in rule_findings:
        links = manager.finding_source_rows(f.finding_id)
        assert links, f"{f.title} has no finding_sources rows"
        assert all(link["source_table"] == "Log_Events" for link in links)
        # still matches details.log_event_ids (kept in parallel, on purpose)
        assert sorted(l["source_row_id"] for l in links) == sorted(f.details["log_event_ids"])


def test_migration_009_backfills_existing_log_findings(tmp_path):
    """Apply 001..008, insert a legacy-shaped LOG finding, then apply 009+ and
    confirm the SQL backfill filled finding_sources from details.log_event_ids."""
    import shutil

    from app.db.migrations import discover_migrations

    md = tmp_path / "through_008"
    md.mkdir()
    for p in discover_migrations():
        if p.stem <= "008_archive":
            shutil.copy(p, md / p.name)

    db = Database(tmp_path / "c.db")
    migrate(db, migrations_dir=md)
    assert db.query_one(
        "SELECT COUNT(*) FROM sqlite_master WHERE name='finding_sources'"
    )[0] == 0

    db.execute(
        "INSERT INTO Cases_Metadata (case_id, title, investigator_name, created_at) "
        "VALUES ('CASE-2026-0001','t','i','2026-01-01T00:00:00.000000Z')"
    )
    db.execute(
        "INSERT INTO Findings (case_id, category, severity, title, summary, details, "
        "source_reference, created_at) VALUES "
        "('CASE-2026-0001','LOG','WARNING','legacy rule','', "
        "'{\"rule\":\"x\",\"log_event_ids\":[11,22,33]}','CortexDF/LogAnalyzer', "
        "'2026-01-01T00:00:00.000000Z')"
    )
    db.execute(  # a non-rule LOG finding -> must NOT be backfilled
        "INSERT INTO Findings (case_id, category, severity, title, summary, details, "
        "source_reference, created_at) VALUES "
        "('CASE-2026-0001','LOG','INFO','summary','', '{}','CortexDF/LogAnalyzer', "
        "'2026-01-01T00:00:00.000000Z')"
    )

    migrate(db)  # applies 009, 010, 011 from the real dir
    rows = db.query_all(
        "SELECT finding_id, source_table, source_row_id FROM finding_sources "
        "ORDER BY source_row_id"
    )
    assert [(r[1], r[2]) for r in rows] == [
        ("Log_Events", 11), ("Log_Events", 22), ("Log_Events", 33)
    ]
    assert {r[0] for r in rows} == {1}  # only the rule finding
    db.close()
