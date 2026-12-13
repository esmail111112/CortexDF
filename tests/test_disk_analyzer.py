"""DiskAnalyzer orchestration -- three sub-modules, independent failure."""

from __future__ import annotations

import pytest

from app.core.analysis import RunStatus
from app.core.disk_analyzer import DISK_MODULES, DiskAnalyzer
from app.core.disk_artifacts import LooseArtifacts
from app.core.events import CustodyEventType
from app.core.findings import FindingCategory, FindingSeverity


def _analyzer(db, manager, factory) -> DiskAnalyzer:
    return DiskAnalyzer(db, manager.data_root, actor="tester", artifacts_factory=factory)


def test_all_three_modules_happy_path(db, manager, disk_evidence, loose_artifacts):
    analyzer = _analyzer(db, manager, loose_artifacts)
    summary = analyzer.analyze(disk_evidence, disk_evidence.stored_path)

    assert {o.module for o in summary.completed} == set(DISK_MODULES) - _reg_gap()
    mft = next(o for o in summary.outcomes if o.module == "mft")
    pf = next(o for o in summary.outcomes if o.module == "prefetch")
    assert mft.status == "COMPLETED" and mft.row_count == 10
    assert pf.status == "COMPLETED" and pf.row_count == 2

    # normalised rows persisted
    assert len(manager.disk_mft_entries(disk_evidence.evidence_id)) == 10
    assert len(manager.disk_prefetch_entries(disk_evidence.evidence_id)) == 2

    # one Analysis_Runs row per module, DISK type, with a command string
    runs = manager.analysis_runs(disk_evidence.evidence_id, "DISK")
    assert len(runs) == len(DISK_MODULES)
    assert all(r.command_executed for r in runs)
    assert {r.plugin_or_module for r in runs} == set(DISK_MODULES)

    # INFO findings + custody trail
    disk_findings = [
        f for f in manager.evidence_findings(disk_evidence.evidence_id)
        if f.category == FindingCategory.DISK
    ]
    titles = " || ".join(f.title for f in disk_findings)
    assert "MFT entries" in titles
    assert "Prefetch entries" in titles

    events = [e.event_type for e in manager.evidence_custody_events(disk_evidence.evidence_id)]
    assert CustodyEventType.ANALYSIS_STARTED in events
    assert CustodyEventType.ANALYSIS_COMPLETED in events
    assert manager.verify_custody_chain()[0] is True


def _reg_gap():
    """On non-Windows the registry module fails (no synth hive) -- exclude it."""
    import sys
    return set() if sys.platform == "win32" else {"registry"}


def test_failed_module_does_not_abort_the_others(db, manager, disk_evidence, loose_artifacts, monkeypatch):
    from app.core import mft_parser

    def boom(*a, **k):
        raise RuntimeError("simulated dissect failure")

    monkeypatch.setattr(mft_parser.MftParser, "parse_mft_stream", boom)

    summary = _analyzer(db, manager, loose_artifacts).analyze(
        disk_evidence, disk_evidence.stored_path
    )

    mft = next(o for o in summary.outcomes if o.module == "mft")
    pf = next(o for o in summary.outcomes if o.module == "prefetch")
    assert mft.status == "FAILED"
    assert "simulated dissect failure" in mft.error_message
    assert pf.status == "COMPLETED"  # prefetch still ran

    runs = {r.plugin_or_module: r for r in manager.analysis_runs(disk_evidence.evidence_id, "DISK")}
    assert runs["mft"].status == RunStatus.FAILED
    assert runs["prefetch"].status == RunStatus.COMPLETED

    warnings = [
        f for f in manager.evidence_findings(disk_evidence.evidence_id)
        if f.severity == FindingSeverity.WARNING and "mft module failed" in f.title
    ]
    assert len(warnings) == 1


def test_standalone_mft_evidence_warns_on_prefetch_and_registry(db, manager, disk_evidence):
    """Evidence is a bare $MFT: MFT works, PF + Registry degrade to WARNING."""
    factory = lambda path: LooseArtifacts(mft_path=disk_evidence.stored_path)
    summary = _analyzer(db, manager, factory).analyze(disk_evidence, disk_evidence.stored_path)

    by_mod = {o.module: o for o in summary.outcomes}
    assert by_mod["mft"].status == "COMPLETED"
    assert by_mod["prefetch"].status == "FAILED"
    assert by_mod["registry"].status == "FAILED"
    assert "no Prefetch" in by_mod["prefetch"].error_message

    warns = [
        f for f in manager.evidence_findings(disk_evidence.evidence_id)
        if f.severity == FindingSeverity.WARNING
    ]
    assert {w.details["module"] for w in warns if "module" in w.details} == {"prefetch", "registry"}


def test_multi_partition_produces_warning_finding(db, manager, disk_evidence, loose_artifacts, monkeypatch):
    from app.core import disk_artifacts

    real_mft_source = disk_artifacts.LooseArtifacts.mft_source

    from contextlib import contextmanager

    @contextmanager
    def patched(self):
        with real_mft_source(self) as src:
            if src is not None:
                src.other_ntfs_partitions = 2
                src.partition_index = 0
            yield src

    monkeypatch.setattr(disk_artifacts.LooseArtifacts, "mft_source", patched)

    summary = _analyzer(db, manager, loose_artifacts).analyze(
        disk_evidence, disk_evidence.stored_path
    )
    warns = [
        f for f in summary.findings
        if f.severity == FindingSeverity.WARNING and "other NTFS partition" in f.title
    ]
    assert len(warns) == 1
    assert warns[0].details["skipped_partitions"] == 2


def test_gate_blocks_disk_analysis_on_tampered_evidence(manager, disk_evidence, monkeypatch):
    import os
    import stat
    from pathlib import Path

    from app.core.case_manager import EvidenceNotReadyError

    monkeypatch.setattr(
        manager._disk_analyzer, "artifacts_factory",
        lambda p: LooseArtifacts(mft_path=disk_evidence.stored_path), raising=True,
    )
    stored = Path(disk_evidence.stored_path)
    os.chmod(stored, stat.S_IWUSR | stat.S_IRUSR)
    stored.write_bytes(b"tampered" * 500)

    with pytest.raises(EvidenceNotReadyError):
        manager.run_disk_analysis(disk_evidence.evidence_id)
    assert manager.analysis_runs(disk_evidence.evidence_id, "DISK") == []


def test_non_disk_evidence_rejected(manager, make_file):
    from app.core.models import AcquisitionInput

    case = manager.create_case("wrong type", "", "inv")
    ev = manager.import_evidence(case.case_id, make_file(1024, name="m.raw"), "RAM", AcquisitionInput())
    with pytest.raises(Exception):
        manager.run_disk_analysis(ev.evidence_id)


def test_rerun_replaces_rows_and_supersedes_findings(db, manager, disk_evidence, loose_artifacts):
    analyzer = _analyzer(db, manager, loose_artifacts)
    first = analyzer.analyze(disk_evidence, disk_evidence.stored_path)
    analyzer.analyze(disk_evidence, disk_evidence.stored_path)

    assert len(manager.disk_mft_entries(disk_evidence.evidence_id)) == 10  # not doubled

    active = [
        f for f in manager.evidence_findings(disk_evidence.evidence_id, include_superseded=False)
        if f.category == FindingCategory.DISK
    ]
    first_ids = {f.finding_id for f in first.findings}
    assert first_ids.isdisjoint({f.finding_id for f in active})
