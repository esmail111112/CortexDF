"""RAM analyzer orchestration -- fake Volatility runner, recorded fixtures."""

from __future__ import annotations

import pytest

from app.core.analysis import RunStatus
from app.core.events import CustodyEventType
from app.core.findings import FindingCategory, FindingSeverity
from app.core.ram_analyzer import DEFAULT_PLUGINS, RamAnalyzer
from app.core.volatility_runner import VolatilityNotAvailable
from tests.conftest import FakeVolatilityRunner


def _analyzer(db, manager, runner) -> RamAnalyzer:
    return RamAnalyzer(db, manager.data_root, actor="tester", runner=runner)


def test_happy_path_stores_rows_runs_and_findings(db, manager, ram_evidence):
    runner = FakeVolatilityRunner()
    analyzer = _analyzer(db, manager, runner)

    summary = analyzer.analyze(ram_evidence, ram_evidence.stored_path)

    # every plugin attempted
    assert runner.calls == list(DEFAULT_PLUGINS)
    assert {o.plugin for o in summary.completed} == set(DEFAULT_PLUGINS)
    assert not summary.failed

    # normalised rows persisted (pslist 12 + psscan 15 in the trimmed fixtures)
    procs = manager.ram_processes(ram_evidence.evidence_id)
    assert len(procs) == 27
    assert {p.source_plugin for p in procs} == {"windows.pslist", "windows.psscan"}
    assert len(manager.ram_network(ram_evidence.evidence_id)) == 20   # netstat fixture
    assert len(manager.ram_dlls(ram_evidence.evidence_id)) == 30
    assert len(manager.ram_cmdlines(ram_evidence.evidence_id)) == 12

    # one Analysis_Runs row per plugin, all COMPLETED with an output path + command
    runs = manager.analysis_runs(ram_evidence.evidence_id, "RAM")
    assert len(runs) == len(DEFAULT_PLUGINS)
    assert all(r.status == RunStatus.COMPLETED for r in runs)
    assert all(r.output_path and r.command_executed for r in runs)
    assert all("windows." in r.plugin_or_module for r in runs)

    # summary findings (INFO) present
    ram_findings = [
        f for f in manager.evidence_findings(ram_evidence.evidence_id)
        if f.category == FindingCategory.RAM
    ]
    titles = " || ".join(f.title for f in ram_findings)
    assert "processes" in titles
    assert "network connections" in titles

    # custody trail
    events = [e.event_type for e in manager.evidence_custody_events(ram_evidence.evidence_id)]
    assert CustodyEventType.ANALYSIS_STARTED in events
    assert CustodyEventType.ANALYSIS_COMPLETED in events
    assert manager.verify_custody_chain()[0] is True


def test_psscan_pslist_discrepancy_is_a_warning_finding(db, manager, ram_evidence):
    # trimmed fixtures: psscan 15 rows, pslist 12 -> delta 3
    analyzer = _analyzer(db, manager, FakeVolatilityRunner())
    summary = analyzer.analyze(ram_evidence, ram_evidence.stored_path)

    warn = [f for f in summary.findings if f.severity == FindingSeverity.WARNING]
    assert len(warn) == 1
    assert "more process" in warn[0].title
    assert warn[0].details["difference"] == 3
    assert warn[0].category == FindingCategory.RAM


def test_failed_plugin_does_not_abort_the_others(db, manager, ram_evidence):
    runner = FakeVolatilityRunner(fail={"windows.netstat": "exit 1; stderr: symbol error"})
    analyzer = _analyzer(db, manager, runner)

    summary = analyzer.analyze(ram_evidence, ram_evidence.stored_path)

    # the other five still ran and stored data
    assert {o.plugin for o in summary.failed} == {"windows.netstat"}
    assert len(summary.completed) == len(DEFAULT_PLUGINS) - 1
    assert len(manager.ram_processes(ram_evidence.evidence_id)) == 27

    # the failed run row
    runs = {r.plugin_or_module: r for r in manager.analysis_runs(ram_evidence.evidence_id, "RAM")}
    assert runs["windows.netstat"].status == RunStatus.FAILED
    assert "symbol error" in runs["windows.netstat"].error_message

    # a WARNING finding names the failed plugin
    warnings = [
        f for f in manager.evidence_findings(ram_evidence.evidence_id)
        if f.severity == FindingSeverity.WARNING and "failed to run" in f.title
    ]
    assert len(warnings) == 1
    assert "windows.netstat" in warnings[0].title
    assert warnings[0].details["returncode"] == 1


def test_malformed_plugin_output_is_a_warning_not_a_crash(db, manager, ram_evidence):
    runner = FakeVolatilityRunner(bad_json={"windows.dlllist"})
    summary = _analyzer(db, manager, runner).analyze(ram_evidence, ram_evidence.stored_path)

    assert {o.plugin for o in summary.failed} == {"windows.dlllist"}
    assert len(manager.ram_dlls(ram_evidence.evidence_id)) == 0
    runs = {r.plugin_or_module: r for r in manager.analysis_runs(ram_evidence.evidence_id, "RAM")}
    assert runs["windows.dlllist"].status == RunStatus.FAILED
    assert "parse" in runs["windows.dlllist"].error_message.lower()


def test_timeout_is_reported_as_failed(db, manager, ram_evidence):
    runner = FakeVolatilityRunner(timeout={"windows.psscan"})
    summary = _analyzer(db, manager, runner).analyze(ram_evidence, ram_evidence.stored_path)
    outcome = next(o for o in summary.outcomes if o.plugin == "windows.psscan")
    assert outcome.status == "FAILED"
    assert "timed out" in outcome.error_message.lower()


def test_rerun_replaces_rows_and_supersedes_findings(db, manager, ram_evidence):
    analyzer = _analyzer(db, manager, FakeVolatilityRunner())
    first = analyzer.analyze(ram_evidence, ram_evidence.stored_path)
    second = analyzer.analyze(ram_evidence, ram_evidence.stored_path)

    # rows not doubled
    assert len(manager.ram_processes(ram_evidence.evidence_id)) == 27

    # first run's findings are now superseded; second run's are active
    active = [
        f for f in manager.evidence_findings(ram_evidence.evidence_id, include_superseded=False)
        if f.category == FindingCategory.RAM
    ]
    first_ids = {f.finding_id for f in first.findings}
    assert first_ids.isdisjoint({f.finding_id for f in active})
    assert {f.finding_id for f in second.findings} == {f.finding_id for f in active}


def test_analyzer_raises_when_volatility_unavailable(db, manager, ram_evidence):
    runner = FakeVolatilityRunner(available=False)
    with pytest.raises(VolatilityNotAvailable):
        _analyzer(db, manager, runner).analyze(ram_evidence, ram_evidence.stored_path)
