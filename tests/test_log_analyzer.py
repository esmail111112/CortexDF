"""LogAnalyzer orchestration -- three sub-modules, independent failure, rules."""

from __future__ import annotations

import pytest

from app.core.analysis import RunStatus
from app.core.events import CustodyEventType
from app.core.findings import FindingCategory, FindingSeverity
from app.core.log_analyzer import LOG_MODULES, LogAnalyzer
from tests.conftest import install_fake_evtx


def _analyzer(db, manager) -> LogAnalyzer:
    return LogAnalyzer(db, manager.data_root, actor="tester")


def test_all_three_modules_happy_path(db, manager, log_evidence, monkeypatch):
    install_fake_evtx(monkeypatch)
    summary = _analyzer(db, manager).analyze(log_evidence, log_evidence.stored_path)

    assert {o.module for o in summary.completed} == set(LOG_MODULES)
    we = next(o for o in summary.outcomes if o.module == "windows_events")
    sm = next(o for o in summary.outcomes if o.module == "sysmon")
    net = next(o for o in summary.outcomes if o.module == "network")
    assert we.row_count == 10   # windows_events.json has 10 records
    assert sm.row_count == 3    # sysmon.json has 3 records
    assert net.row_count == 3   # pfirewall_utc.log has 3 rows

    all_events = manager.log_events(log_evidence.evidence_id)
    assert len(all_events) == 16
    assert {e.source for e in all_events} == {"WINDOWS_EVENT", "SYSMON", "NETWORK"}

    runs = manager.analysis_runs(log_evidence.evidence_id, "LOG")
    assert len(runs) == 3
    assert all(r.command_executed for r in runs)
    assert {r.plugin_or_module for r in runs} == set(LOG_MODULES)

    events = [e.event_type for e in manager.evidence_custody_events(log_evidence.evidence_id)]
    assert CustodyEventType.ANALYSIS_STARTED in events
    assert CustodyEventType.ANALYSIS_COMPLETED in events
    assert manager.verify_custody_chain()[0] is True


def test_rule_findings_produced_with_source_event_links(db, manager, log_evidence, monkeypatch):
    install_fake_evtx(monkeypatch)
    summary = _analyzer(db, manager).analyze(log_evidence, log_evidence.stored_path)

    rule_findings = {
        f.details["rule"]: f for f in summary.findings if "rule" in f.details
    }
    assert set(rule_findings) == {
        "failed_logon", "service_created", "powershell_execution",
        "scheduled_task_created", "security_tool_disabled",
    }

    failed_logon = rule_findings["failed_logon"]
    assert failed_logon.severity == FindingSeverity.WARNING
    assert failed_logon.details["match_count"] == 1
    assert len(failed_logon.details["log_event_ids"]) == 1

    # the linked id resolves back to the real 4625 row
    linked = manager.get_log_events(failed_logon.details["log_event_ids"])
    assert len(linked) == 1
    assert linked[0].windows_event_id == 4625

    tool_disabled = rule_findings["security_tool_disabled"]
    assert tool_disabled.severity == FindingSeverity.WARNING
    assert tool_disabled.details["match_count"] == 3

    service = rule_findings["service_created"]
    assert service.severity == FindingSeverity.INFO  # routine, not WARNING


def test_summary_findings_present_for_each_completed_module(db, manager, log_evidence, monkeypatch):
    install_fake_evtx(monkeypatch)
    summary = _analyzer(db, manager).analyze(log_evidence, log_evidence.stored_path)
    summary_findings = [f for f in summary.findings if "rule" not in f.details]
    assert len(summary_findings) == 3
    assert all(f.severity == FindingSeverity.INFO for f in summary_findings)
    titles = " || ".join(f.title for f in summary_findings)
    assert "parsed" in titles


def test_no_sysmon_channel_degrades_to_warning(db, manager, log_evidence, monkeypatch):
    install_fake_evtx(monkeypatch, sysmon=False)  # mixed.evtx present, no sysmon.evtx routed
    summary = _analyzer(db, manager).analyze(log_evidence, log_evidence.stored_path)

    by_mod = {o.module: o for o in summary.outcomes}
    assert by_mod["windows_events"].status == "COMPLETED"
    assert by_mod["sysmon"].status == "FAILED"
    assert "Sysmon" in by_mod["sysmon"].error_message or "sysmon" in by_mod["sysmon"].error_message.lower()
    assert by_mod["network"].status == "COMPLETED"  # unaffected


def test_missing_evtx_library_fails_evtx_modules_but_not_network(db, manager, log_evidence, monkeypatch):
    from app.core import log_analyzer as la

    monkeypatch.setattr(la, "evtx_available", lambda: False)
    summary = _analyzer(db, manager).analyze(log_evidence, log_evidence.stored_path)

    by_mod = {o.module: o for o in summary.outcomes}
    assert by_mod["windows_events"].status == "FAILED"
    assert by_mod["sysmon"].status == "FAILED"
    assert by_mod["network"].status == "COMPLETED"


def test_no_firewall_log_present_is_a_warning(db, manager, tmp_path, monkeypatch):
    from app.core.models import AcquisitionInput

    install_fake_evtx(monkeypatch)
    case = manager.create_case("no firewall log", "", "inv")
    src = tmp_path / "logsrc"
    src.mkdir()
    (src / "mixed.evtx").write_bytes(b"placeholder")
    ev = manager.import_evidence(case.case_id, src, "Logs", AcquisitionInput())

    summary = _analyzer(db, manager).analyze(ev, ev.stored_path)
    net = next(o for o in summary.outcomes if o.module == "network")
    assert net.status == "FAILED"
    assert "no Windows Firewall log" in net.error_message


def test_gate_blocks_log_analysis_on_tampered_evidence(manager, log_evidence, monkeypatch):
    import os
    import stat
    from pathlib import Path

    from app.core.case_manager import EvidenceNotReadyError

    stored = Path(log_evidence.stored_path)
    # tamper: touch a file inside the evidence directory after import
    target = stored / "mixed.evtx" if stored.is_dir() else stored
    os.chmod(target, stat.S_IWUSR | stat.S_IRUSR)
    target.write_bytes(b"tampered" * 50)

    with pytest.raises(EvidenceNotReadyError):
        manager.run_log_analysis(log_evidence.evidence_id)
    assert manager.analysis_runs(log_evidence.evidence_id, "LOG") == []


def test_non_logs_evidence_rejected(manager, make_file):
    from app.core.models import AcquisitionInput

    case = manager.create_case("wrong type", "", "inv")
    ev = manager.import_evidence(case.case_id, make_file(1024, name="m.raw"), "RAM", AcquisitionInput())
    with pytest.raises(Exception):
        manager.run_log_analysis(ev.evidence_id)


def test_rerun_replaces_rows_and_supersedes_findings(db, manager, log_evidence, monkeypatch):
    install_fake_evtx(monkeypatch)
    analyzer = _analyzer(db, manager)
    first = analyzer.analyze(log_evidence, log_evidence.stored_path)
    analyzer.analyze(log_evidence, log_evidence.stored_path)

    assert len(manager.log_events(log_evidence.evidence_id)) == 16  # not doubled

    active = [
        f for f in manager.evidence_findings(log_evidence.evidence_id, include_superseded=False)
        if f.category == FindingCategory.LOG
    ]
    first_ids = {f.finding_id for f in first.findings}
    assert first_ids.isdisjoint({f.finding_id for f in active})
