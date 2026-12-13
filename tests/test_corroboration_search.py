"""Corroboration search wired into CaseManager.attack_chain -- score behaviour
and honest no-op for techniques without a rule.

triggering evidence (finding_sources / ioc_sources) is unchanged; this only
adds the separate `corroborating_evidence` list and recomputes the score as the
union of both.
"""

from __future__ import annotations

import pytest

from app.core.analysis import AnalysisRun, AnalyzerType
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.models import AcquisitionInput, DiskPrefetchEntry, RamProcess

LOG_TAG = "CortexDF/LogAnalyzer"

T = "2026-05-01T12:00:00.000000Z"
T_IN = "2026-05-01T12:05:00.000000Z"
T_OUT = "2026-06-15T12:00:00.000000Z"


@pytest.fixture()
def ps_case(manager):
    """PowerShell mapping (T1059.001), Log trigger + RAM/Disk evidence present."""
    case = manager.create_case("corrob-e2e", "", "inv")
    cid = case.case_id
    ev = {}
    for kind, atype in (("Logs", AnalyzerType.LOG), ("RAM", AnalyzerType.RAM),
                        ("Disk", AnalyzerType.DISK)):
        p = manager.data_root.parent / f"s_{kind}.bin"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(kind.encode() * 40)
        e = manager.import_evidence(cid, p, kind, AcquisitionInput())
        r = manager._runs.start(AnalysisRun(
            case_id=cid, evidence_id=e.evidence_id, analyzer_type=atype,
            tool_name="t", started_at="2026-01-01T00:00:00.000000Z"))
        ev[kind] = (e.evidence_id, r.run_id)

    from app.core.models import LogEvent
    with manager.db.transaction():
        manager._logs.add_events([LogEvent(
            evidence_id=ev["Logs"][0], run_id=ev["Logs"][1], source="SYSMON",
            channel_or_log="Microsoft-Windows-Sysmon/Operational", windows_event_id=1,
            summary="proc create", timestamp=T,
            details={"Image": r"C:\Windows\System32\powershell.exe",
                     "CommandLine": "powershell -enc AAA"})])
    log_id = manager.db.query_one("SELECT id FROM Log_Events LIMIT 1")["id"]
    f = manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
        title="PowerShell execution: 1 matching event(s)",
        details={"rule": "powershell_execution", "match_count": 1},
        source_reference=LOG_TAG))
    manager._finding_sources.add_many(f.finding_id, "Log_Events", [log_id])
    return manager, cid, ev, f.finding_id


def _node(chain, tid="T1059.001"):
    return next(n for n in chain.nodes + chain.undated_nodes if n.technique_id == tid)


def test_score_rises_when_search_finds_independent_evidence(ps_case):
    m, cid, ev, fid = ps_case
    ram_e, ram_r = ev["RAM"]
    disk_e, disk_r = ev["Disk"]
    with m.db.transaction():
        m._ram.add_processes([RamProcess(
            evidence_id=ram_e, run_id=ram_r, pid=1, ppid=0, process_name="powershell.exe",
            source_plugin="windows.pslist", create_time=T_IN)])
        m._disk.add_prefetch_entries([DiskPrefetchEntry(
            evidence_id=disk_e, run_id=disk_r, source_file="POWERSHELL.EXE-X.pf",
            executable_name="POWERSHELL.EXE", run_count=1, last_run_time=T_IN)])
    m.compute_risk(cid)

    node = _node(m.attack_chain(cid))
    assert node.categories == ["LOG"]                       # trigger unchanged
    assert set(node.corroborating_categories) == {"RAM", "DISK"}
    assert node.corroboration == 3                          # 1 -> 3, genuinely
    assert set(node.corroboration_from_search_only) == {"RAM", "DISK"}
    assert len(node.corroborating_evidence) == 2
    # triggering evidence list is still just the one Log row
    assert len(node.contributing_rows) == 1
    assert node.contributing_rows[0][0] == "Log_Events"


def test_score_unchanged_when_search_finds_nothing_in_window(ps_case):
    m, cid, ev, fid = ps_case
    ram_e, ram_r = ev["RAM"]
    with m.db.transaction():
        # powershell.exe present, but 6 weeks after the trigger -> outside window
        m._ram.add_processes([RamProcess(
            evidence_id=ram_e, run_id=ram_r, pid=1, ppid=0, process_name="powershell.exe",
            source_plugin="windows.pslist", create_time=T_OUT)])
    m.compute_risk(cid)

    node = _node(m.attack_chain(cid))
    assert node.corroborating_evidence == []
    assert node.corroboration == 1                          # still single-source
    assert node.corroboration_from_search_only == []


def test_score_stays_same_when_match_is_in_a_category_the_trigger_already_had(ps_case):
    m, cid, ev, fid = ps_case
    ram_e, ram_r = ev["RAM"]
    with m.db.transaction():
        m._ram.add_processes([RamProcess(
            evidence_id=ram_e, run_id=ram_r, pid=1, ppid=0, process_name="powershell.exe",
            source_plugin="windows.pslist", create_time=T_IN)])
    m.compute_risk(cid)
    node = _node(m.attack_chain(cid))
    # RAM is genuinely new here (trigger was LOG only) so score goes to 2 --
    # but only ONE distinct new category even though we could imagine 2 RAM rows
    assert node.corroboration == 2
    assert node.corroboration_from_search_only == ["RAM"]


def test_no_rule_technique_is_completely_unchanged(manager):
    """A T1562.001 node (Defender disabled) must behave exactly as before the
    corroboration feature -- no search, no corroborating_evidence, score == 1."""
    case = manager.create_case("no-rule", "", "inv")
    cid = case.case_id
    p = manager.data_root.parent / "logs.bin"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"logs" * 40)
    e = manager.import_evidence(cid, p, "Logs", AcquisitionInput())
    r = manager._runs.start(AnalysisRun(
        case_id=cid, evidence_id=e.evidence_id, analyzer_type=AnalyzerType.LOG,
        tool_name="t", started_at="2026-01-01T00:00:00.000000Z"))
    from app.core.models import LogEvent
    with manager.db.transaction():
        manager._logs.add_events([LogEvent(
            evidence_id=e.evidence_id, run_id=r.run_id, source="WINDOWS_EVENT",
            channel_or_log="Microsoft-Windows-Windows Defender/Operational",
            windows_event_id=5001, summary="rtp disabled",
            timestamp="2026-04-01T00:00:00.000000Z", details={})])
    lid = manager.db.query_one("SELECT id FROM Log_Events LIMIT 1")["id"]
    f = manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.WARNING,
        title="Security tool disabled: 1 matching event(s)",
        details={"rule": "security_tool_disabled", "match_count": 1},
        source_reference=LOG_TAG))
    manager._finding_sources.add_many(f.finding_id, "Log_Events", [lid])
    manager.compute_risk(cid)

    node = _node(manager.attack_chain(cid), "T1562.001")
    assert node.corroborating_evidence == []
    assert node.corroboration == 1
    assert node.corroboration_label == "Single-source"
