"""End-to-end attack-chain tests through CaseManager against a built case.

These drive the real resolution path: MITRE_Mappings (produced by
``compute_risk``) -> finding_sources / ioc_sources -> a timestamp via
Timeline_Events or the direct source-table fallback (incl. the MFT fallback
that Step 0 identified).
"""

from __future__ import annotations

import pytest

from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.ioc_extraction import IOC, IocHit, IocType

LOG_TAG = "CortexDF/LogAnalyzer"


def _log_events(n, base_day, *, eid_field=7045, summary="Service Control Manager"):
    return [
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=eid_field, summary=f"{summary} {i}",
             timestamp=f"2026-0{base_day}-0{i+1}T09:00:00.000000Z")
        for i in range(n)
    ]


@pytest.fixture()
def service_case(manager, seed_source_rows):
    """One mapped technique: service_created (T1543.003), LOG-sourced."""
    case = manager.create_case("chain-service", "", "inv")
    cid = case.case_id
    eid = seed_source_rows(cid, "Logs", log_events=_log_events(4, 1))
    log_rows = [r["id"] for r in manager.db.query_all(
        "SELECT id FROM Log_Events WHERE evidence_id = ? ORDER BY id", (eid,))]
    f = manager._findings.add(Finding(
        case_id=cid, evidence_id=eid, category=FindingCategory.LOG,
        severity=FindingSeverity.INFO, title="Service creation: 4 matching event(s)",
        details={"rule": "service_created", "match_count": 4},
        source_reference=LOG_TAG))
    manager._finding_sources.add_many(f.finding_id, "Log_Events", log_rows)
    manager.compute_risk(cid)
    return manager, cid


def test_single_mapped_node_resolves_via_source_table_fallback(service_case):
    m, cid = service_case
    chain = m.attack_chain(cid)
    assert len(chain.nodes) == 1
    node = chain.nodes[0]
    assert node.technique_id == "T1543.003"
    assert node.tactics == ["Persistence", "Privilege Escalation"]
    assert node.timestamp == "2026-01-01T09:00:00.000000Z"   # earliest of the 4 log rows
    assert node.corroboration == 1 and node.categories == ["LOG"]
    assert node.trigger.startswith("finding #")
    assert len(node.contributing_rows) == 4


def test_same_node_resolves_via_timeline_after_correlation_build(service_case):
    m, cid = service_case
    m.build_correlation(cid)          # materialises Log_Events into Timeline_Events
    chain = m.attack_chain(cid)
    assert chain.nodes[0].timestamp == "2026-01-01T09:00:00.000000Z"
    assert chain.nodes[0].corroboration == 1


def test_zero_node_case_is_clean(manager):
    case = manager.create_case("chain-empty", "", "inv")
    chain = manager.attack_chain(case.case_id)
    assert chain.has_any_mappings is False
    assert chain.nodes == [] and chain.notes == []


def test_process_hiding_discrepancy_appears_as_a_note_not_a_node(manager, seed_source_rows):
    case = manager.create_case("chain-notes", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "Logs", log_events=_log_events(3, 2))
    # a RAM psscan/pslist discrepancy finding -> scores, but maps to NO technique
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.RAM, severity=FindingSeverity.WARNING,
        title="psscan found 20 more process(es) than pslist",
        details={}, source_reference="CortexDF/RamAnalyzer"))
    manager.compute_risk(cid)

    chain = manager.attack_chain(cid)
    assert chain.nodes == []                       # nothing mapped
    assert [n.component_key for n in chain.notes] == ["PROCESS_HIDING_DISCREPANCY"]
    assert chain.notes[0].points == 8


def test_mft_fallback_timestamp_path(manager, seed_source_rows):
    """Step 0's flagged case: a mapped signal whose evidence row is in
    Disk_MFT_Entries (never materialised into Timeline_Events). The chain must
    still date it, reading si_created straight from the MFT row."""
    case = manager.create_case("chain-mft", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "Disk", mft=[
        dict(id=None, entry_number=42, file_name="run_target.exe",
             full_path=r"C:\ProgramData\run_target.exe",
             si_created="2026-05-05T05:05:05.000000Z",
             si_modified="2026-05-06T00:00:00.000000Z"),
    ])
    mft_id = manager.db.query_one(
        "SELECT id FROM Disk_MFT_Entries WHERE evidence_id IN "
        "(SELECT evidence_id FROM Evidence_Artifacts WHERE case_id=?)", (cid,))["id"]

    # a registry-persistence IOC (maps to T1547.001) whose contributing row is
    # the MFT entry -- an artificial linkage, but it exercises the fallback.
    ioc = IOC(case_id=cid, ioc_type=IocType.REGISTRY_PERSISTENCE_VALUE,
              value=r"C:\ProgramData\run_target.exe", source_count=1,
              built_at="2026-05-05T00:00:00.000000Z",
              sources=[IocHit(IocType.REGISTRY_PERSISTENCE_VALUE,
                              r"C:\ProgramData\run_target.exe",
                              "Disk_MFT_Entries", mft_id, None)])
    manager._iocs.add(ioc)
    manager.compute_risk(cid)

    chain = manager.attack_chain(cid)
    assert len(chain.nodes) == 1
    node = chain.nodes[0]
    assert node.technique_id == "T1547.001"
    assert node.timestamp == "2026-05-05T05:05:05.000000Z"   # si_created, via fallback
    assert node.categories == ["DISK"]


@pytest.fixture()
def rich_case(manager, seed_source_rows):
    """3 mapped techniques spanning RAM / Disk / Log with varying corroboration."""
    case = manager.create_case("chain-rich", "", "inv")
    cid = case.case_id
    log_eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="Security",
             windows_event_id=4104, summary="powershell script block",
             timestamp="2026-03-01T08:00:00.000000Z"),
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7045, summary="service installed",
             timestamp="2026-03-08T08:00:00.000000Z"),
    ])
    ram_eid = seed_source_rows(cid, "RAM", processes=[
        dict(id=None, pid=4242, ppid=1, process_name="powershell.exe",
             source_plugin="windows.pslist",
             create_time="2026-03-01T08:00:30.000000Z")])
    disk_eid = seed_source_rows(cid, "Disk", prefetch=[
        dict(id=None, source_file="POWERSHELL.EXE-1234.pf",
             executable_name="POWERSHELL.EXE", run_count=3,
             last_run_time="2026-03-01T08:01:00.000000Z")])

    rows = {t: [r["id"] for r in manager.db.query_all(
        f"SELECT id FROM {t} WHERE evidence_id IN "
        f"(SELECT evidence_id FROM Evidence_Artifacts WHERE case_id=?)", (cid,))]
        for t in ("Log_Events", "RAM_Processes", "Disk_Prefetch_Entries")}

    # powershell_execution finding, corroborated across LOG + RAM + DISK
    ps = manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
        title="PowerShell execution: 1 matching event(s)",
        details={"rule": "powershell_execution", "match_count": 1},
        source_reference=LOG_TAG))
    manager._finding_sources.add_many(ps.finding_id, "Log_Events", [rows["Log_Events"][0]])
    manager._finding_sources.add_many(ps.finding_id, "RAM_Processes", rows["RAM_Processes"])
    manager._finding_sources.add_many(ps.finding_id, "Disk_Prefetch_Entries", rows["Disk_Prefetch_Entries"])

    # service_created finding, LOG-only
    svc = manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
        title="Service creation: 1 matching event(s)",
        details={"rule": "service_created", "match_count": 1},
        source_reference=LOG_TAG))
    manager._finding_sources.add_many(svc.finding_id, "Log_Events", [rows["Log_Events"][1]])

    # a registry-persistence IOC -> T1547.001, DISK-only (registry entry)
    reg_eid = seed_source_rows(cid, "Disk", registry=[
        dict(id=None, hive_name="NTUSER.DAT", artifact="run_key",
             key_path=r"Software\Microsoft\Windows\CurrentVersion\Run",
             value_name="Updater", value_data=r"C:\evil.exe",
             key_last_write="2026-03-10T12:00:00.000000Z")])
    reg_id = manager.db.query_one(
        "SELECT id FROM Disk_Registry_Entries WHERE evidence_id = ?", (reg_eid,))["id"]
    ioc = IOC(case_id=cid, ioc_type=IocType.REGISTRY_PERSISTENCE_VALUE,
              value=r"C:\evil.exe", source_count=1,
              built_at="2026-03-10T00:00:00.000000Z",
              sources=[IocHit(IocType.REGISTRY_PERSISTENCE_VALUE, r"C:\evil.exe",
                              "Disk_Registry_Entries", reg_id, None)])
    manager._iocs.add(ioc)

    manager.compute_risk(cid)
    return manager, cid


def test_rich_chain_orders_and_scores_corroboration(rich_case):
    m, cid = rich_case
    chain = m.attack_chain(cid)

    ids = [n.technique_id for n in chain.nodes]
    assert ids == ["T1059.001", "T1543.003", "T1547.001"]   # chronological

    ps_node = chain.nodes[0]
    assert ps_node.timestamp == "2026-03-01T08:00:00.000000Z"
    assert ps_node.corroboration == 3
    assert set(ps_node.categories) == {"RAM", "DISK", "LOG"}

    svc_node = chain.nodes[1]
    assert svc_node.corroboration == 1 and svc_node.categories == ["LOG"]
    assert svc_node.gap_from_previous == "7 days later"

    reg_node = chain.nodes[2]
    assert reg_node.corroboration == 1 and reg_node.categories == ["DISK"]

    assert set(chain.tactics) == {"Execution", "Persistence", "Privilege Escalation"}
    assert chain.tier_breakdown == {0: 0, 1: 2, 2: 0, 3: 1}
    assert chain.span[0] == "2026-03-01T08:00:00.000000Z"


def test_rich_chain_matches_via_timeline_too(rich_case):
    m, cid = rich_case
    # correct sequence: a correlation rebuild re-extracts IOCs, so the Risk
    # Score (and its MITRE mappings) must be recomputed after it.
    m.build_correlation(cid)
    m.compute_risk(cid)
    chain = m.attack_chain(cid)
    ids = [n.technique_id for n in chain.nodes]
    assert "T1059.001" in ids and "T1543.003" in ids and "T1547.001" in ids
    ps_node = next(n for n in chain.nodes if n.technique_id == "T1059.001")
    assert ps_node.corroboration == 3
    assert ps_node.timestamp == "2026-03-01T08:00:00.000000Z"


def test_stale_mapping_whose_trigger_no_longer_resolves_degrades_gracefully(rich_case):
    """A correlation rebuild without a risk recompute leaves a mapping pointing
    at a now-deleted ioc_id. It must not crash -- the node just can't be
    placed, so it lands in undated_nodes."""
    m, cid = rich_case
    m.build_correlation(cid)          # re-extracts IOCs -> old ioc_id is gone
    chain = m.attack_chain(cid)       # no recompute on purpose
    all_ids = [n.technique_id for n in chain.nodes + chain.undated_nodes]
    assert "T1547.001" in all_ids     # still shown, not dropped or crashed
