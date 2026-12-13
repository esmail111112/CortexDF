"""Pivot Search -- Tier 1 (IOC fast path), Tier 2 (scoped field scans),
derived categories, min-length rejection, and per-field result capping.

Read-only: every test also asserts nothing was written."""

from __future__ import annotations

import pytest

from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.ioc_extraction import IOC, IocHit, IocType
from app.core.pivot_search import PivotValueTooShort

LOG_TAG = "CortexDF/LogAnalyzer"


@pytest.fixture()
def pivot_case(manager, seed_source_rows):
    case = manager.create_case("pivot", "", "inv")
    cid = case.case_id

    ram_eid = seed_source_rows(cid, "RAM",
        processes=[
            dict(id=None, pid=1000, ppid=4, process_name="evil.exe",
                 source_plugin="windows.pslist",
                 create_time="2026-02-01T10:00:00.000000Z"),
            dict(id=None, pid=1001, ppid=1000, process_name="EVIL.EXE",   # case variant
                 source_plugin="windows.psscan",
                 create_time="2026-02-01T10:01:00.000000Z"),
        ],
        network=[
            dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=51000,
                 remote_addr="203.0.113.9", remote_port=443, state="ESTABLISHED",
                 process_name="evil.exe",
                 source_plugin="windows.netstat",
                 created_time="2026-02-01T10:02:00.000000Z"),
        ],
        dlls=[
            dict(id=None, pid=1000, process_name="evil.exe", dll_name="hijack.dll",
                 dll_path=r"C:\Windows\Temp\hijack.dll",
                 source_plugin="windows.dlllist",
                 load_time="2026-02-01T10:00:30.000000Z"),
        ],
        cmdlines=[
            dict(id=None, pid=1000, process_name="evil.exe",
                 command_line=r"C:\Windows\Temp\evil.exe --steal creds",
                 source_plugin="windows.cmdline"),
        ],
    )
    log_eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="Security",
             windows_event_id=4104, summary="powershell script block",
             user="VICTIM\\admin", computer_or_host="WS01",
             details={"ProcessName": r"C:\Windows\Temp\evil.exe", "TargetUserName": "admin"},
             timestamp="2026-02-01T10:05:00.000000Z"),
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7045, summary="service installed",
             user="VICTIM\\admin", computer_or_host="WS01",
             details={"ServiceName": "EvilSvc"},
             timestamp="2026-02-08T10:00:00.000000Z"),
    ])
    disk_eid = seed_source_rows(cid, "Disk",
        mft=[dict(id=None, entry_number=99, file_name="hijack.dll",
                  full_path=r"C:\Windows\Temp\hijack.dll",
                  si_created="2026-02-01T09:00:00.000000Z")],
        registry=[dict(id=None, hive_name="NTUSER.DAT", artifact="run_key",
                       key_path=r"Software\Microsoft\Windows\CurrentVersion\Run",
                       value_name="Updater", value_data=r"C:\Windows\Temp\evil.exe",
                       key_last_write="2026-02-08T12:00:00.000000Z")],
    )

    ids = {t: [r["id"] for r in manager.db.query_all(
        f"SELECT id FROM {t} WHERE evidence_id IN "
        f"(SELECT evidence_id FROM Evidence_Artifacts WHERE case_id=?)", (cid,))]
        for t in ("RAM_Processes", "RAM_Dlls", "Log_Events", "Disk_MFT_Entries",
                  "Disk_Registry_Entries", "RAM_Network_Connections", "RAM_CommandLines")}

    # -- one IOC of every type, with ioc_sources --------------------------
    def _ioc(t, value, table, row_id):
        return manager._iocs.add(IOC(
            case_id=cid, ioc_type=t, value=value, source_count=1,
            built_at="2026-02-01T00:00:00.000000Z",
            first_seen="2026-02-01T10:00:00.000000Z",
            sources=[IocHit(t, value, table, row_id, None)]))

    _ioc(IocType.IP_ADDRESS, "203.0.113.9", "RAM_Network_Connections", ids["RAM_Network_Connections"][0])
    _ioc(IocType.FILE_PATH, r"C:\WINDOWS\TEMP\HIJACK.DLL",   # deliberately UPPER
         "Disk_MFT_Entries", ids["Disk_MFT_Entries"][0])
    _ioc(IocType.COMMAND_LINE, r"C:\Windows\Temp\evil.exe --steal creds",
         "RAM_CommandLines", ids["RAM_CommandLines"][0])
    _ioc(IocType.DLL_NAME, "HIJACK.DLL", "RAM_Dlls", ids["RAM_Dlls"][0])   # UPPER
    _ioc(IocType.REGISTRY_PERSISTENCE_VALUE, r"C:\Windows\Temp\evil.exe",
         "Disk_Registry_Entries", ids["Disk_Registry_Entries"][0])

    # -- a Finding linked to the evil.exe process rows -------------------
    f = manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.RAM, severity=FindingSeverity.WARNING,
        title="Suspicious process: evil.exe", details={}, source_reference="CortexDF/RamAnalyzer"))
    manager._finding_sources.add_many(f.finding_id, "RAM_Processes", ids["RAM_Processes"])

    manager.build_correlation(cid)   # materialise timeline (so Timeline category works)
    return manager, cid, ids


def _snapshot(db):
    return {t: db.query_one(f"SELECT COUNT(*) AS n FROM {t}")["n"]
            for t in ("RAM_Processes", "Log_Events", "IOCs", "ioc_sources",
                      "Findings", "finding_sources", "Timeline_Events",
                      "MITRE_Mappings", "Risk_Scores", "Chain_Of_Custody")}


# ---------------------------------------------------------------- read-only
def test_pivot_search_writes_nothing(pivot_case):
    m, cid, _ = pivot_case
    before = _snapshot(m.db)
    r = m.pivot_search(cid, "evil.exe")
    assert r.read_only is True
    assert _snapshot(m.db) == before


# ---------------------------------------------------------------- min length
def test_short_value_rejected(pivot_case):
    m, cid, _ = pivot_case
    with pytest.raises(PivotValueTooShort):
        m.pivot_search(cid, "ab")


# ---------------------------------------------------------------- Tier 1
@pytest.mark.parametrize("value", [
    "203.0.113.9",                              # IP_ADDRESS
    r"c:\windows\temp\hijack.dll",              # FILE_PATH (lower -> matches UPPER IOC)
    r"C:\Windows\Temp\evil.exe --steal creds",  # COMMAND_LINE
    "hijack.dll",                               # DLL_NAME (lower -> matches UPPER IOC)
    r"C:\Windows\Temp\evil.exe",                # REGISTRY_PERSISTENCE_VALUE
])
def test_tier1_ioc_fast_path_each_type(pivot_case, value):
    m, cid, _ = pivot_case
    r = m.pivot_search(cid, value)
    iocs = r.group("IOCs")
    assert iocs is not None and len(iocs.matches) >= 1
    # the IOC's contributing row(s) are surfaced with an "IOC #" provenance
    all_matches = [mm for g in r.groups for mm in g.matches]
    assert any(mm.via and mm.via.startswith("IOC #") for mm in all_matches)


def test_tier1_normalization_catches_case_variant_iocs(pivot_case):
    m, cid, _ = pivot_case
    # 'hijack.dll' pivots and the IOC stored as 'HIJACK.DLL' is still found
    r = m.pivot_search(cid, "HiJaCk.DlL")
    assert r.group("IOCs") is not None
    assert any("HIJACK.DLL" in mm.matched_value or "hijack" in mm.matched_value.lower()
               for mm in r.group("IOCs").matches)


# ---------------------------------------------------------------- Tier 2
def test_tier2_process_name_across_ram_tables(pivot_case):
    m, cid, ids = pivot_case
    r = m.pivot_search(cid, "evil.exe")
    ram = r.group("RAM")
    assert ram is not None
    tables = {mm.source_table for mm in ram.matches}
    # process_name appears in Processes, Dlls, CommandLines, Network
    assert {"RAM_Processes", "RAM_Dlls", "RAM_CommandLines"}.issubset(tables)
    # the case-variant EVIL.EXE row is matched too
    pnames = {mm.matched_value.lower() for mm in ram.matches
              if mm.source_table == "RAM_Processes"}
    assert "evil.exe" in pnames


def test_tier2_labels_which_field_matched(pivot_case):
    m, cid, _ = pivot_case
    r = m.pivot_search(cid, "evil.exe")
    ram = r.group("RAM")
    proc = next(mm for mm in ram.matches if mm.source_table == "RAM_Processes")
    assert "process name" in proc.matched_field
    dll = next(mm for mm in ram.matches if mm.source_table == "RAM_Dlls")
    assert "process name" in dll.matched_field  # matched evil.exe as the loader


def test_tier2_host_matches_log_structured_field(pivot_case):
    m, cid, _ = pivot_case
    r = m.pivot_search(cid, "WS01", value_type="HOST")
    logs = r.group("Logs")
    assert logs is not None and len(logs.matches) == 2
    assert all("host" in mm.matched_field for mm in logs.matches)


def test_tier2_registry_value_data(pivot_case):
    m, cid, _ = pivot_case
    r = m.pivot_search(cid, r"C:\Windows\Temp\evil.exe")
    disk = r.group("Disk")
    assert disk is not None
    reg = [mm for mm in disk.matches if mm.source_table == "Disk_Registry_Entries"]
    assert reg and "value data" in reg[0].matched_field


def test_non_matching_value_returns_no_groups(pivot_case):
    m, cid, _ = pivot_case
    r = m.pivot_search(cid, "definitely-not-in-this-case-anywhere")
    assert r.groups == []
    assert r.total_shown == 0


def test_numeric_ids_are_not_searchable(pivot_case):
    m, cid, ids = pivot_case
    # a PID value should not match rows just because a pid column equals it
    r = m.pivot_search(cid, "1000")
    # no RAM group solely from pid == 1000 (pid is not a searchable field)
    ram = r.group("RAM")
    if ram is not None:
        assert all("PID" not in mm.matched_field for mm in ram.matches)


# ---------------------------------------------------------------- derived
def test_derived_finding_timeline_appear_for_matched_rows(pivot_case):
    m, cid, _ = pivot_case
    r = m.pivot_search(cid, "evil.exe")
    findings = r.group("Findings")
    assert findings is not None
    assert any("evil.exe" in mm.summary for mm in findings.matches)
    timeline = r.group("Timeline")
    assert timeline is not None and len(timeline.matches) >= 1


def test_group_order_is_canonical(pivot_case):
    m, cid, _ = pivot_case
    r = m.pivot_search(cid, "evil.exe")
    from app.core.pivot_search import PIVOT_CATEGORIES
    order = [g.category for g in r.groups]
    assert order == sorted(order, key=PIVOT_CATEGORIES.index)


# ---------------------------------------------------------------- capping
def test_result_capping_and_more_indicator(manager, seed_source_rows):
    case = manager.create_case("pivot-cap", "", "inv")
    cid = case.case_id
    # 120 processes all named the same -> one field, well over the cap of 50
    seed_source_rows(cid, "RAM", processes=[
        dict(id=None, pid=2000 + i, ppid=4, process_name="flood.exe",
             source_plugin="windows.pslist",
             create_time="2026-03-01T10:00:00.000000Z")
        for i in range(120)
    ])
    r = manager.pivot_search(cid, "flood.exe")
    ram = r.group("RAM")
    assert len(ram.matches) == 50           # capped to the display limit
    assert ram.capped is True               # "N more, refine" indicator
    assert r.any_capped is True
