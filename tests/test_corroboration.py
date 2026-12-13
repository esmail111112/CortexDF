"""Attack-chain corroborating-evidence search -- rule parsers + the searcher.

Exact-match, time-windowed, deterministic. Tests the Step-0 rule decisions:
T1059.001 / T1543.003 / T1547.001 get rules, T1053.005 is conditional,
T1562.001 / T1110 get none.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.core.corroboration import (
    CORROBORATION_SEARCH_WINDOW,
    RULES,
    CorroborationSearcher,
    extract_image_basename,
    extract_task_command,
    technique_has_rule,
)
from app.core.analysis import AnalysisRun, AnalyzerType
from app.core.models import (
    AcquisitionInput, DiskMftEntry, DiskPrefetchEntry, LogEvent, RamCommandLine,
    RamProcess,
)

T = "2026-05-01T12:00:00.000000Z"
T_IN = "2026-05-01T12:07:00.000000Z"       # +7 min  -> inside ±10
T_EDGE = "2026-05-01T12:10:00.000000Z"     # +10 min -> exactly the window edge
T_OUT = "2026-05-01T12:10:00.000001Z"      # +10 min +1us -> just outside
T_FAR = "2026-05-01T13:30:00.000000Z"      # way outside


# ---------------------------------------------------------------- Step 0
def test_which_techniques_have_a_rule():
    assert technique_has_rule("T1059.001")
    assert technique_has_rule("T1543.003")
    assert technique_has_rule("T1547.001")
    assert technique_has_rule("T1053.005")
    # honest "no rule" -- no identifying artifact
    assert not technique_has_rule("T1562.001")
    assert not technique_has_rule("T1110")


def test_window_constant_is_named_and_reasonable():
    assert CORROBORATION_SEARCH_WINDOW == timedelta(minutes=10)


# ---------------------------------------------------------------- parsers
@pytest.mark.parametrize("raw,expected", [
    (r'"C:\Program Files (x86)\BraveSoftware\Update\BraveUpdate.exe" /svc', "braveupdate.exe"),
    (r"\SystemRoot\System32\drivers\wintun.sys", "wintun.sys"),
    (r"system32\drivers\wd\KslD.sys", "ksld.sys"),
    (r'\??\C:\Program Files\Proton\VPN\ProtonVPN.CalloutDriver.sys"', "protonvpn.calloutdriver.sys"),
    (r'"C:\a\b\updater.exe" --system --windows-service --service=update', "updater.exe"),
    ("C:\\WINDOWS\\SysWOW64\\vmnat.exe", "vmnat.exe"),
    (None, None),
    ("", None),
])
def test_extract_image_basename(raw, expected):
    assert extract_image_basename(raw) == expected


def test_extract_task_command():
    xml = ('<Task><Actions><Exec><Command>C:\\Windows\\Temp\\run.exe</Command>'
           '<Arguments>-x</Arguments></Exec></Actions></Task>')
    assert extract_task_command(xml) == r"C:\Windows\Temp\run.exe"
    assert extract_task_command('<Task><Triggers/></Task>') is None   # EID 106 shape
    assert extract_task_command(None) is None


# ---------------------------------------------------------------- searcher
@pytest.fixture()
def searcher_case(manager):
    """A case with Logs + RAM + Disk evidence and one analysis run each."""
    case = manager.create_case("corrob", "", "inv")
    cid = case.case_id
    ev = {}
    for kind, atype in (("Logs", AnalyzerType.LOG), ("RAM", AnalyzerType.RAM),
                        ("Disk", AnalyzerType.DISK)):
        import io
        p = manager.data_root.parent / f"src_{kind}.bin"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(kind.encode() * 40)
        e = manager.import_evidence(cid, p, kind, AcquisitionInput())
        r = manager._runs.start(AnalysisRun(
            case_id=cid, evidence_id=e.evidence_id, analyzer_type=atype,
            tool_name="t", started_at="2026-01-01T00:00:00.000000Z"))
        ev[kind] = (e.evidence_id, r.run_id)
    return manager, cid, ev


def _trigger_row(table, row_id, ts, details=None, **cols):
    row = {"_table": table, "_row_id": row_id, "_timestamp": ts,
           "_details": details or {}}
    row.update(cols)
    return row


def _search(manager, cid, technique, trigger_rows):
    return CorroborationSearcher(manager.db).search(cid, technique, trigger_rows)


# -- T1059.001 PowerShell -------------------------------------------------
def test_powershell_finds_in_window_excludes_outside_and_nonmatch(searcher_case):
    m, cid, ev = searcher_case
    ram_e, ram_r = ev["RAM"]
    disk_e, disk_r = ev["Disk"]
    with m.db.transaction():
        m._ram.add_processes([
            RamProcess(evidence_id=ram_e, run_id=ram_r, pid=1, ppid=0,
                       process_name="powershell.exe", source_plugin="windows.pslist",
                       create_time=T_IN),                       # IN -> found
            RamProcess(evidence_id=ram_e, run_id=ram_r, pid=2, ppid=0,
                       process_name="powershell.exe", source_plugin="windows.pslist",
                       create_time=T_FAR),                      # OUT -> excluded
            RamProcess(evidence_id=ram_e, run_id=ram_r, pid=3, ppid=0,
                       process_name="notepad.exe", source_plugin="windows.pslist",
                       create_time=T_IN),                       # non-match -> excluded
        ])
        m._disk.add_prefetch_entries([DiskPrefetchEntry(
            evidence_id=disk_e, run_id=disk_r, source_file="POWERSHELL.EXE-A.pf",
            executable_name="POWERSHELL.EXE", run_count=2, last_run_time=T_IN)])

    trig = [_trigger_row("Log_Events", 999, T,
                         details={"Image": r"C:\Windows\System32\powershell.exe"})]
    hits = _search(m, cid, "T1059.001", trig)
    tables = {h.source_table for h in hits}
    assert tables == {"RAM_Processes", "Disk_Prefetch_Entries"}
    assert all(h.timestamp == T_IN for h in hits)
    # the far-away powershell and the notepad row are not in the results
    assert all(h.source_row_id != 2 for h in hits if h.source_table == "RAM_Processes")


def test_window_boundary_is_inclusive_at_the_edge(searcher_case):
    m, cid, ev = searcher_case
    ram_e, ram_r = ev["RAM"]
    with m.db.transaction():
        m._ram.add_processes([
            RamProcess(evidence_id=ram_e, run_id=ram_r, pid=10, ppid=0,
                       process_name="powershell.exe", source_plugin="windows.pslist",
                       create_time=T_EDGE),                     # exactly +10:00
            RamProcess(evidence_id=ram_e, run_id=ram_r, pid=11, ppid=0,
                       process_name="powershell.exe", source_plugin="windows.pslist",
                       create_time=T_OUT),                      # +10:00.000001
        ])
    trig = [_trigger_row("Log_Events", 1, T)]
    hits = _search(m, cid, "T1059.001", trig)
    ram_hits = {h.source_row_id for h in hits if h.source_table == "RAM_Processes"}
    got_pids = {m.db.query_one("SELECT pid FROM RAM_Processes WHERE id=?", (rid,))["pid"]
                for rid in ram_hits}
    assert 10 in got_pids            # the edge row is included
    assert 11 not in got_pids        # one microsecond past is excluded


# -- T1543.003 Service creation ----------------------------------------
def test_service_creation_matches_image_basename_in_window(searcher_case):
    m, cid, ev = searcher_case
    ram_e, ram_r = ev["RAM"]
    disk_e, disk_r = ev["Disk"]
    with m.db.transaction():
        m._ram.add_processes([RamProcess(
            evidence_id=ram_e, run_id=ram_r, pid=50, ppid=0, process_name="EvilSvc.exe",
            source_plugin="windows.pslist", create_time=T_IN)])
        m._disk.add_mft_entries([DiskMftEntry(
            evidence_id=disk_e, run_id=disk_r, entry_number=5, file_name="evilsvc.exe",
            full_path=r"C:\Windows\evilsvc.exe", si_created=T_IN)])

    trig = [_trigger_row("Log_Events", 7, T, details={
        "ServiceName": "EvilSvc",
        "ImagePath": r'"C:\Windows\evilsvc.exe" -k netsvcs'})]
    hits = _search(m, cid, "T1543.003", trig)
    assert {h.source_table for h in hits} == {"RAM_Processes", "Disk_MFT_Entries"}
    assert all(h.search_key == "evilsvc.exe" for h in hits)


# -- T1547.001 Registry persistence -----------------------------------
def test_registry_persistence_matches_target_path(searcher_case):
    m, cid, ev = searcher_case
    ram_e, ram_r = ev["RAM"]
    with m.db.transaction():
        m._ram.add_cmdlines([RamCommandLine(
            evidence_id=ram_e, run_id=ram_r, pid=77, process_name="run.exe",
            command_line=r'"C:\ProgramData\evil\run.exe" --hidden',
            source_plugin="windows.cmdline")])
        m._ram.add_processes([RamProcess(
            evidence_id=ram_e, run_id=ram_r, pid=77, ppid=1, process_name="run.exe",
            source_plugin="windows.pslist", create_time=T_IN)])

    # trigger row here is the Disk_Registry_Entries row (ioc_sources), value_data
    # is the Run-key target
    trig = [_trigger_row("Disk_Registry_Entries", 3, T,
                         value_data=r"C:\ProgramData\evil\run.exe",
                         _ioc_value=r"C:\ProgramData\evil\run.exe")]
    hits = _search(m, cid, "T1547.001", trig)
    tables = {h.source_table for h in hits}
    assert "RAM_Processes" in tables       # process_name == run.exe
    assert "RAM_CommandLines" in tables     # command-line token == the full path


# -- no rule -> nothing, never an error -------------------------------
@pytest.mark.parametrize("technique", ["T1562.001", "T1110"])
def test_techniques_without_a_rule_return_empty(searcher_case, technique):
    m, cid, ev = searcher_case
    ram_e, ram_r = ev["RAM"]
    with m.db.transaction():
        m._ram.add_processes([RamProcess(
            evidence_id=ram_e, run_id=ram_r, pid=1, ppid=0, process_name="anything.exe",
            source_plugin="windows.pslist", create_time=T_IN)])
    trig = [_trigger_row("Log_Events", 1, T, details={"whatever": "x"})]
    assert _search(m, cid, technique, trig) == []


def test_trigger_row_itself_is_never_returned_as_corroborating(searcher_case):
    m, cid, ev = searcher_case
    ram_e, ram_r = ev["RAM"]
    with m.db.transaction():
        m._ram.add_processes([RamProcess(
            evidence_id=ram_e, run_id=ram_r, pid=1, ppid=0, process_name="powershell.exe",
            source_plugin="windows.pslist", create_time=T)])
    ram_id = m.db.query_one("SELECT id FROM RAM_Processes LIMIT 1")["id"]
    # the trigger IS that RAM row
    trig = [_trigger_row("RAM_Processes", ram_id, T, process_name="powershell.exe")]
    hits = _search(m, cid, "T1059.001", trig)
    assert all(h.key() != ("RAM_Processes", ram_id) for h in hits)
