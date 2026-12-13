"""Unit tests: one TimelineProjector per source table.

Fixture rows are hand-built model objects in the exact shapes the Stage 3-5
repositories return (confirmed against the real data/cortexdf.db in the Step 0
audit).
"""

from __future__ import annotations

from app.core.models import (
    DiskMftEntry,
    DiskPrefetchEntry,
    DiskRegistryEntry,
    LogEvent,
    RamCommandLine,
    RamDll,
    RamNetworkConnection,
    RamProcess,
)
from app.core.timeline import (
    TimelineEventType,
    project_disk_prefetch,
    project_disk_registry,
    project_log_events,
    project_mft,
    project_ram_network,
    project_ram_processes,
)

CASE = "CASE-2026-0001"


def _proc(**kw):
    kw.setdefault("evidence_id", 1)
    kw.setdefault("run_id", 1)
    kw.setdefault("source_plugin", "windows.pslist")
    return RamProcess(**kw)


# ---------------------------------------------------------------- RAM processes
def test_ram_processes_created_and_exited():
    rows = [
        _proc(id=10, pid=4, ppid=0, process_name="System",
              create_time="2026-08-24T09:27:36.000000Z", exit_time=None),
        _proc(id=11, pid=2416, ppid=888, process_name="csrss.exe",
              create_time="2026-08-24T09:27:54.000000Z",
              exit_time="2026-08-24T12:48:49.000000Z"),
    ]
    events = project_ram_processes(rows, case_id=CASE)
    kinds = [(e.event_type, e.source_row_id) for e in events]
    assert (TimelineEventType.PROCESS_CREATED, 10) in kinds
    assert (TimelineEventType.PROCESS_CREATED, 11) in kinds
    assert (TimelineEventType.PROCESS_EXITED, 11) in kinds
    assert (TimelineEventType.PROCESS_EXITED, 10) not in kinds  # no exit_time
    assert all(e.source_table == "RAM_Processes" for e in events)
    assert all(e.timestamp.endswith("Z") for e in events)


def test_ram_processes_merges_command_line_into_created_details():
    rows = [_proc(id=1, pid=992, process_name="smss.exe",
                  create_time="2026-08-24T09:27:36.000000Z")]
    events = project_ram_processes(
        rows, case_id=CASE, cmdline_by_pid={992: r"\SystemRoot\System32\smss.exe"}
    )
    created = [e for e in events if e.event_type == TimelineEventType.PROCESS_CREATED][0]
    assert created.details["command_line"] == r"\SystemRoot\System32\smss.exe"
    assert "smss.exe" in created.summary
    # no separate command-line row
    assert len(events) == 1


def test_ram_processes_psscan_rows_are_not_merged_with_pslist():
    rows = [
        _proc(id=1, pid=666, process_name="hidden.exe", source_plugin="windows.pslist",
              create_time="2026-08-24T10:00:00.000000Z"),
        _proc(id=2, pid=666, process_name="hidden.exe", source_plugin="windows.psscan",
              create_time="2026-08-24T10:00:00.000000Z"),
    ]
    events = project_ram_processes(rows, case_id=CASE)
    assert {e.source_row_id for e in events} == {1, 2}  # both kept, distinct links


def test_ram_processes_drops_unparseable_timestamp():
    rows = [_proc(id=1, pid=1, process_name="x", create_time="1601-01-01T00:00:00.000000Z")]
    assert project_ram_processes(rows, case_id=CASE) == []


# ---------------------------------------------------------------- RAM network
def test_ram_network_one_event_per_row_with_time():
    rows = [
        RamNetworkConnection(evidence_id=1, run_id=1, source_plugin="windows.netstat",
                             id=5, protocol="TCPv4", local_addr="10.0.0.5", local_port=443,
                             remote_addr="93.184.216.34", remote_port=51000, state="ESTABLISHED",
                             created_time="2026-08-24T09:30:00.000000Z"),
        RamNetworkConnection(evidence_id=1, run_id=1, source_plugin="windows.netstat",
                             id=6, protocol="TCPv4", local_addr="0.0.0.0", local_port=135,
                             remote_addr="0.0.0.0", remote_port=0, state="LISTENING",
                             created_time=None),
    ]
    events = project_ram_network(rows, case_id=CASE)
    assert len(events) == 1
    assert events[0].event_type == TimelineEventType.NETWORK_CONNECTION
    assert events[0].source_row_id == 5
    assert "93.184.216.34" in events[0].summary


# ---------------------------------------------------------------- Prefetch
def test_prefetch_one_event_per_run_time():
    rows = [DiskPrefetchEntry(
        evidence_id=3, run_id=1, id=1, executable_name="EVIL.EXE", run_count=3,
        last_run_times=["2026-06-20T14:05:00.000000Z", "2026-06-19T09:00:00.000000Z"],
        last_run_time="2026-06-20T14:05:00.000000Z", source_file="EVIL.EXE-1111.pf",
    )]
    events = project_disk_prefetch(rows, case_id=CASE)
    assert len(events) == 2
    assert all(e.event_type == TimelineEventType.PROGRAM_EXECUTED for e in events)
    assert all(e.source_row_id == 1 for e in events)
    assert sorted(e.timestamp for e in events)[0] == "2026-06-19T09:00:00.000000Z"


def test_prefetch_falls_back_to_last_run_time_when_array_empty():
    rows = [DiskPrefetchEntry(evidence_id=3, run_id=1, id=2, executable_name="CMD.EXE",
                              last_run_times=[], last_run_time="2026-06-25T08:00:00.000000Z")]
    events = project_disk_prefetch(rows, case_id=CASE)
    assert len(events) == 1


# ---------------------------------------------------------------- Registry
def test_registry_modified_event():
    rows = [DiskRegistryEntry(
        evidence_id=3, run_id=1, id=7, hive_name="SOFTWARE", artifact="run_key",
        key_path=r"Microsoft\Windows\CurrentVersion\Run", value_name="Updater",
        value_data=r"C:\Users\user\evil.exe",
        key_last_write="2026-06-01T12:00:00.000000Z",
    )]
    events = project_disk_registry(rows, case_id=CASE)
    assert len(events) == 1
    assert events[0].event_type == TimelineEventType.REGISTRY_KEY_MODIFIED
    assert "evil.exe" in events[0].summary


# ---------------------------------------------------------------- Log events
def test_log_events_one_to_one():
    rows = [
        LogEvent(evidence_id=5, run_id=1, source="WINDOWS_EVENT", id=100,
                 summary="Failed logon 4625", timestamp="2026-08-24T09:40:00.000000Z",
                 windows_event_id=4625, channel_or_log="Security"),
        LogEvent(evidence_id=5, run_id=1, source="WINDOWS_EVENT", id=101,
                 summary="no timestamp row", timestamp=None),
    ]
    events = project_log_events(rows, case_id=CASE)
    assert len(events) == 1
    assert events[0].event_type == TimelineEventType.LOG_EVENT
    assert events[0].details["windows_event_id"] == 4625


# ---------------------------------------------------------------- MFT (on demand)
def test_mft_projects_up_to_four_events_per_entry():
    rows = [DiskMftEntry(
        evidence_id=3, run_id=1, id=1, entry_number=42, file_name="evil.exe",
        full_path=r"C:\Users\user\evil.exe", is_deleted=True,
        si_created="2026-05-01T00:00:00.000000Z",
        si_modified="2026-05-02T00:00:00.000000Z",
        si_accessed="2026-05-03T00:00:00.000000Z",
        si_entry_changed=None,
    )]
    events = project_mft(rows, case_id=CASE)
    assert {e.event_type for e in events} == {
        TimelineEventType.FILE_CREATED,
        TimelineEventType.FILE_MODIFIED,
        TimelineEventType.FILE_ACCESSED,
    }
    assert all("evil.exe" in e.summary and "(deleted)" in e.summary for e in events)
