"""Unit tests: per-rule IOC extraction + dedup / source_count aggregation."""

from __future__ import annotations

from app.core.ioc_extraction import (
    IocType,
    aggregate,
    extract_command_lines,
    extract_dll_names,
    extract_file_paths_from_dlls,
    extract_file_paths_from_mft,
    extract_ips_from_logs,
    extract_ips_from_network,
    extract_registry_persistence,
    is_meaningful_ip,
)
from app.core.models import (
    DiskMftEntry,
    DiskRegistryEntry,
    LogEvent,
    RamCommandLine,
    RamDll,
    RamNetworkConnection,
)

CASE = "CASE-2026-0001"
BUILT = "2026-09-02T00:00:00.000000Z"


def _net(**kw):
    kw.setdefault("evidence_id", 1); kw.setdefault("run_id", 1)
    kw.setdefault("source_plugin", "windows.netstat")
    return RamNetworkConnection(**kw)


def _dll(**kw):
    kw.setdefault("evidence_id", 1); kw.setdefault("run_id", 1)
    kw.setdefault("source_plugin", "windows.dlllist")
    return RamDll(**kw)


# ---------------------------------------------------------------- IP addresses
def test_is_meaningful_ip():
    assert is_meaningful_ip("93.184.216.34")
    assert is_meaningful_ip("192.168.1.1")
    assert is_meaningful_ip("fe80::1")  # link-local still an address
    assert not is_meaningful_ip("0.0.0.0")
    assert not is_meaningful_ip("::")
    assert not is_meaningful_ip("*")
    assert not is_meaningful_ip("")
    assert not is_meaningful_ip(None)
    assert not is_meaningful_ip("not.an.ip")


def test_extract_ips_from_network_both_endpoints():
    rows = [_net(id=1, local_addr="10.0.0.5", remote_addr="93.184.216.34",
                 created_time="2026-08-24T09:30:00.000000Z"),
            _net(id=2, local_addr="0.0.0.0", remote_addr="0.0.0.0", created_time=None)]
    hits = extract_ips_from_network(rows)
    values = sorted(h.value for h in hits)
    assert values == ["10.0.0.5", "93.184.216.34"]
    assert all(h.source_table == "RAM_Network_Connections" for h in hits)
    assert hits[0].seen_at == "2026-08-24T09:30:00.000000Z"


def test_extract_ips_from_logs_network_rows_only():
    rows = [
        LogEvent(evidence_id=5, run_id=1, source="NETWORK", id=1,
                 summary="ALLOW TCP 10.1.1.1 -> 203.0.113.5:443",
                 details={"src_ip": "10.1.1.1", "dst_ip": "203.0.113.5"},
                 timestamp="2026-08-24T09:31:00.000000Z"),
        LogEvent(evidence_id=5, run_id=1, source="WINDOWS_EVENT", id=2,
                 summary="something with 8.8.8.8 in it", details={}, timestamp=None),
    ]
    hits = extract_ips_from_logs(rows)
    assert sorted(h.value for h in hits) == ["10.1.1.1", "203.0.113.5"]  # WINDOWS_EVENT ignored


# ---------------------------------------------------------------- file paths
def test_extract_file_paths_from_dlls_all_paths():
    rows = [_dll(id=1, dll_path=r"C:\WINDOWS\SYSTEM32\ntdll.dll",
                 load_time="2026-08-24T09:27:54.000000Z"),
            _dll(id=2, dll_path=None)]
    hits = extract_file_paths_from_dlls(rows)
    assert [h.value for h in hits] == [r"C:\WINDOWS\SYSTEM32\ntdll.dll"]


def test_extract_file_paths_from_mft_executable_extensions_only():
    rows = [
        DiskMftEntry(evidence_id=3, run_id=1, id=1, full_path=r"C:\x\evil.exe",
                     si_created="2026-05-01T00:00:00.000000Z"),
        DiskMftEntry(evidence_id=3, run_id=1, id=2, full_path=r"C:\x\script.ps1",
                     si_created="2026-05-01T00:00:00.000000Z"),
        DiskMftEntry(evidence_id=3, run_id=1, id=3, full_path=r"C:\x\notes.txt",
                     si_created="2026-05-01T00:00:00.000000Z"),
        DiskMftEntry(evidence_id=3, run_id=1, id=4, full_path=r"C:\x\Docs",
                     is_directory=True, si_created="2026-05-01T00:00:00.000000Z"),
    ]
    hits = extract_file_paths_from_mft(rows)
    assert sorted(h.value for h in hits) == [r"C:\x\evil.exe", r"C:\x\script.ps1"]


# ---------------------------------------------------------------- others
def test_extract_dll_names():
    hits = extract_dll_names([_dll(id=1, dll_name="ntdll.dll"), _dll(id=2, dll_name="")])
    assert [h.value for h in hits] == ["ntdll.dll"]


def test_extract_command_lines_have_no_timestamp():
    rows = [RamCommandLine(evidence_id=1, run_id=1, source_plugin="windows.cmdline",
                           id=1, pid=5, command_line=r"powershell -enc AAAA"),
            RamCommandLine(evidence_id=1, run_id=1, source_plugin="windows.cmdline",
                           id=2, pid=6, command_line=None)]
    hits = extract_command_lines(rows)
    assert len(hits) == 1
    assert hits[0].ioc_type == IocType.COMMAND_LINE
    assert hits[0].seen_at is None


def test_extract_registry_persistence_run_keys_only():
    rows = [
        DiskRegistryEntry(evidence_id=3, run_id=1, id=1, artifact="run_key",
                          key_path=r"Microsoft\Windows\CurrentVersion\Run",
                          value_name="Updater", value_data=r"C:\evil.exe",
                          key_last_write="2026-05-01T00:00:00.000000Z"),
        DiskRegistryEntry(evidence_id=3, run_id=1, id=2, artifact="recentdocs",
                          key_path=r"...\RecentDocs", value_name="a", value_data="b.doc"),
    ]
    hits = extract_registry_persistence(rows)
    assert [h.value for h in hits] == [r"C:\evil.exe"]


# ---------------------------------------------------------------- aggregation
def test_aggregate_dedupes_and_counts_sources():
    hits = (
        extract_ips_from_network([
            _net(id=1, local_addr="10.0.0.5", remote_addr="1.2.3.4",
                 created_time="2026-01-01T00:00:00.000000Z"),
            _net(id=2, local_addr="10.0.0.5", remote_addr="1.2.3.4",
                 created_time="2026-01-03T00:00:00.000000Z"),
        ])
    )
    iocs = aggregate(CASE, hits, built_at=BUILT)
    by_val = {i.value: i for i in iocs}
    assert by_val["1.2.3.4"].source_count == 2
    assert by_val["1.2.3.4"].first_seen == "2026-01-01T00:00:00.000000Z"
    assert by_val["1.2.3.4"].last_seen == "2026-01-03T00:00:00.000000Z"
    assert by_val["10.0.0.5"].source_count == 2
    # single-source -> not multi-source
    assert not by_val["1.2.3.4"].is_multi_source


def test_aggregate_flags_multi_source():
    hits = [
        *extract_ips_from_network([_net(id=1, local_addr="9.9.9.9", remote_addr="0.0.0.0",
                                        created_time="2026-01-01T00:00:00.000000Z")]),
        *extract_ips_from_logs([LogEvent(
            evidence_id=5, run_id=1, source="NETWORK", id=2,
            summary="x", details={"dst_ip": "9.9.9.9"},
            timestamp="2026-01-02T00:00:00.000000Z")]),
    ]
    iocs = aggregate(CASE, hits, built_at=BUILT)
    ioc = [i for i in iocs if i.value == "9.9.9.9"][0]
    assert ioc.is_multi_source
    assert ioc.source_tables == {"RAM_Network_Connections", "Log_Events"}
    assert ioc.source_count == 2
