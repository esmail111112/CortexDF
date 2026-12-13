"""Stage 6 end-to-end: Correlator builds the timeline + IOCs + correlation Finding."""

from __future__ import annotations

import pytest

from app.core.correlator import TOOL_TAG
from app.core.findings import FindingCategory, FindingSeverity
from app.core.timeline import TimelineEventType
from app.db.repositories import TimelineFilters


@pytest.fixture()
def correlated_case(manager, seed_source_rows):
    """A case wired to fire exactly one cross-source correlation:
    IP 203.0.113.9 appears in RAM_Network_Connections AND a NETWORK Log_Events row.
    Everything else is single-source.
    """
    case = manager.create_case("Correlation", "", "inv")
    cid = case.case_id

    seed_source_rows(
        cid, "RAM",
        processes=[
            dict(id=None, pid=1000, ppid=4, process_name="evil.exe",
                 source_plugin="windows.pslist",
                 create_time="2026-08-24T10:00:00.000000Z",
                 exit_time="2026-08-24T10:05:00.000000Z"),
            dict(id=None, pid=1000, ppid=4, process_name="evil.exe",
                 source_plugin="windows.psscan",
                 create_time="2026-08-24T10:00:00.000000Z"),
        ],
        network=[
            dict(id=None, protocol="TCPv4", local_addr="192.168.1.50", local_port=51000,
                 remote_addr="203.0.113.9", remote_port=443, state="ESTABLISHED",
                 source_plugin="windows.netstat",
                 created_time="2026-08-24T10:01:00.000000Z"),
            dict(id=None, protocol="TCPv4", local_addr="0.0.0.0", local_port=445,
                 remote_addr="0.0.0.0", remote_port=0, state="LISTENING",
                 source_plugin="windows.netstat",
                 created_time="2026-08-24T09:00:00.000000Z"),
        ],
        dlls=[dict(id=None, pid=1000, process_name="evil.exe", dll_name="ntdll.dll",
                   dll_path=r"C:\WINDOWS\SYSTEM32\ntdll.dll", source_plugin="windows.dlllist",
                   load_time="2026-08-24T10:00:01.000000Z")],
        cmdlines=[dict(id=None, pid=1000, process_name="evil.exe",
                       command_line=r"C:\x\evil.exe -run", source_plugin="windows.cmdline")],
    )
    seed_source_rows(
        cid, "Logs",
        log_events=[
            dict(id=None, source="NETWORK", channel_or_log="pfirewall",
                 summary="ALLOW TCP 192.168.1.99 -> 203.0.113.9:443",
                 details={"src_ip": "192.168.1.99", "dst_ip": "203.0.113.9"},
                 timestamp="2026-08-24T10:01:05.000000Z"),
            dict(id=None, source="WINDOWS_EVENT", channel_or_log="Security",
                 windows_event_id=4625, summary="Failed logon",
                 timestamp="2026-08-24T09:45:00.000000Z"),
        ],
    )
    return manager, cid


def test_build_creates_timeline_iocs_and_custody(correlated_case):
    m, cid = correlated_case
    assert m.has_correlation(cid) is False

    summ = m.build_correlation(cid)

    assert summ.timeline_event_count == m.timeline_count(cid) > 0
    # 2 PROCESS_CREATED (pslist+psscan) + 1 PROCESS_EXITED + 2 NET (one has no... wait both have time)
    types = m.timeline_filter_values(cid, "event_type")
    assert TimelineEventType.PROCESS_CREATED in types
    assert TimelineEventType.PROCESS_EXITED in types
    assert TimelineEventType.NETWORK_CONNECTION in types
    assert TimelineEventType.LOG_EVENT in types

    assert m.has_correlation(cid) is True
    custody = [e.event_type for e in m.custody_events(cid)]
    assert "NORMALIZATION_STARTED" in custody and "NORMALIZATION_COMPLETED" in custody


def test_timeline_is_chronological_and_paginates(correlated_case):
    m, cid = correlated_case
    m.build_correlation(cid)
    total = m.timeline_count(cid)
    p1 = m.timeline_page(cid, offset=0, limit=3)
    p2 = m.timeline_page(cid, offset=3, limit=3)
    assert len(p1) == 3
    assert [e.timestamp for e in p1] == sorted(e.timestamp for e in p1)
    all_rows = m.timeline_page(cid, offset=0, limit=total)
    assert [e.timestamp for e in all_rows] == sorted(e.timestamp for e in all_rows)
    assert (p1 + p2)[3].timeline_event_id == p2[0].timeline_event_id


def test_timeline_filters(correlated_case):
    m, cid = correlated_case
    m.build_correlation(cid)
    f = TimelineFilters(event_type=TimelineEventType.PROCESS_CREATED)
    assert m.timeline_count(cid, filters=f) == 2  # pslist + psscan rows
    f2 = TimelineFilters(source_table="Log_Events")
    assert m.timeline_count(cid, filters=f2) == 2
    f3 = TimelineFilters(text="203.0.113.9")
    assert m.timeline_count(cid, filters=f3) >= 2  # network conn + firewall log line


def test_cross_source_correlation_finding_fires_once(correlated_case):
    m, cid = correlated_case
    summ = m.build_correlation(cid)

    corr = [f for f in summ.correlation_findings]
    assert len(corr) == 1
    f = corr[0]
    assert f.category == FindingCategory.IOC
    assert f.severity == FindingSeverity.WARNING
    assert "203.0.113.9" in f.title
    assert set(f.details["source_tables"]) == {"RAM_Network_Connections", "Log_Events"}

    # linked via finding_sources to the actual contributing rows
    rows = m.finding_source_rows(f.finding_id)
    tables = {r["source_table"] for r in rows}
    assert tables == {"RAM_Network_Connections", "Log_Events"}
    assert all(r["row"] is not None for r in rows)


def test_no_correlation_finding_for_single_source_iocs(manager, seed_source_rows):
    case = manager.create_case("SingleSource", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "RAM", network=[
        dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
             remote_addr="8.8.8.8", remote_port=53, state="ESTABLISHED",
             source_plugin="windows.netstat", created_time="2026-08-24T10:00:00.000000Z"),
    ])
    summ = manager.build_correlation(cid)
    assert summ.correlation_findings == []
    # the two INFO summary findings still exist
    cats = sorted(f.category for f in summ.findings)
    assert FindingCategory.TIMELINE in cats and FindingCategory.IOC in cats


def test_summary_findings_have_the_counts(correlated_case):
    m, cid = correlated_case
    summ = m.build_correlation(cid)
    titles = " || ".join(f.title for f in summ.findings)
    assert "Normalization: built" in titles and "timeline events" in titles
    assert "IOC extraction: found" in titles


def test_rebuild_is_idempotent_and_supersedes(correlated_case):
    m, cid = correlated_case
    m.build_correlation(cid)
    n1 = m.timeline_count(cid)
    iocs1 = len(m.list_iocs(cid))

    m.build_correlation(cid)
    assert m.timeline_count(cid) == n1
    assert len(m.list_iocs(cid)) == iocs1

    active = [f for f in m.case_findings(cid, include_superseded=False)
              if f.source_reference == TOOL_TAG]
    superseded = [f for f in m.case_findings(cid, include_superseded=True)
                  if f.source_reference == TOOL_TAG and f.is_superseded]
    assert active and superseded  # old build's findings were superseded, not duplicated


def test_archived_evidence_still_contributes(manager, seed_source_rows):
    case = manager.create_case("ArchivedContribs", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "RAM", network=[
        dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
             remote_addr="5.5.5.5", remote_port=443, state="ESTABLISHED",
             source_plugin="windows.netstat", created_time="2026-08-24T10:00:00.000000Z"),
    ], archived=True)
    manager.archive_case(cid)

    summ = manager.build_correlation(cid)
    assert summ.timeline_event_count == 1
    assert any(i.value == "5.5.5.5" for i in manager.list_iocs(cid))


def test_ioc_drilldown_resolves_source_rows(correlated_case):
    m, cid = correlated_case
    m.build_correlation(cid)
    ip = [i for i in m.list_iocs(cid, ioc_type="IP_ADDRESS") if i.value == "203.0.113.9"][0]
    assert ip.source_count == 2
    rows = m.ioc_source_rows(ip.ioc_id)
    assert {r["source_table"] for r in rows} == {"RAM_Network_Connections", "Log_Events"}
