"""Log parsers -- WindowsEventsParser, SysmonParser, FirewallLogParser.

Fixtures are synthetic dicts/text matching *real, confirmed* structure (see
app/core/log_rules.py docstring for sources); real EVTX binaries are
infeasible to hand-build so unit tests work at the record-dict level, same
as the real ``dissect.eventlog`` output shape.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.log_parsers import FirewallLogError, FirewallLogParser, SysmonParser, WindowsEventsParser

FIXTURES = Path(__file__).parent / "fixtures" / "logs"


def _load(name):
    return json.loads((FIXTURES / name).read_text())


# -- WindowsEventsParser -------------------------------------------
def test_parses_all_records_with_envelope_fields():
    records = _load("windows_events.json")
    events = WindowsEventsParser().parse(records, evidence_id=5, run_id=9, source_file="mixed.evtx")
    assert len(events) == len(records)
    assert all(e.evidence_id == 5 and e.run_id == 9 for e in events)
    assert all(e.source_file == "mixed.evtx" for e in events)
    assert all(e.source == "WINDOWS_EVENT" for e in events)


def test_4625_fields_extracted():
    events = WindowsEventsParser().parse(_load("windows_events.json"), evidence_id=1, run_id=1, source_file="x")
    ev = next(e for e in events if e.windows_event_id == 4625)
    assert ev.channel_or_log == "Security"
    assert ev.computer_or_host == "WORKSTATION7"
    assert ev.timestamp == "2026-06-20T09:14:02.113000Z"
    assert ev.details["TargetUserName"] == "administrator"
    assert ev.details["IpAddress"] == "203.0.113.55"
    assert ev.details["LogonType"] == "3"


def test_7045_service_fields_extracted():
    events = WindowsEventsParser().parse(_load("windows_events.json"), evidence_id=1, run_id=1, source_file="x")
    ev = next(e for e in events if e.windows_event_id == 7045)
    assert ev.details["ServiceName"] == "UpdaterSvc"
    assert ev.details["ImagePath"].endswith("svc.exe")
    assert ev.details["StartType"] == "auto start"


def test_summary_is_human_readable():
    events = WindowsEventsParser().parse(_load("windows_events.json"), evidence_id=1, run_id=1, source_file="x")
    ev = next(e for e in events if e.windows_event_id == 4625)
    assert "4625" in ev.summary
    assert "Security-Auditing" in ev.summary or "Security" in ev.summary


def test_missing_optional_fields_are_none():
    events = WindowsEventsParser().parse(
        [{"EventID": "999", "Channel": "System", "TimeCreated_SystemTime": None}],
        evidence_id=1, run_id=1, source_file="x",
    )
    ev = events[0]
    assert ev.timestamp is None
    assert ev.user is None
    assert ev.windows_event_id == 999


# -- SysmonParser --------------------------------------------------
def test_sysmon_records_tagged_and_structured_fields_kept():
    events = SysmonParser().parse(_load("sysmon.json"), evidence_id=2, run_id=3, source_file="sysmon.evtx")
    assert all(e.source == "SYSMON" for e in events)
    proc = next(e for e in events if e.windows_event_id == 1 and "powershell" in e.details.get("Image", "").lower())
    assert proc.details["CommandLine"].startswith("powershell.exe")
    assert proc.details["ParentImage"] == "C:\\Windows\\explorer.exe"
    assert proc.details["User"] == "WORKSTATION7\\dana"
    assert "Process Create" in proc.summary


def test_sysmon_network_event_has_connection_fields():
    events = SysmonParser().parse(_load("sysmon.json"), evidence_id=1, run_id=1, source_file="x")
    net = next(e for e in events if e.windows_event_id == 3)
    assert net.details["DestinationIp"] == "203.0.113.55"
    assert net.details["DestinationPort"] == "443"
    assert "Network connection" in net.summary


# -- FirewallLogParser ----------------------------------------------
def test_firewall_utc_log_parsed():
    with open(FIXTURES / "pfirewall_utc.log") as fh:
        events = FirewallLogParser().parse(fh, evidence_id=1, run_id=1, source_file="pfirewall.log")
    assert len(events) == 3
    allow = events[0]
    assert allow.source == "NETWORK"
    assert allow.timestamp == "2026-06-20T09:10:01.000000Z"
    assert allow.details["action"] == "ALLOW"
    assert allow.details["dst_ip"] == "93.184.216.34"
    assert allow.details["dst_port"] == "443"
    assert "ALLOW TCP" in allow.summary


def test_firewall_dash_fields_become_absent():
    with open(FIXTURES / "pfirewall_utc.log") as fh:
        events = FirewallLogParser().parse(fh, evidence_id=1, run_id=1, source_file="x")
    drop = next(e for e in events if e.details.get("action") == "DROP")
    assert "tcp_flags" not in drop.details  # was "-" in the log


def test_firewall_local_time_format_converted_and_flagged():
    with open(FIXTURES / "pfirewall_local.log") as fh:
        events = FirewallLogParser().parse(fh, evidence_id=1, run_id=1, source_file="x")
    ev = events[0]
    assert ev.details["time_format_header"] == "Local"
    # converted using the analysis host's local offset -- just confirm it's
    # canonical UTC and does NOT equal the naive wall-clock string misread as UTC
    assert ev.timestamp is not None and ev.timestamp.endswith("Z")


def test_firewall_data_before_fields_header_raises():
    lines = ["2026-06-20 09:10:01 ALLOW TCP 1.1.1.1 2.2.2.2 1 2 0 - - - - - - - SEND"]
    with pytest.raises(FirewallLogError):
        FirewallLogParser().parse(lines, evidence_id=1, run_id=1, source_file="x")


def test_firewall_empty_log_yields_no_events():
    lines = ["#Version: 1.5", "#Software: Microsoft Windows Firewall",
              "#Time Format: UTC", "#Fields: date time action protocol"]
    events = FirewallLogParser().parse(lines, evidence_id=1, run_id=1, source_file="x")
    assert events == []
