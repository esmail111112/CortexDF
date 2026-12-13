"""Deterministic rule matching -- fires on the right event, not on lookalikes."""

from __future__ import annotations

import json
from pathlib import Path

from app.core.log_parsers import SysmonParser, WindowsEventsParser
from app.core.log_rules import match_rules

FIXTURES = Path(__file__).parent / "fixtures" / "logs"


def _all_events():
    we = WindowsEventsParser().parse(
        json.loads((FIXTURES / "windows_events.json").read_text()),
        evidence_id=1, run_id=1, source_file="mixed.evtx",
    )
    sm = SysmonParser().parse(
        json.loads((FIXTURES / "sysmon.json").read_text()),
        evidence_id=1, run_id=1, source_file="sysmon.evtx",
    )
    for i, e in enumerate(we + sm):
        e.id = i + 1  # simulate DB-assigned ids
    return we + sm


def test_failed_logon_fires_only_on_4625():
    hits = match_rules(_all_events())
    assert [e.windows_event_id for e in hits["failed_logon"]] == [4625]
    # the neighbouring successful logon (4624) must not appear anywhere
    all_hit_ids = {e.windows_event_id for hs in hits.values() for e in hs}
    assert 4624 not in all_hit_ids


def test_service_created_fires_on_7045():
    hits = match_rules(_all_events())
    assert [e.windows_event_id for e in hits["service_created"]] == [7045]


def test_powershell_execution_fires_on_4104_and_sysmon_process_create():
    hits = match_rules(_all_events())
    ids = sorted((e.source, e.windows_event_id) for e in hits["powershell_execution"])
    assert ("WINDOWS_EVENT", 4104) in ids
    assert ("SYSMON", 1) in ids
    assert len(ids) == 2  # the notepad.exe process-create must NOT match


def test_scheduled_task_created_fires_on_4698_and_106():
    hits = match_rules(_all_events())
    ids = {e.windows_event_id for e in hits["scheduled_task_created"]}
    assert ids == {4698, 106}


def test_security_tool_disabled_fires_on_5001_5010_5012_only():
    hits = match_rules(_all_events())
    ids = {e.windows_event_id for e in hits["security_tool_disabled"]}
    assert ids == {5001, 5010, 5012}
    # 1150 (a routine Defender event, not a disable) must not appear
    assert 1150 not in ids


def test_sysmon_notepad_process_create_matches_no_rule():
    events = _all_events()
    notepad = next(e for e in events if e.source == "SYSMON" and "notepad" in str(e.details.get("Image", "")))
    hits = match_rules([notepad])
    assert hits == {}


def test_defender_routine_event_matches_no_rule():
    events = _all_events()
    routine = next(e for e in events if e.windows_event_id == 1150)
    hits = match_rules([routine])
    assert hits == {}


def test_no_events_yields_no_hits():
    assert match_rules([]) == {}
