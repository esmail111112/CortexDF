"""Parser unit tests -- run against recorded real Volatility 3 JSON fixtures.

No `vol` binary or memory image needed.
"""

from __future__ import annotations

import json

import pytest

from app.core.volatility_parser import VolatilityParser


def _load(fixtures_dir, name):
    return json.loads((fixtures_dir / name).read_text())


# -- processes (pslist / psscan share a schema) ------------------------
def test_parse_pslist_real_fixture(fixtures_dir):
    data = _load(fixtures_dir, "pslist.json")
    rows = VolatilityParser.parse("windows.pslist", data, evidence_id=7, run_id=3)

    assert len(rows) == len(data)
    first = rows[0]
    assert first.evidence_id == 7 and first.run_id == 3
    assert first.source_plugin == "windows.pslist"
    assert first.pid == 4
    assert first.ppid == 0
    assert first.process_name == "System"
    # normalised to canonical ...Z form
    assert first.create_time == "2026-08-11T11:03:09.000000Z"
    assert first.exit_time is None
    assert first.offset == 196850167390272
    assert first.wow64 is False


def test_parse_psscan_tags_source_plugin(fixtures_dir):
    data = _load(fixtures_dir, "psscan.json")
    rows = VolatilityParser.parse("windows.psscan", data, evidence_id=1, run_id=1)
    assert rows and all(r.source_plugin == "windows.psscan" for r in rows)


def test_parse_process_edge_cases(fixtures_dir):
    data = _load(fixtures_dir, "pslist_edgecases.json")
    rows = VolatilityParser.parse("windows.pslist", data, evidence_id=1, run_id=1)
    assert len(rows) == 4

    system, epoch, nulls, weird = rows

    assert system.process_name == "System"

    # 1970 sentinel create time -> None; real exit time kept
    assert epoch.create_time is None
    assert epoch.exit_time == "2026-08-11T12:00:00.000000Z"
    assert epoch.offset is None
    assert epoch.ppid is None
    assert epoch.wow64 is True

    # all-null record survives
    assert nulls.pid is None and nulls.process_name is None

    # junk coercions
    assert weird.create_time is None            # "N/A"
    assert weird.exit_time is None              # "-"
    assert weird.offset == 0x1a2b3c             # hex string
    assert weird.pid is None                    # "not-a-number"
    assert weird.ppid == 832                    # numeric string
    assert weird.threads == 5
    assert weird.wow64 is True                  # "True"


# -- network (netscan / netstat share a schema) --------------------
def test_parse_netstat_real_fixture(fixtures_dir):
    data = _load(fixtures_dir, "netstat.json")
    rows = VolatilityParser.parse("windows.netstat", data, evidence_id=2, run_id=9)

    assert len(rows) == len(data)
    r = rows[0]
    assert r.protocol == "TCPv4"
    assert r.local_addr == "0.0.0.0"
    assert r.local_port == 80
    assert r.remote_addr == "0.0.0.0"
    assert r.remote_port == 0
    assert r.state == "LISTENING"
    assert r.process_name == "System"     # from "Owner"
    assert r.pid == 4
    assert r.created_time == "2026-08-11T11:03:31.000000Z"
    assert r.source_plugin == "windows.netstat"


def test_parse_netscan_empty(fixtures_dir):
    data = _load(fixtures_dir, "netscan_empty.json")
    rows = VolatilityParser.parse("windows.netscan", data, evidence_id=1, run_id=1)
    assert rows == []


def test_parse_network_blank_state_becomes_none(fixtures_dir):
    rows = VolatilityParser.parse(
        "windows.netstat",
        [{"Proto": "UDPv4", "LocalAddr": "0.0.0.0", "LocalPort": 5353,
          "ForeignAddr": "*", "ForeignPort": 0, "State": "", "Owner": None,
          "PID": 0, "Created": None, "Offset": 1}],
        evidence_id=1, run_id=1,
    )
    assert rows[0].state is None
    assert rows[0].process_name is None
    assert rows[0].created_time is None


# -- dlllist -------------------------------------------------------
def test_parse_dlllist_real_fixture(fixtures_dir):
    data = _load(fixtures_dir, "dlllist.json")
    rows = VolatilityParser.parse("windows.dlllist", data, evidence_id=5, run_id=2)
    assert len(rows) == len(data)
    r = rows[0]
    assert r.pid == 992
    assert r.process_name == "smss.exe"
    assert r.dll_name == "smss.exe"
    assert r.dll_path == "\\SystemRoot\\System32\\smss.exe"
    assert r.base_address == 140700273541120
    assert r.size == 225280


# -- cmdline -----------------------------------------------------
def test_parse_cmdline_real_fixture(fixtures_dir):
    data = _load(fixtures_dir, "cmdline.json")
    rows = VolatilityParser.parse("windows.cmdline", data, evidence_id=1, run_id=1)
    assert len(rows) == len(data)
    assert rows[0].process_name == "System"
    assert rows[0].command_line is None


def test_parse_cmdline_keeps_error_strings(fixtures_dir):
    data = _load(fixtures_dir, "cmdline_edgecases.json")
    rows = VolatilityParser.parse("windows.cmdline", data, evidence_id=1, run_id=1)
    assert len(rows) == 4
    assert rows[0].command_line.startswith('"C:\\Windows\\system32\\svchost.exe"')
    assert rows[1].command_line is None
    # a Volatility error string is preserved, not dropped
    assert "inaccessible (swapped)" in rows[2].command_line
    assert rows[3].command_line is None and rows[3].pid == 9000


# -- dispatch ---------------------------------------------------
def test_unknown_plugin_raises():
    with pytest.raises(ValueError):
        VolatilityParser.parse("windows.malware", [], evidence_id=1, run_id=1)


def test_non_list_input_yields_no_rows():
    assert VolatilityParser.parse("windows.pslist", {"oops": 1}, evidence_id=1, run_id=1) == []
    assert VolatilityParser.parse("windows.pslist", None, evidence_id=1, run_id=1) == []
