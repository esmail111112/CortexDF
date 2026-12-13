"""evtx_reader: thin dissect.eventlog wrapper -- availability + envelope split."""

from __future__ import annotations

from app.core.evtx_reader import ENVELOPE_KEYS, SYSMON_CHANNEL, evtx_available


def test_evtx_available_returns_bool():
    assert isinstance(evtx_available(), bool)


def test_sysmon_channel_constant():
    assert SYSMON_CHANNEL == "Microsoft-Windows-Sysmon/Operational"


def test_envelope_keys_cover_the_system_fields_we_rely_on():
    required = {
        "Provider_Name", "EventID", "TimeCreated_SystemTime", "EventRecordID",
        "Channel", "Computer", "Security_UserID", "Level",
    }
    assert required.issubset(ENVELOPE_KEYS)
