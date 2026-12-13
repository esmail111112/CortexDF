"""Normalise raw log records into :class:`LogEvent` rows.

Each parser takes an already-obtained iterable of raw records (or lines) --
never a file path directly -- so the same logic runs against real files
(via ``evtx_reader`` / plain file reads) and against synthetic fixtures in
tests. All timestamps go through ``app.core.timeutil.canonical_utc`` -- see
that module's docstring; a new time shape gets a branch there, never here.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
from typing import Iterable, List, Optional

from app.core.evtx_reader import ENVELOPE_KEYS, SYSMON_CHANNEL
from app.core.models import LogEvent
from app.core.timeutil import canonical_utc

__all__ = [
    "WindowsEventsParser",
    "SysmonParser",
    "FirewallLogParser",
    "FirewallLogError",
]

_LEVEL_NAMES = {"1": "Critical", "2": "Error", "3": "Warning", "4": "Information", "5": "Verbose"}


def _split_envelope(record: dict) -> tuple[dict, dict]:
    envelope = {k: v for k, v in record.items() if k in ENVELOPE_KEYS}
    data = {k: v for k, v in record.items() if k not in ENVELOPE_KEYS}
    return envelope, data


def _int_or_none(value) -> Optional[int]:
    if value is None or value == "None" or value == "":
        return None
    try:
        return int(str(value), 0) if str(value).lower().startswith("0x") else int(value)
    except (TypeError, ValueError):
        return None


class WindowsEventsParser:
    """Generic Windows Event Log records (any channel except Sysmon)."""

    SOURCE = "WINDOWS_EVENT"

    def parse(
        self, records: Iterable[dict], *, evidence_id: int, run_id: int, source_file: str
    ) -> List[LogEvent]:
        out: List[LogEvent] = []
        for record in records:
            envelope, data = _split_envelope(record)
            eid = _int_or_none(envelope.get("EventID"))
            provider = envelope.get("Provider_Name")
            channel = envelope.get("Channel")
            summary = self._summary(provider, eid, channel, data)
            out.append(LogEvent(
                evidence_id=evidence_id, run_id=run_id, source=self.SOURCE,
                channel_or_log=channel, provider=provider, windows_event_id=eid,
                record_number=_int_or_none(envelope.get("EventRecordID")),
                level=_LEVEL_NAMES.get(str(envelope.get("Level")), envelope.get("Level")),
                timestamp=canonical_utc(envelope.get("TimeCreated_SystemTime")),
                computer_or_host=envelope.get("Computer"),
                user=_none_str(envelope.get("Security_UserID")),
                summary=summary,
                details={**envelope, **data},
                source_file=source_file,
            ))
        return out

    @staticmethod
    def _summary(provider, eid, channel, data) -> str:
        bits = [p for p in (provider, f"Event {eid}" if eid else None, channel) if p]
        return " — ".join(bits) if bits else "Windows event"


class SysmonParser(WindowsEventsParser):
    """Sysmon operational-channel records: same envelope, richer EventData.

    Sysmon's EventData is already flattened into the record by
    ``dissect.eventlog`` (Image, CommandLine, ParentImage, ProcessId, User,
    Hashes, ...); it lands in ``details`` untouched -- nothing opaque, no
    separate blob field.
    """

    SOURCE = "SYSMON"

    _EVENT_NAMES = {
        1: "Process Create", 2: "File creation time changed", 3: "Network connection",
        4: "Sysmon service state changed", 5: "Process terminated", 6: "Driver loaded",
        7: "Image loaded", 8: "CreateRemoteThread", 9: "RawAccessRead",
        10: "Process accessed", 11: "File created", 12: "Registry object added/deleted",
        13: "Registry value set", 14: "Registry object renamed", 15: "File stream created",
        17: "Pipe created", 18: "Pipe connected", 19: "WMI filter", 20: "WMI consumer",
        21: "WMI binding", 22: "DNS query", 23: "File deleted", 25: "Process tampering",
    }

    @staticmethod
    def _summary(provider, eid, channel, data) -> str:
        label = SysmonParser._EVENT_NAMES.get(eid, f"Event {eid}")
        image = data.get("Image") or data.get("TargetFilename") or data.get("TargetObject")
        return f"Sysmon: {label}" + (f" — {image}" if image else "")


def _none_str(value):
    return None if value in (None, "None", "") else value


# ---------------------------------------------------------------------------
# Windows Firewall log (pfirewall.log, W3C extended format)
# ---------------------------------------------------------------------------
class FirewallLogError(Exception):
    pass


_FIELD_LABELS = {
    "date": "date", "time": "time", "action": "action", "protocol": "protocol",
    "src-ip": "src_ip", "dst-ip": "dst_ip", "src-port": "src_port", "dst-port": "dst_port",
    "size": "size", "tcpflags": "tcp_flags", "tcpsyn": "tcp_syn", "tcpack": "tcp_ack",
    "tcpwin": "tcp_win", "icmptype": "icmp_type", "icmpcode": "icmp_code",
    "info": "info", "path": "path",
}


class FirewallLogParser:
    """Windows Firewall's W3C extended log format (`pfirewall.log`).

    Only this concrete format is supported -- pfSense / generic syslog
    firewall exports are out of scope. ``#Time Format:`` may be ``Local`` or
    ``UTC``; ``Local`` is genuinely ambiguous (which machine's local time?) so
    it is passed to ``canonical_utc(naive_tz=...)`` with the host's current
    UTC offset and flagged, rather than silently assumed to be UTC.
    """

    SOURCE = "NETWORK"

    def parse(
        self, lines: Iterable[str], *, evidence_id: int, run_id: int, source_file: str
    ) -> List[LogEvent]:
        fields: List[str] = []
        naive_tz = timezone.utc
        time_format = "UTC"
        out: List[LogEvent] = []
        line_no = 0

        for raw_line in lines:
            line_no += 1
            line = raw_line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("#"):
                if line.startswith("#Fields:"):
                    fields = line[len("#Fields:"):].strip().split()
                elif line.startswith("#Time Format:"):
                    time_format = line.split(":", 1)[1].strip()
                    if time_format.lower() == "local":
                        naive_tz = _local_offset()
                continue
            if not fields:
                raise FirewallLogError("log has data before a #Fields: header")

            values = line.split()
            row = dict(zip(fields, values))
            data = {_FIELD_LABELS.get(k, k): v for k, v in row.items() if v != "-"}

            ts = None
            if row.get("date") and row.get("time"):
                ts = canonical_utc(f"{row['date']} {row['time']}", naive_tz=naive_tz)
            action = row.get("action", "")
            proto = row.get("protocol", "")
            src = row.get("src-ip", "")
            dst = row.get("dst-ip", "")
            dport = row.get("dst-port", "")
            summary = f"{action} {proto} {src} -> {dst}:{dport}".strip()

            data["time_format_header"] = time_format
            out.append(LogEvent(
                evidence_id=evidence_id, run_id=run_id, source=self.SOURCE,
                channel_or_log="pfirewall", record_number=line_no,
                timestamp=ts, summary=summary or "firewall event",
                details=data, source_file=source_file,
            ))
        return out


def _local_offset() -> timezone:
    import time as _time

    offset_seconds = -(_time.altzone if _time.daylight and _time.localtime().tm_isdst else _time.timezone)
    from datetime import timedelta

    return timezone(timedelta(seconds=offset_seconds))
