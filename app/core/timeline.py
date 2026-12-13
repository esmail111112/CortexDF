"""Stage 6 -- normalise source rows into one cross-source Timeline.

Each ``TimelineProjector`` turns rows from one source table into
:class:`TimelineEvent` objects: a point in time, a type, one human line, and a
JSON ``details`` reference back to the source row. **Every timestamp goes
through** :func:`app.core.timeutil.canonical_utc` -- projectors never format a
time themselves and never invent one; a row whose time normalises to ``None``
is dropped from the timeline (it may still feed IOC extraction).

Design notes (see the Stage 6 write-up for the reasoning):
  * RAM processes: one event per *row* (pslist and psscan rows are not merged --
    the psscan-only rows are the interesting ones). The matching command line is
    folded into the PROCESS_CREATED ``details``, not a separate row.
  * RAM DLLs: NOT projected (~15k low-signal rows). They feed IOC extraction.
  * Disk MFT: NOT materialised. :func:`project_mft` exists for the on-demand
    paginated view only (``CaseManager.mft_timeline_*``).
  * Disk ext2/3/4 file listing (``Disk_Fs_Entries``): NOT materialised either,
    for the same volume reason -- it is projected by the same on-demand
    filesystem view (see ``TimelineRepository._mft_union_sql``).
  * Network captures: DNS queries, HTTP requests and TLS handshakes ARE
    materialised (one event each -- application-level events, whose count
    tracks what programs did). Connection starts are NOT: their count tracks
    packets, and is set by whoever sends them -- the real Wireshark
    ``nmap_standard_scan`` capture is 2,004 packets that make 2,000
    connections in 34 seconds, and a full-range scan is 65,535. They are
    projected on demand instead (``TimelineRepository.net_connections_*``),
    the same decision as for $MFT.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional

from app.core.timeutil import canonical_utc

__all__ = [
    "TimelineEvent",
    "TimelineEventType",
    "MATERIALISED_SOURCE_TABLES",
    "project_ram_processes",
    "project_ram_network",
    "project_disk_prefetch",
    "project_disk_registry",
    "project_log_events",
    "project_mft",
    "project_net_dns",
    "project_net_http",
    "project_net_tls",
]


class TimelineEventType:
    PROCESS_CREATED = "PROCESS_CREATED"
    PROCESS_EXITED = "PROCESS_EXITED"
    NETWORK_CONNECTION = "NETWORK_CONNECTION"
    FILE_CREATED = "FILE_CREATED"
    FILE_MODIFIED = "FILE_MODIFIED"
    FILE_ACCESSED = "FILE_ACCESSED"
    FILE_RECORD_CHANGED = "FILE_RECORD_CHANGED"
    PROGRAM_EXECUTED = "PROGRAM_EXECUTED"
    REGISTRY_KEY_MODIFIED = "REGISTRY_KEY_MODIFIED"
    LOG_EVENT = "LOG_EVENT"
    DNS_QUERY = "DNS_QUERY"
    HTTP_REQUEST = "HTTP_REQUEST"
    TLS_HANDSHAKE = "TLS_HANDSHAKE"

    ALL = (
        PROCESS_CREATED, PROCESS_EXITED, NETWORK_CONNECTION,
        FILE_CREATED, FILE_MODIFIED, FILE_ACCESSED, FILE_RECORD_CHANGED,
        PROGRAM_EXECUTED, REGISTRY_KEY_MODIFIED, LOG_EVENT,
        DNS_QUERY, HTTP_REQUEST, TLS_HANDSHAKE,
    )


# Source tables that ARE written into Timeline_Events by a build.
MATERIALISED_SOURCE_TABLES = (
    "RAM_Processes",
    "RAM_Network_Connections",
    "Disk_Prefetch_Entries",
    "Disk_Registry_Entries",
    "Log_Events",
    "Net_Dns_Queries",
    "Net_Http_Requests",
    "Net_Tls_Handshakes",
)


def _short(text: Optional[str], limit: int = 160) -> str:
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


@dataclass
class TimelineEvent:
    case_id: str
    evidence_id: Optional[int]
    source_table: str
    source_row_id: Optional[int]
    timestamp: str                       # canonical UTC -- never None on a real event
    event_type: str
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)
    timeline_event_id: Optional[int] = None
    built_at: Optional[str] = None

    def details_json(self) -> str:
        return json.dumps(self.details, sort_keys=True, default=str)

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "TimelineEvent":
        raw = row["details"] if "details" in row.keys() else "{}"
        try:
            details = json.loads(raw or "{}")
        except (TypeError, ValueError):
            details = {}
        return cls(
            timeline_event_id=row["timeline_event_id"],
            case_id=row["case_id"],
            evidence_id=row["evidence_id"],
            source_table=row["source_table"],
            source_row_id=row["source_row_id"],
            timestamp=row["timestamp"],
            event_type=row["event_type"],
            summary=row["summary"],
            details=details if isinstance(details, dict) else {},
            built_at=row["built_at"] if "built_at" in row.keys() else None,
        )


# ---------------------------------------------------------------- projectors
def project_ram_processes(
    processes: Iterable, *, case_id: str, cmdline_by_pid: Optional[Mapping[int, str]] = None
) -> List[TimelineEvent]:
    cmdline_by_pid = cmdline_by_pid or {}
    out: List[TimelineEvent] = []
    for p in processes:
        plugin = (p.source_plugin or "").split(".")[-1]
        cmd = cmdline_by_pid.get(p.pid)
        base_details = {
            "pid": p.pid, "ppid": p.ppid, "process_name": p.process_name,
            "source_plugin": p.source_plugin, "session_id": p.session_id,
            "threads": p.threads, "offset": p.offset,
        }
        if cmd:
            base_details["command_line"] = cmd

        created = canonical_utc(p.create_time)
        if created:
            out.append(TimelineEvent(
                case_id=case_id, evidence_id=p.evidence_id,
                source_table="RAM_Processes", source_row_id=p.id,
                timestamp=created, event_type=TimelineEventType.PROCESS_CREATED,
                summary=_short(
                    f"Process created: {p.process_name or '?'} "
                    f"(PID {p.pid}, PPID {p.ppid}) [{plugin}]"
                    + (f"  ·  {cmd}" if cmd else "")
                ),
                details=dict(base_details),
            ))
        exited = canonical_utc(p.exit_time)
        if exited:
            out.append(TimelineEvent(
                case_id=case_id, evidence_id=p.evidence_id,
                source_table="RAM_Processes", source_row_id=p.id,
                timestamp=exited, event_type=TimelineEventType.PROCESS_EXITED,
                summary=_short(
                    f"Process exited: {p.process_name or '?'} (PID {p.pid}) [{plugin}]"
                ),
                details=dict(base_details),
            ))
    return out


def project_ram_network(connections: Iterable, *, case_id: str) -> List[TimelineEvent]:
    out: List[TimelineEvent] = []
    for c in connections:
        ts = canonical_utc(c.created_time)
        if not ts:
            continue  # no usable time -> timeline skips it (IOC extraction still sees it)
        out.append(TimelineEvent(
            case_id=case_id, evidence_id=c.evidence_id,
            source_table="RAM_Network_Connections", source_row_id=c.id,
            timestamp=ts, event_type=TimelineEventType.NETWORK_CONNECTION,
            summary=_short(
                f"{c.protocol or '?'} {c.local_addr}:{c.local_port} → "
                f"{c.remote_addr}:{c.remote_port} ({c.state or '?'})"
                + (f"  PID {c.pid} {c.process_name}" if c.pid else "")
            ),
            details={
                "protocol": c.protocol, "local_addr": c.local_addr,
                "local_port": c.local_port, "remote_addr": c.remote_addr,
                "remote_port": c.remote_port, "state": c.state,
                "pid": c.pid, "process_name": c.process_name,
                "source_plugin": c.source_plugin,
            },
        ))
    return out


def project_disk_prefetch(entries: Iterable, *, case_id: str) -> List[TimelineEvent]:
    out: List[TimelineEvent] = []
    for e in entries:
        times = list(e.last_run_times or [])
        if not times and e.last_run_time:
            times = [e.last_run_time]
        for idx, raw_ts in enumerate(times):
            ts = canonical_utc(raw_ts)
            if not ts:
                continue
            out.append(TimelineEvent(
                case_id=case_id, evidence_id=e.evidence_id,
                source_table="Disk_Prefetch_Entries", source_row_id=e.id,
                timestamp=ts, event_type=TimelineEventType.PROGRAM_EXECUTED,
                summary=_short(
                    f"Program executed: {e.executable_name or e.source_file or '?'}"
                    + (f"  (run {idx + 1} of {len(times)} recorded; "
                       f"{e.run_count} total)" if e.run_count else "")
                ),
                details={
                    "executable_name": e.executable_name,
                    "source_file": e.source_file,
                    "prefetch_hash": e.prefetch_hash,
                    "run_count": e.run_count,
                    "run_time_index": idx,
                    "volumes": e.volumes,
                },
            ))
    return out


def project_disk_registry(entries: Iterable, *, case_id: str) -> List[TimelineEvent]:
    out: List[TimelineEvent] = []
    for r in entries:
        ts = canonical_utc(r.key_last_write)
        if not ts:
            continue
        target = "\\".join(x for x in (r.key_path, r.value_name) if x)
        out.append(TimelineEvent(
            case_id=case_id, evidence_id=r.evidence_id,
            source_table="Disk_Registry_Entries", source_row_id=r.id,
            timestamp=ts, event_type=TimelineEventType.REGISTRY_KEY_MODIFIED,
            summary=_short(
                f"Registry key modified: {target}"
                + (f" = {r.value_data}" if r.value_data else "")
            ),
            details={
                "hive_name": r.hive_name, "artifact": r.artifact,
                "key_path": r.key_path, "value_name": r.value_name,
                "value_data": r.value_data,
            },
        ))
    return out


def project_log_events(events: Iterable, *, case_id: str) -> List[TimelineEvent]:
    out: List[TimelineEvent] = []
    for e in events:
        ts = canonical_utc(e.timestamp)
        if not ts:
            continue
        out.append(TimelineEvent(
            case_id=case_id, evidence_id=e.evidence_id,
            source_table="Log_Events", source_row_id=e.id,
            timestamp=ts, event_type=TimelineEventType.LOG_EVENT,
            summary=_short(e.summary or "log event"),
            details={
                "log_source": e.source, "channel_or_log": e.channel_or_log,
                "provider": e.provider, "windows_event_id": e.windows_event_id,
                "level": e.level, "computer_or_host": e.computer_or_host,
                "user": e.user,
            },
        ))
    return out


# MACB timestamp column -> timeline event type. Used only by the on-demand MFT
# view; MFT is never written into Timeline_Events.
_MFT_TS_FIELDS = (
    ("si_created", TimelineEventType.FILE_CREATED, "created"),
    ("si_modified", TimelineEventType.FILE_MODIFIED, "modified"),
    ("si_accessed", TimelineEventType.FILE_ACCESSED, "accessed"),
    ("si_entry_changed", TimelineEventType.FILE_RECORD_CHANGED, "MFT-record changed"),
)


def project_mft(entries: Iterable, *, case_id: str) -> List[TimelineEvent]:
    """On-demand only. One event per populated MACB timestamp per entry."""
    out: List[TimelineEvent] = []
    for m in entries:
        name = m.full_path or m.file_name or f"entry {m.entry_number}"
        for field_name, event_type, verb in _MFT_TS_FIELDS:
            ts = canonical_utc(getattr(m, field_name, None))
            if not ts:
                continue
            out.append(TimelineEvent(
                case_id=case_id, evidence_id=m.evidence_id,
                source_table="Disk_MFT_Entries", source_row_id=m.id,
                timestamp=ts, event_type=event_type,
                summary=_short(
                    f"File {verb}: {name}"
                    + (" (deleted)" if m.is_deleted else "")
                    + (" [dir]" if m.is_directory else "")
                ),
                details={
                    "entry_number": m.entry_number, "full_path": m.full_path,
                    "file_name": m.file_name, "is_deleted": bool(m.is_deleted),
                    "is_directory": bool(m.is_directory), "size_bytes": m.size_bytes,
                    "partition_index": m.partition_index,
                },
            ))
    return out


# ---------------------------------------------------------------- network
def project_net_dns(queries: Iterable, *, case_id: str) -> List[TimelineEvent]:
    out: List[TimelineEvent] = []
    for q in queries:
        ts = canonical_utc(q.timestamp)
        if not ts:
            continue
        answer = ", ".join(q.resolved_ips[:3]) if q.resolved_ips else (
            q.rcode or "no response captured")
        out.append(TimelineEvent(
            case_id=case_id, evidence_id=q.evidence_id,
            source_table="Net_Dns_Queries", source_row_id=q.id,
            timestamp=ts, event_type=TimelineEventType.DNS_QUERY,
            summary=_short(f"DNS {q.query_type or '?'} query: {q.query_name} "
                           f"from {q.client_ip} -> {answer}"),
            details={
                "query_name": q.query_name, "query_type": q.query_type,
                "rcode": q.rcode, "resolved_ips": q.resolved_ips,
                "client_ip": q.client_ip, "server_ip": q.server_ip,
                "flow_id": q.flow_id,
            },
        ))
    return out


def project_net_http(requests: Iterable, *, case_id: str) -> List[TimelineEvent]:
    out: List[TimelineEvent] = []
    for r in requests:
        ts = canonical_utc(r.timestamp)
        if not ts:
            continue
        status = r.status_code if r.status_code is not None else "no response captured"
        out.append(TimelineEvent(
            case_id=case_id, evidence_id=r.evidence_id,
            source_table="Net_Http_Requests", source_row_id=r.id,
            timestamp=ts, event_type=TimelineEventType.HTTP_REQUEST,
            summary=_short(f"HTTP {r.method} http://{r.host or r.server_ip}{r.uri} "
                           f"from {r.client_ip} -> {status}"),
            details={
                "method": r.method, "host": r.host, "uri": r.uri,
                "user_agent": r.user_agent, "status_code": r.status_code,
                "client_ip": r.client_ip, "server_ip": r.server_ip,
                "server_port": r.server_port, "flow_id": r.flow_id,
            },
        ))
    return out


def project_net_tls(handshakes: Iterable, *, case_id: str) -> List[TimelineEvent]:
    out: List[TimelineEvent] = []
    for h in handshakes:
        ts = canonical_utc(h.timestamp)
        if not ts:
            continue
        name = h.server_name or "(no server name sent)"
        out.append(TimelineEvent(
            case_id=case_id, evidence_id=h.evidence_id,
            source_table="Net_Tls_Handshakes", source_row_id=h.id,
            timestamp=ts, event_type=TimelineEventType.TLS_HANDSHAKE,
            summary=_short(f"TLS handshake: {name} ({h.server_ip}:{h.server_port}) "
                           f"from {h.client_ip}"),
            details={
                "server_name": h.server_name, "server_ip": h.server_ip,
                "server_port": h.server_port, "client_ip": h.client_ip,
                "alpn": h.alpn, "server_version": h.server_version,
                "flow_id": h.flow_id,
            },
        ))
    return out
