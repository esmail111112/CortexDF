"""Plain data objects shared between the DB layer, core logic and the UI.

These are intentionally dumb containers -- no persistence logic lives here.
Repositories map rows <-> these dataclasses; the UI only ever reads them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

__all__ = [
    "CaseStatus",
    "Case",
    "Evidence",
    "Acquisition",
    "AcquisitionInput",
    "CustodyEvent",
    "RamProcess",
    "RamNetworkConnection",
    "RamDll",
    "RamCommandLine",
    "DiskMftEntry",
    "DiskPrefetchEntry",
    "DiskRegistryEntry",
    "DiskFsEntry",
    "EvidenceSegment",
    "LogEvent",
    "NetCaptureInfo",
    "NetConnection",
    "NetDnsQuery",
    "NetHttpRequest",
    "NetTlsHandshake",
    "NetFile",
    "EVIDENCE_TYPES",
    "CASE_STATUSES",
]

# "Network" = packet captures (PCAP / PCAPNG), added by migration 023.
EVIDENCE_TYPES = ("RAM", "Disk", "Logs", "Network")
# Legacy vocabulary from migration 001, kept only so older code and any
# stored value can still be read. The workflow vocabulary is CaseStatus
# (migration 021), where archiving is NOT a status.
CASE_STATUSES = ("open", "closed", "archived")


def _get(row: Mapping[str, Any], key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError):
        return default


class CaseStatus:
    """Where a case sits in the investigator's workflow.

    Orthogonal to archiving: ``archived_at`` (migration 008) is visibility and
    lifecycle, this is workflow stage, and every combination of the two is
    legal. There is deliberately no status that deletes or hides anything --
    "closing permanently" is CLOSED plus archive, both reversible.
    """

    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    PAUSED = "PAUSED"
    CLOSED = "CLOSED"

    ALL = (OPEN, IN_PROGRESS, PAUSED, CLOSED)
    LABELS = {OPEN: "Open", IN_PROGRESS: "In progress",
              PAUSED: "Paused", CLOSED: "Closed"}

    @classmethod
    def label(cls, status):
        return cls.LABELS.get(status, status or cls.OPEN)

    @classmethod
    def is_valid(cls, status) -> bool:
        return status in cls.ALL


@dataclass
class Case:
    case_id: str
    title: str
    investigator_name: str
    created_at: str
    description: str = ""
    status: str = CaseStatus.OPEN
    archived_at: Optional[str] = None   # ISO-8601 UTC; None = active (not archived)

    @property
    def is_archived(self) -> bool:
        return bool(self.archived_at)

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "Case":
        return cls(
            case_id=row["case_id"],
            title=row["title"],
            investigator_name=row["investigator_name"],
            created_at=row["created_at"],
            description=_get(row, "description", "") or "",
            status=_get(row, "status", CaseStatus.OPEN),
            archived_at=_get(row, "archived_at"),
        )


@dataclass
class Evidence:
    case_id: str
    file_name: str
    evidence_type: str
    source_path: str      # absolute path the file was imported FROM (audit trail)
    stored_path: str      # read-only original under data/<case_id>/evidence/original/
    imported_at: str
    size_bytes: Optional[int] = None
    sha256: Optional[str] = None
    evidence_id: Optional[int] = None
    archived_at: Optional[str] = None   # ISO-8601 UTC; None = active (not archived)

    @property
    def is_archived(self) -> bool:
        return bool(self.archived_at)

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "Evidence":
        return cls(
            evidence_id=_get(row, "evidence_id"),
            case_id=row["case_id"],
            file_name=row["file_name"],
            evidence_type=row["evidence_type"],
            source_path=row["source_path"],
            stored_path=row["stored_path"],
            imported_at=row["imported_at"],
            size_bytes=_get(row, "size_bytes"),
            sha256=_get(row, "sha256"),
            archived_at=_get(row, "archived_at"),
        )

    @property
    def sha256_short(self) -> str:
        return f"{self.sha256[:12]}...{self.sha256[-8:]}" if self.sha256 else ""


@dataclass
class Acquisition:
    evidence_id: int
    acquisition_tool: Optional[str] = None
    tool_version: Optional[str] = None
    acquisition_time: Optional[str] = None
    source_description: Optional[str] = None
    acquisition_id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "Acquisition":
        return cls(
            acquisition_id=_get(row, "acquisition_id"),
            evidence_id=row["evidence_id"],
            acquisition_tool=_get(row, "acquisition_tool"),
            tool_version=_get(row, "tool_version"),
            acquisition_time=_get(row, "acquisition_time"),
            source_description=_get(row, "source_description"),
        )


@dataclass
class AcquisitionInput:
    """User-supplied acquisition metadata collected by the import dialog.

    Distinct from :class:`Acquisition` (which is a persisted row with an
    ``evidence_id``); this is the pre-import form data.
    """

    acquisition_tool: str = ""
    tool_version: str = ""
    acquisition_time: str = ""
    source_description: str = ""


@dataclass
class CustodyEvent:
    actor: str
    timestamp: str
    event_type: str
    previous_event_hash: str
    event_hash: str
    case_id: Optional[str] = None
    evidence_id: Optional[int] = None
    result: Optional[str] = None
    tool_used: Optional[str] = None
    event_id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "CustodyEvent":
        return cls(
            event_id=_get(row, "event_id"),
            case_id=_get(row, "case_id"),
            evidence_id=_get(row, "evidence_id"),
            actor=row["actor"],
            timestamp=row["timestamp"],
            event_type=row["event_type"],
            result=_get(row, "result"),
            tool_used=_get(row, "tool_used"),
            previous_event_hash=row["previous_event_hash"],
            event_hash=row["event_hash"],
        )


# ---------------------------------------------------------------------------
# Stage 3 -- normalised RAM analysis rows (Volatility 3 output, parsed once).
# ---------------------------------------------------------------------------
@dataclass
class RamProcess:
    evidence_id: int
    run_id: int
    source_plugin: str
    pid: Optional[int] = None
    ppid: Optional[int] = None
    process_name: Optional[str] = None
    create_time: Optional[str] = None
    exit_time: Optional[str] = None
    offset: Optional[int] = None
    threads: Optional[int] = None
    session_id: Optional[int] = None
    wow64: Optional[bool] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "RamProcess":
        return cls(
            id=_get(row, "id"),
            evidence_id=row["evidence_id"],
            run_id=row["run_id"],
            source_plugin=row["source_plugin"],
            pid=_get(row, "pid"),
            ppid=_get(row, "ppid"),
            process_name=_get(row, "process_name"),
            create_time=_get(row, "create_time"),
            exit_time=_get(row, "exit_time"),
            offset=_get(row, "offset"),
            threads=_get(row, "threads"),
            session_id=_get(row, "session_id"),
            wow64=(None if _get(row, "wow64") is None else bool(row["wow64"])),
        )


@dataclass
class RamNetworkConnection:
    evidence_id: int
    run_id: int
    source_plugin: str
    pid: Optional[int] = None
    process_name: Optional[str] = None
    protocol: Optional[str] = None
    local_addr: Optional[str] = None
    local_port: Optional[int] = None
    remote_addr: Optional[str] = None
    remote_port: Optional[int] = None
    state: Optional[str] = None
    created_time: Optional[str] = None
    offset: Optional[int] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "RamNetworkConnection":
        return cls(
            id=_get(row, "id"),
            evidence_id=row["evidence_id"],
            run_id=row["run_id"],
            source_plugin=row["source_plugin"],
            pid=_get(row, "pid"),
            process_name=_get(row, "process_name"),
            protocol=_get(row, "protocol"),
            local_addr=_get(row, "local_addr"),
            local_port=_get(row, "local_port"),
            remote_addr=_get(row, "remote_addr"),
            remote_port=_get(row, "remote_port"),
            state=_get(row, "state"),
            created_time=_get(row, "created_time"),
            offset=_get(row, "offset"),
        )


@dataclass
class RamDll:
    evidence_id: int
    run_id: int
    source_plugin: str
    pid: Optional[int] = None
    process_name: Optional[str] = None
    dll_name: Optional[str] = None
    dll_path: Optional[str] = None
    base_address: Optional[int] = None
    size: Optional[int] = None
    load_time: Optional[str] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "RamDll":
        return cls(
            id=_get(row, "id"),
            evidence_id=row["evidence_id"],
            run_id=row["run_id"],
            source_plugin=row["source_plugin"],
            pid=_get(row, "pid"),
            process_name=_get(row, "process_name"),
            dll_name=_get(row, "dll_name"),
            dll_path=_get(row, "dll_path"),
            base_address=_get(row, "base_address"),
            size=_get(row, "size"),
            load_time=_get(row, "load_time"),
        )


@dataclass
class RamCommandLine:
    evidence_id: int
    run_id: int
    source_plugin: str
    pid: Optional[int] = None
    process_name: Optional[str] = None
    command_line: Optional[str] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "RamCommandLine":
        return cls(
            id=_get(row, "id"),
            evidence_id=row["evidence_id"],
            run_id=row["run_id"],
            source_plugin=row["source_plugin"],
            pid=_get(row, "pid"),
            process_name=_get(row, "process_name"),
            command_line=_get(row, "command_line"),
        )


@dataclass
class RamSystemInfo:
    """One row per ``windows.info`` run -- OS / architecture / acquisition
    context for a memory image.

    ``windows.info`` emits Variable/Value pairs rather than records, so this is
    deliberately a single wide row instead of a normalised table. Values arrive
    as strings; the typed fields are the parsed form and ``raw_variables`` keeps
    every original pair verbatim.
    """

    evidence_id: int
    run_id: int
    source_plugin: str = "windows.info"
    os_summary: Optional[str] = None
    nt_major_version: Optional[int] = None
    nt_minor_version: Optional[int] = None
    build_number: Optional[int] = None
    major_minor: Optional[str] = None
    nt_product_type: Optional[str] = None
    nt_system_root: Optional[str] = None
    is_64bit: Optional[bool] = None
    is_pae: Optional[bool] = None
    machine_type: Optional[int] = None
    processor_count: Optional[int] = None
    system_time: Optional[str] = None
    kernel_base: Optional[str] = None
    dtb: Optional[str] = None
    kd_version_block: Optional[str] = None
    layer_name: Optional[str] = None
    memory_layer: Optional[str] = None
    symbols: Optional[str] = None
    raw_variables: dict = field(default_factory=dict)
    id: Optional[int] = None

    def raw_json(self) -> str:
        return json.dumps(self.raw_variables or {}, sort_keys=True)

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "RamSystemInfo":
        raw = _get(row, "raw_variables")
        try:
            parsed = json.loads(raw) if raw else {}
        except (TypeError, ValueError):
            parsed = {}
        def _b(name):
            v = _get(row, name)
            return None if v is None else bool(v)
        return cls(
            id=_get(row, "id"),
            evidence_id=row["evidence_id"],
            run_id=row["run_id"],
            os_summary=_get(row, "os_summary"),
            nt_major_version=_get(row, "nt_major_version"),
            nt_minor_version=_get(row, "nt_minor_version"),
            build_number=_get(row, "build_number"),
            major_minor=_get(row, "major_minor"),
            nt_product_type=_get(row, "nt_product_type"),
            nt_system_root=_get(row, "nt_system_root"),
            is_64bit=_b("is_64bit"),
            is_pae=_b("is_pae"),
            machine_type=_get(row, "machine_type"),
            processor_count=_get(row, "processor_count"),
            system_time=_get(row, "system_time"),
            kernel_base=_get(row, "kernel_base"),
            dtb=_get(row, "dtb"),
            kd_version_block=_get(row, "kd_version_block"),
            layer_name=_get(row, "layer_name"),
            memory_layer=_get(row, "memory_layer"),
            symbols=_get(row, "symbols"),
            raw_variables=parsed,
        )


# ---------------------------------------------------------------------------
# Stage 4 -- normalised Disk analysis rows ($MFT / Prefetch / Registry).
# ---------------------------------------------------------------------------
@dataclass
class DiskMftEntry:
    evidence_id: int
    run_id: int
    entry_number: Optional[int] = None
    sequence_number: Optional[int] = None
    file_name: Optional[str] = None
    full_path: Optional[str] = None
    is_directory: Optional[bool] = None
    is_deleted: Optional[bool] = None
    size_bytes: Optional[int] = None
    si_modified: Optional[str] = None
    si_accessed: Optional[str] = None
    si_created: Optional[str] = None
    si_entry_changed: Optional[str] = None
    parent_entry: Optional[int] = None
    partition_index: int = 0
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "DiskMftEntry":
        return cls(
            id=_get(row, "id"),
            evidence_id=row["evidence_id"],
            run_id=row["run_id"],
            entry_number=_get(row, "entry_number"),
            sequence_number=_get(row, "sequence_number"),
            file_name=_get(row, "file_name"),
            full_path=_get(row, "full_path"),
            is_directory=_bool_or_none(_get(row, "is_directory")),
            is_deleted=_bool_or_none(_get(row, "is_deleted")),
            size_bytes=_get(row, "size_bytes"),
            si_modified=_get(row, "si_modified"),
            si_accessed=_get(row, "si_accessed"),
            si_created=_get(row, "si_created"),
            si_entry_changed=_get(row, "si_entry_changed"),
            parent_entry=_get(row, "parent_entry"),
            partition_index=_get(row, "partition_index", 0) or 0,
        )


@dataclass
class DiskPrefetchEntry:
    evidence_id: int
    run_id: int
    source_file: Optional[str] = None
    executable_name: Optional[str] = None
    prefetch_hash: Optional[str] = None
    run_count: Optional[int] = None
    last_run_times: list = None  # list[str] ISO-8601 UTC
    last_run_time: Optional[str] = None
    volumes: list = None         # list[dict]
    referenced_files: list = None
    referenced_count: Optional[int] = None
    id: Optional[int] = None

    def __post_init__(self) -> None:
        if self.last_run_times is None:
            self.last_run_times = []
        if self.volumes is None:
            self.volumes = []
        if self.referenced_files is None:
            self.referenced_files = []

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "DiskPrefetchEntry":
        import json

        def _arr(key):
            raw = _get(row, key)
            if not raw:
                return []
            try:
                return json.loads(raw)
            except (TypeError, ValueError):
                return []

        return cls(
            id=_get(row, "id"),
            evidence_id=row["evidence_id"],
            run_id=row["run_id"],
            source_file=_get(row, "source_file"),
            executable_name=_get(row, "executable_name"),
            prefetch_hash=_get(row, "prefetch_hash"),
            run_count=_get(row, "run_count"),
            last_run_times=_arr("last_run_times"),
            last_run_time=_get(row, "last_run_time"),
            volumes=_arr("volumes"),
            referenced_files=_arr("referenced_files"),
            referenced_count=_get(row, "referenced_count"),
        )


@dataclass
class DiskRegistryEntry:
    evidence_id: int
    run_id: int
    hive_name: Optional[str] = None
    hive_path: Optional[str] = None
    artifact: Optional[str] = None
    key_path: Optional[str] = None
    value_name: Optional[str] = None
    value_data: Optional[str] = None
    key_last_write: Optional[str] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "DiskRegistryEntry":
        return cls(
            id=_get(row, "id"),
            evidence_id=row["evidence_id"],
            run_id=row["run_id"],
            hive_name=_get(row, "hive_name"),
            hive_path=_get(row, "hive_path"),
            artifact=_get(row, "artifact"),
            key_path=_get(row, "key_path"),
            value_name=_get(row, "value_name"),
            value_data=_get(row, "value_data"),
            key_last_write=_get(row, "key_last_write"),
        )


@dataclass
class DiskFsEntry:
    """One live directory entry of a non-NTFS (ext2/3/4) volume."""
    evidence_id: int
    run_id: int
    partition_index: int = 0
    filesystem: Optional[str] = None
    inode: Optional[int] = None
    parent_inode: Optional[int] = None
    file_name: Optional[str] = None
    full_path: Optional[str] = None
    file_type: Optional[str] = None
    size_bytes: Optional[int] = None
    mode: Optional[str] = None
    uid: Optional[int] = None
    gid: Optional[int] = None
    link_target: Optional[str] = None
    modified: Optional[str] = None
    accessed: Optional[str] = None
    changed: Optional[str] = None
    created: Optional[str] = None
    deleted: Optional[str] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "DiskFsEntry":
        return cls(**{
            k: (_get(row, k, 0) or 0) if k == "partition_index" else _get(row, k)
            for k in cls.__dataclass_fields__
        })


@dataclass
class EvidenceSegment:
    """Segment 2..N of a split EWF image (segment 1 is the Evidence row)."""
    evidence_id: int
    segment_number: int
    file_name: str
    source_path: str
    stored_path: str
    size_bytes: int
    sha256: str
    imported_at: str
    segment_id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "EvidenceSegment":
        return cls(**{k: _get(row, k) for k in cls.__dataclass_fields__})


def _bool_or_none(value: Any) -> Optional[bool]:
    return None if value is None else bool(value)


# ---------------------------------------------------------------------------
# Stage 5 -- unified log events (Windows Event Log / Sysmon / Network).
# ---------------------------------------------------------------------------
@dataclass
class LogEvent:
    evidence_id: int
    run_id: int
    source: str                       # WINDOWS_EVENT / SYSMON / NETWORK
    summary: str
    channel_or_log: Optional[str] = None
    provider: Optional[str] = None
    windows_event_id: Optional[int] = None
    record_number: Optional[int] = None
    level: Optional[str] = None
    timestamp: Optional[str] = None   # canonical UTC
    computer_or_host: Optional[str] = None
    user: Optional[str] = None
    details: dict = None
    source_file: Optional[str] = None
    id: Optional[int] = None

    def __post_init__(self) -> None:
        if self.details is None:
            self.details = {}

    def details_json(self) -> str:
        import json

        return json.dumps(self.details, sort_keys=True, default=str)

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "LogEvent":
        import json

        raw = _get(row, "details", "{}") or "{}"
        try:
            details = json.loads(raw)
        except (TypeError, ValueError):
            details = {}
        return cls(
            id=_get(row, "id"),
            evidence_id=row["evidence_id"],
            run_id=row["run_id"],
            source=row["source"],
            channel_or_log=_get(row, "channel_or_log"),
            provider=_get(row, "provider"),
            windows_event_id=_get(row, "windows_event_id"),
            record_number=_get(row, "record_number"),
            level=_get(row, "level"),
            timestamp=_get(row, "timestamp"),
            computer_or_host=_get(row, "computer_or_host"),
            user=_get(row, "user"),
            summary=row["summary"],
            details=details if isinstance(details, dict) else {},
            source_file=_get(row, "source_file"),
        )


# ---------------------------------------------------------------------------
# Network Analyzer -- normalised packet-capture rows (migration 023).
# `src_*` is a connection's originator, `dst_*` its responder. JSON columns are
# decoded to Python lists / dicts here so callers never parse them.
# ---------------------------------------------------------------------------
def _json_value(row: Mapping[str, Any], key: str, default):
    raw = _get(row, key)
    if raw in (None, ""):
        return default
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return default
    return value if isinstance(value, type(default)) else default


@dataclass
class NetCaptureInfo:
    evidence_id: int
    run_id: int
    source_file: Optional[str] = None
    file_format: Optional[str] = None
    gzip_compressed: bool = False
    byte_order: Optional[str] = None
    sections: Optional[int] = None
    interfaces: list = field(default_factory=list)
    linktypes: dict = field(default_factory=dict)
    frame_count: int = 0
    captured_bytes: int = 0
    first_packet: Optional[str] = None
    last_packet: Optional[str] = None
    snaplen_truncated_frames: int = 0
    frames_without_timestamp: int = 0
    out_of_order_timestamps: int = 0
    truncated_tail: bool = False
    stopped_early: Optional[str] = None
    decode_stats: dict = field(default_factory=dict)
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "NetCaptureInfo":
        return cls(
            id=_get(row, "id"), evidence_id=row["evidence_id"], run_id=row["run_id"],
            source_file=_get(row, "source_file"), file_format=_get(row, "file_format"),
            gzip_compressed=bool(_get(row, "gzip_compressed")),
            byte_order=_get(row, "byte_order"), sections=_get(row, "sections"),
            interfaces=_json_value(row, "interfaces", []),
            linktypes=_json_value(row, "linktypes", {}),
            frame_count=_get(row, "frame_count", 0) or 0,
            captured_bytes=_get(row, "captured_bytes", 0) or 0,
            first_packet=_get(row, "first_packet"), last_packet=_get(row, "last_packet"),
            snaplen_truncated_frames=_get(row, "snaplen_truncated_frames", 0) or 0,
            frames_without_timestamp=_get(row, "frames_without_timestamp", 0) or 0,
            out_of_order_timestamps=_get(row, "out_of_order_timestamps", 0) or 0,
            truncated_tail=bool(_get(row, "truncated_tail")),
            stopped_early=_get(row, "stopped_early"),
            decode_stats=_json_value(row, "decode_stats", {}),
        )


@dataclass
class NetConnection:
    evidence_id: int
    run_id: int
    flow_id: int
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    ip_version: Optional[int] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    duration_s: Optional[float] = None
    src_packets: int = 0
    dst_packets: int = 0
    src_bytes: int = 0
    dst_bytes: int = 0
    state: Optional[str] = None
    direction_inferred: bool = False
    first_frame: Optional[int] = None
    source_file: Optional[str] = None
    # what ran over it, and on what basis (migration 024): OBSERVED / PORT / NONE
    app_protocol: Optional[str] = None
    app_protocol_basis: Optional[str] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "NetConnection":
        return cls(**{
            k: (bool(_get(row, k)) if k == "direction_inferred" else _get(row, k))
            for k in cls.__dataclass_fields__
        })


@dataclass
class NetDnsQuery:
    evidence_id: int
    run_id: int
    query_name: str
    flow_id: Optional[int] = None
    timestamp: Optional[str] = None
    query_timestamp: Optional[str] = None
    response_timestamp: Optional[str] = None
    transport: Optional[str] = None
    client_ip: Optional[str] = None
    client_port: Optional[int] = None
    server_ip: Optional[str] = None
    server_port: Optional[int] = None
    transaction_id: Optional[int] = None
    query_type: Optional[str] = None
    rcode: Optional[str] = None
    answers: list = field(default_factory=list)
    resolved_ips: list = field(default_factory=list)
    answer_count: int = 0
    retransmissions: int = 0
    source_file: Optional[str] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "NetDnsQuery":
        out = {k: _get(row, k) for k in cls.__dataclass_fields__
               if k not in ("answers", "resolved_ips")}
        out["answers"] = _json_value(row, "answers", [])
        out["resolved_ips"] = _json_value(row, "resolved_ips", [])
        out["answer_count"] = out.get("answer_count") or 0
        out["retransmissions"] = out.get("retransmissions") or 0
        return cls(**out)


@dataclass
class NetHttpRequest:
    evidence_id: int
    run_id: int
    flow_id: int
    transaction_index: int
    method: str
    uri: str
    timestamp: Optional[str] = None
    client_ip: Optional[str] = None
    client_port: Optional[int] = None
    server_ip: Optional[str] = None
    server_port: Optional[int] = None
    host: Optional[str] = None
    http_version: Optional[str] = None
    user_agent: Optional[str] = None
    referer: Optional[str] = None
    request_content_type: Optional[str] = None
    request_body_bytes: int = 0
    status_code: Optional[int] = None
    reason: Optional[str] = None
    response_timestamp: Optional[str] = None
    response_content_type: Optional[str] = None
    response_body_bytes: Optional[int] = None
    response_complete: Optional[bool] = None
    source_file: Optional[str] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "NetHttpRequest":
        out = {k: _get(row, k) for k in cls.__dataclass_fields__}
        out["response_complete"] = _bool_or_none(out.get("response_complete"))
        out["request_body_bytes"] = out.get("request_body_bytes") or 0
        return cls(**out)


@dataclass
class NetTlsHandshake:
    evidence_id: int
    run_id: int
    flow_id: int
    timestamp: Optional[str] = None
    client_ip: Optional[str] = None
    client_port: Optional[int] = None
    server_ip: Optional[str] = None
    server_port: Optional[int] = None
    server_name: Optional[str] = None
    alpn: list = field(default_factory=list)
    client_version: Optional[str] = None
    offered_versions: list = field(default_factory=list)
    cipher_suite_count: Optional[int] = None
    server_hello_seen: bool = False
    server_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    source_file: Optional[str] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "NetTlsHandshake":
        out = {k: _get(row, k) for k in cls.__dataclass_fields__
               if k not in ("alpn", "offered_versions")}
        out["alpn"] = _json_value(row, "alpn", [])
        out["offered_versions"] = _json_value(row, "offered_versions", [])
        out["server_hello_seen"] = bool(out.get("server_hello_seen"))
        return cls(**out)


@dataclass
class NetFile:
    evidence_id: int
    run_id: int
    flow_id: int
    transaction_index: int
    direction: str               # response (download) / request (upload)
    status: str                  # RECONSTRUCTED / INCOMPLETE / NOT_SAVED
    timestamp: Optional[str] = None
    client_ip: Optional[str] = None
    server_ip: Optional[str] = None
    server_port: Optional[int] = None
    host: Optional[str] = None
    uri: Optional[str] = None
    file_name: Optional[str] = None
    content_type: Optional[str] = None
    content_encoding: Optional[str] = None
    declared_length: Optional[int] = None
    transferred_bytes: int = 0
    size_bytes: Optional[int] = None
    sha256: Optional[str] = None
    transfer_sha256: Optional[str] = None
    status_reason: Optional[str] = None
    stored_path: Optional[str] = None
    source_file: Optional[str] = None
    id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "NetFile":
        out = {k: _get(row, k) for k in cls.__dataclass_fields__}
        out["transferred_bytes"] = out.get("transferred_bytes") or 0
        return cls(**out)
