"""Stage 6 -- deterministic IOC extraction from the source tables.

Only IOC types that are *directly* derivable from data CortexDF already has are
produced. Nothing speculative, nothing inferred:

  * ``IP_ADDRESS``                  -- RAM_Network_Connections (local + remote),
                                       Log_Events NETWORK rows (parsed src/dst),
                                       Net_Connections (both endpoints of every
                                       connection in a packet capture)
  * ``FILE_PATH``                   -- RAM_Dlls.dll_path (all),
                                       Disk_MFT_Entries.full_path (exe/script only),
                                       Disk_Fs_Entries.full_path (ext2/3/4 regular
                                       files; exe/script only, incl. Unix suffixes)
  * ``COMMAND_LINE``                -- RAM_CommandLines.command_line
  * ``DLL_NAME``                    -- RAM_Dlls.dll_name
  * ``REGISTRY_PERSISTENCE_VALUE``  -- Disk_Registry_Entries where key is Run/RunOnce
  * ``DOMAIN``                      -- Net_Dns_Queries (the name queried),
                                       Net_Tls_Handshakes (the SNI server name),
                                       Net_Http_Requests (the Host header)

``DOMAIN`` values are normalised the way DNS compares names: case-folded, the
root dot dropped. Reverse-lookup names (``...in-addr.arpa`` / ``...ip6.arpa``)
are not domains -- they encode an IP address -- and IP literals in a Host header
or SNI are not domains either; both are left out. ``FILE_HASH`` is still not an
IOC type: objects rebuilt from HTTP are hashed and listed by the Network panel,
but hashes are not extracted as IOCs.

Network rows are high-volume and attacker-controllable (one scan probe = one
connection), so network IOCs keep their true ``source_count`` but link at most
:data:`MAX_NETWORK_IOC_LINKS` of their earliest contributing rows per source
table into ``ioc_sources`` (the same 200 as the correlator's per-Finding link
cap). Drill-down, pivot and corroboration work from those links.

Each extractor yields :class:`IocHit` (one contributing row). :func:`aggregate`
dedupes by ``(ioc_type, value)`` and rolls up first/last seen + source_count.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional

from app.core.timeutil import canonical_utc

__all__ = [
    "IocType",
    "IocHit",
    "IOC",
    "IocGroup",
    "EXECUTABLE_EXTENSIONS",
    "extract_ips_from_network",
    "extract_ips_from_logs",
    "extract_file_paths_from_dlls",
    "extract_file_paths_from_mft",
    "extract_file_paths_from_fs",
    "UNIX_EXECUTABLE_EXTENSIONS",
    "extract_dll_names",
    "extract_command_lines",
    "extract_registry_persistence",
    "aggregate",
    "is_meaningful_ip",
    "extract_ips_from_net_connections",
    "DomainAccumulator",
    "is_ip_literal",
    "independent_source",
    "MAX_NETWORK_IOC_LINKS",
]


class IocType:
    IP_ADDRESS = "IP_ADDRESS"
    FILE_PATH = "FILE_PATH"
    COMMAND_LINE = "COMMAND_LINE"
    DLL_NAME = "DLL_NAME"
    REGISTRY_PERSISTENCE_VALUE = "REGISTRY_PERSISTENCE_VALUE"
    DOMAIN = "DOMAIN"

    ALL = (IP_ADDRESS, FILE_PATH, COMMAND_LINE, DLL_NAME, REGISTRY_PERSISTENCE_VALUE,
           DOMAIN)


MAX_NETWORK_IOC_LINKS = 200


def independent_source(source_table: str) -> str:
    """The unit of independence for cross-source corroboration.

    Every table is its own source, except that the Network Analyzer's tables
    count as ONE: a domain seen in a capture's DNS query and again in the same
    capture's TLS handshake is one observation of one traffic stream, not two
    independent sources agreeing (the other analyzers never produce one value
    from two of their own tables, so this is the same rule applied to them)."""
    return "NETWORK" if (source_table or "").startswith("Net_") else source_table


# File-path IOCs from the MFT are limited to these extensions -- a deterministic
# volume-reduction rule (a 1M-row MFT would otherwise be 1M FILE_PATH IOCs), not
# a detection heuristic. RAM_Dlls paths are all loaded modules, so no filter.
EXECUTABLE_EXTENSIONS = frozenset({
    "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "psm1", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "msi", "msp", "com", "cpl", "jar", "lnk",
})

# The ext2/3/4 listing gets the SAME extension-limited rule (volume control,
# not detection), with the script / binary suffixes a Linux system actually
# uses added. Extension-less ELF binaries (/usr/bin/*) are deliberately not
# counted: including them by mode bit would turn every system binary into an
# IOC -- the exact volume problem the rule exists to prevent.
UNIX_EXECUTABLE_EXTENSIONS = frozenset({
    "sh", "bash", "zsh", "ksh", "csh", "py", "pl", "rb", "php", "elf", "so", "ko",
    "run", "appimage", "deb", "rpm",
})
_FS_EXECUTABLE_EXTENSIONS = EXECUTABLE_EXTENSIONS | UNIX_EXECUTABLE_EXTENSIONS

# non-routable / wildcard addresses that are not useful as IOCs
_UNINTERESTING_IPS = {"0.0.0.0", "255.255.255.255", "::", "*", "", "-"}


def is_meaningful_ip(value: Optional[str]) -> bool:
    """True if ``value`` parses as an IP and is not a wildcard / unspecified addr."""
    if not value or value.strip() in _UNINTERESTING_IPS:
        return False
    text = value.strip()
    if "%" in text:  # strip IPv6 zone id, e.g. fe80::1%eth0
        text = text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return not (ip.is_unspecified or ip.is_reserved)


def _norm_path(p: Optional[str]) -> Optional[str]:
    if not p:
        return None
    p = p.strip().strip('"')
    return p or None


@dataclass
class IocHit:
    ioc_type: str
    value: str
    source_table: str
    source_row_id: Optional[int]
    seen_at: Optional[str] = None   # canonical UTC of the contributing row, or None
    # contributing rows this hit stands for: 1, except for a capped network
    # extraction, where one linked hit also carries the unlinked remainder
    row_count: int = 1


@dataclass
class IOC:
    case_id: str
    ioc_type: str
    value: str
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    source_count: int = 0
    ioc_id: Optional[int] = None
    built_at: Optional[str] = None
    # ubiquitous Windows system artifact (app/core/common_artifacts.py) --
    # a frequency fact used to keep the default IOC view readable, NOT a
    # maliciousness judgement and never a reason to drop the row
    is_common: bool = False
    # the same kind of fact, measured against THIS case instead of a static
    # list: seen in `case_common_seen` of `case_common_total` module-enumerated
    # processes. None when there is no process population to measure against.
    is_case_common: bool = False
    case_common_seen: Optional[int] = None
    case_common_total: Optional[int] = None
    case_common_ratio: Optional[float] = None
    # a LOCATION fact: the file sits under a standard Windows / Program Files
    # install root. Says nothing about safety -- malicious files hide there too
    # (see LOCATION_NOTE in app/core/common_artifacts.py).
    is_standard_location: bool = False
    # presentation only: IOCs sharing a key are shown as one row (the DLL_NAME
    # and FILE_PATH produced from the same RAM_Dlls rows). The rows themselves
    # stay separate and independently reachable.
    display_group: Optional[str] = None
    sources: List[IocHit] = field(default_factory=list)

    @property
    def source_tables(self) -> set:
        return {s.source_table for s in self.sources}

    @property
    def independent_sources(self) -> set:
        return {independent_source(t) for t in self.source_tables}

    @property
    def is_multi_source(self) -> bool:
        return len(self.independent_sources) > 1

    @property
    def is_demoted(self) -> bool:
        """Held out of the default view by any of the three mechanisms."""
        return bool(self.is_common or self.is_case_common
                    or self.is_standard_location)

    @property
    def demotion_reasons(self) -> tuple:
        """Every mechanism that demoted this row, as separate codes -- never
        collapsed, so the investigator sees which one hid it."""
        from app.core.common_artifacts import demotion_reasons
        return demotion_reasons(static=bool(self.is_common),
                                case_common=bool(self.is_case_common),
                                standard_location=bool(self.is_standard_location))

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "IOC":
        return cls(
            ioc_id=row["ioc_id"], case_id=row["case_id"],
            ioc_type=row["ioc_type"], value=row["value"],
            first_seen=row["first_seen"] if "first_seen" in row.keys() else None,
            last_seen=row["last_seen"] if "last_seen" in row.keys() else None,
            source_count=row["source_count"] if "source_count" in row.keys() else 0,
            built_at=row["built_at"] if "built_at" in row.keys() else None,
            is_common=bool(row["is_common"]) if "is_common" in row.keys() else False,
            is_case_common=(bool(row["is_case_common"])
                            if "is_case_common" in row.keys() else False),
            case_common_seen=(row["case_common_seen"]
                              if "case_common_seen" in row.keys() else None),
            case_common_total=(row["case_common_total"]
                               if "case_common_total" in row.keys() else None),
            case_common_ratio=(row["case_common_ratio"]
                               if "case_common_ratio" in row.keys() else None),
            is_standard_location=(bool(row["is_standard_location"])
                                  if "is_standard_location" in row.keys() else False),
            display_group=(row["display_group"]
                           if "display_group" in row.keys() else None),
        )


@dataclass
class IocGroup:
    """One DISPLAY row: the IOCs that describe the same underlying artifact.

    Today that is a loaded module's ``DLL_NAME`` and ``FILE_PATH``, which the
    correlator pairs by shared source row. The members stay independent IOCs
    with their own ``ioc_sources`` links -- this only decides what the panel
    draws as one line, so the same file is not counted twice in the view.
    """

    members: List[IOC]
    # contributing source ROWS, counted once even though two IOCs cite each of
    # them -- summing the members' source_count would double the real number
    source_row_count: int = 0

    @property
    def primary(self) -> IOC:
        """The member to show: the path, which carries the location, if there
        is one."""
        for m in self.members:
            if m.ioc_type == IocType.FILE_PATH:
                return m
        return self.members[0]

    @property
    def value(self) -> str:
        return self.primary.value

    @property
    def types(self) -> List[str]:
        return sorted({m.ioc_type for m in self.members})

    @property
    def is_demoted(self) -> bool:
        return any(m.is_demoted for m in self.members)

    @property
    def demotion_reasons(self) -> tuple:
        from app.core.common_artifacts import demotion_reasons
        return demotion_reasons(
            static=any(m.is_common for m in self.members),
            case_common=any(m.is_case_common for m in self.members),
            standard_location=any(m.is_standard_location for m in self.members))

    @property
    def case_common_seen(self) -> Optional[int]:
        return next((m.case_common_seen for m in self.members
                     if m.case_common_seen is not None), None)

    @property
    def case_common_total(self) -> Optional[int]:
        return next((m.case_common_total for m in self.members
                     if m.case_common_total is not None), None)

    @property
    def first_seen(self) -> Optional[str]:
        return min((m.first_seen for m in self.members if m.first_seen), default=None)

    @property
    def last_seen(self) -> Optional[str]:
        return max((m.last_seen for m in self.members if m.last_seen), default=None)


# ---------------------------------------------------------------- extractors
def extract_ips_from_network(connections: Iterable) -> List[IocHit]:
    hits: List[IocHit] = []
    for c in connections:
        ts = canonical_utc(c.created_time)
        for addr in (c.local_addr, c.remote_addr):
            if is_meaningful_ip(addr):
                hits.append(IocHit(IocType.IP_ADDRESS, addr.strip(),
                                   "RAM_Network_Connections", c.id, ts))
    return hits


_IP_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    r"|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"
)


def extract_ips_from_logs(log_events: Iterable) -> List[IocHit]:
    """Firewall / network log rows only. Uses the parsed src_ip / dst_ip detail
    fields; falls back to a strict IP regex over the summary for those rows.
    Windows event-log rows are not scanned (no deterministic 'this field is an
    IP' contract)."""
    hits: List[IocHit] = []
    for e in log_events:
        if e.source != "NETWORK":
            continue
        ts = canonical_utc(e.timestamp)
        candidates = []
        details = e.details or {}
        for key in ("src_ip", "dst_ip", "source_ip", "dest_ip"):
            if details.get(key):
                candidates.append(details[key])
        if not candidates:
            candidates = _IP_RE.findall(e.summary or "")
        for addr in candidates:
            if is_meaningful_ip(addr):
                hits.append(IocHit(IocType.IP_ADDRESS, str(addr).strip(),
                                   "Log_Events", e.id, ts))
    return hits


def extract_file_paths_from_dlls(dlls: Iterable) -> List[IocHit]:
    hits: List[IocHit] = []
    for d in dlls:
        path = _norm_path(d.dll_path)
        if not path:
            continue
        hits.append(IocHit(IocType.FILE_PATH, path, "RAM_Dlls", d.id,
                           canonical_utc(d.load_time)))
    return hits


def extract_file_paths_from_mft(mft_entries: Iterable) -> List[IocHit]:
    hits: List[IocHit] = []
    for m in mft_entries:
        path = _norm_path(m.full_path)
        if not path:
            continue
        ext = posixpath.splitext(path.replace("\\", "/"))[1].lstrip(".").lower()
        if ext not in EXECUTABLE_EXTENSIONS:
            continue
        seen = canonical_utc(m.si_created) or canonical_utc(m.si_modified)
        hits.append(IocHit(IocType.FILE_PATH, path, "Disk_MFT_Entries", m.id, seen))
    return hits


def extract_file_paths_from_fs(fs_entries: Iterable) -> List[IocHit]:
    """FILE_PATH IOCs from an ext2/3/4 listing: regular files whose extension is
    an executable / script type (the MFT rule plus Unix suffixes)."""
    hits: List[IocHit] = []
    for e in fs_entries:
        if e.file_type != "file":
            continue
        path = _norm_path(e.full_path)
        if not path:
            continue
        ext = posixpath.splitext(path)[1].lstrip(".").lower()
        if ext not in _FS_EXECUTABLE_EXTENSIONS:
            continue
        seen = canonical_utc(e.created) or canonical_utc(e.modified)
        hits.append(IocHit(IocType.FILE_PATH, path, "Disk_Fs_Entries", e.id, seen))
    return hits


def extract_dll_names(dlls: Iterable) -> List[IocHit]:
    hits: List[IocHit] = []
    for d in dlls:
        name = (d.dll_name or "").strip()
        if not name:
            continue
        hits.append(IocHit(IocType.DLL_NAME, name, "RAM_Dlls", d.id,
                           canonical_utc(d.load_time)))
    return hits


def extract_command_lines(cmdlines: Iterable) -> List[IocHit]:
    hits: List[IocHit] = []
    for cl in cmdlines:
        cmd = (cl.command_line or "").strip()
        if not cmd:
            continue
        # RAM_CommandLines rows are not independently timestamped -> seen_at None
        hits.append(IocHit(IocType.COMMAND_LINE, cmd, "RAM_CommandLines", cl.id, None))
    return hits


_RUN_KEY_RE = re.compile(r"\\Run(Once)?(\\|$)", re.IGNORECASE)


def _is_run_key(entry) -> bool:
    if (entry.artifact or "").lower() in {"run_key", "runonce", "run"}:
        return True
    return bool(_RUN_KEY_RE.search(entry.key_path or ""))


def extract_registry_persistence(registry_entries: Iterable) -> List[IocHit]:
    hits: List[IocHit] = []
    for r in registry_entries:
        if not _is_run_key(r):
            continue
        value = (r.value_data or "").strip()
        if not value:
            continue
        hits.append(IocHit(IocType.REGISTRY_PERSISTENCE_VALUE, value,
                           "Disk_Registry_Entries", r.id,
                           canonical_utc(r.key_last_write)))
    return hits


def is_ip_literal(value: Optional[str]) -> bool:
    try:
        ipaddress.ip_address((value or "").strip().strip("[]"))
    except ValueError:
        return False
    return True


def extract_ips_from_net_connections(aggregates: Iterable[Mapping[str, Any]]) -> List[IocHit]:
    """``aggregates`` from ``NetworkRepository.ip_aggregates``: one entry per
    distinct endpoint IP with its total row count, first / last connection
    start and the ids of its earliest linked rows. The hits reproduce the true
    ``source_count`` and first/last seen while linking at most the capped
    rows."""
    hits: List[IocHit] = []
    for agg in aggregates:
        ip = str(agg["ip"]).strip()
        if not is_meaningful_ip(ip) or not agg["ids"]:
            continue
        hits.extend(_capped_hits(IocType.IP_ADDRESS, ip, "Net_Connections",
                                 agg["ids"], agg["count"], agg["first"], agg["last"]))
    return hits


def _capped_hits(ioc_type, value, table, ids, count, first, last) -> List[IocHit]:
    out = [IocHit(ioc_type, value, table, int(i), None) for i in ids]
    out[0].row_count = max(1, int(count) - len(ids) + 1)
    out[0].seen_at = canonical_utc(first)
    out[-1].seen_at = canonical_utc(last) if len(out) > 1 else out[0].seen_at
    if len(out) == 1 and last and canonical_utc(last) != out[0].seen_at:
        out.append(IocHit(ioc_type, value, table, None, canonical_utc(last), row_count=0))
    return out


class DomainAccumulator:
    """Collects DOMAIN hits while the network tables are streamed in chunks,
    keeping per (domain, table) the row count, first / last time and at most
    :data:`MAX_NETWORK_IOC_LINKS` row ids -- memory tracks distinct names, not
    rows."""

    def __init__(self) -> None:
        self._acc: Dict[tuple, list] = {}

    def add(self, table: str, row_id, raw_name: Optional[str], seen) -> None:
        from app.core.net_dns import is_reverse_lookup_name, normalize_domain
        name = normalize_domain(raw_name)
        if not name or is_ip_literal(name) or is_reverse_lookup_name(name):
            return
        ts = canonical_utc(seen)
        entry = self._acc.get((name, table))
        if entry is None:
            entry = self._acc[(name, table)] = [0, ts, ts, []]
        entry[0] += 1
        if ts and (entry[1] is None or ts < entry[1]):
            entry[1] = ts
        if ts and (entry[2] is None or ts > entry[2]):
            entry[2] = ts
        if row_id is not None and len(entry[3]) < MAX_NETWORK_IOC_LINKS:
            entry[3].append(int(row_id))

    def hits(self) -> List[IocHit]:
        out: List[IocHit] = []
        for (name, table), (count, first, last, ids) in sorted(self._acc.items()):
            if ids:
                out.extend(_capped_hits(IocType.DOMAIN, name, table, ids, count, first, last))
            else:
                out.append(IocHit(IocType.DOMAIN, name, table, None, first, row_count=count))
        return out


# ---------------------------------------------------------------- aggregation
def aggregate(case_id: str, hits: Iterable[IocHit], *, built_at: str) -> List[IOC]:
    """Dedupe by (ioc_type, value); roll up first/last seen + source_count.

    ``source_count`` counts contributing *rows* (one hit == one row), so the
    same value appearing in two rows of the same table counts as 2.
    """
    grouped: Dict[tuple, IOC] = {}
    for h in hits:
        key = (h.ioc_type, h.value)
        ioc = grouped.get(key)
        if ioc is None:
            ioc = IOC(case_id=case_id, ioc_type=h.ioc_type, value=h.value,
                      built_at=built_at)
            grouped[key] = ioc
        ioc.sources.append(h)
        ioc.source_count += h.row_count
        if h.seen_at:
            if ioc.first_seen is None or h.seen_at < ioc.first_seen:
                ioc.first_seen = h.seen_at
            if ioc.last_seen is None or h.seen_at > ioc.last_seen:
                ioc.last_seen = h.seen_at
    # stable, useful order: type then value
    return sorted(grouped.values(), key=lambda i: (i.ioc_type, i.value.lower()))
