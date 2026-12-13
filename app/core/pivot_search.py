"""Pivot Search -- cross-reference any value across the whole case.

Given a value shown anywhere in the app (an IP, a path, a process name, a
command line, a registry value, ...), find every other place that *exact* value
appears: RAM / Disk / Log source rows, IOCs, Findings, Timeline events, MITRE
mappings, Risk-Score components.

**Strictly read-only.** This module only reads. It never writes, updates or
deletes anything, and it adds no database table -- it is a pure query layer over
data the analyzers already produced.

**No fuzzy matching.** Every comparison is exact equality of the *normalized*
value (:func:`normalize_pivot_value`). No similarity, no ranking, no scoring.

Design contract
---------------
* One normalization function, used by every comparison on both search tiers.
* Minimum searchable length (:data:`MIN_PIVOT_LENGTH`) -- a deterministic guard,
  not a judgement call.
* Tier 1 (IOC fast path) and Tier 2 (scoped source-table field scans) produce
  the *same* :class:`PivotMatch` structure; callers never see which tier
  answered.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

__all__ = [
    "MIN_PIVOT_LENGTH",
    "SEARCHABLE_FIELDS",
    "PIVOT_CATEGORIES",
    "normalize_pivot_value",
    "looks_like_ip",
    "PivotValueTooShort",
    "PivotMatch",
    "PivotCategoryGroup",
    "PivotResult",
    "PivotSearch",
]

# A value shorter than this (after normalization) is rejected: short substrings
# match noise across the large tables and produce useless, slow results.
MIN_PIVOT_LENGTH = 3

# For the Log_Events `details` JSON blob only -- a bounded substring scan, so it
# needs a slightly stronger floor than the global one.
_DETAILS_MIN_LENGTH = 4

# ---------------------------------------------------------------------------
# The explicit, documented "searchable fields per table" list (Step 0 audit).
# `kind` drives normalization: "path" (case-insensitive + separator-folded),
# "name" (case-insensitive), "text" (case-insensitive, no separator folding),
# "addr" (exact, only trimmed).  Numeric ids / offsets / ports / hashes / enum
# columns are deliberately absent.
# ---------------------------------------------------------------------------
SEARCHABLE_FIELDS: Dict[str, List[Tuple[str, str, str]]] = {
    # table: [(column, human label, kind), ...]
    "RAM_Processes": [
        ("process_name", "process name", "name"),
    ],
    "RAM_Network_Connections": [
        ("local_addr", "local address", "addr"),
        ("remote_addr", "remote address", "addr"),
        ("process_name", "process name", "name"),
    ],
    "RAM_Dlls": [
        ("process_name", "process name", "name"),
        ("dll_name", "DLL name", "name"),
        ("dll_path", "DLL path", "path"),
    ],
    "RAM_CommandLines": [
        ("process_name", "process name", "name"),
        ("command_line", "command line", "text"),
    ],
    "Disk_MFT_Entries": [
        ("file_name", "file name", "name"),
        ("full_path", "full path", "path"),
    ],
    "Disk_Fs_Entries": [
        ("file_name", "file name", "name"),
        ("full_path", "full path", "path"),
    ],
    "Disk_Prefetch_Entries": [
        ("executable_name", "executable name", "name"),
        ("source_file", "prefetch file", "name"),
        ("referenced_files", "referenced file", "path_json"),
        ("volumes", "volume", "text_json"),
    ],
    "Disk_Registry_Entries": [
        ("hive_name", "hive", "name"),
        ("key_path", "registry key", "path"),
        ("value_name", "value name", "name"),
        ("value_data", "value data", "text"),
    ],
    "Log_Events": [
        ("user", "user", "name"),
        ("computer_or_host", "host", "name"),
        ("provider", "provider", "text"),
        ("channel_or_log", "channel", "text"),
        ("source_file", "source file", "name"),
        ("details", "event details", "json_blob"),   # bounded instr() substring
    ],
    # Network Analyzer (packet captures). Ports / byte counts / flow ids are
    # numeric and excluded, as for every other table.
    "Net_Connections": [
        ("src_ip", "source address", "addr"),
        ("dst_ip", "destination address", "addr"),
    ],
    "Net_Dns_Queries": [
        ("query_name", "DNS query name", "name"),
        ("resolved_ips", "resolved address", "addr_json"),  # exact, per address
        ("client_ip", "DNS client", "addr"),
    ],
    "Net_Http_Requests": [
        ("host", "HTTP Host", "name"),
        ("uri", "request URI", "text"),
        ("user_agent", "User-Agent", "text"),
        ("client_ip", "HTTP client", "addr"),
        ("server_ip", "HTTP server", "addr"),
    ],
    "Net_Tls_Handshakes": [
        ("server_name", "TLS server name (SNI)", "name"),
        ("client_ip", "TLS client", "addr"),
        ("server_ip", "TLS server", "addr"),
    ],
    "Net_Files": [
        ("file_name", "reconstructed file name", "name"),
        ("sha256", "reconstructed file SHA-256", "name"),
    ],
}

# result categories, in display order
PIVOT_CATEGORIES = (
    "RAM", "Disk", "Logs", "Network", "IOCs", "Findings", "Timeline", "MITRE",
    "Risk Score",
)

_SOURCE_TABLE_CATEGORY = {
    "RAM_Processes": "RAM", "RAM_Network_Connections": "RAM",
    "RAM_Dlls": "RAM", "RAM_CommandLines": "RAM",
    "Disk_MFT_Entries": "Disk", "Disk_Prefetch_Entries": "Disk",
    "Disk_Registry_Entries": "Disk", "Disk_Fs_Entries": "Disk",
    "Log_Events": "Logs",
    "Net_Connections": "Network", "Net_Dns_Queries": "Network",
    "Net_Http_Requests": "Network", "Net_Tls_Handshakes": "Network",
    "Net_Files": "Network",
}

_CASE_INSENSITIVE_KINDS = {"path", "name", "text", "path_json", "text_json", "json_blob"}
_SEPARATOR_FOLD_KINDS = {"path", "path_json"}


class PivotValueTooShort(ValueError):
    def __init__(self, value: str) -> None:
        super().__init__(
            f"pivot value {value!r} is shorter than the minimum "
            f"{MIN_PIVOT_LENGTH} characters"
        )
        self.value = value


def looks_like_ip(value: str) -> bool:
    text = (value or "").strip()
    if not text:
        return False
    if text.count(".") == 3 and all(p.isdigit() and len(p) <= 3 for p in text.split(".")):
        return all(0 <= int(p) <= 255 for p in text.split("."))
    return ":" in text and all(
        c in "0123456789abcdefABCDEF:%." for c in text
    ) and text.count(":") >= 2


def normalize_pivot_value(value: object, kind: Optional[str] = None) -> str:
    """The single normalization used by *every* comparison in this feature.

    * strips whitespace and one layer of surrounding quotes
    * for path-like kinds: folds ``/`` to ``\\``, collapses repeats, drops a
      trailing separator
    * for every non-address kind: case-folds (Windows values are
      case-insensitive)
    * addresses (``kind == "addr"``) are only trimmed -- an IPv6 zone id is kept

    ``kind`` is one of the third elements in :data:`SEARCHABLE_FIELDS`, or
    ``None`` when the caller does not know (then a conservative default of
    case-fold + separator-fold is applied, matching how a value picked out of
    the UI is most likely a name or a path).
    """
    text = "" if value is None else str(value)
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1].strip()

    if kind == "addr":
        return text

    fold_sep = kind is None or kind in _SEPARATOR_FOLD_KINDS
    if fold_sep:
        text = text.replace("/", "\\")
        while "\\\\" in text:
            text = text.replace("\\\\", "\\")
        if len(text) > 3 and text.endswith("\\") and not text.endswith(":\\"):
            text = text[:-1]

    if kind is None or kind in _CASE_INSENSITIVE_KINDS:
        text = text.lower()
    return text


def validate_pivot_length(normalized: str) -> None:
    if len(normalized) < MIN_PIVOT_LENGTH:
        raise PivotValueTooShort(normalized)


# ---------------------------------------------------------------- result types
@dataclass
class PivotMatch:
    category: str                 # one of PIVOT_CATEGORIES
    source_table: str             # "RAM_Processes", "IOCs", "Findings", ...
    row_id: int
    matched_field: str            # human: "process name", "value (IOC)", "linked row"
    matched_value: str            # the value AS STORED (may differ in case)
    summary: str                  # one human line of context
    timestamp: Optional[str] = None
    # other values on this row the investigator can pivot to next
    pivotable_values: List[Tuple[str, str]] = field(default_factory=list)
    # provenance note, e.g. "via IOC #862 (DLL_NAME)"
    via: Optional[str] = None

    def key(self) -> Tuple[str, int]:
        return (self.source_table, self.row_id)


@dataclass
class PivotCategoryGroup:
    category: str
    matches: List[PivotMatch] = field(default_factory=list)
    # `total` is exact for structurally-joined categories (Timeline, Findings,
    # MITRE, Risk, IOCs). For the scanned source-row categories it is the count
    # of distinct rows found *within the per-field cap*; `capped` then means
    # "more matches exist -- refine the search" rather than an exact remainder.
    total: int = 0
    capped: bool = False

    @property
    def more(self) -> int:
        return max(0, self.total - len(self.matches))


@dataclass
class PivotResult:
    raw_query: str
    normalized_query: str
    groups: List[PivotCategoryGroup] = field(default_factory=list)
    read_only: bool = True         # always -- stated explicitly
    elapsed_ms: float = 0.0

    @property
    def total_shown(self) -> int:
        return sum(len(g.matches) for g in self.groups)

    @property
    def any_capped(self) -> bool:
        return any(g.capped for g in self.groups)

    @property
    def truncated_categories(self) -> List[str]:
        return [g.category for g in self.groups if g.capped]

    def group(self, category: str) -> Optional[PivotCategoryGroup]:
        return next((g for g in self.groups if g.category == category), None)


def category_for_source_table(source_table: str) -> str:
    return _SOURCE_TABLE_CATEGORY.get(source_table, source_table)


# ---------------------------------------------------------------------------
# Per-table presentation: one-line summary + the other pivotable values on a
# row. Kept here (not in SQL) so it stays beside SEARCHABLE_FIELDS.
# ---------------------------------------------------------------------------
def _clip(v: object, n: int = 120) -> str:
    s = "" if v is None else str(v)
    return s if len(s) <= n else s[: n - 1] + "…"


def _pivotables(source_table: str, row: dict) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for col, label, _kind in SEARCHABLE_FIELDS.get(source_table, []):
        if col in ("details", "referenced_files", "volumes", "resolved_ips"):
            continue
        val = row.get(col)
        if val is None:
            continue
        text = str(val).strip()
        if len(text) >= MIN_PIVOT_LENGTH:
            out.append((label, text))
    # a couple of useful non-"searchable-field" values worth chaining on
    for col, label in (("pid", "PID"), ("remote_port", "remote port"),
                       ("local_port", "local port"), ("windows_event_id", "event ID"),
                       ("dst_port", "destination port"), ("server_port", "server port")):
        if row.get(col) not in (None, "", 0):
            out.append((label, str(row[col])))
    if source_table == "Net_Dns_Queries" and row.get("resolved_ips"):
        import json
        try:
            for ip in json.loads(row["resolved_ips"]) or []:
                out.append(("resolved address", str(ip)))
        except (TypeError, ValueError):
            pass
    # de-dup, preserve order
    seen = set()
    uniq = []
    for lbl, v in out:
        if (lbl, v) not in seen:
            seen.add((lbl, v))
            uniq.append((lbl, v))
    return uniq


def _row_summary(source_table: str, row: dict) -> Tuple[str, Optional[str]]:
    """(one-line summary, timestamp) for a source-table row."""
    if source_table == "RAM_Processes":
        return (f"{row.get('process_name') or '?'}  (PID {row.get('pid')}, "
                f"PPID {row.get('ppid')})  [{(row.get('source_plugin') or '').split('.')[-1]}]",
                row.get("create_time"))
    if source_table == "RAM_Network_Connections":
        return (f"{row.get('protocol') or '?'} {row.get('local_addr')}:{row.get('local_port')}"
                f" → {row.get('remote_addr')}:{row.get('remote_port')} "
                f"({row.get('state') or '?'})"
                + (f"  PID {row.get('pid')} {row.get('process_name')}" if row.get("pid") else ""),
                row.get("created_time"))
    if source_table == "RAM_Dlls":
        return (f"{row.get('dll_name') or '?'}  loaded by {row.get('process_name') or '?'} "
                f"(PID {row.get('pid')})  —  {_clip(row.get('dll_path'))}",
                row.get("load_time"))
    if source_table == "RAM_CommandLines":
        return (f"{row.get('process_name') or '?'} (PID {row.get('pid')}):  "
                f"{_clip(row.get('command_line'))}", None)
    if source_table == "Disk_MFT_Entries":
        return (f"{_clip(row.get('full_path') or row.get('file_name'))}"
                + (" (deleted)" if row.get("is_deleted") else "")
                + (" [dir]" if row.get("is_directory") else ""),
                row.get("si_created") or row.get("si_modified"))
    if source_table == "Disk_Fs_Entries":
        return (f"{_clip(row.get('full_path') or row.get('file_name'))}  "
                f"[{row.get('filesystem') or 'ext'} {row.get('file_type') or '?'}, "
                f"inode {row.get('inode')}]",
                row.get("created") or row.get("modified"))
    if source_table == "Disk_Prefetch_Entries":
        return (f"{row.get('executable_name') or row.get('source_file') or '?'}  "
                f"(run {row.get('run_count')}x)", row.get("last_run_time"))
    if source_table == "Disk_Registry_Entries":
        tgt = "\\".join(x for x in (row.get("key_path"), row.get("value_name")) if x)
        return (f"{_clip(tgt)}" + (f" = {_clip(row.get('value_data'), 60)}"
                                   if row.get("value_data") else ""),
                row.get("key_last_write"))
    if source_table == "Net_Connections":
        dst = row.get("dst_ip") if row.get("dst_port") is None else f"{row.get('dst_ip')}:{row.get('dst_port')}"
        src = row.get("src_ip") if row.get("src_port") is None else f"{row.get('src_ip')}:{row.get('src_port')}"
        return (f"{row.get('protocol') or '?'} {src} → {dst}"
                + (f" ({row['state']})" if row.get("state") else "")
                + f"  [capture connection #{row.get('flow_id')}]", row.get("first_seen"))
    if source_table == "Net_Dns_Queries":
        return (f"DNS {row.get('query_type') or '?'} {row.get('query_name')} from "
                f"{row.get('client_ip')} → {row.get('rcode') or 'no response'}"
                + (f" {_clip(row.get('resolved_ips'), 60)}"
                   if row.get("resolved_ips") not in (None, "", "[]") else ""),
                row.get("timestamp"))
    if source_table == "Net_Http_Requests":
        return (f"HTTP {row.get('method')} {row.get('host') or row.get('server_ip')}"
                f"{_clip(row.get('uri'), 80)} from {row.get('client_ip')} → "
                f"{row.get('status_code') or 'no response'}", row.get("timestamp"))
    if source_table == "Net_Tls_Handshakes":
        return (f"TLS {row.get('server_name') or '(no SNI)'} "
                f"({row.get('server_ip')}:{row.get('server_port')}) from {row.get('client_ip')}",
                row.get("timestamp"))
    if source_table == "Net_Files":
        return (f"{row.get('file_name')} ({row.get('status')}, "
                f"{row.get('size_bytes') or row.get('transferred_bytes') or 0} bytes) via "
                f"{_clip(row.get('uri'), 60)}", row.get("timestamp"))
    if source_table == "Log_Events":
        return (f"{_clip(row.get('summary') or 'log event')}  "
                f"[{row.get('channel_or_log') or row.get('source') or '?'}"
                + (f" EID {row['windows_event_id']}" if row.get("windows_event_id") else "")
                + "]",
                row.get("timestamp"))
    return (_clip(str(row)), None)


# ---------------------------------------------------------------------------
# Orchestrator -- ties normalization + the repository + result assembly.
# Read-only: search() never writes and holds no state between calls.
# ---------------------------------------------------------------------------
_CAP_SHOWN = 50

# value_type hint (optional, from the UI) -> normalization kind
_KIND_FOR_VALUE_TYPE = {
    "IP": "addr", "IP_ADDRESS": "addr", "ADDR": "addr",
    "REMOTE_ADDR": "addr", "LOCAL_ADDR": "addr",
    "PATH": "path", "FILE_PATH": "path", "DLL_PATH": "path",
    "FULL_PATH": "path", "KEY_PATH": "path",
    "PROCESS_NAME": "name", "DLL_NAME": "name", "FILE_NAME": "name",
    "USER": "name", "HOST": "name", "COMPUTER_OR_HOST": "name",
    "COMMAND_LINE": "text", "VALUE_DATA": "text",
    "DOMAIN": "name", "SERVER_NAME": "name", "QUERY_NAME": "name",
}
_KIND_FOR_IOC_TYPE = {
    "IP_ADDRESS": "addr", "FILE_PATH": "path", "DLL_NAME": "name",
    "COMMAND_LINE": "text", "REGISTRY_PERSISTENCE_VALUE": "text",
    "DOMAIN": "name",
}


class PivotSearch:
    def __init__(self, db) -> None:
        from app.db.repositories.pivot_repository import PivotRepository
        self._repo = PivotRepository(db)

    def search(self, case_id: str, value: object,
               value_type: Optional[str] = None) -> "PivotResult":
        raw = "" if value is None else str(value)
        kind_hint = _KIND_FOR_VALUE_TYPE.get((value_type or "").upper())
        norm = normalize_pivot_value(raw, kind_hint)
        validate_pivot_length(norm)

        import time as _t
        _start = _t.perf_counter()
        result = PivotResult(raw_query=raw.strip(), normalized_query=norm)
        ev_ids = self._repo.evidence_ids_for_case(case_id)

        matched_rows: Dict[Tuple[str, int], PivotMatch] = {}
        capped_categories: set = set()   # source-row categories that hit a field cap

        # -- Tier 1: IOC fast path (normalized -> catches case variants) --
        ioc_ids: List[int] = []
        ioc_matches: List[PivotMatch] = []
        _norm_raw_by_kind = {
            k: normalize_pivot_value(raw, k) for k in ("addr", "path", "name", "text")
        }
        for ioc in self._repo.all_iocs_for_case(case_id):
            ik = _KIND_FOR_IOC_TYPE.get(ioc["ioc_type"], "text")
            if normalize_pivot_value(ioc["value"], ik) == _norm_raw_by_kind[ik]:
                ioc_ids.append(ioc["ioc_id"])
                ioc_matches.append(PivotMatch(
                    category="IOCs", source_table="IOCs", row_id=ioc["ioc_id"],
                    matched_field="IOC value", matched_value=ioc["value"],
                    summary=(f"{ioc['ioc_type']}  ·  "
                             f"{ioc['source_count']} contributing row(s)"),
                    timestamp=ioc.get("first_seen"),
                    pivotable_values=[("IOC value", ioc["value"])],
                ))
        # expand ioc_sources (indexed, pre-computed) -- batched by table, and
        # capped per table like the Tier-2 scans so one hot IOC (e.g. a DLL in
        # 500 processes) can't dominate the result.
        src_by_table: Dict[str, list] = {}
        for src in self._repo.ioc_sources(ioc_ids):
            src_by_table.setdefault(src["source_table"], []).append(src)
        for table, srcs in src_by_table.items():
            ids = [s["source_row_id"] for s in srcs[:_CAP_SHOWN]]
            rows_by_id = {r.get("id"): r for r in self._repo.rows_by_ids(table, ids)}
            for s in srcs[:_CAP_SHOWN]:
                self._merge_row(
                    matched_rows, table, s["source_row_id"],
                    matched_field=None, matched_value=raw.strip(),
                    via=f"IOC #{s['ioc_id']}",
                    prefetched=rows_by_id.get(s["source_row_id"], {}))
            if len(srcs) > _CAP_SHOWN:
                capped_categories.add(category_for_source_table(table))

        # -- Tier 2: scoped source-table field scans --------------------
        for table, fields in SEARCHABLE_FIELDS.items():
            for column, label, kind in fields:
                hit_cap = self._scan_field(
                    matched_rows, ev_ids, table, column, label, kind, raw)
                if hit_cap:
                    capped_categories.add(category_for_source_table(table))

        # -- source-row groups (RAM / Disk / Logs) --------------------
        by_cat: Dict[str, List[PivotMatch]] = {}
        for m in matched_rows.values():
            by_cat.setdefault(m.category, []).append(m)
        for cat in ("RAM", "Disk", "Logs", "Network"):
            rows = sorted(by_cat.get(cat, []),
                          key=lambda m: (m.source_table, m.timestamp or "", m.row_id))
            if rows:
                shown = rows[:_CAP_SHOWN]
                capped = (cat in capped_categories) or len(rows) > len(shown)
                # when capped, `total` is not exact (it is the distinct count
                # found within the per-field cap) -- report only what is shown
                # and let `capped` carry the "more exist, refine" signal.
                result.groups.append(PivotCategoryGroup(
                    category=cat, matches=shown,
                    total=len(shown) if capped else len(rows), capped=capped))

        if ioc_matches:
            result.groups.append(PivotCategoryGroup(
                category="IOCs", matches=ioc_matches[:_CAP_SHOWN],
                total=len(ioc_matches), capped=len(ioc_matches) > _CAP_SHOWN))

        # -- derived categories -------------------------------------
        refs = [m.key() for m in matched_rows.values()]
        self._add_derived(result, case_id, refs, ioc_ids)
        result.groups.sort(key=lambda g: PIVOT_CATEGORIES.index(g.category))
        result.elapsed_ms = (_t.perf_counter() - _start) * 1000
        return result

    # -- internals ------------------------------------------------
    _CAP = 51   # keep in sync with PivotRepository._CAP

    def _scan_field(self, matched_rows, ev_ids, table, column, label, kind, raw) -> bool:
        """Scan one (table, column); returns True if the per-field cap was hit
        (=> "more matches exist, refine")."""
        if not ev_ids:
            return False
        sep = "\\"
        if kind == "json_blob":
            needle = normalize_pivot_value(raw, "text")
            if len(needle) < _DETAILS_MIN_LENGTH:
                return False
            rows = self._repo.substr_ci(table, column, needle, ev_ids)
        elif kind in ("path_json", "text_json"):
            needle = normalize_pivot_value(
                raw, "path" if kind == "path_json" else "text")
            if len(needle) < MIN_PIVOT_LENGTH:
                return False
            rows = self._repo.substr_ci(table, column, needle, ev_ids)
        elif kind == "addr_json":
            # a JSON list of addresses: bounded substring probe, then an EXACT
            # per-address comparison ("10.0.0.1" must not match "10.0.0.12")
            needle = normalize_pivot_value(raw, "addr")
            if len(needle) < MIN_PIVOT_LENGTH:
                return False
            import json
            rows = []
            for r in self._repo.substr_ci(table, column, needle.lower(), ev_ids):
                try:
                    values = json.loads(r.get(column) or "[]")
                except (TypeError, ValueError):
                    continue
                if any(normalize_pivot_value(v, "addr").lower() == needle.lower()
                       for v in values):
                    rows.append(r)
        elif table == "Disk_Fs_Entries" and column == "full_path":
            # ext paths are stored POSIX-style ('/etc/passwd'); the normalized
            # needle uses '\', so compare in the stored form
            needle = normalize_pivot_value(raw, "path").replace("\\", "/")
            if len(needle) < MIN_PIVOT_LENGTH:
                return False
            rows = self._repo.exact_ci(table, column, needle, ev_ids)
        elif table == "Disk_MFT_Entries" and column == "full_path":
            needle = normalize_pivot_value(raw, "path")
            base = needle.rsplit(sep, 1)[-1]
            if len(base) < MIN_PIVOT_LENGTH:
                return False
            rows = [r for r in self._repo.mft_by_basename(base, ev_ids)
                    if normalize_pivot_value(r.get("full_path"), "path") == needle]
        else:
            needle = normalize_pivot_value(raw, kind)
            if len(needle) < MIN_PIVOT_LENGTH:
                return False
            rows = self._repo.exact_ci(table, column, needle, ev_ids)

        for row in rows[:_CAP_SHOWN]:
            self._merge_row(matched_rows, table, row.get("id"),
                            matched_field=label,
                            matched_value=str(row.get(column) or raw.strip()),
                            prefetched=row)
        return len(rows) >= self._CAP

    def _merge_row(self, matched_rows, table, row_id, *, matched_field,
                   matched_value, via=None, prefetched=None):
        if row_id is None:
            return
        key = (table, int(row_id))
        existing = matched_rows.get(key)
        if existing is not None:
            if matched_field and matched_field not in existing.matched_field:
                existing.matched_field += f", {matched_field}"
            if via and not existing.via:
                existing.via = via
            return
        row = prefetched
        if row is None:
            got = self._repo.rows_by_ids(table, [row_id])
            row = got[0] if got else {}
        summary, ts = _row_summary(table, row)
        matched_rows[key] = PivotMatch(
            category=category_for_source_table(table), source_table=table,
            row_id=int(row_id), matched_field=matched_field or "linked row",
            matched_value=matched_value, summary=summary, timestamp=ts,
            pivotable_values=_pivotables(table, row), via=via)

    def _add_derived(self, result, case_id, refs, ioc_ids):
        link_rows = self._repo.findings_for_rows(case_id, refs)
        finding_ids = sorted({r["finding_id"] for r in link_rows})
        if finding_ids:
            meta = {f["finding_id"]: f for f in self._repo.findings_by_ids(finding_ids)}
            fm = []
            for fid in finding_ids:
                f = meta.get(fid, {})
                n = sum(1 for r in link_rows if r["finding_id"] == fid)
                fm.append(PivotMatch(
                    category="Findings", source_table="Findings", row_id=fid,
                    matched_field=f"linked to {n} matching row(s)",
                    matched_value=result.raw_query,
                    summary=f"[{f.get('severity')}] {f.get('title') or '(finding)'}",
                    timestamp=f.get("created_at")))
            result.groups.append(PivotCategoryGroup(
                category="Findings", matches=fm[:_CAP_SHOWN], total=len(fm),
                capped=len(fm) > _CAP_SHOWN))

        tl_total = self._repo.timeline_count_for_rows(case_id, refs)
        if tl_total:
            tl = self._repo.timeline_for_rows(case_id, refs, cap=_CAP_SHOWN + 1)
            tm = [PivotMatch(
                category="Timeline", source_table="Timeline_Events",
                row_id=r["timeline_event_id"],
                matched_field=f"event for a matching {r['source_table']} row",
                matched_value=result.raw_query,
                summary=f"{r['event_type']}  ·  {_clip(r['summary'], 100)}",
                timestamp=r["timestamp"]) for r in tl[:_CAP_SHOWN]]
            result.groups.append(PivotCategoryGroup(
                category="Timeline", matches=tm, total=tl_total,
                capped=tl_total > len(tm)))

        mitre = self._repo.mitre_for(case_id, finding_ids, ioc_ids)
        if mitre:
            mm = [PivotMatch(
                category="MITRE", source_table="MITRE_Mappings", row_id=r["mapping_id"],
                matched_field=("via a matching finding" if r["finding_id"] in finding_ids
                               else "via a matching IOC"),
                matched_value=result.raw_query,
                summary=f"{r['technique_id']}  {r['technique_name']}  ·  {r['tactic']}")
                for r in mitre]
            result.groups.append(PivotCategoryGroup(
                category="MITRE", matches=mm, total=len(mm)))

        comps = self._repo.risk_components_for(
            case_id, finding_ids, ioc_ids, [r["mapping_id"] for r in mitre], refs)
        if comps:
            cm = [PivotMatch(
                category="Risk Score", source_table="Risk_Score_Components",
                row_id=r["component_id"],
                matched_field="score component linked to a match",
                matched_value=result.raw_query,
                summary=f"{r['component_key']} (+{r['points']})  ·  "
                        f"{_clip(r['reason'], 90)}")
                for r in comps]
            result.groups.append(PivotCategoryGroup(
                category="Risk Score", matches=cm, total=len(cm)))
