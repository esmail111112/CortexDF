"""Corroborating-evidence search for Attack-Chain nodes.

An **additive, clearly-separated** second evidence category. It does NOT change
how ``MITRE_Mappings`` are created (Stage 7 rules are untouched) and does NOT
change what counts as a node's *triggering* evidence
(``finding_sources`` / ``ioc_sources`` stays the source of truth for that).

What it adds: for a chain node, take the identifying artifact from each
triggering row (a service image name, the PowerShell binary, a Run-key target
path, a scheduled-task action) and **deterministically search the other
analyzers' tables for that exact value within a fixed time window** around the
triggering event. Any hit is *corroborating* evidence -- circumstantial,
time-proximate, independent of the original detection.

Exact-match only. Values are normalized through
``app.core.pivot_search.normalize_pivot_value`` (the one comparison function in
the codebase). No fuzzy / probabilistic matching, no "how similar" scoring: a
row either matches the rule or it does not.

Step-0 audit outcome -- which techniques get a rule and why:

  * T1059.001 (PowerShell)      -- YES. ``powershell.exe`` / ``pwsh.exe`` is the
                                   rule's own fixed identifier; a Sysmon EID 1
                                   trigger also carries ``details.Image``.
  * T1543.003 (Service creation) -- YES. EID 7045 ``details.ImagePath`` gives the
                                   service binary; ``details.ServiceName`` too.
  * T1547.001 (Registry persist.) -- YES. The IOC ``value`` *is* the Run-key
                                   target path.
  * T1053.005 (Scheduled Task)   -- CONDITIONAL. EID 4698 ``details.TaskContent``
                                   XML has ``<Command>``; EID 106 has only a task
                                   name (no action path) -> no key, honest no-op.
  * T1562.001 (Defender disabled) -- NO. 5001/5010/5012 carry no process / image
                                   / actor artifact. Nothing to search for.
  * T1110 (Brute Force)          -- NO. A 4625 burst is fundamentally log-only;
                                   a network connection from the same IP is a
                                   different thing, not corroboration of the
                                   authentication attempts.

Network Analyzer (packet captures) -- the network-observable signatures added
to the rules above. Each is still an exact match of an artifact taken from the
triggering row, still time-bounded to the same window:

  * a host or IP address written INTO the triggering command -- a URL's host,
    a UNC path's host, or a bare IPv4 literal in a service
    ImagePath, Run-key value, scheduled-task action, or PowerShell command line
    / script block -- seen as a DNS query name, an HTTP Host, a TLS SNI or a
    connection's destination address. This is how a beacon or download in a
    capture corroborates a persistence / execution step: through the address
    the step itself names, never through time proximity alone.
  * the persistence binary's own file name (service / Run key / task) as the
    last path segment of an HTTP request, or as a reconstructed HTTP object --
    the executable arriving over the network near the time it was installed.
  * T1059.001 only: PowerShell's own web User-Agent token (``PowerShell/`` --
    ``Invoke-WebRequest`` / ``Invoke-RestMethod`` send ``WindowsPowerShell/5.x``
    or ``PowerShell/7.x`` by default) in an HTTP request.

T1046 (Network Service Discovery, from the Network Analyzer's port-scan
Finding) has no rule: its triggering rows ARE network rows, and no other
analyzer records a scan.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from app.core.pivot_search import normalize_pivot_value

__all__ = [
    "CORROBORATION_SEARCH_WINDOW",
    "CORROBORATION_DISCLAIMER_LINE",
    "CorroboratingMatch",
    "SearchRule",
    "RULES",
    "technique_has_rule",
    "extract_image_basename",
    "extract_task_command",
    "CorroborationSearcher",
]

# One place, one constant. A tight window on purpose: a service installed in
# July and a process seen in an August memory image are NOT time-proximate
# corroboration -- and a window wide enough to "match" them would just
# manufacture false corroboration from ordinary background activity.
CORROBORATION_SEARCH_WINDOW = timedelta(minutes=10)

# A rollup Finding can name many triggering rows (the real case's service-creation
# Finding covers 79 installs over 8 months -- not one attack). Searching every
# one for time-proximate corroboration is wasteful; the earliest N by timestamp
# are a defensible, bounded sample.
MAX_TRIGGER_ROWS_SEARCHED = 30

CORROBORATION_DISCLAIMER_LINE = (
    "A step's corroboration count may include time-proximate matches found by "
    "searching other evidence sources for the same artifact within "
    f"\u00b1{int(CORROBORATION_SEARCH_WINDOW.total_seconds() // 60)} minutes. "
    "That is circumstantial, not the original detection, and a step further "
    "from certainty than the triggering evidence."
)

_CANON_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"

# per source table: the timestamp column(s) a corroborating row is bounded by.
# EVERY corroborating match must have a resolvable in-window timestamp -- a row
# we cannot place in time is not "time-proximate" and does not corroborate.
_WINDOW_TS_COLUMNS: Dict[str, Tuple[str, ...]] = {
    "RAM_Processes": ("create_time", "exit_time"),
    "RAM_Dlls": ("load_time",),
    "RAM_Network_Connections": ("created_time",),
    "Disk_MFT_Entries": ("si_created", "si_modified"),
    "Disk_Prefetch_Entries": ("last_run_time",),
    "Disk_Registry_Entries": ("key_last_write",),
    "Log_Events": ("timestamp",),
    # RAM_CommandLines rows are NOT independently timestamped: their effective
    # time is that of the owning process (resolved via `pid`). Handled specially
    # in the searcher -- a command line with no matching process, or whose
    # process was created outside the window, does not count.
    "RAM_CommandLines": ("__via_pid__",),
    # Network Analyzer tables (packet captures)
    "Net_Connections": ("first_seen",),
    "Net_Dns_Queries": ("timestamp",),
    "Net_Http_Requests": ("timestamp",),
    "Net_Tls_Handshakes": ("timestamp",),
    "Net_Files": ("timestamp",),
}


@dataclass
class CorroboratingMatch:
    """A row found by the corroboration search -- kept strictly separate from a
    node's triggering evidence."""
    source_table: str
    source_row_id: int
    timestamp: Optional[str]
    matched_field: str        # "process_name", "file_name", "Image", ...
    matched_value: str        # value as stored (may differ in case)
    search_key: str           # the normalized artifact we searched for
    from_trigger: Tuple[str, int]   # (source_table, source_row_id) that seeded this

    def key(self) -> Tuple[str, int]:
        return (self.source_table, self.source_row_id)


@dataclass(frozen=True)
class _Target:
    table: str
    column: str
    mode: str                 # "eq" | "path_token" | "json_eq" | "uri_basename" | "host_eq" | "contains"
    field_label: str
    json_key: Optional[str] = None    # for mode == "json_eq"


@dataclass(frozen=True)
class SearchRule:
    technique_id: str
    description: str
    # extract 0+ normalized search keys from ONE triggering row.
    # `row` is the full source-table row dict; `parsed_details` is its details
    # JSON already decoded (or {}).
    key_fn: Callable[[dict, dict], List[str]]
    targets: Tuple[_Target, ...]


# ---------------------------------------------------------------- parsers
_LEADER = re.compile(r"^(?:\\\?\?\\|\\SystemRoot\\|system32\\|System32\\)", re.I)
_EXE_TAIL = re.compile(r"(.+?\.(?:exe|sys|dll|com|scr|bat|ps1|cmd))\b", re.I)


def extract_image_basename(image_path: Optional[str]) -> Optional[str]:
    """'"C:\\...\\BraveUpdate.exe" /svc' -> 'braveupdate.exe' ;
    '\\SystemRoot\\System32\\drivers\\wintun.sys' -> 'wintun.sys'."""
    if not image_path:
        return None
    text = str(image_path).strip()
    # a leading quoted segment is the executable; the rest is arguments
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 0:
            text = text[1:end]
    text = text.strip().strip('"')
    text = _LEADER.sub("", text)
    tail = re.split(r"[\\/]", text)[-1].strip().strip('"')
    m = _EXE_TAIL.match(tail)
    if m:
        tail = m.group(1)
    else:
        # no known extension -> take up to first space (drivers rarely have args)
        tail = tail.split(" ", 1)[0]
    tail = tail.strip()
    return normalize_pivot_value(tail, "name") if tail else None


def extract_full_image_path(image_path: Optional[str]) -> Optional[str]:
    """The normalized full path of the executable in an ImagePath / Run-key
    value (quotes + trailing args stripped)."""
    if not image_path:
        return None
    text = str(image_path).strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 0:
            text = text[1:end]
    text = text.strip().strip('"')
    text = re.sub(r"^\\\?\?\\", "", text)
    # drop args that follow a recognised executable extension
    m = re.match(r"(.+?\.(?:exe|com|bat|cmd|scr|ps1))\b", text, re.I)
    if m:
        text = m.group(1)
    return normalize_pivot_value(text, "path") if text else None


_TASK_CMD_RE = re.compile(r"<Command>\s*([^<]+?)\s*</Command>", re.I)


def extract_task_command(task_content: Optional[str]) -> Optional[str]:
    """The ``<Command>`` action path from a scheduled-task XML blob (EID 4698).
    EID 106 has no such field -> None."""
    if not task_content:
        return None
    m = _TASK_CMD_RE.search(str(task_content))
    if not m:
        return None
    raw = m.group(1).strip().strip('"')
    # expand a couple of the common env vars deterministically? no -- keep exact.
    return raw or None


# ---------------------------------------------------------------- key fns
def _powershell_keys(row: dict, details: dict) -> List[str]:
    keys = {"powershell.exe", "pwsh.exe"}
    img = details.get("Image")
    b = extract_image_basename(img) if img else None
    if b:
        keys.add(b)
    return sorted(keys)


def _service_keys(row: dict, details: dict) -> List[str]:
    out: List[str] = []
    b = extract_image_basename(details.get("ImagePath"))
    if b:
        out.append(b)
    return out


def _service_full_path_keys(row: dict, details: dict) -> List[str]:
    p = extract_full_image_path(details.get("ImagePath"))
    return [p] if p else []


def _registry_keys(row: dict, details: dict) -> List[str]:
    # the triggering row here is a Disk_Registry_Entries row; its value_data is
    # the Run-key target. (The IOC value == value_data.)
    val = row.get("value_data") or row.get("_ioc_value")
    out: List[str] = []
    full = extract_full_image_path(val)
    if full:
        out.append(full)
    b = extract_image_basename(val)
    if b and b not in out:
        out.append(b)
    return out


def _task_keys(row: dict, details: dict) -> List[str]:
    cmd = extract_task_command(details.get("TaskContent"))
    if not cmd:
        return []
    out: List[str] = []
    full = extract_full_image_path(cmd)
    if full:
        out.append(full)
    b = extract_image_basename(cmd)
    if b and b not in out:
        out.append(b)
    return out


_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://([^\s\"'<>/\\?#]+)")
_UNC_RE = re.compile(r"(?:^|[\s\"'=(])\\\\([A-Za-z0-9][A-Za-z0-9.\-]*)\\")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_network_indicators(text: Optional[str]) -> List[str]:
    """Hosts and IP addresses written into a command / path / script: a URL's
    host, a UNC path's host, a bare IPv4 literal. Normalized (case-folded, no
    port, no brackets). Loopback / unspecified addresses are not indicators."""
    if not text:
        return []
    out: List[str] = []

    def _add(v: str) -> None:
        v = v.strip().strip("[]").rstrip(".").lower()
        if "@" in v:                          # user:pass@host
            v = v.rsplit("@", 1)[1]
        if v.count(":") == 1:                 # host:port
            v = v.split(":", 1)[0]
        if len(v) < 3 or v in out:
            return
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            if "." in v:                      # a name, not a single label
                out.append(v)
            return
        if not (ip.is_loopback or ip.is_unspecified):
            out.append(v)

    text = str(text)
    for m in _URL_RE.finditer(text):
        _add(m.group(1))
    for m in _UNC_RE.finditer(text):
        _add(m.group(1))
    for m in _IPV4_RE.finditer(text):
        _add(m.group(0))
    return out


def _command_text_fields(row: dict, details: dict) -> List[str]:
    fields = [details.get(k) for k in ("ImagePath", "CommandLine", "ScriptBlockText",
                                         "TaskContent")]
    fields += [row.get("value_data"), row.get("_ioc_value")]
    return [f for f in fields if f]


def _network_indicator_keys(row: dict, details: dict) -> List[str]:
    keys: List[str] = []
    for text in _command_text_fields(row, details):
        for k in extract_network_indicators(text):
            if k not in keys:
                keys.append(k)
    return keys


def _persistence_basename_keys(row: dict, details: dict) -> List[str]:
    """The persistence binary's file name (service / Run key / task action)."""
    for source in (details.get("ImagePath"), row.get("value_data"), row.get("_ioc_value"),
                   extract_task_command(details.get("TaskContent"))):
        b = extract_image_basename(source) if source else None
        if b:
            return [b]
    return []


def _powershell_ua_keys(row: dict, details: dict) -> List[str]:
    return ["powershell/"]


# ---------------------------------------------------------------- rule table
_NAME_TARGETS = (
    _Target("RAM_Processes", "process_name", "eq", "process_name"),
    _Target("RAM_CommandLines", "process_name", "eq", "process_name"),
    _Target("Disk_MFT_Entries", "file_name", "eq", "file_name"),
    _Target("Disk_Prefetch_Entries", "executable_name", "eq", "executable_name"),
)
_PATH_TARGETS = (
    _Target("RAM_CommandLines", "command_line", "path_token", "command_line"),
    _Target("Disk_MFT_Entries", "full_path", "eq", "full_path"),
    _Target("Log_Events", "details", "json_eq", "Sysmon Image", json_key="Image"),
)

_NETWORK_HOST_TARGETS = (
    _Target("Net_Dns_Queries", "query_name", "eq", "DNS query name"),
    _Target("Net_Http_Requests", "host", "host_eq", "HTTP Host"),
    _Target("Net_Tls_Handshakes", "server_name", "eq", "TLS server name (SNI)"),
    _Target("Net_Connections", "dst_ip", "eq", "connection destination"),
)
_NETWORK_FILE_TARGETS = (
    _Target("Net_Http_Requests", "uri", "uri_basename", "HTTP request file name"),
    _Target("Net_Files", "file_name", "eq", "reconstructed HTTP object name"),
)
_NETWORK_HOST_RULE_TEXT = ("A host / IP address written into the triggering command "
                           "seen in the packet capture (DNS / HTTP / TLS / connection)")
_NETWORK_FILE_RULE_TEXT = ("The persistence binary's file name transferred over HTTP "
                           "in the packet capture")

RULES: Dict[str, List[SearchRule]] = {
    "T1059.001": [
        SearchRule(
            "T1059.001",
            "PowerShell binary (powershell.exe / pwsh.exe) seen running or on disk",
            _powershell_keys,
            _NAME_TARGETS + (
                _Target("Log_Events", "details", "json_eq", "Sysmon Image",
                        json_key="Image"),
            ),
        ),
        SearchRule("T1059.001", _NETWORK_HOST_RULE_TEXT, _network_indicator_keys,
                   _NETWORK_HOST_TARGETS),
        SearchRule(
            "T1059.001",
            "PowerShell's own web User-Agent (Invoke-WebRequest / Invoke-RestMethod) "
            "in an HTTP request",
            _powershell_ua_keys,
            (_Target("Net_Http_Requests", "user_agent", "contains", "HTTP User-Agent"),),
        ),
    ],
    "T1543.003": [
        SearchRule(
            "T1543.003",
            "The service's own executable seen running, on disk, or executed",
            _service_keys,
            _NAME_TARGETS,
        ),
        SearchRule(
            "T1543.003",
            "The service's full image path seen in a command line / Sysmon event",
            _service_full_path_keys,
            _PATH_TARGETS,
        ),
        SearchRule("T1543.003", _NETWORK_HOST_RULE_TEXT, _network_indicator_keys,
                   _NETWORK_HOST_TARGETS),
        SearchRule("T1543.003", _NETWORK_FILE_RULE_TEXT, _persistence_basename_keys,
                   _NETWORK_FILE_TARGETS),
    ],
    "T1547.001": [
        SearchRule(
            "T1547.001",
            "The Run-key target path / executable seen running, on disk, or executed",
            _registry_keys,
            _NAME_TARGETS + _PATH_TARGETS,
        ),
        SearchRule("T1547.001", _NETWORK_HOST_RULE_TEXT, _network_indicator_keys,
                   _NETWORK_HOST_TARGETS),
        SearchRule("T1547.001", _NETWORK_FILE_RULE_TEXT, _persistence_basename_keys,
                   _NETWORK_FILE_TARGETS),
    ],
    "T1053.005": [
        SearchRule(
            "T1053.005",
            "The scheduled task's <Command> action seen running, on disk, or executed",
            _task_keys,
            _NAME_TARGETS + _PATH_TARGETS,
        ),
        SearchRule("T1053.005", _NETWORK_HOST_RULE_TEXT, _network_indicator_keys,
                   _NETWORK_HOST_TARGETS),
        SearchRule("T1053.005", _NETWORK_FILE_RULE_TEXT, _persistence_basename_keys,
                   _NETWORK_FILE_TARGETS),
    ],
    # T1562.001, T1110 -- deliberately absent (Step 0). No rule == existing
    # single-source behaviour, an honest outcome.
}


def technique_has_rule(technique_id: str) -> bool:
    return technique_id in RULES


# ---------------------------------------------------------------- searcher
def _parse(ts: str) -> Optional[datetime]:
    try:
        return datetime.strptime(ts, _CANON_FMT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _fmt(dt: datetime) -> str:
    return dt.strftime(_CANON_FMT)


class CorroborationSearcher:
    """Read-only. Runs the deterministic search rules for one node."""

    def __init__(self, db, *, window: timedelta = CORROBORATION_SEARCH_WINDOW) -> None:
        from app.db.repositories.corroboration_repository import CorroborationRepository
        self._repo = CorroborationRepository(db)
        self._window = window

    def search(
        self, case_id: str, technique_id: str,
        trigger_rows: Sequence[dict],
    ) -> List[CorroboratingMatch]:
        """``trigger_rows``: the node's triggering rows, each a dict with at
        least ``_table``, ``_row_id``, ``_timestamp`` and the row's own columns
        (+ ``_details`` decoded). Returns distinct corroborating matches."""
        rules = RULES.get(technique_id)
        if not rules:
            return []

        ev_ids = self._repo.evidence_ids_for_case(case_id)
        if not ev_ids:
            return []

        found: Dict[Tuple[str, int], CorroboratingMatch] = {}
        trigger_keys = {(r["_table"], r["_row_id"]) for r in trigger_rows}

        # bounded sample: earliest-by-time triggering rows (a huge rollup Finding
        # is not one attack -- see MAX_TRIGGER_ROWS_SEARCHED).
        ordered = sorted(trigger_rows, key=lambda r: r.get("_timestamp") or "~")
        for trow in ordered[:MAX_TRIGGER_ROWS_SEARCHED]:
            center = _parse(trow.get("_timestamp") or "")
            if center is None:
                continue
            lo, hi = _fmt(center - self._window), _fmt(center + self._window)
            self._ev_ids = ev_ids
            details = trow.get("_details") or {}

            for rule in rules:
                for raw_key in rule.key_fn(trow, details):
                    if not raw_key or len(raw_key) < 3:
                        continue
                    for tgt in rule.targets:
                        for row in self._run_target(tgt, raw_key, ev_ids, lo, hi):
                            rid = row.get("id")
                            if rid is None:
                                continue
                            k = (tgt.table, int(rid))
                            if k in trigger_keys or k in found:
                                continue
                            found[k] = CorroboratingMatch(
                                source_table=tgt.table, source_row_id=int(rid),
                                timestamp=self._row_ts(tgt.table, row),
                                matched_field=tgt.field_label,
                                matched_value=self._matched_value(tgt, row),
                                search_key=raw_key,
                                from_trigger=(trow["_table"], trow["_row_id"]),
                            )
        return sorted(found.values(), key=lambda m: (m.source_table, m.timestamp or "", m.source_row_id))

    # -- one (target, key) --------------------------------------------
    def _run_target(self, tgt: _Target, key: str, ev_ids, lo, hi) -> List[dict]:
        ts_cols = _WINDOW_TS_COLUMNS.get(tgt.table, ())
        rows: List[dict]
        if tgt.mode == "eq":
            rows = self._repo.exact_in_window(
                tgt.table, tgt.column, key, ev_ids, ts_cols, lo, hi)
            return self._time_gate(tgt.table, rows, ev_ids, lo, hi)
        if tgt.mode == "json_eq":
            rows = [
                r for r in self._repo.rows_in_window(tgt.table, ev_ids, ts_cols, lo, hi)
                if normalize_pivot_value(
                    self._json_get(r.get(tgt.column), tgt.json_key), "path"
                ) == key
                or normalize_pivot_value(
                    _basename(self._json_get(r.get(tgt.column), tgt.json_key)), "name"
                ) == key
            ]
            return self._time_gate(tgt.table, rows, ev_ids, lo, hi)
        if tgt.mode == "path_token":
            out = []
            for r in self._repo.rows_in_window(tgt.table, ev_ids, ts_cols, lo, hi):
                for tok in _command_tokens(r.get(tgt.column)):
                    if normalize_pivot_value(tok, "path") == key:
                        out.append(r)
                        break
            return self._time_gate(tgt.table, out, ev_ids, lo, hi)
        if tgt.mode in ("uri_basename", "host_eq", "contains"):
            probe = {
                "uri_basename": lambda v: normalize_pivot_value(_uri_basename(v), "name") == key,
                "host_eq": lambda v: _host_key(v) == key,
                "contains": lambda v: key in normalize_pivot_value(v, "text"),
            }[tgt.mode]
            rows = [r for r in self._repo.rows_in_window(tgt.table, ev_ids, ts_cols, lo, hi)
                    if r.get(tgt.column) and probe(r.get(tgt.column))]
            return self._time_gate(tgt.table, rows, ev_ids, lo, hi)
        return []

    def _time_gate(self, table: str, rows, ev_ids, lo, hi) -> List[dict]:
        """Every corroborating match must sit in the window. SQL already bounds
        tables with real ts columns; this enforces it for the ones resolved in
        Python (currently RAM_CommandLines -> owning process's create_time)."""
        real = [c for c in _WINDOW_TS_COLUMNS.get(table, ()) if not c.startswith("__")]
        if real:
            return list(rows)   # SQL already gated
        out = []
        for r in rows:
            t = self._resolved_ts(table, r, ev_ids)
            if t is not None and lo <= t <= hi:
                r["__resolved_ts"] = t
                out.append(r)
        return out

    def _resolved_ts(self, table: str, row: dict, ev_ids) -> Optional[str]:
        if table == "RAM_CommandLines":
            from app.core.timeutil import canonical_utc
            return canonical_utc(self._repo.ram_process_time(ev_ids, row.get("pid")))
        return None

    def _row_ts(self, table: str, row: dict) -> Optional[str]:
        if row.get("__resolved_ts"):
            return row["__resolved_ts"]
        from app.core.timeutil import canonical_utc
        for col in _WINDOW_TS_COLUMNS.get(table, ()):
            if col.startswith("__"):
                continue
            v = row.get(col)
            if v:
                n = canonical_utc(v)
                if n:
                    return n
        return None

    @staticmethod
    def _json_get(raw, key):
        import json
        if not raw:
            return None
        try:
            d = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            return None
        return d.get(key) if isinstance(d, dict) else None

    @staticmethod
    def _matched_value(tgt: _Target, row: dict) -> str:
        if tgt.mode == "json_eq":
            return str(CorroborationSearcher._json_get(row.get(tgt.column), tgt.json_key) or "")
        return str(row.get(tgt.column) or "")


def _uri_basename(uri: Optional[str]) -> str:
    """Last path segment of a request-target, percent-decoded, query dropped."""
    from urllib.parse import unquote
    text = str(uri or "").split("?", 1)[0].split("#", 1)[0]
    if "://" in text:
        text = text.split("://", 1)[1].split("/", 1)[-1] if "/" in text.split("://", 1)[1] else ""
    return unquote(text.rstrip("/").rsplit("/", 1)[-1])


def _host_key(host: Optional[str]) -> str:
    from app.core.net_http import host_without_port
    return (host_without_port(host) or "").rstrip(".").lower()


def _basename(path: Optional[str]) -> str:
    if not path:
        return ""
    return re.split(r"[\\/]", str(path).strip().strip('"'))[-1]


def _command_tokens(command_line: Optional[str]) -> List[str]:
    if not command_line:
        return []
    text = str(command_line)
    toks: List[str] = []
    for m in re.finditer(r'"([^"]+)"|(\S+)', text):
        toks.append(m.group(1) if m.group(1) is not None else m.group(2))
    return toks
