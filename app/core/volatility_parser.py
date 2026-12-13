"""Normalise Volatility 3 ``--renderer json`` output into CortexDF rows.

Written against **real** Volatility 3 2.28.0 output captured from a Windows 11
(build 26100) image -- see ``tests/fixtures/volatility/``. Actual field names
(they are the plugin's TreeGrid column titles, not tidy identifiers):

    windows.pslist / windows.psscan
        PID, PPID, ImageFileName, CreateTime, ExitTime, "Offset(V)",
        Threads, SessionId, Wow64, Handles, "File output"
    windows.netscan / windows.netstat
        PID, Owner, Proto, LocalAddr, LocalPort, ForeignAddr, ForeignPort,
        State, Created, Offset
    windows.dlllist
        PID, Process, Base, Size, Name, Path, LoadTime, LoadCount
    windows.cmdline
        PID, Process, Args
    windows.info
        NOT row-per-record: a flat list of {"Variable": <name>, "Value": <str>}
        pairs. Captured from the reference image, the 20 Variables are:
        Kernel Base, DTB, Symbols, Is64Bit, IsPAE, layer_name, memory_layer,
        KdVersionBlock, "Major/Minor", MachineType, KeNumberProcessors,
        SystemTime, NtSystemRoot, NtProductType, NtMajorVersion,
        NtMinorVersion, "PE MajorOperatingSystemVersion",
        "PE MinorOperatingSystemVersion", "PE Machine", "PE TimeDateStamp".
        **Every Value is a string**, including booleans ("True") and numbers
        ("26100"). "Major/Minor" is "<kernel major>.<build>" (e.g. "15.26100"),
        which is where the build number comes from -- NtMajorVersion is the
        marketing major (10) and does not distinguish Windows 10 from 11.

Every record also carries an empty ``__children`` list (TreeGrid nesting);
these plugins never nest, so it is ignored.

Volatility emits ``null`` for "not available", and occasionally an error
string in a value slot (e.g. cmdline ``Args`` for a swapped-out process:
``"Required memory at 0x.. is inaccessible (swapped)"``). Such strings are
preserved verbatim -- they are themselves forensically informative -- rather
than dropped.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, List, Optional

from app.core.models import (
    RamCommandLine,
    RamDll,
    RamNetworkConnection,
    RamProcess,
    RamSystemInfo,
)

__all__ = [
    "VolatilityParser",
    "PLUGIN_PARSERS",
    "PROCESS_PLUGINS",
    "NETWORK_PLUGINS",
    "INFO_PLUGIN",
    "describe_os",
]

PROCESS_PLUGINS = ("windows.pslist", "windows.psscan")
NETWORK_PLUGINS = ("windows.netscan", "windows.netstat")
INFO_PLUGIN = "windows.info"

_CANONICAL_TIME = "%Y-%m-%dT%H:%M:%S.%fZ"
_EMPTYISH = {"", "-", "n/a", "null", "none"}


def _as_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if text.lower() in _EMPTYISH:
        return None
    return text


def _as_int(value: Any) -> Optional[int]:
    if value is None or value is False or value is True:
        return int(value) if isinstance(value, bool) else None
    try:
        return int(value)
    except (TypeError, ValueError):
        # Sometimes a hex string ("0x1a2b") or an error string turns up.
        try:
            return int(str(value), 16)
        except (TypeError, ValueError):
            return None


def _as_bool(value: Any) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    return None


def _norm_time(value: Any) -> Optional[str]:
    """Return a canonical ``...Z`` timestamp, or ``None`` if not a real time.

    Volatility renders times as ISO-8601 with a ``+00:00`` offset (or naive,
    or occasionally a sentinel like ``1970-01-01T00:00:00+00:00`` / ``N/A``).
    """
    text = _as_str(value)
    if text is None:
        return None
    candidate = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    if dt.year <= 1970:  # Volatility's "no timestamp" sentinel
        return None
    return dt.strftime(_CANONICAL_TIME)



def describe_os(
    nt_major: Optional[int],
    nt_minor: Optional[int],
    build: Optional[int],
    *,
    is_64bit: Optional[bool] = None,
    product_type: Optional[str] = None,
) -> str:
    """A short human OS label, e.g. ``"Windows 11 (build 26100), x64"``.

    Windows 10 and 11 both report ``NtMajorVersion == 10``; only the build
    number separates them (>= 22000 is Windows 11). Anything not recognised is
    reported by its raw version numbers rather than guessed at.
    """
    name: Optional[str] = None
    if nt_major == 10:
        name = "Windows 11" if (build or 0) >= 22000 else "Windows 10"
    elif nt_major == 6:
        name = {0: "Windows Vista / Server 2008",
                1: "Windows 7 / Server 2008 R2",
                2: "Windows 8 / Server 2012",
                3: "Windows 8.1 / Server 2012 R2"}.get(nt_minor or 0)
    if name is None:
        if nt_major is None:
            name = "Windows (version not recovered)"
        else:
            name = f"Windows NT {nt_major}.{nt_minor if nt_minor is not None else '?'}"
    if product_type and product_type not in ("NtProductWinNt",):
        name += " [server]"
    parts = [name]
    if build:
        parts[0] += f" (build {build})"
    if is_64bit is not None:
        parts.append("x64" if is_64bit else "x86")
    return ", ".join(parts)


def _build_number(major_minor: Optional[str]) -> Optional[int]:
    """``"15.26100"`` -> ``26100``. The second component is the build."""
    if not major_minor or "." not in major_minor:
        return _as_int(major_minor)
    return _as_int(major_minor.rsplit(".", 1)[-1])


def _records(data: Any) -> Iterable[dict]:
    if not isinstance(data, list):
        return []
    return (r for r in data if isinstance(r, dict))


class VolatilityParser:
    """Stateless. Each method maps one plugin's JSON to typed rows."""

    @staticmethod
    def parse(
        plugin: str, data: Any, *, evidence_id: int, run_id: int
    ) -> List[Any]:
        parser = PLUGIN_PARSERS.get(plugin)
        if parser is None:
            raise ValueError(f"no parser for plugin {plugin!r}")
        return parser(data, evidence_id=evidence_id, run_id=run_id, plugin=plugin)

    # -- processes: pslist & psscan share a schema --------------
    @staticmethod
    def parse_processes(
        data: Any, *, evidence_id: int, run_id: int, plugin: str
    ) -> List[RamProcess]:
        rows: List[RamProcess] = []
        for rec in _records(data):
            rows.append(
                RamProcess(
                    evidence_id=evidence_id,
                    run_id=run_id,
                    source_plugin=plugin,
                    pid=_as_int(rec.get("PID")),
                    ppid=_as_int(rec.get("PPID")),
                    process_name=_as_str(rec.get("ImageFileName")),
                    create_time=_norm_time(rec.get("CreateTime")),
                    exit_time=_norm_time(rec.get("ExitTime")),
                    offset=_as_int(rec.get("Offset(V)") or rec.get("Offset")),
                    threads=_as_int(rec.get("Threads")),
                    session_id=_as_int(rec.get("SessionId")),
                    wow64=_as_bool(rec.get("Wow64")),
                )
            )
        return rows

    # -- network: netscan & netstat share a schema ------------
    @staticmethod
    def parse_network(
        data: Any, *, evidence_id: int, run_id: int, plugin: str
    ) -> List[RamNetworkConnection]:
        rows: List[RamNetworkConnection] = []
        for rec in _records(data):
            rows.append(
                RamNetworkConnection(
                    evidence_id=evidence_id,
                    run_id=run_id,
                    source_plugin=plugin,
                    pid=_as_int(rec.get("PID")),
                    process_name=_as_str(rec.get("Owner")),
                    protocol=_as_str(rec.get("Proto")),
                    local_addr=_as_str(rec.get("LocalAddr")),
                    local_port=_as_int(rec.get("LocalPort")),
                    remote_addr=_as_str(rec.get("ForeignAddr")),
                    remote_port=_as_int(rec.get("ForeignPort")),
                    state=_as_str(rec.get("State")),
                    created_time=_norm_time(rec.get("Created")),
                    offset=_as_int(rec.get("Offset")),
                )
            )
        return rows

    # -- dlllist -------------------------------------------
    @staticmethod
    def parse_dlls(
        data: Any, *, evidence_id: int, run_id: int, plugin: str
    ) -> List[RamDll]:
        rows: List[RamDll] = []
        for rec in _records(data):
            rows.append(
                RamDll(
                    evidence_id=evidence_id,
                    run_id=run_id,
                    source_plugin=plugin,
                    pid=_as_int(rec.get("PID")),
                    process_name=_as_str(rec.get("Process")),
                    dll_name=_as_str(rec.get("Name")),
                    dll_path=_as_str(rec.get("Path")),
                    base_address=_as_int(rec.get("Base")),
                    size=_as_int(rec.get("Size")),
                    load_time=_norm_time(rec.get("LoadTime")),
                )
            )
        return rows

    # -- cmdline ------------------------------------------
    @staticmethod
    def parse_cmdlines(
        data: Any, *, evidence_id: int, run_id: int, plugin: str
    ) -> List[RamCommandLine]:
        rows: List[RamCommandLine] = []
        for rec in _records(data):
            # Args may be null, a real command line, or a Volatility error
            # string -- keep whatever is there.
            args = rec.get("Args")
            rows.append(
                RamCommandLine(
                    evidence_id=evidence_id,
                    run_id=run_id,
                    source_plugin=plugin,
                    pid=_as_int(rec.get("PID")),
                    process_name=_as_str(rec.get("Process")),
                    command_line=None if args is None else str(args),
                )
            )
        return rows


    # -- windows.info: Variable/Value pairs, not records -----------
    @staticmethod
    def parse_system_info(
        data: Any, *, evidence_id: int, run_id: int, plugin: str
    ) -> List[RamSystemInfo]:
        """Fold the Variable/Value list into one :class:`RamSystemInfo` row.

        Returns an empty list when the plugin produced nothing usable, so the
        analyzer records a completed run with zero rows rather than inventing a
        row of nulls.
        """
        variables: dict = {}
        for rec in _records(data):
            name = _as_str(rec.get("Variable"))
            if name:
                variables[name] = _as_str(rec.get("Value"))
        if not variables:
            return []

        def flag(key: str) -> Optional[bool]:
            text = variables.get(key)
            if text is None:
                return None
            return text.strip().lower() in {"true", "1", "yes"}

        major_minor = variables.get("Major/Minor")
        build = _build_number(major_minor)
        nt_major = _as_int(variables.get("NtMajorVersion"))
        nt_minor = _as_int(variables.get("NtMinorVersion"))
        is_64bit = flag("Is64Bit")
        product_type = variables.get("NtProductType")

        return [
            RamSystemInfo(
                evidence_id=evidence_id,
                run_id=run_id,
                source_plugin=plugin,
                os_summary=describe_os(nt_major, nt_minor, build,
                                       is_64bit=is_64bit, product_type=product_type),
                nt_major_version=nt_major,
                nt_minor_version=nt_minor,
                build_number=build,
                major_minor=major_minor,
                nt_product_type=product_type,
                nt_system_root=variables.get("NtSystemRoot"),
                is_64bit=is_64bit,
                is_pae=flag("IsPAE"),
                machine_type=_as_int(variables.get("MachineType")),
                processor_count=_as_int(variables.get("KeNumberProcessors")),
                # "2026-08-29 08:52:04+00:00" -- when the image was acquired
                system_time=_norm_time(variables.get("SystemTime")),
                kernel_base=variables.get("Kernel Base"),
                dtb=variables.get("DTB"),
                kd_version_block=variables.get("KdVersionBlock"),
                layer_name=variables.get("layer_name"),
                memory_layer=variables.get("memory_layer"),
                symbols=variables.get("Symbols"),
                raw_variables=variables,
            )
        ]


PLUGIN_PARSERS = {
    "windows.pslist": VolatilityParser.parse_processes,
    "windows.psscan": VolatilityParser.parse_processes,
    "windows.netscan": VolatilityParser.parse_network,
    "windows.netstat": VolatilityParser.parse_network,
    "windows.dlllist": VolatilityParser.parse_dlls,
    "windows.cmdline": VolatilityParser.parse_cmdlines,
    "windows.info": VolatilityParser.parse_system_info,
}
