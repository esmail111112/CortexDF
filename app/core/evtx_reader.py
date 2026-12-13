"""Thin wrapper over ``dissect.eventlog`` -- the only place that library is used.

Chosen over ``python-evtx`` in Stage 0: python-evtx raises ``KeyError`` on
BinXML variant types present in modern Windows EVTX, while ``dissect.eventlog``
parsed 6000 real ``System.evtx`` records with zero errors.

Each record comes back as a flat ``dict`` merging the ``<System>`` envelope
(``Provider_Name``, ``EventID``, ``TimeCreated_SystemTime``, ``Channel``,
``Computer``, ``Security_UserID``, ...) with the ``<EventData>`` fields. The
log parsers split envelope vs. data using :data:`ENVELOPE_KEYS`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, List

__all__ = [
    "evtx_available",
    "iter_evtx_records",
    "peek_channel",
    "ENVELOPE_KEYS",
    "SYSMON_CHANNEL",
    "EvtxReadError",
]

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

# <System> envelope fields as dissect.eventlog flattens them. Everything a
# record carries that is NOT in here is treated as <EventData>.
ENVELOPE_KEYS = frozenset({
    "Provider_Name", "Provider_Guid", "Provider_EventSourceName",
    "EventID", "EventID_Qualifiers", "Version", "Level", "Task", "Opcode",
    "Keywords", "TimeCreated_SystemTime", "EventRecordID",
    "Correlation_ActivityID", "Correlation_RelatedActivityID",
    "Execution_ProcessID", "Execution_ThreadID",
    "Channel", "Computer", "Security_UserID", "EventData_Name",
})


class EvtxReadError(Exception):
    pass


def evtx_available() -> bool:
    try:
        import dissect.eventlog.evtx  # noqa: F401

        return True
    except Exception:
        return False


def iter_evtx_records(path: Path | str) -> Iterator[dict]:
    """Yield each EVTX record as a plain ``dict[str, str]``.

    Individual malformed records are skipped; a file that cannot be opened at
    all raises :class:`EvtxReadError`.
    """
    try:
        from dissect.eventlog.evtx import Evtx
    except Exception as exc:  # pragma: no cover
        raise EvtxReadError(f"dissect.eventlog not available: {exc}") from exc

    try:
        fh = open(path, "rb")
    except OSError as exc:
        raise EvtxReadError(f"cannot open {path}: {exc}") from exc

    try:
        # Evtx.__iter__ already skips malformed chunks internally; a record
        # that fails to render individually is the only thing we guard here.
        for record in Evtx(fh):
            try:
                yield {str(k): _stringify(v) for k, v in dict(record).items()}
            except Exception:
                continue
    finally:
        fh.close()


def peek_channel(path: Path | str, *, max_records: int = 5) -> str:
    """Return the ``Channel`` of the first readable record ("" if none)."""
    for i, record in enumerate(iter_evtx_records(path)):
        channel = record.get("Channel")
        if channel:
            return channel
        if i >= max_records:
            break
    return ""


def _stringify(value: object) -> object:
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    return value if value is None else str(value)
