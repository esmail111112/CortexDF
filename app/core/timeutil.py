"""Canonical timestamp normalisation for analyzer output.

Every analyzer (RAM/Disk/Log) records times as one string format:
``YYYY-MM-DDTHH:MM:SS.ffffffZ`` (UTC, microsecond precision) -- the same format
``app.core.utils.utcnow_iso`` produces. String order == chronological order, and
Stage 6 timeline correlation can compare across sources without re-parsing.

Accepts the shapes analyzers actually hand us:
  * ``datetime`` (aware or naive-assumed-UTC)
  * Windows ``FILETIME`` int (100 ns ticks since 1601-01-01 UTC)
  * Unix epoch seconds (int/float)
  * ISO-8601 strings with ``Z`` or ``+HH:MM`` offset, or naive

Anything unparseable, or a "no timestamp" sentinel (<= 1601 / <= 1970 / 0),
returns ``None`` -- a missing timestamp is normal in forensic artifacts and is
never fabricated.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

__all__ = [
    "canonical_utc",
    "CANONICAL_FORMAT",
    "is_plausible_timestamp",
    "plausible_or_none",
    "DEFAULT_FUTURE_MARGIN",
]

# Clock skew allowance. `canonical_utc` rejects <= 1970 sentinels but NOT
# far-future garbage -- real Volatility `RAM_Dlls.load_time` values land in the
# 2100s-2900s. Any recency-based logic (Stage 7 risk scoring) must bound
# timestamps with this before trusting them (e.g. MAX(last_seen)).
DEFAULT_FUTURE_MARGIN = timedelta(days=2)

CANONICAL_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
# 1601-01-01 .. 1970-01-01 in 100 ns ticks; used to tell FILETIME from unix ns.
_UNIX_IN_FILETIME = 116444736000000000
_SYSLOG_RE = re.compile(r"^[A-Za-z]{3} +\d{1,2} \d{2}:\d{2}:\d{2}$")


def _from_datetime(dt: datetime, naive_tz: timezone = timezone.utc) -> Optional[str]:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=naive_tz)
    dt = dt.astimezone(timezone.utc)
    if dt.year <= 1970:
        return None
    return dt.strftime(CANONICAL_FORMAT)


def canonical_utc(value: object, *, naive_tz: timezone = timezone.utc) -> Optional[str]:
    """Normalise ``value`` to canonical UTC.

    ``naive_tz`` is the timezone assumed for timestamps that carry no offset
    (default UTC). The Windows Firewall log's ``#Time Format: Local`` header is
    the one real case: its module passes the analysis host's local timezone and
    flags the caveat -- normalisation never happens inline in a parser.
    """
    if value is None or value == "" or value == 0:
        return None

    if isinstance(value, datetime):
        return _from_datetime(value, naive_tz)

    if isinstance(value, (int, float)):
        ivalue = int(value)
        if ivalue <= 0:
            return None
        # Heuristic: a value well past "now" in unix seconds is a FILETIME.
        if ivalue >= _UNIX_IN_FILETIME // 2:
            try:
                dt = _FILETIME_EPOCH.timestamp() + ivalue / 1e7
                return _from_datetime(datetime.fromtimestamp(dt, tz=timezone.utc))
            except (OverflowError, OSError, ValueError):
                return None
        try:
            return _from_datetime(datetime.fromtimestamp(ivalue, tz=timezone.utc))
        except (OverflowError, OSError, ValueError):
            return None

    if isinstance(value, str):
        text = value.strip()
        if not text or text.lower() in {"n/a", "-", "none", "null", "0"}:
            return None
        candidate = text.replace("Z", "+00:00")
        try:
            return _from_datetime(datetime.fromisoformat(candidate), naive_tz)
        except ValueError:
            pass
        # syslog-style "MMM DD HH:MM:SS" (no year): assume the current year.
        if _SYSLOG_RE.match(text):
            try:
                year = datetime.now(timezone.utc).year
                parsed = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
                return _from_datetime(parsed, naive_tz)
            except ValueError:
                return None
        return None

    return None


def is_plausible_timestamp(
    value: object,
    *,
    now: Optional[datetime] = None,
    future_margin: timedelta = DEFAULT_FUTURE_MARGIN,
) -> bool:
    """True if ``value`` normalises to a time no later than ``now + future_margin``.

    ``canonical_utc`` already floors at 1970. This adds the ceiling that
    recency logic needs: a real ``RAM_Dlls.load_time`` of ``2937-08-06`` is a
    tool bug, not evidence, and must not be treated as "recent activity" or
    inflate ``MAX(last_seen)``.
    """
    canon = canonical_utc(value)
    if canon is None:
        return False
    ref = (now or datetime.now(timezone.utc))
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    try:
        ts = datetime.strptime(canon, CANONICAL_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return ts <= ref + future_margin


def plausible_or_none(
    value: object,
    *,
    now: Optional[datetime] = None,
    future_margin: timedelta = DEFAULT_FUTURE_MARGIN,
) -> Optional[str]:
    """``canonical_utc(value)`` if it is also plausible (not far-future), else None."""
    if is_plausible_timestamp(value, now=now, future_margin=future_margin):
        return canonical_utc(value)
    return None
