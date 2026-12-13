"""Shared, dependency-free helpers used across the core layer."""

from __future__ import annotations

from datetime import datetime, timezone

__all__ = ["utcnow_iso", "parse_iso"]

_ISO_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"


def utcnow_iso() -> str:
    """Return the current UTC time as an ISO-8601 string with a trailing ``Z``.

    A single canonical timestamp format is used everywhere so that string
    ordering matches chronological ordering and chain-of-custody hashing is
    stable across platforms.
    """
    return datetime.now(timezone.utc).strftime(_ISO_FMT)


def parse_iso(value: str) -> datetime:
    """Parse a timestamp produced by :func:`utcnow_iso` back into a datetime."""
    return datetime.strptime(value, _ISO_FMT).replace(tzinfo=timezone.utc)
