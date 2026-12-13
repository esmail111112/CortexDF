"""Case identifier formatting / parsing.

Case IDs follow the format ``CASE-YYYY-NNNN`` where:
  * ``YYYY`` is the (UTC) year the case was created, and
  * ``NNNN`` is a zero-padded sequence number that restarts at ``0001`` each
    year. The next sequence number is derived from the existing rows for that
    year by the data-access layer, so IDs stay gap-tolerant and unique.
"""

from __future__ import annotations

import re

__all__ = ["CASE_ID_RE", "format_case_id", "parse_case_id", "is_valid_case_id"]

CASE_ID_RE = re.compile(r"^CASE-(?P<year>\d{4})-(?P<seq>\d{4,})$")


def format_case_id(year: int, sequence: int) -> str:
    """Build a case ID from a year and a 1-based sequence number."""
    if year < 0:
        raise ValueError(f"year must be non-negative, got {year!r}")
    if sequence < 1:
        raise ValueError(f"sequence must be >= 1, got {sequence!r}")
    return f"CASE-{year:04d}-{sequence:04d}"


def parse_case_id(case_id: str) -> tuple[int, int]:
    """Return ``(year, sequence)`` for a valid case ID, else raise ``ValueError``."""
    match = CASE_ID_RE.match(case_id or "")
    if not match:
        raise ValueError(f"malformed case id: {case_id!r}")
    return int(match.group("year")), int(match.group("seq"))


def is_valid_case_id(case_id: str) -> bool:
    return bool(CASE_ID_RE.match(case_id or ""))
