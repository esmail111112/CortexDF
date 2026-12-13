"""The unified Finding model.

A **Finding** is any single, human-readable result CortexDF surfaces to the
investigator: a verification outcome, a suspicious process, an IOC match, a
MITRE technique, a risk-score reason. Every analysis stage (3-7) produces
Findings in this one shape so the UI renders them consistently and the Stage 8
report generator reads from a single source.

A Finding always answers: **what** was found, **where** (case / evidence),
**when**, and **how serious / confident** -- in plain language first
(``title`` + ``summary``), with the raw technical backing in ``details``.

Findings are write-once and append-only, same spirit as ``Chain_Of_Custody``.
They are never silently edited; a re-analysis writes a *new* Finding and may
point the old one at it via ``superseded_by_id`` (the one controlled mutation).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional

__all__ = ["Finding", "FindingCategory", "FindingSeverity"]


class FindingCategory:
    """Open set -- later stages append their own; do not over-build now."""

    INTEGRITY = "INTEGRITY"   # Stage 2: evidence verification
    RAM = "RAM"               # Stage 3
    DISK = "DISK"             # Stage 4
    LOG = "LOG"               # Stage 5
    IOC = "IOC"               # Stage 6
    TIMELINE = "TIMELINE"     # Stage 6
    MITRE = "MITRE"           # Stage 7
    RISK = "RISK"             # Stage 7
    NETWORK = "NETWORK"       # packet-capture analysis (network_analyzer.py)

    ALL = (INTEGRITY, RAM, DISK, LOG, IOC, TIMELINE, MITRE, RISK, NETWORK)


class FindingSeverity:
    """Small, fixed set -- just enough to visually prioritise.

    This is NOT the Stage 7 risk-scoring system.
    """

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"

    ALL = (INFO, WARNING, CRITICAL)
    _RANK = {INFO: 0, WARNING: 1, CRITICAL: 2}

    @classmethod
    def rank(cls, severity: str) -> int:
        return cls._RANK.get(severity, -1)


def _get(row: Mapping[str, Any], key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError):
        return default


@dataclass
class Finding:
    case_id: str
    category: str
    severity: str
    title: str                                   # short human sentence -- the UI headline
    summary: str = ""                             # 1-2 sentences of plain-language context
    details: Dict[str, Any] = field(default_factory=dict)  # structured technical backing
    source_reference: str = ""                    # analyzer / tool+version that produced it
    evidence_id: Optional[int] = None             # nullable: not every finding ties to evidence
    created_at: Optional[str] = None              # ISO-8601 UTC, set on persist
    finding_id: Optional[int] = None
    superseded_by_id: Optional[int] = None

    @property
    def is_superseded(self) -> bool:
        return self.superseded_by_id is not None

    def details_json(self) -> str:
        return json.dumps(self.details, sort_keys=True, default=str)

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "Finding":
        raw_details = _get(row, "details", "{}") or "{}"
        try:
            details = json.loads(raw_details)
        except (TypeError, ValueError):
            details = {"_raw": raw_details}
        return cls(
            finding_id=_get(row, "finding_id"),
            case_id=row["case_id"],
            evidence_id=_get(row, "evidence_id"),
            category=row["category"],
            severity=row["severity"],
            title=row["title"],
            summary=_get(row, "summary", "") or "",
            details=details if isinstance(details, dict) else {"_value": details},
            source_reference=_get(row, "source_reference", "") or "",
            created_at=_get(row, "created_at"),
            superseded_by_id=_get(row, "superseded_by_id"),
        )
