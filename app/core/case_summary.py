"""One case, summarised for the triage dashboard.

Everything here is already computed elsewhere -- the risk band and score from
Stage 7, the top finding from the same active-Findings set the Overview
dashboard ranks, evidence counts and the last analysis run. Nothing is
recalculated: this is a carrier for one batched read (see
``CaseRepository.dashboard_rows``) so the card grid never queries per card.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from app.core.models import Case, CaseStatus
from app.core.risk import band_rank

__all__ = ["CaseSummary", "SORT_PRIORITY", "SORT_ACTIVITY", "SORT_CHOICES", "sort_summaries"]

SORT_PRIORITY = "priority"
SORT_ACTIVITY = "activity"
# Short by design: these are drawn inside a one-line filter bar, where the
# widest entry becomes part of the pane's minimum width.
SORT_CHOICES = ((SORT_PRIORITY, "Risk band"),
                (SORT_ACTIVITY, "Recent activity"))


@dataclass
class CaseSummary:
    case: Case
    evidence_count: int = 0
    last_analyzed_at: Optional[str] = None
    risk_score: Optional[int] = None
    risk_band: Optional[str] = None
    risk_computed_at: Optional[str] = None
    top_finding_title: Optional[str] = None
    top_finding_severity: Optional[str] = None

    # -- pass-throughs so the card does not reach through .case everywhere --
    @property
    def case_id(self) -> str:
        return self.case.case_id

    @property
    def title(self) -> str:
        return self.case.title

    @property
    def investigator_name(self) -> str:
        return self.case.investigator_name

    @property
    def status(self) -> str:
        return self.case.status or CaseStatus.OPEN

    @property
    def is_archived(self) -> bool:
        return self.case.is_archived

    @property
    def is_assessed(self) -> bool:
        """Whether a risk score has been computed. An unassessed case says so
        rather than showing a band it has not earned."""
        return self.risk_band is not None

    # -- ordering ------------------------------------------------------
    @property
    def priority_key(self) -> tuple:
        """Worst band first, then highest score. Unassessed cases sort after
        every assessed one -- never mixed in as if they were low risk."""
        return (band_rank(self.risk_band), -(self.risk_score or 0),
                self.case_id)

    @property
    def last_activity(self) -> str:
        """Most recent thing that happened to the case, for "recently active".
        Falls back to creation so a case with no analysis still orders."""
        return max(x for x in (self.last_analyzed_at, self.risk_computed_at,
                               self.case.created_at, "") if x is not None)

    @property
    def activity_key(self) -> tuple:
        return (self.last_activity, self.case_id)

    @classmethod
    def from_row(cls, row: dict) -> "CaseSummary":
        return cls(
            case=row["case"],
            evidence_count=row.get("evidence_count", 0),
            last_analyzed_at=row.get("last_analyzed_at"),
            risk_score=row.get("risk_score"),
            risk_band=row.get("risk_band"),
            risk_computed_at=row.get("risk_computed_at"),
            top_finding_title=row.get("top_finding_title"),
            top_finding_severity=row.get("top_finding_severity"),
        )


def sort_summaries(summaries, sort: str = SORT_PRIORITY):
    """Order for the dashboard. ``SORT_PRIORITY`` is the default an
    investigator opens onto: the case most worth looking at first."""
    if sort == SORT_ACTIVITY:
        return sorted(summaries, key=lambda s: s.activity_key, reverse=True)
    return sorted(summaries, key=lambda s: s.priority_key)
