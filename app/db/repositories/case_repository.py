"""Data access for ``Cases_Metadata``."""

from __future__ import annotations

from typing import List, Optional

from app.core.models import Case
from app.db.repositories.base import Repository

__all__ = ["CaseRepository"]


class CaseRepository(Repository):
    def add(self, case: Case) -> Case:
        self._execute(
            """
            INSERT INTO Cases_Metadata
                (case_id, title, description, investigator_name, created_at, status)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                case.case_id,
                case.title,
                case.description,
                case.investigator_name,
                case.created_at,
                case.status,
            ),
        )
        return case

    def get(self, case_id: str) -> Optional[Case]:
        row = self._one("SELECT * FROM Cases_Metadata WHERE case_id = ?", (case_id,))
        return Case.from_row(row) if row else None

    def list(self, *, include_archived: bool = False) -> List[Case]:
        sql = "SELECT * FROM Cases_Metadata"
        if not include_archived:
            sql += " WHERE archived_at IS NULL"
        sql += " ORDER BY created_at DESC, case_id DESC"
        return [Case.from_row(row) for row in self._all(sql)]

    def exists(self, case_id: str) -> bool:
        return self._one(
            "SELECT 1 FROM Cases_Metadata WHERE case_id = ?", (case_id,)
        ) is not None

    def allocate_sequence_for_year(self, year: int) -> int:
        """Reserve and return the next 1-based sequence number for a year.

        Backed by the persistent ``Case_Sequence`` counter, so numbers are
        strictly increasing and never reused -- deleting a case row does not
        free its sequence number. The upsert + read run in one transaction.
        """
        with self.db.transaction():
            self._execute(
                """
                INSERT INTO Case_Sequence (year, last_seq) VALUES (?, 1)
                ON CONFLICT(year) DO UPDATE SET last_seq = last_seq + 1
                """,
                (year,),
            )
            row = self._one(
                "SELECT last_seq FROM Case_Sequence WHERE year = ?", (year,)
            )
        return int(row[0])

    def peek_sequence_for_year(self, year: int) -> int:
        """Return the last allocated sequence for a year (0 if none), no mutation."""
        row = self._one("SELECT last_seq FROM Case_Sequence WHERE year = ?", (year,))
        return int(row[0]) if row else 0

    def set_status(self, case_id: str, status: str) -> None:
        self._execute(
            "UPDATE Cases_Metadata SET status = ? WHERE case_id = ?",
            (status, case_id),
        )

    def set_archived(self, case_id: str, archived_at: Optional[str]) -> None:
        """Set (ISO string) or clear (None) the archive marker. Non-destructive."""
        self._execute(
            "UPDATE Cases_Metadata SET archived_at = ? WHERE case_id = ?",
            (archived_at, case_id),
        )

    # -- dashboard batching --------------------------------------------
    # The triage dashboard draws one card per case, each showing risk band,
    # top finding, evidence count and last-analysed time. Fetching those per
    # card is five queries PER CASE; this is five queries TOTAL, so opening the
    # dashboard costs the same whether the store holds 3 cases or 300.
    _TOP_FINDING_SQL = """
        SELECT case_id, severity, title FROM (
            SELECT case_id, severity, title,
                   ROW_NUMBER() OVER (
                       PARTITION BY case_id
                       ORDER BY CASE severity
                                    WHEN 'CRITICAL' THEN 0
                                    WHEN 'WARNING'  THEN 1
                                    ELSE 2
                                END,
                                finding_id DESC) AS rn
              FROM Findings
             WHERE superseded_by_id IS NULL
        ) WHERE rn = 1
    """
    _LATEST_RISK_SQL = """
        SELECT case_id, total_score, band, computed_at FROM (
            SELECT case_id, total_score, band, computed_at,
                   ROW_NUMBER() OVER (
                       PARTITION BY case_id
                       ORDER BY computed_at DESC, score_id DESC) AS rn
              FROM Risk_Scores
        ) WHERE rn = 1
    """

    def dashboard_rows(self) -> List[dict]:
        """Everything every case card shows, in a fixed number of queries."""
        evidence = {r["case_id"]: int(r["n"]) for r in self._all(
            "SELECT case_id, COUNT(*) AS n FROM Evidence_Artifacts GROUP BY case_id")}
        analysed = {r["case_id"]: r["last_at"] for r in self._all(
            "SELECT case_id, MAX(finished_at) AS last_at FROM Analysis_Runs "
            "WHERE finished_at IS NOT NULL GROUP BY case_id")}
        risk = {r["case_id"]: r for r in self._all(self._LATEST_RISK_SQL)}
        top = {r["case_id"]: r for r in self._all(self._TOP_FINDING_SQL)}

        rows: List[dict] = []
        for case_row in self._all(
                "SELECT * FROM Cases_Metadata ORDER BY case_id ASC"):
            case_id = case_row["case_id"]
            risk_row = risk.get(case_id)
            top_row = top.get(case_id)
            rows.append({
                "case": Case.from_row(case_row),
                "evidence_count": evidence.get(case_id, 0),
                "last_analyzed_at": analysed.get(case_id),
                "risk_score": int(risk_row["total_score"]) if risk_row else None,
                "risk_band": risk_row["band"] if risk_row else None,
                "risk_computed_at": risk_row["computed_at"] if risk_row else None,
                "top_finding_title": top_row["title"] if top_row else None,
                "top_finding_severity": top_row["severity"] if top_row else None,
            })
        return rows
