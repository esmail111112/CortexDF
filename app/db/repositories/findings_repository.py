"""Data access for the append-only ``Findings`` table."""

from __future__ import annotations

from typing import List, Optional

from app.core.findings import Finding
from app.core.utils import utcnow_iso
from app.db.repositories.base import Repository

__all__ = ["FindingsRepository"]


class FindingsRepository(Repository):
    def add(self, finding: Finding) -> Finding:
        created_at = finding.created_at or utcnow_iso()
        rowid, _ = self._execute(
            """
            INSERT INTO Findings
                (case_id, evidence_id, category, severity, title, summary,
                 details, source_reference, created_at, superseded_by_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                finding.case_id,
                finding.evidence_id,
                finding.category,
                finding.severity,
                finding.title,
                finding.summary,
                finding.details_json(),
                finding.source_reference,
                created_at,
                finding.superseded_by_id,
            ),
        )
        finding.finding_id = rowid
        finding.created_at = created_at
        return finding

    def get(self, finding_id: int) -> Optional[Finding]:
        row = self._one("SELECT * FROM Findings WHERE finding_id = ?", (finding_id,))
        return Finding.from_row(row) if row else None

    def list_for_case(
        self, case_id: str, *, include_superseded: bool = True
    ) -> List[Finding]:
        sql = "SELECT * FROM Findings WHERE case_id = ?"
        if not include_superseded:
            sql += " AND superseded_by_id IS NULL"
        sql += " ORDER BY finding_id ASC"
        return [Finding.from_row(r) for r in self._all(sql, (case_id,))]

    def list_for_evidence(
        self, evidence_id: int, *, include_superseded: bool = True
    ) -> List[Finding]:
        sql = "SELECT * FROM Findings WHERE evidence_id = ?"
        if not include_superseded:
            sql += " AND superseded_by_id IS NULL"
        sql += " ORDER BY finding_id ASC"
        return [Finding.from_row(r) for r in self._all(sql, (evidence_id,))]

    def latest_for_evidence(
        self, evidence_id: int, category: Optional[str] = None
    ) -> Optional[Finding]:
        sql = "SELECT * FROM Findings WHERE evidence_id = ?"
        params: list = [evidence_id]
        if category is not None:
            sql += " AND category = ?"
            params.append(category)
        sql += " ORDER BY finding_id DESC LIMIT 1"
        row = self._one(sql, tuple(params))
        return Finding.from_row(row) if row else None

    _SEVERITY_ORDER = ("CRITICAL", "WARNING", "INFO")

    def highest_severity_for_case(
        self, case_id: str, *, include_superseded: bool = False
    ) -> Optional[str]:
        sql = "SELECT DISTINCT severity FROM Findings WHERE case_id = ?"
        if not include_superseded:
            sql += " AND superseded_by_id IS NULL"
        present = {r[0] for r in self._all(sql, (case_id,))}
        for severity in self._SEVERITY_ORDER:
            if severity in present:
                return severity
        return None

    def supersede(self, old_finding_id: int, new_finding_id: int) -> None:
        """Point an existing finding at its replacement.

        The only mutation this table allows -- content is never edited.
        """
        self._execute(
            "UPDATE Findings SET superseded_by_id = ? WHERE finding_id = ?",
            (new_finding_id, old_finding_id),
        )
