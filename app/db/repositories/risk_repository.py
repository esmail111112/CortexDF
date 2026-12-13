"""Data access for ``Risk_Scores`` + ``Risk_Score_Components`` (Stage 7)."""

from __future__ import annotations

from typing import Optional

from app.core.risk import RiskComponent, RiskResult
from app.core.utils import utcnow_iso
from app.db.repositories.base import Repository

__all__ = ["RiskRepository"]


class RiskRepository(Repository):
    def add(self, result: RiskResult) -> RiskResult:
        computed_at = result.computed_at or utcnow_iso()
        score_id, _ = self._execute(
            "INSERT INTO Risk_Scores (case_id, total_score, band, computed_at) "
            "VALUES (?, ?, ?, ?)",
            (result.case_id, result.total_score, result.band, computed_at),
        )
        result.score_id = score_id
        result.computed_at = computed_at
        for c in result.components:
            cid, _ = self._execute(
                """
                INSERT INTO Risk_Score_Components
                    (score_id, component_key, points, reason,
                     finding_id, ioc_id, mapping_id, source_table, source_row_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (score_id, c.component_key, c.points, c.reason,
                 c.finding_id, c.ioc_id, c.mapping_id, c.source_table, c.source_row_id),
            )
            c.component_id = cid
        return result

    def delete_for_case(self, case_id: str) -> None:
        # components cascade on the Risk_Scores FK
        self._execute("DELETE FROM Risk_Scores WHERE case_id = ?", (case_id,))

    def has_any(self, case_id: str) -> bool:
        return self._one(
            "SELECT 1 FROM Risk_Scores WHERE case_id = ? LIMIT 1", (case_id,)
        ) is not None

    def latest_for_case(self, case_id: str) -> Optional[RiskResult]:
        row = self._one(
            "SELECT * FROM Risk_Scores WHERE case_id = ? "
            "ORDER BY score_id DESC LIMIT 1",
            (case_id,),
        )
        if row is None:
            return None
        result = RiskResult(
            case_id=case_id, score_id=row["score_id"],
            total_score=row["total_score"], band=row["band"],
            computed_at=row["computed_at"],
        )
        result.components = [
            RiskComponent.from_row(r)
            for r in self._all(
                "SELECT * FROM Risk_Score_Components WHERE score_id = ? "
                "ORDER BY points DESC, component_id ASC",
                (row["score_id"],),
            )
        ]
        return result

    def last_computed_at(self, case_id: str) -> Optional[str]:
        row = self._one(
            "SELECT MAX(computed_at) FROM Risk_Scores WHERE case_id = ?", (case_id,)
        )
        return row[0] if row else None
