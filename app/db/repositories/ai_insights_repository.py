"""Data access for ``AI_Insights`` (migration 015) -- the optional AI Case
Explanation module.

Append-only: :meth:`add` writes a new row per generation, never overwrites. The
only mutation is :meth:`mark_reviewed`, which sets the three human-review
columns and nothing else -- an unreviewed AI narrative stays visibly distinct
from a reviewed one.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Mapping, Optional

from app.core.utils import utcnow_iso
from app.db.repositories.base import Repository

__all__ = ["AiInsightsRepository", "AiInsight"]


@dataclass
class AiInsight:
    insight_id: int
    case_id: str
    scope: str
    model_name: str
    model_version: str
    generated_at: str
    input_data_hash: str
    generated_text: str
    human_reviewed: bool = False
    human_reviewed_at: Optional[str] = None
    human_reviewer_note: Optional[str] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "AiInsight":
        return cls(
            insight_id=row["insight_id"],
            case_id=row["case_id"],
            scope=row["scope"],
            model_name=row["model_name"],
            model_version=row["model_version"],
            generated_at=row["generated_at"],
            input_data_hash=row["input_data_hash"],
            generated_text=row["generated_text"],
            human_reviewed=bool(row["human_reviewed"]),
            human_reviewed_at=(row["human_reviewed_at"]
                               if "human_reviewed_at" in row.keys() else None),
            human_reviewer_note=(row["human_reviewer_note"]
                                 if "human_reviewer_note" in row.keys() else None),
        )


class AiInsightsRepository(Repository):
    def add(
        self, *, case_id: str, scope: str, model_name: str, model_version: str,
        input_data_hash: str, generated_text: str,
        generated_at: Optional[str] = None,
    ) -> AiInsight:
        generated_at = generated_at or utcnow_iso()
        rowid, _ = self._execute(
            """
            INSERT INTO AI_Insights
                (case_id, scope, model_name, model_version, generated_at,
                 input_data_hash, generated_text, human_reviewed)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (case_id, scope, model_name, model_version, generated_at,
             input_data_hash, generated_text),
        )
        return AiInsight(
            insight_id=rowid, case_id=case_id, scope=scope,
            model_name=model_name, model_version=model_version,
            generated_at=generated_at, input_data_hash=input_data_hash,
            generated_text=generated_text,
        )

    def get(self, insight_id: int) -> Optional[AiInsight]:
        row = self._one(
            "SELECT * FROM AI_Insights WHERE insight_id = ?", (insight_id,))
        return AiInsight.from_row(row) if row else None

    def list_for_case(
        self, case_id: str, *, scope: Optional[str] = None
    ) -> List[AiInsight]:
        if scope is not None:
            rows = self._all(
                "SELECT * FROM AI_Insights WHERE case_id = ? AND scope = ? "
                "ORDER BY insight_id DESC",
                (case_id, scope),
            )
        else:
            rows = self._all(
                "SELECT * FROM AI_Insights WHERE case_id = ? "
                "ORDER BY insight_id DESC",
                (case_id,),
            )
        return [AiInsight.from_row(r) for r in rows]

    def latest_for_scope(self, case_id: str, scope: str) -> Optional[AiInsight]:
        row = self._one(
            "SELECT * FROM AI_Insights WHERE case_id = ? AND scope = ? "
            "ORDER BY insight_id DESC LIMIT 1",
            (case_id, scope),
        )
        return AiInsight.from_row(row) if row else None

    def mark_reviewed(
        self, insight_id: int, *, note: Optional[str] = None,
        reviewed_at: Optional[str] = None,
    ) -> Optional[AiInsight]:
        """Set the human-review status. The only mutation this table allows."""
        reviewed_at = reviewed_at or utcnow_iso()
        self._execute(
            "UPDATE AI_Insights SET human_reviewed = 1, human_reviewed_at = ?, "
            "human_reviewer_note = ? WHERE insight_id = ?",
            (reviewed_at, note, insight_id),
        )
        return self.get(insight_id)

    def count_for_case(self, case_id: str) -> int:
        row = self._one(
            "SELECT COUNT(*) FROM AI_Insights WHERE case_id = ?", (case_id,))
        return int(row[0]) if row else 0
