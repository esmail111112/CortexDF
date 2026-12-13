"""Data access for ``MITRE_Mappings`` (Stage 7)."""

from __future__ import annotations

from typing import List, Optional, Sequence

from app.core.mitre import MitreMapping
from app.core.utils import utcnow_iso
from app.db.repositories.base import Repository

__all__ = ["MitreRepository"]


class MitreRepository(Repository):
    def add_many(self, mappings: Sequence[MitreMapping]) -> List[MitreMapping]:
        ts = utcnow_iso()
        for m in mappings:
            rowid, _ = self._execute(
                """
                INSERT INTO MITRE_Mappings
                    (case_id, technique_id, technique_name, tactic,
                     finding_id, ioc_id, rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (m.case_id, m.technique_id, m.technique_name, m.tactic,
                 m.finding_id, m.ioc_id, m.rationale, ts),
            )
            m.mapping_id = rowid
            m.created_at = ts
        return list(mappings)

    def delete_for_case(self, case_id: str) -> None:
        self._execute("DELETE FROM MITRE_Mappings WHERE case_id = ?", (case_id,))

    def list_for_case(self, case_id: str) -> List[MitreMapping]:
        rows = self._all(
            "SELECT * FROM MITRE_Mappings WHERE case_id = ? "
            "ORDER BY technique_id ASC, mapping_id ASC",
            (case_id,),
        )
        return [MitreMapping.from_row(r) for r in rows]

    def has_any(self, case_id: str) -> bool:
        return self._one(
            "SELECT 1 FROM MITRE_Mappings WHERE case_id = ? LIMIT 1", (case_id,)
        ) is not None

    def distinct_technique_count(self, case_id: str) -> int:
        row = self._one(
            "SELECT COUNT(DISTINCT technique_id) FROM MITRE_Mappings WHERE case_id = ?",
            (case_id,),
        )
        return int(row[0]) if row else 0

    def last_created_at(self, case_id: str) -> Optional[str]:
        row = self._one(
            "SELECT MAX(created_at) FROM MITRE_Mappings WHERE case_id = ?", (case_id,)
        )
        return row[0] if row else None
