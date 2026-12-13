"""Data access for ``finding_sources`` (Stage 6) -- Finding <-> source rows."""

from __future__ import annotations

from typing import Iterable, List, Tuple

from app.core.utils import utcnow_iso
from app.db.repositories.base import Repository

__all__ = ["FindingSourcesRepository"]


class FindingSourcesRepository(Repository):
    def add_many(
        self, finding_id: int, source_table: str, row_ids: Iterable[int]
    ) -> int:
        ts = utcnow_iso()
        n = 0
        for row_id in row_ids:
            if row_id is None:
                continue
            _, changed = self._execute(
                "INSERT OR IGNORE INTO finding_sources "
                "(finding_id, source_table, source_row_id, added_at) "
                "VALUES (?, ?, ?, ?)",
                (finding_id, source_table, int(row_id), ts),
            )
            n += changed
        return n

    def add(self, finding_id: int, source_table: str, row_id: int) -> None:
        self.add_many(finding_id, source_table, [row_id])

    def for_finding(self, finding_id: int) -> List[Tuple[str, int]]:
        """``[(source_table, source_row_id), ...]`` for one Finding."""
        return [
            (r["source_table"], r["source_row_id"])
            for r in self._all(
                "SELECT source_table, source_row_id FROM finding_sources "
                "WHERE finding_id = ? ORDER BY finding_source_id ASC",
                (finding_id,),
            )
        ]

    def findings_for_row(self, source_table: str, row_id: int) -> List[int]:
        return [
            r["finding_id"]
            for r in self._all(
                "SELECT DISTINCT finding_id FROM finding_sources "
                "WHERE source_table = ? AND source_row_id = ?",
                (source_table, row_id),
            )
        ]

    def count_for_finding(self, finding_id: int) -> int:
        row = self._one(
            "SELECT COUNT(*) FROM finding_sources WHERE finding_id = ?", (finding_id,)
        )
        return int(row[0]) if row else 0
