"""Data access for ``Reports`` (Stage 8) -- append-only report version log."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Mapping, Optional

from app.db.repositories.base import Repository

__all__ = ["ReportRepository", "ReportRow"]


@dataclass
class ReportRow:
    report_id: int
    case_id: str
    generated_at: str
    format: str
    file_path: str
    risk_computed_at: Optional[str] = None
    correlation_built_at: Optional[str] = None
    was_stale: bool = False

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "ReportRow":
        return cls(
            report_id=row["report_id"], case_id=row["case_id"],
            generated_at=row["generated_at"], format=row["format"],
            file_path=row["file_path"],
            risk_computed_at=row["risk_computed_at"] if "risk_computed_at" in row.keys() else None,
            correlation_built_at=row["correlation_built_at"] if "correlation_built_at" in row.keys() else None,
            was_stale=bool(row["was_stale"]) if "was_stale" in row.keys() else False,
        )


class ReportRepository(Repository):
    def add(
        self, *, case_id: str, generated_at: str, fmt: str, file_path: str,
        risk_computed_at: Optional[str] = None,
        correlation_built_at: Optional[str] = None, was_stale: bool = False,
    ) -> ReportRow:
        rowid, _ = self._execute(
            """
            INSERT INTO Reports
                (case_id, generated_at, format, file_path,
                 risk_computed_at, correlation_built_at, was_stale)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (case_id, generated_at, fmt, file_path,
             risk_computed_at, correlation_built_at, int(bool(was_stale))),
        )
        return ReportRow(
            report_id=rowid, case_id=case_id, generated_at=generated_at,
            format=fmt, file_path=file_path, risk_computed_at=risk_computed_at,
            correlation_built_at=correlation_built_at, was_stale=was_stale,
        )

    def list_for_case(self, case_id: str) -> List[ReportRow]:
        return [
            ReportRow.from_row(r)
            for r in self._all(
                "SELECT * FROM Reports WHERE case_id = ? ORDER BY report_id DESC",
                (case_id,),
            )
        ]

    def get(self, report_id: int) -> Optional[ReportRow]:
        row = self._one("SELECT * FROM Reports WHERE report_id = ?", (report_id,))
        return ReportRow.from_row(row) if row else None
