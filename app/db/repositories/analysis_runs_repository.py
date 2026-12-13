"""Data access for ``Analysis_Runs`` (RAM now; Disk/Log reuse it)."""

from __future__ import annotations

from typing import List, Optional

from app.core.analysis import AnalysisRun, RunStatus
from app.core.utils import utcnow_iso
from app.db.repositories.base import Repository

__all__ = ["AnalysisRunsRepository"]


class AnalysisRunsRepository(Repository):
    def start(self, run: AnalysisRun) -> AnalysisRun:
        run.started_at = run.started_at or utcnow_iso()
        run.status = RunStatus.RUNNING
        rowid, _ = self._execute(
            """
            INSERT INTO Analysis_Runs
                (case_id, evidence_id, analyzer_type, tool_name, tool_version,
                 plugin_or_module, command_executed, status, started_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run.case_id,
                run.evidence_id,
                run.analyzer_type,
                run.tool_name,
                run.tool_version,
                run.plugin_or_module,
                run.command_executed,
                run.status,
                run.started_at,
            ),
        )
        run.run_id = rowid
        return run

    def mark_completed(self, run_id: int, output_path: str) -> None:
        self._execute(
            "UPDATE Analysis_Runs SET status = ?, finished_at = ?, output_path = ?, "
            "error_message = NULL WHERE run_id = ?",
            (RunStatus.COMPLETED, utcnow_iso(), output_path, run_id),
        )

    def mark_failed(self, run_id: int, error_message: str) -> None:
        self._execute(
            "UPDATE Analysis_Runs SET status = ?, finished_at = ?, error_message = ? "
            "WHERE run_id = ?",
            (RunStatus.FAILED, utcnow_iso(), error_message[:4000], run_id),
        )

    def get(self, run_id: int) -> Optional[AnalysisRun]:
        row = self._one("SELECT * FROM Analysis_Runs WHERE run_id = ?", (run_id,))
        return AnalysisRun.from_row(row) if row else None

    def list_for_evidence(
        self, evidence_id: int, *, analyzer_type: Optional[str] = None
    ) -> List[AnalysisRun]:
        sql = "SELECT * FROM Analysis_Runs WHERE evidence_id = ?"
        params: list = [evidence_id]
        if analyzer_type is not None:
            sql += " AND analyzer_type = ?"
            params.append(analyzer_type)
        sql += " ORDER BY run_id ASC"
        return [AnalysisRun.from_row(r) for r in self._all(sql, tuple(params))]

    def list_for_case(self, case_id: str) -> List[AnalysisRun]:
        return [
            AnalysisRun.from_row(r)
            for r in self._all(
                "SELECT * FROM Analysis_Runs WHERE case_id = ? ORDER BY run_id ASC",
                (case_id,),
            )
        ]

    def fail_running(self, evidence_id: int, error_message: str) -> int:
        """Close every still-RUNNING run of this evidence as FAILED.

        Used when an analyzer dies unexpectedly: without it the row stays
        RUNNING forever and the evidence reads as "analysis in progress" (Run
        button disabled) until someone edits the database.
        """
        _rowid, n = self._execute(
            "UPDATE Analysis_Runs SET status = ?, finished_at = ?, error_message = ? "
            "WHERE evidence_id = ? AND status = ?",
            (RunStatus.FAILED, utcnow_iso(), error_message[:4000], evidence_id,
             RunStatus.RUNNING),
        )
        return n

    def has_running(self, evidence_id: int) -> bool:
        return self._one(
            "SELECT 1 FROM Analysis_Runs WHERE evidence_id = ? AND status = ? LIMIT 1",
            (evidence_id, RunStatus.RUNNING),
        ) is not None
