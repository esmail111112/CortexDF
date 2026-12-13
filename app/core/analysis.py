"""Shared types for analyzer runs (RAM now; Disk / Log reuse these)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

__all__ = ["AnalyzerType", "RunStatus", "AnalysisRun"]


class AnalyzerType:
    RAM = "RAM"
    DISK = "DISK"      # Stage 4
    LOG = "LOG"        # Stage 5
    NETWORK = "NETWORK"   # packet captures (network_analyzer.py)

    ALL = (RAM, DISK, LOG, NETWORK)


class RunStatus:
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"

    ALL = (RUNNING, COMPLETED, FAILED)


def _get(row: Mapping[str, Any], key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError):
        return default


@dataclass
class AnalysisRun:
    case_id: str
    evidence_id: int
    analyzer_type: str
    tool_name: str
    started_at: str
    status: str = RunStatus.RUNNING
    tool_version: Optional[str] = None
    plugin_or_module: Optional[str] = None
    command_executed: Optional[str] = None
    finished_at: Optional[str] = None
    output_path: Optional[str] = None
    error_message: Optional[str] = None
    run_id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "AnalysisRun":
        return cls(
            run_id=_get(row, "run_id"),
            case_id=row["case_id"],
            evidence_id=row["evidence_id"],
            analyzer_type=row["analyzer_type"],
            tool_name=row["tool_name"],
            tool_version=_get(row, "tool_version"),
            plugin_or_module=_get(row, "plugin_or_module"),
            command_executed=_get(row, "command_executed"),
            status=row["status"],
            started_at=row["started_at"],
            finished_at=_get(row, "finished_at"),
            output_path=_get(row, "output_path"),
            error_message=_get(row, "error_message"),
        )
