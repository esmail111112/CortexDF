"""Data access for ``Acquisition_Metadata``."""

from __future__ import annotations

from typing import List, Optional

from app.core.models import Acquisition
from app.db.repositories.base import Repository

__all__ = ["AcquisitionRepository"]


class AcquisitionRepository(Repository):
    def add(self, acquisition: Acquisition) -> Acquisition:
        rowid, _ = self._execute(
            """
            INSERT INTO Acquisition_Metadata
                (evidence_id, acquisition_tool, tool_version,
                 acquisition_time, source_description)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                acquisition.evidence_id,
                acquisition.acquisition_tool,
                acquisition.tool_version,
                acquisition.acquisition_time,
                acquisition.source_description,
            ),
        )
        acquisition.acquisition_id = rowid
        return acquisition

    def get_for_evidence(self, evidence_id: int) -> Optional[Acquisition]:
        row = self._one(
            "SELECT * FROM Acquisition_Metadata WHERE evidence_id = ? "
            "ORDER BY acquisition_id ASC LIMIT 1",
            (evidence_id,),
        )
        return Acquisition.from_row(row) if row else None

    def list_for_evidence(self, evidence_id: int) -> List[Acquisition]:
        rows = self._all(
            "SELECT * FROM Acquisition_Metadata WHERE evidence_id = ? "
            "ORDER BY acquisition_id ASC",
            (evidence_id,),
        )
        return [Acquisition.from_row(row) for row in rows]
