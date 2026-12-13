"""Data access for ``Evidence_Artifacts``.

A row is only written once the file copy + hash have succeeded, so
``size_bytes`` and ``sha256`` are always populated (enforced ``NOT NULL`` by
migration 002). There is intentionally no ``update`` for those fields -- an
original's identity never changes after import.
"""

from __future__ import annotations

from typing import List, Optional

from app.core.models import Evidence, EvidenceSegment
from app.db.repositories.base import Repository

__all__ = ["EvidenceRepository"]


class EvidenceRepository(Repository):
    def add(self, evidence: Evidence) -> Evidence:
        if evidence.size_bytes is None or evidence.sha256 is None:
            raise ValueError("evidence rows require size_bytes and sha256")
        rowid, _ = self._execute(
            """
            INSERT INTO Evidence_Artifacts
                (case_id, file_name, evidence_type, source_path, stored_path,
                 size_bytes, sha256, imported_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence.case_id,
                evidence.file_name,
                evidence.evidence_type,
                evidence.source_path,
                evidence.stored_path,
                evidence.size_bytes,
                evidence.sha256,
                evidence.imported_at,
            ),
        )
        evidence.evidence_id = rowid
        return evidence

    def get(self, evidence_id: int) -> Optional[Evidence]:
        row = self._one(
            "SELECT * FROM Evidence_Artifacts WHERE evidence_id = ?", (evidence_id,)
        )
        return Evidence.from_row(row) if row else None

    def list_for_case(
        self, case_id: str, *, include_archived: bool = False
    ) -> List[Evidence]:
        sql = "SELECT * FROM Evidence_Artifacts WHERE case_id = ?"
        if not include_archived:
            sql += " AND archived_at IS NULL"
        sql += " ORDER BY evidence_id ASC"
        return [Evidence.from_row(row) for row in self._all(sql, (case_id,))]

    def set_archived(self, evidence_id: int, archived_at: Optional[str]) -> None:
        """Set (ISO string) or clear (None) the archive marker. Non-destructive."""
        self._execute(
            "UPDATE Evidence_Artifacts SET archived_at = ? WHERE evidence_id = ?",
            (archived_at, evidence_id),
        )

    def exists_with_name(self, case_id: str, file_name: str) -> bool:
        return self._one(
            "SELECT 1 FROM Evidence_Artifacts WHERE case_id = ? AND file_name = ?",
            (case_id, file_name),
        ) is not None

    # -- split EWF images: segment 2..N (append-only, like the evidence row) --
    def add_segment(self, segment: EvidenceSegment) -> EvidenceSegment:
        rowid, _ = self._execute(
            """
            INSERT INTO Evidence_Segments
                (evidence_id, segment_number, file_name, source_path, stored_path,
                 size_bytes, sha256, imported_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (segment.evidence_id, segment.segment_number, segment.file_name,
             segment.source_path, segment.stored_path, segment.size_bytes,
             segment.sha256, segment.imported_at),
        )
        segment.segment_id = rowid
        return segment

    def segments_for(self, evidence_id: int) -> List[EvidenceSegment]:
        return [
            EvidenceSegment.from_row(r)
            for r in self._all(
                "SELECT * FROM Evidence_Segments WHERE evidence_id = ? "
                "ORDER BY segment_number ASC",
                (evidence_id,),
            )
        ]

    def find_by_sha256(self, sha256: str) -> Optional[Evidence]:
        """The earliest evidence row with this hash, across *all* cases.

        A hash match anywhere in the store is forensically significant (the
        same file associated with a second investigation), so this is not
        scoped to one case -- see README "Duplicate evidence detection".
        """
        row = self._one(
            "SELECT * FROM Evidence_Artifacts WHERE sha256 = ? "
            "ORDER BY evidence_id ASC LIMIT 1",
            (sha256,),
        )
        return Evidence.from_row(row) if row else None
