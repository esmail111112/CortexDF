"""Data access for ``Imported_Custody_Events`` (Stage 8 Part B).

Holds the custody subsequence that travelled in a ``.cortexdf`` bundle, with
every event's ORIGINAL hashes preserved. Verified only for internal
self-consistency -- never replayed against this installation's global chain.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Mapping, Optional, Sequence, Tuple

from app.core.hashing import compute_event_hash
from app.core.utils import utcnow_iso
from app.db.repositories.base import Repository

__all__ = ["ImportedCustodyRepository", "ImportedCustodyEvent"]


@dataclass
class ImportedCustodyEvent:
    imported_id: int
    local_case_id: str
    bundle_import_id: str
    imported_at: str
    original_event_id: Optional[int]
    original_case_id: Optional[str]
    original_evidence_id: Optional[int]
    actor: str
    timestamp: str
    event_type: str
    result: Optional[str]
    tool_used: Optional[str]
    previous_event_hash: str
    event_hash: str
    self_consistent: bool

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "ImportedCustodyEvent":
        return cls(
            imported_id=row["imported_id"], local_case_id=row["local_case_id"],
            bundle_import_id=row["bundle_import_id"], imported_at=row["imported_at"],
            original_event_id=row["original_event_id"],
            original_case_id=row["original_case_id"],
            original_evidence_id=row["original_evidence_id"],
            actor=row["actor"], timestamp=row["timestamp"],
            event_type=row["event_type"], result=row["result"],
            tool_used=row["tool_used"],
            previous_event_hash=row["previous_event_hash"],
            event_hash=row["event_hash"],
            self_consistent=bool(row["self_consistent"]),
        )


class ImportedCustodyRepository(Repository):
    def add_many(
        self, local_case_id: str, bundle_import_id: str, events: Sequence[dict]
    ) -> int:
        """Insert audit-log events verbatim. ``events`` are dicts as written to
        ``audit-log.jsonl`` (original_* fields, original hashes)."""
        ts = utcnow_iso()
        n = 0
        for e in events:
            recomputed = compute_event_hash(
                previous_event_hash=e["previous_event_hash"],
                case_id=e.get("case_id"), evidence_id=e.get("evidence_id"),
                actor=e["actor"], timestamp=e["timestamp"],
                event_type=e["event_type"], result=e.get("result"),
                tool_used=e.get("tool_used"),
            )
            self._execute(
                """
                INSERT INTO Imported_Custody_Events
                    (local_case_id, bundle_import_id, imported_at,
                     original_event_id, original_case_id, original_evidence_id,
                     actor, timestamp, event_type, result, tool_used,
                     previous_event_hash, event_hash, self_consistent)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (local_case_id, bundle_import_id, ts,
                 e.get("event_id"), e.get("case_id"), e.get("evidence_id"),
                 e["actor"], e["timestamp"], e["event_type"], e.get("result"),
                 e.get("tool_used"), e["previous_event_hash"], e["event_hash"],
                 int(recomputed == e["event_hash"])),
            )
            n += 1
        return n

    def list_for_case(self, local_case_id: str) -> List[ImportedCustodyEvent]:
        return [
            ImportedCustodyEvent.from_row(r)
            for r in self._all(
                "SELECT * FROM Imported_Custody_Events WHERE local_case_id = ? "
                "ORDER BY imported_id ASC",
                (local_case_id,),
            )
        ]

    def has_any(self, local_case_id: str) -> bool:
        return self._one(
            "SELECT 1 FROM Imported_Custody_Events WHERE local_case_id = ? LIMIT 1",
            (local_case_id,),
        ) is not None

    def verify_subsequence(self, local_case_id: str) -> Tuple[bool, Optional[int]]:
        """Re-check each imported event's hash against its own fields, in order.

        Returns ``(True, None)`` if every event is internally self-consistent,
        else ``(False, original_event_id)`` for the first that is not.
        """
        for ev in self.list_for_case(local_case_id):
            recomputed = compute_event_hash(
                previous_event_hash=ev.previous_event_hash,
                case_id=ev.original_case_id, evidence_id=ev.original_evidence_id,
                actor=ev.actor, timestamp=ev.timestamp, event_type=ev.event_type,
                result=ev.result, tool_used=ev.tool_used,
            )
            if recomputed != ev.event_hash:
                return False, ev.original_event_id
        return True, None
