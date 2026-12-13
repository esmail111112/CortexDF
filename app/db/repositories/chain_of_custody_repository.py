"""Data access for the append-only, hash-chained ``Chain_Of_Custody`` log."""

from __future__ import annotations

from typing import List, Optional, Tuple

from app.core.events import CustodyEventType
from app.core.hashing import GENESIS_HASH, compute_event_hash
from app.core.models import CustodyEvent
from app.core.utils import utcnow_iso
from app.db.repositories.base import Repository

__all__ = ["ChainOfCustodyRepository"]

_VERIFICATION_TYPES = (
    CustodyEventType.EVIDENCE_VERIFIED,
    CustodyEventType.VERIFICATION_FAILED,
)


class ChainOfCustodyRepository(Repository):
    def last_event(self) -> Optional[CustodyEvent]:
        row = self._one(
            "SELECT * FROM Chain_Of_Custody ORDER BY event_id DESC LIMIT 1"
        )
        return CustodyEvent.from_row(row) if row else None

    def append(
        self,
        *,
        actor: str,
        event_type: str,
        case_id: Optional[str] = None,
        evidence_id: Optional[int] = None,
        result: Optional[str] = None,
        tool_used: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> CustodyEvent:
        """Append one event, chaining its hash to the previous row.

        Reads the previous row and inserts the new one in a single transaction
        so two concurrent appends cannot both chain from the same parent.
        """
        with self.db.transaction():
            ts = timestamp or utcnow_iso()
            previous = self.last_event()
            previous_hash = previous.event_hash if previous else GENESIS_HASH

            event_hash = compute_event_hash(
                previous_event_hash=previous_hash,
                case_id=case_id,
                evidence_id=evidence_id,
                actor=actor,
                timestamp=ts,
                event_type=event_type,
                result=result,
                tool_used=tool_used,
            )

            rowid, _ = self._execute(
                """
                INSERT INTO Chain_Of_Custody
                    (case_id, evidence_id, actor, timestamp, event_type,
                     result, tool_used, previous_event_hash, event_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    evidence_id,
                    actor,
                    ts,
                    event_type,
                    result,
                    tool_used,
                    previous_hash,
                    event_hash,
                ),
            )

        return CustodyEvent(
            event_id=rowid,
            case_id=case_id,
            evidence_id=evidence_id,
            actor=actor,
            timestamp=ts,
            event_type=event_type,
            result=result,
            tool_used=tool_used,
            previous_event_hash=previous_hash,
            event_hash=event_hash,
        )

    def list_all(self) -> List[CustodyEvent]:
        rows = self._all("SELECT * FROM Chain_Of_Custody ORDER BY event_id ASC")
        return [CustodyEvent.from_row(row) for row in rows]

    def list_for_case(self, case_id: str) -> List[CustodyEvent]:
        rows = self._all(
            "SELECT * FROM Chain_Of_Custody WHERE case_id = ? ORDER BY event_id ASC",
            (case_id,),
        )
        return [CustodyEvent.from_row(row) for row in rows]

    def list_for_evidence(self, evidence_id: int) -> List[CustodyEvent]:
        rows = self._all(
            "SELECT * FROM Chain_Of_Custody WHERE evidence_id = ? ORDER BY event_id ASC",
            (evidence_id,),
        )
        return [CustodyEvent.from_row(row) for row in rows]

    def last_verification(self, evidence_id: int) -> Optional[CustodyEvent]:
        row = self._one(
            "SELECT * FROM Chain_Of_Custody "
            "WHERE evidence_id = ? AND event_type IN (?, ?) "
            "ORDER BY event_id DESC LIMIT 1",
            (evidence_id, *_VERIFICATION_TYPES),
        )
        return CustodyEvent.from_row(row) if row else None

    def verify_chain(self) -> Tuple[bool, Optional[int]]:
        """Recompute the whole chain.

        Returns ``(True, None)`` if intact, or ``(False, event_id)`` pointing at
        the first row whose stored hashes disagree with the recomputation.

        The chain is global (ordered by ``event_id``) rather than per-case, so a
        tampered row anywhere invalidates every later row -- full per-case
        tamper-response workflow is a later stage; this is the primitive.
        """
        previous_hash = GENESIS_HASH
        for event in self.list_all():
            expected = compute_event_hash(
                previous_event_hash=previous_hash,
                case_id=event.case_id,
                evidence_id=event.evidence_id,
                actor=event.actor,
                timestamp=event.timestamp,
                event_type=event.event_type,
                result=event.result,
                tool_used=event.tool_used,
            )
            if event.previous_event_hash != previous_hash or event.event_hash != expected:
                return False, event.event_id
            previous_hash = event.event_hash
        return True, None
