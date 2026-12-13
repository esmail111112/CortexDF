"""Data access for the unified ``Log_Events`` table (Stage 5)."""

from __future__ import annotations

from typing import List, Optional, Sequence

from app.core.models import LogEvent
from app.db.repositories.base import Nocase, order_by, Repository, Sort

__all__ = ["LogRepository"]


EVENT_SORTS = {
    "source": ("source",), "channel": (Nocase("channel_or_log"),),
    "event_id": ("windows_event_id",), "level": ("level",), "timestamp": ("timestamp",),
    "host": (Nocase("computer_or_host"),), "user": (Nocase("user"),),
    "summary": (Nocase("summary"),),
}


class LogRepository(Repository):
    def add_events(self, rows: Sequence[LogEvent]) -> List[int]:
        ids: List[int] = []
        for r in rows:
            rowid, _ = self._execute(
                """
                INSERT INTO Log_Events
                    (evidence_id, run_id, source, channel_or_log, provider,
                     windows_event_id, record_number, level, timestamp,
                     computer_or_host, user, summary, details, source_file)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r.evidence_id, r.run_id, r.source, r.channel_or_log, r.provider,
                    r.windows_event_id, r.record_number, r.level, r.timestamp,
                    r.computer_or_host, r.user, r.summary, r.details_json(), r.source_file,
                ),
            )
            r.id = rowid
            ids.append(rowid)
        return ids

    def events_for_evidence(
        self, evidence_id: int, *, source: Optional[str] = None
    ) -> List[LogEvent]:
        sql = "SELECT * FROM Log_Events WHERE evidence_id = ?"
        params: list = [evidence_id]
        if source is not None:
            sql += " AND source = ?"
            params.append(source)
        sql += " ORDER BY timestamp ASC, id ASC"
        return [LogEvent.from_row(r) for r in self._all(sql, tuple(params))]

    def get_many(self, ids: Sequence[int]) -> List[LogEvent]:
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        rows = self._all(
            f"SELECT * FROM Log_Events WHERE id IN ({placeholders})", tuple(ids)
        )
        return [LogEvent.from_row(r) for r in rows]

    def count_for_evidence(self, evidence_id: int, *, source: Optional[str] = None) -> int:
        sql = "SELECT COUNT(*) FROM Log_Events WHERE evidence_id = ?"
        params: list = [evidence_id]
        if source is not None:
            sql += " AND source = ?"
            params.append(source)
        row = self._one(sql, tuple(params))
        return int(row[0]) if row else 0

    # -- paginated read (the real case has 30k+ Windows Events) ----------
    # ``flagged=True`` restricts to rows cited by a WARNING/CRITICAL LOG Finding
    # (the rows the non-paged view used to float to the top and colour).
    _FLAGGED_SUBQUERY = (
        "id IN (SELECT fs.source_row_id FROM finding_sources fs "
        "JOIN Findings f ON f.finding_id = fs.finding_id "
        "WHERE fs.source_table = 'Log_Events' "
        "AND f.severity IN ('WARNING', 'CRITICAL') "
        "AND f.superseded_by_id IS NULL AND f.evidence_id = ?)"
    )

    def _events_filter(
        self, evidence_id: int, source: Optional[str],
        text: Optional[str], flagged: Optional[bool],
    ) -> tuple[str, list]:
        clauses = ["evidence_id = ?"]
        params: list = [evidence_id]
        if source:
            clauses.append("source = ?")
            params.append(source)
        if text:
            like = f"%{text.lower()}%"
            clauses.append(
                "(LOWER(summary) LIKE ? OR LOWER(channel_or_log) LIKE ? "
                "OR CAST(windows_event_id AS TEXT) LIKE ?)"
            )
            params += [like, like, like]
        if flagged:
            clauses.append(self._FLAGGED_SUBQUERY)
            params.append(evidence_id)
        return " AND ".join(clauses), params

    def count_events(
        self, evidence_id: int, *, source: Optional[str] = None,
        text: Optional[str] = None, flagged: Optional[bool] = None,
    ) -> int:
        where, params = self._events_filter(evidence_id, source, text, flagged)
        row = self._one(f"SELECT COUNT(*) FROM Log_Events WHERE {where}", tuple(params))
        return int(row[0]) if row else 0

    def events_page(
        self, evidence_id: int, *, source: Optional[str] = None,
        text: Optional[str] = None, flagged: Optional[bool] = None,
        offset: int = 0, limit: int = 200, sort: Optional[Sort] = None,
    ) -> List[LogEvent]:
        where, params = self._events_filter(evidence_id, source, text, flagged)
        order = order_by(EVENT_SORTS, sort, default="timestamp ASC, id ASC")
        rows = self._page_rows("Log_Events", where, params, order, offset, limit)
        return [LogEvent.from_row(r) for r in rows]

    def delete_for_evidence(self, evidence_id: int) -> None:
        self._execute("DELETE FROM Log_Events WHERE evidence_id = ?", (evidence_id,))

    def has_any(self, evidence_id: int) -> bool:
        return self._one(
            "SELECT 1 FROM Log_Events WHERE evidence_id = ? LIMIT 1", (evidence_id,)
        ) is not None

    def events_by_windows_id(
        self, evidence_ids: Sequence[int], windows_event_id: int
    ) -> List[LogEvent]:
        """All events across ``evidence_ids`` with a given Windows Event ID
        (e.g. 4625). Ordered by timestamp for window sweeps."""
        if not evidence_ids:
            return []
        ph = ",".join("?" for _ in evidence_ids)
        rows = self._all(
            f"SELECT * FROM Log_Events WHERE evidence_id IN ({ph}) "
            f"AND windows_event_id = ? ORDER BY timestamp ASC, id ASC",
            (*evidence_ids, windows_event_id),
        )
        return [LogEvent.from_row(r) for r in rows]
