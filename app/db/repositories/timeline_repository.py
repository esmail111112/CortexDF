"""Data access for ``Timeline_Events`` (Stage 6) + the on-demand MFT projection.

Everything here is read *paginated* -- the timeline is the largest table in the
system (tens of thousands of rows already, more once Disk data lands) and the UI
must never load it all into memory.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Optional, Sequence

from app.core.timeline import TimelineEvent
from app.core.timeutil import canonical_utc
from app.core.utils import utcnow_iso
from app.db.repositories.base import independent_source_sql, Nocase, order_by, Repository, Sort

__all__ = ["TimelineRepository", "TimelineFilters"]


@dataclass
class TimelineFilters:
    source_table: Optional[str] = None
    event_type: Optional[str] = None
    evidence_id: Optional[int] = None
    text: Optional[str] = None      # case-insensitive substring on summary
    # only rows linked to a Finding / corroborated IOC (the default view);
    # needs the case id, so it is applied by the repository, not by where()
    key_events_only: bool = False

    def where(self) -> tuple[str, list]:
        clauses, params = [], []
        if self.source_table:
            clauses.append("source_table = ?")
            params.append(self.source_table)
        if self.event_type:
            clauses.append("event_type = ?")
            params.append(self.event_type)
        if self.evidence_id is not None:
            clauses.append("evidence_id = ?")
            params.append(self.evidence_id)
        if self.text:
            clauses.append("LOWER(summary) LIKE ?")
            params.append(f"%{self.text.lower()}%")
        return (" AND ".join(clauses), params)


# "Key events": a timeline row whose source row is cited by an active Finding,
# contributes to a cross-source-corroborated IOC (one whose rows span more than
# one source table), or sits behind an Attack-chain node. Attack-chain nodes are
# built from MITRE mappings, which hang off a Finding (covered by the first
# clause) or an IOC -- and THAT IOC NEED NOT BE CORROBORATED, so it needs the
# third clause; without it a charted attack-chain step could be missing from the
# default view.
# This is a DEFAULT VIEW, not a filter on what exists: the full timeline is one
# toggle away and nothing is deleted.
#
# SHAPE MATTERS HERE -- this predicate runs once per timeline row.
# Each EXISTS is written so that **ioc_sources / finding_sources is the driving
# table**, matched on its selective ``(source_table, source_row_id)`` index, with
# the case check as an inner EXISTS. The obvious phrasing -- an inner JOIN to
# IOCs with ``i.case_id = ?`` -- reads better but lets SQLite drive the subquery
# from IOCs instead: for every timeline row it then walked every IOC in the case
# and ran a COUNT(DISTINCT) per IOC. Measured on the real case store
# (35,782 timeline rows, 15,300 IOCs, 112,248 ioc_sources rows) that cost
# **240 seconds** for one count, on the UI thread, to return 79 rows. The
# phrasing below returns the identical row set in **0.13 s**, a 1845x
# difference. A covering ``ioc_sources (source_table, source_row_id, ioc_id)``
# index was measured as an alternative and gave 0.12 s -- about 8% beyond the
# rewrite -- so it was not worth a migration and is not used.
#
# If this is ever edited, re-check ``EXPLAIN QUERY PLAN``: the ioc_sources
# searches must say ``source_table=? AND source_row_id=?``, never ``ioc_id=?``.
#
# "More than one source table" counts the Network Analyzer's Net_* tables as
# ONE source (independent_source_sql) -- a domain in a capture's DNS and TLS
# rows is one observation, not corroboration. Without packet-capture evidence
# the expression is the plain column, so every other case is unaffected.
_KEY_EVENT_SQL = """(
    EXISTS (SELECT 1 FROM finding_sources fs
              JOIN Findings f ON f.finding_id = fs.finding_id
             WHERE fs.source_table = Timeline_Events.source_table
               AND fs.source_row_id = Timeline_Events.source_row_id
               AND f.case_id = ? AND f.superseded_by_id IS NULL)
 OR EXISTS (SELECT 1 FROM ioc_sources s
             WHERE s.source_table = Timeline_Events.source_table
               AND s.source_row_id = Timeline_Events.source_row_id
               AND EXISTS (SELECT 1 FROM IOCs i
                            WHERE i.ioc_id = s.ioc_id AND i.case_id = ?)
               AND (SELECT COUNT(DISTINCT """ + independent_source_sql("s2.source_table") + """)
                      FROM ioc_sources s2 WHERE s2.ioc_id = s.ioc_id) > 1)
 OR EXISTS (SELECT 1 FROM ioc_sources ms
             WHERE ms.source_table = Timeline_Events.source_table
               AND ms.source_row_id = Timeline_Events.source_row_id
               AND EXISTS (SELECT 1 FROM MITRE_Mappings mm
                            WHERE mm.ioc_id = ms.ioc_id AND mm.case_id = ?))
)"""


# One sort-key vocabulary for the three timeline views (the table columns are
# the same); each view maps it onto the columns it actually has.
TIMELINE_SORTS = {
    "timestamp": ("timestamp",), "event_type": ("event_type",),
    "source_table": ("source_table",), "evidence_id": ("evidence_id",),
    "summary": (Nocase("summary"),),
}
# the on-demand filesystem view: its summary is "File <verb>: <path>"
MFT_TIMELINE_SORTS = {
    "timestamp": ("ts",), "event_type": ("event_type",),
    "source_table": ("source_table",), "evidence_id": ("evidence_id",),
    "summary": (Nocase("full_path"), "event_type"),
}
# the on-demand connection view: every row is NETWORK_CONNECTION from
# Net_Connections, and its summary reads "<protocol> <src> -> <dst>"
NET_TIMELINE_SORTS = {
    "timestamp": ("first_seen",), "event_type": ("first_seen",),
    "source_table": ("first_seen",), "evidence_id": ("evidence_id",),
    "summary": ("protocol", "src_ip", "dst_ip"),
}


class TimelineRepository(Repository):
    # -- write (build) ------------------------------------------------
    def add_events(self, events: Sequence[TimelineEvent], *, built_at: Optional[str] = None) -> int:
        built_at = built_at or utcnow_iso()
        n = 0
        for e in events:
            self._execute(
                """
                INSERT INTO Timeline_Events
                    (case_id, evidence_id, source_table, source_row_id,
                     timestamp, event_type, summary, details, built_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (e.case_id, e.evidence_id, e.source_table, e.source_row_id,
                 e.timestamp, e.event_type, e.summary, e.details_json(), built_at),
            )
            n += 1
        return n

    def delete_for_case(self, case_id: str) -> None:
        self._execute("DELETE FROM Timeline_Events WHERE case_id = ?", (case_id,))

    # -- read (paginated) -------------------------------------------
    def has_any(self, case_id: str) -> bool:
        return self._one(
            "SELECT 1 FROM Timeline_Events WHERE case_id = ? LIMIT 1", (case_id,)
        ) is not None

    def last_built_at(self, case_id: str) -> Optional[str]:
        row = self._one(
            "SELECT MAX(built_at) FROM Timeline_Events WHERE case_id = ?", (case_id,)
        )
        return row[0] if row else None

    def count(self, case_id: str, filters: Optional[TimelineFilters] = None) -> int:
        filters = filters or TimelineFilters()
        extra, params = filters.where()
        sql = "SELECT COUNT(*) FROM Timeline_Events WHERE case_id = ?"
        if extra:
            sql += " AND " + extra
        if filters.key_events_only:
            sql += " AND " + _KEY_EVENT_SQL
            params = [*params, case_id, case_id, case_id]
        row = self._one(sql, (case_id, *params))
        return int(row[0]) if row else 0

    def page(
        self, case_id: str, *, filters: Optional[TimelineFilters] = None,
        offset: int = 0, limit: int = 200, descending: bool = False,
        sort: Optional[Sort] = None,
    ) -> List[TimelineEvent]:
        filters = filters or TimelineFilters()
        extra, params = filters.where()
        where = "case_id = ?"
        if extra:
            where += " AND " + extra
        if filters.key_events_only:
            where += " AND " + _KEY_EVENT_SQL
            params = [*params, case_id, case_id, case_id]
        d = "DESC" if descending else "ASC"
        order = order_by(TIMELINE_SORTS, sort,
                         default=f"timestamp {d}, timeline_event_id {d}",
                         tiebreak=("timeline_event_id",))
        rows = self._page_rows("Timeline_Events", where, (case_id, *params), order,
                               offset, limit, id_col="timeline_event_id")
        return [TimelineEvent.from_row(r) for r in rows]

    def events_for_refs(
        self, case_id: str, refs: Sequence[tuple], *, limit: int = 500
    ) -> List[TimelineEvent]:
        """Timeline rows whose (source_table, source_row_id) is in ``refs``.

        Used by the report to surface "events linked to a Finding" without
        embedding the whole (tens-of-thousands-of-rows) timeline.
        """
        refs = [(t, int(r)) for t, r in refs if r is not None]
        if not refs:
            return []
        out: List[TimelineEvent] = []
        CHUNK = 400
        for i in range(0, len(refs), CHUNK):
            batch = refs[i:i + CHUNK]
            ph = " OR ".join("(source_table = ? AND source_row_id = ?)" for _ in batch)
            params: list = [case_id]
            for t, r in batch:
                params += [t, r]
            rows = self._all(
                f"SELECT * FROM Timeline_Events WHERE case_id = ? AND ({ph}) "
                f"ORDER BY timestamp ASC, timeline_event_id ASC",
                tuple(params),
            )
            out.extend(TimelineEvent.from_row(r) for r in rows)
            if len(out) >= limit:
                break
        return out[:limit]

    def min_timestamp_by_ref(
        self, case_id: str, refs: Sequence[tuple]
    ) -> dict:
        """``{(source_table, source_row_id): earliest_canonical_utc}`` for the
        given refs that HAVE a materialised timeline row.

        A source row can project several timeline rows (e.g. a process ->
        CREATED + EXITED), so the earliest is taken. Refs with no timeline row
        (MFT is never materialised; a row whose time failed to parse is
        dropped) are simply absent from the result -- the caller falls back to
        reading the source table directly. Read-only; adds no state.
        """
        clean = [(t, int(r)) for t, r in refs if r is not None]
        if not clean:
            return {}
        out: dict = {}
        CHUNK = 400
        for i in range(0, len(clean), CHUNK):
            batch = clean[i:i + CHUNK]
            ph = " OR ".join("(source_table = ? AND source_row_id = ?)" for _ in batch)
            params: list = [case_id]
            for t, r in batch:
                params += [t, r]
            for row in self._all(
                f"SELECT source_table, source_row_id, MIN(timestamp) AS ts "
                f"FROM Timeline_Events WHERE case_id = ? AND ({ph}) "
                f"GROUP BY source_table, source_row_id",
                tuple(params),
            ):
                out[(row["source_table"], row["source_row_id"])] = row["ts"]
        return out

    def distinct(self, case_id: str, column: str) -> List[Any]:
        if column not in {"source_table", "event_type", "evidence_id"}:
            raise ValueError(f"not a filterable column: {column!r}")
        rows = self._all(
            f"SELECT DISTINCT {column} FROM Timeline_Events WHERE case_id = ? "
            f"ORDER BY {column}",
            (case_id,),
        )
        return [r[0] for r in rows if r[0] is not None]

    # -- on-demand filesystem projection (never materialised) --------
    # One synthetic timeline row per populated timestamp per filesystem entry,
    # projected at query time and paginated, from BOTH filesystem listings:
    #   * Disk_MFT_Entries (NTFS)  -- $STANDARD_INFORMATION MACB
    #   * Disk_Fs_Entries (ext2/3/4) -- mtime / atime / ctime / crtime
    # Neither is written into Timeline_Events: a real volume is 100k-1M
    # entries x 4 timestamps (a Linux root filesystem is typically 100k-500k
    # entries -- the same order as an NTFS $MFT), so both stay on-demand.
    # (ext i_dtime is not projected: it is empty for every live entry the
    # listing contains.)
    _MFT_COLS = (
        ("si_created", "FILE_CREATED"),
        ("si_modified", "FILE_MODIFIED"),
        ("si_accessed", "FILE_ACCESSED"),
        ("si_entry_changed", "FILE_RECORD_CHANGED"),
    )
    _FS_COLS = (
        ("created", "FILE_CREATED"),
        ("modified", "FILE_MODIFIED"),
        ("accessed", "FILE_ACCESSED"),
        ("changed", "FILE_RECORD_CHANGED"),     # inode change time
    )

    # Column shape every branch of the UNION (and the empty-evidence fallback)
    # must produce, so the outer query's WHERE/ORDER BY always resolve --
    # SQLite takes a subquery's column names from its first SELECT.
    _MFT_EMPTY_SQL = (
        "SELECT NULL AS source_row_id, NULL AS evidence_id, NULL AS entry_number, "
        "NULL AS file_name, NULL AS full_path, NULL AS is_deleted, "
        "NULL AS is_directory, NULL AS size_bytes, NULL AS partition_index, "
        "NULL AS event_type, NULL AS ts, NULL AS source_table WHERE 0"
    )

    def _mft_union_sql(self, evidence_ids: Sequence[int]) -> tuple[str, list]:
        if not evidence_ids:
            return (self._MFT_EMPTY_SQL, [])
        ph = ",".join("?" for _ in evidence_ids)
        parts = []
        params: list = []
        for col, etype in self._MFT_COLS:
            parts.append(
                f"SELECT id AS source_row_id, evidence_id, entry_number, file_name, "
                f"full_path, is_deleted, is_directory, size_bytes, partition_index, "
                f"'{etype}' AS event_type, {col} AS ts, "
                f"'Disk_MFT_Entries' AS source_table "
                f"FROM Disk_MFT_Entries "
                f"WHERE evidence_id IN ({ph}) AND {col} IS NOT NULL AND {col} != '' "
                f"AND {col} > '1971'"
            )
            params.extend(evidence_ids)
        for col, etype in self._FS_COLS:
            parts.append(
                f"SELECT id AS source_row_id, evidence_id, inode AS entry_number, "
                f"file_name, full_path, 0 AS is_deleted, "
                f"(file_type = 'dir') AS is_directory, size_bytes, partition_index, "
                f"'{etype}' AS event_type, {col} AS ts, "
                f"'Disk_Fs_Entries' AS source_table "
                f"FROM Disk_Fs_Entries "
                f"WHERE evidence_id IN ({ph}) AND {col} IS NOT NULL AND {col} != '' "
                f"AND {col} > '1971'"
            )
            params.extend(evidence_ids)
        return (" UNION ALL ".join(parts), params)

    def mft_count(
        self, evidence_ids: Sequence[int], *, event_type: Optional[str] = None,
        text: Optional[str] = None,
    ) -> int:
        union, params = self._mft_union_sql(list(evidence_ids))
        sql = f"SELECT COUNT(*) FROM ({union})"
        clauses = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if text:
            clauses.append("(LOWER(full_path) LIKE ? OR LOWER(file_name) LIKE ?)")
            params += [f"%{text.lower()}%", f"%{text.lower()}%"]
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        row = self._one(sql, tuple(params))
        return int(row[0]) if row else 0

    def mft_page(
        self, case_id: str, evidence_ids: Sequence[int], *,
        event_type: Optional[str] = None, text: Optional[str] = None,
        offset: int = 0, limit: int = 200, descending: bool = False,
        sort: Optional[Sort] = None,
    ) -> List[TimelineEvent]:
        union, params = self._mft_union_sql(list(evidence_ids))
        sql = f"SELECT * FROM ({union})"
        clauses = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if text:
            clauses.append("(LOWER(full_path) LIKE ? OR LOWER(file_name) LIKE ?)")
            params += [f"%{text.lower()}%", f"%{text.lower()}%"]
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        d = "DESC" if descending else "ASC"
        # one source row projects up to four events (and $MFT + ext rows share
        # ids), so the tiebreak is the whole (table, row, event) identity
        tiebreak = ("source_table", "source_row_id", "event_type")
        order = order_by(MFT_TIMELINE_SORTS, sort,
                         default=", ".join(f"{c} {d}" for c in ("ts",) + tiebreak),
                         tiebreak=tiebreak)
        sql += f" ORDER BY {order} LIMIT ? OFFSET ?"
        params += [int(limit), int(offset)]

        out: List[TimelineEvent] = []
        for r in self._all(sql, tuple(params)):
            is_ext = r["source_table"] == "Disk_Fs_Entries"
            name = r["full_path"] or r["file_name"] or f"entry {r['entry_number']}"
            verb = {"FILE_CREATED": "created", "FILE_MODIFIED": "modified",
                    "FILE_ACCESSED": "accessed",
                    "FILE_RECORD_CHANGED": "inode changed" if is_ext
                    else "MFT-record changed"}[r["event_type"]]
            out.append(TimelineEvent(
                case_id=case_id, evidence_id=r["evidence_id"],
                source_table=r["source_table"], source_row_id=r["source_row_id"],
                timestamp=canonical_utc(r["ts"]) or r["ts"],
                event_type=r["event_type"],
                summary=(f"File {verb}: {name}"
                         + (" (deleted)" if r["is_deleted"] else "")
                         + (" [dir]" if r["is_directory"] else "")),
                details={
                    "entry_number": r["entry_number"], "full_path": r["full_path"],
                    "file_name": r["file_name"], "is_deleted": bool(r["is_deleted"]),
                    "is_directory": bool(r["is_directory"]),
                    "size_bytes": r["size_bytes"],
                    "partition_index": r["partition_index"],
                },
            ))
        return out

    # -- on-demand network connection projection (never materialised) ------
    # One synthetic NETWORK_CONNECTION event per Net_Connections row, at its
    # first packet, projected at query time and paginated -- see timeline.py
    # for why connection starts are not written into Timeline_Events.
    def _net_conn_where(self, evidence_ids: Sequence[int], text: Optional[str]):
        if not evidence_ids:
            return "0", []
        ph = ",".join("?" for _ in evidence_ids)
        clauses = [f"evidence_id IN ({ph})", "first_seen IS NOT NULL"]
        params: list = [int(e) for e in evidence_ids]
        if text:
            like = f"%{text.lower()}%"
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR LOWER(protocol) LIKE ? "
                           "OR CAST(dst_port AS TEXT) = ?)")
            params += [like, like, like, text.strip()]
        return " AND ".join(clauses), params

    def net_connections_count(self, evidence_ids: Sequence[int], *,
                              text: Optional[str] = None) -> int:
        where, params = self._net_conn_where(evidence_ids, text)
        row = self._one(f"SELECT COUNT(*) FROM Net_Connections WHERE {where}", tuple(params))
        return int(row[0]) if row else 0

    def net_connections_page(
        self, case_id: str, evidence_ids: Sequence[int], *, text: Optional[str] = None,
        offset: int = 0, limit: int = 200, sort: Optional[Sort] = None,
    ) -> List[TimelineEvent]:
        where, params = self._net_conn_where(evidence_ids, text)
        order = order_by(NET_TIMELINE_SORTS, sort, default="first_seen ASC, id ASC")
        rows = self._page_rows("Net_Connections", where, params, order, offset, limit)
        out: List[TimelineEvent] = []
        for r in rows:
            dst = f"{r['dst_ip']}:{r['dst_port']}" if r["dst_port"] is not None else r["dst_ip"]
            src = f"{r['src_ip']}:{r['src_port']}" if r["src_port"] is not None else r["src_ip"]
            out.append(TimelineEvent(
                case_id=case_id, evidence_id=r["evidence_id"],
                source_table="Net_Connections", source_row_id=r["id"],
                timestamp=canonical_utc(r["first_seen"]) or r["first_seen"],
                event_type="NETWORK_CONNECTION",
                summary=(f"{r['protocol']} {src} -> {dst}"
                         + (f" ({r['state']})" if r["state"] else "")
                         + f"  {r['src_packets'] + r['dst_packets']} packets, "
                           f"{r['src_bytes'] + r['dst_bytes']:,} bytes"),
                details={"flow_id": r["flow_id"], "protocol": r["protocol"],
                         "src_ip": r["src_ip"], "src_port": r["src_port"],
                         "dst_ip": r["dst_ip"], "dst_port": r["dst_port"],
                         "state": r["state"], "last_seen": r["last_seen"]},
            ))
        return out
