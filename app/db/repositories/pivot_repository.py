"""SQL for Pivot Search (read-only cross-reference over existing data).

Every method here only reads. The core layer (``app/core/pivot_search.py``)
decides *which* method to call with *what* normalized value; this module owns
the SQL text (repository rule) and nothing else.

Match patterns:
  * ``exact_ci``  -- ``LOWER(TRIM(col)) = ?`` scoped + ``LIMIT``. Used for
    names, addresses, single-value text columns. A linear scan on an
    unindexed column, but bounded by ``LIMIT`` and run on a background thread
    (measured ~30 ms worst case on the 33k-row Log_Events table).
  * ``substr_ci`` -- ``instr(LOWER(col), ?) > 0`` scoped + ``LIMIT``. An
    *exact-substring* (not pattern / not fuzzy) probe into a JSON blob
    (Log_Events.details, Prefetch referenced_files / volumes). Bounded.
  * ``mft_path``  -- uses the existing ``idx_disk_mft_name`` on ``file_name``:
    match the basename via the index, then the caller filters ``full_path``
    in Python. Keeps MFT fast even at 1M rows.
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Sequence

from app.db.repositories.base import Repository

__all__ = ["PivotRepository"]

_CAP = 51   # per (table, field): 50 shown + 1 to detect "more"


class PivotRepository(Repository):
    # -- evidence scoping ------------------------------------------------
    def evidence_ids_for_case(self, case_id: str) -> List[int]:
        return [
            r["evidence_id"] for r in self._all(
                "SELECT evidence_id FROM Evidence_Artifacts WHERE case_id = ?",
                (case_id,),
            )
        ]

    # -- Tier 1: IOCs --------------------------------------------------
    def all_iocs_for_case(self, case_id: str) -> List[dict]:
        return [
            dict(r) for r in self._all(
                "SELECT ioc_id, ioc_type, value, first_seen, last_seen, source_count "
                "FROM IOCs WHERE case_id = ?",
                (case_id,),
            )
        ]

    def ioc_sources(self, ioc_ids: Sequence[int]) -> List[dict]:
        if not ioc_ids:
            return []
        ph = ",".join("?" for _ in ioc_ids)
        return [
            dict(r) for r in self._all(
                f"SELECT ioc_id, source_table, source_row_id FROM ioc_sources "
                f"WHERE ioc_id IN ({ph})",
                tuple(int(i) for i in ioc_ids),
            )
        ]

    # -- Tier 2: scoped source-table scans ---------------------------
    def exact_ci(
        self, table: str, column: str, needle: str, evidence_ids: Sequence[int],
        *, cap: int = _CAP,
    ) -> List[dict]:
        """Rows where ``LOWER(TRIM(column)) == needle`` (needle already
        normalized by the caller), scoped to the case's evidence, bounded."""
        if not evidence_ids:
            return []
        table, column = self._safe_table(table), self._safe_ident(column)
        ev = ",".join("?" for _ in evidence_ids)
        sql = (
            f"SELECT * FROM {table} "
            f"WHERE evidence_id IN ({ev}) "
            f"AND LOWER(TRIM({column})) = ? "
            f"LIMIT ?"
        )
        params = [*[int(e) for e in evidence_ids], needle, cap]
        return [dict(r) for r in self._all(sql, tuple(params))]

    def substr_ci(
        self, table: str, column: str, needle: str, evidence_ids: Sequence[int],
        *, cap: int = _CAP,
    ) -> List[dict]:
        """Rows where ``needle`` occurs as an exact substring of
        ``LOWER(column)`` -- for JSON blobs only. Bounded by ``LIMIT``."""
        if not evidence_ids:
            return []
        table, column = self._safe_table(table), self._safe_ident(column)
        ev = ",".join("?" for _ in evidence_ids)
        sql = (
            f"SELECT * FROM {table} "
            f"WHERE evidence_id IN ({ev}) "
            f"AND instr(LOWER({column}), ?) > 0 "
            f"LIMIT ?"
        )
        params = [*[int(e) for e in evidence_ids], needle, cap]
        return [dict(r) for r in self._all(sql, tuple(params))]

    def mft_by_basename(
        self, basename: str, evidence_ids: Sequence[int], *, cap: int = 400,
    ) -> List[dict]:
        """Candidate MFT rows by file name using ``idx_disk_mft_name``. The
        caller filters ``full_path`` in Python. ``cap`` is generous because
        this is an indexed lookup, not a scan."""
        if not evidence_ids:
            return []
        ev = ",".join("?" for _ in evidence_ids)
        sql = (
            f"SELECT * FROM Disk_MFT_Entries "
            f"WHERE evidence_id IN ({ev}) "
            f"AND file_name = ? COLLATE NOCASE "
            f"LIMIT ?"
        )
        return [
            dict(r) for r in self._all(
                sql, (*[int(e) for e in evidence_ids], basename, cap)
            )
        ]

    def count_exact_ci(
        self, table: str, column: str, needle: str, evidence_ids: Sequence[int],
    ) -> int:
        """Real total for the "N more" indicator (no LIMIT)."""
        if not evidence_ids:
            return 0
        table, column = self._safe_table(table), self._safe_ident(column)
        ev = ",".join("?" for _ in evidence_ids)
        row = self._one(
            f"SELECT COUNT(*) FROM {table} WHERE evidence_id IN ({ev}) "
            f"AND LOWER(TRIM({column})) = ?",
            (*[int(e) for e in evidence_ids], needle),
        )
        return int(row[0]) if row else 0

    # -- derived categories -----------------------------------------
    def findings_for_rows(self, case_id: str, refs: Sequence[tuple]) -> List[dict]:
        """Findings with a finding_sources row among ``refs``
        ``[(source_table, source_row_id), ...]``."""
        rows = self._refs_join(
            "SELECT DISTINCT fs.finding_id, fs.source_table, fs.source_row_id "
            "FROM finding_sources fs JOIN Findings f ON f.finding_id = fs.finding_id "
            "WHERE f.case_id = ? AND ",
            case_id, refs,
        )
        return rows

    def findings_by_ids(self, finding_ids: Sequence[int]) -> List[dict]:
        if not finding_ids:
            return []
        ph = ",".join("?" for _ in finding_ids)
        return [
            dict(r) for r in self._all(
                f"SELECT finding_id, category, severity, title, created_at, evidence_id "
                f"FROM Findings WHERE finding_id IN ({ph})",
                tuple(int(i) for i in finding_ids),
            )
        ]

    def timeline_for_rows(self, case_id: str, refs: Sequence[tuple], *, cap: int = _CAP) -> List[dict]:
        if not refs:
            return []
        clauses = " OR ".join("(source_table = ? AND source_row_id = ?)" for _ in refs)
        params: list = [case_id]
        for t, r in refs:
            params += [t, int(r)]
        params.append(cap)
        return [
            dict(x) for x in self._all(
                f"SELECT timeline_event_id, source_table, source_row_id, timestamp, "
                f"event_type, summary FROM Timeline_Events "
                f"WHERE case_id = ? AND ({clauses}) "
                f"ORDER BY timestamp ASC LIMIT ?",
                tuple(params),
            )
        ]

    def timeline_count_for_rows(self, case_id: str, refs: Sequence[tuple]) -> int:
        if not refs:
            return 0
        clauses = " OR ".join("(source_table = ? AND source_row_id = ?)" for _ in refs)
        params: list = [case_id]
        for t, r in refs:
            params += [t, int(r)]
        row = self._one(
            f"SELECT COUNT(*) FROM Timeline_Events WHERE case_id = ? AND ({clauses})",
            tuple(params),
        )
        return int(row[0]) if row else 0

    def mitre_for(
        self, case_id: str, finding_ids: Sequence[int], ioc_ids: Sequence[int],
    ) -> List[dict]:
        fset = set(int(i) for i in finding_ids)
        iset = set(int(i) for i in ioc_ids)
        out = []
        for r in self._all(
            "SELECT mapping_id, technique_id, technique_name, tactic, finding_id, "
            "ioc_id, rationale FROM MITRE_Mappings WHERE case_id = ?",
            (case_id,),
        ):
            if (r["finding_id"] in fset) or (r["ioc_id"] in iset):
                out.append(dict(r))
        return out

    def risk_components_for(
        self, case_id: str, finding_ids: Sequence[int], ioc_ids: Sequence[int],
        mapping_ids: Sequence[int], refs: Sequence[tuple],
    ) -> List[dict]:
        score = self._one(
            "SELECT score_id FROM Risk_Scores WHERE case_id = ? "
            "ORDER BY score_id DESC LIMIT 1",
            (case_id,),
        )
        if score is None:
            return []
        fset = set(int(i) for i in finding_ids)
        iset = set(int(i) for i in ioc_ids)
        mset = set(int(i) for i in mapping_ids)
        rset = set((t, int(r)) for t, r in refs)
        out = []
        for r in self._all(
            "SELECT component_id, component_key, points, reason, finding_id, "
            "ioc_id, mapping_id, source_table, source_row_id "
            "FROM Risk_Score_Components WHERE score_id = ?",
            (score["score_id"],),
        ):
            if (r["finding_id"] in fset or r["ioc_id"] in iset
                    or r["mapping_id"] in mset
                    or (r["source_table"], r["source_row_id"]) in rset):
                out.append(dict(r))
        return out

    # -- helpers -----------------------------------------------------
    def _refs_join(self, prefix_sql: str, case_id: str, refs: Sequence[tuple]) -> List[dict]:
        if not refs:
            return []
        clauses = " OR ".join(
            "(fs.source_table = ? AND fs.source_row_id = ?)" for _ in refs
        )
        params: list = [case_id]
        for t, r in refs:
            params += [t, int(r)]
        return [dict(x) for x in self._all(prefix_sql + f"({clauses})", tuple(params))]

    def rows_by_ids(self, table: str, ids: Iterable[int]) -> List[dict]:
        # `table` can arrive from stored data (ioc_sources.source_table) --
        # validate it against the allowlist before it touches the query text.
        table = self._safe_table(table)
        ids = [int(i) for i in ids]
        if not ids:
            return []
        ph = ",".join("?" for _ in ids)
        pk = "timeline_event_id" if table == "Timeline_Events" else "id"
        return [
            dict(r) for r in self._all(
                f"SELECT * FROM {table} WHERE {pk} IN ({ph})", tuple(ids)
            )
        ]
