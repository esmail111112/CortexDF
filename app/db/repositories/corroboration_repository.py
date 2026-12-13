"""SQL for the Attack-Chain corroborating-evidence search (read-only).

Exact-match, time-windowed lookups only. The core layer
(``app/core/corroboration.py``) owns the rules and normalization; this module
owns the SQL text.
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

from app.db.repositories.base import Repository, safe_ident, safe_table

__all__ = ["CorroborationRepository"]

_CAP = 50


class CorroborationRepository(Repository):
    def evidence_ids_for_case(self, case_id: str) -> List[int]:
        return [
            r["evidence_id"] for r in self._all(
                "SELECT evidence_id FROM Evidence_Artifacts WHERE case_id = ?",
                (case_id,),
            )
        ]

    # -- window clause -------------------------------------------------
    @staticmethod
    def _real_cols(ts_cols: Sequence[str]) -> list:
        return [c for c in ts_cols if not c.startswith("__")]

    @classmethod
    def _window_sql(cls, ts_cols: Sequence[str]) -> Tuple[str, list]:
        """SQL fragment: True when any real ts column is in [lo, hi]. A sentinel
        column (``__via_pid__``) or an empty list -> no SQL bound (the searcher
        resolves the time in Python)."""
        real = [safe_ident(c) for c in cls._real_cols(ts_cols)]
        if not real:
            return ("1", [])
        parts = " OR ".join(f"({c} IS NOT NULL AND {c} BETWEEN ? AND ?)" for c in real)
        return (f"({parts})", None)   # params filled by caller (2 per real col)

    def ram_process_time(self, evidence_ids: Sequence[int], pid) -> "str | None":
        """Earliest RAM_Processes.create_time for ``pid`` in this case -- the
        effective time of a RAM_CommandLines row that shares the pid."""
        if pid is None or not evidence_ids:
            return None
        ev = ",".join("?" for _ in evidence_ids)
        row = self._one(
            f"SELECT MIN(create_time) AS t FROM RAM_Processes "
            f"WHERE evidence_id IN ({ev}) AND pid = ? AND create_time > '2000'",
            (*[int(e) for e in evidence_ids], int(pid)),
        )
        return row["t"] if row and row["t"] else None

    def exact_in_window(
        self, table: str, column: str, needle: str,
        evidence_ids: Sequence[int], ts_cols: Sequence[str],
        lo: str, hi: str, *, cap: int = _CAP,
    ) -> List[dict]:
        if not evidence_ids:
            return []
        table, column = safe_table(table), safe_ident(column)
        ev = ",".join("?" for _ in evidence_ids)
        win_sql, _ = self._window_sql(ts_cols)
        sql = (
            f"SELECT * FROM {table} "
            f"WHERE evidence_id IN ({ev}) "
            f"AND LOWER(TRIM({column})) = ? "
            f"AND {win_sql} "
            f"LIMIT ?"
        )
        params: list = [*[int(e) for e in evidence_ids], needle]
        for _c in self._real_cols(ts_cols):
            params += [lo, hi]
        params.append(cap)
        return [dict(r) for r in self._all(sql, tuple(params))]

    def rows_in_window(
        self, table: str, evidence_ids: Sequence[int], ts_cols: Sequence[str],
        lo: str, hi: str, *, cap: int = 400,
    ) -> List[dict]:
        """Rows whose timestamp falls in [lo, hi] -- for the Python-side
        JSON / command-token filters. ``cap`` generous; the window keeps the
        set small in practice."""
        if not evidence_ids:
            return []
        table = safe_table(table)
        ev = ",".join("?" for _ in evidence_ids)
        win_sql, _ = self._window_sql(ts_cols)
        sql = (
            f"SELECT * FROM {table} "
            f"WHERE evidence_id IN ({ev}) AND {win_sql} "
            f"LIMIT ?"
        )
        params: list = [int(e) for e in evidence_ids]
        for _c in self._real_cols(ts_cols):
            params += [lo, hi]
        params.append(cap)
        return [dict(r) for r in self._all(sql, tuple(params))]

    def rows_by_ids(self, table: str, ids: Sequence[int]) -> List[dict]:
        table = safe_table(table)
        ids = [int(i) for i in ids if i is not None]
        if not ids:
            return []
        ph = ",".join("?" for _ in ids)
        return [dict(r) for r in self._all(
            f"SELECT * FROM {table} WHERE id IN ({ph})", tuple(ids))]
