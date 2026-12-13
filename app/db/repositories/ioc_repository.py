"""Data access for ``IOCs`` + ``ioc_sources`` (Stage 6)."""

from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from app.core.ioc_extraction import IOC, IocGroup
from app.db.repositories.base import independent_source_sql, order_by, Repository, Sort

__all__ = ["IocRepository"]

# One row per group: the shared display key, or the IOC's own id when it is not
# grouped with anything. Table-qualified so it also works in the joined query.
_GROUP_EXPR = "COALESCE(IOCs.display_group, 'ioc:' || IOCs.ioc_id)"


# Grouped paging orders by per-group aggregates (see page_groups): the display
# value/type of a pair, its contributing-row count, and its time span.
IOC_GROUP_SORTS = {
    "type": ("st",), "value": ("sv",), "sources": ("n_rows",),
    "first_seen": ("fs",), "last_seen": ("ls",),
}


class IocRepository(Repository):
    def add(self, ioc: IOC) -> int:
        rowid, _ = self._execute(
            """
            INSERT INTO IOCs
                (case_id, ioc_type, value, first_seen, last_seen, source_count,
                 built_at, is_common, is_case_common, case_common_seen,
                 case_common_total, case_common_ratio, is_standard_location,
                 display_group)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ioc.case_id, ioc.ioc_type, ioc.value, ioc.first_seen, ioc.last_seen,
             ioc.source_count, ioc.built_at, int(bool(ioc.is_common)),
             int(bool(ioc.is_case_common)), ioc.case_common_seen,
             ioc.case_common_total, ioc.case_common_ratio,
             int(bool(ioc.is_standard_location)), ioc.display_group),
        )
        ioc.ioc_id = rowid
        for h in ioc.sources:
            if h.source_row_id is None:
                continue
            self._execute(
                "INSERT OR IGNORE INTO ioc_sources "
                "(ioc_id, source_table, source_row_id) VALUES (?, ?, ?)",
                (rowid, h.source_table, int(h.source_row_id)),
            )
        return rowid

    def delete_for_case(self, case_id: str) -> None:
        # ioc_sources rows cascade on the IOCs FK
        self._execute("DELETE FROM IOCs WHERE case_id = ?", (case_id,))

    def has_any(self, case_id: str) -> bool:
        return self._one(
            "SELECT 1 FROM IOCs WHERE case_id = ? LIMIT 1", (case_id,)
        ) is not None

    def last_built_at(self, case_id: str) -> Optional[str]:
        row = self._one("SELECT MAX(built_at) FROM IOCs WHERE case_id = ?", (case_id,))
        return row[0] if row else None

    def list_for_case(
        self, case_id: str, *, ioc_type: Optional[str] = None,
        include_common: bool = True,
    ) -> List[IOC]:
        sql = "SELECT * FROM IOCs WHERE case_id = ?"
        params: list = [case_id]
        if ioc_type:
            sql += " AND ioc_type = ?"
            params.append(ioc_type)
        if not include_common:
            sql += (" AND is_common = 0 AND is_case_common = 0 "
                    "AND is_standard_location = 0")
        sql += " ORDER BY source_count DESC, ioc_type ASC, LOWER(value) ASC"
        return [IOC.from_row(r) for r in self._all(sql, tuple(params))]

    # -- paginated read (the IOC set can be thousands of rows) ----------
    @staticmethod
    def _filter(case_id: str, ioc_type: Optional[str], text: Optional[str],
                include_common: bool = True) -> tuple[str, list]:
        clauses = ["case_id = ?"]
        params: list = [case_id]
        if ioc_type:
            clauses.append("ioc_type = ?")
            params.append(ioc_type)
        if text:
            clauses.append("LOWER(value) LIKE ?")
            params.append(f"%{text.lower()}%")
        if not include_common:
            # demoted by the static reference list OR by case-relative
            # frequency. Never deleted -- see app/core/common_artifacts.py
            clauses.append("is_common = 0")
            clauses.append("is_case_common = 0")
            clauses.append("is_standard_location = 0")
        return " AND ".join(clauses), params

    def common_count(self, case_id: str, *, ioc_type: Optional[str] = None,
                     text: Optional[str] = None) -> int:
        where, params = self._filter(case_id, ioc_type, text)
        row = self._one(
            f"SELECT COUNT(*) FROM IOCs WHERE {where} "
            "AND (is_common = 1 OR is_case_common = 1 "
            "OR is_standard_location = 1)", tuple(params))
        return int(row[0]) if row else 0

    def demotion_breakdown(self, case_id: str) -> dict:
        """``{total, static, case, location, both}`` -- how many IOCs each
        mechanism demoted, so the panel never says "hidden" without saying why.
        The buckets overlap (a row can be demoted by more than one)."""
        row = self._one(
            "SELECT "
            "  SUM(is_common = 1 OR is_case_common = 1 "
            "      OR is_standard_location = 1) AS total,"
            "  SUM(is_common = 1) AS static,"
            "  SUM(is_case_common = 1) AS case_freq,"
            "  SUM(is_standard_location = 1) AS location,"
            "  SUM(is_common = 1 AND is_case_common = 1) AS both "
            "FROM IOCs WHERE case_id = ?", (case_id,))
        empty = {"total": 0, "static": 0, "case": 0, "location": 0, "both": 0}
        if row is None:
            return empty
        return {"total": int(row["total"] or 0), "static": int(row["static"] or 0),
                "case": int(row["case_freq"] or 0),
                "location": int(row["location"] or 0),
                "both": int(row["both"] or 0)}

    def count(
        self, case_id: str, *, ioc_type: Optional[str] = None, text: Optional[str] = None,
        include_common: bool = True,
    ) -> int:
        where, params = self._filter(case_id, ioc_type, text, include_common)
        row = self._one(f"SELECT COUNT(*) FROM IOCs WHERE {where}", tuple(params))
        return int(row[0]) if row else 0

    def page(
        self, case_id: str, *, ioc_type: Optional[str] = None, text: Optional[str] = None,
        offset: int = 0, limit: int = 200, include_common: bool = True,
    ) -> List[IOC]:
        where, params = self._filter(case_id, ioc_type, text, include_common)
        rows = self._all(
            f"SELECT * FROM IOCs WHERE {where} "
            "ORDER BY source_count DESC, ioc_type ASC, LOWER(value) ASC "
            "LIMIT ? OFFSET ?",
            (*params, int(limit), int(offset)),
        )
        return [IOC.from_row(r) for r in rows]

    # -- grouped paging (display only) ---------------------------------
    # The DLL_NAME and FILE_PATH IOCs describing one file share a
    # `display_group`; everything else is its own group. Grouping is applied
    # HERE rather than in the panel so it survives paging -- the two halves of
    # a pair would otherwise land on different pages and never meet.
    def group_count(
        self, case_id: str, *, ioc_type: Optional[str] = None, text: Optional[str] = None,
        include_common: bool = True,
    ) -> int:
        where, params = self._filter(case_id, ioc_type, text, include_common)
        row = self._one(
            f"SELECT COUNT(*) FROM (SELECT {_GROUP_EXPR} AS g FROM IOCs "
            f"WHERE {where} GROUP BY g)", tuple(params))
        return int(row[0]) if row else 0

    def page_groups(
        self, case_id: str, *, ioc_type: Optional[str] = None, text: Optional[str] = None,
        offset: int = 0, limit: int = 200, include_common: bool = True,
        sort: Optional[Sort] = None,
    ) -> List[IocGroup]:
        where, params = self._filter(case_id, ioc_type, text, include_common)
        # default: same order as the ungrouped page (source_count, type, value),
        # each key aggregated so it survives the GROUP BY. A requested sort
        # orders by the group aggregate the column shows.
        order = order_by(IOC_GROUP_SORTS, sort, default="sc DESC, st ASC, sv ASC",
                         tiebreak=("g",))
        grouped = (f"SELECT {_GROUP_EXPR} AS g, MAX(source_count) AS sc, "
                   "MIN(ioc_type) AS st, MIN(LOWER(value)) AS sv, "
                   "MIN(first_seen) AS fs, MAX(last_seen) AS ls "
                   f"FROM IOCs WHERE {where} GROUP BY g")
        if sort is not None and sort.key == "sources":
            # the "Sources" column is contributing ROWS, counted once per
            # group under the same filter -- exactly what is displayed
            sql = (f"WITH grp AS ({grouped}), cnt AS ("
                   f"SELECT {_GROUP_EXPR} AS g, COUNT(DISTINCT s.source_table || ':' "
                   "|| s.source_row_id) AS n_rows FROM IOCs JOIN ioc_sources s "
                   f"ON s.ioc_id = IOCs.ioc_id WHERE {where} GROUP BY g) "
                   "SELECT g, IFNULL(n_rows, 0) AS n_rows FROM grp LEFT JOIN cnt USING (g) "
                   f"ORDER BY {order} LIMIT ? OFFSET ?")
            args = (*params, *params, int(limit), int(offset))
        else:
            sql = f"{grouped} ORDER BY {order} LIMIT ? OFFSET ?"
            args = (*params, int(limit), int(offset))
        keys = [r["g"] for r in self._all(sql, args)]
        if not keys:
            return []
        holes = ",".join("?" * len(keys))
        members: dict = {k: [] for k in keys}
        for row in self._all(
                f"SELECT *, {_GROUP_EXPR} AS g FROM IOCs WHERE {where} "
                f"AND {_GROUP_EXPR} IN ({holes}) "
                "ORDER BY ioc_type ASC, LOWER(value) ASC", (*params, *keys)):
            members[row["g"]].append(IOC.from_row(row))
        # contributing ROWS, counted once even when two IOCs cite the same row
        rows_per_group = {
            r["g"]: int(r["n"]) for r in self._all(
                f"SELECT {_GROUP_EXPR} AS g, "
                "COUNT(DISTINCT s.source_table || ':' || s.source_row_id) AS n "
                "FROM IOCs JOIN ioc_sources s ON s.ioc_id = IOCs.ioc_id "
                f"WHERE {where} AND {_GROUP_EXPR} IN ({holes}) GROUP BY g",
                (*params, *keys))
        }
        return [IocGroup(members=members[k], source_row_count=rows_per_group.get(k, 0))
                for k in keys if members[k]]

    def top_single_source(
        self, case_id: str, exclude: Sequence[Tuple[str, str]] = (), *, limit: int = 200
    ) -> List[IOC]:
        """The highest-``source_count`` IOCs that are NOT in ``exclude``
        (a list of ``(ioc_type, value)`` pairs -- the cross-source-corroborated
        set). Lets the report embed a bounded excerpt without materialising the
        whole IOC table."""
        sql = "SELECT * FROM IOCs WHERE case_id = ?"
        params: list = [case_id]
        for t, v in exclude:
            sql += " AND NOT (ioc_type = ? AND value = ?)"
            params += [t, v]
        sql += (" ORDER BY source_count DESC, ioc_type ASC, LOWER(value) ASC LIMIT ?")
        params.append(int(limit))
        return [IOC.from_row(r) for r in self._all(sql, tuple(params))]

    def get(self, ioc_id: int) -> Optional[IOC]:
        row = self._one("SELECT * FROM IOCs WHERE ioc_id = ?", (ioc_id,))
        return IOC.from_row(row) if row else None

    def get_by_value(self, case_id: str, ioc_type: str, value: str) -> Optional[IOC]:
        row = self._one(
            "SELECT * FROM IOCs WHERE case_id = ? AND ioc_type = ? AND value = ?",
            (case_id, ioc_type, value),
        )
        return IOC.from_row(row) if row else None

    def multi_source_count(self, case_id: str) -> int:
        """IOCs whose contributing rows span >1 distinct source table."""
        row = self._one(
            "SELECT COUNT(*) FROM ("
            "  SELECT s.ioc_id FROM ioc_sources s "
            "  JOIN IOCs i ON i.ioc_id = s.ioc_id "
            "  WHERE i.case_id = ? "
            "  GROUP BY s.ioc_id HAVING COUNT(DISTINCT "
            + independent_source_sql("s.source_table") + ") > 1"
            ")",
            (case_id,),
        )
        return int(row[0]) if row else 0

    def sources_for(self, ioc_id: int) -> List[Tuple[str, int]]:
        return [
            (r["source_table"], r["source_row_id"])
            for r in self._all(
                "SELECT source_table, source_row_id FROM ioc_sources "
                "WHERE ioc_id = ? ORDER BY ioc_source_id ASC",
                (ioc_id,),
            )
        ]

    def meaningful_count(self, case_id: str) -> int:
        """IOCs left once ubiquitous system artifacts are demoted -- the number
        worth putting in front of an investigator."""
        return self.count(case_id, include_common=False)

    def count_for_case(self, case_id: str) -> int:
        row = self._one("SELECT COUNT(*) FROM IOCs WHERE case_id = ?", (case_id,))
        return int(row[0]) if row else 0

    def types_for_case(self, case_id: str) -> List[str]:
        return [
            r[0] for r in self._all(
                "SELECT DISTINCT ioc_type FROM IOCs WHERE case_id = ? ORDER BY ioc_type",
                (case_id,),
            )
        ]
