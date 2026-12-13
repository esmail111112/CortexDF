"""Common base for repositories.

Repositories are the *only* code allowed to write SQL. Core logic and the UI
depend on repository methods, never on ``sqlite3`` directly. All access goes
through :class:`~app.db.connection.Database`'s locked helpers so repositories
are safe to use from a background thread.

Values are **always** bound with ``?`` placeholders -- never string-formatted
into the query. SQL identifiers (table / column names) cannot be bound that way;
the few queries that must interpolate one validate it first with
:func:`safe_table` / :func:`safe_ident` against a fixed allowlist, so a name that
reached the code from stored data can never carry SQL syntax.
"""

from __future__ import annotations

import re
from typing import Mapping, NamedTuple, Optional, Sequence, Union

from app.db.connection import Database

__all__ = ["Repository", "KNOWN_TABLES", "safe_table", "safe_ident",
           "independent_source_sql", "Sort", "Expr", "Nocase", "order_by"]

# Every table an identifier-interpolating query is allowed to name. One list,
# one place to look. Kept in sync with app/db/migrations/*.sql.
KNOWN_TABLES = frozenset({
    "Cases_Metadata", "Case_Sequence", "Evidence_Artifacts", "Acquisition_Metadata",
    "Chain_Of_Custody", "Analysis_Runs",
    "RAM_Processes", "RAM_Network_Connections", "RAM_Dlls", "RAM_CommandLines",
    "RAM_System_Info",
    "Disk_MFT_Entries", "Disk_Prefetch_Entries", "Disk_Registry_Entries",
    "Disk_Fs_Entries", "Evidence_Segments",
    "Log_Events",
    "Net_Capture_Info", "Net_Connections", "Net_Dns_Queries", "Net_Http_Requests",
    "Net_Tls_Handshakes", "Net_Files",
    "Findings", "finding_sources", "IOCs", "ioc_sources",
    "Timeline_Events", "MITRE_Mappings", "Risk_Scores", "Risk_Score_Components",
    "Reports", "Imported_Custody_Events", "AI_Insights", "schema_migrations",
})

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def independent_source_sql(column: str) -> str:
    """SQL twin of ``app.core.ioc_extraction.independent_source``: every
    source table counts as its own source for cross-source corroboration,
    except the Network Analyzer's ``Net_*`` tables, which count as one. For a
    case without packet-capture evidence this is the column unchanged."""
    col = safe_ident(column.split(".")[-1])
    prefix = column.rsplit(".", 1)[0] + "." if "." in column else ""
    if prefix:
        safe_ident(prefix[:-1])
    c = prefix + col
    return f"(CASE WHEN substr({c}, 1, 4) = 'Net_' THEN 'NETWORK' ELSE {c} END)"


def safe_table(name: str) -> str:
    """Return ``name`` iff it is a known table, else raise ``ValueError``.

    Use before interpolating a table name into a query string. Guards the
    handful of methods (Pivot / Corroboration ``rows_by_ids``) that receive a
    table name that originated from stored data (``ioc_sources.source_table``
    etc.) rather than a literal.
    """
    if name not in KNOWN_TABLES:
        raise ValueError(f"not a known table name: {name!r}")
    return name


def safe_ident(name: str) -> str:
    """Return ``name`` iff it is a bare SQL identifier (letters/digits/_,
    not starting with a digit), else raise ``ValueError``. For column names
    that must be interpolated."""
    if not _IDENT_RE.match(name or ""):
        raise ValueError(f"not a bare SQL identifier: {name!r}")
    return name


# -- server-side sorting of paged reads -------------------------------------
class Sort(NamedTuple):
    """What a paged view asks to be ordered by: a *key* from that view's
    allowlist (never a column name taken from the UI) and a direction."""

    key: str
    descending: bool = False


class Expr(str):
    """A fixed SQL ordering expression written in repository code (e.g.
    ``src_packets + dst_packets``). Only a repository constructs one; nothing
    that arrives from the UI or from stored data is ever wrapped in it."""


class Nocase(str):
    """A column ordered case-insensitively (``COLLATE NOCASE``)."""


SortTerm = Union[str, Expr, Nocase]


def _term_sql(term: SortTerm) -> str:
    if isinstance(term, Expr):
        return f"({term})"
    if isinstance(term, Nocase):
        return f"{safe_ident(term)} COLLATE NOCASE"
    return safe_ident(term)


def order_by(allowed: Mapping[str, Sequence[SortTerm]], sort: Optional[Sort], *,
             default: str, tiebreak: Sequence[str] = ("id",)) -> str:
    """The ``ORDER BY`` body for one paged read.

    ``allowed`` is the table's allowlist: sort key -> the column(s) it orders
    by. ``sort`` is ``None`` (the view's natural order, ``default``) or a
    :class:`Sort`. The key is only ever *looked up*: an unknown key raises
    ``ValueError`` and nothing of it reaches the SQL. The ``tiebreak`` columns
    (a unique id) follow in the same direction, so paging is deterministic --
    rows with equal sort values never repeat or go missing across pages.
    """
    if sort is None:
        return default
    key, descending = sort
    terms = allowed.get(key) if isinstance(key, str) else None
    if not terms:
        raise ValueError(f"not a sortable column here: {key!r}")
    direction = " DESC" if descending else " ASC"
    parts = [_term_sql(t) + direction for t in terms]
    parts += [safe_ident(t) + direction for t in tiebreak]
    return ", ".join(parts)


class Repository:
    def __init__(self, db: Database) -> None:
        self.db = db

    # -- thin pass-throughs to the locked Database helpers ------------
    def _execute(self, sql: str, params: Sequence = ()) -> tuple[int, int]:
        return self.db.execute(sql, params)

    def _one(self, sql: str, params: Sequence = ()):
        return self.db.query_one(sql, params)

    def _all(self, sql: str, params: Sequence = ()):
        return self.db.query_all(sql, params)

    def _page_rows(self, table: str, where: str, params: Sequence, order: str,
                   offset: int, limit: int, *, id_col: str = "id"):
        """One page of ``SELECT *`` rows in ``order``.

        The sort runs over ``(id, sort key)`` only and the page's full rows are
        fetched afterwards. Sorting whole rows made a deep page slow on real
        data -- the last page of 33,496 Windows events sorted by summary took
        1.3 s, because every row's ``details`` text was carried through the
        sort; ids-first it takes ~0.1 s, with no extra index. ``where`` and
        ``order`` are built by the calling repository (identifiers from its
        allowlist, values bound as ``?``).
        """
        table, id_col = safe_table(table), safe_ident(id_col)
        return self._all(
            f"SELECT * FROM {table} WHERE {id_col} IN ("
            f"SELECT {id_col} FROM {table} WHERE {where} "
            f"ORDER BY {order} LIMIT ? OFFSET ?) ORDER BY {order}",
            (*params, int(limit), int(offset)))

    # -- identifier guards (see module docstring) --------------------
    @staticmethod
    def _safe_table(name: str) -> str:
        return safe_table(name)

    @staticmethod
    def _safe_ident(name: str) -> str:
        return safe_ident(name)
