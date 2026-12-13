"""Shared filterable results table -- a ``FilterBar`` + ``QTableWidget`` pair.

Used by every analyzer results panel (RAM, Disk, and Stage 5+). Records are
``(cells, haystacks, choices)``:
  * ``cells``     -- values shown in each column
  * ``haystacks`` -- strings the free-text filter matches against
  * ``choices``   -- ``{filter_key: row_value}`` for the dropdown filters

Optional priority ordering (see the UI brief, item 1): a table may be given a
``tag`` callback. Rows it tags get a small marker in a leading column and are
floated to the top of the *default* order -- Finding-linked rows first, then
"known service port" rows, then everything else in its original order. This is
a default sort only: the ``FilterBar`` search / dropdowns still work on top of
it exactly as before.

Paged (SQL-backed) tables sort on the server: a client-side sort would only
reorder the 200 rows of the current page. Such a table is given ``sort_keys``
-- one allowlist key per data column, ``None`` for a column that cannot be
sorted -- and a header click re-queries with that key (``pager(..., sort=)``),
returns to page 1 and keeps the order across Prev / Next and filter edits. The
key, never the header text, is what reaches the repository, which maps it to
SQL through its own allowlist (``app.db.repositories.base.order_by``).
"""

from __future__ import annotations

from typing import Callable, List, NamedTuple, Optional, Sequence

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMenu,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.ui import theme
from app.ui.filter_bar import _ALL as _ALL_LABEL, FilterBar

# tag "kind" -> default sort tier (lower = nearer the top)
TAG_FINDING = "finding"   # tier 0: row referenced by a WARNING/CRITICAL Finding
TAG_PORT = "port"         # tier 1: row whose port is a recognised service
TAG_COMMON = "common"     # tier 3: row demoted as an ordinary/ubiquitous artifact
_TIER = {TAG_FINDING: 0, TAG_PORT: 1, TAG_COMMON: 3}
_UNTAGGED_TIER = 2

# -- central Pivot Search hook --------------------------------------------------
# One handler for the whole app. MainWindow registers it once; every ResultsTable
# (and every ResultsTable inside a pivot dialog -> chained pivoting) then shows
# "Investigate this value" with zero per-panel wiring. When unset (isolated
# tests, headless tools) the menu item simply does not appear.
_PIVOT_HANDLER = None   # Callable[[str], None]
_PIVOT_MIN_LEN = 3      # mirrors app.core.pivot_search.MIN_PIVOT_LENGTH


def set_pivot_handler(handler) -> None:
    global _PIVOT_HANDLER
    _PIVOT_HANDLER = handler


def pivot_handler():
    return _PIVOT_HANDLER


class RowTag(NamedTuple):
    """A per-row marker. ``kind`` is :data:`TAG_FINDING` or :data:`TAG_PORT`.

    For a finding tag, ``severity`` is the linked Finding's severity so the
    marker reuses ``theme.severity_style``. For a port tag it is ``None`` and
    the marker uses the neutral (non-severity) tag colour.
    """

    label: str
    kind: str
    severity: Optional[str] = None
    tooltip: str = ""


# widest a column is auto-sized to (px); see ResultsTable._fit_columns
_MAX_AUTO_COLUMN_WIDTH = 480


class ResultsTable(QWidget):
    def __init__(
        self,
        columns: Sequence[str],
        *,
        mono_cols: Sequence[int] = (),
        placeholder: str = "Filter…",
        row_color: Optional[Callable[[tuple], Optional[str]]] = None,
        tag: Optional[Callable[[tuple], Optional[RowTag]]] = None,
        tag_header: str = "Tag",
        pager: Optional[Callable[..., tuple]] = None,
        page_size: int = 200,
        sort_keys: Optional[Sequence[Optional[str]]] = None,
    ) -> None:
        super().__init__()
        self._data_columns = list(columns)
        self._row_color = row_color
        self._tag = tag
        self._col_offset = 1 if tag is not None else 0
        self._mono = {c + self._col_offset for c in mono_cols}
        self._records: List[tuple] = []

        # -- paged (SQL-backed) mode ---------------------------------
        # pager(text, choices, offset, limit) -> (list[cells], total_count).
        # When set, the widget never holds the whole result set: FilterBar edits
        # and the Prev/Next controls re-query. Everything else stays as-is.
        self._pager = pager
        self._page_size = page_size
        self._page = 0
        self._total = 0
        # server-side sort (paged mode): one key per data column, or None
        if sort_keys is not None and len(sort_keys) != len(self._data_columns):
            raise ValueError("sort_keys must give one entry per data column")
        self._sort_keys = list(sort_keys) if sort_keys is not None else None
        self._server_sort: Optional[tuple[str, bool]] = None

        header = ([tag_header] + self._data_columns) if tag is not None else self._data_columns

        self.filter = FilterBar(search_placeholder=placeholder)
        self.filter.changed.connect(self._refilter)

        self.table = QTableWidget(0, len(header))
        self.table.setHorizontalHeaderLabels(header)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        # the last column takes up the slack, so the table fills the panel at
        # any width instead of leaving a dead band (columns stay drag-resizable)
        self.table.horizontalHeader().setStretchLastSection(True)
        # column-header click still re-sorts manually (default order is just a default)
        self.table.setSortingEnabled(False)
        self.table.horizontalHeader().setSortIndicatorShown(True)
        # no indicator until a column is actually sorted (Qt defaults to col 0)
        self.table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.table.horizontalHeader().setSectionsClickable(True)
        self.table.horizontalHeader().sectionClicked.connect(self._on_header_clicked)
        self._manual_sort: Optional[tuple[int, Qt.SortOrder]] = None

        # central "Investigate this value" (Pivot Search) -- one implementation
        # for every table in the app; appears only when a handler is registered.
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)

        self._count = QLabel()
        self._count.setProperty("role", "faint")
        # "rows 1-200 of 251 · page 1 of 2" is ~450 px unwrapped: as a plain
        # label it set the whole paged table's minimum width (and so the
        # panel's). Wrapping lets it reflow instead.
        self._count.setWordWrap(True)

        # page navigation -- only shown in paged mode
        self._prev_btn = QPushButton("◀ Prev")
        self._next_btn = QPushButton("Next ▶")
        self._prev_btn.clicked.connect(lambda: self._go_page(self._page - 1))
        self._next_btn.clicked.connect(lambda: self._go_page(self._page + 1))
        self._nav = QWidget()
        nav_row = QHBoxLayout(self._nav)
        nav_row.setContentsMargins(0, 0, 0, 0)
        nav_row.addWidget(self._prev_btn)
        nav_row.addWidget(self._next_btn)
        nav_row.addWidget(self._count, stretch=1)
        self._nav.setVisible(self._pager is not None)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(theme.SPACING.S)
        layout.addWidget(self.filter)
        layout.addWidget(self.table, stretch=1)
        if self._pager is not None:
            layout.addWidget(self._nav)
        else:
            layout.addWidget(self._count)

        if self._pager is not None:
            self.reload()

    @property
    def col_offset(self) -> int:
        """0, or 1 when a tag column is shown -- add to a data column index."""
        return self._col_offset

    def add_choice(self, key: str, label: str, options: Sequence[tuple],
                   *, default: Optional[str] = None, include_all: bool = True,
                   row: int = 0) -> None:
        """``default`` pre-selects a value; ``include_all=False`` drops the
        "all" entry (for a view selector where every option is a real view);
        ``row=1`` puts the dropdown on the filter bar's second line."""
        self.filter.add_choice_filter(
            key, label, options, default=default,
            all_label=None if not include_all else _ALL_LABEL, row=row)

    # -- Pivot Search context menu (shared by every table) ---------------
    def build_pivot_menu(self, raw: str) -> Optional["QMenu"]:
        """The "Investigate this value" menu for one cell value. Returns None
        when no pivot handler is registered (isolated tests / headless tools)."""
        handler = pivot_handler()
        if handler is None:
            return None
        raw = (raw or "").strip()
        menu = QMenu(self.table)
        if len(raw) >= _PIVOT_MIN_LEN:
            shown = raw if len(raw) <= 60 else raw[:57] + "…"
            act = QAction(f"Investigate  “{shown}”  across this case", menu)
            act.setObjectName("pivot_investigate")
            act.triggered.connect(lambda _=False, v=raw: handler(v))
            menu.addAction(act)
        else:
            disabled = QAction("Investigate value  (select a value of "
                               f"{_PIVOT_MIN_LEN}+ characters)", menu)
            disabled.setEnabled(False)
            menu.addAction(disabled)
        copy = QAction("Copy value", menu)
        copy.triggered.connect(lambda _=False, v=raw: QApplication.clipboard().setText(v))
        menu.addAction(copy)
        return menu

    def _on_context_menu(self, pos) -> None:
        item = self.table.itemAt(pos)
        if item is None:
            return
        menu = self.build_pivot_menu(item.text() or "")
        if menu is not None:
            menu.exec(self.table.viewport().mapToGlobal(pos))

    def set_records(self, records: List[tuple]) -> None:
        self._records = records
        self._manual_sort = None
        self._refilter()

    # -- paged mode ---------------------------------------------------
    def reload(self) -> None:
        """Re-query the current page (paged mode only)."""
        if self._pager is None:
            return
        self._render_page()

    def _go_page(self, page: int) -> None:
        pages = max(1, (self._total + self._page_size - 1) // self._page_size)
        self._page = max(0, min(page, pages - 1))
        self._render_page()

    def _render_page(self) -> None:
        text = self.filter.text()
        choices = self.filter.choices()
        offset = self._page * self._page_size
        if self._sort_keys is not None:
            rows, total = self._pager(text, choices, offset, self._page_size,
                                      sort=self._server_sort)
        else:
            rows, total = self._pager(text, choices, offset, self._page_size)
        self._total = int(total)

        mono = theme.mono_font()
        self.table.setRowCount(0)
        for cells in rows:
            r = self.table.rowCount()
            self.table.insertRow(r)
            if self._tag is not None:
                # paged rows carry no haystacks/choices; tag callbacks read the
                # cells (record[0]), the same shape the unpaged path passes
                self.table.setItem(r, 0, self._tag_item((cells, (), {})))
            for c, value in enumerate(cells):
                text = "" if value is None else str(value)
                item = QTableWidgetItem(text)
                if (c + self._col_offset) in self._mono:
                    item.setFont(mono)
                if text:
                    item.setToolTip(text)   # secondary aid for a column too narrow to read
                self.table.setItem(r, c + self._col_offset, item)
        self._fit_columns()

        pages = max(1, (self._total + self._page_size - 1) // self._page_size)
        shown_from = 0 if self._total == 0 else offset + 1
        shown_to = offset + len(rows)
        self._count.setText(
            f"rows {shown_from:,}–{shown_to:,} of {self._total:,}"
            f"   ·   page {self._page + 1} of {pages}"
        )
        self._prev_btn.setEnabled(self._page > 0)
        self._next_btn.setEnabled(self._page + 1 < pages)

    def _tag_item(self, record: tuple) -> QTableWidgetItem:
        """The tag cell for a row: a severity marker for a finding tag, the
        neutral recognition colour for every other kind, empty when untagged."""
        item = QTableWidgetItem()
        rt = self._tag(record) if self._tag is not None else None
        if rt is not None:
            if rt.kind == TAG_FINDING:
                style = theme.severity_style(rt.severity)
                item.setText(f"{style.icon} {rt.label}".strip())
                item.setForeground(QColor(style.color))
            else:  # neutral recognition tag -- never a severity
                neutral = theme.neutral_tag_style()
                item.setText(rt.label)
                item.setForeground(QColor(neutral.fg))
                item.setBackground(QColor(neutral.bg))
            item.setToolTip(rt.tooltip or rt.label)
        return item

    def _fit_columns(self) -> None:
        """Size columns to their content, but never wider than
        :data:`_MAX_AUTO_COLUMN_WIDTH`: one 2,400-character command line must
        not make a 30,000-px column that pushes every other column out of view.
        The full value stays in the cell tooltip and can be dragged wider."""
        self.table.resizeColumnsToContents()
        for c in range(self.table.columnCount()):
            if self.table.columnWidth(c) > _MAX_AUTO_COLUMN_WIDTH:
                self.table.setColumnWidth(c, _MAX_AUTO_COLUMN_WIDTH)

    # -- ordering -------------------------------------------------------
    def _default_tier(self, record: tuple) -> int:
        if self._tag is None:
            return 0
        rt = self._tag(record)
        return _TIER.get(rt.kind, _UNTAGGED_TIER) if rt else _UNTAGGED_TIER

    # -- server-side sort (paged mode) ------------------------------------
    def sort_state(self) -> Optional[tuple[str, bool]]:
        """``(key, descending)`` of the current server-side sort, or None."""
        return self._server_sort

    def sort_by(self, key: Optional[str], descending: bool = False) -> None:
        """Sort a paged table by allowlist ``key`` (``None``: natural order),
        from page 1, with the header indicator set to match."""
        if key is None:
            self._server_sort = None
        else:
            if self._sort_keys is None or key not in self._sort_keys:
                raise ValueError(f"not a sortable column of this table: {key!r}")
            self._server_sort = (key, bool(descending))
        self._restore_indicator()
        self._page = 0
        self._render_page()

    def _restore_indicator(self) -> None:
        header = self.table.horizontalHeader()
        if self._server_sort is None or self._sort_keys is None:
            header.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
            return
        key, desc = self._server_sort
        header.setSortIndicator(
            self._sort_keys.index(key) + self._col_offset,
            Qt.SortOrder.DescendingOrder if desc else Qt.SortOrder.AscendingOrder)

    def _on_header_clicked(self, section: int) -> None:
        if self._pager is not None:
            data_col = section - self._col_offset
            key = (self._sort_keys[data_col]
                   if self._sort_keys is not None and 0 <= data_col < len(self._sort_keys)
                   else None)
            if key is None:
                # not sortable here: keep the indicator on the real sort column
                self._restore_indicator()
                return
            same = self._server_sort is not None and self._server_sort[0] == key
            self.sort_by(key, descending=same and not self._server_sort[1])
            return
        order = Qt.SortOrder.AscendingOrder
        if self._manual_sort and self._manual_sort[0] == section:
            order = (
                Qt.SortOrder.DescendingOrder
                if self._manual_sort[1] == Qt.SortOrder.AscendingOrder
                else Qt.SortOrder.AscendingOrder
            )
        self._manual_sort = (section, order)
        self.table.horizontalHeader().setSortIndicator(section, order)
        self._refilter()

    def _ordered(self, records: List[tuple]) -> List[tuple]:
        if self._manual_sort is not None:
            section, order = self._manual_sort
            data_col = section - self._col_offset
            if data_col < 0:  # the tag column -- sort by tier
                keyed = sorted(records, key=self._default_tier)
            else:
                def _k(rec):
                    try:
                        v = rec[0][data_col]
                    except (IndexError, TypeError):
                        v = None
                    return _sortable(v)
                keyed = sorted(records, key=_k)
            if order == Qt.SortOrder.DescendingOrder:
                keyed.reverse()
            return keyed
        # default: stable sort by tier -> tagged rows float up, rest keep order
        return sorted(records, key=self._default_tier)

    # -- rendering -----------------------------------------------------
    def _refilter(self) -> None:
        if self._pager is not None:
            self._page = 0  # a filter edit -> back to the first page
            self._render_page()
            return
        mono = theme.mono_font()
        neutral = theme.neutral_tag_style()
        self.table.setRowCount(0)

        visible = [
            rec for rec in self._records
            if self.filter.matches(rec[1], rec[2])
        ]
        visible = self._ordered(visible)

        for record in visible:
            cells, _haystacks, _choices = record
            row = self.table.rowCount()
            self.table.insertRow(row)
            colour = self._row_color(record) if self._row_color else None

            if self._tag is not None:
                self.table.setItem(row, 0, self._tag_item(record))

            for c, value in enumerate(cells):
                text = "" if value is None else str(value)
                item = QTableWidgetItem(text)
                if (c + self._col_offset) in self._mono:
                    item.setFont(mono)
                if colour:
                    item.setForeground(QColor(colour))
                if text:
                    item.setToolTip(text)   # secondary aid for a column too narrow to read
                self.table.setItem(row, c + self._col_offset, item)

        self._count.setText(f"{len(visible)} of {len(self._records)} row(s)")
        self._fit_columns()


def _sortable(value) -> tuple:
    """Best-effort comparable key.

    Returns ``(type_rank, key)`` so a mixed column never raises: ``None`` first,
    then anything numeric (compared as a number), then text (casefolded).
    """
    if value is None or value == "":
        return (0, 0.0)
    try:
        return (1, float(str(value).replace(",", "")))
    except (TypeError, ValueError):
        return (2, str(value).casefold())
