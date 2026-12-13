"""Process Tree sub-view of the RAM Analysis panel.

A display of data already in ``RAM_Processes`` -- the tree itself is built by
:func:`app.core.process_tree.build_process_tree`; this is placement, filtering
and colour only.

Two conventions carried over from the rest of the app:

* the source tag ("pslist + psscan" / "psscan only") uses the **neutral** tag
  palette, never a severity colour -- it is a factual statement about which
  plugin saw the process, not a verdict. The psscan/pslist discrepancy is
  already scored and explained as a Finding; repeating it here in red would be
  the UI making a judgement it is not entitled to make.
* the shared :class:`~app.ui.filter_bar.FilterBar` provides the search, so the
  same "filter by name or PID" muscle memory works here and on the flat table.
  A match keeps its ancestors visible (an isolated node in a tree tells you
  nothing) and the tree auto-expands to show it.
"""

from __future__ import annotations

from typing import Iterable, Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.process_tree import ProcessNode, ProcessTree, build_process_tree
from app.ui import theme
from app.ui.results_table import pivot_handler

_COLUMNS = ["Process", "PID", "PPID", "Source", "Created (UTC)", "Threads"]
_COL_PROCESS, _COL_PID, _COL_PPID, _COL_SOURCE, _COL_CREATED, _COL_THREADS = range(6)


class ProcessTreeView(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._tree = ProcessTree()

        from app.ui.filter_bar import FilterBar

        self.filter = FilterBar(search_placeholder="Filter by process name or PID…")
        self.filter.changed.connect(self._apply_filter)

        self._summary = QLabel()
        self._summary.setWordWrap(True)
        self._summary.setProperty("role", "muted")
        self._summary.setStyleSheet(f"color: {theme.palette().text_secondary};")

        self._expand_btn = QPushButton("Expand all")
        self._collapse_btn = QPushButton("Collapse all")
        self._expand_btn.clicked.connect(lambda: self.tree.expandAll())
        self._collapse_btn.clicked.connect(self._collapse_to_roots)
        buttons = QHBoxLayout()
        buttons.setContentsMargins(0, 0, 0, 0)
        buttons.addWidget(self._expand_btn)
        buttons.addWidget(self._collapse_btn)
        buttons.addStretch(1)

        self.tree = QTreeWidget()
        self.tree.setColumnCount(len(_COLUMNS))
        self.tree.setHeaderLabels(_COLUMNS)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._on_context_menu)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(theme.SPACING.S)
        layout.addWidget(self.filter)
        layout.addWidget(self._summary)
        layout.addWidget(self.tree, stretch=1)
        layout.addLayout(buttons)

        self.set_processes([])

    # -- public API ------------------------------------------------
    def set_processes(self, rows: Iterable) -> None:
        """Rebuild from ``RAM_Processes`` rows."""
        self._tree = build_process_tree(rows)
        self._render()
        self._apply_filter()

    @property
    def process_tree(self) -> ProcessTree:
        return self._tree

    # -- rendering -------------------------------------------------
    def _render(self) -> None:
        self.tree.clear()
        p = theme.palette()
        neutral = theme.neutral_tag_style()
        mono = theme.mono_font(theme.TYPE.small)

        def add(node: ProcessNode, parent_item: Optional[QTreeWidgetItem]) -> None:
            item = QTreeWidgetItem([
                node.process_name or "(no name)",
                "" if node.pid is None else str(node.pid),
                "" if node.ppid is None else str(node.ppid),
                node.source_label,
                node.create_time or "",
                "" if node.threads is None else str(node.threads),
            ])
            for col in (_COL_PID, _COL_PPID, _COL_CREATED, _COL_THREADS):
                item.setFont(col, mono)
            item.setFont(_COL_SOURCE, mono)
            item.setForeground(_COL_SOURCE, QColor(neutral.fg))
            item.setBackground(_COL_SOURCE, QColor(neutral.bg))
            tip = (f"{node.label}  ·  seen by {node.source_label}  ·  "
                   f"{node.row_count} RAM_Processes row(s)")
            if node.is_orphan and node.ppid not in (None, 0):
                tip += ("\nParent PID is not present in this snapshot -- the parent "
                        "had probably already exited when the image was taken.")
                item.setForeground(_COL_PPID, QColor(p.text_faint))
            if node.cycle_broken:
                tip += ("\nThis process's parent chain formed a loop; it is shown "
                        "as a root so the tree terminates.")
            item.setToolTip(_COL_PROCESS, tip)
            item.setToolTip(_COL_SOURCE, tip)
            item.setData(_COL_PROCESS, Qt.ItemDataRole.UserRole, node)
            if parent_item is None:
                self.tree.addTopLevelItem(item)
            else:
                parent_item.addChild(item)
            for child in node.children:
                add(child, item)

        for root in self._tree.roots:
            add(root, None)

        self._collapse_to_roots()
        for col in range(len(_COLUMNS)):
            self.tree.resizeColumnToContents(col)
        self._render_summary()

    def _render_summary(self) -> None:
        t = self._tree
        if not t.node_count:
            self._summary.setText(
                "No process rows yet — run RAM Analysis to populate the tree.")
            return
        bits = [
            f"{t.node_count:,} processes from {t.row_count:,} rows",
            f"{len(t.roots)} root(s)",
            f"depth {t.max_depth}",
        ]
        if t.orphan_count:
            bits.append(f"{t.orphan_count} with no parent in this snapshot")
        if t.psscan_only_count:
            bits.append(f"{t.psscan_only_count} seen only by psscan")
        if t.cycles_broken:
            bits.append(f"{t.cycles_broken} parent loop(s) broken")
        self._summary.setText("  ·  ".join(bits))

    def _collapse_to_roots(self) -> None:
        self.tree.collapseAll()
        for i in range(self.tree.topLevelItemCount()):
            self.tree.topLevelItem(i).setExpanded(True)

    # -- filtering -------------------------------------------------
    def _apply_filter(self) -> None:
        text = (self.filter.text() or "").strip().casefold()
        root_items = [self.tree.topLevelItem(i)
                      for i in range(self.tree.topLevelItemCount())]
        if not text:
            for item in root_items:
                _set_hidden_recursive(item, False)
            self._collapse_to_roots()
            self._render_summary()
            return

        matched = 0
        for item in root_items:
            matched += _filter_item(item, text)
        # a match is only meaningful with its ancestors, so the tree expands to it
        self.tree.expandAll()
        self._summary.setText(
            f"{matched} process(es) match “{self.filter.text().strip()}” "
            f"(parents shown for context)"
            if matched else
            f"No process matches “{self.filter.text().strip()}”."
        )

    # -- pivot search ---------------------------------------------
    def _on_context_menu(self, pos) -> None:
        """"Investigate this value" -- the same app-wide Pivot Search hook every
        ResultsTable offers, so the tree is not a dead end."""
        from PySide6.QtGui import QAction
        from PySide6.QtWidgets import QApplication, QMenu

        item = self.tree.itemAt(pos)
        handler = pivot_handler()
        if item is None or handler is None:
            return
        column = max(self.tree.columnAt(pos.x()), 0)
        value = (item.text(column) or item.text(_COL_PROCESS)).strip()
        if not value:
            return

        menu = QMenu(self.tree)
        if len(value) >= 3:
            shown = value if len(value) <= 60 else value[:57] + "…"
            act = QAction(f"Investigate  “{shown}”  across this case", menu)
            act.setObjectName("pivot_investigate")
            act.triggered.connect(lambda _=False, v=value: handler(v))
            menu.addAction(act)
        copy = QAction("Copy value", menu)
        copy.triggered.connect(
            lambda _=False, v=value: QApplication.clipboard().setText(v))
        menu.addAction(copy)
        menu.exec(self.tree.viewport().mapToGlobal(pos))


def _set_hidden_recursive(item: QTreeWidgetItem, hidden: bool) -> None:
    item.setHidden(hidden)
    for i in range(item.childCount()):
        _set_hidden_recursive(item.child(i), hidden)


def _matches(item: QTreeWidgetItem, text: str) -> bool:
    return (text in item.text(_COL_PROCESS).casefold()
            or text in item.text(_COL_PID).casefold())


def _filter_item(item: QTreeWidgetItem, text: str) -> int:
    """Hide subtrees with no match. Returns the number of matching nodes.

    A node stays visible when it matches *or* when a descendant does -- an
    isolated hit with no parent chain is not a process tree.
    """
    hits = 0
    child_hits = 0
    for i in range(item.childCount()):
        child_hits += _filter_item(item.child(i), text)
    self_match = _matches(item, text)
    if self_match:
        hits += 1
    hits += child_hits
    item.setHidden(not (self_match or child_hits))
    return hits
