"""Pivot Search results -- "every other place this value appears in the case".

Opened by the shared ``ResultsTable`` context-menu action (one implementation,
every table). The result tables here are themselves ``ResultsTable`` widgets, so
they inherit the same context menu -- right-clicking a value in the results
opens a fresh pivot on it (chained investigation). Each pivot dialog is
independent and non-modal, so chains stack without state coupling.

Read-only: this dialog only displays what ``CaseManager.pivot_search`` returned;
nothing here writes to the case.
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager
from app.core.pivot_search import PIVOT_CATEGORIES, PivotValueTooShort
from app.ui import theme
from app.ui import thread_registry
from app.ui.results_table import ResultsTable
from app.ui.workers import PivotWorker

_COLUMNS = ["Where", "Field matched", "Value", "When", "Context"]


class PivotDialog(QDialog):
    def __init__(self, manager: CaseManager, case_id: str, value: str,
                 value_type: Optional[str] = None, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._value = (value or "").strip()
        self._worker: Optional[PivotWorker] = None

        self.setWindowTitle(f"Pivot: {self._value[:60]}")
        self.setModal(False)                        # chained pivots stack freely
        theme.make_dialog_resizable(self, min_width=680, min_height=460)
        self.resize(960, 620)

        p = theme.palette()
        self._heading = QLabel()
        self._heading.setWordWrap(True)
        self._heading.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._heading.setStyleSheet(f"color: {p.text_primary}; font-weight: {theme.WEIGHT.bold};")

        self._status = QLabel("Searching the whole case…")
        self._status.setStyleSheet(f"color: {p.text_secondary};")

        self._note = QLabel(
            "Read-only cross-reference · exact normalized-value match · "
            "right-click any value below to pivot again"
        )
        self._note.setStyleSheet(f"color: {p.text_faint}; font-size: {theme.TYPE.small}pt;")

        self._tabs = QTabWidget()
        self._tabs.setVisible(False)

        layout = QVBoxLayout(self)
        layout.setSpacing(theme.SPACING.S)
        layout.addWidget(self._heading)
        layout.addWidget(self._status)
        layout.addWidget(self._note)
        layout.addWidget(self._tabs, stretch=1)

        self._start()

    # -- run -------------------------------------------------------
    def _start(self) -> None:
        self._heading.setText(f"Every place “{self._value}” appears in "
                              f"{self._case_id}")
        try:
            # length guard is deterministic -- fail fast, before a thread
            from app.core.pivot_search import normalize_pivot_value, validate_pivot_length
            validate_pivot_length(normalize_pivot_value(self._value))
        except PivotValueTooShort as exc:
            self._status.setText(f"⚠ {exc}")
            return

        worker = PivotWorker(self._manager, self._case_id, self._value)
        self._worker = worker
        worker.succeeded.connect(self._on_result)
        worker.failed.connect(self._on_fail)
        thread_registry.start(worker)

    def _on_fail(self, err: str) -> None:
        self._worker = None
        self._status.setText(f"⚠ Search failed: {err}")

    def _on_result(self, result) -> None:
        self._worker = None
        if not result.groups:
            self._status.setText(
                f"No other occurrences found ({result.elapsed_ms:.0f} ms). "
                f"Normalized value searched: “{result.normalized_query}”."
            )
            return

        cap_note = ""
        if result.any_capped:
            cap_note = ("  ·  some categories show the first 50 matches only — "
                        "refine with a more specific value")
        self._status.setText(
            f"{result.total_shown} match(es) across "
            f"{len(result.groups)} categor(ies) in {result.elapsed_ms:.0f} ms"
            f"{cap_note}"
        )

        for cat in PIVOT_CATEGORIES:
            group = result.group(cat)
            if group is None:
                continue
            table = ResultsTable(_COLUMNS, mono_cols=(0, 3),
                                 placeholder=f"Filter {cat} matches…")
            records = []
            for m in group.matches:
                where = f"{m.source_table}"
                if m.source_table not in ("IOCs", "Findings", "MITRE_Mappings",
                                          "Risk_Score_Components", "Timeline_Events"):
                    where += f" #{m.row_id}"
                field = m.matched_field + (f"  ({m.via})" if m.via else "")
                records.append((
                    [where, field, m.matched_value, m.timestamp or "—", m.summary],
                    [where, field, m.matched_value, m.summary],   # filter haystacks
                    {},
                ))
            table.set_records(records)
            # honest count: exact when we have it, "50+" when a field cap was hit
            count = f"{len(group.matches)}+" if group.capped else str(group.total)
            self._tabs.addTab(_wrap(table), f"{cat}  ({count})")

        self._tabs.setVisible(True)


def _wrap(widget: QWidget) -> QWidget:
    holder = QWidget()
    lay = QVBoxLayout(holder)
    lay.setContentsMargins(0, 6, 0, 0)
    lay.addWidget(widget)
    return holder
