"""Detail panel for a single case.

Tabs: Overview | Evidence | Timeline | IOCs | Risk & MITRE | Report.

The **Overview** tab is a triage-first dashboard (:class:`OverviewPanel`) --
Risk Score, top findings, corroborated IOCs and the attack-chain summary, so an
investigator sees "what matters" without opening Risk & MITRE. The case
metadata and the full chain-of-custody log stay on the same tab but sit below
the dashboard as secondary reference material.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager
from app.core.models import EVIDENCE_TYPES, Case
from app.ui import theme
from app.ui.evidence_panel import EvidencePanel
from app.ui.ioc_panel import IocPanel
from app.ui.overview_panel import OverviewPanel
from app.ui.report_panel import ReportPanel
from app.ui.risk_panel import RiskPanel
from app.ui.timeline_panel import TimelinePanel

_CUSTODY_COLUMNS = ["Time (UTC)", "Actor", "Event", "Result", "Tool"]
_CUSTODY_MONO_COLS = {0, 3, 4}


def _text(value: str = "") -> QLabel:
    lbl = QLabel(value)
    lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    lbl.setWordWrap(True)
    return lbl


def _data(value: str = "") -> QLabel:
    lbl = _text(value)
    lbl.setFont(theme.mono_font())
    return lbl


class CaseDetailView(QWidget):
    def __init__(self, manager: CaseManager, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case: Case | None = None

        self._title = QLabel()
        self._title.setStyleSheet(f"font-size: {theme.TYPE.h1}pt; font-weight: {theme.WEIGHT.bold};")

        self._tabs = QTabWidget()

        # Build the non-Overview panels first: the Overview dashboard's "view"
        # links switch to them, so they must already exist.
        self._evidence_panel = EvidencePanel(manager)
        self._timeline_panel = TimelinePanel(manager)
        self._ioc_panel = IocPanel(manager)
        self._risk_panel = RiskPanel(manager)
        self._report_panel = ReportPanel(manager)

        self._tabs.addTab(self._build_overview_tab(), "Overview")
        self._tabs.addTab(self._evidence_panel, "Evidence")
        self._tabs.addTab(self._timeline_panel, "Timeline")
        self._tabs.addTab(self._ioc_panel, "IOCs")
        self._tabs.addTab(self._risk_panel, theme.literal("Risk & MITRE"))
        self._tabs.addTab(self._report_panel, "Report")

        layout = QVBoxLayout(self)
        layout.setSpacing(theme.SPACING.S)
        layout.addWidget(self._title)
        layout.addWidget(self._tabs, stretch=1)

        self._show_placeholder()

    # -- navigation the Overview dashboard triggers ----------------
    def _go_to(self, widget: QWidget) -> None:
        self._tabs.setCurrentWidget(widget)

    def _go_to_attack_chain(self) -> None:
        self._tabs.setCurrentWidget(self._risk_panel)
        self._risk_panel.show_attack_chain()

    # -- overview tab ----------------------------------------
    def _build_overview_tab(self) -> QWidget:
        self._overview = OverviewPanel(
            self._manager,
            on_view_iocs=lambda: self._go_to(self._ioc_panel),
            on_view_attack_chain=self._go_to_attack_chain,
            on_view_risk=lambda: self._go_to(self._risk_panel),
        )

        # -- secondary: compact metadata -------------------------
        self._id = _data()
        self._investigator = _text()
        self._status = _text()
        self._created = _data()
        self._evidence_count = _text()
        self._description = _text()
        self._folder = _data()

        meta_box = QGroupBox("Case details")
        meta_form = QFormLayout(meta_box)
        meta_form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        meta_form.addRow("Case ID", self._id)
        meta_form.addRow("Investigator", self._investigator)
        meta_form.addRow("Status", self._status)
        meta_form.addRow("Created (UTC)", self._created)
        meta_form.addRow("Evidence items", self._evidence_count)
        meta_form.addRow("Description", self._description)
        meta_form.addRow("Case folder", self._folder)

        # -- secondary: chain of custody ------------------------
        self._integrity = QLabel()
        reverify_btn = QPushButton("Re-verify chain")
        reverify_btn.clicked.connect(self.refresh)
        integ_row = QHBoxLayout()
        integ_row.addWidget(self._integrity, stretch=1)
        integ_row.addWidget(reverify_btn)

        custody_box = QGroupBox("Chain of custody")
        custody_layout = QVBoxLayout(custody_box)
        custody_layout.addLayout(integ_row)
        self._imported_note = QLabel()
        self._imported_note.setWordWrap(True)
        self._imported_note.setVisible(False)
        custody_layout.addWidget(self._imported_note)
        self._events = QTableWidget(0, len(_CUSTODY_COLUMNS))
        self._events.setHorizontalHeaderLabels(_CUSTODY_COLUMNS)
        self._events.horizontalHeader().setStretchLastSection(True)
        self._events.verticalHeader().setVisible(False)
        self._events.setAlternatingRowColors(True)
        self._events.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._events.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self._events.setMinimumHeight(200)
        custody_layout.addWidget(self._events)

        # -- assemble, all inside one scroll area ---------------
        inner = QWidget()
        inner_layout = QVBoxLayout(inner)
        inner_layout.setContentsMargins(theme.SPACING.S, theme.SPACING.S,
                                        theme.SPACING.S, theme.SPACING.S)
        inner_layout.setSpacing(theme.SPACING.M)
        inner_layout.addWidget(self._overview)
        inner_layout.addWidget(meta_box)
        inner_layout.addWidget(custody_box)
        inner_layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setWidget(inner)

        tab = QWidget()
        tab_layout = QVBoxLayout(tab)
        tab_layout.setContentsMargins(0, 0, 0, 0)
        tab_layout.addWidget(scroll)
        return tab

    # -- public API -----------------------------------------
    def set_case(self, case: Case) -> None:
        self._case = case
        cid = case.case_id if case else None
        self._evidence_panel.set_case(cid)
        self._timeline_panel.set_case(cid)
        self._ioc_panel.set_case(cid)
        self._risk_panel.set_case(cid)
        self._report_panel.set_case(cid)
        self._overview.set_case(cid)
        self.refresh()

    def clear(self) -> None:
        self._case = None
        self._evidence_panel.set_case(None)
        self._timeline_panel.set_case(None)
        self._ioc_panel.set_case(None)
        self._risk_panel.set_case(None)
        self._report_panel.set_case(None)
        self._overview.set_case(None)
        self._show_placeholder()

    def refresh(self) -> None:
        if self._case is None:
            self._show_placeholder()
            return

        case = self._manager.get_case(self._case.case_id) or self._case
        self._case = case

        self._title.setText(case.title)
        self._id.setText(case.case_id)
        self._investigator.setText(case.investigator_name)
        self._status.setText(case.status)
        self._created.setText(case.created_at)
        self._description.setText(case.description or "(none)")
        self._folder.setText(str(self._manager.case_dir(case.case_id).resolve()))

        active = self._manager.list_evidence(case.case_id)
        active_n = len(active)
        all_n = len(self._manager.list_evidence(case.case_id, include_archived=True))
        archived_n = all_n - active_n
        # per type, in the fixed type order (RAM / Disk / Logs / Network)
        by_type = [f"{t} {sum(1 for e in active if e.evidence_type == t)}"
                   for t in EVIDENCE_TYPES if any(e.evidence_type == t for e in active)]
        self._evidence_count.setText(
            f"{active_n}"
            + (f"  —  {' · '.join(by_type)}" if by_type else "")
            + (f"  ({archived_n} archived)" if archived_n else "")
        )

        p = theme.palette()
        ok, bad_id = self._manager.verify_custody_chain()
        if ok:
            self._integrity.setText(f"{theme.severity_style('INFO').icon}  Chain of custody: INTACT")
            self._integrity.setStyleSheet(f"color: {p.ok}; font-weight: {theme.WEIGHT.bold};")
        else:
            self._integrity.setText(
                f"{theme.severity_style('CRITICAL').icon}  Chain of custody: BROKEN at event #{bad_id}"
            )
            self._integrity.setStyleSheet(f"color: {p.danger}; font-weight: {theme.WEIGHT.heavy};")

        events = self._manager.custody_events(case.case_id)
        imported = self._manager.imported_custody_events(case.case_id)
        mono = theme.mono_font()

        if imported:
            sub_ok, first_bad = self._manager.verify_imported_custody_subsequence(case.case_id)
            verdict = ("internally verified" if sub_ok
                       else f"NOT self-consistent (first failure at origin event #{first_bad})")
            self._imported_note.setText(
                f"⧉  {len(imported)} custody event(s) below (marked “imported”) arrived "
                f"with a .cortexdf bundle and are shown with their ORIGINAL hashes — "
                f"{verdict}. This bundle's custody chain is internally verified; it does "
                f"not prove the integrity of the originating installation's other cases."
            )
            self._imported_note.setStyleSheet(
                f"color: {p.ok if sub_ok else p.danger}; font-weight: {theme.WEIGHT.semibold};")
            self._imported_note.setVisible(True)
        else:
            self._imported_note.setVisible(False)

        self._events.setRowCount(len(events) + len(imported))
        row = 0
        for ev in events:
            cells = [ev.timestamp, ev.actor, ev.event_type, ev.result or "", ev.tool_used or ""]
            failed = ev.event_type == "VERIFICATION_FAILED"
            for col, value in enumerate(cells):
                text = str(value)
                item = QTableWidgetItem(text)
                if text:
                    item.setToolTip(text)   # secondary aid for a column too narrow to read
                if col in _CUSTODY_MONO_COLS:
                    item.setFont(mono)
                if failed and col == 2:
                    item.setForeground(QColor(theme.severity_color("CRITICAL")))
                self._events.setItem(row, col, item)
            row += 1
        for ev in imported:
            cells = [ev.timestamp, ev.actor, f"{ev.event_type} (imported)",
                     ev.result or "", ev.tool_used or ""]
            failed = ev.event_type == "VERIFICATION_FAILED"
            for col, value in enumerate(cells):
                text = str(value)
                item = QTableWidgetItem(text)
                if text:
                    item.setToolTip(text)   # secondary aid for a column too narrow to read
                if col in _CUSTODY_MONO_COLS:
                    item.setFont(mono)
                if col == 2:
                    item.setForeground(QColor(
                        theme.severity_color("CRITICAL") if failed
                        else theme.severity_color("INFO")))
                self._events.setItem(row, col, item)
            row += 1
        self._events.resizeColumnsToContents()

        self._overview.refresh()
        self._evidence_panel.refresh()

    # -- internal ------------------------------------------
    def _show_placeholder(self) -> None:
        self._title.setText("No case selected")
        for label in (
            self._id,
            self._investigator,
            self._status,
            self._created,
            self._evidence_count,
            self._description,
            self._folder,
        ):
            label.setText("—")
        self._integrity.setText("")
        self._events.setRowCount(0)
        self._overview.set_case(None)
