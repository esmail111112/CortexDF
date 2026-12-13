"""Case-level "Risk & MITRE" view (Stage 7).

Shows the rule-based Risk Score and the MITRE ATT&CK mappings, both computed by
``CaseManager.compute_risk``. The score is **never** shown without the
prioritisation-aid disclaimer right next to it (project-brief requirement).
Every score component and every ATT&CK mapping links back to the Finding / IOC
that triggered it.
"""

from __future__ import annotations

import json
from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import RISK_DISCLAIMER, CaseManager
from app.ui import theme
from app.ui.ai_explanation_panel import AiExplanationPanel
from app.ui.analysis_run import run_job
from app.ui.attack_chain_view import AttackChainView
from app.ui.findings_section import FindingsSection
from app.ui.incomplete_notice import IncompleteAnalysisNotice
from app.ui.results_table import ResultsTable
from app.ui.risk_banner import RiskScoreBanner
from app.ui.workers import RiskWorker


class RiskPanel(QWidget):
    def __init__(self, manager: CaseManager, case_id: Optional[str] = None, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._worker: Optional[RiskWorker] = None

        self._compute_btn = QPushButton()
        self._compute_btn.setDefault(True)
        self._compute_btn.clicked.connect(self._compute)
        self._status = QLabel()
        self._status.setWordWrap(True)
        header = QHBoxLayout()
        header.addWidget(self._compute_btn)
        header.addWidget(self._status, stretch=1)

        # -- the score banner (number + band + mandatory disclaimer) -------
        # One shared component, reused verbatim by the Overview dashboard.
        self._banner = RiskScoreBanner()
        # kept as attributes: existing tests and drill code reach them directly
        self._score_num = self._banner.score_num
        self._band_lbl = self._banner.band_lbl
        self._disclaimer = self._banner.disclaimer

        self._findings_section = FindingsSection(
            empty_text="Compute the risk score to see MITRE mappings and the breakdown."
        )

        self._tabs = QTabWidget()
        self._components = ResultsTable(
            ["Points", "Component", "Reason", "Links"],
            mono_cols=(0,),
            placeholder="Filter breakdown…",
        )
        self._components.table.itemDoubleClicked.connect(lambda *_: self._drill_component())
        self._mitre = ResultsTable(
            ["Technique", "Name", "Tactic", "Rationale", "Triggered by"],
            mono_cols=(0,),
            placeholder="Filter techniques…",
        )
        self._mitre.table.itemDoubleClicked.connect(lambda *_: self._drill_mapping())
        self._chain_view = AttackChainView(manager, case_id)
        self._ai_panel = AiExplanationPanel(manager, case_id)
        self._tabs.addTab(self._components, "Score breakdown")
        self._tabs.addTab(self._mitre, theme.literal("MITRE ATT&CK"))
        self._tabs.addTab(self._chain_view, "Attack chain")
        self._tabs.addTab(self._ai_panel, "AI Explanation")

        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(self._findings_section)
        split.addWidget(self._tabs)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([340, 820])
        self._findings_section.setMinimumWidth(260)

        self._notice = IncompleteAnalysisNotice()

        layout = QVBoxLayout(self)
        layout.setSpacing(theme.SPACING.M)
        layout.addLayout(header)
        layout.addWidget(self._notice)
        layout.addWidget(self._banner)
        layout.addWidget(split, stretch=1)

        self._reload()

    # -- public API -------------------------------------------------
    def set_case(self, case_id: Optional[str]) -> None:
        self._case_id = case_id
        self._reload()

    def show_attack_chain(self) -> None:
        """Bring the Attack-chain sub-tab to the front (Overview 'view' link)."""
        self._tabs.setCurrentWidget(self._chain_view)

    # -- state -----------------------------------------------------
    def _reload(self) -> None:
        m, cid = self._manager, self._case_id
        if cid is None:
            self._compute_btn.setText("Compute Risk Score")
            self._compute_btn.setEnabled(False)
            self._status.setText("No case selected.")
            self._render_score(None)
            self._findings_section.set_findings([])
            self._components.set_records([])
            self._mitre.set_records([])
            self._chain_view.set_case(None)
            self._ai_panel.set_case(None)
            self._notice.set_notice(None)
            return

        self._notice.set_notice(m.unanalyzed_notice(cid))
        has = m.has_risk_score(cid)
        running = self._is_busy()
        self._compute_btn.setText("Recompute Risk Score" if has else "Compute Risk Score")
        self._compute_btn.setEnabled(not running)
        if running:
            self._status.setText("A risk-scoring run is in progress for this case…")
        elif not has:
            self._status.setText("Not computed yet — maps deterministic signals to "
                                 "ATT&CK techniques and produces an explainable score.")
        else:
            at = m.risk_computed_at(cid)
            stale = m.risk_is_stale(cid)
            self._status.setText(
                f"Computed {at}."
                + ("  ⚠ Inputs changed since — recompute." if stale else "")
            )

        self._render_score(m.risk_score(cid))
        self._findings_section.set_findings(m.risk_findings(cid))
        self._render_components(m.risk_components(cid))
        self._render_mitre(m.mitre_mappings(cid))
        self._chain_view.set_case(cid)
        self._ai_panel.set_case(cid)

    def _is_busy(self) -> bool:
        from app.core import analysis_lock
        return self._case_id is not None and analysis_lock.is_locked(f"risk:{self._case_id}")

    def _render_score(self, result) -> None:
        self._banner.set_score(result)

    def _render_components(self, components) -> None:
        recs = []
        for c in components:
            links = []
            if c.finding_id:
                links.append(f"finding #{c.finding_id}")
            if c.ioc_id:
                links.append(f"IOC #{c.ioc_id}")
            if c.mapping_id:
                links.append(f"ATT&CK map #{c.mapping_id}")
            recs.append((
                [f"+{c.points}", c.component_key, c.reason, ", ".join(links) or "—"],
                [c.component_key, c.reason],
                {},
            ))
        self._components.set_records(recs)

    def _render_mitre(self, mappings) -> None:
        recs = []
        for mp in mappings:
            trig = (f"finding #{mp.finding_id}" if mp.finding_id
                    else f"IOC #{mp.ioc_id}" if mp.ioc_id else "—")
            recs.append((
                [mp.technique_id, mp.technique_name, mp.tactic, mp.rationale, trig],
                [mp.technique_id, mp.technique_name, mp.tactic],
                {},
            ))
        self._mitre.set_records(recs)

    # -- drill-through -------------------------------------------
    def _drill_component(self) -> None:
        items = self._components.table.selectedItems()
        if not items:
            return
        row = items[0].row()
        key = self._components.table.item(row, 1).text()
        components = self._manager.risk_components(self._case_id)
        match = next((c for c in components if c.component_key == key
                      and self._components.table.item(row, 2).text() == c.reason), None)
        if match is None:
            return
        _EvidenceDialog(self._manager, "Score component", self._component_body(match), self).exec()

    def _component_body(self, c) -> str:
        parts = [f"{c.component_key}  (+{c.points} points)", "", c.reason, ""]
        if c.finding_id:
            f = self._manager.get_finding(c.finding_id)
            parts += [f"Finding #{c.finding_id}: {f.title if f else '(not found)'}"]
            for e in self._manager.finding_source_rows(c.finding_id)[:10]:
                parts.append(f"  {e['source_table']} row {e['source_row_id']}: "
                             + json.dumps(e["row"] or {}, default=str)[:300])
        if c.ioc_id:
            ioc = self._manager.get_ioc(c.ioc_id)
            parts += [f"IOC #{c.ioc_id}: {ioc.ioc_type} {ioc.value}" if ioc else "IOC not found"]
            for e in self._manager.ioc_source_rows(c.ioc_id)[:10]:
                parts.append(f"  {e['source_table']} row {e['source_row_id']}: "
                             + json.dumps(e["row"] or {}, default=str)[:300])
        if c.mapping_id:
            mp = next((m for m in self._manager.mitre_mappings(self._case_id)
                       if m.mapping_id == c.mapping_id), None)
            if mp:
                parts += [f"ATT&CK {mp.technique_id} ({mp.technique_name}) — {mp.tactic}",
                          mp.rationale]
        return "\n".join(parts)

    def _drill_mapping(self) -> None:
        items = self._mitre.table.selectedItems()
        if not items:
            return
        row = items[0].row()
        tid = self._mitre.table.item(row, 0).text()
        mp = next((m for m in self._manager.mitre_mappings(self._case_id)
                   if m.technique_id == tid), None)
        if mp is None:
            return
        body = [f"ATT&CK {mp.technique_id}: {mp.technique_name}",
                f"Tactic(s): {mp.tactic}", "", mp.rationale, ""]
        if mp.finding_id:
            f = self._manager.get_finding(mp.finding_id)
            body.append(f"Triggered by finding #{mp.finding_id}: {f.title if f else '?'}")
            for e in self._manager.finding_source_rows(mp.finding_id)[:10]:
                body.append(f"  {e['source_table']} row {e['source_row_id']}")
        if mp.ioc_id:
            ioc = self._manager.get_ioc(mp.ioc_id)
            body.append(f"Triggered by IOC #{mp.ioc_id}: {ioc.value if ioc else '?'}")
        _EvidenceDialog(self._manager, f"ATT&CK {mp.technique_id}", "\n".join(body), self).exec()

    # -- compute ------------------------------------------------
    @staticmethod
    def _completion_message(summary) -> str:
        return (
            f"Score: {summary.total_score} ({summary.band})\n"
            f"{summary.component_count} component(s), "
            f"{summary.distinct_technique_count} ATT&CK technique(s).\n"
            f"{summary.dropped_timestamps} implausible timestamp(s) ignored.\n\n"
            f"{RISK_DISCLAIMER}"
        )

    def _compute(self) -> None:
        if self._case_id is None:
            return
        self._compute_btn.setEnabled(False)
        self._worker = run_job(
            self, RiskWorker(self._manager, self._case_id),
            title="Compute Risk Score",
            on_cleanup=self._reload,
            on_success=lambda _s: None,
            completion_title="Risk score computed",
            completion_message=self._completion_message,
            error_title="Could not compute risk score",
        )


class _EvidenceDialog(QDialog):
    def __init__(self, manager, title: str, body: str, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        theme.make_dialog_resizable(self, min_width=520, min_height=340)
        self.resize(760, 460)
        self._text = QPlainTextEdit()
        self._text.setReadOnly(True)
        self._text.setFont(theme.mono_font())
        self._text.setPlainText(body)
        self._text.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._text.customContextMenuRequested.connect(self._on_text_menu)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        layout = QVBoxLayout(self)
        layout.addWidget(self._text, stretch=1)
        layout.addWidget(close, alignment=Qt.AlignmentFlag.AlignRight)

    def _build_text_menu(self):
        """Standard text menu + "Investigate selection" (app-wide Pivot Search).
        Closing this (modal) drill dialog first avoids stacking a modal under
        the non-modal pivot dialog."""
        from PySide6.QtGui import QAction
        from app.ui.results_table import pivot_handler

        menu = self._text.createStandardContextMenu()
        sel = (self._text.textCursor().selectedText() or "").strip()
        handler = pivot_handler()
        if handler is not None and len(sel) >= 3:
            menu.addSeparator()
            shown = sel if len(sel) <= 50 else sel[:47] + "…"
            act = QAction(f"Investigate  “{shown}”  across this case", menu)
            act.setObjectName("pivot_investigate")

            def _go(_=False, v=sel):
                self.accept()
                handler(v)
            act.triggered.connect(_go)
            menu.addAction(act)
        return menu

    def _on_text_menu(self, pos) -> None:
        self._build_text_menu().exec(self._text.viewport().mapToGlobal(pos))
