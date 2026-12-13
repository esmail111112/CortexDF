"""The case Overview -- a triage-first dashboard.

The first screen an investigator sees when opening a case. The goal is that
"what matters in this case" is legible in the first few seconds without opening
the Risk & MITRE tab.

This is a **pure read/aggregation layer**: every number here is already computed
by Stage 6 (correlation / IOCs) and Stage 7 (risk score / MITRE / attack chain).
Nothing is recomputed, no heuristic is added. The panel just re-presents:

  * the Risk Score banner (the exact shared :class:`RiskScoreBanner`),
  * the highest-severity findings (top few, then expand-in-place),
  * the count + a sample of cross-source-corroborated IOCs,
  * a one-line attack-chain summary,

with explicit handling for the not-yet-analysed, stale-data and thin-case
states so the dashboard always looks intentional. Each section links to the
detailed view that owns it; it never replaces those views.
"""

from __future__ import annotations

from typing import Callable, Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGroupBox,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.core.attack_chain import category_for_source_table, chain_summary_line
from app.core.case_manager import CaseManager
from app.core.findings import FindingSeverity
from app.ui import theme
from app.ui import thread_registry
from app.ui.finding_card import FindingCard
from app.ui.findings_section import sort_findings
from app.ui.risk_banner import RiskScoreBanner

_TOP_FINDINGS = 5
_TOP_IOCS = 4


def _muted(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setWordWrap(True)
    lbl.setProperty("role", "muted")
    lbl.setStyleSheet(f"color: {theme.palette().text_secondary};")
    return lbl


def _link_button(text: str, slot: Optional[Callable]) -> QPushButton:
    btn = QPushButton(text)
    btn.setFlat(True)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    btn.setStyleSheet(
        f"QPushButton {{ color: {theme.palette().accent}; border: none; "
        f"padding: 2px 0; text-align: left; font-weight: {theme.WEIGHT.semibold}; }}"
    )
    if slot is not None:
        btn.clicked.connect(lambda: slot())
    else:
        btn.setEnabled(False)
    return btn


def _source_types(tables) -> str:
    """['Log_Events', 'RAM_Network_Connections'] -> 'LOG + RAM'."""
    seen: list[str] = []
    for t in tables or []:
        cat = category_for_source_table(t) or t
        if cat not in seen:
            seen.append(cat)
    return " + ".join(seen) if seen else "multiple sources"


class OverviewPanel(QWidget):
    def __init__(
        self,
        manager: CaseManager,
        *,
        on_view_iocs: Optional[Callable] = None,
        on_view_attack_chain: Optional[Callable] = None,
        on_view_risk: Optional[Callable] = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id: Optional[str] = None
        self._on_view_iocs = on_view_iocs
        self._on_view_attack_chain = on_view_attack_chain
        self._on_view_risk = on_view_risk
        self._show_all_findings = False
        self._all_findings: list = []
        self._chain_workers: list = []

        p = theme.palette()

        # -- staleness banner (same style as the Report tab) --------------
        self._stale = QLabel()
        self._stale.setWordWrap(True)
        self._stale.setVisible(False)
        self._stale.setStyleSheet(
            f"color: {p.text_primary}; background: {p.warning_bg}; "
            f"border: 1px solid {theme.severity_color('WARNING')}; "
            f"border-radius: 6px; padding: 8px 10px; font-weight: {theme.WEIGHT.semibold};"
        )

        # -- not-yet-analysed state -------------------------------------
        self._not_analyzed = self._build_not_analyzed()

        # -- the dashboard proper -------------------------------------
        self._dashboard = QWidget()
        dash = QVBoxLayout(self._dashboard)
        dash.setContentsMargins(0, 0, 0, 0)
        dash.setSpacing(theme.SPACING.M)

        self._banner = RiskScoreBanner()
        self._risk_meta = _muted("")
        risk_box = QVBoxLayout()
        risk_box.setSpacing(theme.SPACING.XS)
        risk_box.addWidget(self._banner)
        risk_box.addWidget(self._risk_meta)
        risk_wrap = QWidget()
        risk_wrap.setLayout(risk_box)
        dash.addWidget(risk_wrap)

        dash.addWidget(self._build_findings_box())
        dash.addWidget(self._build_ioc_box())
        dash.addWidget(self._build_chain_box())
        dash.addStretch(1)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(theme.SPACING.M)
        outer.addWidget(self._stale)
        outer.addWidget(self._not_analyzed)
        outer.addWidget(self._dashboard)
        outer.addStretch(1)

        self.set_case(None)

    # -- section builders -----------------------------------------
    def _build_not_analyzed(self) -> QWidget:
        p = theme.palette()
        box = QFrame()
        box.setObjectName("NotAnalyzed")
        box.setStyleSheet(
            f"#NotAnalyzed {{ border: 1px dashed {p.border_strong}; "
            f"border-radius: 8px; background: {p.bg_raised}; }}"
        )
        lay = QVBoxLayout(box)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(theme.SPACING.S)

        head = QLabel("No triage summary yet")
        head.setStyleSheet(f"font-size: {theme.TYPE.h1}pt; font-weight: {theme.WEIGHT.heavy};")
        lay.addWidget(head)

        lay.addWidget(_muted(
            "This case has no Risk Score. Once evidence has been analysed, run "
            "correlation and risk analysis to see the case's findings, "
            "cross-source-corroborated IOCs, ATT&CK mapping and attack chain "
            "summarised here."
        ))

        self._steps = _muted("")
        lay.addWidget(self._steps)

        go = _link_button(theme.literal("Open the Risk & MITRE tab to run it  →"),
                          self._on_view_risk)
        self._not_analyzed_btn = go
        lay.addWidget(go)
        return box

    def _section(self, title: str) -> tuple[QGroupBox, QVBoxLayout]:
        box = QGroupBox(title)
        lay = QVBoxLayout(box)
        lay.setContentsMargins(theme.SPACING.M, theme.SPACING.M,
                               theme.SPACING.M, theme.SPACING.M)
        lay.setSpacing(theme.SPACING.S)
        return box, lay

    def _build_findings_box(self) -> QGroupBox:
        box, lay = self._section("Top findings")
        self._findings_header = QLabel()
        self._findings_header.setStyleSheet(f"font-weight: {theme.WEIGHT.bold};")
        lay.addWidget(self._findings_header)

        self._findings_holder = QWidget()
        self._findings_layout = QVBoxLayout(self._findings_holder)
        self._findings_layout.setContentsMargins(0, 0, 0, 0)
        self._findings_layout.setSpacing(theme.SPACING.S)
        lay.addWidget(self._findings_holder)

        self._findings_toggle = _link_button("", self._toggle_findings)
        lay.addWidget(self._findings_toggle)
        return box

    def _build_ioc_box(self) -> QGroupBox:
        box, lay = self._section("Corroborated evidence")
        self._ioc_header = QLabel()
        self._ioc_header.setStyleSheet(f"font-weight: {theme.WEIGHT.bold};")
        lay.addWidget(self._ioc_header)

        self._ioc_holder = QWidget()
        self._ioc_layout = QVBoxLayout(self._ioc_holder)
        self._ioc_layout.setContentsMargins(0, 0, 0, 0)
        self._ioc_layout.setSpacing(theme.SPACING.XS)
        lay.addWidget(self._ioc_holder)

        lay.addWidget(_link_button("View all IOCs  →", self._on_view_iocs))
        return box

    def _build_chain_box(self) -> QGroupBox:
        box, lay = self._section("Attack chain")
        self._chain_line = QLabel()
        self._chain_line.setWordWrap(True)
        lay.addWidget(self._chain_line)
        lay.addWidget(_link_button("View the attack chain  →", self._on_view_attack_chain))
        return box

    # -- public API ------------------------------------------------
    def set_case(self, case_id: Optional[str]) -> None:
        self._case_id = case_id
        self._show_all_findings = False
        self.refresh()

    def refresh(self) -> None:
        m, cid = self._manager, self._case_id
        if cid is None:
            self._stale.setVisible(False)
            self._not_analyzed.setVisible(False)
            self._dashboard.setVisible(False)
            return

        has_risk = m.has_risk_score(cid)
        self._render_staleness(has_risk)

        if not has_risk:
            self._not_analyzed.setVisible(True)
            self._dashboard.setVisible(False)
            self._render_not_analyzed_steps()
            return

        self._not_analyzed.setVisible(False)
        self._dashboard.setVisible(True)

        self._banner.set_score(m.risk_score(cid))
        at = m.risk_computed_at(cid)
        self._risk_meta.setText(f"Score computed {at}." if at else "")

        self._render_findings()
        self._render_iocs()
        self._render_chain()

    # -- rendering -----------------------------------------------
    def _render_staleness(self, has_risk: bool) -> None:
        m, cid = self._manager, self._case_id
        corr_stale = m.correlation_is_stale(cid)
        risk_stale = has_risk and m.risk_is_stale(cid)
        if not (corr_stale or risk_stale):
            self._stale.setVisible(False)
            return
        bits = []
        if corr_stale:
            bits.append("the timeline / IOCs were built before a later analysis run")
        if risk_stale:
            bits.append("the risk score was computed before a later change to its inputs")
        self._stale.setText(
            "⚠ This case's derived data is stale (" + "; ".join(bits) + "). "
            "The numbers below may be out of date — re-run Normalization and Risk "
            "Scoring for a current triage summary."
        )
        self._stale.setVisible(True)

    def _render_not_analyzed_steps(self) -> None:
        m, cid = self._manager, self._case_id
        done_corr = m.has_correlation(cid)
        step1 = ("✓" if done_corr else "1.") + " Build correlation (Timeline + IOCs)"
        step2 = "2. Compute the Risk Score (ATT&CK mapping + score)"
        self._steps.setText(step1 + "\n" + step2)

    def _clear(self, layout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

    def _render_findings(self) -> None:
        m, cid = self._manager, self._case_id
        self._all_findings = sort_findings(m.case_findings(cid, include_superseded=False))
        total = len(self._all_findings)
        self._clear(self._findings_layout)

        if total == 0:
            self._findings_header.setText("No findings recorded for this case.")
            self._findings_toggle.setVisible(False)
            return

        shown = self._all_findings if self._show_all_findings else self._all_findings[:_TOP_FINDINGS]
        highest = shown[0].severity
        icon = theme.severity_style(highest).icon
        if total <= _TOP_FINDINGS:
            self._findings_header.setText(f"{icon}  {total} finding(s), highest severity first")
            self._findings_toggle.setVisible(False)
        else:
            self._findings_header.setText(
                f"{icon}  Showing {len(shown)} of {total} findings, highest severity first"
            )
            self._findings_toggle.setVisible(True)
            self._findings_toggle.setText(
                f"Show top {_TOP_FINDINGS} only  ▲" if self._show_all_findings
                else f"View all {total} findings  ▼"
            )

        for f in shown:
            self._findings_layout.addWidget(FindingCard(
                f, start_expanded=(f.severity in (
                    FindingSeverity.CRITICAL, FindingSeverity.WARNING))))

    def _toggle_findings(self) -> None:
        self._show_all_findings = not self._show_all_findings
        self._render_findings()

    def _render_iocs(self) -> None:
        m, cid = self._manager, self._case_id
        self._clear(self._ioc_layout)

        if not m.has_correlation(cid):
            self._ioc_header.setText("Correlation has not been built for this case.")
            return

        corr = self._corroborated_iocs()
        if not corr:
            self._ioc_header.setText(
                "No IOC appears across more than one evidence source."
            )
            self._ioc_layout.addWidget(_muted(
                "Cross-source corroboration is a factual count of an artifact "
                "showing up in independent evidence types — not a maliciousness "
                "judgement. None was found here."
            ))
            return

        self._ioc_header.setText(
            f"{len(corr)} IOC(s) corroborated across multiple evidence sources"
        )
        mono = theme.mono_font(theme.TYPE.small)
        for ioc_type, value, tables in corr[:_TOP_IOCS]:
            row = QLabel(f"•  {value}    ({ioc_type} · {_source_types(tables)})")
            row.setWordWrap(True)
            row.setFont(mono)
            row.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            row.setStyleSheet(f"color: {theme.palette().text_primary};")
            self._ioc_layout.addWidget(row)
        if len(corr) > _TOP_IOCS:
            self._ioc_layout.addWidget(_muted(f"… and {len(corr) - _TOP_IOCS} more"))

    def _corroborated_iocs(self) -> list[tuple[str, str, list]]:
        """Cross-source-corroborated IOCs -- identical criterion to the report:
        an IOC that has a Stage-6 correlation Finding (its value spans >1
        distinct source *table*). A high ``source_count`` alone does NOT count.

        The correlation-Finding set is small, so each corroborated IOC is looked
        up by exact value -- the full IOC table (thousands of rows) is never
        materialised here.
        """
        m, cid = self._manager, self._case_id
        out = []
        for f in m.correlation_findings(cid):
            d = f.details or {}
            if not d.get("value"):
                continue
            ioc_type = d.get("ioc_type")
            if m.ioc_by_value(cid, ioc_type, d["value"]) is None:
                continue
            out.append((ioc_type, d["value"], d.get("source_tables", [])))
        out.sort(key=lambda r: ((r[0] or ""), (r[1] or "").lower()))
        return out

    def _render_chain(self) -> None:
        """The chain build runs the corroboration search, so it goes off the UI
        thread -- same pattern as the full Attack-chain view. Everything else on
        the dashboard is already on screen by the time this lands."""
        from app.ui.workers import AttackChainWorker

        cid = self._case_id
        self._chain_line.setText("Summarising the attack chain…")

        worker = AttackChainWorker(self._manager, cid)
        self._chain_workers.append(worker)   # hold a ref until it finishes

        def _done(chain, target=cid):
            from app.ui.workers import widget_is_alive
            if not widget_is_alive(self) or target != self._case_id:
                return
            if not chain.has_any_mappings:
                self._chain_line.setText(
                    "No ATT&CK techniques were mapped for this case, so there is "
                    "no attack chain. Signals that raised the score but map to "
                    "no technique are listed on the Risk & MITRE tab."
                )
            else:
                self._chain_line.setText(chain_summary_line(chain))

        def _fail(err, target=cid):
            from app.ui.workers import widget_is_alive
            if widget_is_alive(self) and target == self._case_id:
                self._chain_line.setText(f"Attack chain unavailable: {err}")

        worker.succeeded.connect(_done)
        worker.failed.connect(_fail)
        worker.finished.connect(
            lambda w=worker: self._chain_workers.remove(w)
            if w in self._chain_workers else None)
        thread_registry.start(worker)
