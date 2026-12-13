"""Attack-chain sub-view of the "Risk & MITRE" tab (read/aggregation layer).

Renders ``CaseManager.attack_chain`` as a vertical sequence of step-cards --
time, the gap from the previous step, the technique + tactic, a neutral
corroboration badge (a factual "N of 3 sources agree" count, deliberately NOT a
severity colour), and the one-line rationale carried by ``MITRE_Mappings``.
Each card expands to its contributing source rows, reusing the existing
drill-through text dialog.

Framing is enforced here too: the copy only ever states chronological order
("then", "N days later"), never causation.
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from app.core.attack_chain import CHAIN_DISCLAIMER, chain_summary_line
from app.core.corroboration import CORROBORATION_SEARCH_WINDOW as _WINDOW
from app.core.case_manager import CaseManager
from app.ui import theme
from app.ui import thread_registry


def _hline() -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setStyleSheet(f"color: {theme.palette().border};")
    return line


class _CorroborationBadge(QLabel):
    """Filled-dot count -- a neutral, non-severity encoding. Out of three
    (RAM / Disk / Log), or four when the case holds packet-capture evidence
    and Network is a fourth category that can agree."""

    def __init__(self, score: int, label: str, *, from_search: int = 0,
                 out_of: int = 3, parent=None) -> None:
        super().__init__(parent)
        p = theme.palette()
        out_of = max(out_of, score)
        dots = "●" * max(score, 0) + "○" * max(out_of - score, 0)
        shown = max(score, 0)
        extra = f"  (+{from_search} by search)" if from_search else ""
        self.setText(f"{dots}  {shown}/{out_of} sources · {label}{extra}")
        self.setFont(theme.mono_font(theme.TYPE.small))
        self.setStyleSheet(
            f"color: {p.tag_fg}; background: {p.tag_bg}; "
            f"border: 1px solid {p.border}; border-radius: 5px; "
            f"padding: 2px 8px; font-weight: {theme.WEIGHT.semibold};"
        )
        self.setToolTip(
            "Distinct data-source categories (RAM / Disk / Log / Network) that back this "
            "step, counting BOTH the triggering evidence AND any time-proximate "
            "matches found by the corroboration search. A factual count, not a "
            "severity judgement; search matches are circumstantial."
        )


class _StepCard(QFrame):
    def __init__(self, manager: CaseManager, case_id: str, index: int, node, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._node = node
        p = theme.palette()

        self.setObjectName("ChainStepCard")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setStyleSheet(
            f"#ChainStepCard {{ border: 1px solid {p.border_strong}; "
            f"border-radius: 6px; background: {p.bg_raised}; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(4)

        # gap-from-previous chip (chronological only -- never causal wording)
        if node.gap_from_previous:
            gap = QLabel(f"↓  {node.gap_from_previous}")
            gap.setStyleSheet(f"color: {p.text_faint}; font-size: {theme.TYPE.small}pt; font-weight: {theme.WEIGHT.bold};")
            gap.setFont(theme.mono_font(theme.TYPE.small))
            layout.addWidget(gap)

        when = node.timestamp or "no dated source"
        head = QLabel(f"Step {index}  ·  {when}")
        head.setFont(theme.mono_font(theme.TYPE.body))
        head.setStyleSheet(f"color: {p.text_secondary}; font-weight: {theme.WEIGHT.bold};")
        layout.addWidget(head)

        title = QLabel(f"{node.technique_id}  {node.technique_name}")
        title.setWordWrap(True)
        title.setStyleSheet(f"color: {p.text_primary}; font-weight: {theme.WEIGHT.heavy}; font-size: {theme.TYPE.h2}pt;")
        layout.addWidget(title)

        tac = QLabel("  ·  ".join(node.tactics) if node.tactics else "(tactic not recorded)")
        tac.setStyleSheet(f"color: {p.accent}; font-weight: {theme.WEIGHT.semibold};")
        layout.addWidget(tac)

        badge_row = QHBoxLayout()
        has_capture = any(e.evidence_type == "Network"
                          for e in manager.list_evidence(case_id, include_archived=True))
        badge_row.addWidget(_CorroborationBadge(
            node.corroboration, node.corroboration_label,
            from_search=len(node.corroboration_from_search_only),
            out_of=4 if has_capture else 3))
        badge_row.addStretch(1)
        layout.addLayout(badge_row)

        if node.rationale:
            rat = QLabel(node.rationale)
            rat.setWordWrap(True)
            rat.setStyleSheet(f"color: {p.text_primary};")
            layout.addWidget(rat)

        n_corrob = len(node.corroborating_evidence)
        added = node.corroboration_from_search_only
        meta_txt = (f"triggered by {node.trigger}   ·   "
                    f"{len(node.contributing_rows)} triggering source row(s)")
        if n_corrob:
            meta_txt += (f"   ·   +{n_corrob} time-proximate match(es) "
                         f"found by search"
                         + (f" (adds {', '.join(added)})" if added else ""))
        meta = QLabel(meta_txt)
        meta.setStyleSheet(f"color: {p.text_faint}; font-size: {theme.TYPE.small}pt;")
        meta.setFont(theme.mono_font(theme.TYPE.small))
        meta.setWordWrap(True)
        layout.addWidget(meta)

        controls = QHBoxLayout()
        self._toggle = QToolButton()
        self._toggle.setText("Evidence")
        self._toggle.setCheckable(True)
        self._toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self._toggle.setArrowType(Qt.ArrowType.RightArrow)
        self._toggle.toggled.connect(self._on_toggled)
        controls.addWidget(self._toggle)
        if node.mapping_id is not None:
            drill = QToolButton()
            drill.setText("Full detail…")
            drill.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
            drill.clicked.connect(self._open_full_detail)
            controls.addWidget(drill)
        controls.addStretch(1)
        layout.addLayout(controls)

        # -- expandable evidence area: two clearly separated sub-sections ----
        self._evidence_box = QWidget()
        ev_lay = QVBoxLayout(self._evidence_box)
        ev_lay.setContentsMargins(6, 4, 0, 0)
        ev_lay.setSpacing(2)

        trig_hdr = QLabel("Triggering evidence  —  the rows the detection is based on")
        trig_hdr.setStyleSheet(f"color: {p.text_secondary}; font-weight: {theme.WEIGHT.heavy}; font-size: {theme.TYPE.small}pt;")
        ev_lay.addWidget(trig_hdr)
        trig = QLabel(self._trigger_lines())
        trig.setWordWrap(True)
        trig.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        trig.setFont(theme.mono_font(theme.TYPE.small))
        trig.setStyleSheet(f"color: {p.text_secondary};")
        ev_lay.addWidget(trig)

        if node.corroborating_evidence:
            win = int(_WINDOW.total_seconds() // 60)
            corr_hdr = QLabel(f"Additional evidence found nearby  (±{win} minutes)")
            corr_hdr.setStyleSheet(
                f"color: {p.tag_fg}; font-weight: {theme.WEIGHT.heavy}; font-size: {theme.TYPE.small}pt; margin-top: 4px;")
            ev_lay.addWidget(corr_hdr)
            note = QLabel(
                "Found by searching other evidence sources for a matching "
                "artifact within the time window — not part of the original "
                "detection.")
            note.setWordWrap(True)
            note.setStyleSheet(f"color: {p.text_faint}; font-size: {theme.TYPE.micro}pt;")
            ev_lay.addWidget(note)
            corr = QLabel(self._corroborating_lines())
            corr.setWordWrap(True)
            corr.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            corr.setFont(theme.mono_font(theme.TYPE.small))
            corr.setStyleSheet(f"color: {p.tag_fg};")
            ev_lay.addWidget(corr)

        self._evidence_box.setVisible(False)
        layout.addWidget(self._evidence_box)

    def _trigger_lines(self) -> str:
        lines = []
        for st, sid, ts in self._node.contributing_rows[:60]:
            lines.append(f"  {st}  row {sid}   {ts or '(no usable timestamp)'}")
        extra = len(self._node.contributing_rows) - 60
        if extra > 0:
            lines.append(f"  … and {extra} more")
        if not lines:
            lines = ["  (no join-table rows — threshold-cluster window; see rationale)"]
        return "\n".join(lines)

    def _corroborating_lines(self) -> str:
        out = []
        for cm in self._node.corroborating_evidence[:60]:
            out.append(f"  {cm.source_table}  row {cm.source_row_id}   "
                       f"{cm.matched_field} = {cm.matched_value!r}   @ {cm.timestamp or '?'}"
                       f"   (searched for {cm.search_key!r})")
        extra = len(self._node.corroborating_evidence) - 60
        if extra > 0:
            out.append(f"  … and {extra} more")
        return "\n".join(out)

    def _on_toggled(self, expanded: bool) -> None:
        self._toggle.setArrowType(
            Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow
        )
        self._evidence_box.setVisible(expanded)

    def _open_full_detail(self) -> None:
        """Reuse the Risk & MITRE drill-through dialog (lazy import avoids a
        module cycle with risk_panel)."""
        from app.ui.risk_panel import _EvidenceDialog

        n = self._node
        trig_cats = "/".join(sorted(n.categories)) or "none"
        search_cats = "/".join(n.corroboration_from_search_only) or "none"
        body = [
            f"ATT&CK {n.technique_id}: {n.technique_name}",
            f"Tactic(s): {', '.join(n.tactics) or '—'}",
            f"Observed at: {n.timestamp or '(no dated source)'}",
            f"Corroboration: {n.corroboration_label}",
            f"  triggering evidence covers: {trig_cats}",
            f"  corroboration search additionally found: {search_cats}",
            "",
            n.rationale,
            "",
            f"TRIGGERING EVIDENCE — triggered by {n.trigger}:",
        ]
        resolved = []
        m = next((x for x in self._manager.mitre_mappings(self._case_id)
                  if x.mapping_id == n.mapping_id), None)
        if m is not None and m.finding_id:
            resolved = self._manager.finding_source_rows(m.finding_id)
        elif m is not None and m.ioc_id:
            resolved = self._manager.ioc_source_rows(m.ioc_id)
        if resolved:
            import json
            for e in resolved[:20]:
                body.append(f"  {e['source_table']} row {e['source_row_id']}: "
                            + json.dumps(e["row"] or {}, default=str)[:400])
            if len(resolved) > 20:
                body.append(f"  … and {len(resolved) - 20} more")
        else:
            for st, sid, ts in n.contributing_rows[:20]:
                body.append(f"  {st} row {sid}  ({ts or 'no usable timestamp'})")
            if not n.contributing_rows:
                body.append("  (threshold cluster — window is in the rationale above)")

        if n.corroborating_evidence:
            win = int(_WINDOW.total_seconds() // 60)
            body += [
                "",
                f"ADDITIONAL EVIDENCE FOUND NEARBY (±{win} min) — found by "
                f"searching other evidence sources for a matching artifact "
                f"within the time window; NOT part of the original detection:",
            ]
            for cm in n.corroborating_evidence[:30]:
                body.append(
                    f"  {cm.source_table} row {cm.source_row_id}  "
                    f"{cm.matched_field}={cm.matched_value!r}  @ {cm.timestamp or '?'}  "
                    f"(searched for {cm.search_key!r}, seeded by "
                    f"{cm.from_trigger[0]} row {cm.from_trigger[1]})")

        _EvidenceDialog(self._manager, f"Chain step — {n.technique_id}",
                        "\n".join(body), self).exec()


class AttackChainView(QWidget):
    def __init__(self, manager: CaseManager, case_id: Optional[str] = None, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id

        p = theme.palette()
        self._disclaimer = QLabel(CHAIN_DISCLAIMER)
        self._disclaimer.setWordWrap(True)
        self._disclaimer.setStyleSheet(
            f"color: {p.text_primary}; background: {p.warning_bg}; "
            f"border: 1px solid {theme.severity_color('WARNING')}; "
            f"border-radius: 6px; padding: 8px 10px; font-weight: {theme.WEIGHT.semibold};"
        )

        self._summary = QLabel()
        self._summary.setWordWrap(True)
        self._summary.setStyleSheet(f"color: {p.text_secondary};")

        self._body = QWidget()
        self._body_layout = QVBoxLayout(self._body)
        self._body_layout.setContentsMargins(0, 0, 0, 0)
        self._body_layout.setSpacing(theme.SPACING.S)
        self._body_layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self._body)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(theme.SPACING.S)
        outer.addWidget(self._disclaimer)
        outer.addWidget(self._summary)
        outer.addWidget(scroll, stretch=1)

        self._worker = None
        self._reload()

    # -- public API ------------------------------------------------
    def set_case(self, case_id: Optional[str]) -> None:
        self._case_id = case_id
        self._reload()

    # -- rendering -----------------------------------------------
    def _clear_body(self) -> None:
        while self._body_layout.count() > 1:   # keep the trailing stretch
            item = self._body_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

    def _add(self, widget: QWidget) -> None:
        self._body_layout.insertWidget(self._body_layout.count() - 1, widget)

    def _section_label(self, text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setStyleSheet(
            f"color: {theme.palette().text_secondary}; font-weight: {theme.WEIGHT.heavy}; "
            f"margin-top: 6px;"
        )
        return lbl

    def _reload(self) -> None:
        self._clear_body()
        if self._case_id is None:
            self._summary.setText("No case selected.")
            return
        # the chain build now includes the corroboration search -- run it off
        # the UI thread so switching cases never stutters.
        self._summary.setText("Building the chain (searching for corroborating "
                              "evidence)…")
        from app.ui.workers import AttackChainWorker
        worker = AttackChainWorker(self._manager, self._case_id)
        self._worker = worker
        # keep every started worker referenced until it finishes, so a rapid
        # case switch never GCs a running QThread.
        self._live = getattr(self, "_live", [])
        self._live.append(worker)
        target_case = self._case_id
        from app.ui.workers import widget_is_alive

        def _ok(chain, cid=target_case):
            if widget_is_alive(self) and cid == self._case_id:
                self._render(chain)

        def _fail(err, cid=target_case):
            if widget_is_alive(self) and cid == self._case_id:
                self._summary.setText(f"⚠ Could not build the chain: {err}")

        def _done(w=worker):
            if w in self._live:
                self._live.remove(w)

        worker.succeeded.connect(_ok)
        worker.failed.connect(_fail)
        worker.finished.connect(_done)
        thread_registry.start(worker)

    def _render(self, chain) -> None:
        self._worker = None
        self._clear_body()
        p = theme.palette()

        if not chain.has_any_mappings:
            self._summary.setText("")
            msg = QLabel(
                "No MITRE-mapped signals found in this case yet.\n\n"
                "The attack chain is built from ATT&CK techniques that Stage 7 "
                "mapped from deterministic signals. Run (or recompute) the Risk "
                "Score once the case has analysis results, and any mapped "
                "techniques will appear here in chronological order."
            )
            msg.setWordWrap(True)
            msg.setStyleSheet(f"color: {p.text_secondary};")
            self._add(msg)
            self._render_notes(chain)
            return

        # -- Step D: chain summary (shared with the Overview dashboard) ----
        self._summary.setText(chain_summary_line(chain))

        # -- dated chain -----------------------------------------
        for i, node in enumerate(chain.nodes, start=1):
            self._add(_StepCard(self._manager, self._case_id, i, node))

        # -- undated (mapped but no resolvable time) -------------
        if chain.undated_nodes:
            self._add(_hline())
            self._add(self._section_label(
                "Undated steps (mapped, but no contributing row carried a "
                "usable timestamp — cannot be placed in the sequence)"
            ))
            for node in chain.undated_nodes:
                self._add(_StepCard(self._manager, self._case_id, 0, node))

        self._render_notes(chain)

    def _render_notes(self, chain) -> None:
        if not chain.notes:
            return
        p = theme.palette()
        self._add(_hline())
        self._add(self._section_label(
            "Signals that raised the Risk Score but map to no ATT&CK technique "
            "(not part of the chain)"
        ))
        for note in chain.notes:
            row = QLabel(f"•  {note.reason}  (+{note.points})")
            row.setWordWrap(True)
            row.setStyleSheet(f"color: {p.text_secondary};")
            self._add(row)
