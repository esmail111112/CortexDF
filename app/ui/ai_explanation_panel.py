"""AI Case Explanation -- an OPTIONAL sub-tab of "Risk & MITRE".

Narrates the already-computed Attack Chain / Risk Score / MITRE data into prose
with a local Ollama model. It sits *alongside* the deterministic views, never
replacing them. If Ollama is not detected the tab still loads, the button is
disabled, and a one-line setup note explains why -- everything else works
exactly as before.

The generated text is shown in a bordered, clearly-labelled panel: an
"AI-Generated Explanation" header, the model + version + timestamp right below
it, a persistent "not a Finding, verify against the data" note, and a
"Mark as reviewed" control that records who/when.
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.ai_explanation import (
    AI_EXPLANATION_DISCLAIMER,
    SCOPE_ATTACK_CHAIN,
    SCOPE_CASE_SUMMARY,
)
from app.core.case_manager import CaseManager
from app.ui import theme
from app.ui import thread_registry
from app.ui.analysis_run import run_job
from app.ui.workers import AiExplanationWorker

_SCOPE_LABELS = [
    ("Case summary", SCOPE_CASE_SUMMARY),
    ("Attack chain narrative", SCOPE_ATTACK_CHAIN),
]


class _EnvProbe(QThread):
    """One-shot: ask CaseManager whether a local Ollama is usable."""
    done = Signal(object)  # dict from CaseManager.ai_explanation_environment

    def __init__(self, manager: CaseManager, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager

    def run(self) -> None:
        try:
            self.done.emit(self._manager.ai_explanation_environment())
        except Exception as exc:  # never let the probe crash the UI
            self.done.emit({"available": False, "endpoint": "?", "models": [],
                            "model": None, "reason": f"probe failed: {exc}"})


class AiExplanationPanel(QWidget):
    def __init__(self, manager: CaseManager, case_id: Optional[str] = None,
                 parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._env: Optional[dict] = None
        self._current = None          # the AiInsight being displayed
        self._worker = None
        self._probe: Optional[_EnvProbe] = None

        p = theme.palette()

        # -- controls row ------------------------------------------------
        self._scope = QComboBox()
        for label, value in _SCOPE_LABELS:
            self._scope.addItem(label, value)
        self._scope.currentIndexChanged.connect(self._on_scope_changed)

        self._gen_btn = QPushButton("Generate AI Explanation")
        self._gen_btn.clicked.connect(self._generate)
        self._gen_btn.setEnabled(False)

        self._history = QComboBox()
        self._history.setMinimumWidth(240)
        self._history.currentIndexChanged.connect(self._on_history_changed)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Narrate:"))
        controls.addWidget(self._scope)
        controls.addWidget(self._gen_btn)
        controls.addStretch(1)
        controls.addWidget(QLabel("Previous:"))
        controls.addWidget(self._history)

        # -- status / setup-note line ---------------------------------
        self._status = QLabel("Checking for a local Ollama model…")
        self._status.setWordWrap(True)
        self._status.setStyleSheet(f"color: {p.text_secondary};")

        # -- the bordered AI panel -----------------------------------
        self._card = QFrame()
        self._card.setObjectName("AiCard")
        self._card.setStyleSheet(
            f"#AiCard {{ border: 1px solid {p.border_strong}; border-radius: 8px; "
            f"background: {p.bg_raised}; }}"
        )
        card_lay = QVBoxLayout(self._card)
        card_lay.setContentsMargins(14, 12, 14, 12)
        card_lay.setSpacing(6)

        header = QLabel("AI-Generated Explanation")
        header.setStyleSheet(
            f"color: {p.text_primary}; font-weight: {theme.WEIGHT.heavy}; font-size: {theme.TYPE.h2}pt;")
        card_lay.addWidget(header)

        self._meta = QLabel("")
        self._meta.setFont(theme.mono_font(theme.TYPE.small))
        self._meta.setStyleSheet(f"color: {p.text_faint};")
        self._meta.setWordWrap(True)
        card_lay.addWidget(self._meta)

        self._text = QTextEdit()
        self._text.setReadOnly(True)
        self._text.setMinimumHeight(200)
        self._text.setPlaceholderText(
            "No AI explanation generated yet for this case / scope.")
        card_lay.addWidget(self._text, stretch=1)

        note = QLabel(AI_EXPLANATION_DISCLAIMER)
        note.setWordWrap(True)
        note.setStyleSheet(
            f"color: {p.text_primary}; background: {p.warning_bg}; "
            f"border: 1px solid {theme.severity_color('WARNING')}; "
            f"border-radius: 6px; padding: 7px 9px; font-weight: {theme.WEIGHT.semibold};"
        )
        card_lay.addWidget(note)

        # -- review row ---------------------------------------------
        self._reviewed = QCheckBox("Mark as reviewed")
        self._reviewed.setEnabled(False)
        self._reviewed.toggled.connect(self._on_review_toggled)
        self._review_note = QLineEdit()
        self._review_note.setPlaceholderText("Optional reviewer note")
        self._review_note.setEnabled(False)
        self._review_status = QLabel("")
        self._review_status.setStyleSheet(f"color: {p.text_faint}; font-size: {theme.TYPE.small}pt;")
        self._review_status.setWordWrap(True)

        review_row = QHBoxLayout()
        review_row.addWidget(self._reviewed)
        review_row.addWidget(self._review_note, stretch=1)
        card_lay.addLayout(review_row)
        card_lay.addWidget(self._review_status)

        outer = QVBoxLayout(self)
        outer.setSpacing(theme.SPACING.S)
        outer.addLayout(controls)
        outer.addWidget(self._status)
        outer.addWidget(self._card, stretch=1)

        self._reload()

    # -- public API ----------------------------------------------
    def set_case(self, case_id: Optional[str]) -> None:
        self._case_id = case_id
        self._reload()

    # -- environment probe (lazy: only when this tab is actually shown) ----
    def showEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        if self._env is None and self._probe is None:
            self._start_probe()

    def _start_probe(self) -> None:
        self._probe = _EnvProbe(self._manager)
        self._probe.done.connect(self._on_env)
        self._probe.finished.connect(self._probe_finished)
        thread_registry.start(self._probe)

    def _probe_finished(self) -> None:
        self._probe = None

    def _on_env(self, env: dict) -> None:
        self._env = env
        self._reload()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        if self._probe is not None:
            self._probe.wait(3000)
        super().closeEvent(event)

    # -- state -------------------------------------------------
    def _scope_value(self) -> str:
        return self._scope.currentData()

    def _reload(self) -> None:
        cid = self._case_id
        env = self._env

        if cid is None:
            self._status.setText("No case selected.")
            self._gen_btn.setEnabled(False)
            self._populate_history([])
            self._show_insight(None)
            return

        if env is None:
            self._status.setText("Checking for a local Ollama model…")
            self._gen_btn.setEnabled(False)
        elif not env.get("available"):
            reason = env.get("reason", "") or "the local model is not available."
            self._status.setText("AI explanation unavailable — " + reason)
            self._gen_btn.setEnabled(False)
        else:
            ready = self._manager.ai_explanation_scopes_ready(cid)
            scope = self._scope_value()
            if not ready.get(scope, False):
                need = ("Compute the Risk Score first."
                        if scope == SCOPE_ATTACK_CHAIN
                        else "This case has no computed data to summarise yet.")
                self._status.setText(
                    f"Local model ready ({env['model']} @ {env['endpoint']}). {need}")
                self._gen_btn.setEnabled(False)
            else:
                self._status.setText(
                    f"Local model ready: {env['model']}  ·  {env['endpoint']}  ·  "
                    f"generation is local and can take ~20–90s depending on this "
                    f"machine.")
                self._gen_btn.setEnabled(not self._is_busy())

        self._populate_history(
            self._manager.list_ai_insights(cid, scope=self._scope_value()))

    def _is_busy(self) -> bool:
        return self._worker is not None

    def _populate_history(self, insights: list) -> None:
        self._history.blockSignals(True)
        self._history.clear()
        self._history_items = list(insights)
        if not insights:
            self._history.addItem("— none —", None)
            self._history.setEnabled(False)
            self._history.blockSignals(False)
            self._show_insight(None)
            return
        self._history.setEnabled(True)
        for ins in insights:
            tick = " ✓ reviewed" if ins.human_reviewed else ""
            self._history.addItem(
                f"#{ins.insight_id}  {ins.generated_at[:19]}  ({ins.model_version}){tick}",
                ins.insight_id)
        self._history.blockSignals(False)
        self._history.setCurrentIndex(0)
        self._show_insight(insights[0])

    def _on_history_changed(self, _idx: int) -> None:
        iid = self._history.currentData()
        ins = next((x for x in getattr(self, "_history_items", []) if x.insight_id == iid), None)
        self._show_insight(ins)

    def _on_scope_changed(self, _idx: int) -> None:
        self._reload()

    # -- render one insight --------------------------------------
    def _show_insight(self, insight) -> None:
        self._current = insight
        if insight is None:
            self._meta.setText("")
            self._text.setPlainText("")
            self._reviewed.blockSignals(True)
            self._reviewed.setChecked(False)
            self._reviewed.blockSignals(False)
            self._reviewed.setEnabled(False)
            self._review_note.setEnabled(False)
            self._review_note.clear()
            self._review_status.setText("")
            return

        self._meta.setText(
            f"model: {insight.model_version}   ·   generated: {insight.generated_at}"
            f"   ·   input-data SHA-256: {insight.input_data_hash[:16]}…"
        )
        self._text.setPlainText(insight.generated_text)

        self._reviewed.blockSignals(True)
        self._reviewed.setChecked(bool(insight.human_reviewed))
        self._reviewed.blockSignals(False)
        # once reviewed it stays reviewed (append-only spirit); allow marking,
        # not un-marking.
        self._reviewed.setEnabled(not insight.human_reviewed)
        self._review_note.setEnabled(not insight.human_reviewed)
        if insight.human_reviewed:
            self._review_note.setText(insight.human_reviewer_note or "")
            self._review_status.setText(
                f"Reviewed {insight.human_reviewed_at}"
                + (f" — “{insight.human_reviewer_note}”" if insight.human_reviewer_note else ""))
        else:
            self._review_note.clear()
            self._review_status.setText(
                "Not yet reviewed by a human. An AI narrative should be checked "
                "against the deterministic views before it is relied on.")

    # -- generate ----------------------------------------------
    def _generate(self) -> None:
        if self._case_id is None or self._env is None or not self._env.get("available"):
            return
        self._gen_btn.setEnabled(False)
        scope = self._scope_value()
        self._worker = run_job(
            self, AiExplanationWorker(self._manager, self._case_id, scope,
                                      model=self._env.get("model")),
            title="Generating AI explanation",
            preparing_text=("Contacting the local model… first token can take a "
                            "few seconds."),
            on_cleanup=self._after_generate,
            on_success=self._on_generated,
            completion_title="AI explanation generated",
            completion_message=lambda ins: (
                f"{len(ins.generated_text.split()):,} words from {ins.model_version}. "
                "Review it against the deterministic views before relying on it."),
            error_title="AI explanation could not be generated",
            cancellable=True,
        )

    def _after_generate(self) -> None:
        self._worker = None
        self._reload()

    def _on_generated(self, insight) -> None:
        # refresh history and select the new row
        self._populate_history(
            self._manager.list_ai_insights(self._case_id, scope=self._scope_value()))

    # -- review ----------------------------------------------
    def _on_review_toggled(self, checked: bool) -> None:
        if not checked or self._current is None or self._current.human_reviewed:
            return
        note = (self._review_note.text() or "").strip() or None
        updated = self._manager.mark_ai_insight_reviewed(
            self._current.insight_id, note=note)
        self._show_insight(updated)
        # keep the history label's ✓ in sync
        self._populate_history(
            self._manager.list_ai_insights(self._case_id, scope=self._scope_value()))
