"""Headless UI checks for the optional "AI Explanation" sub-tab of Risk & MITRE.

No real Ollama: the environment probe and the generation call are stubbed.
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.ai_explanation import (  # noqa: E402
    AI_EXPLANATION_DISCLAIMER,
    SCOPE_ATTACK_CHAIN,
    SCOPE_CASE_SUMMARY,
)
from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.ai_explanation_panel import AiExplanationPanel  # noqa: E402
from app.ui.risk_panel import RiskPanel  # noqa: E402
from app.ui.workers import AiExplanationWorker  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture()
def built_case(manager, seed_source_rows):
    cid = manager.create_case("ai-ui", "", "inv").case_id
    eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7045, summary=f"Service Control Manager {i}",
             timestamp=f"2026-01-0{i+1}T09:00:00.000000Z")
        for i in range(3)])
    rows = [r["id"] for r in manager.db.query_all(
        "SELECT id FROM Log_Events WHERE evidence_id = ?", (eid,))]
    f = manager._findings.add(Finding(
        case_id=cid, evidence_id=eid, category=FindingCategory.LOG,
        severity=FindingSeverity.INFO, title="Service creation: 3 matching event(s)",
        details={"rule": "service_created", "match_count": 3},
        source_reference="CortexDF/LogAnalyzer"))
    manager._finding_sources.add_many(f.finding_id, "Log_Events", rows)
    manager.compute_risk(cid)
    return manager, cid


_AVAILABLE_ENV = {
    "available": True, "endpoint": "http://localhost:11434",
    "models": ["llama3.2:3b"], "model": "llama3.2:3b", "reason": "",
}
_UNAVAILABLE_ENV = {
    "available": False, "endpoint": "http://localhost:11434", "models": [],
    "model": None,
    "reason": "Ollama not detected at http://localhost:11434 — install it "
              "from https://ollama.com and pull a small model.",
}


def _panel(manager, cid, env):
    p = AiExplanationPanel(manager, cid)
    p._on_env(env)          # deliver the (normally background) probe result
    return p


# --------------------------------------------------------------------------- #
# graceful degradation
# --------------------------------------------------------------------------- #
def test_button_disabled_and_setup_note_shown_when_ollama_absent(qapp, built_case):
    from PySide6.QtWidgets import QLabel

    m, cid = built_case
    p = _panel(m, cid, _UNAVAILABLE_ENV)
    assert not p._gen_btn.isEnabled()
    assert "Ollama not detected" in p._status.text()
    # the persistent "not a Finding / verify against the data" note is always shown
    labels = [w.text() for w in p.findChildren(QLabel)]
    assert any(AI_EXPLANATION_DISCLAIMER in t for t in labels)


def test_rest_of_risk_panel_is_unaffected_when_ollama_absent(qapp, built_case, monkeypatch):
    m, cid = built_case
    monkeypatch.setattr(m, "ai_explanation_environment", lambda: _UNAVAILABLE_ENV)
    panel = RiskPanel(m, cid)
    # the deterministic views still work
    assert panel._score_num.text() == str(m.risk_score(cid).total_score)
    names = [panel._tabs.tabText(i) for i in range(panel._tabs.count())]
    assert "Attack chain" in names and "AI Explanation" in names
    assert panel._tabs.currentIndex() == 0        # deterministic view is default


def test_button_disabled_when_available_but_scope_not_computed(qapp, manager):
    cid = manager.create_case("empty-ai", "", "inv").case_id
    p = _panel(manager, cid, _AVAILABLE_ENV)
    # attack-chain scope needs a Risk Score first
    p._scope.setCurrentIndex(p._scope.findData(SCOPE_ATTACK_CHAIN))
    assert not p._gen_btn.isEnabled()
    assert "Compute the Risk Score" in p._status.text()


# --------------------------------------------------------------------------- #
# generation + display + review
# --------------------------------------------------------------------------- #
def test_generate_renders_labelled_panel_and_review_control(qapp, built_case, monkeypatch):
    m, cid = built_case

    # a persisted row the stubbed generation "produces"
    real = m._ai_insights.add(
        case_id=cid, scope=SCOPE_ATTACK_CHAIN, model_name="llama3.2",
        model_version="llama3.2:3b", input_data_hash="b" * 64,
        generated_text="One step is recorded, in January. It is single-source.")
    monkeypatch.setattr(m, "generate_ai_explanation", lambda *a, **k: real)

    p = _panel(m, cid, _AVAILABLE_ENV)
    p._scope.setCurrentIndex(p._scope.findData(SCOPE_ATTACK_CHAIN))
    assert p._gen_btn.isEnabled()

    w = AiExplanationWorker(m, cid, SCOPE_ATTACK_CHAIN)
    w.run()  # synchronous
    p._on_generated(real)

    assert "One step is recorded" in p._text.toPlainText()
    assert "llama3.2:3b" in p._meta.text()
    assert "SHA-256" in p._meta.text()
    assert p._reviewed.isEnabled() and not p._reviewed.isChecked()
    assert "Not yet reviewed" in p._review_status.text()

    # mark reviewed -> row updated, label reflects it
    p._review_note.setText("cross-checked with the step-cards")
    p._reviewed.setChecked(True)
    stored = m.ai_insight(real.insight_id)
    assert stored.human_reviewed is True
    assert stored.human_reviewer_note == "cross-checked with the step-cards"
    assert "Reviewed" in p._review_status.text()


def test_history_lists_prior_generations_newest_first(qapp, built_case, monkeypatch):
    m, cid = built_case
    monkeypatch.setattr(m, "ai_explanation_environment", lambda: _AVAILABLE_ENV)
    a = m._ai_insights.add(case_id=cid, scope=SCOPE_CASE_SUMMARY, model_name="m",
                           model_version="m:1", input_data_hash="1" * 64,
                           generated_text="older")
    b = m._ai_insights.add(case_id=cid, scope=SCOPE_CASE_SUMMARY, model_name="m",
                           model_version="m:1", input_data_hash="2" * 64,
                           generated_text="newer")
    p = _panel(m, cid, _AVAILABLE_ENV)
    p._scope.setCurrentIndex(p._scope.findData(SCOPE_CASE_SUMMARY))
    assert p._history.count() == 2
    assert p._history.itemData(0) == b.insight_id
    assert "newer" in p._text.toPlainText()
    p._history.setCurrentIndex(1)
    assert "older" in p._text.toPlainText()


def test_worker_surfaces_failure_as_string(qapp, built_case, monkeypatch):
    m, cid = built_case

    def boom(*a, **k):
        raise RuntimeError("Ollama is not reachable on this machine")
    monkeypatch.setattr(m, "generate_ai_explanation", boom)

    errs = []
    w = AiExplanationWorker(m, cid, SCOPE_CASE_SUMMARY)
    w.failed.connect(errs.append)
    w.run()
    assert errs and "not reachable" in errs[0]
