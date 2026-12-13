"""Headless UI checks for the Stage 5 Log Analysis panel."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.ui import theme  # noqa: E402
from app.ui.evidence_detail_dialog import EvidenceDetailDialog  # noqa: E402
from app.ui.finding_card import FindingCard  # noqa: E402
from app.ui.log_analysis_panel import LogAnalysisPanel  # noqa: E402
from app.ui.workers import LogAnalysisWorker  # noqa: E402
from tests.conftest import install_fake_evtx  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def _run(manager, evidence, monkeypatch):
    install_fake_evtx(monkeypatch)
    return manager.run_log_analysis(evidence.evidence_id)


def test_detail_dialog_has_log_tab_only_for_logs(qapp, manager, make_file, log_evidence):
    from app.core.models import AcquisitionInput

    ram = manager.import_evidence(
        log_evidence.case_id, make_file(1024, name="m.raw"), "RAM", AcquisitionInput()
    )

    d = EvidenceDetailDialog(manager, log_evidence.evidence_id)
    tabs = [d._tabs.tabText(i) for i in range(d._tabs.count())]
    assert "Log Analysis" in tabs
    d.close()

    r = EvidenceDetailDialog(manager, ram.evidence_id)
    tabs = [r._tabs.tabText(i) for i in range(r._tabs.count())]
    assert "Log Analysis" not in tabs
    r.close()


def test_panel_populates_after_analysis(qapp, manager, log_evidence, monkeypatch):
    _run(manager, log_evidence, monkeypatch)
    panel = LogAnalysisPanel(manager, log_evidence.evidence_id)

    assert panel._events.table.rowCount() == 16
    assert panel._runs.table.rowCount() == 3
    assert "Re-run" in panel._run_btn.text()

    cards = panel.findChildren(FindingCard)
    assert cards and any(c._finding.category == "LOG" for c in cards)
    # rule-match findings sort before plain summary findings
    first_finding = cards[0]._finding
    assert first_finding.severity in ("WARNING", "CRITICAL") or "rule" not in first_finding.details


def test_source_filter_narrows_events(qapp, manager, log_evidence, monkeypatch):
    _run(manager, log_evidence, monkeypatch)
    panel = LogAnalysisPanel(manager, log_evidence.evidence_id)

    combo = panel._events.filter._combos["source"]
    combo.setCurrentIndex(combo.findData("NETWORK"))
    assert panel._events.table.rowCount() == 3


def test_run_button_disabled_when_locked(qapp, manager, log_evidence):
    from app.core import analysis_lock

    with analysis_lock.analysis_guard(log_evidence.evidence_id, label="busy"):
        panel = LogAnalysisPanel(manager, log_evidence.evidence_id)
        assert panel._run_btn.isEnabled() is False


def test_worker_runs_synchronously(qapp, manager, log_evidence, monkeypatch):
    install_fake_evtx(monkeypatch)
    captured = {}
    worker = LogAnalysisWorker(manager, log_evidence.evidence_id)
    worker.succeeded.connect(lambda s: captured.setdefault("s", s))
    worker.failed.connect(lambda e: captured.setdefault("err", e))
    worker.progress.connect(lambda *a: captured.setdefault("progressed", True))
    worker.run()

    assert "err" not in captured
    assert captured["s"].any_succeeded
    assert captured.get("progressed") is True
