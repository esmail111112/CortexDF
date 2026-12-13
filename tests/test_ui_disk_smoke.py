"""Headless UI checks for the Stage 4 Disk Analysis panel."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.disk_analyzer import DiskAnalyzer  # noqa: E402
from app.core.models import AcquisitionInput  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.disk_analysis_panel import DiskAnalysisPanel  # noqa: E402
from app.ui.evidence_detail_dialog import EvidenceDetailDialog  # noqa: E402
from app.ui.finding_card import FindingCard  # noqa: E402
from app.ui.workers import DiskAnalysisWorker  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def _run(manager, evidence, loose_artifacts):
    manager._disk_analyzer = DiskAnalyzer(
        manager.db, manager.data_root, actor="tester",
        artifacts_factory=loose_artifacts,
    )
    return manager.run_disk_analysis(evidence.evidence_id)


def test_detail_dialog_has_disk_tab_only_for_disk(qapp, manager, make_file, disk_evidence):
    ram = manager.import_evidence(
        manager.get_case(disk_evidence.case_id).case_id if False else disk_evidence.case_id,
        make_file(1024, name="m.raw"), "RAM", AcquisitionInput(),
    )

    d = EvidenceDetailDialog(manager, disk_evidence.evidence_id)
    tabs = [d._tabs.tabText(i) for i in range(d._tabs.count())]
    assert "Disk Analysis" in tabs and "RAM Analysis" not in tabs
    d.close()

    r = EvidenceDetailDialog(manager, ram.evidence_id)
    tabs = [r._tabs.tabText(i) for i in range(r._tabs.count())]
    assert "RAM Analysis" in tabs and "Disk Analysis" not in tabs
    r.close()


def test_panel_populates_after_analysis(qapp, manager, disk_evidence, loose_artifacts):
    _run(manager, disk_evidence, loose_artifacts)
    panel = DiskAnalysisPanel(manager, disk_evidence.evidence_id)

    assert panel._mft.table.rowCount() == 10
    assert panel._prefetch.table.rowCount() == 2
    assert panel._runs.table.rowCount() == 3
    assert "Re-run" in panel._run_btn.text()

    cards = panel.findChildren(FindingCard)
    assert cards and any(c._finding.category == "DISK" for c in cards)


def test_mft_deleted_filter(qapp, manager, disk_evidence, loose_artifacts):
    _run(manager, disk_evidence, loose_artifacts)
    panel = DiskAnalysisPanel(manager, disk_evidence.evidence_id)

    combo = panel._mft.filter._combos["deleted"]
    combo.setCurrentIndex(combo.findData("1"))
    assert panel._mft.table.rowCount() == 1  # only deleted.dll


def test_run_button_disabled_when_locked(qapp, manager, disk_evidence):
    from app.core import analysis_lock

    with analysis_lock.analysis_guard(disk_evidence.evidence_id, label="busy"):
        panel = DiskAnalysisPanel(manager, disk_evidence.evidence_id)
        assert panel._run_btn.isEnabled() is False


def test_worker_runs_synchronously(qapp, manager, disk_evidence, loose_artifacts):
    manager._disk_analyzer = DiskAnalyzer(
        manager.db, manager.data_root, actor="tester", artifacts_factory=loose_artifacts,
    )
    captured = {}
    worker = DiskAnalysisWorker(manager, disk_evidence.evidence_id)
    worker.succeeded.connect(lambda s: captured.setdefault("s", s))
    worker.failed.connect(lambda e: captured.setdefault("err", e))
    worker.progress.connect(lambda *a: captured.setdefault("progressed", True))
    worker.run()

    assert "err" not in captured
    assert captured["s"].any_succeeded
    assert captured.get("progressed") is True
