"""Headless UI checks for the Stage 3 RAM Analysis panel."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.ram_analyzer import RamAnalyzer  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.evidence_detail_dialog import EvidenceDetailDialog  # noqa: E402
from app.ui.finding_card import FindingCard  # noqa: E402
from app.ui.ram_analysis_panel import RamAnalysisPanel  # noqa: E402
from app.ui.workers import RamAnalysisWorker  # noqa: E402
from tests.conftest import FakeVolatilityRunner  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def _run_fake_analysis(manager, evidence):
    manager._ram_analyzer = RamAnalyzer(
        manager.db, manager.data_root, actor="tester", runner=FakeVolatilityRunner()
    )
    return manager.run_ram_analysis(evidence.evidence_id)


def test_detail_dialog_has_ram_tab_only_for_ram(qapp, manager, make_file):
    from app.core.models import AcquisitionInput

    case = manager.create_case("RAM UI", "", "inv")
    ram = manager.import_evidence(
        case.case_id, make_file(2048, name="m.raw"), "RAM", AcquisitionInput()
    )
    disk = manager.import_evidence(
        case.case_id, make_file(2048, name="d.img"), "Disk", AcquisitionInput()
    )

    ram_dialog = EvidenceDetailDialog(manager, ram.evidence_id)
    tabs = [ram_dialog._tabs.tabText(i) for i in range(ram_dialog._tabs.count())]
    assert "RAM Analysis" in tabs
    ram_dialog.close()

    disk_dialog = EvidenceDetailDialog(manager, disk.evidence_id)
    tabs = [disk_dialog._tabs.tabText(i) for i in range(disk_dialog._tabs.count())]
    assert "RAM Analysis" not in tabs
    disk_dialog.close()


def test_ram_panel_populates_tables_and_findings_after_analysis(qapp, manager, ram_evidence):
    _run_fake_analysis(manager, ram_evidence)

    panel = RamAnalysisPanel(manager, ram_evidence.evidence_id)

    assert panel._processes.table.rowCount() == 27      # pslist 12 + psscan 15
    assert panel._network.table.rowCount() == 20
    assert panel._dlls.table.rowCount() == 30
    assert panel._cmdlines.table.rowCount() == 12
    assert panel._runs.table.rowCount() == 7            # one row per plugin (incl. windows.info)

    cards = panel.findChildren(FindingCard)
    assert cards, "expected RAM finding cards"
    assert any(c._finding.category == "RAM" for c in cards)

    # re-run button reflects that results exist
    assert "Re-run" in panel._run_btn.text()


def test_ram_panel_process_source_filter(qapp, manager, ram_evidence):
    _run_fake_analysis(manager, ram_evidence)
    panel = RamAnalysisPanel(manager, ram_evidence.evidence_id)

    panel._processes.filter._combos["source"].setCurrentIndex(
        panel._processes.filter._combos["source"].findData("windows.psscan")
    )
    assert panel._processes.table.rowCount() == 15      # psscan fixture rows only


def test_ram_panel_run_button_disabled_when_locked(qapp, manager, ram_evidence):
    from app.core import analysis_lock

    with analysis_lock.analysis_guard(ram_evidence.evidence_id, label="busy"):
        panel = RamAnalysisPanel(manager, ram_evidence.evidence_id)
        assert panel._run_btn.isEnabled() is False


def test_ram_analysis_worker_runs_synchronously(qapp, manager, ram_evidence):
    manager._ram_analyzer = RamAnalyzer(
        manager.db, manager.data_root, actor="tester", runner=FakeVolatilityRunner()
    )
    captured = {}
    worker = RamAnalysisWorker(manager, ram_evidence.evidence_id)
    worker.succeeded.connect(lambda s: captured.setdefault("summary", s))
    worker.failed.connect(lambda e: captured.setdefault("err", e))
    worker.progress.connect(lambda *a: captured.setdefault("progressed", True))
    worker.run()

    assert "err" not in captured
    assert captured["summary"].any_succeeded
    assert captured.get("progressed") is True
