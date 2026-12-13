"""Headless UI checks for the Stage 8 case-level "Report" panel."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.report_panel import ReportPanel  # noqa: E402
from app.ui.workers import ReportWorker  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture()
def prepped_case(manager, seed_source_rows):
    case = manager.create_case("UI report", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "RAM", network=[
        dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
             remote_addr="8.8.8.8", remote_port=53, state="ESTABLISHED",
             source_plugin="windows.netstat", created_time="2026-08-24T10:00:00.000000Z")])
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
        title="service_created: 1 matching event(s)",
        details={"rule": "service_created", "match_count": 1},
        source_reference="CortexDF/LogAnalyzer"))
    manager.build_correlation(cid)
    manager.compute_risk(cid)
    return manager, cid


def test_panel_offers_html_and_pdf_side_by_side(qapp, manager):
    case = manager.create_case("x", "", "i")
    panel = ReportPanel(manager, case.case_id)
    assert panel._gen_btn.text() == "Generate HTML Report"
    assert panel._pdf_btn.text() == "Export as PDF"
    assert panel._gen_btn.isEnabled() and panel._pdf_btn.isEnabled()
    assert not hasattr(panel, "_pdf_note")          # no "PDF unavailable" text any more
    assert panel._table.table.rowCount() == 0
    none = ReportPanel(manager, None)
    assert not none._pdf_btn.isEnabled()


def test_generate_adds_a_version_row(qapp, prepped_case):
    m, cid = prepped_case
    panel = ReportPanel(m, cid)
    assert panel._table.table.rowCount() == 0

    worker = ReportWorker(m, cid, "HTML")
    worker.run()  # synchronous
    panel._reload()

    assert panel._table.table.rowCount() == 1
    assert panel._table.table.item(0, 0).text() == "v1"
    assert panel._table.table.item(0, 2).text() == "HTML"
    assert panel._table.table.item(0, 3).text() == "current"

    m.generate_report(cid)
    panel._reload()
    assert panel._table.table.rowCount() == 2  # never overwrites


def test_staleness_banner(qapp, prepped_case):
    m, cid = prepped_case
    panel = ReportPanel(m, cid)
    assert panel._stale_lbl.isHidden()

    m.db.execute(
        "UPDATE Analysis_Runs SET finished_at='2099-01-01T00:00:00.000000Z' "
        "WHERE run_id=(SELECT MIN(run_id) FROM Analysis_Runs)"
    )
    panel._reload()
    assert not panel._stale_lbl.isHidden()
    assert "stale" in panel._stale_lbl.text().lower()


def test_selected_report_resolves(qapp, prepped_case):
    m, cid = prepped_case
    row = m.generate_report(cid)
    panel = ReportPanel(m, cid)
    panel._table.table.selectRow(0)
    got = panel._selected_report()
    assert got is not None and got.report_id == row.report_id
    assert Path(got.file_path).exists()


def test_report_worker_runs_synchronously(qapp, prepped_case):
    m, cid = prepped_case
    captured = {}
    w = ReportWorker(m, cid, "PDF")
    w.succeeded.connect(lambda r: captured.setdefault("r", r))
    w.failed.connect(lambda e: captured.setdefault("err", e))
    w.progress.connect(lambda *a: captured.setdefault("progressed", True))
    w.run()
    assert "err" not in captured
    assert captured["r"].format == "PDF"
    assert captured["r"].file_path.endswith(".pdf")
    assert captured.get("progressed") is True
