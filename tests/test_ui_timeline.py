"""Headless UI checks for the Stage 6 case-level Timeline + IOC panels."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.ui import theme  # noqa: E402
from app.ui.finding_card import FindingCard  # noqa: E402
from app.ui.ioc_panel import IocPanel, IocSourcesDialog  # noqa: E402
from app.ui.timeline_panel import TimelinePanel  # noqa: E402
from app.ui.workers import CorrelationWorker  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture()
def built_case(manager, seed_source_rows):
    case = manager.create_case("UI timeline", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "RAM",
        processes=[dict(id=None, pid=1, ppid=0, process_name="evil.exe",
                        source_plugin="windows.pslist",
                        create_time="2026-08-24T10:00:00.000000Z")],
        network=[dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
                      remote_addr="203.0.113.9", remote_port=443, state="ESTABLISHED",
                      source_plugin="windows.netstat",
                      created_time="2026-08-24T10:01:00.000000Z")])
    seed_source_rows(cid, "Logs",
        log_events=[dict(id=None, source="NETWORK", channel_or_log="pfirewall",
                         summary="ALLOW 1.1.1.1 -> 203.0.113.9:443",
                         details={"dst_ip": "203.0.113.9"},
                         timestamp="2026-08-24T10:01:05.000000Z")])
    seed_source_rows(cid, "Disk", mft=[
        dict(id=None, entry_number=5, file_name="m.exe", full_path=r"C:\m.exe",
             si_created="2026-08-24T09:00:00.000000Z",
             si_modified="2026-08-24T09:30:00.000000Z")])
    manager.build_correlation(cid)
    return manager, cid


def test_timeline_panel_before_build(qapp, manager):
    case = manager.create_case("empty", "", "inv")
    panel = TimelinePanel(manager, case.case_id)
    assert "Build timeline" in panel._build_btn.text()
    assert panel._table.table.rowCount() == 0


def test_timeline_panel_populates_and_paginates(qapp, built_case):
    m, cid = built_case
    panel = TimelinePanel(m, cid)
    assert "Rebuild" in panel._build_btn.text()
    total = m.timeline_count(cid)
    assert total >= 3
    # the panel opens on the "key events" view; switch to All events for the
    # whole-timeline assertions (see test_timeline_key_events_default_view)
    combo = panel._table.filter._combos["view"]
    combo.setCurrentIndex(combo.findData("unified"))
    assert 0 < panel._table.table.rowCount() <= panel._table._page_size
    assert panel._table._total == total

    # findings section shows the cross-source correlation (203.0.113.9)
    cards = panel._findings_section.findChildren(FindingCard)
    assert any("203.0.113.9" in c._finding.title for c in cards)


def test_timeline_event_type_filter(qapp, built_case):
    m, cid = built_case
    panel = TimelinePanel(m, cid)
    view = panel._table.filter._combos["view"]
    view.setCurrentIndex(view.findData("unified"))
    combo = panel._table.filter._combos["event_type"]
    combo.setCurrentIndex(combo.findData("NETWORK_CONNECTION"))
    assert panel._table._total == 1
    assert panel._table.table.item(0, 1).text() == "NETWORK_CONNECTION"


def test_timeline_mft_view_is_on_demand(qapp, built_case):
    m, cid = built_case
    panel = TimelinePanel(m, cid)
    # unified timeline does NOT contain MFT rows
    assert "Disk_MFT_Entries" not in m.timeline_filter_values(cid, "source_table")
    combo = panel._table.filter._combos["view"]
    combo.setCurrentIndex(combo.findData("mft"))
    # 1 entry x 2 populated MACB timestamps
    assert panel._table._total == 2
    assert all(panel._table.table.item(r, 2).text() == "Disk_MFT_Entries"
               for r in range(panel._table.table.rowCount()))


def test_timeline_mft_view_with_no_disk_evidence_does_not_crash(qapp, manager, seed_source_rows):
    """Regression: opening the MFT view for a case with NO Disk evidence used
    to raise sqlite3.OperationalError ('no such column: event_type' / 'ts') --
    the empty-evidence fallback query lacked the aliases the outer WHERE /
    ORDER BY referenced. Drives the real widgets end-to-end (view switch +
    event_type combo + text filter), not a mocked pager."""
    case = manager.create_case("no-disk-evidence", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "RAM", processes=[
        dict(id=None, pid=1, ppid=0, process_name="evil.exe",
             source_plugin="windows.pslist",
             create_time="2026-08-24T10:00:00.000000Z")])
    manager.build_correlation(cid)

    panel = TimelinePanel(m := manager, cid)
    combo = panel._table.filter._combos["view"]
    combo.setCurrentIndex(combo.findData("mft"))          # -> no crash, no rows
    assert panel._table._total == 0
    assert panel._table.table.rowCount() == 0

    # applying filters on top of the empty MFT view must not crash either --
    # this exact combination (event_type filter + text) triggered both
    # "no such column" errors in the original report.
    type_combo = panel._table.filter._combos["event_type"]
    type_combo.setCurrentIndex(type_combo.findData("FILE_CREATED"))
    panel._table.filter._search.setText("evil")
    assert panel._table._total == 0
    assert panel._table.table.rowCount() == 0


def test_timeline_mft_view_filter_and_event_type_end_to_end(qapp, built_case):
    """Same combination as above, but WITH real Disk_MFT_Entries rows, driven
    through the real pager/filter widgets (not TimelineRepository directly) --
    confirms the fix filters correctly, not just that it avoids crashing."""
    m, cid = built_case
    panel = TimelinePanel(m, cid)
    combo = panel._table.filter._combos["view"]
    combo.setCurrentIndex(combo.findData("mft"))
    assert panel._table._total == 2      # created + modified for m.exe

    type_combo = panel._table.filter._combos["event_type"]
    type_combo.setCurrentIndex(type_combo.findData("FILE_CREATED"))
    assert panel._table._total == 1
    assert panel._table.table.item(0, 1).text() == "FILE_CREATED"

    panel._table.filter._search.setText("m.exe")
    assert panel._table._total == 1

    panel._table.filter._search.setText("nonexistent-file")
    assert panel._table._total == 0
    assert panel._table.table.rowCount() == 0


def test_ioc_panel_lists_and_drills_through(qapp, built_case):
    m, cid = built_case
    panel = IocPanel(m, cid)
    # the default view demotes ubiquitous system artifacts (ntdll.dll & co)
    assert panel._table.table.rowCount() == len(m.list_iocs(cid, include_common=False))

    # filter to IP addresses
    combo = panel._table.filter._combos["ioc_type"]
    combo.setCurrentIndex(combo.findData("IP_ADDRESS"))
    ip_rows = panel._table.table.rowCount()
    assert ip_rows == len(m.list_iocs(cid, ioc_type="IP_ADDRESS"))

    # select the corroborated IP and open the sources dialog
    for r in range(ip_rows):
        value_col = panel._table.col_offset + 1   # after the "Demoted" tag column
        if panel._table.table.item(r, value_col).text() == "203.0.113.9":
            panel._table.table.selectRow(r)
            break
    ioc = panel._selected_ioc()
    assert ioc is not None and ioc.source_count == 2
    dlg = IocSourcesDialog(ioc, m.ioc_source_rows(ioc.ioc_id))
    from PySide6.QtWidgets import QPlainTextEdit
    body = dlg.findChild(QPlainTextEdit).toPlainText()
    assert "RAM_Network_Connections" in body and "Log_Events" in body
    dlg.close()


def test_correlation_worker_runs_synchronously(qapp, manager, seed_source_rows):
    case = manager.create_case("worker", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "RAM", network=[
        dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
             remote_addr="9.9.9.9", remote_port=53, state="ESTABLISHED",
             source_plugin="windows.netstat", created_time="2026-08-24T10:00:00.000000Z")])
    captured = {}
    w = CorrelationWorker(manager, cid)
    w.succeeded.connect(lambda s: captured.setdefault("s", s))
    w.failed.connect(lambda e: captured.setdefault("err", e))
    w.progress.connect(lambda *a: captured.setdefault("progressed", True))
    w.run()
    assert "err" not in captured
    assert captured["s"].timeline_event_count == 1
    assert captured.get("progressed") is True
