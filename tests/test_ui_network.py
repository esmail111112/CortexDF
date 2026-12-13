"""Headless UI checks for the Network Analysis panel and the places the
fourth evidence type appears (import dialog, evidence list filter, detail
dialog tab, Timeline's on-demand connections view). Filters are driven through
the REAL widget chain -- the combo box / filter text -> pager -> CaseManager ->
SQL -- not a mocked pager (the lesson of the earlier MFT-view crash)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication, QHeaderView  # noqa: E402

from app.core.models import EVIDENCE_TYPES, AcquisitionInput  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.evidence_detail_dialog import EvidenceDetailDialog  # noqa: E402
from app.ui.import_evidence_dialog import ImportEvidenceDialog  # noqa: E402
from app.ui.network_analysis_panel import NetworkAnalysisPanel  # noqa: E402
from app.ui.timeline_panel import TimelinePanel  # noqa: E402
from app.ui.workers import NetworkAnalysisWorker  # noqa: E402
from tests._synth_pcap import T0, beacon_records, port_scan_records, write_pcap  # noqa: E402

NET = Path(__file__).parent / "fixtures" / "network"


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture()
def net_ev(manager):
    case = manager.create_case("net ui", "", "inv")
    return manager.import_evidence(case.case_id, NET / "http.cap", "Network",
                                   AcquisitionInput())


def _choose(table, key, value):
    combo = table.filter._combos[key]
    combo.setCurrentIndex(combo.findData(value))
    QApplication.processEvents()


def test_fourth_evidence_type_is_offered_everywhere(qapp, manager, net_ev):
    assert EVIDENCE_TYPES == ("RAM", "Disk", "Logs", "Network")
    dlg = ImportEvidenceDialog()
    assert [dlg._type.itemText(i) for i in range(dlg._type.count())] == list(EVIDENCE_TYPES)
    dlg.close()
    d = EvidenceDetailDialog(manager, net_ev.evidence_id)
    assert [d._tabs.tabText(i) for i in range(d._tabs.count())] == ["Overview", "Network Analysis"]
    d.close()


def test_worker_runs_and_panel_populates(qapp, manager, net_ev):
    got = []
    w = NetworkAnalysisWorker(manager, net_ev.evidence_id)
    w.succeeded.connect(got.append)
    progress = []
    w.progress.connect(lambda d, t, m: progress.append((d, t)))
    w.run()                                           # synchronous, as elsewhere
    assert got and got[0].failed == []
    assert all(0 <= d <= t == 1000 for d, t in progress)   # thousandths: never overflows
    panel = NetworkAnalysisPanel(manager, net_ev.evidence_id)
    assert "Re-run" in panel._run_btn.text()
    assert panel._connections.table.rowCount() == 3
    assert panel._dns.table.rowCount() == 1
    assert panel._http.table.rowCount() == 2
    assert panel._files.table.rowCount() == 2
    assert panel._runs.table.rowCount() == 6
    assert "43 packets" in panel._info_strip.text()
    assert not panel._info_strip.isHidden()
    assert panel._open_files_btn.isEnabled()
    # every header drag-resizable, like every other results table
    for t in (panel._connections, panel._dns, panel._http, panel._tls, panel._files):
        h = t.table.horizontalHeader()
        assert h.sectionResizeMode(0) == QHeaderView.ResizeMode.Interactive
    panel.close()


def test_filters_drive_the_real_query_chain(qapp, manager, net_ev):
    manager.run_network_analysis(net_ev.evidence_id)
    panel = NetworkAnalysisPanel(manager, net_ev.evidence_id)
    panel._http.filter._search.setText("googlesyndication")
    QApplication.processEvents()
    assert panel._http.table.rowCount() == 1
    _choose(panel._connections, "protocol", "UDP")
    assert panel._connections.table.rowCount() == 1           # the one DNS exchange
    _choose(panel._files, "status", "INCOMPLETE")
    assert panel._files.table.rowCount() == 0
    panel.close()


def test_pattern_findings_sort_first_and_flag_filter_works(qapp, manager, tmp_path):
    case = manager.create_case("patterns", "", "inv")
    recs = beacon_records(count=21) + port_scan_records(start=T0 + 40, ports=range(1, 31))
    recs.sort(key=lambda r: r.ts)
    ev = manager.import_evidence(case.case_id, write_pcap(tmp_path / "p.pcap", recs),
                                 "Network", AcquisitionInput())
    manager.run_network_analysis(ev.evidence_id)
    panel = NetworkAnalysisPanel(manager, ev.evidence_id)
    title = panel._findings_section.title()
    assert theme.severity_style("WARNING").icon in title       # worst severity first
    _choose(panel._connections, "flagged", "1")
    assert "of 51" in panel._connections._count.text()         # 21 series + 30 scan attempts
    # the neutral "known service" recognition tag, never a severity colour
    item = panel._connections.table.item(0, 0)
    assert item.text() == "HTTPS"
    assert item.background().color().name() == theme.neutral_tag_style().bg.lower()
    panel.close()


def test_timeline_on_demand_network_view(qapp, manager, net_ev):
    manager.run_network_analysis(net_ev.evidence_id)
    manager.build_correlation(net_ev.case_id)
    panel = TimelinePanel(manager, net_ev.case_id)
    _choose(panel._table, "view", "net")
    assert panel._table.table.rowCount() == 3
    assert panel._table.table.item(0, 1).text() == "NETWORK_CONNECTION"
    _choose(panel._table, "view", "unified")
    types = {panel._table.table.item(r, 1).text() for r in range(panel._table.table.rowCount())}
    assert {"DNS_QUERY", "HTTP_REQUEST"} <= types and "NETWORK_CONNECTION" not in types
    panel.close()


def test_overview_counts_evidence_per_type(qapp, manager, net_ev, make_file):
    from app.ui.case_detail_view import CaseDetailView
    manager.import_evidence(net_ev.case_id, make_file(2048, name="mem.raw"), "RAM",
                            AcquisitionInput())
    view = CaseDetailView(manager)
    view.set_case(manager.get_case(net_ev.case_id))
    assert view._evidence_count.text() == "2  —  RAM 1 · Network 1"
    view.close()


def test_ioc_panel_lists_and_filters_domains(qapp, manager, net_ev):
    from app.ui.ioc_panel import IocPanel
    manager.run_network_analysis(net_ev.evidence_id)
    manager.build_correlation(net_ev.case_id)
    panel = IocPanel(manager, net_ev.case_id)
    _choose(panel._table, "ioc_type", "DOMAIN")
    rows = {panel._table.table.item(r, panel._table.col_offset + 1).text()
            for r in range(panel._table.table.rowCount())}
    assert rows == {"www.ethereal.com", "pagead2.googlesyndication.com"}
    assert panel._table.table.item(0, panel._table.col_offset).text() == "Domain"
    panel.close()
