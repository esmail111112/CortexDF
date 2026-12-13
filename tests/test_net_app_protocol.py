"""Application protocol per connection (migration 024), with its basis kept
separate: OBSERVED (the protocol was parsed on the flow) vs PORT (a well-known
port only -- a guess). Checked on the committed real captures, on the exact
rules, on data stored before the column existed, and in the Network panel.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from app.core.models import AcquisitionInput, NetConnection, NetTlsHandshake
from app.core.well_known_ports import WELL_KNOWN_PORTS
from app.db.repositories.network_repository import UNCLASSIFIED

NET = Path(__file__).parent / "fixtures" / "network"


def _analysed(manager, name):
    case = manager.create_case(name, "", "inv")
    ev = manager.import_evidence(case.case_id, NET / name, "Network", AcquisitionInput())
    manager.run_network_analysis(ev.evidence_id)
    return ev.evidence_id


def _summary(manager, eid):
    return {r["app_protocol"]: r for r in manager.network_protocol_summary(eid)}


# -- real captures -----------------------------------------------------------------
def test_real_tls_capture_shows_https_as_observed(manager):
    eid = _analysed(manager, "pcapng-example.pcapng")
    s = _summary(manager, eid)
    assert set(s) == {"HTTPS", UNCLASSIFIED}
    https = s["HTTPS"]
    assert (https["connections"], https["observed"], https["port_inferred"]) == (2, 2, 0)
    assert (https["packets"], https["bytes"]) == (453, 335_532)
    assert https["first_seen"] == "2021-04-25T09:57:44.414081Z"
    assert s[UNCLASSIFIED]["connections"] == 1
    assert sum(r["connections"] for r in s.values()) == manager.net_connections_count(eid)


def test_real_http_and_dns_are_observed(manager):
    s = _summary(manager, _analysed(manager, "http.cap"))
    assert {k: (v["connections"], v["observed"]) for k, v in s.items()} == {
        "HTTP": (2, 2), "DNS": (1, 1)}


def test_scan_traffic_to_port_80_is_only_a_port_guess(manager):
    """An ACK scan never carries an HTTP request: labelled HTTP, but as a
    PORT guess -- never counted as observed HTTP."""
    eid = _analysed(manager, "nmap_ACK_scan_on_port_80_2.pcap")
    http = _summary(manager, eid)["HTTP"]
    assert (http["connections"], http["observed"], http["port_inferred"]) == (2, 0, 2)
    rows = manager.net_connections_page(eid, app_protocol="HTTP")
    assert {r.app_protocol_basis for r in rows} == {"PORT"}


def test_observed_and_guessed_counted_apart_for_one_protocol(manager):
    https = _summary(manager, _analysed(manager, "http2-16-ssl.pcapng"))["HTTPS"]
    assert (https["connections"], https["observed"], https["port_inferred"]) == (2, 1, 1)


def test_starttls_on_a_service_port_is_tls_not_the_port_name(manager):
    s = _summary(manager, _analysed(manager, "imap-ssl.pcapng"))
    assert s["TLS"]["observed"] == 1 and s["IMAP"]["port_inferred"] == 1


# -- the rules ---------------------------------------------------------------------
@pytest.fixture()
def blank_ev(manager, tmp_path):
    case = manager.create_case("rules", "", "inv")
    src = tmp_path / "x.pcap"
    src.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    return manager.import_evidence(case.case_id, src, "Network", AcquisitionInput())


def test_classification_rules(manager, blank_ev):
    from app.core.analysis import AnalysisRun, AnalyzerType
    eid = blank_ev.evidence_id
    net = manager._net
    rid = manager._runs.start(AnalysisRun(
        case_id=blank_ev.case_id, evidence_id=eid, analyzer_type=AnalyzerType.NETWORK,
        tool_name="test", started_at="2026-09-24T00:00:00.000000Z")).run_id

    def conn(fid, sport, dport, proto="TCP"):
        return NetConnection(evidence_id=eid, run_id=rid, flow_id=fid, protocol=proto,
                             src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=sport,
                             dst_port=dport)

    def tls(fid, port, alpn=()):
        return NetTlsHandshake(evidence_id=eid, run_id=rid, flow_id=fid, server_port=port,
                               alpn=list(alpn))
    with manager.db.transaction():
        net.add_connections([conn(1, 50000, 443), conn(2, 50001, 8443),
                             conn(3, 50002, 9000), conn(4, 50003, 5061),
                             conn(5, 50004, 22), conn(6, 3389, 50005),
                             conn(7, 50006, 40000), conn(8, 50007, 445)])
        net.add_tls([tls(1, 443), tls(2, 8443, ["h2"]), tls(3, 9000, ["http/1.1"]),
                     tls(4, 5061, ["sip"])])
    counts = net.classify_app_protocols(eid, WELL_KNOWN_PORTS)
    got = {c.flow_id: (c.app_protocol, c.app_protocol_basis)
           for c in manager.net_connections_page(eid)}
    assert got == {
        1: ("HTTPS", "OBSERVED"),           # TLS on 443
        2: ("HTTPS", "OBSERVED"),           # TLS with an HTTP ALPN, any port
        3: ("HTTPS", "OBSERVED"),
        4: ("TLS", "OBSERVED"),             # TLS, no HTTP ALPN, not 443
        5: ("SSH", "PORT"),                 # port only
        6: ("RDP", "PORT"),                 # the responder is the client here: src port
        7: (None, "NONE"),
        8: ("SMB", "PORT"),
    }
    assert counts == {"OBSERVED": 4, "PORT": 3, "NONE": 1}
    assert net.classify_app_protocols(eid, WELL_KNOWN_PORTS) == counts     # idempotent


def test_connections_stored_before_migration_024_are_classified_on_first_view(manager):
    eid = _analysed(manager, "http.cap")
    manager.db.execute("UPDATE Net_Connections SET app_protocol = NULL, "
                       "app_protocol_basis = NULL WHERE evidence_id = ?", (eid,))
    assert manager._net.needs_app_protocol(eid)
    s = _summary(manager, eid)
    assert s["HTTP"]["observed"] == 2 and not manager._net.needs_app_protocol(eid)
    assert manager.ensure_app_protocols(eid) is False          # nothing left to do


def test_protocol_filters(manager):
    eid = _analysed(manager, "pcapng-example.pcapng")
    assert manager.net_connections_count(eid, app_protocol="HTTPS") == 2
    assert manager.net_connections_count(eid, app_protocol=UNCLASSIFIED) == 1
    assert manager.net_connections_count(eid, app_basis="OBSERVED") == 2
    assert manager.net_connections_count(eid, app_protocol="HTTPS", app_basis="PORT") == 0


# -- the Network panel -------------------------------------------------------------
@pytest.fixture(scope="module")
def qapp():
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


def test_protocols_tab_and_click_through(qapp, manager):
    from app.ui.network_analysis_panel import NetworkAnalysisPanel

    eid = _analysed(manager, "http2-16-ssl.pcapng")
    panel = NetworkAnalysisPanel(manager, eid)
    tabs = [panel._tabs.tabText(i) for i in range(panel._tabs.count())]
    assert tabs[:2] == ["Protocols", "Connections"]
    p = panel._protocols.table
    header = [p.horizontalHeaderItem(c).text() for c in range(p.columnCount())]
    assert header[:4] == ["Protocol", "Connections", "Observed", "Port guess"]
    assert [p.item(0, c).text() for c in range(4)] == ["HTTPS", "2", "1", "1"]

    conn = panel._connections
    app_col = conn.col_offset + 2
    cells = sorted(conn.table.item(r, app_col).text() for r in range(conn.table.rowCount()))
    assert cells == ["HTTPS", "HTTPS (port guess)"]
    combo = conn.filter._combos["app_protocol"]
    assert [combo.itemData(i) for i in range(combo.count())] == [None, "HTTPS"]

    p.cellClicked.emit(0, 0)
    qapp.processEvents()
    assert panel._tabs.currentWidget() is conn
    assert conn.filter.choice("app_protocol") == "HTTPS" and conn._total == 2

    basis = conn.filter._combos["app_basis"]
    basis.setCurrentIndex(basis.findData("PORT"))
    qapp.processEvents()
    assert conn._total == 1
    assert conn.table.item(0, app_col).text() == "HTTPS (port guess)"


def test_new_filters_do_not_widen_the_network_panel(qapp, manager):
    """Five dropdowns in one row widened the panel from 989 to 1,394 px; the
    protocol filters sit on the filter bar's second row instead."""
    from app.ui.network_analysis_panel import NetworkAnalysisPanel

    panel = NetworkAnalysisPanel(manager, _analysed(manager, "http.cap"))
    assert panel.minimumSizeHint().width() < 1100
    assert panel._connections.filter.minimumSizeHint().width() < 800
