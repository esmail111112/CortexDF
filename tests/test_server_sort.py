"""Server-side sorting of every paged results table.

A paged ``ResultsTable`` holds one 200-row page, so a client-side sort would only
reorder that page. Header clicks therefore re-query with ``ORDER BY``: the view
sends an allowlist *key*, and each repository maps the key to SQL through its
own allowlist (``app.db.repositories.base.order_by``). These tests check

* the order is right ACROSS page boundaries (no repeats, nothing missing),
* filter and sort compose,
* an unknown key -- a header text, an injection attempt -- is refused,
* every key every panel offers actually executes on its view,
* the real widget chain: header click -> pager -> CaseManager -> SQL, page 1,
  the Qt sort indicator, and the order kept across Prev / Next.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from app.core.ioc_extraction import IOC, IocType
from app.core.models import AcquisitionInput
from app.db.repositories import TimelineFilters
from app.db.repositories.base import Nocase, Sort, order_by
from app.db.repositories.disk_repository import FS_SORTS, MFT_SORTS
from app.db.repositories.ioc_repository import IOC_GROUP_SORTS
from app.db.repositories.log_repository import EVENT_SORTS
from app.db.repositories.network_repository import (
    CONNECTION_SORTS,
    DNS_SORTS,
    FILE_SORTS,
    HTTP_SORTS,
    TLS_SORTS,
)
from app.db.repositories.ram_repository import DLL_SORTS
from app.db.repositories.timeline_repository import (
    MFT_TIMELINE_SORTS,
    NET_TIMELINE_SORTS,
    TIMELINE_SORTS,
)
from tests._synth_pcap import T0, port_scan_records, write_pcap

NET = Path(__file__).parent / "fixtures" / "network"


def _all_pages(fetch, total, size):
    out = []
    for offset in range(0, total, size):
        out.extend(fetch(offset, size))
    return out


# ------------------------------------------------------------------ allowlist
@pytest.mark.parametrize("bad", [
    "Dst port",                              # a header text is not a key
    "dst_port; DROP TABLE Net_Connections",
    "dst_port DESC, (SELECT 1)",
    "sqlite_master", "", None, 7,
])
def test_unknown_sort_keys_are_refused(bad):
    with pytest.raises(ValueError):
        order_by(CONNECTION_SORTS, Sort(bad, False), default="id")


def test_order_by_builds_only_from_the_allowlist():
    assert order_by(CONNECTION_SORTS, None, default="first_seen ASC, id ASC") == \
        "first_seen ASC, id ASC"
    assert order_by(CONNECTION_SORTS, Sort("dst_port", True), default="x") == \
        "dst_port DESC, id DESC"
    assert order_by(CONNECTION_SORTS, Sort("packets"), default="x") == \
        "(src_packets + dst_packets) ASC, id ASC"
    assert order_by(DNS_SORTS, Sort("query_name"), default="x") == \
        "query_name COLLATE NOCASE ASC, id ASC"


def test_allowlist_entries_are_identifiers_or_code_expressions():
    """A plain string in an allowlist must be a bare identifier -- a typo'd or
    tampered entry fails at the first query, not silently."""
    with pytest.raises(ValueError):
        order_by({"k": ("a b",)}, Sort("k"), default="x")
    with pytest.raises(ValueError):
        order_by({"k": (Nocase("a;b"),)}, Sort("k"), default="x")
    for table in (CONNECTION_SORTS, DNS_SORTS, HTTP_SORTS, TLS_SORTS, FILE_SORTS,
                  MFT_SORTS, FS_SORTS, EVENT_SORTS, DLL_SORTS, IOC_GROUP_SORTS,
                  TIMELINE_SORTS, MFT_TIMELINE_SORTS, NET_TIMELINE_SORTS):
        for key in table:
            assert order_by(table, Sort(key), default="x")      # never raises


# ------------------------------------------------------------------ data
@pytest.fixture()
def scan_ev(manager, tmp_path):
    """450 real connections (a synthetic port scan), analysed for real."""
    case = manager.create_case("sort", "", "inv")
    recs = port_scan_records(ports=range(1, 451), start=T0)
    ev = manager.import_evidence(case.case_id, write_pcap(tmp_path / "scan.pcap", recs),
                                 "Network", AcquisitionInput())
    manager.run_network_analysis(ev.evidence_id)
    return ev


@pytest.fixture()
def dns_ev(manager):
    case = manager.create_case("dns sort", "", "inv")
    ev = manager.import_evidence(case.case_id, NET / "dns.cap", "Network", AcquisitionInput())
    manager.run_network_analysis(ev.evidence_id)
    return ev


# ------------------------------------------------------------------ across pages
def test_connections_sorted_by_port_across_page_boundaries(manager, scan_ev):
    ev = scan_ev.evidence_id
    total = manager.net_connections_count(ev)
    assert total == 450
    for desc in (False, True):
        rows = _all_pages(lambda o, n: manager.net_connections_page(
            ev, offset=o, limit=n, sort=Sort("dst_port", desc)), total, 200)
        assert len({r.id for r in rows}) == total                 # no repeats, none lost
        ports = [r.dst_port for r in rows]
        assert ports == sorted(ports, reverse=desc)
        # the first row of page 2 continues page 1 -- not a per-page sort
        assert (ports[199] >= ports[200]) if desc else (ports[199] <= ports[200])


def test_ties_page_deterministically(manager, scan_ev):
    """Every row has protocol TCP: the id tiebreak must still give each row
    exactly one page."""
    ev = scan_ev.evidence_id
    for size in (7, 200):
        rows = _all_pages(lambda o, n: manager.net_connections_page(
            ev, offset=o, limit=n, sort=Sort("protocol")), 450, size)
        assert [r.id for r in rows] == sorted(r.id for r in rows)


def test_dns_sorted_by_query_name_case_insensitively(manager, dns_ev):
    ev = dns_ev.evidence_id
    total = manager.net_dns_count(ev)
    for desc in (False, True):
        rows = _all_pages(lambda o, n: manager.net_dns_page(
            ev, offset=o, limit=n, sort=Sort("query_name", desc)), total, 5)
        names = [r.query_name.casefold() for r in rows]
        assert names == sorted(names, reverse=desc) and len(rows) == total


def test_filter_and_sort_compose(manager, scan_ev):
    ev = scan_ev.evidence_id
    kw = dict(text="10.0.0.20", protocol="TCP")
    total = manager.net_connections_count(ev, **kw)
    rows = _all_pages(lambda o, n: manager.net_connections_page(
        ev, offset=o, limit=n, sort=Sort("dst_port", True), **kw), total, 100)
    assert total == 450 and [r.dst_port for r in rows] == list(range(450, 0, -1))
    # a filter that narrows: only port-guess rows, sorted by their label
    guessed = manager.net_connections_count(ev, app_basis="PORT")
    rows = manager.net_connections_page(ev, app_basis="PORT", limit=500,
                                        sort=Sort("app_protocol"))
    assert 0 < guessed == len(rows) < 450
    labels = [r.app_protocol for r in rows]
    assert labels == sorted(labels) and all(r.app_protocol_basis == "PORT" for r in rows)


def test_log_events_filter_and_sort_across_pages(manager, seed_source_rows):
    case = manager.create_case("log sort", "", "inv")
    base = 1_770_000_000
    eid = seed_source_rows(case.case_id, "Logs", log_events=[
        dict(id=None, source=("SYSMON" if i % 5 == 0 else "WINDOWS_EVENT"),
             channel_or_log="System", windows_event_id=(4625 if i % 3 == 0 else 7036) + i % 7,
             level="Information", summary=f"event {i:04d}",
             timestamp=time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(base + i)))
        for i in range(600)])
    total = manager.log_events_count(eid, source="SYSMON")
    rows = _all_pages(lambda o, n: manager.log_events_page(
        eid, source="SYSMON", offset=o, limit=n, sort=Sort("summary", True)), total, 50)
    assert total == 120 and len({r.id for r in rows}) == 120
    assert [r.summary for r in rows] == sorted((r.summary for r in rows), reverse=True)
    assert all(r.source == "SYSMON" for r in rows)
    ids = [r.windows_event_id for r in _all_pages(lambda o, n: manager.log_events_page(
        eid, offset=o, limit=n, sort=Sort("event_id")), 600, 200)]
    assert ids == sorted(ids)


def test_mft_and_dlls_sort_numerically_across_pages(manager, seed_source_rows):
    case = manager.create_case("mft sort", "", "inv")
    mft = seed_source_rows(case.case_id, "Disk", mft=[
        dict(id=None, entry_number=i, file_name=f"f{i}.dat", full_path=rf"C:\d\f{i}.dat",
             is_directory=False, is_deleted=False, size_bytes=(i * 7919) % 1000)
        for i in range(1000)])
    sizes = [e.size_bytes for e in _all_pages(lambda o, n: manager.disk_mft_page(
        mft, offset=o, limit=n, sort=Sort("size", True)), 1000, 200)]
    assert sizes == sorted(sizes, reverse=True)
    dll = seed_source_rows(case.case_id, "RAM", dlls=[
        dict(id=None, source_plugin="windows.dlllist", pid=4, process_name="p.exe",
             dll_name=("A" if i % 2 else "a") + f"{499 - i:03d}.dll",
             dll_path=rf"C:\x\{i}.dll", base_address=0x7FF0_0000_0000 - i * 0x1000)
        for i in range(500)])
    rows = _all_pages(lambda o, n: manager.ram_dlls_page(
        dll, offset=o, limit=n, sort=Sort("dll_name")), 500, 200)
    assert [r.dll_name.lower() for r in rows] == sorted(r.dll_name.lower() for r in rows)
    bases = [r.base_address for r in _all_pages(lambda o, n: manager.ram_dlls_page(
        dll, offset=o, limit=n, sort=Sort("base_address")), 500, 200)]
    assert bases == sorted(bases)                      # INTEGER, not text order


def test_ioc_groups_sort_by_displayed_source_rows(manager):
    case = manager.create_case("ioc sort", "", "inv")
    cid = case.case_id
    for i in range(30):
        ioc = manager._iocs.add(IOC(case_id=cid, ioc_type=IocType.IP_ADDRESS,
                                    value=f"198.51.100.{i}", source_count=1,
                                    first_seen=f"2026-01-{i + 1:02d}T00:00:00.000000Z",
                                    last_seen=f"2026-02-{i % 28 + 1:02d}T00:00:00.000000Z",
                                    built_at="2026-09-24T00:00:00.000000Z"))
        for r in range(i % 6):
            manager.db.execute(
                "INSERT INTO ioc_sources (ioc_id, source_table, source_row_id) VALUES (?, ?, ?)",
                (ioc, "Log_Events", 1000 * i + r))
    groups = _all_pages(lambda o, n: manager.ioc_page_groups(
        cid, offset=o, limit=n, sort=Sort("sources", True)), 30, 8)
    counts = [g.source_row_count for g in groups]
    assert len(groups) == 30 and counts == sorted(counts, reverse=True)
    firsts = [g.first_seen for g in _all_pages(lambda o, n: manager.ioc_page_groups(
        cid, offset=o, limit=n, sort=Sort("first_seen")), 30, 8)]
    assert firsts == sorted(firsts)


# ------------------------------------------------------------------ every key runs
def test_every_offered_key_executes_on_every_view(manager, scan_ev, seed_source_rows):
    """SQLite resolves column names when the statement is prepared, so a key
    mapped to a missing column fails here even on empty tables."""
    ev = scan_ev.evidence_id
    cid = scan_ev.case_id
    manager.build_correlation(cid)                           # a materialised timeline
    views = [
        (CONNECTION_SORTS, lambda s: manager.net_connections_page(ev, sort=s, limit=5)),
        (DNS_SORTS, lambda s: manager.net_dns_page(ev, sort=s, limit=5)),
        (HTTP_SORTS, lambda s: manager.net_http_page(ev, sort=s, limit=5)),
        (TLS_SORTS, lambda s: manager.net_tls_page(ev, sort=s, limit=5)),
        (FILE_SORTS, lambda s: manager.net_files_page(ev, sort=s, limit=5)),
        (MFT_SORTS, lambda s: manager.disk_mft_page(ev, sort=s, limit=5)),
        (FS_SORTS, lambda s: manager.disk_fs_page(ev, sort=s, limit=5)),
        (EVENT_SORTS, lambda s: manager.log_events_page(ev, sort=s, limit=5)),
        (DLL_SORTS, lambda s: manager.ram_dlls_page(ev, sort=s, limit=5)),
        (IOC_GROUP_SORTS, lambda s: manager.ioc_page_groups(cid, sort=s, limit=5)),
        (TIMELINE_SORTS, lambda s: manager.timeline_page(cid, sort=s, limit=5)),
        (TIMELINE_SORTS, lambda s: manager.timeline_page(
            cid, filters=TimelineFilters(key_events_only=True), sort=s, limit=5)),
        (MFT_TIMELINE_SORTS, lambda s: manager.mft_timeline_page(cid, sort=s, limit=5)),
        (NET_TIMELINE_SORTS, lambda s: manager.net_connection_timeline_page(
            cid, sort=s, limit=5)),
    ]
    for allowed, fetch in views:
        for key in allowed:
            for desc in (False, True):
                fetch(Sort(key, desc))
    rows = manager.net_connection_timeline_page(cid, sort=Sort("timestamp", True), limit=450)
    assert len(rows) == 450
    assert [r.timestamp for r in rows] == sorted((r.timestamp for r in rows), reverse=True)


def test_panels_offer_only_keys_their_repository_allows():
    """The key lists live in the panels; the allowlists in the repositories.
    Every key a header can send must be one the repository accepts."""
    import ast
    import app.ui as ui_pkg

    expected = {
        "network_analysis_panel.py": [CONNECTION_SORTS, DNS_SORTS, HTTP_SORTS,
                                      TLS_SORTS, FILE_SORTS],
        "disk_analysis_panel.py": [MFT_SORTS, FS_SORTS],
        "log_analysis_panel.py": [EVENT_SORTS],
        "ram_analysis_panel.py": [DLL_SORTS],
        "ioc_panel.py": [IOC_GROUP_SORTS],
        "timeline_panel.py": [TIMELINE_SORTS],
    }
    ui_dir = Path(ui_pkg.__file__).parent
    for name, allowlists in expected.items():
        tree = ast.parse((ui_dir / name).read_text(encoding="utf-8"))
        offered = [ast.literal_eval(kw.value) for node in ast.walk(tree)
                   if isinstance(node, ast.Call) for kw in node.keywords
                   if kw.arg == "sort_keys"]
        assert len(offered) == len(allowlists), name
        for keys, allowed in zip(offered, allowlists):
            assert set(k for k in keys if k) <= set(allowed), (name, keys)
    # the timeline's on-demand views accept the same vocabulary
    assert set(MFT_TIMELINE_SORTS) == set(NET_TIMELINE_SORTS) == set(TIMELINE_SORTS)


# ------------------------------------------------------------------ the Qt chain
@pytest.fixture(scope="module")
def qapp():
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


def _click(table, section):
    from PySide6.QtWidgets import QApplication
    table.table.horizontalHeader().sectionClicked.emit(section)
    QApplication.processEvents()


def test_header_click_sorts_on_the_server_and_keeps_it_across_pages(qapp):
    from PySide6.QtCore import Qt
    from app.ui.results_table import ResultsTable

    data = [(f"row{i:03d}", (i * 37) % 250) for i in range(250)]
    calls = []

    def pager(text, choices, offset, limit, sort=None):
        calls.append((offset, sort))
        rows = [r for r in data if text in r[0]]
        if sort is not None:
            idx = {"name": 0, "num": 1}[sort[0]]
            rows = sorted(rows, key=lambda r: r[idx], reverse=sort[1])
        return rows[offset:offset + limit], len(rows)

    t = ResultsTable(["Name", "Num", "Note"], pager=pager, page_size=100,
                     sort_keys=("name", "num", None))
    header = t.table.horizontalHeader()
    assert t.sort_state() is None and header.sortIndicatorSection() == -1

    t._go_page(1)
    _click(t, 1)                                            # Num, ascending
    assert t.sort_state() == ("num", False) and t._page == 0
    assert calls[-1] == (0, ("num", False))
    assert header.sortIndicatorSection() == 1
    assert header.sortIndicatorOrder() == Qt.SortOrder.AscendingOrder
    first_page = [int(t.table.item(r, 1).text()) for r in range(t.table.rowCount())]

    t._go_page(1)                                           # Next keeps the sort
    assert calls[-1] == (100, ("num", False))
    second = [int(t.table.item(r, 1).text()) for r in range(t.table.rowCount())]
    assert first_page + second == sorted(first_page + second) and first_page[-1] <= second[0]

    _click(t, 1)                                            # again: descending, page 1
    assert t.sort_state() == ("num", True) and calls[-1] == (0, ("num", True))
    assert header.sortIndicatorOrder() == Qt.SortOrder.DescendingOrder

    n = len(calls)
    _click(t, 2)                                            # not sortable: nothing
    assert len(calls) == n and t.sort_state() == ("num", True)
    assert header.sortIndicatorSection() == 1

    t.filter._search.setText("row1")                        # filter keeps the sort
    qapp.processEvents()
    assert calls[-1] == (0, ("num", True)) and t._total == 100


def test_real_network_panel_dns_header_click(qapp, manager, dns_ev):
    """The reported case: clicking a DNS column header must sort -- through
    the real panel, pager, CaseManager and SQL."""
    from app.ui.network_analysis_panel import NetworkAnalysisPanel

    panel = NetworkAnalysisPanel(manager, dns_ev.evidence_id)
    dns = panel._dns
    q_col = 3                                                # "Query"
    _click(dns, q_col)
    shown = [dns.table.item(r, q_col).text() for r in range(dns.table.rowCount())]
    assert shown == sorted(shown, key=str.casefold) and len(shown) > 5
    _click(dns, q_col)
    shown = [dns.table.item(r, q_col).text() for r in range(dns.table.rowCount())]
    assert shown == sorted(shown, key=str.casefold, reverse=True)
    # every sortable header of every network table runs without error
    for tbl in (panel._connections, panel._dns, panel._http, panel._tls, panel._files):
        for section in range(tbl.table.columnCount()):
            _click(tbl, section)
            _click(tbl, section)
