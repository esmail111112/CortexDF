"""Pagination of the large per-evidence / per-case result tables.

Stage 6 established the pattern (`ResultsTable` `pager=` mode over SQL
LIMIT/OFFSET, used by the Timeline view). This covers the views converted to it
afterwards so they never load a whole large table into memory:

  * IOC browser              (IOCs -- 5k+ on the real case)
  * RAM Analysis -> DLLs      (RAM_Dlls -- 15k+ on the real case)
  * Log Analysis -> events    (Log_Events -- 30k+ on the real case)
  * Disk Analysis -> $MFT     (Disk_MFT_Entries -- 100k-1M on a real image)

Repository-level pagination correctness + one end-to-end scale test that drives
the real Qt panel/pager/filter chain (per the standing lesson from the MFT
timeline crash: a mocked pager would not have caught that).
"""

from __future__ import annotations

import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.core.ioc_extraction import IOC, IocType  # noqa: E402
from app.ui import theme  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


# ------------------------------------------------------------------ IOCs
@pytest.fixture()
def ioc_case(manager):
    case = manager.create_case("ioc-page", "", "inv")
    cid = case.case_id
    for i in range(450):
        t = IocType.IP_ADDRESS if i % 2 == 0 else IocType.FILE_PATH
        manager._iocs.add(IOC(
            case_id=cid, ioc_type=t,
            value=(f"10.0.{i // 256}.{i % 256}" if t == IocType.IP_ADDRESS
                   else rf"C:\tmp\file{i}.exe"),
            source_count=(i % 7) + 1,
            built_at="2026-03-01T00:00:00.000000Z",
        ))
    return manager, cid


def test_ioc_pagination_and_filter(ioc_case):
    m, cid = ioc_case
    assert m.ioc_count(cid) == 450

    p0 = m.ioc_page(cid, offset=0, limit=200)
    p1 = m.ioc_page(cid, offset=200, limit=200)
    p2 = m.ioc_page(cid, offset=400, limit=200)
    assert (len(p0), len(p1), len(p2)) == (200, 200, 50)
    # no overlap, stable order
    ids = [i.ioc_id for i in p0 + p1 + p2]
    assert len(ids) == len(set(ids)) == 450

    # filter (type) narrows both the page and the count consistently
    assert m.ioc_count(cid, ioc_type="IP_ADDRESS") == 225
    page = m.ioc_page(cid, ioc_type="IP_ADDRESS", offset=0, limit=100)
    assert len(page) == 100 and all(i.ioc_type == "IP_ADDRESS" for i in page)

    # free-text filter on value (odd i -> FILE_PATH)
    assert m.ioc_count(cid, text="file11.exe") == 1
    assert m.ioc_page(cid, text="file11.exe")[0].value == r"C:\tmp\file11.exe"


def test_ioc_panel_is_paged_and_filters_while_paginated(qapp, ioc_case):
    from app.ui.ioc_panel import IocPanel

    m, cid = ioc_case
    # correlation must look "built" for the panel to show rows
    panel = IocPanel(m, cid)
    tbl = panel._table
    assert tbl._pager is not None
    assert tbl._total == 450
    assert tbl.table.rowCount() == 200          # one page, not all 450
    assert tbl._prev_btn.isEnabled() is False and tbl._next_btn.isEnabled() is True

    tbl._go_page(2)
    assert tbl.table.rowCount() == 50
    assert tbl._next_btn.isEnabled() is False

    # filter while on page 2 -> resets to page 0 and re-queries
    combo = tbl.filter._combos["ioc_type"]
    combo.setCurrentIndex(combo.findData("IP_ADDRESS"))
    assert tbl._total == 225
    assert tbl._page == 0 and tbl.table.rowCount() == 200


def test_ioc_panel_status_uses_sql_counts_not_a_full_load(qapp, manager):
    """The 'N corroborated across >=2 source types' figure is a SQL count now,
    not a per-row Python scan over a fully-materialised list."""
    from app.ui.ioc_panel import IocPanel

    case = manager.create_case("ioc-multi", "", "inv")
    cid = case.case_id
    from app.core.ioc_extraction import IocHit

    manager._iocs.add(IOC(case_id=cid, ioc_type=IocType.DLL_NAME, value="a.dll",
                          built_at="2026-01-01T00:00:00.000000Z"))
    multi = IOC(case_id=cid, ioc_type=IocType.IP_ADDRESS, value="9.9.9.9",
                built_at="2026-01-01T00:00:00.000000Z")
    multi.sources = [
        IocHit(ioc_type=IocType.IP_ADDRESS, value="9.9.9.9",
               source_table="RAM_Network_Connections", source_row_id=1),
        IocHit(ioc_type=IocType.IP_ADDRESS, value="9.9.9.9",
               source_table="Log_Events", source_row_id=2),
    ]
    manager._iocs.add(multi)

    assert manager.ioc_multi_source_count(cid) == 1
    panel = IocPanel(manager, cid)
    assert "1 corroborated" in panel._status.text()


# ------------------------------------------------------------------ RAM DLLs
@pytest.fixture()
def dll_case(manager, seed_source_rows):
    case = manager.create_case("dll-page", "", "inv")
    cid = case.case_id
    eid = seed_source_rows(cid, "RAM", dlls=[
        dict(id=None, source_plugin="windows.dlllist", pid=(i % 40) + 4,
             process_name=f"proc{i % 40}.exe",
             dll_name=("target.dll" if i == 321 else f"mod{i}.dll"),
             dll_path=rf"C:\Windows\System32\mod{i}.dll",
             base_address=0x10000000 + i)
        for i in range(500)
    ])
    return manager, cid, eid


def test_ram_dll_pagination_and_filter(dll_case):
    m, cid, eid = dll_case
    assert m.ram_dlls_count(eid) == 500
    assert len(m.ram_dlls_page(eid, offset=0, limit=200)) == 200
    assert len(m.ram_dlls_page(eid, offset=400, limit=200)) == 100

    assert m.ram_dlls_count(eid, text="target.dll") == 1
    assert m.ram_dlls_page(eid, text="target.dll")[0].dll_name == "target.dll"
    # pid text match works too
    assert m.ram_dlls_count(eid, text="proc7.exe") == m.ram_dlls_count(eid, text="proc7")


def test_ram_panel_dll_tab_is_paged(qapp, dll_case):
    from app.ui.ram_analysis_panel import RamAnalysisPanel

    m, cid, eid = dll_case
    panel = RamAnalysisPanel(m, eid)
    tbl = panel._dlls
    assert tbl._pager is not None
    assert tbl._total == 500
    assert tbl.table.rowCount() == 200

    tbl.filter._search.setText("target.dll")
    assert tbl._total == 1 and tbl.table.rowCount() == 1


# ------------------------------------------------------------------ Log events
@pytest.fixture()
def log_case(manager, seed_source_rows):
    case = manager.create_case("log-page", "", "inv")
    cid = case.case_id
    base = 1_770_000_000
    rows = []
    for i in range(600):
        rows.append(dict(
            id=None,
            source=("SYSMON" if i % 5 == 0 else "WINDOWS_EVENT"),
            channel_or_log="System", windows_event_id=(4625 if i % 3 == 0 else 7036),
            level="Information", summary=f"event {i}",
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(base + i)),
        ))
    eid = seed_source_rows(cid, "Logs", log_events=rows)
    # flag a handful of rows via a WARNING finding
    ids = [r["id"] for r in manager.db.query_all(
        "SELECT id FROM Log_Events WHERE evidence_id = ? ORDER BY id LIMIT 4", (eid,))]
    f = manager._findings.add(Finding(
        case_id=cid, evidence_id=eid, category=FindingCategory.LOG,
        severity=FindingSeverity.WARNING, title="rule hit",
        source_reference="CortexDF/LogAnalyzer"))
    manager._finding_sources.add_many(f.finding_id, "Log_Events", ids)
    return manager, cid, eid


def test_log_events_pagination_and_filters(log_case):
    m, cid, eid = log_case
    assert m.log_events_count(eid) == 600
    assert len(m.log_events_page(eid, offset=0, limit=200)) == 200
    assert len(m.log_events_page(eid, offset=400, limit=200)) == 200
    assert len(m.log_events_page(eid, offset=550, limit=200)) == 50

    assert m.log_events_count(eid, source="SYSMON") == 120
    assert m.log_events_count(eid, text="event 599") == 1   # no 5990.. in 600 rows
    assert m.log_events_count(eid, flagged=True) == 4
    # combined filter: the 4 flagged rows are ids 0-3; only id 0 is SYSMON (i%5==0)
    assert m.log_events_count(eid, source="SYSMON", flagged=True) == 1


def test_log_panel_events_tab_is_paged(qapp, log_case):
    from app.ui.log_analysis_panel import LogAnalysisPanel

    m, cid, eid = log_case
    panel = LogAnalysisPanel(m, eid)
    tbl = panel._events
    assert tbl._pager is not None
    assert tbl._total == 600 and tbl.table.rowCount() == 200

    tbl._go_page(2)
    assert tbl.table.rowCount() == 200      # rows 400-599

    fl = tbl.filter._combos["flagged"]
    fl.setCurrentIndex(fl.findData("1"))
    assert tbl._total == 4 and tbl._page == 0


# ------------------------------------------------------------------ Disk $MFT
@pytest.fixture()
def mft_case(manager, seed_source_rows):
    case = manager.create_case("mft-page", "", "inv")
    cid = case.case_id
    eid = seed_source_rows(cid, "Disk", mft=[
        dict(id=None, entry_number=i,
             file_name=("secret.docx" if i == 777 else f"f{i}.dat"),
             full_path=(r"C:\Users\v\secret.docx" if i == 777 else rf"C:\d\f{i}.dat"),
             is_directory=(i % 13 == 0), is_deleted=(i % 10 == 0),
             size_bytes=i * 8)
        for i in range(1000)
    ])
    return manager, cid, eid


def test_mft_pagination_and_filters(mft_case):
    m, cid, eid = mft_case
    assert m.disk_mft_count(eid) == 1000
    assert len(m.disk_mft_page(eid, offset=0, limit=200)) == 200
    assert len(m.disk_mft_page(eid, offset=900, limit=200)) == 100

    n_del = m.disk_mft_count(eid, deleted="1")
    n_dir = m.disk_mft_count(eid, is_dir="1")
    assert n_del == 100
    assert m.disk_mft_count(eid, deleted="0") == 900
    assert n_dir == 77                                   # multiples of 13 in [0, 999]
    assert m.disk_mft_count(eid, text="secret.docx") == 1
    # combined filter is strictly narrower than either dimension, and non-empty
    n_both = m.disk_mft_count(eid, deleted="1", is_dir="1")
    assert 0 < n_both < min(n_del, n_dir)

    page = m.disk_mft_page(eid, deleted="1", offset=0, limit=50)
    assert len(page) == 50 and all(e.is_deleted for e in page)


def test_disk_panel_mft_tab_is_paged(qapp, mft_case):
    from app.ui.disk_analysis_panel import DiskAnalysisPanel

    m, cid, eid = mft_case
    panel = DiskAnalysisPanel(m, eid)
    tbl = panel._mft
    assert tbl._pager is not None
    assert tbl._total == 1000 and tbl.table.rowCount() == 200

    d = tbl.filter._combos["deleted"]
    d.setCurrentIndex(d.findData("1"))
    assert tbl._total == 100
    tbl._go_page(1)
    assert tbl.table.rowCount() == 100


# ------------------------------------------------------------------ scale
def test_log_events_scale_bounded(qapp, manager, seed_source_rows):
    """25k Log_Events -> the panel materialises one 200-row page, fast, and the
    QTableWidget holds only that page's items regardless of total size."""
    from app.ui.log_analysis_panel import LogAnalysisPanel

    N = 25_000
    case = manager.create_case("log-scale", "", "inv")
    cid = case.case_id
    base = 1_770_000_000
    eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7036, level="Information", summary=f"svc msg {i}",
             timestamp=time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(base + i)))
        for i in range(N)
    ])

    t0 = time.perf_counter()
    panel = LogAnalysisPanel(manager, eid)
    build_s = time.perf_counter() - t0

    tbl = panel._events
    assert tbl._total == N
    assert tbl.table.rowCount() == 200                  # bounded, not 25k
    assert build_s < 3.0, f"panel build over {N} rows took {build_s:.2f}s"

    # paging + filtering stay bounded and quick
    t1 = time.perf_counter()
    tbl._go_page(50)                                    # rows 10_000-10_199
    tbl.filter._search.setText("svc msg 24999")
    page_s = time.perf_counter() - t1
    assert tbl._total == 1 and tbl.table.rowCount() == 1
    assert page_s < 2.0, f"page+filter over {N} rows took {page_s:.2f}s"
