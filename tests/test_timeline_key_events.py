"""Timeline "Key events" default view.

A real case is 500+ rows with nothing saying which ones anything was concluded
from. The default view keeps the rows that are linked to an active Finding or
to a cross-source-corroborated IOC (and so to any attack-chain step); "All
events" is one selection away and nothing is deleted.
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.case_manager import TimelineFilters  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.timeline_panel import TimelinePanel  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture()
def mixed_case(manager, seed_source_rows):
    """One corroborated IOC (203.0.113.9, RAM + log), one rule Finding, and a
    pile of ordinary process rows that nothing points at."""
    case = manager.create_case("key events", "", "inv")
    cid = case.case_id
    processes = [
        dict(id=None, pid=1000 + i, ppid=4, process_name=f"svc{i}.exe",
             source_plugin="windows.pslist",
             create_time=f"2026-08-24T09:{i:02d}:00.000000Z")
        for i in range(20)
    ]
    seed_source_rows(cid, "RAM", processes=processes, network=[
        dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
             remote_addr="203.0.113.9", remote_port=443, state="ESTABLISHED",
             source_plugin="windows.netstat",
             created_time="2026-08-24T10:01:00.000000Z")])
    seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="NETWORK", channel_or_log="pfirewall",
             summary="ALLOW 10.0.0.5 -> 203.0.113.9:443",
             details={"dst_ip": "203.0.113.9"},
             timestamp="2026-08-24T10:01:05.000000Z"),
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7045, summary="Service Control Manager 7045",
             timestamp="2026-08-24T10:02:00.000000Z")])
    manager.build_correlation(cid)
    return manager, cid


def _key_count(m, cid):
    return m.timeline_count(cid, filters=TimelineFilters(key_events_only=True))


def test_key_events_are_a_strict_readable_subset(mixed_case):
    m, cid = mixed_case
    total = m.timeline_count(cid)
    key = _key_count(m, cid)
    assert 0 < key < total, (key, total)

    rows = m.timeline_page(cid, filters=TimelineFilters(key_events_only=True), limit=500)
    assert len(rows) == key
    # every key row is cited by an active finding or by a corroborated IOC
    from_findings = set()
    for f in m.case_findings(cid, include_superseded=False):
        from_findings |= set(m._finding_sources.for_finding(f.finding_id))
    from_iocs = set()
    for ioc in m.list_iocs(cid):
        sources = m._iocs.sources_for(ioc.ioc_id)
        if len({t for t, _r in sources}) > 1:
            from_iocs |= set(sources)
    assert from_findings and from_iocs, "fixture should exercise both link kinds"
    for e in rows:
        assert (e.source_table, e.source_row_id) in from_findings | from_iocs, e.summary
    refs = {(e.source_table, e.source_row_id) for e in rows}
    assert refs & from_findings and refs & from_iocs   # both kinds contribute


def test_the_noise_is_excluded_but_still_there(mixed_case):
    m, cid = mixed_case
    key_rows = m.timeline_page(cid, filters=TimelineFilters(key_events_only=True), limit=500)
    all_rows = m.timeline_page(cid, limit=500)
    key_summaries = {e.summary for e in key_rows}
    all_summaries = {e.summary for e in all_rows}
    assert any("svc0.exe" in s for s in all_summaries)          # ordinary rows exist
    assert not any("svc0.exe" in s for s in key_summaries)      # ... just not by default
    assert any("203.0.113.9" in s for s in key_summaries)       # the corroborated one is


def test_key_view_respects_the_other_filters(mixed_case):
    m, cid = mixed_case
    both = _key_count(m, cid)
    net_only = m.timeline_count(cid, filters=TimelineFilters(
        key_events_only=True, source_table="RAM_Network_Connections"))
    assert 0 < net_only <= both
    none_match = m.timeline_count(cid, filters=TimelineFilters(
        key_events_only=True, text="no such summary text"))
    assert none_match == 0


def test_empty_case_is_handled(manager):
    case = manager.create_case("empty", "", "inv")
    assert _key_count(manager, case.case_id) == 0


# -- the panel -------------------------------------------------------------

def test_timeline_panel_opens_on_key_events_with_a_show_all_switch(qapp, mixed_case):
    m, cid = mixed_case
    panel = TimelinePanel(m, cid)
    combo = panel._table.filter._combos["view"]

    assert combo.currentData() == "key"                       # the default view
    assert "Key events" in combo.currentText()
    assert panel._table._total == _key_count(m, cid)
    assert f"Showing {_key_count(m, cid):,} key events of {m.timeline_count(cid):,}" \
        in panel._status.text()

    combo.setCurrentIndex(combo.findData("unified"))
    assert combo.currentText() == "All events"
    assert panel._table._total == m.timeline_count(cid)

    combo.setCurrentIndex(combo.findData("key"))
    assert panel._table._total == _key_count(m, cid)


# -- attack-chain nodes ----------------------------------------------------

def test_an_attack_chain_step_is_a_key_event_even_when_its_ioc_is_single_source(
        manager, seed_source_rows):
    """A Run-key persistence IOC is extracted from ONE table
    (``Disk_Registry_Entries``), so it never corroborates across sources -- but
    it maps to ATT&CK T1547.001 and becomes an attack-chain node. Its timeline
    row has to be in the default view, or a charted step is missing from it.
    """
    case = manager.create_case("attack chain step", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "Disk", registry=[
        dict(id=None, hive_name="NTUSER.DAT", artifact="run_key",
             key_path=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
             value_name="Updater", value_data=r"C:\Users\v\AppData\beacon.exe",
             key_last_write="2026-08-24T10:30:00.000000Z"),
        dict(id=None, hive_name="SOFTWARE", artifact="uninstall",
             key_path=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\7zip",
             value_name="DisplayName", value_data="7-Zip",
             key_last_write="2026-08-24T10:31:00.000000Z"),
    ])
    manager.build_correlation(cid)
    manager.compute_risk(cid)          # this is what creates the MITRE mappings

    mapped = [m for m in manager.mitre_mappings(cid) if m.ioc_id is not None]
    assert mapped, "fixture should produce an IOC-backed ATT&CK mapping"
    ioc_rows = manager._iocs.sources_for(mapped[0].ioc_id)
    assert len({t for t, _r in ioc_rows}) == 1, "and it should be single-source"

    key_rows = manager.timeline_page(
        cid, filters=TimelineFilters(key_events_only=True), limit=500)
    assert set(ioc_rows) <= {(e.source_table, e.source_row_id) for e in key_rows}
    assert any("beacon.exe" in (e.summary or "") for e in key_rows)
    # still a subset: the unrelated uninstall row is not promoted
    assert not any("7-Zip" in (e.summary or "") for e in key_rows)


# -- a case where nothing is linked at all ---------------------------------

def test_panel_falls_back_to_all_events_when_nothing_is_linked(
        qapp, manager, seed_source_rows):
    """An empty default view reads as a broken panel. When no row is linked to
    anything, open on the full timeline and say why."""
    case = manager.create_case("nothing linked", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "RAM", processes=[
        dict(id=None, pid=1000 + i, ppid=4, process_name=f"svc{i}.exe",
             source_plugin="windows.pslist",
             create_time=f"2026-08-24T09:{i:02d}:00.000000Z")
        for i in range(6)])
    manager.build_correlation(cid)
    total = manager.timeline_count(cid)
    assert total > 0 and _key_count(manager, cid) == 0

    panel = TimelinePanel(manager, cid)
    assert panel._table.filter.choice("view") == "unified"
    assert panel._table._total == total
    assert "No events are linked" in panel._status.text()
    assert f"showing all {total:,} events" in panel._status.text()
    # the key view is still selectable, it is just not what you land on
    combo = panel._table.filter._combos["view"]
    assert combo.findData("key") >= 0
