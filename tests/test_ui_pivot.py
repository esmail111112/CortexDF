"""Headless UI checks for Pivot Search: the shared context-menu mechanism, a
full round-trip, and chained pivoting."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.core.ioc_extraction import IOC, IocHit, IocType  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.pivot_dialog import PivotDialog  # noqa: E402
from app.ui.results_table import (  # noqa: E402
    ResultsTable, set_pivot_handler, pivot_handler,
)


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture(autouse=True)
def _reset_handler():
    yield
    set_pivot_handler(None)


@pytest.fixture()
def ui_case(manager, seed_source_rows):
    case = manager.create_case("ui-pivot", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "RAM",
        processes=[dict(id=None, pid=1000, ppid=4, process_name="evil.exe",
                        source_plugin="windows.pslist",
                        create_time="2026-02-01T10:00:00.000000Z")],
        dlls=[dict(id=None, pid=1000, process_name="evil.exe", dll_name="hijack.dll",
                   dll_path=r"C:\Windows\Temp\hijack.dll",
                   source_plugin="windows.dlllist",
                   load_time="2026-02-01T10:00:30.000000Z")])
    log_eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="Security",
             windows_event_id=4104, summary="ps", user="VICTIM\\admin",
             computer_or_host="WS01",
             details={"ProcessName": r"C:\Windows\Temp\evil.exe"},
             timestamp="2026-02-01T10:05:00.000000Z")])
    ids = [r["id"] for r in manager.db.query_all(
        "SELECT id FROM RAM_Processes WHERE evidence_id IN "
        "(SELECT evidence_id FROM Evidence_Artifacts WHERE case_id=?)", (cid,))]
    manager._iocs.add(IOC(case_id=cid, ioc_type=IocType.DLL_NAME, value="HIJACK.DLL",
                          source_count=1, built_at="2026-02-01T00:00:00.000000Z",
                          sources=[IocHit(IocType.DLL_NAME, "HIJACK.DLL", "RAM_Dlls",
                                          manager.db.query_one(
                                              "SELECT id FROM RAM_Dlls LIMIT 1")["id"],
                                          None)]))
    f = manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.RAM, severity=FindingSeverity.WARNING,
        title="Suspicious process: evil.exe", details={},
        source_reference="CortexDF/RamAnalyzer"))
    manager._finding_sources.add_many(f.finding_id, "RAM_Processes", ids)
    manager.build_correlation(cid)
    return manager, cid


# ---------------------------------------------------------------- shared menu
def test_menu_absent_when_no_handler_registered(qapp):
    set_pivot_handler(None)
    rt = ResultsTable(["A", "B"])
    assert rt.build_pivot_menu("explorer.exe") is None


def test_menu_present_and_wired_when_handler_registered(qapp):
    seen = []
    set_pivot_handler(seen.append)
    rt = ResultsTable(["A", "B"])
    menu = rt.build_pivot_menu("explorer.exe")
    assert menu is not None
    act = menu.findChild(type(menu.actions()[0]), "pivot_investigate")
    assert act is not None
    act.trigger()
    assert seen == ["explorer.exe"]


def test_menu_rejects_short_values(qapp):
    set_pivot_handler(lambda v: None)
    rt = ResultsTable(["A"])
    menu = rt.build_pivot_menu("ab")
    labels = [a.text() for a in menu.actions()]
    assert any("characters" in t for t in labels)          # the disabled hint
    assert not any(a.objectName() == "pivot_investigate" for a in menu.actions())


@pytest.mark.parametrize("cols,val", [
    (["Time", "Event type", "Source", "Evidence", "Summary"], "evil.exe"),   # Timeline-shaped
    (["Type", "Value", "First seen", "Last seen", "Sources"], "hijack.dll"), # IOC-shaped
    (["Points", "Component", "Reason", "Links"], "T1543.003"),               # Risk-shaped
])
def test_menu_works_on_representative_table_shapes(qapp, cols, val):
    got = []
    set_pivot_handler(got.append)
    rt = ResultsTable(cols)
    menu = rt.build_pivot_menu(val)
    inv = next(a for a in menu.actions() if a.objectName() == "pivot_investigate")
    inv.trigger()
    assert got == [val]


# ---------------------------------------------------------------- round trip
def test_full_pivot_round_trip_renders_grouped_and_labeled(qapp, ui_case):
    m, cid = ui_case
    dlg = PivotDialog(m, cid, "evil.exe")
    dlg._worker.wait()
    qapp.processEvents()

    tabs = [dlg._tabs.tabText(i) for i in range(dlg._tabs.count())]
    assert any(t.startswith("RAM") for t in tabs)
    assert any(t.startswith("Findings") for t in tabs)
    assert not dlg._tabs.isHidden()

    # a RAM tab row is labeled by which field matched
    ram_idx = next(i for i in range(dlg._tabs.count())
                   if dlg._tabs.tabText(i).startswith("RAM"))
    table = dlg._tabs.widget(ram_idx).findChild(ResultsTable)
    fields = {table.table.item(r, 1).text()
              for r in range(table.table.rowCount())}
    assert any("process name" in f for f in fields)
    dlg.close()


def test_pivot_dialog_empty_state(qapp, ui_case):
    m, cid = ui_case
    dlg = PivotDialog(m, cid, "nothing-matches-this-string")
    dlg._worker.wait()
    qapp.processEvents()
    assert "No other occurrences" in dlg._status.text()
    assert dlg._tabs.isHidden()
    dlg.close()


def test_pivot_dialog_short_value_never_starts_a_thread(qapp, ui_case):
    m, cid = ui_case
    dlg = PivotDialog(m, cid, "ab")
    assert dlg._worker is None
    assert "minimum" in dlg._status.text()
    dlg.close()


def test_pivot_from_drill_through_dialog_selected_text(qapp, ui_case):
    """The spec's chain -> pivot connection: the risk / attack-chain
    _EvidenceDialog offers "Investigate selection" on the drill-through text."""
    from PySide6.QtGui import QTextCursor
    from app.ui.risk_panel import _EvidenceDialog

    got = []
    set_pivot_handler(got.append)
    m, cid = ui_case
    dlg = _EvidenceDialog(m, "Chain step", "path: C:\\Windows\\Temp\\evil.exe  more")

    cur = dlg._text.textCursor()
    i = dlg._text.toPlainText().index("evil.exe")
    cur.setPosition(i)
    cur.setPosition(i + len("evil.exe"), QTextCursor.MoveMode.KeepAnchor)
    dlg._text.setTextCursor(cur)

    menu = dlg._build_text_menu()
    inv = next(a for a in menu.actions() if a.objectName() == "pivot_investigate")
    inv.trigger()                          # closes the drill dialog, opens pivot
    assert got == ["evil.exe"]

    # a too-short selection offers no pivot action
    cur.setPosition(0)
    cur.setPosition(2, QTextCursor.MoveMode.KeepAnchor)
    dlg2 = _EvidenceDialog(m, "x", "ab cd ef")
    c2 = dlg2._text.textCursor()
    c2.setPosition(0)
    c2.setPosition(2, QTextCursor.MoveMode.KeepAnchor)
    dlg2._text.setTextCursor(c2)
    assert not any(a.objectName() == "pivot_investigate"
                   for a in dlg2._build_text_menu().actions())
    dlg2.close()


def test_chained_pivot_from_within_results_does_not_break_state(qapp, ui_case):
    m, cid = ui_case
    opened = []

    def handler(v):
        d = PivotDialog(m, cid, v)
        d._worker.wait()
        qapp.processEvents()
        opened.append(d)

    set_pivot_handler(handler)

    first = PivotDialog(m, cid, "evil.exe")
    first._worker.wait()
    qapp.processEvents()

    # pivot again from a value shown inside the first dialog
    ram_idx = next(i for i in range(first._tabs.count())
                   if first._tabs.tabText(i).startswith("RAM"))
    table = first._tabs.widget(ram_idx).findChild(ResultsTable)
    menu = table.build_pivot_menu("hijack.dll")
    next(a for a in menu.actions() if a.objectName() == "pivot_investigate").trigger()

    assert len(opened) == 1
    chained = opened[0]
    assert chained._tabs.count() >= 1          # rendered fine
    # the first dialog is untouched
    assert first._tabs.count() >= 1
    assert first._value == "evil.exe" and chained._value == "hijack.dll"
    first.close()
    chained.close()
