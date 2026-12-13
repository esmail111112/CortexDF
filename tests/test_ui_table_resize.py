"""Table-column resize audit: headers must be draggable (Interactive), not
locked to Stretch/Fixed. Regression coverage for the Evidence list's "File
name" column, which used to be pinned to ResizeMode.Stretch (undraggable) on
every reload -- and a smoke check across a few of the more heavily-used
result tables (RAM Processes, Log Events, Timeline)."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication, QHeaderView  # noqa: E402

from app.core.models import AcquisitionInput  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


def _all_interactive(table) -> bool:
    header = table.horizontalHeader()
    return all(
        header.sectionResizeMode(c) == QHeaderView.ResizeMode.Interactive
        for c in range(table.columnCount())
    )


def test_evidence_list_file_name_column_is_draggable(qapp, manager, make_file):
    from app.ui.evidence_panel import EvidencePanel

    case = manager.create_case("resize audit", "", "inv")
    manager.import_evidence(
        case.case_id, make_file(2048, name="a_very_long_evidence_file_name.raw"),
        "RAM", AcquisitionInput(),
    )
    panel = EvidencePanel(manager)
    panel.set_case(case.case_id)
    panel.refresh()

    header = panel._table.horizontalHeader()
    for col in range(panel._table.columnCount()):
        assert header.sectionResizeMode(col) == QHeaderView.ResizeMode.Interactive, (
            f"column {col} is not freely resizable"
        )
    # dragging it wider must actually stick (nothing re-locks it afterward)
    panel._table.setColumnWidth(1, 500)
    panel.refresh()
    assert header.sectionResizeMode(1) == QHeaderView.ResizeMode.Interactive


def test_ram_processes_table_header_is_interactive(qapp, manager, make_file):
    from app.ui.ram_analysis_panel import RamAnalysisPanel

    case = manager.create_case("ram resize", "", "inv")
    ev = manager.import_evidence(
        case.case_id, make_file(2048, name="mem.raw"), "RAM", AcquisitionInput()
    )
    panel = RamAnalysisPanel(manager, ev.evidence_id)
    assert _all_interactive(panel._processes.table)


def test_log_events_table_header_is_interactive(qapp, manager, make_file):
    from app.ui.log_analysis_panel import LogAnalysisPanel

    case = manager.create_case("log resize", "", "inv")
    ev = manager.import_evidence(
        case.case_id, make_file(2048, name="events.evtx"), "Logs", AcquisitionInput()
    )
    panel = LogAnalysisPanel(manager, ev.evidence_id)
    assert _all_interactive(panel._events.table)


def test_timeline_table_header_is_interactive(qapp, manager):
    from app.ui.timeline_panel import TimelinePanel

    case = manager.create_case("timeline resize", "", "inv")
    panel = TimelinePanel(manager, case.case_id)
    assert _all_interactive(panel._table.table)
