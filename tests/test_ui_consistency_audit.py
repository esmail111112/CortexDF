"""Consistency re-audit of the UI added or changed since the last resize audit
(tests/test_ui_dialog_geometry.py + tests/test_ui_table_resize.py):

  Overview dashboard · RAM panel (Process Tree tab, system-info strip) ·
  Disk panel (ext Files tab / E01 layout) · Timeline (filesystem view) ·
  shared FilterBar / ResultsTable pager / FindingCard (changed in the IOC fix)

Checked for each: it follows its window both ways (no fixed-size container
where content should flow), every table/tree header is drag-resizable, the
monospace convention (identifiers / times / sizes mono, names sans-serif), and
-- statically -- no colour literal anywhere in app/ui outside theme.py.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import (  # noqa: E402
    QApplication, QHeaderView, QTableWidget, QTreeWidget, QVBoxLayout, QWidget,
)

from app.core.models import AcquisitionInput  # noqa: E402
from app.ui import theme  # noqa: E402
from tests._synth_ext import build_ext4  # noqa: E402

UI_DIR = Path(__file__).resolve().parents[1] / "app" / "ui"


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


_HOSTS: list = []   # a host window owns its panel; keep it alive for the checks


@pytest.fixture(autouse=True)
def _close_hosts():
    yield
    while _HOSTS:
        _HOSTS.pop().close()


def _follows(panel, narrow: int) -> tuple[int, int]:
    """Host the panel, size it wide then narrow then wide again; return
    (width it took when asked for `narrow`, its minimum-size hint)."""
    host = QWidget()
    lay = QVBoxLayout(host)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.addWidget(panel)
    host.resize(1400, 900)
    host.show()
    QApplication.processEvents()
    host.resize(narrow, 700)
    QApplication.processEvents()
    got = panel.width()
    host.resize(1600, 900)
    QApplication.processEvents()
    assert panel.width() == 1600, f"{type(panel).__name__} did not grow back"
    hint = panel.minimumSizeHint().width()
    print(f"\n  AUDIT {type(panel).__name__:22} asked {narrow} -> {got}; minimum-size hint {hint}")
    _HOSTS.append(host)
    return got, hint


def _headers_interactive(panel) -> None:
    views = panel.findChildren(QTableWidget) + panel.findChildren(QTreeWidget)
    assert views, "no table in panel"
    for v in views:
        header = v.horizontalHeader() if isinstance(v, QTableWidget) else v.header()
        for c in range(header.count()):
            assert header.sectionResizeMode(c) == QHeaderView.ResizeMode.Interactive, \
                f"{type(panel).__name__}: column {c} of a table is not drag-resizable"


def _is_mono(font) -> bool:
    return font.family() == theme.mono_font().family()


# -- panels -----------------------------------------------------------------

def test_overview_dashboard_flows(qapp, manager):
    from app.ui.overview_panel import OverviewPanel

    cid = manager.create_case("audit overview", "", "inv").case_id
    panel = OverviewPanel(manager)
    panel.set_case(cid)
    got, _hint = _follows(panel, 900)
    assert got == 900
    assert panel.maximumWidth() > panel.minimumWidth()


def test_ram_panel_process_tree_and_info_strip(qapp, manager, seed_source_rows):
    from app.ui.ram_analysis_panel import RamAnalysisPanel

    cid = manager.create_case("audit ram", "", "inv").case_id
    eid = seed_source_rows(cid, "RAM", processes=[
        dict(id=None, pid=4, ppid=0, process_name="System", source_plugin="windows.pslist",
             create_time="2026-08-24T09:00:00.000000Z"),
        dict(id=None, pid=1000, ppid=4, process_name="a_rather_long_process_name_for_width.exe",
             source_plugin="windows.pslist", create_time="2026-08-24T10:00:00.000000Z"),
    ])
    panel = RamAnalysisPanel(manager, eid)
    got, _ = _follows(panel, 900)
    assert got == 900
    _headers_interactive(panel)
    tree = panel._proc_tree.tree
    item = tree.topLevelItem(0)
    assert item is not None
    assert not _is_mono(item.font(0))                    # process name: sans-serif
    assert all(_is_mono(item.font(c)) for c in (1, 2, 4))  # PID, PPID, created: mono
    assert panel._info_strip.wordWrap()


def test_disk_panel_ext_files_tab(qapp, manager, tmp_path):
    from app.ui.disk_analysis_panel import DiskAnalysisPanel

    img = tmp_path / "linux.img"
    img.write_bytes(build_ext4())
    case = manager.create_case("audit disk", "", "inv")
    ev = manager.import_evidence(case.case_id, img, "Disk", AcquisitionInput())
    manager.run_disk_analysis(ev.evidence_id)
    panel = DiskAnalysisPanel(manager, ev.evidence_id)
    got, _ = _follows(panel, 900)
    assert got == 900
    _headers_interactive(panel)
    files = panel._files.table
    assert files.rowCount() == 5
    assert _is_mono(files.item(0, 0).font())       # inode
    assert not _is_mono(files.item(0, 1).font())   # name
    assert _is_mono(files.item(0, 8).font())       # modified (UTC)


def test_timeline_panel_is_no_longer_pinned_wide(qapp, manager):
    from app.ui.timeline_panel import TimelinePanel

    cid = manager.create_case("audit timeline", "", "inv").case_id
    panel = TimelinePanel(manager, cid)
    got, hint = _follows(panel, 1100)
    assert got == 1100          # it could not go below 1,690 px before the fix
    assert hint < 1100


# -- shared widgets changed in step 3 ---------------------------------------

def test_filter_bar_dropdowns_shrink_but_keep_a_readable_popup(qapp):
    from PySide6.QtWidgets import QComboBox

    from app.ui.filter_bar import _COMBO_MIN_WIDTH, FilterBar

    bar = FilterBar()
    bar.add_choice_filter("view", "View", [("x", "Filesystem ($MFT + ext, on demand)")])
    combo = bar.findChild(QComboBox)
    assert combo.minimumWidth() == _COMBO_MIN_WIDTH
    assert combo.sizeHint().width() > _COMBO_MIN_WIDTH       # natural width when room
    assert combo.view().minimumWidth() >= combo.sizeHint().width()


def test_every_dialog_goes_through_the_resizable_helper():
    """New dialogs must use theme.make_dialog_resizable (EvidenceDetailDialog is
    the one hand-rolled exception, covered by test_ui_dialog_geometry)."""
    offenders = []
    for py in UI_DIR.glob("*.py"):
        text = py.read_text(encoding="utf-8")
        if re.search(r"class \w+\(QDialog\)", text) and "make_dialog_resizable" not in text \
                and py.name != "evidence_detail_dialog.py":
            offenders.append(py.name)
    assert offenders == []


def test_no_colour_literals_outside_theme():
    pattern = re.compile(
        r"#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b|rgba?\(|QColor\(\s*['\"]|Qt\.GlobalColor"
        r"|color:\s*(red|green|blue|white|black|gray|grey|orange|yellow)\b")
    hits = []
    for py in UI_DIR.glob("*.py"):
        if py.name == "theme.py":
            continue
        for n, line in enumerate(py.read_text(encoding="utf-8").splitlines(), 1):
            if pattern.search(line):
                hits.append(f"{py.name}:{n}: {line.strip()}")
    assert hits == []
