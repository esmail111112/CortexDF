"""IOC panel resize / scaling -- the reproduced defect and its fix.

Reproduced headlessly before the fix, with realistic IOCs (a 2,400-char
encoded PowerShell command line, a long path) and the correlation finding that
quotes them:
  * the panel could not be made narrower than 965 px: the paged table's
    "rows 1-200 of N · page 1 of M" label (unwrapped, ~455 px) + Prev/Next set
    the table's minimum width, which pinned the splitter;
  * the Value column auto-sized to 31,674 px, pushing the other columns out of
    view;
  * the finding card quoting the command line was 38,426 px wide.
Same pattern as tests/test_ui_dialog_geometry.py (offscreen, real layouts).
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import (  # noqa: E402
    QApplication, QHeaderView, QSizePolicy, QSplitter, QVBoxLayout, QWidget,
)

from app.core.correlator import TOOL_TAG  # noqa: E402
from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.finding_card import FindingCard  # noqa: E402
from app.ui.ioc_panel import IocPanel  # noqa: E402
from app.ui.results_table import _MAX_AUTO_COLUMN_WIDTH  # noqa: E402

LONG_CMD = "powershell.exe -NoP -W Hidden -Enc " + "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA" * 60
LONG_PATH = "C:\\Users\\victim\\AppData\\Local\\Temp\\" + "\\".join(f"d{i:03d}" for i in range(40)) + "\\payload.exe"
EXPANDING = QSizePolicy.Policy.Expanding


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture()
def ioc_case(manager):
    cid = manager.create_case("ioc resize", "", "inv").case_id
    values = [("COMMAND_LINE", LONG_CMD), ("FILE_PATH", LONG_PATH)] + \
        [("IP_ADDRESS", f"203.0.113.{i}") for i in range(1, 250)]
    for t, v in values:
        manager.db.execute(
            "INSERT INTO IOCs (case_id, ioc_type, value, first_seen, last_seen, "
            "source_count, built_at) VALUES (?, ?, ?, '2026-08-24T10:00:00.000000Z', "
            "'2026-08-24T10:05:00.000000Z', 2, '2026-08-24T10:10:00Z')", (cid, t, v))
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.TIMELINE, severity=FindingSeverity.WARNING,
        title=f"Cross-source correlation: command line {LONG_CMD} seen in RAM and logs",
        summary=f"value {LONG_CMD}", details={"value": LONG_CMD}, source_reference=TOOL_TAG))
    return cid


def _host(panel, w, h):
    host = QWidget()
    lay = QVBoxLayout(host)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.addWidget(panel)
    host.resize(w, h)
    host.show()
    QApplication.processEvents()
    return host


def test_ioc_panel_and_its_container_expand(qapp, manager, ioc_case):
    panel = IocPanel(manager, ioc_case)
    assert panel.sizePolicy().horizontalPolicy() == EXPANDING
    assert panel.sizePolicy().verticalPolicy() == EXPANDING
    right = panel.findChild(QSplitter).widget(1)
    assert right.sizePolicy().horizontalPolicy() == EXPANDING
    assert panel.maximumWidth() > panel.minimumWidth()          # never pinned


def test_ioc_panel_shrinks_and_grows_with_its_window(qapp, manager, ioc_case):
    panel = IocPanel(manager, ioc_case)
    host = _host(panel, 1400, 900)
    table = panel._table.table
    wide = table.viewport().width()

    host.resize(760, 560)
    QApplication.processEvents()
    assert panel.width() == 760, "the panel refused to shrink (was pinned at 965 px)"
    narrow = table.viewport().width()
    assert narrow < wide - 400

    host.resize(1600, 900)
    QApplication.processEvents()
    assert panel.width() == 1600
    assert table.viewport().width() > wide                  # grows back, fills the space
    assert panel.minimumSizeHint().width() < 760
    host.close()


def test_long_ioc_values_do_not_blow_out_the_value_column(qapp, manager, ioc_case):
    panel = IocPanel(manager, ioc_case)
    host = _host(panel, 1400, 900)
    table = panel._table.table
    widths = [table.columnWidth(c) for c in range(table.columnCount() - 1)]
    assert max(widths) <= _MAX_AUTO_COLUMN_WIDTH             # was 31,674 px
    header = table.horizontalHeader()
    assert header.sectionResizeMode(1) == QHeaderView.ResizeMode.Interactive
    assert header.stretchLastSection()
    # the full value is still one hover / drill-through away
    value_col = panel._table.col_offset + 1      # after the "Demoted" tag column
    cells = [table.item(r, value_col) for r in range(table.rowCount())]
    assert any(c and c.toolTip() == LONG_CMD for c in cells)
    host.close()


def test_pager_label_wraps_instead_of_setting_the_minimum_width(qapp, manager, ioc_case):
    panel = IocPanel(manager, ioc_case)
    host = _host(panel, 1400, 900)
    assert panel._table._count.wordWrap()
    assert panel._table._nav.minimumSizeHint().width() < 400   # was 683
    host.close()


def test_finding_card_with_an_unbroken_ioc_token_stays_narrow(qapp):
    f = Finding(case_id="CASE-x", category=FindingCategory.TIMELINE,
                severity=FindingSeverity.WARNING,
                title=f"Cross-source correlation: command line {LONG_CMD}",
                summary=LONG_CMD, details={"value": LONG_CMD}, source_reference=TOOL_TAG)
    card = FindingCard(f, start_expanded=True)
    assert card.minimumSizeHint().width() < 600               # was 38,426 px
    # the selectable detail value keeps the exact text (no break characters)
    from PySide6.QtWidgets import QLabel
    values = [lbl for lbl in card.findChildren(QLabel) if lbl.text() == LONG_CMD]
    assert values and values[0].toolTip() == LONG_CMD
    card.deleteLater()
