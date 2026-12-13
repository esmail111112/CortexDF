"""Item 1: default priority ordering + neutral known-port tags in ResultsTable."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtGui import QColor  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.ram_analyzer import RamAnalyzer  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.log_analysis_panel import LogAnalysisPanel  # noqa: E402
from app.ui.ram_analysis_panel import RamAnalysisPanel  # noqa: E402
from app.ui.results_table import (  # noqa: E402
    TAG_FINDING,
    TAG_PORT,
    ResultsTable,
    RowTag,
)
from tests.conftest import FakeVolatilityRunner, install_fake_evtx  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


# ---------------------------------------------------------------- ResultsTable
def _records(rows):
    """rows: list of (cells_tuple, tag_or_none). haystacks/choices minimal."""
    out = []
    for cells, _tag in rows:
        out.append((list(cells), [str(c) for c in cells], {}))
    return out


def test_default_order_floats_tagged_rows_but_keeps_original_order_within_tier(qapp):
    def tagger(rec):
        n = rec[0][0]
        if n == "A":
            return RowTag("SMB", TAG_PORT)
        if n == "B":
            return RowTag("Warn", TAG_FINDING, severity="WARNING")
        return None

    t = ResultsTable(["name", "seq"], tag=tagger)
    recs = _records([(("C", 1), None), (("A", 2), None), (("D", 3), None),
                     (("B", 4), None), (("A", 5), None)])
    t.set_records(recs)

    col0 = [t.table.item(r, 1).text() for r in range(t.table.rowCount())]  # 'name' now col 1
    # tier 0 (finding) -> B ; tier 1 (port) -> A, A (original order) ; tier 2 -> C, D
    assert col0 == ["B", "A", "A", "C", "D"]


def test_tag_column_added_only_when_tagger_present(qapp):
    plain = ResultsTable(["x", "y"])
    tagged = ResultsTable(["x", "y"], tag=lambda rec: None)
    assert plain.table.columnCount() == 2
    assert tagged.table.columnCount() == 3
    assert tagged.table.horizontalHeaderItem(0).text() == "Tag"


def test_manual_header_sort_overrides_the_default(qapp):
    t = ResultsTable(["name", "n"], tag=lambda rec: (
        RowTag("p", TAG_PORT) if rec[0][0] == "z" else None))
    t.set_records(_records([(("z", 3), None), (("a", 1), None), (("m", 2), None)]))
    # default: z floated to top
    assert [t.table.item(r, 1).text() for r in range(3)] == ["z", "a", "m"]
    # click the "n" column (section 2 = data col 1)
    t._on_header_clicked(2)
    assert [t.table.item(r, 2).text() for r in range(3)] == ["1", "2", "3"]


def test_finding_tag_uses_severity_colour_port_tag_uses_neutral(qapp):
    t = ResultsTable(["x"], tag=lambda rec: (
        RowTag("Warn", TAG_FINDING, severity="WARNING") if rec[0][0] == "f"
        else RowTag("HTTPS", TAG_PORT)))
    t.set_records(_records([(("f",), None), (("p",), None)]))
    tags = {t.table.item(r, 1).text(): t.table.item(r, 0) for r in range(2)}
    warn_item = tags["f"]
    port_item = tags["p"]
    assert warn_item.foreground().color() == QColor(theme.severity_color("WARNING"))
    assert theme.severity_style("WARNING").icon in warn_item.text()
    assert port_item.foreground().color() == QColor(theme.neutral_tag_style().fg)
    assert port_item.text() == "HTTPS"          # neutral: name only, no warn icon
    # neutral colour must NOT be any severity colour
    neutral = theme.neutral_tag_style().fg
    assert neutral not in {
        theme.severity_color("INFO"),
        theme.severity_color("WARNING"),
        theme.severity_color("CRITICAL"),
    }


# ------------------------------------------------------------ RAM network table
def test_ram_network_known_ports_tagged_and_floated(qapp, manager, ram_evidence):
    manager._ram_analyzer = RamAnalyzer(
        manager.db, manager.data_root, actor="tester", runner=FakeVolatilityRunner()
    )
    manager.run_ram_analysis(ram_evidence.evidence_id)
    panel = RamAnalysisPanel(manager, ram_evidence.evidence_id)

    tbl = panel._network.table
    assert tbl.horizontalHeaderItem(0).text() == "Service"
    tags = [tbl.item(r, 0).text() for r in range(tbl.rowCount())]

    # some known-service rows exist (fixture has local ports 80, 135, 139, 445, 902)
    assert any(tags), "expected at least one known-service tag"
    assert "SMB" in tags  # port 445
    # every tagged row comes before every untagged row (default order)
    first_untagged = next((i for i, tg in enumerate(tags) if not tg), len(tags))
    assert all(tags[i] for i in range(first_untagged))
    assert not any(tags[i] for i in range(first_untagged, len(tags)))

    # processes table is untouched -- no tag column
    assert panel._processes.table.horizontalHeaderItem(0).text() == "PID"


# ------------------------------------------------------------ Log events table
def test_log_events_rule_flagged_filter(qapp, manager, log_evidence, monkeypatch):
    """The Log_Events table is paged now (30k+ rows on the real case), so the old
    client-side float-the-flagged-rows-to-the-top is gone -- a paged chronological
    view can't reorder across pages. The "Rule-flagged only" filter isolates the
    rows a WARNING/CRITICAL finding cites; the findings themselves are shown in
    full in the Findings zone beside the table."""
    install_fake_evtx(monkeypatch)
    manager.run_log_analysis(log_evidence.evidence_id)
    panel = LogAnalysisPanel(manager, log_evidence.evidence_id)

    tbl = panel._events
    assert tbl._pager is not None
    assert tbl.table.horizontalHeaderItem(0).text() == "Source"   # no tag column
    total = tbl._total

    flagged_total = manager.log_events_count(
        log_evidence.evidence_id, flagged=True)
    assert 0 < flagged_total < total

    combo = tbl.filter._combos["flagged"]
    combo.setCurrentIndex(combo.findData("1"))
    assert tbl._total == flagged_total
    assert tbl.table.rowCount() == flagged_total
