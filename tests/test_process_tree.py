"""Process Tree -- pure tree construction (no Qt) plus the widget/filter wiring.

The awkward cases are the point: a memory snapshot's ppid graph is not a clean
forest. Parents have exited, pslist and psscan both report the same process, and
carved ppid values can form loops.
"""

from __future__ import annotations

import os

import pytest

from app.core.models import RamProcess
from app.core.process_tree import build_process_tree, flatten

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def P(pid, ppid, name, *, src="windows.pslist", ct=None, threads=None):
    return RamProcess(
        evidence_id=1, run_id=1, source_plugin=src, pid=pid, ppid=ppid,
        process_name=name, create_time=ct, threads=threads,
    )


def _by_label(tree):
    return {n.label: (d, n) for d, n in flatten(tree)}


# ------------------------------------------------------------------ nesting
def test_parent_child_nesting_and_depth():
    tree = build_process_tree([
        P(4, 0, "System"),
        P(88, 4, "smss.exe"),
        P(500, 4, "services.exe"),
        P(700, 500, "svchost.exe"),
        P(820, 700, "child.exe"),
    ])
    idx = _by_label(tree)
    assert idx["System (4)"][0] == 0
    assert idx["smss.exe (88)"][0] == 1
    assert idx["services.exe (500)"][0] == 1
    assert idx["svchost.exe (700)"][0] == 2
    assert idx["child.exe (820)"][0] == 3
    assert tree.max_depth == 4

    system = idx["System (4)"][1]
    assert [c.pid for c in system.children] == [88, 500]
    assert [c.pid for c in idx["services.exe (500)"][1].children] == [700]


def test_render_order_is_deterministic():
    rows = [P(500, 4, "services.exe"), P(4, 0, "System"), P(88, 4, "smss.exe")]
    first = [n.label for _, n in flatten(build_process_tree(rows))]
    second = [n.label for _, n in flatten(build_process_tree(list(reversed(rows))))]
    assert first == second == ["System (4)", "smss.exe (88)", "services.exe (500)"]


# ------------------------------------------------------------------ orphans
def test_orphaned_process_becomes_a_root_and_is_not_dropped():
    tree = build_process_tree([
        P(4, 0, "System"),
        P(900, 404, "orphan.exe"),      # ppid 404 is not in the snapshot
    ])
    labels = [n.label for _, n in flatten(tree)]
    assert "orphan.exe (900)" in labels          # not dropped
    orphan = _by_label(tree)["orphan.exe (900)"][1]
    assert orphan.is_orphan is True
    assert orphan in tree.roots
    assert tree.orphan_count == 2                # System (ppid 0) counts too


def test_self_parenting_and_null_ppid_do_not_crash():
    tree = build_process_tree([
        P(7, 7, "self.exe"),        # claims itself as parent
        P(9, None, "nullppid.exe"),
        P(None, 4, "nopid.exe"),
    ])
    labels = [n.label for _, n in flatten(tree)]
    assert labels == ["self.exe (7)", "nullppid.exe (9)", "nopid.exe (?)"]
    assert all(n.is_orphan for n in tree.roots)


def test_ppid_cycle_is_broken_rather_than_recursing_forever():
    tree = build_process_tree([P(10, 11, "a.exe"), P(11, 10, "b.exe")])
    assert tree.cycles_broken == 1
    labels = [n.label for _, n in flatten(tree)]
    assert sorted(labels) == ["a.exe (10)", "b.exe (11)"]   # both still present
    assert len(labels) == 2                                  # exactly once each


# ------------------------------------------------- pslist / psscan duplicates
def test_same_process_from_both_plugins_merges_into_one_node():
    tree = build_process_tree([
        P(4, 0, "System"),
        P(700, 4, "svchost.exe", src="windows.pslist", ct="2026-01-01T00:00:00.000000Z",
          threads=9),
        P(700, 4, "svchost.exe", src="windows.psscan", ct="2026-01-01T00:00:00.000000Z"),
    ])
    nodes = [n for _, n in flatten(tree) if n.pid == 700]
    assert len(nodes) == 1, "the same process must not appear twice"
    node = nodes[0]
    assert node.sources == ["pslist", "psscan"]
    assert node.source_label == "pslist + psscan"
    assert node.psscan_only is False
    assert node.row_count == 2
    assert node.threads == 9        # the richer pslist value survives the merge


def test_psscan_only_process_is_visible_not_silently_picked():
    tree = build_process_tree([
        P(4, 0, "System"),
        P(1200, 4, "hidden.exe", src="windows.psscan"),
    ])
    node = _by_label(tree)["hidden.exe (1200)"][1]
    assert node.sources == ["psscan"]
    assert node.source_label == "psscan only"
    assert node.psscan_only is True
    assert tree.psscan_only_count == 1


def test_same_pid_different_process_is_not_merged():
    """PID reuse / a carved remnant -- collapsing these would hide a real fact."""
    tree = build_process_tree([
        P(700, 4, "svchost.exe", ct="2026-01-01T00:00:00.000000Z"),
        P(700, 4, "malware.exe", src="windows.psscan",
          ct="2026-02-02T00:00:00.000000Z"),
    ])
    labels = sorted(n.label for _, n in flatten(tree))
    assert labels == ["malware.exe (700)", "svchost.exe (700)"]
    assert tree.node_count == 2


def test_counts_reflect_rows_versus_processes():
    tree = build_process_tree([
        P(4, 0, "System"),
        P(4, 0, "System", src="windows.psscan"),
        P(88, 4, "smss.exe"),
    ])
    assert tree.row_count == 3
    assert tree.node_count == 2


def test_empty_input_is_an_empty_tree():
    tree = build_process_tree([])
    assert tree.roots == [] and tree.node_count == 0 and tree.max_depth == 0


# ------------------------------------------------------------------ the widget
pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.ui import theme  # noqa: E402
from app.ui.process_tree_view import ProcessTreeView  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


SAMPLE = [
    P(4, 0, "System"),
    P(88, 4, "smss.exe"),
    P(500, 4, "services.exe"),
    P(700, 500, "svchost.exe"),
    P(700, 500, "svchost.exe", src="windows.psscan"),
    P(1200, 500, "hidden.exe", src="windows.psscan"),
    P(900, 404, "orphan.exe"),
]


def _visible_labels(view):
    out = []

    def walk(item):
        if not item.isHidden():
            out.append(item.text(0))
        for i in range(item.childCount()):
            walk(item.child(i))

    for i in range(view.tree.topLevelItemCount()):
        walk(view.tree.topLevelItem(i))
    return out


def test_widget_renders_the_tree_with_source_tags(qapp):
    view = ProcessTreeView()
    view.set_processes(SAMPLE)

    assert view.tree.topLevelItemCount() == 2          # System + orphan.exe
    labels = _visible_labels(view)
    assert labels.count("svchost.exe") == 1            # merged, not duplicated
    assert "hidden.exe" in labels and "orphan.exe" in labels

    sources = {}

    def walk(item):
        sources[item.text(0)] = item.text(3)
        for i in range(item.childCount()):
            walk(item.child(i))

    for i in range(view.tree.topLevelItemCount()):
        walk(view.tree.topLevelItem(i))
    assert sources["svchost.exe"] == "pslist + psscan"
    assert sources["hidden.exe"] == "psscan only"


def test_source_tag_uses_the_neutral_palette_not_a_severity_colour(qapp):
    from PySide6.QtGui import QColor

    view = ProcessTreeView()
    view.set_processes(SAMPLE)
    item = view.tree.topLevelItem(0)
    fg = item.foreground(3).color()
    assert fg == QColor(theme.neutral_tag_style().fg)
    for sev in ("INFO", "WARNING", "CRITICAL"):
        assert fg != QColor(theme.severity_color(sev))


def test_filter_bar_narrows_the_tree_and_keeps_ancestors(qapp):
    view = ProcessTreeView()
    view.set_processes(SAMPLE)

    view.filter._search.setText("hidden")
    visible = _visible_labels(view)
    assert "hidden.exe" in visible
    # ancestors stay so the match is readable in context
    assert "services.exe" in visible and "System" in visible
    # unrelated branches are hidden
    assert "smss.exe" not in visible and "orphan.exe" not in visible

    view.filter._search.setText("")
    assert set(_visible_labels(view)) >= {"System", "smss.exe", "orphan.exe"}


def test_filter_matches_on_pid_too(qapp):
    view = ProcessTreeView()
    view.set_processes(SAMPLE)
    view.filter._search.setText("1200")
    visible = _visible_labels(view)
    assert "hidden.exe" in visible
    assert "smss.exe" not in visible


def test_filter_with_no_match_says_so(qapp):
    view = ProcessTreeView()
    view.set_processes(SAMPLE)
    view.filter._search.setText("no-such-process")
    assert _visible_labels(view) == []
    assert "No process matches" in view._summary.text()


def test_summary_reports_orphans_and_psscan_only(qapp):
    view = ProcessTreeView()
    view.set_processes(SAMPLE)
    text = view._summary.text()
    assert "6 processes from 7 rows" in text
    assert "no parent in this snapshot" in text
    assert "seen only by psscan" in text


def test_ram_panel_exposes_the_tree_tab(qapp, manager, ram_evidence):
    from tests.conftest import FakeVolatilityRunner
    from app.core.ram_analyzer import RamAnalyzer
    from app.ui.ram_analysis_panel import RamAnalysisPanel

    manager._ram_analyzer = RamAnalyzer(
        manager.db, manager.data_root, actor="tester", runner=FakeVolatilityRunner())
    manager.run_ram_analysis(ram_evidence.evidence_id)

    panel = RamAnalysisPanel(manager, ram_evidence.evidence_id)
    names = [panel._tabs.tabText(i) for i in range(panel._tabs.count())]
    assert names == ["Processes", "Process tree", "Network", "DLLs",
                     "Command lines", "Runs / audit"]
    # the tree is built from the same rows the flat table shows
    assert panel._proc_tree.process_tree.row_count == len(
        manager.ram_processes(ram_evidence.evidence_id))
    assert panel._proc_tree.tree.topLevelItemCount() > 0
