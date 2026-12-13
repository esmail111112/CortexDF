"""The shared FindingsSection: ordering, header, empty state, reuse across panels."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.finding_card import FindingCard  # noqa: E402
from app.ui.findings_section import FindingsSection, sort_findings  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def _f(sev, title):
    return Finding(case_id="CASE-2026-0001", category=FindingCategory.RAM,
                   severity=sev, title=title)


def test_sort_findings_worst_first_then_title():
    items = [_f("INFO", "b info"), _f("CRITICAL", "z crit"),
             _f("WARNING", "a warn"), _f("INFO", "a info")]
    ordered = [f.title for f in sort_findings(items)]
    assert ordered == ["z crit", "a warn", "a info", "b info"]


def test_section_renders_cards_worst_first(qapp):
    sec = FindingsSection()
    sec.set_findings([_f("INFO", "summary"), _f("CRITICAL", "missing file"),
                      _f("WARNING", "rule hit")])
    cards = sec.findChildren(FindingCard)
    assert [c._finding.severity for c in cards] == ["CRITICAL", "WARNING", "INFO"]
    # header shows count + the highest severity's icon
    assert "(3)" in sec.title()
    assert theme.severity_style("CRITICAL").icon in sec.title()


def test_section_empty_state(qapp):
    sec = FindingsSection(empty_text="Nothing here yet.")
    sec.set_findings([])
    assert not sec.findChildren(FindingCard)
    assert sec.title() == "Findings"


def test_section_reused_by_all_three_panels(qapp, manager, ram_evidence, disk_evidence,
                                             log_evidence):
    from app.ui.disk_analysis_panel import DiskAnalysisPanel
    from app.ui.log_analysis_panel import LogAnalysisPanel
    from app.ui.ram_analysis_panel import RamAnalysisPanel

    for panel_cls, ev in (
        (RamAnalysisPanel, ram_evidence),
        (DiskAnalysisPanel, disk_evidence),
        (LogAnalysisPanel, log_evidence),
    ):
        panel = panel_cls(manager, ev.evidence_id)
        assert isinstance(panel._findings_section, FindingsSection)
        # findings zone is a sibling of the tabs inside a splitter, not a banner
        from PySide6.QtWidgets import QSplitter
        assert panel.findChildren(QSplitter)


def test_critical_and_warning_cards_start_expanded(qapp):
    sec = FindingsSection()
    sec.set_findings([_f("CRITICAL", "c"), _f("WARNING", "w"), _f("INFO", "i")])
    by_sev = {c._finding.severity: c for c in sec.findChildren(FindingCard)}
    assert by_sev["CRITICAL"]._details.isVisibleTo(by_sev["CRITICAL"])
    assert by_sev["WARNING"]._details.isVisibleTo(by_sev["WARNING"])
    assert not by_sev["INFO"]._details.isVisibleTo(by_sev["INFO"])
