"""The triage dashboard: what an investigator sees before clicking anything.

Cards are ordered by risk band and score so the case most worth opening is at
the top, and a case with no risk score says "Not yet assessed" and sorts after
every assessed one -- it must never look like a checked-and-harmless case.

The per-card data (band, top finding, evidence count, last analysis) comes from
ONE batched read; test_dashboard_load_does_not_scale_with_case_count is what
keeps it that way.
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication, QLabel  # noqa: E402

from app.core.case_summary import SORT_ACTIVITY, SORT_PRIORITY  # noqa: E402
from app.core.models import CaseStatus  # noqa: E402
from app.core.risk import RiskComponent, RiskResult  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.case_card import NOT_ASSESSED_TEXT, CaseCard  # noqa: E402
from app.ui.case_dashboard import CaseDashboard  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def _score(manager, case_id, total, band):
    """Store a risk score the way Stage 7 does, without re-running scoring."""
    manager._risk.add(RiskResult(
        case_id=case_id, total_score=total, band=band,
        computed_at="2026-08-24T11:00:00.000000Z",
        components=[RiskComponent(component_key="TEST", points=total,
                                  reason="fixture")]))


@pytest.fixture()
def cases(manager):
    """Four cases spanning the states a card has to render."""
    ids = {}
    for title in ("high case", "low case", "unassessed case", "archived case"):
        ids[title] = manager.create_case(title, "", "Investigator").case_id
    _score(manager, ids["high case"], 82, "HIGH")
    _score(manager, ids["low case"], 7, "LOW")
    _score(manager, ids["archived case"], 50, "ELEVATED")
    manager.archive_case(ids["archived case"])
    manager.set_case_status(ids["low case"], CaseStatus.IN_PROGRESS)
    return manager, ids


# -- card rendering --------------------------------------------------------

def test_a_card_shows_the_whole_summary(qapp, cases, make_file):
    from app.core.findings import Finding, FindingCategory, FindingSeverity
    from app.core.models import AcquisitionInput
    m, ids = cases
    cid = ids["high case"]
    m.import_evidence(cid, make_file(2048, name="memory.raw"), "RAM",
                      AcquisitionInput())
    m._findings.add(Finding(
        case_id=cid, category=FindingCategory.RAM, severity=FindingSeverity.CRITICAL,
        title="psscan found 51 more processes than pslist", summary="", details={},
        source_reference="test"))

    dash = CaseDashboard(m)
    card = dash.card_for(cid)
    assert card is not None
    assert card._id_lbl.full_text == cid
    assert card._title_lbl.full_text == "high case"
    assert card._who_lbl.text() == "Investigator"
    assert card._status_badge.text() == "Open"
    assert "psscan found 51 more processes" in card._finding_lbl.full_text
    assert "1 evidence item" in card._meta_lbl.full_text
    # the band badge reuses the Risk & MITRE colour for that band
    from app.ui.risk_banner import band_color
    labels = [w.text() for w in card._risk_box.findChildren(QLabel)]
    assert "HIGH" in labels and "82" in labels
    styles = [w.styleSheet() for w in card._risk_box.findChildren(QLabel)]
    assert any(band_color("HIGH") in s for s in styles)


def test_an_unassessed_case_says_so_instead_of_showing_a_band(qapp, cases):
    m, ids = cases
    dash = CaseDashboard(m)
    card = dash.card_for(ids["unassessed case"])
    texts = [w.text() for w in card._risk_box.findChildren(QLabel)]
    assert texts == [NOT_ASSESSED_TEXT]
    assert not card.summary.is_assessed
    assert "No findings recorded yet." in card._finding_lbl.full_text
    assert "never analysed" in card._meta_lbl.full_text


def test_an_archived_case_is_marked_and_hidden_by_default(qapp, cases):
    m, ids = cases
    dash = CaseDashboard(m)
    assert ids["archived case"] not in dash.visible_case_ids()

    dash.set_show_archived(True)
    assert ids["archived case"] in dash.visible_case_ids()
    card = dash.card_for(ids["archived case"])
    badges = [w.text() for w in card.findChildren(QLabel)]
    assert "ARCHIVED" in badges
    assert card.summary.is_archived


@pytest.mark.parametrize("status", CaseStatus.ALL)
def test_every_status_renders_its_own_badge(qapp, manager, status):
    cid = manager.create_case(f"status {status}", "", "inv").case_id
    if status != CaseStatus.OPEN:
        manager.set_case_status(cid, status)
    dash = CaseDashboard(manager)
    card = dash.card_for(cid)
    assert card._status_badge.text() == CaseStatus.label(status)
    # workflow status never borrows a severity colour
    from app.ui.theme import severity_color
    sheet = card._status_badge.styleSheet()
    for severity in ("INFO", "WARNING", "CRITICAL"):
        assert severity_color(severity) not in sheet


# -- ordering --------------------------------------------------------------

def test_cases_are_ordered_worst_first_with_unassessed_last(qapp, cases):
    m, ids = cases
    dash = CaseDashboard(m)
    dash.set_show_archived(True)
    assert dash.visible_case_ids() == [
        ids["high case"], ids["archived case"], ids["low case"],
        ids["unassessed case"]]


def test_score_breaks_ties_within_a_band(manager):
    from app.core.case_summary import sort_summaries
    a = manager.create_case("a", "", "inv").case_id
    b = manager.create_case("b", "", "inv").case_id
    _score(manager, a, 41, "ELEVATED")
    _score(manager, b, 74, "ELEVATED")
    order = [s.case_id for s in sort_summaries(manager.case_dashboard())]
    assert order[:2] == [b, a]


def test_the_sort_can_be_switched_to_recent_activity(qapp, cases):
    m, ids = cases
    dash = CaseDashboard(m)
    assert dash.sort_choice() == SORT_PRIORITY
    assert dash.set_sort(SORT_ACTIVITY)
    by_activity = dash.visible_case_ids()
    assert set(by_activity) == {ids["high case"], ids["low case"],
                                ids["unassessed case"]}
    summaries = {s.case_id: s for s in m.case_dashboard()}
    expected = sorted(by_activity,
                      key=lambda c: summaries[c].last_activity, reverse=True)
    assert by_activity == expected


# -- filtering -------------------------------------------------------------

def test_filtering_by_status(qapp, cases):
    m, ids = cases
    dash = CaseDashboard(m)
    combo = dash.filter._combos["status"]
    combo.setCurrentIndex(combo.findData(CaseStatus.IN_PROGRESS))
    assert dash.visible_case_ids() == [ids["low case"]]
    combo.setCurrentIndex(combo.findData(CaseStatus.OPEN))
    assert ids["low case"] not in dash.visible_case_ids()
    assert ids["high case"] in dash.visible_case_ids()


def test_filtering_by_risk_band(qapp, cases):
    m, ids = cases
    dash = CaseDashboard(m)
    band = dash.filter._combos["band"]
    band.setCurrentIndex(band.findData("HIGH"))
    assert dash.visible_case_ids() == [ids["high case"]]
    band.setCurrentIndex(band.findData("__none__"))
    assert dash.visible_case_ids() == [ids["unassessed case"]]


def test_the_text_filter_still_works(qapp, cases):
    m, ids = cases
    dash = CaseDashboard(m)
    dash.filter._search.setText("unassessed")
    assert dash.visible_case_ids() == [ids["unassessed case"]]


# -- actions ---------------------------------------------------------------

def test_a_status_change_shows_on_the_card_immediately(qapp, cases):
    from app.ui.main_window import MainWindow
    m, ids = cases
    window = MainWindow(m)
    cid = ids["high case"]
    window._set_status(cid, CaseStatus.PAUSED)
    card = window._dashboard.card_for(cid)
    assert card._status_badge.text() == "Paused"
    assert m.get_case(cid).status == CaseStatus.PAUSED
    window.close()


def test_close_and_archive_from_the_menu_updates_the_dashboard(qapp, cases, monkeypatch):
    from PySide6.QtWidgets import QMessageBox
    from app.ui.main_window import MainWindow
    m, ids = cases
    monkeypatch.setattr(QMessageBox, "question",
                        staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes))
    window = MainWindow(m)
    cid = ids["low case"]
    window._close_and_archive(cid)

    case = m.get_case(cid)
    assert case.status == CaseStatus.CLOSED and case.is_archived
    assert cid not in window._dashboard.visible_case_ids()   # archived: hidden
    window._dashboard.set_show_archived(True)
    assert window._dashboard.card_for(cid)._status_badge.text() == "Closed"
    window.close()


def test_archiving_from_the_menu_is_reflected_immediately(qapp, cases, monkeypatch):
    from PySide6.QtWidgets import QMessageBox
    from app.ui.main_window import MainWindow
    m, ids = cases
    monkeypatch.setattr(QMessageBox, "question",
                        staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes))
    window = MainWindow(m)
    cid = ids["high case"]
    window._archive(cid, True)
    assert cid not in window._dashboard.visible_case_ids()
    window._archive(cid, False)
    assert cid in window._dashboard.visible_case_ids()
    window.close()


# -- batching --------------------------------------------------------------

def test_dashboard_load_does_not_scale_with_case_count(qapp, manager):
    """The whole point of dashboard_rows(): a card grid that queried per card
    would be N x fields queries. Loading 3 cases and 30 must cost the same."""
    counts = []
    for target in (3, 30):
        while len(manager.list_cases(include_archived=True)) < target:
            manager.create_case(f"case {target}", "", "inv")
        queries = []
        real = manager.db.query_all
        manager.db.query_all = lambda sql, params=(), _r=real: (
            queries.append(sql), _r(sql, params))[1]
        try:
            summaries = manager.case_dashboard()
        finally:
            manager.db.query_all = real
        assert len(summaries) == target
        counts.append(len(queries))
    assert counts[0] == counts[1], (
        f"{counts[0]} queries for 3 cases but {counts[1]} for 30 -- the "
        "dashboard is querying per case")
    assert counts[0] <= 8, f"{counts[0]} queries is more batching than expected"


# -- layout ----------------------------------------------------------------

def test_a_long_finding_title_does_not_pin_the_pane_wide(qapp, manager):
    """The IOC panel resize defect, one layer up: a one-line QLabel reports its
    FULL text width as its minimum, so a single long finding title would set
    the minimum width of the card, the dashboard and the whole left pane
    (measured at 1,384 px before this was fixed)."""
    from app.core.findings import Finding, FindingCategory, FindingSeverity
    long_title = ("psscan recovered 51 more processes than pslist, which can "
                  "indicate processes hidden from the active list (DKOM) and "
                  "warrants a closer look at the process list")
    cid = manager.create_case(
        "a case with a deliberately long and descriptive title", "", "inv").case_id
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.RAM, severity=FindingSeverity.CRITICAL,
        title=long_title, summary="", details={}, source_reference="test"))

    dash = CaseDashboard(manager)
    card = dash.card_for(cid)
    assert card.minimumSizeHint().width() < 560
    assert dash.minimumSizeHint().width() < 760

    # and nothing is lost: the full text is still readable
    assert card._finding_lbl.full_text.endswith("process list")
    assert long_title in card._finding_lbl.toolTip()


def test_the_card_elides_what_it_draws_but_keeps_the_text(qapp, manager):
    from app.ui.case_card import ElidingLabel
    label = ElidingLabel("a" * 400)
    label.resize(120, 20)
    assert label.full_text == "a" * 400
    assert len(label.text()) < len(label.full_text)      # drawn text is elided
    assert label.minimumWidth() <= 80
