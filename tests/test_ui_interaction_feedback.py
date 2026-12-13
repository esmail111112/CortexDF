"""Every clickable thing must show that it is clickable, and that it was clicked.

The audit this came from
------------------------
Going screen by screen, the shipped build gave **no** visual feedback on: table,
list and tree rows (no hover at all), tabs (no hover), checkboxes and radios
(unstyled indicators), tool buttons (no hover or pressed), sortable table
headers (no hover), dashboard cards (no hover -- the only way to learn a card
was clickable was to click it), and **nothing anywhere had a focus ring**, so a
keyboard user could not see where they were.

Buttons had hover and pressed already; everything else in that list did not.

These are static assertions against the generated stylesheet plus a live check
on the one widget that paints its own states in Python. Static is the right
level here: the question is whether a rule exists at all, and a rule that exists
is applied by Qt. It is also fast, which matters for something meant to be run
on every change.
"""

from __future__ import annotations

import os
import re

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtCore import QEvent, QPointF  # noqa: E402
from PySide6.QtGui import QEnterEvent  # noqa: E402

from app.ui import theme  # noqa: E402

PALETTES = [theme.palette_named(name) for name, _ in theme.available_themes()]
PALETTE_IDS = [p.name for p in PALETTES]

#: Controls a user points at or types into, and the states each must declare.
#: ``:focus`` is listed only where the control can actually take focus.
REQUIRED = {
    "QPushButton": (":hover", ":pressed", ":focus", ":disabled"),
    "QToolButton": (":hover", ":pressed", ":focus"),
    "QTabBar::tab": (":hover", ":selected"),
    "QLineEdit": (":hover", ":focus"),
    "QComboBox": (":hover", ":focus"),
    "QCheckBox::indicator": (":hover", ":checked"),
    "QRadioButton::indicator": (":hover", ":checked"),
    "QHeaderView::section": (":hover", ":pressed"),
    "QScrollBar::handle:vertical": (":hover", ":pressed"),
    "QMenu::item": (":selected",),
    "QMenuBar::item": (":selected",),
    "QSplitter::handle": (":hover",),
}

ROW_WIDGETS = ("QTableWidget::item", "QTableView::item", "QListWidget::item",
               "QTreeWidget::item", "QTreeView::item")


def _sheet(palette) -> str:
    return theme.build_stylesheet(palette)


def _has_rule(sheet: str, selector: str, state: str) -> bool:
    """Whether the sheet has a rule whose selector is ``selector`` + ``state``.

    Selectors are grouped with commas, so this looks for the pair anywhere in
    any selector list, not only at the start of a rule.
    """
    pattern = re.escape(selector) + r"(?:[:a-zA-Z!-]*)?" + re.escape(state)
    return re.search(pattern, sheet) is not None


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
@pytest.mark.parametrize("selector,states", sorted(REQUIRED.items()))
def test_every_interactive_control_declares_its_states(p, selector, states):
    sheet = _sheet(p)
    assert selector in sheet, f"{p.name}: nothing styles {selector} at all"
    missing = [s for s in states if not _has_rule(sheet, selector, s)]
    assert not missing, (
        f"{p.name}: {selector} has no {', '.join(missing)} rule -- that control "
        f"gives no feedback for those states")


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_table_and_list_rows_respond_to_the_cursor(p):
    """Rows are the most-clicked thing in the app and had no hover at all."""
    sheet = _sheet(p)
    hovered = [w for w in ROW_WIDGETS if _has_rule(sheet, w, ":hover")]
    assert hovered, "no table/list/tree row declares a hover state"
    assert len(hovered) == len(ROW_WIDGETS), (
        f"{p.name}: only {hovered} hover; missing "
        f"{set(ROW_WIDGETS) - set(hovered)}")
    assert p.row_hover in sheet


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_alternating_rows_use_the_dedicated_token(p):
    """The stripe was ``bg_panel``, which in light mode equalled the row itself."""
    sheet = _sheet(p)
    assert f"alternate-background-color: {p.row_alt}" in sheet


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_focus_is_visible_on_something_other_than_colour_alone(p):
    """A focus ring uses the accent border, so it survives a colour-blind user."""
    sheet = _sheet(p)
    focus_rules = re.findall(r"[^}]*:focus[^{]*\{[^}]*\}", sheet)
    assert focus_rules, "nothing in the stylesheet declares a focus state"
    assert any(p.accent in rule or p.accent_hover in rule for rule in focus_rules), (
        f"{p.name}: no focus rule uses the accent, so focus is not visible")


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_the_selected_tab_is_unmistakable(p):
    """Tabs are the app's main navigation; selection was a faint shade change."""
    sheet = _sheet(p)
    selected = re.search(r"QTabBar::tab:selected\s*\{([^}]*)\}", sheet)
    assert selected, "no rule for the selected tab"
    body = selected.group(1)
    assert p.accent in body, "the selected tab does not carry the accent"
    assert p.text_primary in body, "the selected tab's label is not the primary text"


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_disabled_controls_read_as_disabled(p):
    sheet = _sheet(p)
    for selector in ("QPushButton:disabled", "QLineEdit:disabled",
                     "QMenu::item:disabled"):
        assert selector in sheet, f"{p.name}: {selector} is not styled"
    disabled = re.findall(r"[^}]*:disabled[^{]*\{([^}]*)\}", sheet)
    assert any(p.text_faint in rule for rule in disabled)


# ------------------------------------------------ the widget that paints itself
@pytest.mark.parametrize("theme_name", ["dark", "light"])
def test_a_dashboard_card_has_three_distinct_visual_states(theme_name):
    """Resting, hovered and selected must all look different from each other.

    The card is the dashboard's primary control; before this pass hovering one
    did nothing at all.
    """
    from PySide6.QtWidgets import QApplication

    from app.core.case_summary import CaseSummary
    from app.core.models import Case
    from app.ui.case_card import CaseCard

    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, theme_name)
    try:
        summary = CaseSummary(case=Case(
            case_id="CASE-2026-0001", title="A case", description="",
            investigator_name="inv", created_at="2026-09-01T00:00:00.000000Z"))
        card = CaseCard(summary)

        resting = card.styleSheet()
        card.enterEvent(_enter_event())
        hovered = card.styleSheet()
        card.leaveEvent(QEvent(QEvent.Type.Leave))
        back_to_resting = card.styleSheet()
        card.set_selected(True)
        selected = card.styleSheet()

        assert resting == back_to_resting, "leaving the card did not restore it"
        assert hovered != resting, f"{theme_name}: hovering a card changes nothing"
        assert selected != hovered, "selected and hovered look identical"
        assert selected != resting
        assert theme.palette().accent in selected, (
            "selection does not use the accent")
        assert theme.palette().row_hover in hovered
        card.deleteLater()
    finally:
        theme.apply_theme(app, "dark")


def _enter_event() -> "QEnterEvent":
    """The real event type Qt delivers when the cursor arrives on a widget."""
    origin = QPointF(1.0, 1.0)
    return QEnterEvent(origin, origin, origin)
