"""The central theme module: loads, applies, and resolves severity consistently."""

from __future__ import annotations

import os
import re

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtGui import QFont  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.findings import FindingSeverity  # noqa: E402
from app.ui import theme  # noqa: E402

_HEX = re.compile(r"^#[0-9a-fA-F]{6}$")


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_apply_theme_sets_stylesheet_and_font(qapp):
    active = theme.apply_theme(qapp, "dark")
    assert active.name == "dark"
    assert len(qapp.styleSheet()) > 500
    assert "QWidget" in qapp.styleSheet()
    assert isinstance(qapp.font(), QFont)


def test_apply_theme_unknown_name_falls_back_to_dark(qapp):
    active = theme.apply_theme(qapp, "does-not-exist")
    assert active.name == "dark"


def test_light_palette_exists_for_future_switch(qapp):
    active = theme.apply_theme(qapp, "light")
    assert active.name == "light"
    theme.apply_theme(qapp, "dark")  # restore


@pytest.mark.parametrize("severity", [FindingSeverity.INFO, FindingSeverity.WARNING, FindingSeverity.CRITICAL])
def test_severity_style_is_populated(severity):
    style = theme.severity_style(severity)
    assert style.key == severity
    assert style.label == severity
    assert style.icon and style.icon.strip()
    assert _HEX.match(style.color)
    assert _HEX.match(style.bg)


def test_severity_colors_are_distinct():
    colors = {
        s: theme.severity_color(s)
        for s in (FindingSeverity.INFO, FindingSeverity.WARNING, FindingSeverity.CRITICAL)
    }
    assert len(set(colors.values())) == 3


def test_severity_icons_are_distinct():
    icons = {
        theme.severity_style(s).icon
        for s in (FindingSeverity.INFO, FindingSeverity.WARNING, FindingSeverity.CRITICAL)
    }
    assert len(icons) == 3


def test_unknown_severity_falls_back_without_raising():
    assert theme.severity_style(None).key == FindingSeverity.INFO
    assert theme.severity_style("bogus").key == FindingSeverity.INFO
    assert theme.severity_style("").key == FindingSeverity.INFO


def test_severity_lookup_is_case_insensitive():
    assert theme.severity_style("critical").key == FindingSeverity.CRITICAL


def test_finding_card_uses_theme_severity_color(qapp):
    from app.core.findings import Finding, FindingCategory
    from app.ui.finding_card import FindingCard

    theme.apply_theme(qapp, "dark")
    card = FindingCard(
        Finding(
            case_id="CASE-2026-0001",
            category=FindingCategory.INTEGRITY,
            severity=FindingSeverity.CRITICAL,
            title="x",
        )
    )
    assert theme.severity_color(FindingSeverity.CRITICAL) in card.styleSheet()


def test_fonts_have_expected_style_hints():
    assert theme.mono_font().styleHint() == QFont.StyleHint.Monospace
    assert theme.sans_font().styleHint() == QFont.StyleHint.SansSerif
