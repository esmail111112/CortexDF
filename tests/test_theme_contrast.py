"""Every text colour must stay legible on every surface it is drawn on.

Why measure instead of eyeballing
---------------------------------
The dark palette shipped with ``text_faint`` at **2.78:1** against ``bg_raised``
-- the colour used for every finding-card meta line, card footer, empty-state
message and "n of m rows" caption. It looked "subtle"; it was unreadable. The
light palette was worse: ``text_faint`` failed on all three severity tints, and
``bg_panel`` and ``bg_raised`` were the same white, so alternating table rows
had a separation of exactly 1.00 -- invisible striping.

This recomputes WCAG 2.1 relative-luminance contrast from the palettes
themselves, so a future colour edit cannot quietly drop back under the bar. It
is a floor, not a style guide: it says nothing about whether the result looks
good, only that it can be read.
"""

from __future__ import annotations

import re

import pytest

from app.ui import theme

_HEX = re.compile(r"^#[0-9a-fA-F]{6}$")

#: WCAG AA for normal-size text.
AA_NORMAL = 4.5
#: WCAG AA for large/bold text, and the floor for transient hover surfaces
#: where a bigger luminance step would hurt more than it helps.
AA_LARGE = 3.0

PALETTES = [theme.palette_named(name) for name, _ in theme.available_themes()]
PALETTE_IDS = [p.name for p in PALETTES]


def _linear(channel: float) -> float:
    return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4


def luminance(color: str) -> float:
    h = color.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    return 0.2126 * _linear(r) + 0.7152 * _linear(g) + 0.0722 * _linear(b)


def contrast(fg: str, bg: str) -> float:
    a, b = luminance(fg), luminance(bg)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


# ------------------------------------------------------------------ sanity
@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_every_palette_colour_is_a_hex_triplet(p):
    from dataclasses import fields

    for f in fields(p):
        if f.name == "name":
            continue
        value = getattr(p, f.name)
        assert _HEX.match(value), f"{p.name}.{f.name} = {value!r}"


def test_both_themes_are_offered():
    assert [name for name, _ in theme.available_themes()] == ["dark", "light"]
    assert all(label for _, label in theme.available_themes())


# ------------------------------------------------------------ readable text
#: The surfaces ordinary text is actually drawn on, per palette.
SURFACES = ("bg_base", "bg_panel", "bg_raised", "row_alt")
TEXT_ROLES = ("text_primary", "text_secondary", "text_faint",
              "info", "warning", "critical", "tag_fg", "accent")


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
@pytest.mark.parametrize("role", TEXT_ROLES)
@pytest.mark.parametrize("surface", SURFACES)
def test_text_roles_clear_aa_on_every_resting_surface(p, role, surface):
    ratio = contrast(getattr(p, role), getattr(p, surface))
    assert ratio >= AA_NORMAL, (
        f"{p.name}: {role} on {surface} is {ratio:.2f}:1, below WCAG AA "
        f"({AA_NORMAL}:1) for normal text")


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
@pytest.mark.parametrize("role", ("text_primary", "text_secondary", "text_faint"))
@pytest.mark.parametrize("tint", ("info_bg", "warning_bg", "critical_bg"))
def test_text_stays_readable_on_severity_tinted_cards(p, role, tint):
    """Finding cards put body and meta text on a severity-tinted background."""
    ratio = contrast(getattr(p, role), getattr(p, tint))
    assert ratio >= AA_NORMAL, (
        f"{p.name}: {role} on {tint} is {ratio:.2f}:1")


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
@pytest.mark.parametrize("sev", ("info", "warning", "critical"))
def test_severity_colour_is_readable_on_its_own_tint(p, sev):
    ratio = contrast(getattr(p, sev), getattr(p, f"{sev}_bg"))
    assert ratio >= AA_NORMAL, f"{p.name}: {sev} on {sev}_bg is {ratio:.2f}:1"


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_text_on_filled_accent_and_selection_is_readable(p):
    assert contrast(p.accent_text, p.accent) >= AA_NORMAL
    assert contrast(p.selection_text, p.selection_bg) >= AA_NORMAL
    assert contrast(p.tag_fg, p.tag_bg) >= AA_NORMAL


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_text_stays_at_least_large_text_legible_while_hovered(p):
    """Hover surfaces are transient, so they hold to the large-text bar.

    Not a licence to be unreadable: primary text must still clear full AA even
    on a hovered row, because that is the text the investigator is reading.
    """
    for surface in ("row_hover", "bg_hover"):
        bg = getattr(p, surface)
        assert contrast(p.text_primary, bg) >= AA_NORMAL, f"{p.name}/{surface}"
        for role in ("text_secondary", "text_faint", "info", "warning",
                     "critical", "accent"):
            ratio = contrast(getattr(p, role), bg)
            assert ratio >= AA_LARGE, (
                f"{p.name}: {role} on {surface} is {ratio:.2f}:1")


# ------------------------------------------------- visible, not decorative
@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_alternating_rows_are_actually_distinguishable(p):
    """The light palette once had bg_panel == bg_raised: separation 1.00."""
    ratio = contrast(p.row_alt, p.bg_raised)
    assert ratio >= 1.05, (
        f"{p.name}: the alternating row stripe is {ratio:.3f}:1 against the "
        f"row background -- invisible")
    assert ratio <= 1.6, (
        f"{p.name}: the stripe is {ratio:.2f}:1, loud enough to read as two "
        f"different kinds of row")


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_hover_states_are_visible_against_their_resting_surface(p):
    assert contrast(p.row_hover, p.bg_raised) >= 1.12, (
        f"{p.name}: row hover is {contrast(p.row_hover, p.bg_raised):.3f}:1 -- "
        f"no visible feedback when the cursor is over a row")
    assert contrast(p.bg_hover, p.bg_raised) >= 1.15, (
        f"{p.name}: control hover is "
        f"{contrast(p.bg_hover, p.bg_raised):.3f}:1")


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_borders_are_visible_on_the_surfaces_they_outline(p):
    assert contrast(p.border, p.bg_raised) >= 1.35, (
        f"{p.name}: border is {contrast(p.border, p.bg_raised):.2f}:1 on "
        f"bg_raised -- an invisible outline")
    assert contrast(p.border_strong, p.bg_raised) >= 2.0
    assert contrast(p.border_strong, p.bg_raised) > contrast(p.border, p.bg_raised)


@pytest.mark.parametrize("p", PALETTES, ids=PALETTE_IDS)
def test_the_text_hierarchy_is_ordered(p):
    """primary brighter than secondary brighter than faint, on its own ground.

    A hierarchy that is only a naming convention is not a hierarchy.
    """
    primary = contrast(p.text_primary, p.bg_base)
    secondary = contrast(p.text_secondary, p.bg_base)
    faint = contrast(p.text_faint, p.bg_base)
    assert primary > secondary > faint, (
        f"{p.name}: {primary:.2f} / {secondary:.2f} / {faint:.2f}")
    assert primary / secondary >= 1.3, (
        f"{p.name}: primary and secondary text are too close to tell apart "
        f"({primary:.2f} vs {secondary:.2f})")


# --------------------------------------------------- status badge legibility
@pytest.mark.parametrize("theme_name", ["dark", "light"])
def test_status_badges_are_readable_in_both_themes(qapp_theme, theme_name):
    from app.core.models import CaseStatus

    qapp_theme(theme_name)
    for status in CaseStatus.ALL:
        tone = theme.status_style(status)
        ratio = contrast(tone.fg, tone.bg)
        assert ratio >= AA_NORMAL, (
            f"{theme_name}: status {status} badge is {ratio:.2f}:1")


@pytest.mark.parametrize("theme_name", ["dark", "light"])
def test_severity_colours_stay_distinct_in_both_themes(qapp_theme, theme_name):
    """Meaning is carried by three separable colours plus an icon, in both."""
    from app.core.findings import FindingSeverity

    qapp_theme(theme_name)
    colors = {theme.severity_color(s) for s in
              (FindingSeverity.INFO, FindingSeverity.WARNING,
               FindingSeverity.CRITICAL)}
    assert len(colors) == 3
    icons = {theme.severity_style(s).icon for s in
             (FindingSeverity.INFO, FindingSeverity.WARNING,
              FindingSeverity.CRITICAL)}
    assert len(icons) == 3


@pytest.fixture()
def qapp_theme():
    """Apply a named theme for the duration of a test, then restore dark."""
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    applied = []

    def _apply(name: str):
        applied.append(name)
        return theme.apply_theme(app, name)

    yield _apply
    theme.apply_theme(app, "dark")
