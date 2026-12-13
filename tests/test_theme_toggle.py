"""The Dark / Light switch: it is reachable, it applies live, and it persists.

``theme.py`` has carried a ``light`` palette since the first release with
nothing in the UI able to select it. This covers the control that finally does:

* the menu entry exists and is checkable, so the feature is findable;
* switching is **live** -- the window is not rebuilt from scratch by the caller
  and nothing has to restart -- and the investigator's place in the case
  survives it;
* the choice is written to ``QSettings`` and read back on the next launch, and
  is written **nowhere near the case store** (it is a preference, not evidence);
* every major panel constructs and renders in both palettes, so the light theme
  is not half-finished;
* severity, status and risk-band colours still resolve, and still mean the same
  thing, in both.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtCore import QSettings  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.core.models import CaseStatus  # noqa: E402
from app.ui import theme, theme_prefs  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402

THEMES = [name for name, _ in theme.available_themes()]


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app
    theme.apply_theme(app, "dark")


@pytest.fixture(autouse=True)
def _drain_deleted_widgets():
    """Actually destroy the widgets each test made.

    ``apply_theme`` re-polishes every *live* widget in the process, so windows
    that were only ``close()``d still get restyled by every later switch. Left
    to accumulate, this file's own tests slowed from milliseconds to 80 seconds
    apiece -- a measurement worth keeping in mind for the application too, where
    there is exactly one window and the switch is therefore cheap.
    """
    yield
    app = QApplication.instance()
    if app is not None:
        app.sendPostedEvents(None, 0)   # run the deleteLater queue
        app.processEvents()


@pytest.fixture()
def isolated_prefs(tmp_path, monkeypatch):
    """Point QSettings at a throwaway INI file.

    The real store is the user's registry; a test must not write there, and
    must not read a value the developer happens to have set either.
    """
    ini = tmp_path / "cortexdf-test.ini"

    def _settings() -> QSettings:
        return QSettings(str(ini), QSettings.Format.IniFormat)

    monkeypatch.setattr(theme_prefs, "settings", _settings)
    return ini


@pytest.fixture()
def window(qapp, manager):
    theme.apply_theme(qapp, "dark")
    case = manager.create_case("Theme case", "a case to look at", "inv")
    manager._findings.add(Finding(
        case_id=case.case_id, category=FindingCategory.INTEGRITY,
        severity=FindingSeverity.CRITICAL, title="Something to colour",
        summary="so the card has a severity headline to render"))
    win = MainWindow(manager)
    yield win, case.case_id
    win.close()
    win.deleteLater()


# --------------------------------------------------------------- the control
def test_the_theme_menu_offers_every_palette(window):
    win, _ = window
    labels = [a.text() for a in win._theme_actions.values()]
    assert labels == [label for _, label in theme.available_themes()]
    assert all(a.isCheckable() for a in win._theme_actions.values())


def test_the_menu_is_findable_under_view(window):
    win, _ = window
    menus = [m.title().replace("&", "") for m in win.menuBar().findChildren(type(
        win.menuBar().addMenu("tmp")))]
    assert "View" in menus
    assert "Theme" in menus


def test_the_active_theme_is_the_checked_one(window, isolated_prefs):
    win, _ = window
    assert win._theme_actions["dark"].isChecked()
    assert win.set_theme("light")
    assert win.current_theme() == "light"
    assert win._theme_actions["light"].isChecked()
    assert not win._theme_actions["dark"].isChecked()


def test_an_unknown_theme_is_refused(window, isolated_prefs):
    win, _ = window
    before = win.current_theme()
    assert win.set_theme("solarized-teal") is False
    assert win.current_theme() == before


# ------------------------------------------------------------------- applies
def test_switching_applies_immediately_without_a_restart(window, isolated_prefs, qapp):
    win, _ = window
    dark_sheet = qapp.styleSheet()
    assert theme.palette_named("dark").bg_base in dark_sheet

    win.set_theme("light")

    light_sheet = qapp.styleSheet()
    assert light_sheet != dark_sheet
    assert theme.palette_named("light").bg_base in light_sheet
    assert theme.palette().name == "light"


def test_widgets_that_bake_in_a_colour_are_rebuilt_not_left_stale(window,
                                                                  isolated_prefs):
    """A case card writes palette hexes into its own stylesheet.

    Swapping the application stylesheet cannot reach those, which is why the
    switch rebuilds the tree. If it ever stops doing so, this catches it.
    """
    win, case_id = window
    dark, light = theme.palette_named("dark"), theme.palette_named("light")

    def colours(widget):
        import re
        return {c.lower() for c in re.findall(r"#[0-9a-fA-F]{6}",
                                              widget.styleSheet())}

    def token_names(palette, used):
        from dataclasses import fields
        return {f.name for f in fields(palette)
                if f.name != "name" and getattr(palette, f.name).lower() in used}

    before = colours(win._dashboard.card_for(case_id))
    assert token_names(dark, before), "the card writes no palette colour at all"

    win.set_theme("light")

    fresh = win._dashboard.card_for(case_id)
    assert fresh is not None
    after = colours(fresh)
    assert token_names(light, after), (
        f"after switching to light the card still paints {after}")
    # nothing left over that only the dark palette defines
    dark_only = {getattr(dark, f).lower() for f in token_names(dark, after)} -         {getattr(light, f).lower() for f in token_names(dark, after)}
    assert not (after & dark_only), f"stale dark colours survived: {after & dark_only}"


def test_the_investigators_place_survives_the_switch(window, isolated_prefs):
    win, case_id = window
    win._dashboard._on_card_clicked(case_id)
    win._dashboard.set_show_archived(True)
    sizes_before = win._splitter.sizes()

    assert win.set_theme("light")

    assert win._dashboard.selected_case_id() == case_id
    assert win._dashboard.show_archived is True
    assert win._splitter.sizes() == sizes_before
    assert win._detail._case is not None
    assert win._detail._case.case_id == case_id


def test_the_build_indicator_survives_the_switch(window, isolated_prefs):
    """It is rebuilt with the rest of the window; it must not vanish."""
    from app import version

    win, _ = window
    win.set_theme("light")
    assert version.__version__ in win.build_indicator_text()


# ----------------------------------------------------------------- persists
def test_the_choice_is_written_and_read_back(isolated_prefs):
    assert theme_prefs.load_theme() == theme.DEFAULT_THEME    # nothing saved yet
    assert theme_prefs.save_theme("light") is True
    assert theme_prefs.load_theme() == "light"
    assert theme_prefs.save_theme("dark") is True
    assert theme_prefs.load_theme() == "dark"


def test_a_saved_choice_survives_a_restart(window, isolated_prefs, qapp, manager):
    """Restart = a brand-new QApplication-level apply, as app.main does."""
    win, _ = window
    win.set_theme("light")
    assert theme_prefs.load_theme() == "light"

    theme.apply_theme(qapp, "dark")             # pretend the process ended
    assert theme.palette().name == "dark"

    theme.apply_theme(qapp, theme_prefs.load_theme())    # what app.main() does
    assert theme.palette().name == "light"


def test_a_nonsense_stored_value_falls_back_instead_of_failing(isolated_prefs):
    from PySide6.QtCore import QSettings as _QS

    store = _QS(str(isolated_prefs), _QS.Format.IniFormat)
    store.setValue(theme_prefs.THEME_KEY, "chartreuse")
    store.sync()
    assert theme_prefs.load_theme() == theme.DEFAULT_THEME
    assert theme_prefs.save_theme("chartreuse") is False


def test_the_preference_never_touches_the_case_store(isolated_prefs, manager):
    """It is a preference. It does not belong in data/ or in the database."""
    from app.paths import PRODUCTION_DATA_ROOT

    theme_prefs.save_theme("light")
    assert PRODUCTION_DATA_ROOT not in isolated_prefs.parents
    assert isolated_prefs.exists()

    tables = [r[0] for r in manager.db.query_all(
        "SELECT name FROM sqlite_master WHERE type = 'table'")]
    joined = " ".join(tables).lower()
    assert "theme" not in joined and "preference" not in joined
    assert "setting" not in joined


def test_the_real_settings_path_is_per_user_and_not_the_data_root():
    """Sanity on the un-monkeypatched store: scope and names, no file writes."""
    store = theme_prefs.settings()
    assert store.scope() == QSettings.Scope.UserScope
    assert store.organizationName() == theme_prefs.ORGANISATION
    assert store.applicationName() == theme_prefs.APPLICATION


# --------------------------------------------------- both themes really work
@pytest.mark.parametrize("theme_name", THEMES)
def test_every_major_panel_renders_in_this_theme(qapp, manager, theme_name):
    """Construct and paint each screen. A half-finished palette shows up here."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QPixmap

    theme.apply_theme(qapp, theme_name)
    case = manager.create_case("Render check", "", "inv")
    cid = case.case_id
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.RAM,
        severity=FindingSeverity.WARNING, title="a warning to draw"))

    from app.ui.evidence_panel import EvidencePanel
    from app.ui.ioc_panel import IocPanel
    from app.ui.overview_panel import OverviewPanel
    from app.ui.report_panel import ReportPanel
    from app.ui.risk_panel import RiskPanel
    from app.ui.timeline_panel import TimelinePanel

    def _evidence():
        panel = EvidencePanel(manager)
        panel.set_case(cid)
        return panel

    def _overview():
        panel = OverviewPanel(manager)
        panel.set_case(cid)
        return panel

    panels = {
        "MainWindow": lambda: MainWindow(manager),
        "Timeline": lambda: TimelinePanel(manager, cid),
        "IOCs": lambda: IocPanel(manager, cid),
        "Risk & MITRE": lambda: RiskPanel(manager, cid),
        "Report": lambda: ReportPanel(manager, cid),
        "Evidence": _evidence,
        "Overview": _overview,
    }
    built = []
    try:
        for label, build in panels.items():
            widget = build()
            built.append(widget)
            widget.resize(1000, 700)
            widget.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
            widget.show()
            qapp.processEvents()
            pixmap = widget.grab()
            assert isinstance(pixmap, QPixmap), label
            assert not pixmap.isNull(), f"{label} painted nothing in {theme_name}"
            assert pixmap.width() > 0 and pixmap.height() > 0, label
    finally:
        for widget in built:
            widget.close()
            widget.deleteLater()
        qapp.processEvents()


@pytest.mark.parametrize("theme_name", THEMES)
def test_severity_and_status_and_band_colours_resolve_in_this_theme(qapp, theme_name):
    from app.ui.risk_banner import band_color

    theme.apply_theme(qapp, theme_name)

    severities = {s: theme.severity_color(s) for s in
                  (FindingSeverity.INFO, FindingSeverity.WARNING,
                   FindingSeverity.CRITICAL)}
    assert len(set(severities.values())) == 3, severities
    assert all(v.startswith("#") for v in severities.values())

    statuses = {s: theme.status_style(s) for s in CaseStatus.ALL}
    assert all(t.fg.startswith("#") and t.bg.startswith("#")
               for t in statuses.values())

    bands = {b: band_color(b) for b in ("LOW", "MODERATE", "ELEVATED", "HIGH")}
    assert all(v.startswith("#") for v in bands.values())
    # HIGH must never share a colour with LOW, in either palette
    assert bands["HIGH"] != bands["LOW"]
    # and a band's colour is the severity colour it borrows, not a new one
    assert bands["HIGH"] == theme.severity_color(FindingSeverity.CRITICAL)
    assert bands["ELEVATED"] == theme.severity_color(FindingSeverity.WARNING)


@pytest.mark.parametrize("theme_name", THEMES)
def test_status_badges_never_borrow_a_severity_colour(qapp, theme_name):
    """Workflow status must stay visually separable from risk, in both themes."""
    theme.apply_theme(qapp, theme_name)
    severity_colors = {theme.severity_color(s).lower() for s in
                       (FindingSeverity.INFO, FindingSeverity.WARNING,
                        FindingSeverity.CRITICAL)}
    for status in CaseStatus.ALL:
        tone = theme.status_style(status)
        assert tone.fg.lower() not in severity_colors, (
            f"{theme_name}: status {status} uses a severity colour")
