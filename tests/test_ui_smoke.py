"""Lightweight UI smoke test -- runs headless via the Qt 'offscreen' platform.

Skipped automatically if PySide6 cannot start (e.g. no Qt libs in CI).
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from app.ui import theme  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def test_main_window_lists_cases(qapp, manager):
    manager.create_case("Alpha", "first", "inv")
    manager.create_case("Bravo", "second", "inv")

    window = MainWindow(manager)
    assert len(window._dashboard.visible_case_ids()) == 2

    # Selecting a card should populate the detail panel and log a CASE_OPENED.
    window._dashboard._on_card_clicked(window._dashboard.visible_case_ids()[0])
    assert window._detail._case is not None
    selected_id = window._detail._case.case_id
    types = [e.event_type for e in manager.custody_events(selected_id)]
    assert "CASE_OPENED" in types

    window.close()


def test_case_list_text_filter(qapp, manager):
    manager.create_case("Compromised web server", "", "Dana")
    manager.create_case("Stolen laptop", "", "Eli")

    window = MainWindow(manager)
    dash = window._dashboard
    assert len(dash.visible_case_ids()) == 2

    dash.filter._search.setText("laptop")
    assert len(dash.visible_case_ids()) == 1
    only = dash.card_for(dash.visible_case_ids()[0])
    assert only._title_lbl.full_text == "Stolen laptop"

    dash.filter.reset()
    assert len(dash.visible_case_ids()) == 2
    window.close()


def test_case_list_marks_case_with_critical_finding(qapp, manager, make_file):
    import os
    import stat
    from pathlib import Path

    from app.core.models import AcquisitionInput

    healthy = manager.create_case("Healthy case", "", "inv")
    flagged = manager.create_case("Flagged case", "", "inv")
    ev = manager.import_evidence(
        flagged.case_id, make_file(4000, name="m.raw"), "RAM", AcquisitionInput()
    )
    stored = Path(ev.stored_path)
    os.chmod(stored, stat.S_IWUSR | stat.S_IRUSR)
    stored.write_bytes(b"x" * 4000)
    manager.verify_evidence(ev.evidence_id)  # -> CRITICAL finding

    window = MainWindow(manager)
    dash = window._dashboard
    crit_icon = theme.severity_style("CRITICAL").icon
    # the card leads with the worst active finding, marked at its severity
    flagged_card = dash.card_for(flagged.case_id)
    assert flagged_card._finding_lbl.full_text.startswith(crit_icon)
    assert "Verification failed" in flagged_card._finding_lbl.full_text
    healthy_card = dash.card_for(healthy.case_id)
    assert not healthy_card._finding_lbl.full_text.startswith(crit_icon)
    window.close()
