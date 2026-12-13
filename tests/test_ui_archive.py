"""UI: archived cases / evidence hidden by default, revealed by the toggle."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.models import AcquisitionInput  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.evidence_panel import EvidencePanel  # noqa: E402
from app.ui.filter_bar import FilterBar  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402

ACQ = AcquisitionInput(acquisition_tool="dd", tool_version="8.32")


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def test_filter_bar_toggle(qapp):
    bar = FilterBar()
    bar.add_toggle("archived", "Show archived")
    assert bar.toggle("archived") is False
    bar._toggles["archived"].setChecked(True)
    assert bar.toggle("archived") is True
    bar.reset()
    assert bar.toggle("archived") is False


def test_case_list_hides_archived_until_toggled(qapp, manager):
    keep = manager.create_case("Keep", "", "inv")
    drop = manager.create_case("Drop", "", "inv")
    manager.archive_case(drop.case_id)

    win = MainWindow(manager)
    assert win._dashboard.visible_case_ids() == [keep.case_id]

    win._dashboard.set_show_archived(True)
    assert len(win._dashboard.visible_case_ids()) == 2
    # the archived card carries its own badge rather than a title prefix
    card = win._dashboard.card_for(drop.case_id)
    from PySide6.QtWidgets import QLabel
    assert "ARCHIVED" in [w.text() for w in card.findChildren(QLabel)]
    assert card.summary.is_archived
    win.close()


def test_case_archive_button_flips_and_reloads(qapp, manager, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: QMessageBox.StandardButton.Yes)
    c = manager.create_case("Flip", "", "inv")
    win = MainWindow(manager)
    assert win._dashboard.selected_case_id() == c.case_id
    assert win._archive_btn.text() == "Archive case"

    win._on_archive_toggle()
    assert manager.get_case(c.case_id).is_archived is True
    assert win._dashboard.visible_case_ids() == []  # hidden now (toggle off)

    win._dashboard.set_show_archived(True)
    win._dashboard._on_card_clicked(c.case_id)
    assert win._archive_btn.text() == "Unarchive case"
    win._on_archive_toggle()
    assert manager.get_case(c.case_id).is_archived is False
    win.close()


def test_evidence_panel_hides_archived_until_toggled(qapp, manager, case, make_file):
    a = manager.import_evidence(case.case_id, make_file(1024, name="a.raw"), "RAM", ACQ)
    b = manager.import_evidence(case.case_id, make_file(1024, name="b.raw"), "RAM", ACQ)
    manager.archive_evidence(b.evidence_id)

    panel = EvidencePanel(manager)
    panel.set_case(case.case_id)
    assert panel._table.rowCount() == 1
    assert panel._table.item(0, 1).text().startswith("a.raw")

    panel._filter._toggles["archived"].setChecked(True)
    assert panel._table.rowCount() == 2
    labels = [panel._table.item(r, 1).text() for r in range(2)]
    assert any("[ARCHIVED]" in x for x in labels)


def test_evidence_archive_button(qapp, manager, case, make_file, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: QMessageBox.StandardButton.Yes)
    ev = manager.import_evidence(case.case_id, make_file(1024, name="e.raw"), "RAM", ACQ)
    panel = EvidencePanel(manager)
    panel.set_case(case.case_id)
    panel._table.selectRow(0)
    assert panel._archive_btn.text() == "Archive"

    panel._on_archive_toggle()
    assert manager.get_evidence(ev.evidence_id).is_archived is True
    assert panel._table.rowCount() == 0

    panel._filter._toggles["archived"].setChecked(True)
    panel._table.selectRow(0)
    assert panel._archive_btn.text() == "Unarchive"
    panel._on_archive_toggle()
    assert manager.get_evidence(ev.evidence_id).is_archived is False
