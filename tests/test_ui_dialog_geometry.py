"""Window/dialog resize audit: every non-trivial QDialog (and the main window)
must allow real resizing and maximizing, not just a close box, and must not be
pinned to a tiny fixed size. EvidenceDetailDialog was fixed first (hand-rolled);
the rest go through the shared `theme.make_dialog_resizable` helper."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.models import AcquisitionInput  # noqa: E402
from app.ui import evidence_detail_dialog as edd  # noqa: E402
from app.ui.evidence_detail_dialog import EvidenceDetailDialog  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


def _evidence(manager, make_file):
    case = manager.create_case("Geometry", "", "inv")
    return manager.import_evidence(
        case.case_id, make_file(2048, name="m.raw"), "RAM", AcquisitionInput()
    )


def test_dialog_has_minmax_buttons_and_size_grip(qapp, manager, make_file):
    ev = _evidence(manager, make_file)
    dlg = EvidenceDetailDialog(manager, ev.evidence_id)
    flags = dlg.windowFlags()
    assert flags & Qt.WindowType.WindowMaximizeButtonHint
    assert flags & Qt.WindowType.WindowMinimizeButtonHint
    assert dlg.isSizeGripEnabled()
    dlg.close()


def test_dialog_allows_free_resize_with_a_sane_minimum(qapp, manager, make_file):
    ev = _evidence(manager, make_file)
    dlg = EvidenceDetailDialog(manager, ev.evidence_id)
    # a real minimum (layout won't collapse) but not a fixed size
    assert dlg.minimumWidth() >= 600
    assert dlg.maximumWidth() > dlg.minimumWidth()  # not pinned
    dlg.resize(1300, 900)
    assert dlg.size().width() == 1300
    dlg.close()


def test_dialog_remembers_geometry_within_the_session(qapp, manager, make_file):
    edd._SESSION_GEOMETRY = None
    ev = _evidence(manager, make_file)

    first = EvidenceDetailDialog(manager, ev.evidence_id)
    first.resize(1234, 845)
    first.done(0)  # triggers geometry save

    second = EvidenceDetailDialog(manager, ev.evidence_id)
    assert second.size().width() == 1234
    assert second.size().height() == 845
    second.close()


def _assert_resizable(dlg, *, min_width_at_least: int = 300) -> None:
    flags = dlg.windowFlags()
    assert flags & Qt.WindowType.WindowMaximizeButtonHint
    assert flags & Qt.WindowType.WindowMinimizeButtonHint
    assert dlg.isSizeGripEnabled()
    assert dlg.minimumWidth() >= min_width_at_least
    assert dlg.maximumWidth() > dlg.minimumWidth()   # not pinned to a fixed size
    assert dlg.maximumHeight() > dlg.minimumHeight()


def test_new_case_dialog_is_resizable(qapp):
    from app.ui.new_case_dialog import NewCaseDialog
    dlg = NewCaseDialog()
    _assert_resizable(dlg)
    dlg.close()


def test_import_evidence_dialog_is_resizable(qapp):
    from app.ui.import_evidence_dialog import ImportEvidenceDialog
    dlg = ImportEvidenceDialog()
    _assert_resizable(dlg)
    dlg.close()


def test_ioc_sources_dialog_is_resizable(qapp):
    from app.core.ioc_extraction import IOC
    from app.ui.ioc_panel import IocSourcesDialog
    ioc = IOC(case_id="CASE-x", ioc_type="IP_ADDRESS", value="1.2.3.4",
             source_count=1, ioc_id=1)
    dlg = IocSourcesDialog(ioc, [])
    _assert_resizable(dlg)
    dlg.close()


def test_risk_evidence_drill_dialog_is_resizable(qapp):
    from app.ui.risk_panel import _EvidenceDialog
    dlg = _EvidenceDialog(None, "title", "body text")
    _assert_resizable(dlg)
    dlg.close()


def test_main_window_is_not_pinned_to_a_fixed_size(qapp, manager):
    from app.ui.main_window import MainWindow
    win = MainWindow(manager)
    # QMainWindow gets full native resize/maximize chrome by default; the risk
    # here is an accidental setFixedSize/setMaximumSize somewhere in setup.
    assert win.maximumWidth() >= 16777215 or win.maximumWidth() > win.minimumWidth()
    assert win.maximumHeight() >= 16777215 or win.maximumHeight() > win.minimumHeight()
    win.close()
