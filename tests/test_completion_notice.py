"""How a finished long operation is announced (1.0.9, app/ui/notify.py).

* success: the progress dialog is gone (and deleted), nothing modal appears,
  a toast shows the summary and fades out on its own, the main window's status
  bar carries it too;
* failure and partial failure: a box that stays until it is acknowledged;
* the completion sound: distinct for success / failure, follows the View-menu
  preference, and is never played by the test suite.
"""

from __future__ import annotations

import os
import time
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QCoreApplication, QEvent, QObject, QSettings, QThread, QTimer, Signal  # noqa: E402
from PySide6.QtWidgets import (  # noqa: E402
    QApplication,
    QMainWindow,
    QMessageBox,
    QProgressDialog,
    QWidget,
)

from app.ui import notify, theme, theme_prefs  # noqa: E402
from app.ui.analysis_run import run_job  # noqa: E402
from app.ui.notify import Completion  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture()
def prefs(tmp_path, monkeypatch):
    ini = tmp_path / "prefs.ini"
    monkeypatch.setattr(theme_prefs, "settings",
                        lambda: QSettings(str(ini), QSettings.Format.IniFormat))
    return ini


@pytest.fixture()
def no_boxes(monkeypatch):
    """Fail the test if any modal box is raised."""
    shown = []
    for name in ("information", "warning", "critical"):
        monkeypatch.setattr(QMessageBox, name, staticmethod(
            lambda *a, _n=name, **k: shown.append((_n, a[1] if len(a) > 1 else ""))))
    return shown


class _Worker(QObject):
    progress = Signal(int, int, str)
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, result=None, error=None):
        super().__init__()
        self._result, self._error = result, error

    def start(self):
        self.progress.emit(1, 2, "working")
        if self._error is not None:
            self.failed.emit(self._error)
        else:
            self.succeeded.emit(self._result)


class _ThreadWorker(QThread):
    progress = Signal(int, int, str)
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, result, delay=0.3):
        super().__init__()
        self._result, self._delay = result, delay

    def run(self):
        self.progress.emit(1, 2, "working")
        time.sleep(self._delay)
        self.succeeded.emit(self._result)


def _pump(qapp, seconds):
    end = time.time() + seconds
    while time.time() < end:
        qapp.processEvents()
        time.sleep(0.01)


def _flush_deletes(qapp):
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    qapp.processEvents()


def _toasts(host):
    return [t for t in host.findChildren(notify.Toast) if t.isVisible()]


# ---------------------------------------------------------------- success
def test_success_closes_the_progress_dialog_and_shows_a_toast(qapp, no_boxes):
    win = QMainWindow()
    host = QWidget()
    win.setCentralWidget(host)
    win.resize(900, 600)
    win.show()
    summary = SimpleNamespace(failed=[], outcomes=[1, 2, 3], completed=[1, 2, 3])
    worker = _ThreadWorker(summary)
    run_job(host, worker, title="Disk Analysis", on_success=lambda _r: None,
            completion_title="Disk analysis finished",
            completion_message=lambda s: "Completed 3/3 modules.\n32,834 MFT entries")
    _pump(qapp, 1.0)
    worker.wait()
    _flush_deletes(qapp)

    assert no_boxes == []                                   # nothing modal
    assert [d for d in qapp.allWidgets() if isinstance(d, QProgressDialog)] == []
    [toast] = _toasts(win)
    assert "Disk analysis finished" in toast.title_label.text()
    assert "3/3 modules" in toast.text_label.text()
    assert "Completed 3/3 modules." in win.statusBar().currentMessage()
    assert notify.history[-1].kind == notify.SUCCESS
    win.close()


def test_the_toast_fades_out_by_itself(qapp):
    host = QWidget()
    host.resize(800, 500)
    host.show()
    toast = notify.Toast(host, "Report generated", "v3 written", duration_ms=50)
    assert toast.isVisible()
    _pump(qapp, 1.5)
    _flush_deletes(qapp)
    assert _toasts(host) == []


def test_long_summaries_are_cut_in_the_toast_but_kept_in_details(qapp):
    host = QWidget()
    host.resize(800, 500)
    text = "\n".join(f"line {i}" for i in range(12))
    toast = notify.Toast(host, "Export complete", text)
    assert toast.text_label.text().endswith("…")
    assert toast._full_text == text
    toast.dismiss()


# ---------------------------------------------------------------- failure stays
def _box_stays_until_acknowledged(qapp, trigger):
    """Run ``trigger``; watch the modal box it raises. Returns what it said and
    whether it was still on screen 2 s later, before being acknowledged."""
    seen = {}

    def _box():
        boxes = [w for w in qapp.topLevelWidgets()
                 if isinstance(w, QMessageBox) and w.isVisible()]
        return boxes[-1] if boxes else None

    def look_early():
        box = _box()
        seen["early"] = isinstance(box, QMessageBox) and box.isVisible()
        seen["text"] = box.text() if isinstance(box, QMessageBox) else ""
        seen["icon"] = box.icon() if isinstance(box, QMessageBox) else None

    def look_late_then_acknowledge():
        box = _box()
        seen["late"] = isinstance(box, QMessageBox) and box.isVisible()
        if isinstance(box, QMessageBox):
            box.accept()

    QTimer.singleShot(200, look_early)
    QTimer.singleShot(2200, look_late_then_acknowledge)
    t0 = time.time()
    trigger()                         # returns only once acknowledged
    seen["waited"] = time.time() - t0
    return seen


def test_failure_stays_until_acknowledged(qapp):
    parent = QWidget()
    seen = _box_stays_until_acknowledged(qapp, lambda: run_job(
        parent, _Worker(error="Volatility could not read the image"),
        title="RAM Analysis", on_success=lambda _r: None,
        error_title="RAM analysis could not run"))
    assert seen["early"] and seen["late"] and seen["waited"] >= 2.0
    assert "could not read the image" in seen["text"]
    assert seen["icon"] == QMessageBox.Icon.Critical
    assert notify.history[-1].kind == notify.FAILURE
    assert _toasts(parent) == []


def test_partial_failure_stays_until_acknowledged(qapp):
    parent = QWidget()
    summary = SimpleNamespace(failed=[SimpleNamespace(module="registry")],
                              outcomes=[1, 2, 3], completed=[1, 2])
    seen = _box_stays_until_acknowledged(qapp, lambda: run_job(
        parent, _Worker(result=summary), title="Disk Analysis",
        on_success=lambda _r: None, completion_title="Disk analysis finished",
        completion_message=lambda s: "Completed 2/3 modules.\nFailed: registry"))
    assert seen["early"] and seen["late"] and seen["waited"] >= 2.0
    assert "2/3" in seen["text"] and seen["icon"] == QMessageBox.Icon.Warning
    assert notify.history[-1].kind == notify.ATTENTION
    assert _toasts(parent) == []


def test_no_module_ran_is_not_a_success(qapp, no_boxes):
    parent = QWidget()
    run_job(parent, _Worker(result=SimpleNamespace(failed=[], outcomes=[])),
            title="Disk Analysis", on_success=lambda _r: None,
            completion_message=lambda s: "No analysis module could run on this image.")
    assert no_boxes and no_boxes[0][0] == "warning"


@pytest.mark.parametrize("outcome, expected", [
    (Completion("Analyzed 3; failed 1.", ok=False), "warning"),
    (Completion("v4 written.\n\nNOTE: derived data was STALE", ok=False), "warning"),
    (Completion("Analyzed 3; failed 0.", ok=True), None),
])
def test_explicit_outcomes(qapp, no_boxes, outcome, expected):
    parent = QWidget()
    run_job(parent, _Worker(result=object()), title="t", on_success=lambda _r: None,
            completion_message=lambda _r: outcome)
    assert [b[0] for b in no_boxes] == ([expected] if expected else [])


def test_analyze_all_with_a_failed_item_needs_acknowledgement():
    from app.ui.evidence_panel import EvidencePanel
    ok = EvidencePanel._analyze_all_message(
        [{"status": "done", "evidence_type": "Logs", "file_name": "a.evtx", "detail": "3/3"}])
    bad = EvidencePanel._analyze_all_message(
        [{"status": "done", "evidence_type": "Logs", "file_name": "a.evtx", "detail": "3/3"},
         {"status": "failed", "evidence_type": "RAM", "file_name": "m.raw", "detail": "vol"}])
    assert ok.ok is True and bad.ok is False and "failed 1" in bad.text


def test_real_evidence_import_announces_without_blocking(qapp, manager, tmp_path,
                                                         monkeypatch, no_boxes):
    """The evidence import runs its own progress flow (not run_job)."""
    from app.core.models import AcquisitionInput
    from app.ui.evidence_panel import EvidencePanel
    from app.ui.import_evidence_dialog import ImportEvidenceDialog

    case = manager.create_case("notice", "", "inv")
    src = tmp_path / "log.evtx"
    src.write_bytes(b"x" * 4096)
    monkeypatch.setattr(ImportEvidenceDialog, "get_import_request", staticmethod(
        lambda _p: {"source_path": str(src), "evidence_type": "Logs",
                    "acquisition": AcquisitionInput()}))
    panel = EvidencePanel(manager)
    panel.set_case(case.case_id)
    panel.resize(900, 600)
    panel.show()
    panel._on_import()
    end = time.time() + 20
    while panel._worker is not None and time.time() < end:
        _pump(qapp, 0.05)
    _flush_deletes(qapp)
    assert no_boxes == []
    assert [d for d in qapp.allWidgets()
            if isinstance(d, QProgressDialog) and d.isVisible()] == []
    assert notify.history[-1].kind == notify.SUCCESS
    assert "log.evtx imported and verified" in notify.history[-1].text
    assert _toasts(panel)


# ---------------------------------------------------------------- sound
def test_the_test_suite_is_silent():
    assert os.environ.get(notify.NO_SOUND_ENV) == "1"
    played = []
    notify.set_sound_player(played.append)
    try:
        assert notify.play_completion_sound(notify.SUCCESS) is False
    finally:
        notify.set_sound_player(None)
    assert played == []


def test_sound_is_distinct_and_follows_the_preference(qapp, prefs, monkeypatch, no_boxes):
    monkeypatch.delenv(notify.NO_SOUND_ENV)
    played = []
    notify.set_sound_player(played.append)
    try:
        assert theme_prefs.load_sound_on_completion() is True          # default on
        notify.success(None, "t", "ok")
        notify.failure(None, "t", "bad")
        notify.attention(None, "t", "partly")
        assert played == [notify.SUCCESS, notify.FAILURE, notify.FAILURE]
        theme_prefs.save_sound_on_completion(False)
        notify.success(None, "t", "ok")
        assert len(played) == 3
    finally:
        notify.set_sound_player(None)


def test_view_menu_toggle_is_persisted(qapp, prefs, manager):
    from app.ui.main_window import MainWindow

    win = MainWindow(manager)
    action = win._sound_action
    assert action.isCheckable() and action.isChecked()
    assert "sound" in action.text().lower()
    action.setChecked(False)
    assert theme_prefs.load_sound_on_completion() is False
    win2 = MainWindow(manager)                      # "next launch"
    assert win2._sound_action.isChecked() is False
    win.close()
    win2.close()
