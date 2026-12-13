"""Regression tests for the three worker/dialog/subprocess bugs found while
running RAM Analysis by hand:

  1. an ``OverflowError`` flood -- a progress value larger than a signed 32-bit
     int handed straight to ``QProgressDialog`` (e.g. a byte count for a 15 GB
     image);
  2. a visible ``vol`` console window on Windows;
  3. the "Summarising…" progress dialog and the "finished" completion dialog
     both on screen at once.

All three are now fixed in one shared place -- :mod:`app.ui.analysis_run` for
1 and 3, :mod:`app.core.proc` for 2 -- and every analyzer panel routes through
them.
"""

from __future__ import annotations

import os
import subprocess
import warnings

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtCore import QObject, Signal  # noqa: E402
from PySide6.QtWidgets import (  # noqa: E402
    QApplication,
    QMessageBox,
    QProgressDialog,
    QWidget,
)

from app.core import proc  # noqa: E402
from app.ui.analysis_run import run_job  # noqa: E402
from app.ui.progress_util import percent  # noqa: E402

# the real byte count of CASE-2026-0001's memory image -- the value that was
# actually flowing into the progress path when the OverflowError appeared.
FIFTEEN_GB = 15_292_432_384
INT32_MAX = 2**31 - 1


@pytest.fixture(scope="module")
def qapp():
    yield QApplication.instance() or QApplication([])


class _FakeWorker(QObject):
    """Stands in for a real QThread analyzer worker: same three signals, but
    emits synchronously from ``start()`` so the tests are deterministic."""

    progress = Signal(object, object, str)   # object, not int -> no silent 32-bit wrap
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, updates, *, result="ok", error=None):
        super().__init__()
        self._updates = updates
        self._result = result
        self._error = error

    def start(self):
        for done, total, msg in self._updates:
            self.progress.emit(done, total, msg)
        if self._error is not None:
            self.failed.emit(self._error)
        else:
            self.succeeded.emit(self._result)


# --------------------------------------------------------------------------- #
# 1. the OverflowError
# --------------------------------------------------------------------------- #
def test_qprogressdialog_setvalue_still_overflows_on_a_raw_byte_count(qapp):
    """Baseline / "revert the fix" check: the un-clamped call the old panels
    made (``dlg.setValue(done)`` with ``done`` a raw byte count) raises
    ``OverflowError`` for anything past the signed 32-bit ceiling. If this ever
    stops raising, the regression test below is no longer meaningful."""
    dlg = QProgressDialog("x", None, 0, 100)
    dlg.setValue(INT32_MAX)                     # the exact edge is fine
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")        # shiboken warns before it raises
        with pytest.raises(OverflowError):
            dlg.setValue(INT32_MAX + 1)
        with pytest.raises(OverflowError):
            dlg.setValue(FIFTEEN_GB)
    dlg.deleteLater()


def test_percent_neutralises_the_exact_overflow_value(qapp):
    """The fix: routing the same value through ``percent()`` first yields a
    ``[0, 100]`` int the widget can never reject."""
    dlg = QProgressDialog("x", None, 0, 100)
    dlg.setAutoReset(False)
    dlg.show()
    seen = []
    for done in (0, FIFTEEN_GB // 3, FIFTEEN_GB, FIFTEEN_GB + 1):
        pct = percent(done, FIFTEEN_GB)
        assert 0 <= pct <= 100
        dlg.setValue(pct)                           # must not raise
        seen.append(dlg.value())
    assert seen == [0, 33, 100, 100]
    dlg.deleteLater()


def test_run_job_progress_never_overflows_the_dialog(qapp):
    """End-to-end: a worker that emits 15 GB-scale byte counts (and an
    overshoot) drives ``run_job`` without a single OverflowError, and the bar
    value stays within ``[0, 100]`` the whole time."""
    parent = QWidget()
    worker = _FakeWorker([
        (0, FIFTEEN_GB, "hashing evidence…"),
        (FIFTEEN_GB // 2, FIFTEEN_GB, "hashing evidence…"),
        (FIFTEEN_GB, FIFTEEN_GB, "summarising…"),
        (FIFTEEN_GB + 5000, FIFTEEN_GB, "overshoot at the tail"),
    ])

    seen = []
    real_set_value = QProgressDialog.setValue

    def spy(self, v):
        seen.append(v)
        return real_set_value(self, v)

    QProgressDialog.setValue = spy
    try:
        run_job(parent, worker, title="Import evidence",
                on_success=lambda _r: None)
    finally:
        QProgressDialog.setValue = real_set_value

    assert seen, "expected setValue to be called"
    assert all(0 <= v <= 100 for v in seen), seen
    assert max(seen) == 100


def test_signal_int_would_have_silently_corrupted_the_value(qapp):
    """Why ``percent()`` at the *source* isn't enough on its own: a
    ``Signal(int, int, str)`` truncates a 15 GB count to a bogus *negative*
    32-bit number instead of raising. ``percent()`` clamps that to 0, so the
    bar is wrong-but-safe rather than crashing -- documented here so the
    behaviour is understood, not relied upon."""

    class IntSig(QObject):
        sig = Signal(int, int, str)

    obj = IntSig()
    got = []
    obj.sig.connect(lambda d, t, m: got.append((d, t)))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")        # shiboken warns about the 32-bit wrap
        obj.sig.emit(FIFTEEN_GB, FIFTEEN_GB, "x")

    (wrapped_done, wrapped_total), = got
    assert wrapped_done < 0                       # silently corrupted, no raise
    assert percent(wrapped_done, wrapped_total) == 0   # clamp keeps it in range


# --------------------------------------------------------------------------- #
# 2. the visible subprocess console window
# --------------------------------------------------------------------------- #
def test_proc_run_injects_the_no_window_flag(monkeypatch):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(proc.subprocess, "run", fake_run)
    proc.run(["vol", "--help"])

    if proc.IS_WINDOWS:
        flags = captured["kwargs"]["creationflags"]
        assert flags & subprocess.CREATE_NO_WINDOW
        si = captured["kwargs"]["startupinfo"]
        assert si.dwFlags & subprocess.STARTF_USESHOWWINDOW
        assert si.wShowWindow == subprocess.SW_HIDE
    else:
        assert "creationflags" not in captured["kwargs"]


def test_proc_run_preserves_caller_creationflags(monkeypatch):
    captured = {}
    monkeypatch.setattr(
        proc.subprocess, "run",
        lambda cmd, **kw: captured.update(kw) or subprocess.CompletedProcess(cmd, 0),
    )
    proc.run(["x"], creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)

    if proc.IS_WINDOWS:
        assert captured["creationflags"] & subprocess.CREATE_NEW_PROCESS_GROUP
        assert captured["creationflags"] & subprocess.CREATE_NO_WINDOW


def test_volatility_runner_shells_out_through_proc(monkeypatch, tmp_path):
    """The one subprocess call in the codebase goes through ``proc.run``, so it
    inherits the no-window flags -- not raw ``subprocess.run``."""
    from app.core.volatility_runner import VolatilityRunner

    calls = {"proc_run": 0, "subprocess_run": 0}

    def fake_proc_run(cmd, **kwargs):
        calls["proc_run"] += 1
        out = kwargs.get("stdout")
        if hasattr(out, "write"):
            out.write(b"[]")
        return subprocess.CompletedProcess(cmd, 0, stderr=b"")

    monkeypatch.setattr(proc, "run", fake_proc_run)
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: calls.__setitem__("subprocess_run", calls["subprocess_run"] + 1),
    )

    runner = VolatilityRunner(binary="vol")
    runner.run_plugin("windows.pslist", str(tmp_path / "img.raw"),
                      tmp_path / "out" / "pslist.json")

    assert calls["proc_run"] == 1
    assert calls["subprocess_run"] == 0


# --------------------------------------------------------------------------- #
# 3. overlapping progress / completion dialogs
# --------------------------------------------------------------------------- #
def _find_progress_dialog(parent):
    return parent.findChild(QProgressDialog)


def test_progress_dialog_is_gone_before_the_completion_notice(qapp, monkeypatch):
    """Since 1.0.9 a successful job is announced by a toast (app/ui/notify.py),
    not a modal box; the progress dialog must already be off screen by then."""
    from app.ui import notify

    parent = QWidget()
    state = {}
    real_success = notify.success

    def spy_success(p, title, text):
        dlg = _find_progress_dialog(parent)
        state["visible_when_box_shown"] = bool(dlg and dlg.isVisible())
        return real_success(p, title, text)

    monkeypatch.setattr(notify, "success", spy_success)

    worker = _FakeWorker([(1, 3, "step one"), (3, 3, "summarising…")])
    run_job(parent, worker, title="RAM Analysis",
            on_success=lambda _r: None,
            completion_title="RAM analysis finished",
            completion_message=lambda _r: "All plugins succeeded.")

    assert state.get("visible_when_box_shown") is False


def test_progress_dialog_is_gone_before_the_error_box(qapp, monkeypatch):
    parent = QWidget()
    state = {}

    def fake_crit(p, title, text, *a, **k):
        dlg = _find_progress_dialog(parent)
        state["visible"] = bool(dlg and dlg.isVisible())
        return QMessageBox.StandardButton.Ok

    monkeypatch.setattr(QMessageBox, "critical", staticmethod(fake_crit))

    worker = _FakeWorker([(1, 3, "step one")], error="volatility not found")
    run_job(parent, worker, title="RAM Analysis",
            on_success=lambda _r: None, error_title="RAM analysis could not run")

    assert state.get("visible") is False


def test_run_job_closes_dialog_on_success_and_calls_cleanup_once(qapp):
    parent = QWidget()
    cleanups = []
    worker = _FakeWorker([(1, 2, "x"), (2, 2, "y")])
    handle = run_job(parent, worker, title="t",
                     on_success=lambda _r: None,
                     on_cleanup=lambda: cleanups.append(1))

    assert cleanups == [1]
    assert handle.dialog is None
    assert handle.worker is None
