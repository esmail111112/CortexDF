"""One shared 'run a background worker with a progress dialog' flow.

Every analyzer / case-level panel (RAM, Disk, Log, Timeline, Risk, Report,
Export, Import) does the same dance: start a ``QThread`` worker, show a modal
``QProgressDialog``, then on finish show a completion / error ``QMessageBox``.
Re-implemented per panel, that dance grew three independent bugs:

  1. progress values passed straight to ``QProgressDialog.setValue`` -- PySide6
     raises ``OverflowError`` for any value > 2**31-1 (e.g. a byte count for a
     15 GB image), flooding stderr;
  2. ``dlg.reset()`` with ``autoClose=False`` does **not** hide the dialog, so
     the completion ``QMessageBox`` appeared stacked on top of the still-visible
     "Summarising…" progress dialog;
  3. inconsistent worker-lifetime handling.

This module fixes all three in one place, and (1.0.9) decides how the end of
a job is announced -- see ``app/ui/notify.py``: success is a toast plus a
status-bar message that do not wait for anyone; a failure, or a job that
finished with failed parts, is a box that stays until acknowledged.


  * progress always goes through :func:`app.ui.progress_util.percent` -> a
    ``[0, 100]`` int the widget can never reject;
  * the progress dialog is explicitly ``close()``-d (which hides *and* schedules
    deletion) **before** any completion dialog is shown;
  * the worker is ref-held until it finishes, then released.
"""

from __future__ import annotations

from typing import Callable, Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QProgressDialog, QWidget

from app.ui import notify, thread_registry
from app.ui.progress_util import percent

__all__ = ["run_job", "JobHandle"]


class JobHandle:
    """Keeps the worker + dialog alive for the lifetime of one job."""

    def __init__(self, worker, dialog: QProgressDialog) -> None:
        self.worker = worker
        self.dialog = dialog

    def _close_dialog(self) -> None:
        close_progress(self.dialog)
        self.dialog = None


def close_progress(dlg: Optional[QProgressDialog]) -> None:
    """Take a progress dialog off the screen for good.

    ``reset()`` with ``autoClose=False`` leaves it visible; ``close()`` hides it
    but neither deletes it (every finished job leaked one) nor stops its
    internal show-timer, and it emits ``canceled`` on the way -- which would
    ask an already-finished worker to cancel. Hide, detach, delete."""
    if dlg is None:
        return
    try:
        dlg.canceled.disconnect()
    except (RuntimeError, TypeError):
        pass
    try:
        dlg.hide()
        dlg.deleteLater()
    except RuntimeError:        # pragma: no cover - C++ object already gone
        pass


def run_job(
    parent: QWidget,
    worker,
    *,
    title: str,
    on_success: Callable[[object], None],
    completion_title: Optional[str] = None,
    completion_message: Optional[Callable[[object], str]] = None,
    error_title: str = "Operation failed",
    on_cleanup: Optional[Callable[[], None]] = None,
    on_error: Optional[Callable[[str], None]] = None,
    preparing_text: str = "Preparing…",
    cancellable: bool = False,
) -> JobHandle:
    """Run ``worker`` (a QThread with ``progress(int,int,str)``, ``succeeded(obj)``
    and ``failed(str)`` signals) behind a modal progress dialog.

    ``on_success(result)``  -- always called (on the UI thread) after the
                               progress dialog has closed; do panel refresh here.
    ``completion_message``  -- optional ``result -> str | Completion``; the
                               summary announced *after* ``on_success``: a
                               fading toast when the job fully succeeded, a
                               box that waits for acknowledgement when it
                               finished with failed parts (``.failed``
                               non-empty, or ``Completion(ok=False)``).
    ``on_cleanup()``        -- optional; called after both success and failure
                               (e.g. re-enable the run button).
    ``on_error(err)``       -- optional; replaces the default error box (it
                               must still keep the error visible).
    ``cancellable``         -- show a Cancel button that calls ``worker.cancel()``
                               (the worker must have one). A worker that ends
                               with ``was_cancelled`` set gets no error box.
    """
    dlg = QProgressDialog(preparing_text, "Cancel" if cancellable else None,
                          0, 100, parent)
    dlg.setWindowTitle(title)
    dlg.setWindowModality(Qt.WindowModality.WindowModal)
    dlg.setAutoClose(False)
    dlg.setAutoReset(False)
    dlg.setMinimumDuration(0)
    dlg.setValue(0)

    handle = JobHandle(worker, dlg)

    def on_progress(done: int, total: int, message: str) -> None:
        d = handle.dialog
        if d is None:
            return
        d.setLabelText(message)
        d.setValue(percent(done, total))   # [0,100] -- never overflows

    def finish() -> None:
        handle._close_dialog()
        if on_cleanup is not None:
            on_cleanup()

    def on_ok(result) -> None:
        finish()
        on_success(result)
        if completion_message is not None:
            outcome = notify.as_completion(completion_message(result), result)
            if outcome is not None and outcome.text:
                notify.completed(parent, completion_title or title, outcome)
        handle.worker = None

    def on_fail(err: str) -> None:
        finish()
        if getattr(worker, "was_cancelled", False):
            handle.worker = None
            return
        if on_error is not None:
            on_error(err)
        else:
            notify.failure(parent, error_title, err)
        handle.worker = None

    if cancellable:
        dlg.canceled.connect(worker.cancel)
    worker.progress.connect(on_progress)
    worker.succeeded.connect(on_ok)
    worker.failed.connect(on_fail)
    thread_registry.start(worker)
    return handle
