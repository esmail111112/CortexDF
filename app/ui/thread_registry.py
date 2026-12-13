"""Every background ``QThread`` the UI starts, kept alive until it has finished.

A ``QThread`` must never be destroyed while its thread is still running: Qt
treats that as fatal ("QThread: Destroyed while thread is still running") and
aborts the process, which on Windows ends it with ``0xC0000409`` -- a
fast-fail, so there is no Python traceback, nothing on stderr (Qt sends the
message to the debugger output) and no Event Viewer entry. Before this module,
opening a real case started three attack-chain builds (~8 s each on a
35,000-row timeline) that nothing stopped or waited for. Closing the window
while they ran crashed CortexDF on every exit, after the store had already
been closed -- and one of those workers had quietly re-opened it.

Two rules follow:

* start every worker through :func:`start`. It holds a strong reference until
  the thread has finished, so neither a panel being rebuilt (theme switch,
  case switch) nor interpreter shutdown can destroy a worker mid-run;
* call :func:`join_all` before the case store is closed. ``app/main.py`` does
  this on every exit path (see ``_shutdown``).

References are released only on the main thread, and only for threads whose
``isFinished()`` is already true -- never from a worker's own ``finished``
signal, because dropping the last reference from inside the finishing thread
is exactly the destruction this module exists to prevent.
"""

from __future__ import annotations

from typing import List, Optional

from PySide6.QtCore import QThread

_LIVE: List[QThread] = []


def _is_finished(thread: QThread) -> bool:
    try:
        return bool(thread.isFinished())
    except RuntimeError:            # the C++ object is already gone
        return True
    except AttributeError:          # pragma: no cover - defensive; see start()
        return True


def _prune() -> None:
    _LIVE[:] = [t for t in _LIVE if not _is_finished(t)]


def start(thread: QThread) -> QThread:
    """Start ``thread``, keeping it referenced until it has finished.

    Only real ``QThread``s are tracked. ``run_job`` also accepts lightweight
    stand-ins that emit the same ``progress``/``succeeded``/``failed`` signals
    synchronously from ``start()`` (that is how the panel tests drive a job
    without spinning a thread); those have no thread to join and no
    ``isFinished()``, so they are simply started.
    """
    if isinstance(thread, QThread):
        _prune()
        if not any(t is thread for t in _LIVE):
            _LIVE.append(thread)
    thread.start()
    return thread


def cancel_all() -> List[str]:
    """Ask every tracked thread that supports it to stop early.

    Workers that can be interrupted safely (the AI narration, which only waits
    on the local model) expose ``cancel()``; analyses that write evidence
    results do not, and are left to finish. Returns the class names asked.
    """
    asked = []
    for thread in running():
        cancel = getattr(thread, "cancel", None)
        if callable(cancel):
            try:
                cancel()
                asked.append(type(thread).__name__)
            except Exception:       # pragma: no cover - never block the exit
                pass
    return asked


def running() -> List[QThread]:
    """The tracked threads that have not finished yet."""
    _prune()
    return list(_LIVE)


def join_all(timeout_ms: Optional[int] = None) -> List[str]:
    """Wait for every tracked thread to finish.

    With no timeout this waits as long as it takes: a worker that is still
    running cannot be destroyed safely, and its job (an attack-chain build, an
    analysis) writes to or reads from the case store, which must stay open
    until it is done. Returns the class names of any thread still running --
    only possible when a timeout is given.
    """
    for thread in list(_LIVE):
        try:
            if timeout_ms is None:
                thread.wait()
            else:
                thread.wait(timeout_ms)
        except RuntimeError:        # pragma: no cover - C++ object already gone
            pass
    still = [type(t).__name__ for t in _LIVE if not _is_finished(t)]
    _prune()
    return still
