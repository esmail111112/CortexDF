"""Shutdown ordering: no QThread may be destroyed while it is still running.

Qt aborts the process for that ("QThread: Destroyed while thread is still
running"), which on Windows is a fast-fail exit (0xC0000409) with no traceback,
no stderr and no Event Viewer entry -- so a plain "did it exit 0?" assertion is
the only thing that catches it. Opening a real case starts attack-chain builds
that take seconds; closing the window while they ran crashed every exit, after
the store had been closed and one worker had silently re-opened it.

The last test here drives the real widget stack in a subprocess and asserts the
process exit code, because an in-process assertion cannot observe a crash that
happens during interpreter teardown.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QThread  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from app.main import _shutdown  # noqa: E402
from app.ui import thread_registry  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
WINDOWS_FASTFAIL = 0xC0000409


@pytest.fixture()
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


class _Sleeper(QThread):
    """A worker that is still running when the code under test tears down."""

    def __init__(self, seconds: float = 1.0, on_finish=None) -> None:
        super().__init__()
        self._seconds = seconds
        self._on_finish = on_finish

    def run(self) -> None:
        import time

        time.sleep(self._seconds)
        if self._on_finish is not None:
            self._on_finish()


def test_registry_holds_a_running_worker_and_join_all_waits(qapp):
    import gc

    worker = thread_registry.start(_Sleeper(0.5))
    assert thread_registry.running() == [worker]
    del worker
    gc.collect()                      # the registry is now the only reference
    held = thread_registry.running()
    assert len(held) == 1 and held[0].isRunning()

    assert thread_registry.join_all() == []
    assert held[0].isFinished()
    assert thread_registry.running() == []


def test_a_non_thread_stand_in_is_started_but_not_tracked(qapp):
    """``run_job`` also takes synchronous stand-ins (the panel tests use them).
    They have no thread to join, and must never end up in the registry -- one
    unjoinable entry there would break every later join."""

    class _Fake:
        started = False

        def start(self):
            type(self).started = True

    fake = thread_registry.start(_Fake())
    assert fake.started is True
    assert thread_registry.running() == []
    assert thread_registry.join_all() == []


def test_shutdown_joins_workers_before_closing_the_store(qapp, db):
    """The store must still be open while a worker runs: closing first does not
    even leave it closed, because Database.connect() re-opens lazily."""
    seen = {}

    def note_state():
        seen["store_open_during_work"] = db._conn is not None

    thread_registry.start(_Sleeper(0.5, on_finish=note_state))
    _shutdown(db)

    assert seen["store_open_during_work"] is True
    assert db._conn is None
    assert thread_registry.running() == []


# -- the real widget stack, in a subprocess -----------------------------------

_SCRIPT = """
import os, sys, time
sys.path.insert(0, {repo!r})
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from app.core.models import AcquisitionInput
from app.db.connection import Database
from app.db.migrations import migrate
from app.core.case_manager import CaseManager
from app.ui import thread_registry, workers
from app.main import _shutdown

# an attack-chain build that is still running when the window closes
workers.AttackChainWorker.run = lambda self: time.sleep(2.0)

root = Path = __import__("pathlib").Path({root!r})
db = Database(root / "cortexdf.db")
migrate(db)
m = CaseManager(db, root, actor="shutdown-test")
case = m.create_case("shutdown", "", "tester")
src = root / "sample.bin"
src.write_bytes(b"cortexdf-shutdown-test" * 64)
m.import_evidence(case.case_id, src, "RAM", AcquisitionInput())

app = QApplication.instance() or QApplication([])
from app.ui.main_window import MainWindow
w = MainWindow(m)
w.show()
app.processEvents()
running = [type(t).__name__ for t in thread_registry.running()]
print("RUNNING:" + ",".join(running), flush=True)
assert running, "no background worker was started -- the test would prove nothing"
w.close()
app.processEvents()
if {do_shutdown!r}:
    _shutdown(db)
else:
    db.close()
sys.exit(0)
"""


def _run_stack(tmp_path: Path, *, do_shutdown: bool) -> subprocess.CompletedProcess:
    root = tmp_path / ("with" if do_shutdown else "without")
    root.mkdir()
    script = tmp_path / f"stack_{do_shutdown}.py"
    script.write_text(textwrap.dedent(_SCRIPT).format(
        repo=str(REPO), root=str(root), do_shutdown=do_shutdown), encoding="utf-8")
    env = dict(os.environ)
    env["QT_QPA_PLATFORM"] = "offscreen"
    env.pop("CORTEXDF_DB_KEY", None)
    return subprocess.run([sys.executable, "-u", str(script)], capture_output=True,
                          text=True, timeout=300, env=env)


def test_real_window_exits_cleanly_while_a_chain_build_runs(tmp_path):
    r = _run_stack(tmp_path, do_shutdown=True)
    assert "RUNNING:AttackChainWorker" in r.stdout, r.stdout + r.stderr
    assert r.returncode == 0, f"exit {r.returncode:#x}: {r.stdout[-2000:]} {r.stderr[-2000:]}"


@pytest.mark.skipif(sys.platform != "win32", reason="fast-fail exit code is Windows-specific")
def test_without_the_ordered_shutdown_the_same_stack_crashes(tmp_path):
    """Proves the test above can actually see the bug it guards against."""
    r = _run_stack(tmp_path, do_shutdown=False)
    assert "RUNNING:AttackChainWorker" in r.stdout, r.stdout + r.stderr
    assert (r.returncode & 0xFFFFFFFF) == WINDOWS_FASTFAIL, (
        f"expected the Qt fatal fast-fail {WINDOWS_FASTFAIL:#x}, got {r.returncode:#x}")
