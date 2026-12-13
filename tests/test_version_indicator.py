"""The always-visible build indicator, and the version numbers behind it.

Why this is worth a test file
-----------------------------
Three separate reports of "the feature isn't there" have now come down to
*which build is running*, not to the feature. Twice it was a stale ``.exe``;
once it was a current ``.exe`` opening a case store whose schema had stopped at
migration 015 while the build carried 22. Neither is visible from the running
application unless the application says so, which it now does -- in the window
title and the status bar.

Two failure modes are guarded here: the indicator disappearing, and
``app/version.py`` drifting out of step with the Windows version resource that
PyInstaller stamps into the ``.exe`` (which is what someone reads off the file's
Properties dialog when they are checking by hand).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app import version  # noqa: E402
from app.db.migrations import discover_migrations  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parents[1]
VERSION_RESOURCE = PROJECT_ROOT / "packaging" / "version_info.txt"


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


# ---------------------------------------------------------------- the numbers
def test_version_is_a_three_part_release_number():
    assert re.fullmatch(r"\d+\.\d+\.\d+", version.__version__), version.__version__


def test_version_tuple_matches_the_string():
    major, minor, patch = (int(p) for p in version.__version__.split("."))
    assert version.VERSION_TUPLE[:3] == (major, minor, patch)


def test_windows_version_resource_is_in_step_with_app_version():
    """``packaging/version_info.txt`` is a separate file PyInstaller stamps into
    the .exe. If it drifts, the file Properties dialog lies about the build --
    the exact thing the indicator exists to stop needing."""
    text = VERSION_RESOURCE.read_text(encoding="utf-8")
    assert f"'{version.__version__}'" in text, (
        f"packaging/version_info.txt does not mention {version.__version__}")
    tuple_text = ", ".join(str(n) for n in version.VERSION_TUPLE)
    assert f"filevers=({tuple_text})" in text
    assert f"prodvers=({tuple_text})" in text


def test_migration_count_matches_the_files_on_disk():
    assert version.migration_count() == len(discover_migrations())
    assert version.migration_count() > 0


# ----------------------------------------------------------------- the label
def test_build_label_states_version_and_migration_count():
    label = version.build_label()
    assert version.__version__ in label
    assert f"{version.migration_count()} migrations" in label


def test_build_label_flags_a_store_behind_the_build():
    """The stale-store case: a current build on an older schema must say so."""
    behind = version.build_label(applied=15)
    assert "(store at 15)" in behind
    assert version.build_label(applied=version.migration_count()).endswith(
        "migrations")


def test_window_title_carries_the_build_label():
    title = version.window_title()
    assert title.startswith("CortexDF")
    assert version.build_label() in title


# ------------------------------------------------------------- in the window
def test_main_window_title_shows_the_running_build(qapp, manager):
    window = MainWindow(manager)
    try:
        title = window.windowTitle()
        assert "CortexDF" in title
        assert f"v{version.__version__}" in title
        assert f"{version.migration_count()} migrations" in title
    finally:
        window.close()


def test_status_bar_shows_the_same_build_label(qapp, manager):
    window = MainWindow(manager)
    try:
        shown = window.build_indicator_text()
        assert f"v{version.__version__}" in shown
        assert f"{version.migration_count()} migrations" in shown
        # and it is a permanent widget, not a transient status message that a
        # later showMessage() would wipe out
        window.statusBar().showMessage("something else", 1000)
        assert window.build_indicator_text() == shown
    finally:
        window.close()


def test_a_freshly_migrated_store_reports_no_mismatch(qapp, manager):
    """Normal case: the store is fully migrated, so no bracketed warning."""
    window = MainWindow(manager)
    try:
        assert "(store at" not in window.build_indicator_text()
    finally:
        window.close()


def test_the_indicator_survives_a_store_that_cannot_answer(qapp, manager):
    """A diagnostic aid must never be the reason the window fails to build."""
    from app.ui import main_window as mw

    class Exploding:
        def __getattr__(self, name):
            raise RuntimeError("no schema here")

    broken = type("M", (), {"db": Exploding()})()
    assert mw.applied_migration_count(broken) is None

    window = MainWindow(manager)
    try:
        assert version.__version__ in window.build_indicator_text()
    finally:
        window.close()
