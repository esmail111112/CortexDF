"""Run-mode detection for a packaged (PyInstaller-frozen) build vs. source.

This is real application logic -- where the case store and the bundled
read-only resources live changes when CortexDF runs as ``CortexDF.exe`` -- so
it gets a test even though the packaging itself is not unit-testable.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from app import paths


@pytest.fixture()
def frozen(monkeypatch, tmp_path):
    """Simulate a PyInstaller bundle: ``sys.frozen`` + ``sys._MEIPASS``."""
    meipass = tmp_path / "_MEI123456"
    meipass.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(meipass), raising=False)
    return meipass


@pytest.fixture()
def not_frozen(monkeypatch):
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)


# --------------------------------------------------------------------------- #
# is_frozen()
# --------------------------------------------------------------------------- #
def test_is_frozen_false_from_source(not_frozen):
    assert paths.is_frozen() is False


def test_is_frozen_true_only_with_both_markers(monkeypatch, tmp_path):
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert paths.is_frozen() is False          # frozen set, but no _MEIPASS

    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert paths.is_frozen() is True


# --------------------------------------------------------------------------- #
# default_data_root()
# --------------------------------------------------------------------------- #
def test_data_root_from_source_is_project_data(not_frozen):
    root = paths.default_data_root()
    assert root == paths.PROJECT_ROOT / "data"
    assert root.name == "data"


def test_data_root_when_frozen_is_per_user_localappdata(frozen, monkeypatch, tmp_path):
    fake_lad = tmp_path / "LocalAppData"
    monkeypatch.setenv("LOCALAPPDATA", str(fake_lad))
    root = paths.default_data_root()
    assert root == fake_lad / "CortexDF" / "data"
    # crucially: NOT inside the volatile _MEIPASS extraction dir
    assert str(root).startswith(str(fake_lad))
    assert "_MEI" not in str(root)


def test_data_root_when_frozen_falls_back_without_localappdata(frozen, monkeypatch):
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    root = paths.default_data_root()
    assert root == Path.home() / "CortexDF" / "data"


def test_data_root_when_frozen_prefers_appdata_over_home(frozen, monkeypatch, tmp_path):
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    assert paths.default_data_root() == tmp_path / "Roaming" / "CortexDF" / "data"


# --------------------------------------------------------------------------- #
# resource_path()
# --------------------------------------------------------------------------- #
def test_resource_path_from_source_is_project_relative(not_frozen):
    assert paths.resource_path("app", "db", "migrations") == (
        paths.PROJECT_ROOT / "app" / "db" / "migrations")
    # the real bundled resources exist on this path from source
    assert paths.resource_path("app", "db", "migrations").is_dir()
    assert paths.resource_path("app", "report_templates",
                               "case_report.html.j2").is_file()


def test_resource_path_when_frozen_is_meipass_relative(frozen):
    assert paths.resource_path("app", "db", "migrations") == (
        frozen / "app" / "db" / "migrations")
    assert paths.resource_path("cortexdf.ico") == frozen / "cortexdf.ico"


# --------------------------------------------------------------------------- #
# the production-data guard stays coherent
# --------------------------------------------------------------------------- #
def test_guard_still_protects_the_data_root_and_allows_opt_in(tmp_path):
    # whatever PRODUCTION_DATA_ROOT resolves to for this run, the guard fires
    with pytest.raises(paths.ProductionDataError):
        paths.guard_data_path(paths.PRODUCTION_DATA_ROOT / "cortexdf.db")
    # ... and lets the real app (explicit opt-in) and isolated paths through
    paths.guard_data_path(paths.PRODUCTION_DATA_ROOT / "cortexdf.db",
                          allow_production_data=True)
    paths.guard_data_path(tmp_path / "isolated" / "cortexdf.db")


def test_module_snapshot_matches_the_live_functions_in_source_mode(not_frozen):
    """Sanity: the module-level constants agree with the functions that a
    fresh (frozen) import would evaluate."""
    assert paths.IS_FROZEN == paths.is_frozen()
    assert paths.PRODUCTION_DATA_ROOT == paths.default_data_root()


def test_volatility_ready_ignores_missing_package_when_frozen(frozen, monkeypatch):
    """In a frozen build the volatility3 *package* is intentionally absent;
    RAM analysis only needs the external `vol` binary."""
    from app.core import volatility_runner as vr

    monkeypatch.setattr(vr, "find_vol_binary", lambda: r"C:\tools\vol.exe")
    # force the package import to fail even if it is installed in this dev env
    monkeypatch.setitem(sys.modules, "volatility3", None)
    env = vr.volatility_environment()
    assert env["vol_binary"] == r"C:\tools\vol.exe"
    assert env["volatility3_importable"] is False
    assert env["ready"] is True            # frozen + binary present == ready
