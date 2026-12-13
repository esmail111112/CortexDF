"""Portable mode: the presentation copy keeps its case store beside the .exe.

Why this exists
---------------
A frozen CortexDF normally stores cases in ``%LOCALAPPDATA%\\CortexDF\\data``.
On the machine the demo is given from, that folder already holds real cases and
many gigabytes of imported evidence -- which is exactly what must not appear on
a projector, and exactly what a "clean build" cannot guarantee by convention
alone. Dropping a marker file next to the ``.exe`` moves the store into the
package's own folder, so the demo copy is separate from the working copy
*structurally*: it cannot see the other store, and cannot be polluted by it.

The risk worth testing is the inverse of the feature: a marker that fires when
it should not would silently move a real installation's case store, and the
investigator would open the application to find no cases at all. So most of
what follows checks that portable mode stays **off**.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from app import paths


@pytest.fixture()
def frozen_at(monkeypatch, tmp_path):
    """Simulate a frozen build whose .exe sits in a directory we control."""
    def _install(exe_dir: Path) -> Path:
        exe_dir.mkdir(parents=True, exist_ok=True)
        exe = exe_dir / "CortexDF.exe"
        exe.write_bytes(b"MZ")
        meipass = tmp_path / "_MEI999999"
        meipass.mkdir(exist_ok=True)
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "_MEIPASS", str(meipass), raising=False)
        monkeypatch.setattr(sys, "executable", str(exe))
        return exe
    return _install


@pytest.fixture()
def not_frozen(monkeypatch):
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)


# ------------------------------------------------------------------- it works
def test_a_marker_beside_the_exe_moves_the_store_into_the_package(frozen_at,
                                                                  tmp_path):
    package = tmp_path / "CortexDF-Demo-Ready"
    frozen_at(package)
    (package / paths.PORTABLE_MARKER).write_text("portable", encoding="utf-8")

    assert paths.is_portable() is True
    assert paths.default_data_root() == package / "data"


def test_the_exe_directory_is_the_exe_not_the_unpack_directory(frozen_at, tmp_path):
    """One-file builds unpack to a new %TEMP% folder every launch.

    Resolving the store against that would hand the investigator an empty case
    list on the second launch, so it must come from sys.executable.
    """
    package = tmp_path / "pkg"
    exe = frozen_at(package)
    (package / paths.PORTABLE_MARKER).write_text("x", encoding="utf-8")

    assert paths.executable_dir() == exe.parent
    assert paths.executable_dir() != Path(sys._MEIPASS)
    assert Path(sys._MEIPASS) not in paths.default_data_root().parents


def test_the_bundled_resources_still_come_from_the_unpack_directory(frozen_at,
                                                                    tmp_path):
    """Portable mode moves WRITABLE data only. Migrations stay bundled."""
    package = tmp_path / "pkg"
    frozen_at(package)
    (package / paths.PORTABLE_MARKER).write_text("x", encoding="utf-8")

    migrations = paths.resource_path("app", "db", "migrations")
    assert Path(sys._MEIPASS) in migrations.parents
    assert package not in migrations.parents


# -------------------------------------------------------- it stays off by default
def test_a_frozen_build_without_the_marker_uses_localappdata(frozen_at, tmp_path,
                                                             monkeypatch):
    package = tmp_path / "pkg"
    frozen_at(package)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData"))

    assert paths.is_portable() is False
    assert paths.default_data_root() == tmp_path / "AppData" / "CortexDF" / "data"


def test_running_from_source_is_never_portable(not_frozen, tmp_path, monkeypatch):
    """Even with a marker lying around, source mode keeps the project's data/."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / paths.PORTABLE_MARKER).write_text("x", encoding="utf-8")

    assert paths.is_portable() is False
    assert paths.default_data_root() == paths.PROJECT_ROOT / "data"


def test_a_directory_named_like_the_marker_does_not_count(frozen_at, tmp_path,
                                                          monkeypatch):
    """``is_file()``, not ``exists()`` -- a stray folder must not flip the store."""
    package = tmp_path / "pkg"
    frozen_at(package)
    (package / paths.PORTABLE_MARKER).mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData"))

    assert paths.is_portable() is False
    assert paths.default_data_root() == tmp_path / "AppData" / "CortexDF" / "data"


def test_the_marker_name_is_specific_enough_to_be_deliberate():
    """Nobody drops a file called this by accident next to an application."""
    assert paths.PORTABLE_MARKER == "cortexdf-portable.txt"
    assert paths.PORTABLE_MARKER.endswith(".txt")   # readable, so it explains itself


# ------------------------------------------------------- the guard still applies
def test_the_portable_store_is_still_guarded_against_stray_code(frozen_at, tmp_path,
                                                                monkeypatch):
    """Portable mode changes WHERE production data is, not that it is protected."""
    package = tmp_path / "pkg"
    frozen_at(package)
    (package / paths.PORTABLE_MARKER).write_text("x", encoding="utf-8")
    monkeypatch.setattr(paths, "PRODUCTION_DATA_ROOT", paths.default_data_root())

    store = paths.default_data_root() / "cortexdf.db"
    with pytest.raises(paths.ProductionDataError):
        paths.guard_data_path(store, what="db path")
    paths.guard_data_path(store, allow_production_data=True)      # the app may


# --------------------------------------------------------- the packaging script
def test_the_demo_build_script_is_present_and_importable():
    """It is the only supported way to produce the presentation copy."""
    script = Path(paths.PROJECT_ROOT) / "packaging" / "make_demo_build.py"
    assert script.is_file()
    source = script.read_text(encoding="utf-8")
    # it must verify emptiness, not merely assemble a folder
    assert "verify_empty" in source
    assert "verify_end_to_end" in source
    assert "verify_both_themes" in source
    assert paths.PORTABLE_MARKER in source or "PORTABLE_MARKER" in source


def test_the_smoke_output_reports_what_the_store_holds():
    """The demo build's "zero cases" claim is read off this line."""
    main_py = (Path(paths.PROJECT_ROOT) / "app" / "main.py").read_text(
        encoding="utf-8")
    assert "store contents" in main_py
    for field in ("cases=", "evidence=", "migrations=", "portable="):
        assert field in main_py, field
