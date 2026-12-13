"""The packaging script never runs a frozen build outside ``dist/``.

On the development machine only ``dist/`` is excluded from Kaspersky. The
2026-09-22 detections were on copies the verification had made in %TEMP%, and a
one-file build is flagged even inside ``dist/`` because it unpacks and runs its
code from %TEMP% -- so the script builds one-dir by default and every scratch
copy lives in ``dist/_verify``.
"""

from __future__ import annotations

import ast
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "packaging" / "make_demo_build.py"


@pytest.fixture(scope="module")
def build():
    spec = importlib.util.spec_from_file_location("make_demo_build", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_frozen_runs_are_refused_outside_dist(build, tmp_path):
    exe = tmp_path / "CortexDF.exe"
    exe.write_bytes(b"MZ")
    with pytest.raises(SystemExit, match="only"):
        build.run_frozen(exe, {})


def test_scratch_copies_live_in_the_excluded_folder(build):
    assert build.VERIFY_DIR == ROOT / "dist" / "_verify"
    with build._scratch("probe_") as work:
        assert Path(work).parent == build.VERIFY_DIR


def test_no_scratch_directory_without_an_explicit_location():
    """A bare TemporaryDirectory()/mkdtemp() lands in %TEMP% -- not excluded."""
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in (
                "TemporaryDirectory", "mkdtemp", "mkstemp"):
            assert any(kw.arg == "dir" for kw in node.keywords), ast.unparse(node)


def test_one_dir_is_the_default(build, monkeypatch):
    seen = {}

    class _Done(Exception):
        pass

    def fake_run(cmd, **kw):
        seen["env"] = kw.get("env", {})
        raise _Done

    monkeypatch.setattr(build.subprocess, "run", fake_run)
    with pytest.raises(_Done):
        build.build_exe(onefile=False)
    assert seen["env"]["CORTEXDF_ONEFILE"] == "0"
    assert build._built(False) == ROOT / "dist" / "CortexDF"


def test_the_deliverable_ships_an_empty_data_folder():
    """The store the verification created is encrypted with a key in the
    build machine's credential store; it must never be packaged."""
    src = SCRIPT.read_text(encoding="utf-8")
    body = src[src.index("def zip_it("):]
    assert 'shutil.rmtree(run_dir / "data")' in body
    assert body.index('shutil.rmtree(run_dir / "data")') < body.index("zipfile.ZipFile(archive")
