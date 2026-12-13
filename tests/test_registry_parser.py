"""RegistryParser against real regf hives built with offreg.dll (Windows only)."""

from __future__ import annotations

import pytest

from app.core.registry_parser import RegistryParseError, RegistryParser
from tests.conftest import requires_offreg
from tests._synth_disk import RegKey, build_registry_hive

pytestmark = requires_offreg


def test_run_and_runonce_keys(tmp_path):
    hive = tmp_path / "SOFTWARE"
    build_registry_hive(hive, [
        RegKey(r"Microsoft\Windows\CurrentVersion\Run",
               {"Updater": r"C:\Users\user\evil.exe", "OneDrive": r"C:\OneDrive.exe"}),
        RegKey(r"Microsoft\Windows\CurrentVersion\RunOnce", {"cleanup": r"C:\Windows\Temp\x.bat"}),
    ])
    rows = RegistryParser().parse_hive(hive, evidence_id=1, run_id=1, hive_label="SOFTWARE")

    assert {r.value_name for r in rows} == {"Updater", "OneDrive", "cleanup"}
    assert all(r.artifact == "run_key" for r in rows)
    assert all(r.hive_name == "SOFTWARE" for r in rows)
    updater = next(r for r in rows if r.value_name == "Updater")
    assert updater.value_data == r"C:\Users\user\evil.exe"
    assert updater.key_path.endswith(r"\Run")
    assert updater.key_last_write and updater.key_last_write.endswith("Z")


def test_missing_target_keys_yield_no_rows(tmp_path):
    hive = tmp_path / "SOFTWARE"
    build_registry_hive(hive, [RegKey(r"Some\Unrelated\Key", {"x": "y"})])
    rows = RegistryParser().parse_hive(hive, evidence_id=1, run_id=1, hive_label="SOFTWARE")
    assert rows == []


def test_empty_run_key_is_fine(tmp_path):
    hive = tmp_path / "SOFTWARE"
    build_registry_hive(hive, [RegKey(r"Microsoft\Windows\CurrentVersion\Run", {})])
    rows = RegistryParser().parse_hive(hive, evidence_id=1, run_id=1, hive_label="SOFTWARE")
    assert rows == []


def test_corrupt_hive_raises(tmp_path):
    bad = tmp_path / "SOFTWARE"
    bad.write_bytes(b"regf" + b"\x00" * 200)
    with pytest.raises(RegistryParseError):
        RegistryParser().parse_hive(bad, evidence_id=1, run_id=1)
