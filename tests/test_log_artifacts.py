"""LogArtifacts: file/dir/zip -> evtx and firewall-log discovery."""

from __future__ import annotations

import zipfile
from pathlib import Path

from app.core.log_artifacts import LogArtifacts

FIXTURES = Path(__file__).parent / "fixtures" / "logs"


def test_single_evtx_file(tmp_path):
    f = tmp_path / "System.evtx"
    f.write_bytes(b"placeholder")
    art = LogArtifacts(f)
    assert [n for n, _ in art.iter_evtx()] == ["System.evtx"]
    assert list(art.iter_firewall_logs()) == []


def test_single_firewall_log_file():
    art = LogArtifacts(FIXTURES / "pfirewall_utc.log")
    found = list(art.iter_firewall_logs())
    assert len(found) == 1 and found[0][0] == "pfirewall_utc.log"


def test_directory_with_mixed_files(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    (d / "System.evtx").write_bytes(b"x")
    (d / "Sysmon.evtx").write_bytes(b"x")
    (d / "pfirewall.log").write_text((FIXTURES / "pfirewall_utc.log").read_text())
    (d / "readme.txt").write_text("not a log")

    art = LogArtifacts(d)
    evtx_names = sorted(n for n, _ in art.iter_evtx())
    assert evtx_names == ["Sysmon.evtx", "System.evtx"]
    fw_names = [n for n, _ in art.iter_firewall_logs()]
    assert fw_names == ["pfirewall.log"]


def test_zip_bundle_is_extracted_and_discovered(tmp_path):
    zip_path = tmp_path / "logs.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(FIXTURES / "pfirewall_utc.log", arcname="pfirewall.log")
        zf.writestr("System.evtx", b"placeholder")

    art = LogArtifacts(zip_path)
    assert sorted(n for n, _ in art.iter_evtx()) == ["System.evtx"]
    assert [n for n, _ in art.iter_firewall_logs()] == ["pfirewall.log"]


def test_empty_directory_yields_nothing(tmp_path):
    d = tmp_path / "empty"
    d.mkdir()
    art = LogArtifacts(d)
    assert list(art.iter_evtx()) == []
    assert list(art.iter_firewall_logs()) == []


def test_nonexistent_path_yields_nothing(tmp_path):
    art = LogArtifacts(tmp_path / "ghost")
    assert list(art.iter_evtx()) == []
    assert list(art.iter_firewall_logs()) == []


def test_log_file_without_fields_header_is_not_treated_as_firewall_log(tmp_path):
    f = tmp_path / "generic.log"
    f.write_text("2026-01-01 00:00:00 some unrelated log line\n")
    art = LogArtifacts(f)
    assert list(art.iter_firewall_logs()) == []
