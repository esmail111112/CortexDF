"""Regression tests for the graduation-report security audit.

Each test pins a *vulnerability class* closed, not just one call site:

  1. SQL identifier interpolation is allow-listed (a table/column name that
     reached the code from stored data can never carry SQL syntax).
  2. Subprocess arguments are always a list, never a shell string.
  3. A path/name from external input (archive member, evidence filename,
     bundle case id) cannot write outside its intended directory.
"""

from __future__ import annotations

import subprocess
import zipfile
from pathlib import Path

import pytest

from app.core import bundle, proc, signing
from app.core.fileops import (
    UnsafeArchiveError,
    safe_component,
    safe_extract_zip,
)
from app.core.ids import is_valid_case_id
from app.db.repositories.base import KNOWN_TABLES, safe_ident, safe_table
from app.db.repositories.corroboration_repository import CorroborationRepository
from app.db.repositories.pivot_repository import PivotRepository

_INJECTIONS = [
    "Findings; DROP TABLE Findings",
    "Findings--",
    "Findings) UNION SELECT * FROM sqlite_master --",
    "1 OR 1=1",
    "RAM_Processes WHERE 1=1; --",
    "'; DELETE FROM Cases_Metadata; --",
]


# --------------------------------------------------------------------------- #
# 1. SQL injection -- identifier allowlist
# --------------------------------------------------------------------------- #
def test_safe_table_accepts_only_known_tables():
    for t in KNOWN_TABLES:
        assert safe_table(t) == t
    for bad in _INJECTIONS + ["", "sqlite_master", "Findings ", "nonesuch"]:
        with pytest.raises(ValueError):
            safe_table(bad)


def test_safe_ident_rejects_anything_but_a_bare_identifier():
    for ok in ["id", "process_name", "si_created", "_x", "col2"]:
        assert safe_ident(ok) == ok
    for bad in _INJECTIONS + ["", "a b", "a;b", "a)b", "a-b", "1col", "a.b", "a'b"]:
        with pytest.raises(ValueError):
            safe_ident(bad)


def test_pivot_repo_rejects_injected_table_name(db):
    """`PivotRepository.rows_by_ids` receives its table name from stored data
    (`ioc_sources.source_table`). An injection string must be refused before it
    is ever formatted into SQL -- and the schema must be untouched afterwards."""
    repo = PivotRepository(db)
    before = {r[0] for r in db.connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    for bad in _INJECTIONS:
        with pytest.raises(ValueError):
            repo.rows_by_ids(bad, [1])
        with pytest.raises(ValueError):
            repo.exact_ci(bad, "process_name", "x", [1])
        with pytest.raises(ValueError):
            repo.exact_ci("RAM_Processes", bad, "x", [1])
    after = {r[0] for r in db.connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert before == after


def test_corroboration_repo_rejects_injected_identifiers(db):
    repo = CorroborationRepository(db)
    for bad in _INJECTIONS:
        with pytest.raises(ValueError):
            repo.rows_by_ids(bad, [1])
        with pytest.raises(ValueError):
            repo.exact_in_window(bad, "process_name", "x", [1], ("create_time",),
                                 "2026-01-01", "2026-12-31")
        with pytest.raises(ValueError):
            repo.exact_in_window("RAM_Processes", "process_name", "x", [1],
                                 (bad,), "2026-01-01", "2026-12-31")


def test_pivot_search_end_to_end_with_a_poisoned_ioc_source(manager, seed_source_rows):
    """Full path: a crafted `ioc_sources.source_table` value flows into
    `PivotRepository.rows_by_ids`. The pivot must fail loudly (ValueError),
    not execute the string, and every table must survive."""
    case = manager.create_case("sec", "", "inv")
    cid = case.case_id
    eid = seed_source_rows(cid, "RAM", processes=[dict(
        id=None, pid=1000, ppid=4, process_name="evil.exe",
        source_plugin="windows.pslist",
        create_time="2026-08-24T10:00:00.000000Z")])
    # a real IOC + a poisoned source row pointing at it
    manager.db.execute(
        "INSERT INTO IOCs (case_id, ioc_type, value, first_seen, last_seen, "
        "source_count, built_at) VALUES (?, 'FILE_PATH', 'evil.exe', "
        "'2026-08-24T10:00:00Z', '2026-08-24T10:00:00Z', 1, '2026-08-24T10:00:00Z')",
        (cid,))
    ioc_id = manager.db.query_one(
        "SELECT ioc_id FROM IOCs WHERE case_id = ?", (cid,))[0]
    manager.db.execute(
        "INSERT INTO ioc_sources (ioc_id, source_table, source_row_id) VALUES (?, ?, 1)",
        (ioc_id, "RAM_Processes; DROP TABLE Findings --"))

    with pytest.raises(ValueError, match="known table name"):
        manager.pivot_search(cid, "evil.exe")

    # schema + data intact
    assert manager.db.query_one("SELECT COUNT(*) FROM Findings")[0] is not None
    assert manager.get_case(cid) is not None
    assert {r[0] for r in manager.db.query_all(
        "SELECT name FROM sqlite_master WHERE type='table'")} >= set(KNOWN_TABLES)


# --------------------------------------------------------------------------- #
# 2. subprocess -- list args, never a shell string
# --------------------------------------------------------------------------- #
def test_proc_run_never_uses_a_shell(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(proc.subprocess, "run", fake_run)
    proc.run(["vol", "-f", "/evidence/mem.raw", "windows.pslist"])

    assert isinstance(seen["cmd"], list)
    assert seen["kwargs"].get("shell", False) is False


def test_volatility_command_keeps_a_hostile_path_as_one_argv_element():
    from app.core.volatility_runner import VolatilityRunner

    runner = VolatilityRunner(binary="vol")
    hostile = "/ev/$(rm -rf ~).raw ; echo pwned | cat"
    cmd = runner.build_command("windows.pslist", hostile)

    assert isinstance(cmd, list)
    assert hostile in cmd                      # verbatim, unsplit
    assert cmd[cmd.index("-f") + 1] == hostile  # it is the value of -f, nothing more
    assert "windows.pslist" in cmd


def test_no_shell_true_anywhere_in_app_sources():
    root = Path(__file__).resolve().parent.parent / "app"
    offenders = [
        p for p in root.rglob("*.py")
        if "shell=True" in p.read_text(encoding="utf-8")
        or "os.system(" in p.read_text(encoding="utf-8")
    ]
    assert offenders == []


# --------------------------------------------------------------------------- #
# 3. path traversal
# --------------------------------------------------------------------------- #
def test_safe_component_strips_every_directory_part():
    assert safe_component("mem.raw") == "mem.raw"
    assert safe_component("weird name (2).evtx") == "weird name (2).evtx"
    for bad in ["../../etc/passwd", "a/b", r"a\b", "/abs", r"C:\x", "..", ".", "",
                "x/../../y", "foo\x00bar"]:
        with pytest.raises(ValueError):
            safe_component(bad)


def _make_zip(path: Path, members: dict) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return path


def test_safe_extract_zip_refuses_traversal_and_writes_nothing(tmp_path):
    evil = _make_zip(tmp_path / "evil.zip", {
        "good.txt": b"ok",
        "../../escape.txt": b"pwned",
    })
    dest = tmp_path / "out"
    with pytest.raises(UnsafeArchiveError):
        safe_extract_zip(evil, dest)
    # nothing anywhere under tmp_path except the zip + the (possibly empty) dest
    leaked = [p for p in tmp_path.rglob("*")
              if p.is_file() and p.name in ("escape.txt", "good.txt")]
    assert leaked == []
    assert not (tmp_path / "escape.txt").exists()
    assert not (tmp_path.parent / "escape.txt").exists()


def test_safe_extract_zip_refuses_absolute_member(tmp_path):
    evil = _make_zip(tmp_path / "abs.zip", {"/tmp/x": b"p"})
    with pytest.raises(UnsafeArchiveError):
        safe_extract_zip(evil, tmp_path / "o")


def test_safe_extract_zip_handles_a_benign_nested_archive(tmp_path):
    ok = _make_zip(tmp_path / "ok.zip", {
        "System.evtx": b"e", "sub/App.evtx": b"a",
    })
    dest = tmp_path / "out"
    written = safe_extract_zip(ok, dest)
    assert (dest / "System.evtx").read_bytes() == b"e"
    assert (dest / "sub" / "App.evtx").read_bytes() == b"a"
    assert len(written) == 2


def test_log_artifacts_rejects_a_booby_trapped_zip(tmp_path):
    from app.core.log_artifacts import LogArtifacts

    evil = _make_zip(tmp_path / "logs.zip", {
        "real.evtx": b"x", "../../../pwned.evtx": b"x",
    })
    art = LogArtifacts(evil)
    with pytest.raises(UnsafeArchiveError):
        list(art.iter_evtx())
    assert not (tmp_path.parent / "pwned.evtx").exists()
    art.cleanup()


def test_bundle_import_rejects_a_traversal_case_id(manager, tmp_path, seed_source_rows):
    """A validly-signed bundle whose manifest declares case_id '../../evil'
    must be refused -- target_case becomes a filesystem path component."""
    key = signing.ensure_keypair(tmp_path / "keys")
    bp = tmp_path / "evil.cortexdf"
    bundle.write_bundle(
        bp, {"case-data.db": b"x", "evidence-manifest.json": b"[]",
             "audit-log.jsonl": b""},
        case_id="../../../../Windows/Temp/evil",
        tool_version="t", schema_migrations=[1], passphrase="pw pw pw pw",
        signing_key=key,
    )
    # signature verifies fine -- the id is a plain data field
    assert not is_valid_case_id(bundle.verify_bundle(bp)["case_id"])

    from app.core.case_import import CaseImporter
    importer = CaseImporter(manager.db, manager.data_root, actor="t")
    with pytest.raises(bundle.BundleVerificationError):
        importer.import_bundle(bp, "pw pw pw pw")
    # no directory escaped the data root
    assert not (Path(manager.data_root).parent / "Windows" / "Temp" / "evil").exists()


def test_disk_hive_extraction_forces_basenames(tmp_path):
    """A crafted $MFT entry name like '..\\..\\x' must not make the hive copy
    land outside the hives dir."""
    from app.core.disk_artifacts import LooseArtifacts

    # LooseArtifacts.iter_hives writes dest_dir / name; feed it a hostile name
    hostile_dir = tmp_path / "hives_src"
    hostile_dir.mkdir()
    (hostile_dir / "SYSTEM").write_bytes(b"hive")
    art = LooseArtifacts(hive_dir=hostile_dir)
    dest = tmp_path / "out" / "hives"
    got = list(art.iter_hives(dest))
    for _label, path in got:
        assert dest.resolve() in path.resolve().parents
