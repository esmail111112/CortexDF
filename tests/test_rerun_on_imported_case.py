"""Re-running analysis on evidence that arrived in a ``.cortexdf`` bundle.

Reproduced before the fix (fresh destination DB, so evidence ids line up with
the origin -- the case where the collision happens):

  RAM re-run -> PermissionError: [Errno 13] ... derived\\volatility\\1\\windows.info.json
               (fake runner: shutil.copyfile; REAL VolatilityRunner:
                volatility_runner.py:216 ``open(output_path, "wb")``)
  Log re-run -> PermissionError: [Errno 13] ... derived\\logs\\2\\windows_events.json

and, after either crash, the first plugin/module's ``Analysis_Runs`` row was
left RUNNING -- ``is_analysis_running()`` stayed True permanently, i.e. the
evidence read as "in progress" with its Run button disabled for good.

With a destination that already held evidence (ids differ) there was no crash,
but the imported outputs were filed under the ORIGIN evidence ids and the
imported runs' ``output_path`` still named files on the origin machine.

Timeline/IOC rebuild, Risk recompute, Attack Chain and Report regeneration
were exercised the same way and did not collide (they write only to the
database, or to a freshly-named report file) -- covered here so they stay so.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

from app.core.case_manager import CaseManager
from app.core.models import AcquisitionInput
from app.core.volatility_runner import VolatilityRunner
from app.db.connection import Database
from app.db.migrations import migrate
from tests.conftest import LOG_FIXTURES, FakeVolatilityRunner, install_fake_evtx

PW = "rerun on import"


def _new_manager(root: Path) -> CaseManager:
    root.mkdir(parents=True)
    db = Database(root / "cortexdf.db")
    migrate(db)
    return CaseManager(db, root, actor="dest")


@pytest.fixture()
def exported(manager, tmp_path, monkeypatch):
    """An analysed RAM + Log case (with timeline, risk, report), exported in full."""
    install_fake_evtx(monkeypatch)
    case = manager.create_case("rerun source", "", "inv")
    mem = tmp_path / "memory.raw"
    mem.write_bytes(os.urandom(2048))
    ram = manager.import_evidence(case.case_id, mem, "RAM", AcquisitionInput())
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "mixed.evtx").write_bytes(b"placeholder")
    (logs / "sysmon.evtx").write_bytes(b"placeholder")
    shutil.copyfile(LOG_FIXTURES / "pfirewall_utc.log", logs / "pfirewall.log")
    lg = manager.import_evidence(case.case_id, logs, "Logs", AcquisitionInput())
    manager._ram_analyzer.runner = FakeVolatilityRunner()
    manager.run_ram_analysis(ram.evidence_id)
    manager.run_log_analysis(lg.evidence_id)
    manager.build_correlation(case.case_id)
    manager.compute_risk(case.case_id)
    manager.generate_report(case.case_id)
    keys = tmp_path / "keys"
    keys.mkdir()
    bundle = tmp_path / "case.cortexdf"
    manager.export_case(case.case_id, bundle, PW, key_dir=keys)
    return bundle


def _import(dest: CaseManager, bundle: Path):
    imp = dest.import_case(bundle, PW, new_case_id=dest.next_case_id_for_import())
    evs = {e.evidence_type: e for e in dest.list_evidence(imp.new_case_id)}
    return imp.new_case_id, evs["RAM"], evs["Logs"]


def _read_only(folder: Path) -> dict:
    return {p: p.read_bytes() for p in folder.rglob("*")
            if p.is_file() and not os.access(p, os.W_OK)}


def _derived(dest, cid, kind, eid) -> Path:
    return dest.data_root / cid / "evidence" / "derived" / kind / str(eid)


def test_ram_rerun_on_imported_evidence_writes_beside_the_imported_record(exported, tmp_path):
    dest = _new_manager(tmp_path / "dest")
    cid, ram, _logs = _import(dest, exported)
    vol = _derived(dest, cid, "volatility", ram.evidence_id)
    imported = _read_only(vol)
    assert len(imported) == 7                         # the origin's 7 plugin JSONs, read-only

    dest._ram_analyzer.runner = FakeVolatilityRunner()
    summary = dest.run_ram_analysis(ram.evidence_id)   # crashed with PermissionError before
    assert len(summary.completed) == 7 and not summary.failed
    out = Path(summary.output_dir)
    assert out.parent == vol and out.name.startswith("rerun-")
    assert _read_only(vol) == imported                # the imported record is untouched
    assert not dest.is_analysis_running(ram.evidence_id)
    runs = dest.analysis_runs(ram.evidence_id, "RAM")[-7:]
    assert all(r.status == "COMPLETED" and Path(r.output_path).parent == out for r in runs)


def test_ram_rerun_through_the_real_volatility_runner_write_path(exported, tmp_path):
    """The real runner opens <plugin>.json for writing before it starts `vol` --
    the exact line that raised. Here `vol` is a stand-in executable, so every
    plugin FAILS -- but cleanly, and nothing imported is touched."""
    dest = _new_manager(tmp_path / "dest")
    cid, ram, _logs = _import(dest, exported)
    vol = _derived(dest, cid, "volatility", ram.evidence_id)
    imported = _read_only(vol)
    dest._ram_analyzer.runner = VolatilityRunner(binary=sys.executable, timeout_seconds=30)
    summary = dest.run_ram_analysis(ram.evidence_id)
    assert summary.outcomes and all(o.status == "FAILED" for o in summary.outcomes)
    assert _read_only(vol) == imported
    assert not dest.is_analysis_running(ram.evidence_id)


def test_log_rerun_on_imported_evidence_writes_beside_the_imported_record(exported, tmp_path, monkeypatch):
    install_fake_evtx(monkeypatch)
    dest = _new_manager(tmp_path / "dest")
    cid, _ram, logs = _import(dest, exported)
    folder = _derived(dest, cid, "logs", logs.evidence_id)
    imported = _read_only(folder)
    assert {p.name for p in imported} == {"windows_events.json", "sysmon.json", "network.json"}

    summary = dest.run_log_analysis(logs.evidence_id)  # crashed with PermissionError before
    assert len(summary.completed) == 3
    assert Path(summary.output_dir).name.startswith("rerun-")
    assert _read_only(folder) == imported
    assert not dest.is_analysis_running(logs.evidence_id)


def test_imported_outputs_are_filed_under_the_new_evidence_ids(exported, tmp_path):
    """Destination already holds evidence, so the imported items get new ids."""
    dest = _new_manager(tmp_path / "dest")
    pre = dest.create_case("pre-existing", "", "inv")
    for i in range(3):
        f = tmp_path / f"pre{i}.bin"
        f.write_bytes(os.urandom(512))
        dest.import_evidence(pre.case_id, f, "RAM", AcquisitionInput())
    cid, ram, logs = _import(dest, exported)
    assert (ram.evidence_id, logs.evidence_id) == (4, 5)          # origin had #1 / #2

    derived = dest.data_root / cid / "evidence" / "derived"
    assert sorted(p.name for p in (derived / "volatility").iterdir()) == ["4"]
    assert sorted(p.name for p in (derived / "logs").iterdir()) == ["5"]
    # imported runs point at the local copies, not the origin machine
    for r in dest.analysis_runs(ram.evidence_id, "RAM") + dest.analysis_runs(logs.evidence_id, "LOG"):
        assert Path(r.output_path).is_file()
        assert Path(r.output_path).is_relative_to(dest.data_root)


def test_case_level_rebuilders_on_an_imported_case(exported, tmp_path):
    dest = _new_manager(tmp_path / "dest")
    cid, ram, logs = _import(dest, exported)
    everything = _read_only(dest.data_root / cid)
    first = dest.build_correlation(cid)
    again = dest.build_correlation(cid)
    assert first.timeline_event_count == again.timeline_event_count > 0
    dest.compute_risk(cid)
    dest.compute_risk(cid)
    assert dest.risk_score(cid) is not None
    dest.attack_chain(cid)
    r1 = dest.generate_report(cid)
    r2 = dest.generate_report(cid)
    assert r1.file_path != r2.file_path and Path(r2.file_path).is_file()
    assert _read_only(dest.data_root / cid) == everything      # nothing imported was altered


@pytest.mark.parametrize("kind", ["RAM", "Logs"])
def test_an_unexpected_crash_never_leaves_a_phantom_running_run(manager, tmp_path, monkeypatch, kind):
    install_fake_evtx(monkeypatch)
    case = manager.create_case("crash", "", "inv")
    if kind == "RAM":
        src = tmp_path / "m.raw"
        src.write_bytes(os.urandom(1024))
        ev = manager.import_evidence(case.case_id, src, "RAM", AcquisitionInput())
        runner = FakeVolatilityRunner()
        monkeypatch.setattr(runner, "run_plugin",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
        manager._ram_analyzer.runner = runner
        run = manager.run_ram_analysis
        atype = "RAM"
    else:
        folder = tmp_path / "logs"
        folder.mkdir()
        (folder / "mixed.evtx").write_bytes(b"placeholder")
        ev = manager.import_evidence(case.case_id, folder, "Logs", AcquisitionInput())
        from app.core.log_analyzer import LogAnalyzer
        monkeypatch.setattr(LogAnalyzer, "_write_json",
                            staticmethod(lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full"))))
        run = manager.run_log_analysis
        atype = "LOG"

    with pytest.raises(RuntimeError, match="disk full"):
        run(ev.evidence_id)
    assert not manager.is_analysis_running(ev.evidence_id)
    runs = manager.analysis_runs(ev.evidence_id, atype)
    assert runs and runs[0].status == "FAILED" and "disk full" in runs[0].error_message
    events = manager.evidence_custody_events(ev.evidence_id)
    failed = [e for e in events if e.event_type == "ANALYSIS_FAILED"]
    assert failed and "unfinished run(s) closed as FAILED" in failed[-1].result
    assert manager.verify_custody_chain()[0] is True
