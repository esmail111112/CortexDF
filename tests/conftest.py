"""Stage 3-5 test helpers: Volatility / Disk / Log fixtures and fakes."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Dict, Optional

import pytest

from app.core.volatility_runner import RunResult

FIXTURES = Path(__file__).parent / "fixtures" / "volatility"

# maps plugin name -> fixture file holding its recorded JSON output
PLUGIN_FIXTURES: Dict[str, str] = {
    # recorded from the real Windows 11 26100 image (Symbols path sanitised)
    "windows.info": "info.json",
    "windows.pslist": "pslist.json",
    "windows.psscan": "psscan.json",
    "windows.netscan": "netscan_empty.json",
    "windows.netstat": "netstat.json",
    "windows.dlllist": "dlllist.json",
    "windows.cmdline": "cmdline.json",
}


@pytest.fixture()
def fixtures_dir() -> Path:
    return FIXTURES


class FakeVolatilityRunner:
    """Stands in for :class:`VolatilityRunner` -- serves recorded fixture JSON.

    ``fail={"windows.netscan": "boom"}`` makes that plugin return a failed
    RunResult; ``bad_json={"windows.cmdline"}`` writes invalid JSON so the
    analyzer's parse-error path is exercised.
    """

    def __init__(
        self,
        *,
        fixtures: Path = FIXTURES,
        fail: Optional[Dict[str, str]] = None,
        bad_json: Optional[set] = None,
        timeout: Optional[set] = None,
        available: bool = True,
    ) -> None:
        self._fixtures = fixtures
        self._fail = fail or {}
        self._bad_json = bad_json or set()
        self._timeout = timeout or set()
        self.available = available
        self.tool_name = "volatility3"
        self.tool_version = "2.28.0-fake"
        self.calls: list[str] = []

    def build_command(self, plugin: str, image_path: str) -> list[str]:
        return ["vol", "-q", "-r", "json", "-f", str(image_path), plugin]

    def run_plugin(self, plugin, image_path, output_path, *, progress=None) -> RunResult:
        self.calls.append(plugin)
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        command = self.build_command(plugin, image_path)

        if plugin in self._timeout:
            return RunResult(plugin, command, -1, None, "killed", 1.0, timed_out=True)
        if plugin in self._fail:
            return RunResult(plugin, command, 1, None, self._fail[plugin], 0.5)
        if plugin in self._bad_json:
            output_path.write_text("this is not json{{{")
            return RunResult(plugin, command, 0, str(output_path), "", 0.2)

        fixture = self._fixtures / PLUGIN_FIXTURES[plugin]
        shutil.copyfile(fixture, output_path)
        return RunResult(plugin, command, 0, str(output_path), "", 0.3)


@pytest.fixture()
def fake_vol_runner():
    return FakeVolatilityRunner


@pytest.fixture()
def ram_evidence(manager, make_file):
    """A verified RAM evidence item whose stored copy is small but importable."""
    case = manager.create_case("RAM analysis case", "", "Investigator")
    # A tiny file stands in for a memory image; the fake runner never reads it.
    src = make_file(2048, name="memory.raw")
    from app.core.models import AcquisitionInput

    evidence = manager.import_evidence(
        case.case_id, src, "RAM", AcquisitionInput(acquisition_tool="dd")
    )
    return evidence


# -- Stage 4: disk analysis helpers ------------------------------------
import sys as _sys

WINDOWS = _sys.platform == "win32"
requires_offreg = pytest.mark.skipif(
    not WINDOWS, reason="synthetic registry hives need offreg.dll (Windows only)"
)


@pytest.fixture()
def disk_evidence(manager, tmp_path):
    """A verified 'Disk' evidence item. `stored_path` is a standalone $MFT."""
    from tests._synth_disk import default_mft
    from app.core.models import AcquisitionInput

    case = manager.create_case("Disk analysis case", "", "Investigator")
    src = tmp_path / "sources" / "disk_mft.bin"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_bytes(default_mft())
    return manager.import_evidence(
        case.case_id, src, "Disk", AcquisitionInput(acquisition_tool="FTK Imager")
    )


@pytest.fixture()
def loose_artifacts(tmp_path):
    """Factory: build a LooseArtifacts dir tree and return a factory callable."""
    from datetime import datetime, timezone

    from tests._synth_disk import (
        RegKey,
        build_prefetch_v30,
        build_registry_hive,
        default_mft,
    )
    from app.core.disk_artifacts import LooseArtifacts

    root = tmp_path / "artifacts"
    root.mkdir()
    mft_path = root / "$MFT"
    mft_path.write_bytes(default_mft())

    pf_dir = root / "prefetch"
    pf_dir.mkdir()
    (pf_dir / "EVIL.EXE-11112222.pf").write_bytes(
        build_prefetch_v30("EVIL.EXE", run_count=3,
                           last_run_times=[datetime(2026, 6, 20, 14, 5, tzinfo=timezone.utc)])
    )
    (pf_dir / "CMD.EXE-33334444.pf").write_bytes(
        build_prefetch_v30("CMD.EXE", run_count=12,
                           last_run_times=[datetime(2026, 6, 25, 8, 0, tzinfo=timezone.utc)])
    )

    hive_dir = root / "hives"
    hive_dir.mkdir()
    if WINDOWS:
        build_registry_hive(hive_dir / "SOFTWARE", [
            RegKey(r"Microsoft\Windows\CurrentVersion\Run",
                   {"Updater": r"C:\Users\user\evil.exe", "OneDrive": r"C:\OneDrive.exe"}),
            RegKey(r"Microsoft\Windows\CurrentVersion\RunOnce", {"cleanup": r"C:\x.bat"}),
        ])

    def factory(_image_path):
        return LooseArtifacts(mft_path=mft_path, prefetch_dir=pf_dir, hive_dir=hive_dir)

    factory.mft_path = mft_path
    factory.pf_dir = pf_dir
    factory.hive_dir = hive_dir
    return factory


# -- Stage 5: log analysis helpers --------------------------------------
LOG_FIXTURES = Path(__file__).parent / "fixtures" / "logs"


@pytest.fixture()
def log_evidence(manager, tmp_path):
    """A verified 'Logs' evidence item pointing at a directory of log files."""
    from app.core.models import AcquisitionInput

    case = manager.create_case("Log analysis case", "", "Investigator")
    src_dir = tmp_path / "sources" / "logs"
    src_dir.mkdir(parents=True, exist_ok=True)
    # placeholder .evtx files -- their content is irrelevant, the fake
    # evtx_reader (see install_fake_evtx) is keyed by filename only.
    (src_dir / "mixed.evtx").write_bytes(b"placeholder")
    (src_dir / "sysmon.evtx").write_bytes(b"placeholder")
    import shutil
    shutil.copyfile(LOG_FIXTURES / "pfirewall_utc.log", src_dir / "pfirewall.log")

    return manager.import_evidence(
        case.case_id, src_dir, "Logs", AcquisitionInput(acquisition_tool="xcopy")
    )


def install_fake_evtx(monkeypatch, *, windows_events=True, sysmon=True):
    """Patch app.core.log_analyzer's evtx seam to serve fixture JSON by filename.

    ``mixed.evtx`` -> tests/fixtures/logs/windows_events.json (channel "System")
    ``sysmon.evtx`` -> tests/fixtures/logs/sysmon.json (Sysmon channel)
    Real EVTX binaries are infeasible to hand-build (unlike $MFT/registry in
    Stage 4); this is the equivalent test seam -- same spirit as FakeVolatilityRunner.
    """
    import json

    from app.core import log_analyzer as la
    from app.core.evtx_reader import SYSMON_CHANNEL

    channels = {}
    records = {}
    if windows_events:
        channels["mixed.evtx"] = "System"
        records["mixed.evtx"] = json.loads((LOG_FIXTURES / "windows_events.json").read_text())
    if sysmon:
        channels["sysmon.evtx"] = SYSMON_CHANNEL
        records["sysmon.evtx"] = json.loads((LOG_FIXTURES / "sysmon.json").read_text())

    def fake_peek_channel(path, **kw):
        return channels.get(Path(path).name, "")

    def fake_iter_evtx_records(path):
        return iter(records.get(Path(path).name, []))

    def fake_evtx_available():
        return True

    monkeypatch.setattr(la, "peek_channel", fake_peek_channel)
    monkeypatch.setattr(la, "iter_evtx_records", fake_iter_evtx_records)
    monkeypatch.setattr(la, "evtx_available", fake_evtx_available)


# -- Stage 6: normalization / correlation helpers ---------------------
@pytest.fixture()
def seed_source_rows(manager):
    """Factory: insert controlled RAM / Disk / Log rows for a case.

    Each call makes one evidence item of the given type (a tiny real file so the
    integrity gate is happy) + one Analysis_Runs row + the rows you pass. Returns
    the evidence_id. Row dicts are model kwargs minus evidence_id / run_id.
    """
    from app.core.analysis import AnalysisRun, AnalyzerType
    from app.core.models import (
        AcquisitionInput, DiskMftEntry, DiskPrefetchEntry, DiskRegistryEntry,
        LogEvent, RamCommandLine, RamDll, RamNetworkConnection, RamProcess,
    )

    made = {"n": 0}

    def _seed(case_id, evidence_type, *, processes=(), network=(), dlls=(),
              cmdlines=(), mft=(), prefetch=(), registry=(), log_events=(),
              archived=False):
        made["n"] += 1
        src = manager.data_root.parent / "sources" / f"seed_{made['n']}.bin"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_bytes(f"seed-{made['n']}".encode() * 64)
        ev = manager.import_evidence(case_id, src, evidence_type, AcquisitionInput())

        atype = {"RAM": AnalyzerType.RAM, "Disk": AnalyzerType.DISK,
                 "Logs": AnalyzerType.LOG}[evidence_type]
        run = manager._runs.start(AnalysisRun(
            case_id=case_id, evidence_id=ev.evidence_id, analyzer_type=atype,
            tool_name="seed", started_at="2026-09-02T00:00:00.000000Z",
        ))
        rid, eid = run.run_id, ev.evidence_id

        def rows(cls, dicts):
            return [cls(evidence_id=eid, run_id=rid, **d) for d in dicts]

        with manager.db.transaction():
            if processes:
                manager._ram.add_processes(rows(RamProcess, processes))
            if network:
                manager._ram.add_network(rows(RamNetworkConnection, network))
            if dlls:
                manager._ram.add_dlls(rows(RamDll, dlls))
            if cmdlines:
                manager._ram.add_cmdlines(rows(RamCommandLine, cmdlines))
            if mft:
                manager._disk.add_mft_entries(rows(DiskMftEntry, mft))
            if prefetch:
                manager._disk.add_prefetch_entries(rows(DiskPrefetchEntry, prefetch))
            if registry:
                manager._disk.add_registry_entries(rows(DiskRegistryEntry, registry))
            if log_events:
                manager._logs.add_events(rows(LogEvent, log_events))
        manager._runs.mark_completed(rid, "seed.json")
        if archived:
            manager.archive_evidence(eid)
        return eid

    return _seed
