"""The analysis gate: verify-before-analysis + the per-evidence run lock."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from app.core import analysis_lock
from app.core.analysis_lock import AnalysisBusyError
from app.core.case_manager import EvidenceNotReadyError
from app.core.events import CustodyEventType
from app.core.models import AcquisitionInput
from tests.conftest import FakeVolatilityRunner


def _ram_evidence(manager, make_file):
    case = manager.create_case("Gate", "", "inv")
    src = make_file(4096, name="mem.raw")
    return manager.import_evidence(case.case_id, src, "RAM", AcquisitionInput())


def test_gate_returns_stored_path_when_verification_passes(manager, make_file):
    ev = _ram_evidence(manager, make_file)
    path = manager.open_evidence_for_analysis(ev.evidence_id)
    assert path == ev.stored_path
    # it also logged a PRE_ANALYSIS verification event
    assert manager.last_verification(ev.evidence_id).event_type == (
        CustodyEventType.EVIDENCE_VERIFIED
    )


def test_gate_blocks_tampered_evidence(manager, make_file):
    ev = _ram_evidence(manager, make_file)
    stored = Path(ev.stored_path)
    os.chmod(stored, stat.S_IWUSR | stat.S_IRUSR)
    stored.write_bytes(b"tampered payload" * 100)

    with pytest.raises(EvidenceNotReadyError) as excinfo:
        manager.open_evidence_for_analysis(ev.evidence_id)

    # a VERIFICATION_FAILED event + CRITICAL finding were recorded
    assert manager.last_verification(ev.evidence_id).event_type == (
        CustodyEventType.VERIFICATION_FAILED
    )
    assert excinfo.value.result.passed is False


def test_run_ram_analysis_blocked_on_tampered_evidence(db, manager, make_file, monkeypatch):
    ev = _ram_evidence(manager, make_file)
    monkeypatch.setattr(
        manager._ram_analyzer, "runner", FakeVolatilityRunner(), raising=True
    )
    stored = Path(ev.stored_path)
    os.chmod(stored, stat.S_IWUSR | stat.S_IRUSR)
    stored.write_bytes(b"x" * 5000)

    with pytest.raises(EvidenceNotReadyError):
        manager.run_ram_analysis(ev.evidence_id)

    # nothing was analysed
    assert manager.analysis_runs(ev.evidence_id) == []
    assert manager.ram_processes(ev.evidence_id) == []


def test_analysis_lock_is_per_evidence_and_exclusive():
    assert analysis_lock.try_acquire(101, label="run A") is True
    assert analysis_lock.is_locked(101) is True
    assert analysis_lock.try_acquire(101, label="run B") is False  # same evidence -> blocked
    assert analysis_lock.try_acquire(102) is True                  # different evidence -> ok
    analysis_lock.release(101)
    analysis_lock.release(102)
    assert analysis_lock.is_locked(101) is False


def test_analysis_guard_raises_when_busy():
    with analysis_lock.analysis_guard(555, label="first"):
        with pytest.raises(AnalysisBusyError):
            with analysis_lock.analysis_guard(555, label="second"):
                pass
    # released on exit
    assert analysis_lock.is_locked(555) is False


def test_is_analysis_running_reflects_lock(manager, make_file):
    ev = _ram_evidence(manager, make_file)
    assert manager.is_analysis_running(ev.evidence_id) is False
    with analysis_lock.analysis_guard(ev.evidence_id, label="RAM"):
        assert manager.is_analysis_running(ev.evidence_id) is True
    assert manager.is_analysis_running(ev.evidence_id) is False


def test_non_ram_evidence_rejected(manager, make_file):
    case = manager.create_case("Disk", "", "inv")
    src = make_file(2048, name="disk.img")
    ev = manager.import_evidence(case.case_id, src, "Disk", AcquisitionInput())
    with pytest.raises(Exception):
        manager.run_ram_analysis(ev.evidence_id)
