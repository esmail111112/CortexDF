"""Failure at each step of the import unit-of-work must leave zero residue."""

from __future__ import annotations

from pathlib import Path

import pytest

import app.core.evidence_importer as importer_mod
from app.core.models import AcquisitionInput
from app.db.repositories import (
    AcquisitionRepository,
    ChainOfCustodyRepository,
    EvidenceRepository,
)

ACQ = AcquisitionInput(acquisition_tool="dd", tool_version="8.32")


def _original_dir(manager, case_id) -> Path:
    return manager.case_dir(case_id) / "evidence" / "original"


def _snapshot(manager, case):
    return {
        "evidence": manager.list_evidence(case.case_id),
        "events": [e.event_id for e in manager.custody_events(case.case_id)],
        "originals": sorted(p.name for p in _original_dir(manager, case.case_id).iterdir()),
    }


def _assert_no_residue(manager, case, before, src):
    after = _snapshot(manager, case)
    assert after["evidence"] == [] == before["evidence"]
    assert after["events"] == before["events"], "custody events changed"
    assert after["originals"] == [] == before["originals"], "orphaned file(s) in original/"
    assert src.exists(), "source file must never be touched"
    ok, bad = manager.verify_custody_chain()
    assert ok and bad is None, f"custody chain broken at {bad}"


def test_rollback_on_copy_failure(manager, case, make_file, monkeypatch):
    src = make_file(100_000, name="mem.raw")
    before = _snapshot(manager, case)

    def boom(*a, **k):
        raise OSError("simulated disk full during copy")

    monkeypatch.setattr(importer_mod, "copy_and_hash", boom)

    with pytest.raises(OSError):
        manager.import_evidence(case.case_id, src, "RAM", ACQ)

    _assert_no_residue(manager, case, before, src)


def test_rollback_on_copy_hash_mismatch(manager, case, make_file, monkeypatch):
    src = make_file(100_000, name="mem.raw")
    before = _snapshot(manager, case)

    # Real copy runs, but the independent re-hash is forced to disagree.
    monkeypatch.setattr(importer_mod, "sha256_file", lambda *a, **k: "deadbeef" * 8)

    with pytest.raises(importer_mod.EvidenceIntegrityError):
        manager.import_evidence(case.case_id, src, "RAM", ACQ)

    _assert_no_residue(manager, case, before, src)


def test_rollback_on_set_readonly_failure(manager, case, make_file, monkeypatch):
    src = make_file(50_000, name="mem.raw")
    before = _snapshot(manager, case)

    def boom(path):
        raise OSError("simulated chmod failure")

    monkeypatch.setattr(importer_mod, "set_readonly", boom)

    with pytest.raises(OSError):
        manager.import_evidence(case.case_id, src, "RAM", ACQ)

    _assert_no_residue(manager, case, before, src)


def test_rollback_on_evidence_row_failure(manager, case, make_file, monkeypatch):
    src = make_file(50_000, name="mem.raw")
    before = _snapshot(manager, case)

    monkeypatch.setattr(
        EvidenceRepository, "add",
        lambda self, evidence: (_ for _ in ()).throw(RuntimeError("db down")),
    )

    with pytest.raises(RuntimeError):
        manager.import_evidence(case.case_id, src, "RAM", ACQ)

    _assert_no_residue(manager, case, before, src)


def test_rollback_on_acquisition_row_failure(manager, case, make_file, monkeypatch):
    src = make_file(50_000, name="mem.raw")
    before = _snapshot(manager, case)

    monkeypatch.setattr(
        AcquisitionRepository, "add",
        lambda self, acquisition: (_ for _ in ()).throw(RuntimeError("db down")),
    )

    with pytest.raises(RuntimeError):
        manager.import_evidence(case.case_id, src, "RAM", ACQ)

    _assert_no_residue(manager, case, before, src)


def test_rollback_on_custody_append_failure(manager, case, make_file, monkeypatch):
    src = make_file(50_000, name="mem.raw")
    before = _snapshot(manager, case)

    real_append = ChainOfCustodyRepository.append

    def selective(self, **kwargs):
        if kwargs.get("event_type") == "EVIDENCE_IMPORTED":
            raise RuntimeError("db down on custody insert")
        return real_append(self, **kwargs)

    monkeypatch.setattr(ChainOfCustodyRepository, "append", selective)

    with pytest.raises(RuntimeError):
        manager.import_evidence(case.case_id, src, "RAM", ACQ)

    _assert_no_residue(manager, case, before, src)


def test_successful_import_after_failed_import(manager, case, make_file, monkeypatch):
    """A failed import must not poison the next one."""
    src1 = make_file(20_000, name="mem.raw")
    monkeypatch.setattr(
        importer_mod, "copy_and_hash",
        lambda *a, **k: (_ for _ in ()).throw(OSError("boom")),
    )
    with pytest.raises(OSError):
        manager.import_evidence(case.case_id, src1, "RAM", ACQ)

    monkeypatch.undo()

    src2 = make_file(20_000, name="mem2.raw")
    ev = manager.import_evidence(case.case_id, src2, "RAM", ACQ)
    assert ev.evidence_id is not None
    assert manager.verify_custody_chain()[0] is True
