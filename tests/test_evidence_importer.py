"""Successful evidence import: copy, hash, rows, custody, read-only original."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

import pytest

from app.core.events import CustodyEventType
from app.core.models import AcquisitionInput

ACQ = AcquisitionInput(
    acquisition_tool="FTK Imager",
    tool_version="4.7.1",
    acquisition_time="2026-08-30T09:00:00.000000Z",
    source_description="Dell Latitude, 16GB RAM, live acquisition",
)


def _original_dir(manager, case_id) -> Path:
    return manager.case_dir(case_id) / "evidence" / "original"


def test_successful_import_copies_file_and_records_hash(manager, case, make_file):
    src = make_file(250_000, name="memory.raw")
    expected = hashlib.sha256(src.read_bytes()).hexdigest()

    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    assert ev.evidence_id is not None
    assert ev.file_name == "memory.raw"
    assert ev.evidence_type == "RAM"
    assert ev.size_bytes == src.stat().st_size
    assert ev.sha256 == expected
    assert ev.source_path == str(src.resolve())

    stored = Path(ev.stored_path)
    assert stored.parent == _original_dir(manager, case.case_id)
    assert stored.read_bytes() == src.read_bytes()
    assert src.exists()  # source untouched


def test_source_file_is_left_untouched_and_writable(manager, case, make_file):
    src = make_file(10_000, name="disk.img")
    before = src.read_bytes()
    manager.import_evidence(case.case_id, src, "Disk", ACQ)
    assert src.exists()
    assert src.read_bytes() == before
    assert os.stat(src).st_mode & stat.S_IWUSR  # still writable


def test_stored_original_is_read_only(manager, case, make_file):
    src = make_file(10_000, name="logs.tar")
    ev = manager.import_evidence(case.case_id, src, "Logs", ACQ)
    stored = Path(ev.stored_path)

    assert not (os.stat(stored).st_mode & stat.S_IWUSR)
    with pytest.raises(PermissionError):
        open(stored, "ab").close()
    with pytest.raises(PermissionError):
        open(stored, "r+b").close()


def test_import_writes_all_rows_and_custody_events(manager, case, make_file):
    src = make_file(5000, name="memory.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    # evidence listed for the case
    listed = manager.list_evidence(case.case_id)
    assert [e.evidence_id for e in listed] == [ev.evidence_id]

    # acquisition metadata persisted
    acq = manager.get_acquisition(ev.evidence_id)
    assert acq is not None
    assert acq.acquisition_tool == "FTK Imager"
    assert acq.tool_version == "4.7.1"
    assert acq.source_description.startswith("Dell Latitude")

    # custody: IMPORTED then VERIFIED (post-import self-check)
    types = [e.event_type for e in manager.evidence_custody_events(ev.evidence_id)]
    assert types == [
        CustodyEventType.EVIDENCE_IMPORTED,
        CustodyEventType.EVIDENCE_VERIFIED,
    ]

    ok, bad = manager.verify_custody_chain()
    assert ok and bad is None


def test_no_part_file_left_behind(manager, case, make_file):
    src = make_file(5000, name="memory.raw")
    manager.import_evidence(case.case_id, src, "RAM", ACQ)
    leftovers = [p.name for p in _original_dir(manager, case.case_id).iterdir()]
    assert leftovers == ["memory.raw"]


def test_duplicate_filename_rejected(manager, case, make_file):
    src = make_file(1000, name="memory.raw")
    manager.import_evidence(case.case_id, src, "RAM", ACQ)

    src2 = make_file(1000, name="memory.raw")
    from app.core.case_manager import EvidenceImportError

    with pytest.raises(EvidenceImportError):
        manager.import_evidence(case.case_id, src2, "RAM", ACQ)


def test_bad_evidence_type_rejected(manager, case, make_file):
    from app.core.case_manager import EvidenceImportError

    src = make_file(1000)
    with pytest.raises(EvidenceImportError):
        manager.import_evidence(case.case_id, src, "Firmware", ACQ)


def test_missing_source_rejected(manager, case, tmp_path):
    from app.core.case_manager import EvidenceImportError

    with pytest.raises(EvidenceImportError):
        manager.import_evidence(case.case_id, tmp_path / "ghost.raw", "RAM", ACQ)


def test_large_file_import_hashes_in_chunks(manager, case, make_file):
    src = make_file(6_000_000, name="big_memory.raw")
    seen = []
    ev = manager.import_evidence(
        case.case_id, src, "RAM", ACQ, progress=lambda d, t, p: seen.append((p, d))
    )
    assert ev.sha256 == hashlib.sha256(src.read_bytes()).hexdigest()
    # copy + verify-copy + post-import verify all reported progress
    phases = {p for p, _ in seen}
    assert {"copying", "verifying copy", "verifying"}.issubset(phases)
