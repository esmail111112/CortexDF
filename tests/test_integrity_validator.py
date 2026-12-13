"""Integrity Validator: pass on untouched file, fail + custody event on tamper."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from app.core.events import CustodyEventType
from app.core.fileops import safe_unlink
from app.core.integrity_validator import VerificationPhase
from app.core.models import AcquisitionInput

ACQ = AcquisitionInput(acquisition_tool="dd")


def _tamper(stored: Path, data: bytes = b"CORRUPTED") -> None:
    """Modify the stored original despite its read-only bit."""
    os.chmod(stored, stat.S_IWUSR | stat.S_IRUSR)
    with open(stored, "r+b") as fh:
        fh.seek(0)
        fh.write(data)


def test_verify_passes_for_untouched_evidence(manager, case, make_file):
    src = make_file(40_000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    result = manager.verify_evidence(ev.evidence_id, VerificationPhase.PRE_ANALYSIS)

    assert result.passed is True
    assert result.actual_sha256 == ev.sha256 == result.expected_sha256
    assert result.phase == "pre_analysis"

    last = manager.last_verification(ev.evidence_id)
    assert last.event_type == CustodyEventType.EVIDENCE_VERIFIED


def test_verify_detects_tampering_and_logs_failure(manager, case, make_file):
    src = make_file(40_000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)
    stored = Path(ev.stored_path)
    original_bytes = stored.read_bytes()

    _tamper(stored)

    result = manager.verify_evidence(ev.evidence_id, VerificationPhase.PRE_ANALYSIS)

    assert result.passed is False
    assert result.expected_sha256 == ev.sha256
    assert result.actual_sha256 != ev.sha256
    assert result.actual_sha256  # a real recomputed hash, not empty

    # custody event recorded with both hashes
    last = manager.last_verification(ev.evidence_id)
    assert last.event_type == CustodyEventType.VERIFICATION_FAILED
    assert ev.sha256 in last.result
    assert result.actual_sha256 in last.result

    # the validator must NOT touch the file, even on mismatch
    assert stored.exists()
    assert stored.read_bytes() != original_bytes  # (still our tampered content)

    # custody chain itself stays cryptographically intact
    assert manager.verify_custody_chain()[0] is True


def test_verify_detects_missing_file(manager, case, make_file):
    src = make_file(10_000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    safe_unlink(Path(ev.stored_path))

    result = manager.verify_evidence(ev.evidence_id, VerificationPhase.PRE_EXPORT)
    assert result.passed is False
    assert "missing" in result.detail.lower()
    assert manager.last_verification(ev.evidence_id).event_type == (
        CustodyEventType.VERIFICATION_FAILED
    )


def test_verify_before_export_stub_is_wired(manager, case, make_file):
    src = make_file(10_000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    result = manager._validator.verify_before_export(ev.evidence_id)
    assert result.phase == "pre_export"
    assert result.passed is True


def test_unknown_evidence_id_raises(manager):
    from app.core.integrity_validator import IntegrityValidatorError

    with pytest.raises(IntegrityValidatorError):
        manager.verify_evidence(999_999)
