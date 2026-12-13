"""Duplicate-evidence detection on import (SHA-256 based, not name based)."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core.case_manager import (
    DuplicateEvidenceInfo,
    EvidenceDuplicateError,
    EvidenceImportCancelled,
)
from app.core.events import CustodyEventType
from app.core.models import AcquisitionInput

ACQ = AcquisitionInput(acquisition_tool="dd")


def _original_dir(manager, case_id) -> Path:
    return manager.case_dir(case_id) / "evidence" / "original"


def _snapshot(manager, case):
    return {
        "evidence": [e.evidence_id for e in manager.list_evidence(case.case_id)],
        "events": [e.event_id for e in manager.custody_events(case.case_id)],
        "originals": sorted(p.name for p in _original_dir(manager, case.case_id).iterdir()),
    }


def test_no_callback_blocks_the_duplicate(manager, case, make_file):
    src = make_file(4000, name="mem.raw")
    first = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    before = _snapshot(manager, case)
    with pytest.raises(EvidenceDuplicateError) as excinfo:
        manager.import_evidence(case.case_id, src, "RAM", ACQ)

    info = excinfo.value.info
    assert isinstance(info, DuplicateEvidenceInfo)
    assert info.evidence_id == first.evidence_id
    assert info.same_case is True
    assert info.sha256 == first.sha256
    # nothing changed
    assert _snapshot(manager, case) == before
    ok, _ = manager.verify_custody_chain()
    assert ok


def test_declining_leaves_no_residue(manager, case, make_file):
    src = make_file(4000, name="mem.raw")
    manager.import_evidence(case.case_id, src, "RAM", ACQ)

    before = _snapshot(manager, case)
    with pytest.raises(EvidenceImportCancelled):
        manager.import_evidence(
            case.case_id, src, "RAM", ACQ, on_duplicate=lambda info: False
        )

    after = _snapshot(manager, case)
    assert after == before                      # no new rows / events
    assert after["originals"] == ["mem.raw"]    # no orphan .part or copy
    assert manager.verify_custody_chain()[0] is True


def test_confirming_creates_a_second_record_with_custody_note(manager, case, make_file):
    src = make_file(4000, name="mem.raw")
    first = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    calls = []
    second = manager.import_evidence(
        case.case_id, src, "RAM", ACQ,
        on_duplicate=lambda info: calls.append(info) or True,
    )

    assert calls and calls[0].evidence_id == first.evidence_id
    assert second.evidence_id != first.evidence_id
    assert second.sha256 == first.sha256
    assert second.file_name == "mem (2).raw"     # disambiguated -- both copies kept

    # both files physically on disk
    assert sorted(p.name for p in _original_dir(manager, case.case_id).iterdir()) == [
        "mem (2).raw", "mem.raw"
    ]

    # the new record's EVIDENCE_IMPORTED event records the confirmed duplicate
    imported = [
        e for e in manager.evidence_custody_events(second.evidence_id)
        if e.event_type == CustodyEventType.EVIDENCE_IMPORTED
    ]
    assert len(imported) == 1
    assert f"confirmed duplicate of evidence #{first.evidence_id}" in imported[0].result
    assert manager.verify_custody_chain()[0] is True


def test_duplicate_detected_across_cases(manager, make_file):
    case_a = manager.create_case("Case A", "", "inv")
    case_b = manager.create_case("Case B", "", "inv")
    src = make_file(3000, name="shared.raw")

    ev_a = manager.import_evidence(case_a.case_id, src, "Disk", ACQ)

    seen = {}
    ev_b = manager.import_evidence(
        case_b.case_id, src, "Disk", ACQ,
        on_duplicate=lambda info: seen.update(vars(info)) or True,
    )
    assert seen["evidence_id"] == ev_a.evidence_id
    assert seen["same_case"] is False
    assert seen["case_id"] == case_a.case_id
    assert ev_b.case_id == case_b.case_id

    note = next(
        e.result for e in manager.evidence_custody_events(ev_b.evidence_id)
        if e.event_type == CustodyEventType.EVIDENCE_IMPORTED
    )
    assert case_a.case_id in note


def test_different_content_same_name_still_hard_rejected(manager, case, make_file):
    """Name collision with *different* content is not a hash duplicate -> reject."""
    from app.core.case_manager import EvidenceImportError

    manager.import_evidence(case.case_id, make_file(2000, name="mem.raw"), "RAM", ACQ)
    other = make_file(2000, name="mem.raw")  # make_file gives different content

    with pytest.raises(EvidenceImportError) as excinfo:
        manager.import_evidence(case.case_id, other, "RAM", ACQ)
    assert not isinstance(excinfo.value, EvidenceDuplicateError)
    assert "already exists" in str(excinfo.value)


def test_confirming_dup_does_not_run_the_callback_when_none_needed(manager, case, make_file):
    """A genuinely new file never triggers the duplicate callback."""
    called = []
    manager.import_evidence(
        case.case_id, make_file(1500, name="a.raw"), "RAM", ACQ,
        on_duplicate=lambda info: called.append(1) or True,
    )
    manager.import_evidence(
        case.case_id, make_file(1500, name="b.raw"), "RAM", ACQ,
        on_duplicate=lambda info: called.append(1) or True,
    )
    assert called == []
