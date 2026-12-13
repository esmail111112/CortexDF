"""Archive / unarchive for cases and evidence -- strictly non-destructive.

Nothing is ever deleted: archiving only sets a nullable ``archived_at`` column
and appends a Chain_Of_Custody event. These tests pin that contract down.
"""

from __future__ import annotations

import hashlib
import os

import pytest

from app.core.case_manager import CaseManager, CaseManagerError, CaseNotFoundError
from app.core.models import AcquisitionInput

ACQ = AcquisitionInput(acquisition_tool="dd", tool_version="8.32")


def _dump(db):
    """Full ordered snapshot of every table -> for byte-identical comparison."""
    names = [
        r[0] for r in db.query_all(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        )
    ]
    out = {}
    for name in names:
        out[name] = [tuple(r) for r in db.query_all(f"SELECT * FROM {name} ORDER BY rowid")]
    return out


# ---------------------------------------------------------------- cases
def test_archive_case_round_trips(manager: CaseManager):
    case = manager.create_case("Archive me", "", "inv")
    assert manager.get_case(case.case_id).is_archived is False

    archived = manager.archive_case(case.case_id)
    assert archived.is_archived is True
    assert archived.archived_at and archived.archived_at.endswith("Z")

    restored = manager.unarchive_case(case.case_id)
    assert restored.is_archived is False
    assert restored.archived_at is None


def test_archived_case_hidden_by_default_shown_on_request(manager: CaseManager):
    active = manager.create_case("Active", "", "inv")
    gone = manager.create_case("Gone", "", "inv")
    manager.archive_case(gone.case_id)

    default_ids = {c.case_id for c in manager.list_cases()}
    assert default_ids == {active.case_id}

    all_ids = {c.case_id for c in manager.list_cases(include_archived=True)}
    assert all_ids == {active.case_id, gone.case_id}


def test_archive_case_writes_custody_events(manager: CaseManager):
    case = manager.create_case("Custody", "", "inv")
    manager.archive_case(case.case_id)
    manager.unarchive_case(case.case_id)

    types = [e.event_type for e in manager.custody_events(case.case_id)]
    assert "CASE_ARCHIVED" in types
    assert "CASE_UNARCHIVED" in types
    # the chain still verifies
    ok, bad = manager.verify_custody_chain()
    assert ok, f"custody chain broke at #{bad}"


def test_redundant_case_transitions_raise(manager: CaseManager):
    case = manager.create_case("Once", "", "inv")
    manager.archive_case(case.case_id)
    with pytest.raises(CaseManagerError):
        manager.archive_case(case.case_id)      # already archived
    manager.unarchive_case(case.case_id)
    with pytest.raises(CaseManagerError):
        manager.unarchive_case(case.case_id)    # not archived
    with pytest.raises(CaseNotFoundError):
        manager.archive_case("CASE-2026-9999")


# ---------------------------------------------------------------- evidence
def test_archive_evidence_round_trips_and_hides(manager, case, make_file):
    ev = manager.import_evidence(case.case_id, make_file(4096, name="m.raw"), "RAM", ACQ)
    assert manager.get_evidence(ev.evidence_id).is_archived is False

    manager.archive_evidence(ev.evidence_id)
    assert manager.get_evidence(ev.evidence_id).is_archived is True
    assert [e.evidence_id for e in manager.list_evidence(case.case_id)] == []
    assert [e.evidence_id for e in manager.list_evidence(case.case_id, include_archived=True)] \
        == [ev.evidence_id]

    manager.unarchive_evidence(ev.evidence_id)
    assert [e.evidence_id for e in manager.list_evidence(case.case_id)] == [ev.evidence_id]


def test_archive_evidence_writes_custody_events(manager, case, make_file):
    ev = manager.import_evidence(case.case_id, make_file(2048, name="e.raw"), "RAM", ACQ)
    manager.archive_evidence(ev.evidence_id)
    manager.unarchive_evidence(ev.evidence_id)
    types = [e.event_type for e in manager.evidence_custody_events(ev.evidence_id)]
    assert "EVIDENCE_ARCHIVED" in types and "EVIDENCE_UNARCHIVED" in types


def test_archiving_touches_no_file_and_no_other_row(manager, case, make_file):
    ev = manager.import_evidence(case.case_id, make_file(9000, name="keep.raw"), "RAM", ACQ)
    manager.verify_evidence(ev.evidence_id)  # writes some findings + custody rows

    stored = ev.stored_path
    before_bytes = open(stored, "rb").read()
    before_sha = hashlib.sha256(before_bytes).hexdigest()
    before_mtime = os.path.getmtime(stored)
    snap_before = _dump(manager.db)

    manager.archive_case(case.case_id)
    manager.archive_evidence(ev.evidence_id)

    after_bytes = open(stored, "rb").read()
    assert after_bytes == before_bytes
    assert hashlib.sha256(after_bytes).hexdigest() == before_sha
    assert os.path.getmtime(stored) == before_mtime

    snap_after = _dump(manager.db)

    # only expected deltas: 2 new Chain_Of_Custody rows, and archived_at set on
    # exactly the one case + one evidence row. Everything else byte-identical.
    assert snap_after["Findings"] == snap_before["Findings"]
    assert snap_after["RAM_Processes"] == snap_before["RAM_Processes"]
    assert snap_after["Acquisition_Metadata"] == snap_before["Acquisition_Metadata"]
    assert len(snap_after["Chain_Of_Custody"]) == len(snap_before["Chain_Of_Custody"]) + 2

    def _archived_at(rows, table):
        cols = [c[1] for c in manager.db.query_all(f"PRAGMA table_info({table})")]
        idx = cols.index("archived_at")
        return [r[idx] for r in rows]

    assert _archived_at(snap_before["Cases_Metadata"], "Cases_Metadata") == [None]
    assert _archived_at(snap_after["Cases_Metadata"], "Cases_Metadata")[0] is not None
    assert _archived_at(snap_before["Evidence_Artifacts"], "Evidence_Artifacts") == [None]
    assert _archived_at(snap_after["Evidence_Artifacts"], "Evidence_Artifacts")[0] is not None


def test_redundant_evidence_transitions_raise(manager, case, make_file):
    ev = manager.import_evidence(case.case_id, make_file(1024, name="x.raw"), "RAM", ACQ)
    manager.archive_evidence(ev.evidence_id)
    with pytest.raises(CaseManagerError):
        manager.archive_evidence(ev.evidence_id)
    with pytest.raises(CaseManagerError):
        manager.archive_evidence(999999)
