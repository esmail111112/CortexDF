"""Case workflow status -- orthogonal to archiving, and never destructive.

`status` is where the case sits in the investigator's workflow; `archived_at`
is visibility. They were conflated in the original schema (a single column with
'open'/'closed'/'archived'); migration 021 separates them, so every one of the
4 x 2 combinations has to be reachable and readable.

"Closing permanently" is CLOSED + archived, both reversible and both leaving
all data in place -- these tests exist partly to keep it that way.
"""

from __future__ import annotations

import pytest

from app.core.case_manager import CaseManagerError, CaseNotFoundError
from app.core.events import CustodyEventType
from app.core.models import CaseStatus


def _statuses_of(manager, case_id):
    return [e for e in manager.custody_events(case_id)
            if e.event_type == CustodyEventType.CASE_STATUS_CHANGED]


def test_a_new_case_starts_open(manager):
    case = manager.create_case("fresh", "", "inv")
    assert case.status == CaseStatus.OPEN
    assert not case.is_archived


@pytest.mark.parametrize("target", [CaseStatus.IN_PROGRESS, CaseStatus.PAUSED,
                                    CaseStatus.CLOSED])
def test_every_transition_from_open_is_allowed(manager, target):
    cid = manager.create_case("t", "", "inv").case_id
    assert manager.set_case_status(cid, target).status == target
    assert manager.get_case(cid).status == target


def test_every_pair_of_statuses_can_be_moved_between(manager):
    cid = manager.create_case("walk", "", "inv").case_id
    for a in CaseStatus.ALL:
        for b in CaseStatus.ALL:
            if a == b:
                continue
            if manager.get_case(cid).status != a:
                manager.set_case_status(cid, a)
            assert manager.set_case_status(cid, b).status == b


def test_a_closed_case_can_be_reopened(manager):
    """CLOSED is a stage, not an end state -- nothing is one-way."""
    cid = manager.create_case("reopen", "", "inv").case_id
    manager.set_case_status(cid, CaseStatus.CLOSED)
    assert manager.set_case_status(cid, CaseStatus.OPEN).status == CaseStatus.OPEN


def test_every_status_change_is_recorded_in_custody(manager):
    cid = manager.create_case("audit", "", "inv").case_id
    manager.set_case_status(cid, CaseStatus.IN_PROGRESS)
    manager.set_case_status(cid, CaseStatus.PAUSED)
    events = _statuses_of(manager, cid)
    assert [e.result for e in events] == [
        "status OPEN -> IN_PROGRESS", "status IN_PROGRESS -> PAUSED"]
    assert all(e.case_id == cid for e in events)


def test_an_unknown_status_is_refused(manager):
    cid = manager.create_case("bad", "", "inv").case_id
    with pytest.raises(CaseManagerError) as err:
        manager.set_case_status(cid, "ARCHIVED")     # archiving is not a status
    assert "unknown case status" in str(err.value)
    assert manager.get_case(cid).status == CaseStatus.OPEN


def test_a_redundant_transition_is_refused(manager):
    cid = manager.create_case("same", "", "inv").case_id
    with pytest.raises(CaseManagerError):
        manager.set_case_status(cid, CaseStatus.OPEN)
    assert len(_statuses_of(manager, cid)) == 0


def test_an_unknown_case_is_refused(manager):
    with pytest.raises(CaseNotFoundError):
        manager.set_case_status("CASE-1999-9999", CaseStatus.PAUSED)


# -- status x archive independence (4 x 2) ---------------------------------

@pytest.mark.parametrize("status", CaseStatus.ALL)
@pytest.mark.parametrize("archived", [False, True])
def test_status_and_archive_are_independent(manager, status, archived):
    cid = manager.create_case(f"{status}-{archived}", "", "inv").case_id
    if status != CaseStatus.OPEN:
        manager.set_case_status(cid, status)
    if archived:
        manager.archive_case(cid)
    case = manager.get_case(cid)
    assert case.status == status
    assert case.is_archived is archived
    # and each can be changed without disturbing the other
    manager.set_case_status(
        cid, CaseStatus.PAUSED if status != CaseStatus.PAUSED else CaseStatus.OPEN)
    assert manager.get_case(cid).is_archived is archived


def test_archiving_does_not_touch_status(manager):
    cid = manager.create_case("arch", "", "inv").case_id
    manager.set_case_status(cid, CaseStatus.IN_PROGRESS)
    manager.archive_case(cid)
    assert manager.get_case(cid).status == CaseStatus.IN_PROGRESS
    manager.unarchive_case(cid)
    assert manager.get_case(cid).status == CaseStatus.IN_PROGRESS


def test_closing_does_not_archive(manager):
    """Plain Close is status only -- the case stays visible in the list."""
    cid = manager.create_case("close only", "", "inv").case_id
    manager.set_case_status(cid, CaseStatus.CLOSED)
    assert not manager.get_case(cid).is_archived
    assert cid in {c.case_id for c in manager.list_cases()}


# -- close & archive -------------------------------------------------------

def test_close_and_archive_does_both(manager):
    cid = manager.create_case("both", "", "inv").case_id
    case = manager.close_and_archive(cid)
    assert case.status == CaseStatus.CLOSED and case.is_archived
    kinds = [e.event_type for e in manager.custody_events(cid)]
    assert CustodyEventType.CASE_STATUS_CHANGED in kinds
    assert CustodyEventType.CASE_ARCHIVED in kinds


def test_close_and_archive_is_atomic(manager, monkeypatch):
    """If the archive half fails, the close half must not survive it."""
    cid = manager.create_case("atomic", "", "inv").case_id
    manager.set_case_status(cid, CaseStatus.IN_PROGRESS)

    def boom(*_a, **_k):
        raise RuntimeError("disk went away")

    monkeypatch.setattr(manager._cases, "set_archived", boom)
    with pytest.raises(RuntimeError):
        manager.close_and_archive(cid)

    case = manager.get_case(cid)
    assert case.status == CaseStatus.IN_PROGRESS, "the close was rolled back"
    assert not case.is_archived
    assert len(_statuses_of(manager, cid)) == 1, \
        "only the earlier transition remains; no orphaned event was committed"


def test_close_and_archive_completes_a_half_done_case(manager):
    already = manager.create_case("already archived", "", "inv").case_id
    manager.archive_case(already)
    case = manager.close_and_archive(already)
    assert case.status == CaseStatus.CLOSED and case.is_archived

    closed = manager.create_case("already closed", "", "inv").case_id
    manager.set_case_status(closed, CaseStatus.CLOSED)
    case = manager.close_and_archive(closed)
    assert case.status == CaseStatus.CLOSED and case.is_archived


def test_close_and_archive_refuses_when_there_is_nothing_to_do(manager):
    cid = manager.create_case("done", "", "inv").case_id
    manager.close_and_archive(cid)
    with pytest.raises(CaseManagerError):
        manager.close_and_archive(cid)


def test_close_and_archive_is_reversible_and_deletes_nothing(manager, make_file):
    """The strongest action in the app still removes nothing."""
    from app.core.models import AcquisitionInput
    cid = manager.create_case("reversible", "", "inv").case_id
    src = make_file(2048, name="memory.raw")
    ev = manager.import_evidence(cid, src, "RAM", AcquisitionInput())

    manager.close_and_archive(cid)
    assert manager.get_evidence(ev.evidence_id) is not None
    assert manager.list_evidence(cid, include_archived=True)

    manager.unarchive_case(cid)
    manager.set_case_status(cid, CaseStatus.OPEN)
    case = manager.get_case(cid)
    assert case.status == CaseStatus.OPEN and not case.is_archived
    assert manager.get_evidence(ev.evidence_id) is not None
