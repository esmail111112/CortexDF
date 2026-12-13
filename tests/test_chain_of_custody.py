"""Chain-of-custody: events written on case actions, and hash-chain integrity."""

from __future__ import annotations

import pytest

from app.core.hashing import GENESIS_HASH, compute_event_hash
from app.core.case_manager import CaseManager
from app.db.repositories import ChainOfCustodyRepository


def test_case_creation_writes_custody_event(manager: CaseManager):
    case = manager.create_case("A", "", "inv")

    events = manager.custody_events(case.case_id)
    assert len(events) == 1
    ev = events[0]
    assert ev.event_type == "CASE_CREATED"
    assert ev.actor == "tester"
    assert ev.case_id == case.case_id
    assert ev.result == "success"


def test_case_open_appends_custody_event(manager: CaseManager):
    case = manager.create_case("A", "", "inv")
    manager.open_case(case.case_id)

    types = [e.event_type for e in manager.custody_events(case.case_id)]
    assert types == ["CASE_CREATED", "CASE_OPENED"]


def test_first_event_chains_from_genesis(manager: CaseManager):
    manager.create_case("A", "", "inv")
    first = ChainOfCustodyRepository(manager.db).list_all()[0]
    assert first.previous_event_hash == GENESIS_HASH


def test_each_event_links_to_previous_hash(manager: CaseManager):
    a = manager.create_case("A", "", "inv")
    manager.create_case("B", "", "inv")
    manager.open_case(a.case_id)

    events = ChainOfCustodyRepository(manager.db).list_all()
    assert len(events) == 3
    for prev, curr in zip(events, events[1:]):
        assert curr.previous_event_hash == prev.event_hash


def test_verify_chain_passes_for_untouched_log(manager: CaseManager):
    manager.create_case("A", "", "inv")
    manager.create_case("B", "", "inv")

    ok, bad_id = manager.verify_custody_chain()
    assert ok is True
    assert bad_id is None


def test_tampering_with_one_event_breaks_verification(manager: CaseManager, db):
    manager.create_case("A", "", "inv")
    manager.create_case("B", "", "inv")
    manager.create_case("C", "", "inv")

    repo = ChainOfCustodyRepository(db)
    events = repo.list_all()
    victim = events[1]

    # Tamper with a stored field without recomputing hashes.
    db.connection.execute(
        "UPDATE Chain_Of_Custody SET actor = ? WHERE event_id = ?",
        ("mallory", victim.event_id),
    )
    db.commit()

    ok, bad_id = repo.verify_chain()
    assert ok is False
    assert bad_id == victim.event_id


def test_rewriting_hash_only_still_breaks_downstream_chain(manager: CaseManager, db):
    manager.create_case("A", "", "inv")
    manager.create_case("B", "", "inv")

    repo = ChainOfCustodyRepository(db)
    events = repo.list_all()
    victim = events[0]

    # Attacker edits the field AND recomputes this row's own hash to match,
    # but cannot fix every following row's previous_event_hash.
    forged = compute_event_hash(
        previous_event_hash=victim.previous_event_hash,
        case_id=victim.case_id,
        evidence_id=victim.evidence_id,
        actor="mallory",
        timestamp=victim.timestamp,
        event_type=victim.event_type,
        result=victim.result,
        tool_used=victim.tool_used,
    )
    db.connection.execute(
        "UPDATE Chain_Of_Custody SET actor = ?, event_hash = ? WHERE event_id = ?",
        ("mallory", forged, victim.event_id),
    )
    db.commit()

    ok, bad_id = repo.verify_chain()
    assert ok is False
    # The next row still references the original hash -> break detected there.
    assert bad_id == events[1].event_id
