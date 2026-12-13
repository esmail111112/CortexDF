"""Case ID format and uniqueness."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.core.case_manager import CaseManager
from app.core.ids import CASE_ID_RE, format_case_id, is_valid_case_id, parse_case_id


def test_format_and_parse_roundtrip():
    cid = format_case_id(2026, 1)
    assert cid == "CASE-2026-0001"
    assert parse_case_id(cid) == (2026, 1)
    assert is_valid_case_id(cid)


@pytest.mark.parametrize(
    "bad",
    ["", "CASE-2026", "CASE-26-0001", "case-2026-0001", "CASE-2026-0001-x", "XYZ"],
)
def test_invalid_ids_rejected(bad: str):
    assert not is_valid_case_id(bad)


def test_created_case_id_matches_pattern_and_year(manager: CaseManager):
    case = manager.create_case("A", "", "inv")
    match = CASE_ID_RE.match(case.case_id)
    assert match is not None
    assert int(match.group("year")) == datetime.now(timezone.utc).year


def test_sequential_ids_are_unique_and_incrementing(manager: CaseManager):
    ids = [manager.create_case(f"case {i}", "", "inv").case_id for i in range(5)]
    assert len(set(ids)) == 5

    year = datetime.now(timezone.utc).year
    expected = [format_case_id(year, n) for n in range(1, 6)]
    assert ids == expected


def test_sequence_survives_deletion_gap(manager: CaseManager, db):
    first = manager.create_case("first", "", "inv")
    second = manager.create_case("second", "", "inv")

    # Simulate an out-of-band deletion of the latest case row.
    db.connection.execute("DELETE FROM Cases_Metadata WHERE case_id = ?", (second.case_id,))
    db.commit()

    third = manager.create_case("third", "", "inv")
    assert third.case_id != first.case_id
    assert third.case_id != second.case_id  # no reuse of the freed sequence number
