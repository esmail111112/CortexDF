"""TimelineRepository -- direct coverage of the on-demand MFT projection.

Regression coverage for a real crash: opening the Timeline tab's MFT view for
a case with no Disk evidence raised ``sqlite3.OperationalError: no such
column: event_type`` (and ``... ts``). The empty-evidence-ids branch of
``_mft_union_sql`` returned a bare ``SELECT NULL WHERE 0`` with none of the
column aliases (``event_type``, ``ts``, ``full_path``, ...) that the outer
query's WHERE/ORDER BY reference -- SQLite takes a subquery's column names
from its first SELECT, so any filter, or even the unconditional
``ORDER BY ts``, failed to resolve.
"""

from __future__ import annotations

import pytest

from app.db.repositories.timeline_repository import TimelineRepository


@pytest.fixture()
def repo(db):
    return TimelineRepository(db)


# ------------------------------------------------------------- empty evidence
def test_mft_count_empty_evidence_no_filter(repo):
    assert repo.mft_count([]) == 0


def test_mft_count_empty_evidence_with_event_type_filter(repo):
    # this is exactly the query shape that crashed: a WHERE on the aliased
    # "event_type" column of the (empty) UNION subquery.
    assert repo.mft_count([], event_type="FILE_CREATED") == 0


def test_mft_count_empty_evidence_with_text_filter(repo):
    assert repo.mft_count([], text="evil") == 0


def test_mft_page_empty_evidence_no_filter(repo):
    # this alone crashed before the fix: mft_page's ORDER BY ts is
    # unconditional, so it ran even with zero filters applied.
    assert repo.mft_page("CASE-2026-0001", []) == []


def test_mft_page_empty_evidence_with_filters(repo):
    rows = repo.mft_page(
        "CASE-2026-0001", [], event_type="FILE_CREATED", text="evil",
        descending=True,
    )
    assert rows == []


# ---------------------------------------------------------- populated MFT
@pytest.fixture()
def mft_case(manager, seed_source_rows):
    case = manager.create_case("MFT repo test", "", "Investigator")
    cid = case.case_id
    eid = seed_source_rows(
        cid, "Disk",
        mft=[
            dict(id=None, entry_number=5, file_name="evil.exe",
                 full_path=r"C:\evil.exe",
                 si_created="2026-08-24T09:00:00.000000Z",
                 si_modified="2026-08-24T09:30:00.000000Z"),
            dict(id=None, entry_number=6, file_name="notes.txt",
                 full_path=r"C:\Users\a\notes.txt",
                 si_created="2026-08-24T08:00:00.000000Z"),
        ],
    )
    return manager, cid, eid


def test_mft_count_and_page_with_populated_data(mft_case):
    m, cid, eid = mft_case
    assert m.mft_timeline_count(cid) == 3  # 2 created + 1 modified

    filtered = m.mft_timeline_count(cid, event_type="FILE_CREATED")
    assert filtered == 2

    text_filtered = m.mft_timeline_count(cid, text="evil")
    assert text_filtered == 2  # created + modified for evil.exe

    combo_filtered = m.mft_timeline_count(cid, event_type="FILE_CREATED", text="evil")
    assert combo_filtered == 1

    rows = m.mft_timeline_page(cid, event_type="FILE_CREATED", text="evil")
    assert len(rows) == 1
    assert rows[0].event_type == "FILE_CREATED"
    assert "evil.exe" in rows[0].summary


def test_mft_page_ordering_and_pagination(mft_case):
    m, cid, eid = mft_case
    asc = m.mft_timeline_page(cid, limit=100)
    timestamps = [r.timestamp for r in asc]
    assert timestamps == sorted(timestamps)

    first_page = m._timeline.mft_page(cid, [eid], limit=2, offset=0)
    second_page = m._timeline.mft_page(cid, [eid], limit=2, offset=2)
    assert len(first_page) == 2
    assert len(second_page) == 1
