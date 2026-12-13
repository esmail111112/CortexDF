"""Scale / performance sanity for Stage 6.

Not real 1M-row MFT data -- just enough synthetic volume to confirm the chosen
approach (paginated Timeline_Events + on-demand MFT projection) doesn't blow up:
the build stays roughly linear and page reads stay fast regardless of table size.
"""

from __future__ import annotations

import time

import pytest

from app.db.repositories import TimelineFilters

LOG_ROWS = 20_000
MFT_ROWS = 20_000


@pytest.fixture()
def big_case(manager, seed_source_rows):
    case = manager.create_case("Scale", "", "inv")
    cid = case.case_id

    base = 1_700_000_000  # epoch seconds ~2023
    seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7036, summary=f"svc event {i}",
             timestamp=time.strftime("%Y-%m-%dT%H:%M:%S.000000Z",
                                     time.gmtime(base + i)))
        for i in range(LOG_ROWS)
    ])
    seed_source_rows(cid, "Disk", mft=[
        dict(id=None, entry_number=i, file_name=f"f{i}.exe",
             full_path=rf"C:\Users\u\f{i}.exe", is_deleted=(i % 100 == 0),
             si_created=time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(base + i)),
             si_modified=time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(base + i + 1)))
        for i in range(MFT_ROWS)
    ])
    return manager, cid


def test_build_and_read_scale(big_case):
    m, cid = big_case

    t0 = time.perf_counter()
    summ = m.build_correlation(cid)
    build_s = time.perf_counter() - t0

    # timeline materialises the 20k log rows (NOT the 20k MFT rows)
    assert summ.timeline_event_count == LOG_ROWS
    assert m.timeline_count(cid) == LOG_ROWS
    # MFT feeds IOC extraction (exe extension) but not the timeline table
    assert "Disk_MFT_Entries" not in summ.per_source
    assert build_s < 20, f"build took {build_s:.1f}s for {LOG_ROWS + MFT_ROWS} rows"

    # a page read is O(page), not O(table)
    t0 = time.perf_counter()
    page = m.timeline_page(cid, offset=10_000, limit=200)
    page_s = time.perf_counter() - t0
    assert len(page) == 200
    assert [e.timestamp for e in page] == sorted(e.timestamp for e in page)
    assert page_s < 1.0, f"deep page read took {page_s:.2f}s"

    # filtered count stays fast
    t0 = time.perf_counter()
    n = m.timeline_count(cid, filters=TimelineFilters(text="svc event 19999"))
    assert n == 1  # only i=19999 (LOG_ROWS-1), no longer suffix collides
    assert time.perf_counter() - t0 < 1.0

    # on-demand MFT projection: 20k entries x 2 populated MACB columns = 40k rows,
    # still paginated
    assert m.mft_timeline_count(cid) == MFT_ROWS * 2
    t0 = time.perf_counter()
    mpage = m.mft_timeline_page(cid, offset=30_000, limit=200)
    assert len(mpage) == 200
    assert time.perf_counter() - t0 < 1.0
    assert all(e.source_table == "Disk_MFT_Entries" for e in mpage)


def test_rebuild_does_not_accumulate(big_case):
    m, cid = big_case
    m.build_correlation(cid)
    m.build_correlation(cid)
    m.build_correlation(cid)
    assert m.timeline_count(cid) == LOG_ROWS  # not 3x
