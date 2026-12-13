"""Pivot Search scale / performance sanity.

Not real 1M-row data -- enough synthetic volume (40k rows) to confirm the
two-tier strategy stays fast: exact-match scans are bounded by LIMIT, and the
MFT path search rides the existing file_name index instead of scanning
full_path. Runs on a background thread in the app; here we call it directly and
just assert it finishes quickly.
"""

from __future__ import annotations

import time

import pytest

LOG_ROWS = 20_000
MFT_ROWS = 20_000
_BUDGET_S = 3.0   # generous; real numbers are ~0.05-0.3s


@pytest.fixture()
def big_case(manager, seed_source_rows):
    case = manager.create_case("pivot-scale", "", "inv")
    cid = case.case_id
    base = 1_770_000_000
    seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7036, summary=f"svc {i}",
             user=("NEEDLE\\target" if i == 12345 else f"user{i % 50}"),
             computer_or_host=f"HOST{i % 20}",
             timestamp=time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(base + i)))
        for i in range(LOG_ROWS)
    ])
    seed_source_rows(cid, "Disk", mft=[
        dict(id=None, entry_number=i,
             file_name=("needle_target.sys" if i == 9999 else f"f{i}.tmp"),
             full_path=(r"C:\drivers\needle_target.sys" if i == 9999
                        else rf"C:\Users\u\f{i}.tmp"),
             si_created=time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(base + i)))
        for i in range(MFT_ROWS)
    ])
    return manager, cid


def test_pivot_on_rare_value_is_fast(big_case):
    m, cid = big_case

    t0 = time.perf_counter()
    r = m.pivot_search(cid, r"C:\drivers\needle_target.sys", value_type="FILE_PATH")
    dt = time.perf_counter() - t0
    assert dt < _BUDGET_S, f"MFT path pivot took {dt:.2f}s over {MFT_ROWS} rows"

    disk = r.group("Disk")
    assert disk is not None and len(disk.matches) == 1
    assert disk.matches[0].source_table == "Disk_MFT_Entries"


def test_pivot_on_missing_value_worst_case_is_bounded(big_case):
    m, cid = big_case
    t0 = time.perf_counter()
    r = m.pivot_search(cid, "value-that-matches-absolutely-nothing-anywhere")
    dt = time.perf_counter() - t0
    # every field scans to the end; still must be well under the budget
    assert dt < _BUDGET_S, f"worst-case pivot took {dt:.2f}s"
    assert r.groups == []


def test_pivot_on_flooded_value_caps_and_stays_fast(big_case):
    m, cid = big_case
    # user 'user0' is on ~400 log rows -> capped, and LIMIT stops the scan early
    t0 = time.perf_counter()
    r = m.pivot_search(cid, "user0", value_type="USER")
    dt = time.perf_counter() - t0
    assert dt < _BUDGET_S
    logs = r.group("Logs")
    assert logs is not None
    assert len(logs.matches) == 50 and logs.capped is True


def test_indexed_filename_pivot_scales(big_case):
    m, cid = big_case
    t0 = time.perf_counter()
    r = m.pivot_search(cid, "needle_target.sys", value_type="FILE_NAME")
    dt = time.perf_counter() - t0
    assert dt < _BUDGET_S
    assert r.group("Disk") is not None and len(r.group("Disk").matches) == 1
