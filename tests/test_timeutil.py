"""canonical_utc -- one timestamp format across RAM / Disk / Log sources."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.core.timeutil import canonical_utc


def test_none_and_empty_return_none():
    assert canonical_utc(None) is None
    assert canonical_utc("") is None
    assert canonical_utc(0) is None


def test_aware_datetime():
    dt = datetime(2026, 6, 20, 14, 5, 0, tzinfo=timezone.utc)
    assert canonical_utc(dt) == "2026-06-20T14:05:00.000000Z"


def test_naive_datetime_assumed_utc():
    assert canonical_utc(datetime(2026, 1, 2, 3, 4, 5)) == "2026-01-02T03:04:05.000000Z"


def test_datetime_other_timezone_converted():
    from datetime import timedelta

    tz = timezone(timedelta(hours=3))
    dt = datetime(2026, 6, 20, 17, 5, 0, tzinfo=tz)
    assert canonical_utc(dt) == "2026-06-20T14:05:00.000000Z"


def test_windows_filetime_int():
    # 2026-06-20T14:05:00Z as FILETIME (100 ns ticks since 1601-01-01)
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    target = datetime(2026, 6, 20, 14, 5, 0, tzinfo=timezone.utc)
    ft = int((target - epoch).total_seconds() * 10_000_000)
    assert canonical_utc(ft) == "2026-06-20T14:05:00.000000Z"


def test_unix_epoch_seconds():
    assert canonical_utc(1_800_000_000) == canonical_utc(
        datetime.fromtimestamp(1_800_000_000, tz=timezone.utc)
    )


def test_iso_strings_with_offset_and_z():
    assert canonical_utc("2026-08-11T11:03:09+00:00") == "2026-08-11T11:03:09.000000Z"
    assert canonical_utc("2026-08-11T11:03:09Z") == "2026-08-11T11:03:09.000000Z"


def test_sentinels_return_none():
    assert canonical_utc("1970-01-01T00:00:00+00:00") is None
    assert canonical_utc("N/A") is None
    assert canonical_utc("-") is None
    assert canonical_utc(datetime(1601, 1, 1, tzinfo=timezone.utc)) is None


def test_garbage_returns_none():
    assert canonical_utc("not a date") is None
    assert canonical_utc([1, 2, 3]) is None


@pytest.mark.parametrize("value", ["2026-06-20T14:05:00+00:00", 1_800_000_000,
                                   datetime(2026, 6, 20, tzinfo=timezone.utc)])
def test_output_is_always_lexically_sortable(value):
    result = canonical_utc(value)
    assert result is None or (result.endswith("Z") and result[4] == "-")


# -- Stage 7: far-future sanity-bound -----------------------------------
from datetime import timedelta  # noqa: E402

from app.core.timeutil import is_plausible_timestamp, plausible_or_none  # noqa: E402

_NOW = datetime(2026, 9, 3, 12, 0, 0, tzinfo=timezone.utc)


def test_is_plausible_accepts_past_and_near_future():
    assert is_plausible_timestamp("2026-08-24T09:27:36.000000Z", now=_NOW)
    assert is_plausible_timestamp("2001-01-01T00:00:00.000000Z", now=_NOW)
    # within the default clock-skew margin
    assert is_plausible_timestamp(
        (_NOW + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), now=_NOW)


def test_is_plausible_rejects_far_future_garbage():
    # the real RAM_Dlls.load_time values from Stage 6
    assert not is_plausible_timestamp("2937-08-06T04:54:06.000000Z", now=_NOW)
    assert not is_plausible_timestamp("2164-11-18T14:58:28.000000Z", now=_NOW)
    assert not is_plausible_timestamp("2326-01-01T00:00:00.000000Z", now=_NOW)


def test_is_plausible_rejects_sentinels_and_junk():
    assert not is_plausible_timestamp(None, now=_NOW)
    assert not is_plausible_timestamp("", now=_NOW)
    assert not is_plausible_timestamp("1601-01-01T00:00:00.000000Z", now=_NOW)
    assert not is_plausible_timestamp("not-a-time", now=_NOW)


def test_plausible_or_none():
    assert plausible_or_none("2026-08-24T09:27:36.000000Z", now=_NOW) == \
        "2026-08-24T09:27:36.000000Z"
    assert plausible_or_none("2937-08-06T04:54:06.000000Z", now=_NOW) is None
