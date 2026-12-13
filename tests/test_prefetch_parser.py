"""PrefetchParser against synthetic (format-valid) uncompressed SCCA v30."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.core.prefetch_parser import PrefetchParseError, PrefetchParser
from tests._synth_disk import build_prefetch_v30


def test_basic_fields():
    data = build_prefetch_v30("EVIL.EXE", run_count=7, prefetch_hash=0xABCDEF01)
    pf = PrefetchParser().parse_bytes(data, source_file="EVIL.EXE-1234ABCD.pf")
    assert pf.version == 30
    assert pf.executable_name == "EVIL.EXE"
    assert pf.run_count == 7
    assert pf.prefetch_hash == "ABCDEF01"
    assert pf.source_file == "EVIL.EXE-1234ABCD.pf"


def test_multiple_last_run_times_sorted_newest_first():
    times = [
        datetime(2026, 6, 19, 9, 0, tzinfo=timezone.utc),
        datetime(2026, 6, 25, 8, 0, tzinfo=timezone.utc),
        datetime(2026, 6, 20, 14, 5, tzinfo=timezone.utc),
    ]
    pf = PrefetchParser().parse_bytes(build_prefetch_v30("A.EXE", last_run_times=times))
    assert pf.last_run_times == [
        "2026-06-25T08:00:00.000000Z",
        "2026-06-20T14:05:00.000000Z",
        "2026-06-19T09:00:00.000000Z",
    ]
    assert pf.last_run_time == "2026-06-25T08:00:00.000000Z"


def test_referenced_files_and_volume():
    res = [r"\DEVICE\HARDDISKVOLUME3\WINDOWS\SYSTEM32\NTDLL.DLL",
           r"\DEVICE\HARDDISKVOLUME3\USERS\USER\EVIL.EXE"]
    pf = PrefetchParser().parse_bytes(
        build_prefetch_v30("EVIL.EXE", resources=res, volume_serial=0x1A2B3C4D)
    )
    assert pf.referenced_files == res
    assert len(pf.volumes) == 1
    assert pf.volumes[0]["device"] == r"\DEVICE\HARDDISKVOLUME3"
    assert pf.volumes[0]["serial"] == "1A2B3C4D"
    assert pf.volumes[0]["created"] == "2026-01-01T00:00:00.000000Z"


def test_empty_resources_and_zero_runs():
    pf = PrefetchParser().parse_bytes(
        build_prefetch_v30("X.EXE", run_count=0, resources=[])
    )
    assert pf.referenced_files == []
    assert pf.run_count == 0


def test_bad_signature_raises():
    data = bytearray(build_prefetch_v30("X.EXE"))
    data[4:8] = b"XXXX"
    with pytest.raises(PrefetchParseError):
        PrefetchParser().parse_bytes(bytes(data))


def test_truncated_raises():
    with pytest.raises(PrefetchParseError):
        PrefetchParser().parse_bytes(b"SCCA")


def test_unsupported_version_raises():
    data = bytearray(build_prefetch_v30("X.EXE"))
    data[0:4] = (99).to_bytes(4, "little")
    with pytest.raises(PrefetchParseError):
        PrefetchParser().parse_bytes(bytes(data))
