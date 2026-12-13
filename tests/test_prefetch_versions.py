"""Prefetch across versions: XP v17 and Vista/7 v23 layouts, plus REAL XP
prefetch files from the public NPS nps-2008-jean image (tests/fixtures/disk/
prefetch_xp). The real files' expected values were cross-checked against the
independent `windowsprefetch` parser (all 126 files on that image agree)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.core.prefetch_parser import PrefetchParser
from tests._synth_disk import build_prefetch_v30 as build_prefetch

REAL = Path(__file__).parent / "fixtures" / "disk" / "prefetch_xp"
T1 = datetime(2008, 7, 19, 3, 13, 13, tzinfo=timezone.utc)
T2 = datetime(2008, 7, 20, 9, 0, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("version", [17, 23, 26, 30])
def test_each_version_reads_name_count_time_and_volume(version):
    data = build_prefetch("CMD.EXE", run_count=11, last_run_times=[T1, T2],
                          volume_serial=0x744FC21F, version=version)
    pf = PrefetchParser().parse_bytes(data)
    assert pf.version == version
    assert pf.executable_name == "CMD.EXE"
    assert pf.run_count == 11
    # v17/v23 keep one last-run time; v26+ keep eight
    assert pf.last_run_time == ("2008-07-20T09:00:00.000000Z" if version >= 26
                                else "2008-07-19T03:13:13.000000Z")
    assert len(pf.last_run_times) == (2 if version >= 26 else 1)
    assert pf.volumes[0]["serial"] == "744FC21F"
    assert pf.volumes[0]["device"] == "\\DEVICE\\HARDDISKVOLUME3"
    assert len(pf.referenced_files) == 2


def test_v23_does_not_read_the_unknown_field_as_the_run_time():
    """v23 has 8 unknown bytes before the last-run time (0x80, not 0x78) and its
    run count at 0x98 -- the previous layout used the v17 offsets for v23."""
    data = bytearray(build_prefetch("X.EXE", run_count=5, last_run_times=[T1], version=23))
    data[84 + 36:84 + 44] = b"\xff" * 8        # garbage in the unknown field
    data[84 + 60:84 + 64] = b"\xee" * 4        # ... and where v17 keeps its run count
    pf = PrefetchParser().parse_bytes(bytes(data))
    assert pf.run_count == 5
    assert pf.last_run_time == "2008-07-19T03:13:13.000000Z"


def _real():
    expected = json.loads((REAL / "expected.json").read_text())
    return [(REAL / name, exp) for name, exp in sorted(expected.items())]


@pytest.mark.parametrize("path,exp", _real(), ids=lambda v: getattr(v, "name", ""))
def test_real_windows_xp_prefetch(path, exp):
    pf = PrefetchParser().parse_file(path)
    assert pf.version == 17
    assert pf.executable_name == exp["executable_name"]
    assert pf.run_count == exp["run_count"]
    assert pf.last_run_time == exp["last_run_time"]
    assert pf.prefetch_hash == exp["prefetch_hash"]
    assert len(pf.referenced_files) == exp["referenced_count"]
    assert pf.referenced_files[0] == exp["first_reference"]
    assert pf.volumes == exp["volumes"]
