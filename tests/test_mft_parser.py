"""MftParser against synthetic (format-valid) $MFT bytes parsed by dissect.ntfs."""

from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO

import pytest

from app.core.mft_parser import MftParseError, MftParser
from tests._synth_disk import MftFile, build_mft, default_mft


def _parse(data: bytes):
    return MftParser().parse_mft_stream(BytesIO(data), evidence_id=3, run_id=7)


def test_parses_all_records():
    entries = _parse(default_mft())
    assert len(entries) == 10
    assert all(e.evidence_id == 3 and e.run_id == 7 for e in entries)


def test_deleted_flag_and_directory_flag():
    by_name = {e.file_name: e for e in _parse(default_mft())}
    assert by_name["deleted.dll"].is_deleted is True
    assert by_name["evil.exe"].is_deleted is False
    assert by_name["Windows"].is_directory is True
    assert by_name["evil.exe"].is_directory is False


def test_path_reconstruction_from_parent_refs():
    by_name = {e.file_name: e for e in _parse(default_mft())}
    assert by_name["evil.exe"].full_path == "\\Windows\\evil.exe"
    assert by_name["deleted.dll"].full_path == "\\Windows\\deleted.dll"


def test_macb_timestamps_are_canonical_and_missing_ones_are_none():
    by_name = {e.file_name: e for e in _parse(default_mft())}
    evil = by_name["evil.exe"]
    assert evil.si_modified == "2026-07-01T09:30:00.000000Z"
    assert evil.si_created == "2026-01-05T08:00:00.000000Z"

    notes = by_name["notes.txt"]  # built with only modified + created
    assert notes.si_modified == "2026-01-05T08:00:00.000000Z"
    assert notes.si_accessed is None
    assert notes.si_entry_changed is None


def test_size_falls_back_to_file_name_attribute():
    by_name = {e.file_name: e for e in _parse(default_mft())}
    # synthetic $DATA is tiny; FN carries the real size
    assert by_name["evil.exe"].size_bytes == 5120
    assert by_name["notes.txt"].size_bytes == 418


def test_epoch_sentinel_timestamp_becomes_none():
    now = datetime(2026, 3, 3, tzinfo=timezone.utc)
    data = build_mft([
        MftFile(0, "$MFT", 5, modified=now),
        MftFile(5, ".", 5, is_dir=True, modified=now),
        MftFile(6, "gone.exe", 5, deleted=True,
                created=datetime(1601, 1, 1, tzinfo=timezone.utc),  # sentinel
                modified=now),
    ])
    gone = {e.file_name: e for e in _parse(data)}["gone.exe"]
    assert gone.si_created is None
    assert gone.si_modified == "2026-03-03T00:00:00.000000Z"
    assert gone.is_deleted is True


def test_rejects_non_mft_input():
    with pytest.raises(MftParseError):
        MftParser().parse_mft_stream(BytesIO(b"not an mft" * 200), evidence_id=1, run_id=1)


def test_skips_corrupt_records_but_keeps_the_rest():
    good = default_mft()
    corrupt = bytearray(good)
    # trash record #3's fixup so dissect rejects just that one
    corrupt[3 * 1024 + 512 - 2: 3 * 1024 + 512] = b"\xff\xff"
    entries = MftParser().parse_mft_stream(BytesIO(bytes(corrupt)), evidence_id=1, run_id=1)
    assert 8 <= len(entries) <= 10  # lost at most the corrupt one
    assert any(e.file_name == "evil.exe" for e in entries)


def test_max_entries_cap():
    entries = MftParser(max_entries=3).parse_mft_stream(
        BytesIO(default_mft()), evidence_id=1, run_id=1
    )
    assert len(entries) == 3
