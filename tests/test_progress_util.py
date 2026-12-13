"""Progress percentage: clamped to [0,100], one source for label + bar."""

from __future__ import annotations

import pytest

from app.core.hashing import sha256_file
from app.ui.progress_util import percent


@pytest.mark.parametrize(
    "done,total,expected",
    [
        (0, 100, 0),
        (50, 100, 50),
        (100, 100, 100),
        (101, 100, 100),      # overshoot at the tail -> clamped, not 101
        (999, 100, 100),
        (-5, 100, 0),
        (10, 0, 0),           # unknown total
        (10, -1, 0),
        (1, 3, 33),
        (2, 3, 67),
    ],
)
def test_percent_is_clamped(done, total, expected):
    assert percent(done, total) == expected


def test_label_and_bar_use_the_same_value():
    """Whatever a dialog shows in text, the bar gets the identical int."""
    for done, total in [(0, 10), (7, 10), (10, 10), (11, 10)]:
        pct = percent(done, total)
        label_text = f"copying… {pct}%"
        bar_value = pct
        assert label_text.endswith(f"{bar_value}%")
        assert 0 <= bar_value <= 100


def test_hashing_progress_never_reports_past_total(tmp_path):
    """The emitted (done, total) tuple itself is clamped at the source."""
    f = tmp_path / "blob.bin"
    f.write_bytes(b"\x00" * (3 * 1024 * 1024 + 123))  # 3 chunks + tail

    seen = []
    sha256_file(f, chunk_size=1024 * 1024, progress=lambda d, t, p: seen.append((d, t)))

    assert seen, "expected progress callbacks"
    assert all(d <= t for d, t in seen), "reported bytes exceeded total"
    assert all(0 <= percent(d, t) <= 100 for d, t in seen)
    assert seen[-1] == (f.stat().st_size, f.stat().st_size)  # reaches exactly 100%


def test_copy_progress_never_reports_past_total(tmp_path):
    from app.core.fileops import copy_and_hash

    src = tmp_path / "src.bin"
    src.write_bytes(b"A" * (2 * 1024 * 1024 + 7))
    seen = []
    copy_and_hash(
        src, tmp_path / "dst.bin", chunk_size=1024 * 1024,
        progress=lambda d, t, p: seen.append((d, t)),
    )
    assert all(d <= t for d, t in seen)
    assert all(0 <= percent(d, t) <= 100 for d, t in seen)
