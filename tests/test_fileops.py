"""Low-level file operations: chunked copy+hash, read-only enforcement."""

from __future__ import annotations

import hashlib
import os
import stat

import pytest

from app.core.fileops import copy_and_hash, is_readonly, safe_unlink, set_readonly
from app.core.hashing import sha256_file


def test_copy_and_hash_matches_reference(make_file, tmp_path):
    src = make_file(200_000)
    dst = tmp_path / "copy.bin"

    size, digest = copy_and_hash(src, dst, chunk_size=8192)

    assert size == src.stat().st_size
    assert dst.read_bytes() == src.read_bytes()
    assert digest == hashlib.sha256(src.read_bytes()).hexdigest()
    assert digest == sha256_file(dst)


def test_copy_and_hash_is_chunked_not_whole_file(make_file, tmp_path):
    size_bytes = 5_000_000
    src = make_file(size_bytes)
    dst = tmp_path / "copy.bin"
    chunk = 64 * 1024

    seen = []
    copy_and_hash(src, dst, chunk_size=chunk, progress=lambda d, t, p: seen.append(d))

    # Progress fired many times, each step no larger than one chunk -> streaming.
    assert len(seen) >= size_bytes // chunk
    increments = [b - a for a, b in zip([0] + seen, seen)]
    assert max(increments) <= chunk
    assert seen[-1] == size_bytes


def test_sha256_file_respects_chunk_size(make_file):
    src = make_file(300_000)
    steps = []
    digest = sha256_file(src, chunk_size=50_000, progress=lambda d, t, p: steps.append((d, t, p)))

    assert digest == hashlib.sha256(src.read_bytes()).hexdigest()
    assert [s[0] for s in steps] == [50_000, 100_000, 150_000, 200_000, 250_000, 300_000]
    assert all(s[1] == 300_000 for s in steps)


def test_set_readonly_blocks_writes(make_file):
    src = make_file(1024)
    set_readonly(src)

    assert is_readonly(src)
    assert not (os.stat(src).st_mode & stat.S_IWUSR)
    with pytest.raises(PermissionError):
        open(src, "ab").close()


def test_safe_unlink_removes_readonly_file(make_file):
    src = make_file(1024)
    set_readonly(src)
    safe_unlink(src)
    assert not src.exists()


def test_safe_unlink_is_silent_on_missing(tmp_path):
    safe_unlink(tmp_path / "nope.bin")  # must not raise
