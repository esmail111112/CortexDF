"""ext2/3/4 file listing (dissect.extfs) against a format-valid synthetic ext4."""

from __future__ import annotations

import io
from datetime import datetime, timezone

from dissect.extfs import ExtFS

from app.core.ext_listing import ExtLister
from app.core.timeutil import canonical_utc
from tests import _synth_ext as S


def _list(data=None, **kw):
    fs = ExtFS(io.BytesIO(data or S.build_ext4()))
    return ExtLister(**kw).list_volume(fs, evidence_id=7, run_id=9,
                                       partition_index=2, fs_type="ext4")


def _utc(ts):
    return canonical_utc(datetime.fromtimestamp(ts, tz=timezone.utc))


def test_lists_the_whole_tree_sorted_by_path():
    res = _list()
    assert [e.full_path for e in res.entries] == S.EXPECTED_PATHS
    assert not res.errors and not res.truncated
    assert all(e.evidence_id == 7 and e.run_id == 9 and e.partition_index == 2
               and e.filesystem == "ext4" for e in res.entries)


def test_types_sizes_modes_and_owners():
    by = {e.full_path: e for e in _list().entries}
    assert by["/etc"].file_type == "dir" and by["/etc"].mode == "drwxr-xr-x"
    assert by["/hello.txt"].file_type == "file" and by["/hello.txt"].size_bytes == 12
    assert by["/hello.txt"].mode == "-rw-r--r--"
    assert (by["/hello.txt"].uid, by["/hello.txt"].gid) == (1000, 1000)
    assert by["/big.bin"].size_bytes == 2048 and by["/big.bin"].mode == "-rw-------"
    assert by["/etc/passwd"].parent_inode == 12 and by["/etc/passwd"].inode == 15
    assert by["/link"].file_type == "symlink" and by["/link"].link_target == "/etc/passwd"


def test_timestamps_are_canonical_utc():
    e = {x.full_path: x for x in _list().entries}["/hello.txt"]
    assert e.modified == _utc(S.MTIME)
    assert e.accessed == _utc(S.ATIME)
    assert e.changed == _utc(S.CTIME)
    assert e.created == _utc(S.CRTIME)
    assert e.deleted is None


def test_superblock_facts():
    info = _list().info
    assert info["volume_name"] == "synthroot"
    assert info["last_mounted_on"] == "/mnt/evidence"
    assert info["created"] == _utc(S.MKFS)
    assert info["last_mounted"] == _utc(S.LAST_MOUNT)
    assert info["inode_count"] == 32 and info["block_size"] == 1024


def test_entry_cap_is_reported():
    res = _list(max_entries=2)
    assert res.truncated and len(res.entries) == 2


def test_unreadable_directory_is_reported_and_the_rest_listed():
    data = bytearray(S.build_ext4())
    off = S.INODE_TABLE * S.BLOCK + (12 - 1) * S.INODE_SIZE + 40   # /etc extent header
    data[off:off + 2] = b"\x00\x00"                                 # break its magic
    res = _list(bytes(data))
    paths = [e.full_path for e in res.entries]
    assert "/etc/passwd" not in paths
    assert {"/big.bin", "/etc", "/hello.txt", "/link"} <= set(paths)
    assert len(res.errors) == 1 and res.errors[0].startswith("/etc:")
