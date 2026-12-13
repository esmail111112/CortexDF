"""File listing for ext2/3/4 volumes (``dissect.extfs``, pure Python).

Scope matches the NTFS side's "limited, high-value" brief: a walk of the live
directory tree from the root, one :class:`DiskFsEntry` per directory entry,
with inode number, type, size, permissions, owner and the ext timestamps
(modified / accessed / inode-changed / created / deleted). No carving of
unlinked inodes, no journal replay, no file content.

A damaged directory does not stop the walk: it is recorded in ``errors`` and
the rest of the tree is still listed. The walk is capped (``max_entries``) so a
pathological filesystem cannot exhaust memory; hitting the cap is reported.
"""

from __future__ import annotations

import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

from app.core.models import DiskFsEntry
from app.core.timeutil import canonical_utc

__all__ = ["ExtLister", "ExtListing", "volume_info", "DEFAULT_MAX_ENTRIES"]

DEFAULT_MAX_ENTRIES = 2_000_000

_TYPES = {
    stat.S_IFDIR: "dir", stat.S_IFREG: "file", stat.S_IFLNK: "symlink",
    stat.S_IFCHR: "char", stat.S_IFBLK: "block", stat.S_IFIFO: "fifo",
    stat.S_IFSOCK: "socket",
}


@dataclass
class ExtListing:
    entries: List[DiskFsEntry] = field(default_factory=list)
    info: dict = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    truncated: bool = False


def _ts_ns(ns: Optional[int]) -> Optional[str]:
    if not ns:
        return None
    try:
        return canonical_utc(datetime.fromtimestamp(ns / 1e9, tz=timezone.utc))
    except (OverflowError, OSError, ValueError):
        return None


def _ts_s(seconds: Optional[int]) -> Optional[str]:
    return _ts_ns(seconds * 1_000_000_000) if seconds else None


def volume_info(extfs, fs_type: Optional[str]) -> dict:
    """Superblock facts worth showing an investigator."""
    sb = extfs.sb

    def sbv(name):
        return getattr(sb, name, None)

    return {
        "filesystem": fs_type,
        "volume_name": extfs.volume_name or None,
        "uuid": str(extfs.uuid),
        "last_mounted_on": extfs.last_mount or None,
        "block_size": extfs.block_size,
        "block_count": extfs.block_count,
        "inode_count": sbv("s_inodes_count"),
        "free_inodes": sbv("s_free_inodes_count"),
        "created": _ts_s(sbv("s_mkfs_time")),
        "last_mounted": _ts_s(sbv("s_mtime")),
        "last_written": _ts_s(sbv("s_wtime")),
        "mount_count": sbv("s_mnt_count"),
    }


class ExtLister:
    def __init__(self, *, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries

    def list_volume(
        self, extfs, *, evidence_id: int, run_id: int,
        partition_index: int = 0, fs_type: Optional[str] = None,
    ) -> ExtListing:
        out = ExtListing(info=volume_info(extfs, fs_type))
        root = extfs.root
        stack = [(root, "")]
        seen_dirs = {root.inum}
        while stack and not out.truncated:
            node, path = stack.pop()
            try:
                children = list(node.iterdir())
            except Exception as exc:
                out.errors.append(f"{path or '/'}: directory could not be read "
                                  f"({type(exc).__name__}: {exc})")
                continue
            for child in children:
                name = child.filename
                if not name or name in (".", ".."):
                    continue
                full = f"{path}/{name}"
                try:
                    row = self._row(child, name, full, node.inum, evidence_id,
                                    run_id, partition_index, fs_type)
                except Exception as exc:
                    out.errors.append(f"{full}: inode {child.inum} could not be read "
                                      f"({type(exc).__name__}: {exc})")
                    continue
                out.entries.append(row)
                if row.file_type == "dir" and child.inum not in seen_dirs:
                    seen_dirs.add(child.inum)
                    stack.append((child, full))
                if len(out.entries) >= self.max_entries:
                    out.truncated = True
                    break
        out.entries.sort(key=lambda e: e.full_path or "")
        return out

    @staticmethod
    def _row(child, name, full, parent, evidence_id, run_id, partition_index,
             fs_type) -> DiskFsEntry:
        ino = child.inode
        mode = ino.i_mode
        ftype = _TYPES.get(stat.S_IFMT(mode), "unknown")
        link = None
        if ftype == "symlink":
            try:
                link = child.link[:4096]
            except Exception:
                link = None
        return DiskFsEntry(
            evidence_id=evidence_id, run_id=run_id, partition_index=partition_index,
            filesystem=fs_type, inode=child.inum, parent_inode=parent,
            file_name=name, full_path=full, file_type=ftype, size_bytes=child.size,
            mode=stat.filemode(mode),
            uid=ino.i_uid | (getattr(ino, "i_uid_high", 0) << 16),
            gid=ino.i_gid | (getattr(ino, "i_gid_high", 0) << 16),
            link_target=link,
            modified=_ts_ns(child.mtime_ns), accessed=_ts_ns(child.atime_ns),
            changed=_ts_ns(child.ctime_ns), created=_ts_ns(child.crtime_ns),
            deleted=_ts_s(ino.i_dtime),
        )
