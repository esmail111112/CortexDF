"""Build a small, format-valid ext4 filesystem image for tests (no mkfs needed).

Same discipline as ``tests/_synth_disk.py``: the structures are written exactly
as the ext4 on-disk format defines them (superblock at byte 1024, one block
group, 256-byte inodes, extent-mapped files, ``ext2_dir_entry_2`` directory
records, a fast symlink) so ``dissect.extfs`` parses it the way it parses a
real volume. 1 KiB blocks, 256 blocks, 32 inodes.

Tree::

    /                    dir   inode 2
    /etc                 dir   inode 12
    /etc/passwd          file  inode 15   (root:x:0:0...)
    /hello.txt           file  inode 13   "hello world\\n"
    /big.bin             file  inode 16   2048 bytes (a 2-block extent)
    /link -> /etc/passwd symlink inode 14 (inline "fast" symlink)
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone

BLOCK = 1024
BLOCKS = 256
INODES = 32
INODE_SIZE = 256
INODE_TABLE = 5                  # blocks 5..12
EXTENTS_FL = 0x80000

MTIME = int(datetime(2024, 3, 1, 12, 0, 0, tzinfo=timezone.utc).timestamp())
ATIME = int(datetime(2024, 3, 2, 8, 30, 0, tzinfo=timezone.utc).timestamp())
CTIME = int(datetime(2024, 3, 1, 12, 5, 0, tzinfo=timezone.utc).timestamp())
CRTIME = int(datetime(2024, 2, 28, 9, 0, 0, tzinfo=timezone.utc).timestamp())
MKFS = int(datetime(2024, 2, 28, 8, 0, 0, tzinfo=timezone.utc).timestamp())
LAST_MOUNT = int(datetime(2024, 3, 3, 7, 0, 0, tzinfo=timezone.utc).timestamp())

EXPECTED_PATHS = ["/big.bin", "/etc", "/etc/passwd", "/hello.txt", "/link"]


def _superblock(volume_name: bytes = b"synthroot", last_mounted: bytes = b"/mnt/evidence") -> bytes:
    sb = bytearray(1024)
    struct.pack_into("<IIIII", sb, 0x00, INODES, BLOCKS, 0, 200, 16)
    struct.pack_into("<IIIIII", sb, 0x14, 1, 0, 0, 8192, 8192, INODES)
    struct.pack_into("<II", sb, 0x2C, LAST_MOUNT, LAST_MOUNT)
    struct.pack_into("<HHHHH", sb, 0x34, 3, 0xFFFF, 0xEF53, 1, 1)
    struct.pack_into("<I", sb, 0x4C, 1)                          # rev_level (dynamic)
    struct.pack_into("<IH", sb, 0x54, 11, INODE_SIZE)            # first_ino, inode_size
    struct.pack_into("<III", sb, 0x5C, 0, 0x0002 | 0x0040, 0)    # incompat: filetype | extents
    sb[0x68:0x78] = bytes(range(16))                             # uuid
    sb[0x78:0x88] = volume_name.ljust(16, b"\x00")[:16]
    sb[0x88:0xC8] = last_mounted.ljust(64, b"\x00")[:64]
    struct.pack_into("<I", sb, 0x108, MKFS)                      # mkfs_time
    return bytes(sb)


def _inode(mode: int, size: int, *, extent=None, inline: bytes = b"",
           uid: int = 0, gid: int = 0, links: int = 1) -> bytes:
    ino = bytearray(INODE_SIZE)
    struct.pack_into("<HHI", ino, 0, mode, uid, size)
    struct.pack_into("<IIII", ino, 8, ATIME, CTIME, MTIME, 0)
    struct.pack_into("<HHI", ino, 24, gid, links, 0)
    if extent is not None:
        start, length = extent
        struct.pack_into("<I", ino, 32, EXTENTS_FL)
        struct.pack_into("<HHHHI", ino, 40, 0xF30A, 1, 4, 0, 0)       # extent header
        struct.pack_into("<IHHI", ino, 52, 0, length, 0, start)       # one leaf extent
    else:
        ino[40:40 + len(inline)] = inline
    struct.pack_into("<H", ino, 128, 32)                             # i_extra_isize
    struct.pack_into("<I", ino, 144, CRTIME)                         # i_crtime
    return bytes(ino)


def _dir_block(entries) -> bytes:
    """entries: [(inode, name, file_type)] -> one ext2_dir_entry_2 block."""
    out = bytearray()
    for i, (inum, name, ftype) in enumerate(entries):
        raw = name.encode()
        rec_len = (8 + len(raw) + 3) & ~3
        if i == len(entries) - 1:
            rec_len = BLOCK - len(out)
        out += struct.pack("<IHBB", inum, rec_len, len(raw), ftype) + raw
        out += b"\x00" * (rec_len - 8 - len(raw))
    return bytes(out)


def build_ext4(hello_name: str = "hello.txt") -> bytes:
    """``hello_name`` renames /hello.txt (e.g. to an executable-looking name)."""
    img = bytearray(BLOCK * BLOCKS)
    img[1024:2048] = _superblock()
    struct.pack_into("<IIIHHH", img, 2 * BLOCK, 3, 4, INODE_TABLE, 200, 16, 2)

    def put_inode(n: int, raw: bytes) -> None:
        off = INODE_TABLE * BLOCK + (n - 1) * INODE_SIZE
        img[off:off + INODE_SIZE] = raw

    def put_block(n: int, data: bytes) -> None:
        img[n * BLOCK:n * BLOCK + len(data)] = data

    # directories (file_type: 1 = regular, 2 = directory, 7 = symlink)
    put_block(13, _dir_block([(2, ".", 2), (2, "..", 2), (12, "etc", 2),
                              (13, hello_name, 1), (14, "link", 7), (16, "big.bin", 1)]))
    put_block(14, _dir_block([(12, ".", 2), (2, "..", 2), (15, "passwd", 1)]))
    put_block(15, b"hello world\n")
    passwd = b"root:x:0:0:root:/root:/bin/bash\n"
    put_block(16, passwd)
    put_block(17, b"\xAB" * 2048)

    put_inode(2, _inode(0o40755, BLOCK, extent=(13, 1), links=4))
    put_inode(12, _inode(0o40755, BLOCK, extent=(14, 1), links=2))
    put_inode(13, _inode(0o100644, 12, extent=(15, 1), uid=1000, gid=1000))
    put_inode(14, _inode(0o120777, len(b"/etc/passwd"), inline=b"/etc/passwd"))
    put_inode(15, _inode(0o100644, len(passwd), extent=(16, 1)))
    put_inode(16, _inode(0o100600, 2048, extent=(17, 2), uid=1000, gid=1000))
    return bytes(img)
