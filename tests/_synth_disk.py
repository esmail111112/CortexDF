"""Builders for format-valid synthetic disk-artifact fixtures.

Not collected by pytest (no ``test_`` prefix). These produce bytes that the
*real* parsers (dissect.ntfs / regipy / the SCCA parser) accept, so the parser
tests exercise genuine format handling without a real acquired image.

  * ``build_mft(entries)``        -> valid ``$MFT`` bytes
  * ``build_prefetch_v30(...)``   -> valid uncompressed SCCA v30 ``.pf`` bytes
  * ``build_registry_hive(...)``  -> a real regf hive via ``offreg.dll`` (Windows)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

REC = 1024
SECT = 512
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _filetime(dt: Optional[datetime]) -> int:
    if dt is None:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int((dt - _EPOCH).total_seconds() * 10_000_000)


# --------------------------------------------------------------------------
# $MFT
# --------------------------------------------------------------------------
@dataclass
class MftFile:
    entry: int
    name: str
    parent: int = 5
    is_dir: bool = False
    deleted: bool = False
    size: int = 0
    seq: int = 1
    modified: Optional[datetime] = None
    accessed: Optional[datetime] = None
    created: Optional[datetime] = None
    changed: Optional[datetime] = None


def _resident_attr(type_code: int, content: bytes) -> bytes:
    header_len = 0x18
    total = (header_len + len(content) + 7) & ~7
    pad = total - header_len - len(content)
    hdr = struct.pack(
        "<IIBBHHHIHBB",
        type_code, total,
        0,            # FormCode: resident
        0, 0,         # NameLength, NameOffset
        0, 0,         # Flags, Instance
        len(content), # ValueLength
        header_len,   # ValueOffset
        0, 0,         # Resident Flags, Reserved
    )
    return hdr + content + b"\x00" * pad


def _nonresident_data_attr(file_size: int) -> bytes:
    """A non-resident $DATA header carrying FileSize (no real runlist)."""
    header_len = 0x40  # resident/non-resident common (16) + non-resident (48)
    mapping_pairs_offset = header_len
    total = (header_len + 8 + 7) & ~7  # + a zero terminator byte, padded
    alloc = (file_size + 4095) & ~4095
    hdr = struct.pack(
        "<IIBBHHH" "QQHBxxxxx" "QQQ",
        0x80, total,
        1,              # FormCode: non-resident
        0, 0,           # NameLength, NameOffset
        0, 0,           # Flags, Instance
        0, 0,           # LowestVcn, HighestVcn
        mapping_pairs_offset,
        0,              # CompressionUnit  (+ 5 reserved via 'xxxxx')
        alloc, file_size, file_size,  # AllocatedLength, FileSize, ValidDataLength
    )
    body = b"\x00" * (total - len(hdr))
    return hdr + body


def _si(f: MftFile) -> bytes:
    body = struct.pack(
        "<QQQQ",
        _filetime(f.created), _filetime(f.modified),
        _filetime(f.changed), _filetime(f.accessed),
    )
    body += b"\x00" * 40  # FileAttributes + remainder of _STANDARD_INFORMATION
    return _resident_attr(0x10, body)


def _fn(f: MftFile) -> bytes:
    nm = f.name.encode("utf-16-le")
    body = struct.pack("<IHH", f.parent, 0, 1)  # parent FILE_REFERENCE (seq 1)
    body += struct.pack(
        "<QQQQ",
        _filetime(f.created), _filetime(f.modified),
        _filetime(f.changed), _filetime(f.accessed),
    )
    alloc = (f.size + 4095) & ~4095
    attrs = 0x10000000 if f.is_dir else 0
    body += struct.pack("<QQII", alloc, f.size, attrs, 0)
    body += struct.pack("<BB", len(f.name), 0x01)  # name length (chars), WIN32 namespace
    body += nm
    return _resident_attr(0x30, body)


def _record(f: MftFile) -> bytes:
    attrs = _si(f) + _fn(f)
    if not f.is_dir:
        if f.size > 700:
            attrs += _nonresident_data_attr(f.size)
        else:
            attrs += _resident_attr(0x80, b"\x00" * max(f.size, 0))
    attrs += struct.pack("<I", 0xFFFFFFFF)

    usa_off = 0x30
    usa_count = (REC // SECT) + 1
    attrs_off = (usa_off + usa_count * 2 + 7) & ~7

    flags = 0
    if not f.deleted:
        flags |= 0x0001
    if f.is_dir:
        flags |= 0x0002

    used = attrs_off + len(attrs)
    header = struct.pack(
        "<4sHHQHHHHIIQHHI",
        b"FILE", usa_off, usa_count, 0,
        f.seq, 1, attrs_off, flags,
        used, REC, 0, 0, 0, f.entry,
    )
    rec = bytearray(REC)
    rec[0:len(header)] = header
    rec[attrs_off:attrs_off + len(attrs)] = attrs

    usn = b"\x01\x00"
    rec[usa_off:usa_off + 2] = usn
    for i in range(usa_count - 1):
        end = (i + 1) * SECT
        rec[usa_off + 2 + i * 2: usa_off + 4 + i * 2] = rec[end - 2:end]
        rec[end - 2:end] = usn
    return bytes(rec)


def build_mft(entries: List[MftFile]) -> bytes:
    """Assemble a ``$MFT``. Entries must include 0..5 (metadata + root)."""
    by_num = {e.entry: e for e in entries}
    highest = max(by_num) if by_num else 5
    out = bytearray()
    for n in range(highest + 1):
        f = by_num.get(n)
        if f is None:
            f = MftFile(entry=n, name=f"$Reserved{n}", parent=5)
        out += _record(f)
    return bytes(out)


def default_mft() -> bytes:
    now = datetime(2026, 7, 1, 9, 30, 0, tzinfo=timezone.utc)
    older = datetime(2026, 1, 5, 8, 0, 0, tzinfo=timezone.utc)
    return build_mft([
        MftFile(0, "$MFT", 5, size=REC * 6, modified=now, accessed=now, created=now, changed=now),
        MftFile(5, ".", 5, is_dir=True, modified=now, accessed=now, created=now, changed=now),
        MftFile(6, "Windows", 5, is_dir=True, modified=now, accessed=now, created=now, changed=now),
        MftFile(7, "evil.exe", 6, size=5120, modified=now, accessed=now, created=older, changed=now),
        MftFile(8, "notes.txt", 6, size=418, modified=older, created=older),        # missing A/C
        MftFile(9, "deleted.dll", 6, deleted=True, size=2048, modified=older, accessed=older, created=older, changed=older),
    ])


# --------------------------------------------------------------------------
# Prefetch (uncompressed SCCA v30, Win10 1607+ / Win11)
# --------------------------------------------------------------------------
# version -> (file-information size, last-run offset in it, run-time slots,
#             run-count offset in it, volume-entry size). libscca / windowsprefetch.
_PF_LAYOUT = {
    17: (68, 36, 1, 60, 40),      # Windows XP / 2003
    23: (156, 44, 1, 68, 104),    # Vista / 7
    26: (224, 44, 8, 124, 96),    # 8.1
    30: (224, 44, 8, 124, 96),    # 10 / 11 (uncompressed form)
}


def build_prefetch_v30(
    executable: str = "EVIL.EXE",
    *,
    run_count: int = 7,
    last_run_times: Optional[List[datetime]] = None,
    resources: Optional[List[str]] = None,
    volume_device: str = "\\DEVICE\\HARDDISKVOLUME3",
    volume_serial: int = 0x1A2B3C4D,
    prefetch_hash: int = 0xABCDEF01,
    version: int = 30,
) -> bytes:
    """Uncompressed SCCA ``.pf`` bytes; ``version`` selects 17 / 23 / 26 / 30."""
    if last_run_times is None:
        last_run_times = [datetime(2026, 6, 20, 14, 5, 0, tzinfo=timezone.utc)]
    if resources is None:
        resources = [
            "\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\NTDLL.DLL",
            "\\DEVICE\\HARDDISKVOLUME3\\USERS\\USER\\EVIL.EXE",
        ]

    FILEINFO, LASTRUN, SLOTS, RUNCOUNT, VOL_ENTRY = _PF_LAYOUT[version]
    HEADER = 84
    METRICS_OFF = HEADER + FILEINFO
    METRICS_ENTRY = 32
    metrics_count = len(resources)
    trace_off = METRICS_OFF + metrics_count * METRICS_ENTRY
    trace_off = (trace_off + 7) & ~7
    trace_count = 1
    TRACE_ENTRY = 8

    fn_block = "".join(r + "\x00" for r in resources).encode("utf-16-le")
    fn_off = trace_off + trace_count * TRACE_ENTRY
    fn_size = len(fn_block)

    vol_off = fn_off + fn_size
    vol_off = (vol_off + 7) & ~7
    dev = (volume_device + "\x00").encode("utf-16-le")
    vol_path_off = VOL_ENTRY
    vol_block = bytearray(VOL_ENTRY + len(dev))
    struct.pack_into("<IIQIIIII", vol_block, 0,
                     vol_path_off,                 # device path offset (rel to entry)
                     len(volume_device),           # device path length (chars)
                     _filetime(datetime(2026, 1, 1, tzinfo=timezone.utc)),  # creation
                     volume_serial,                # serial
                     0, 0,                         # fileref offset/size
                     0, 0)                         # dirstrings offset/count
    # (the v17 entry is 40 bytes: the fields above are its first 32)
    vol_block[vol_path_off:vol_path_off + len(dev)] = dev
    vol_size = len(vol_block)

    total = vol_off + vol_size

    buf = bytearray(total)
    # -- header (84) --
    struct.pack_into("<II", buf, 0, version, 0x41434353)  # version, "SCCA"
    struct.pack_into("<I", buf, 8, 0x0F)             # unknown
    struct.pack_into("<I", buf, 12, total)           # file size
    name_utf16 = (executable + "\x00").encode("utf-16-le")[:60]
    buf[16:16 + len(name_utf16)] = name_utf16
    struct.pack_into("<I", buf, 76, prefetch_hash)

    # -- file information (at offset 84; size and field offsets per version) --
    fi = HEADER
    struct.pack_into("<IIIIIIIII", buf, fi,
                     METRICS_OFF, metrics_count,
                     trace_off, trace_count,
                     fn_off, fn_size,
                     vol_off, 1, vol_size)
    # last-run FILETIME slot(s): 1 for v17/v23, 8 for v26+
    for i, dt in enumerate(last_run_times[:SLOTS]):
        struct.pack_into("<Q", buf, fi + LASTRUN + i * 8, _filetime(dt))
    struct.pack_into("<I", buf, fi + RUNCOUNT, run_count)

    # -- metrics array --
    for i in range(metrics_count):
        off = METRICS_OFF + i * METRICS_ENTRY
        struct.pack_into("<IIIII", buf, off, 0, 0, 0, 0, 0)

    # -- filename strings --
    buf[fn_off:fn_off + fn_size] = fn_block

    # -- volume information --
    buf[vol_off:vol_off + vol_size] = bytes(vol_block)

    return bytes(buf)


# --------------------------------------------------------------------------
# Registry hive (real regf, built via offreg.dll -- Windows, no admin needed)
# --------------------------------------------------------------------------
@dataclass
class RegKey:
    path: str
    values: dict = field(default_factory=dict)  # name -> str


def build_registry_hive(path: str, keys: List[RegKey]) -> None:
    """Write a genuine regf hive to ``path``. Windows only (offreg.dll)."""
    import ctypes
    import os
    from ctypes import wintypes as w

    off = ctypes.WinDLL("offreg.dll")
    ORHKEY = ctypes.c_void_p
    for fn in ("ORCreateHive", "ORCreateKey", "ORSetValue", "ORSaveHive", "ORCloseHive"):
        getattr(off, fn).restype = ctypes.c_long
    off.ORCreateHive.argtypes = [ctypes.POINTER(ORHKEY)]
    off.ORCreateKey.argtypes = [
        ORHKEY, w.LPCWSTR, w.LPCWSTR, w.DWORD, ctypes.c_void_p,
        ctypes.POINTER(ORHKEY), ctypes.POINTER(w.DWORD),
    ]
    off.ORSetValue.argtypes = [ORHKEY, w.LPCWSTR, w.DWORD, ctypes.c_char_p, w.DWORD]
    off.ORSaveHive.argtypes = [ORHKEY, w.LPCWSTR, w.DWORD, w.DWORD]
    off.ORCloseHive.argtypes = [ORHKEY]

    REG_SZ = 1
    root = ORHKEY()
    if off.ORCreateHive(ctypes.byref(root)) != 0:
        raise OSError("ORCreateHive failed")

    def create(parent, name):
        h = ORHKEY()
        rc = off.ORCreateKey(parent, name, None, 0, None, ctypes.byref(h), None)
        if rc != 0:
            raise OSError(f"ORCreateKey({name!r}) rc={rc}")
        return h

    for key in keys:
        node = root
        for part in key.path.strip("\\").split("\\"):
            node = create(node, part)
        for vname, vdata in key.values.items():
            blob = (vdata + "\x00").encode("utf-16-le")
            if off.ORSetValue(node, vname, REG_SZ, blob, len(blob)) != 0:
                raise OSError(f"ORSetValue({vname!r}) failed")

    if os.path.exists(path):
        os.remove(path)
    if off.ORSaveHive(root, os.fspath(path), 6, 1) != 0:
        raise OSError("ORSaveHive failed")
    off.ORCloseHive(root)
