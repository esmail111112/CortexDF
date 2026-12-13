"""disk_image: containers (raw / E01 / refused formats), EWF segment sets,
filesystem signatures, and volume location (bare, MBR incl. extended/logical,
GPT incl. 4K sectors). Real-structure checks use the MBR + NTFS boot sector of
the public NPS nps-2008-jean image (tests/fixtures/disk/)."""

from __future__ import annotations

import hashlib
import os
import struct
import uuid
import zlib
from pathlib import Path

import pytest

from app.core.disk_image import (
    DiskImageError,
    EwfSegmentError,
    NoNtfsVolumeError,
    UnsupportedImageError,
    _segment_ext,
    detect_filesystem,
    ewf_segment_set,
    ewf_stored_hashes,
    find_ntfs_volumes,
    identify_container,
    inspect_image,
    open_image,
)
from tests._synth_ewf import write_ewf
from tests._synth_ext import build_ext4

FIXTURES = Path(__file__).parent / "fixtures" / "disk"
_NTFS_BOOT = b"\xeb\x52\x90" + b"NTFS    " + b"\x00" * (512 - 11)


def _write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return p


# --------------------------------------------------------------------------- #
# containers
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("head,kind", [
    (b"EVF2\r\n\x81\x00", "ewf2"), (b"vhdxfile", "vhdx"), (b"KDMV", "vmdk"),
    (b"# Disk DescriptorFile", "vmdk"), (b"conectix", "vhd"), (b"QFI\xfb", "qcow2"),
    (b"AFF10\r\n\x00", "aff"), (b"PK\x03\x04", "zip"), (b"\x1f\x8b\x08", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
])
def test_refused_containers_name_the_format_and_the_fix(tmp_path, head, kind):
    img = _write(tmp_path, "evidence.bin", head + b"\x00" * 4096)
    assert identify_container(img) == kind
    with pytest.raises(UnsupportedImageError) as ei:
        with open_image(img):
            pass
    assert "import" in str(ei.value).lower()   # every message says what to import instead


def test_fixed_vhd_is_read_as_raw(tmp_path):
    footer = bytearray(512)
    footer[:8] = b"conectix"
    struct.pack_into(">I", footer, 0x3C, 2)     # disk type 2 = fixed
    img = _write(tmp_path, "disk.vhd", build_ext4() + bytes(footer))
    assert identify_container(img) == "raw"
    with open_image(img) as fh:
        assert inspect_image(fh).volumes[0].fs_type == "ext4"


def test_e01_extension_without_ewf_signature_is_explained(tmp_path):
    img = _write(tmp_path, "case.E01", b"\x00" * 1024)
    with pytest.raises(UnsupportedImageError, match="EWF signature"):
        with open_image(img):
            pass


def test_ewf_signature_with_garbage_is_a_clear_error(tmp_path):
    img = _write(tmp_path, "image.raw", b"EVF\x09\x0d\x0a\xff\x00" + b"\x00" * 1024)
    with pytest.raises(DiskImageError, match="damaged"):
        with open_image(img):
            pass


# --------------------------------------------------------------------------- #
# EWF
# --------------------------------------------------------------------------- #

def test_single_segment_e01_reads_back_exactly(tmp_path):
    data = build_ext4()
    e01 = write_ewf(tmp_path, "linux", data)
    with open_image(e01) as st:
        assert st.size == len(data)
        assert st.read() == data
        st.seek(len(data) - 100)                 # the tail read upstream over-reads
        assert st.read(4096) == data[-100:]


def test_three_segment_set_is_ordered_complete_and_hashed(tmp_path):
    data = build_ext4()
    e01 = write_ewf(tmp_path, "linux", data, segments=3, sectors_per_chunk=8)
    segs = ewf_segment_set(e01)
    assert [s.number for s in segs] == [1, 2, 3]
    assert [s.path.name for s in segs] == ["linux.E01", "linux.E02", "linux.E03"]
    assert [s.last_section for s in segs] == ["next", "next", "done"]
    assert ewf_stored_hashes(segs)["md5"] == hashlib.md5(data).hexdigest()
    with open_image(e01) as st:
        assert hashlib.md5(st.read()).hexdigest() == hashlib.md5(data).hexdigest()


def test_missing_segment_names_the_file(tmp_path):
    e01 = write_ewf(tmp_path, "linux", build_ext4(), segments=3, sectors_per_chunk=8)
    (tmp_path / "linux.E02").unlink()
    with pytest.raises(EwfSegmentError) as ei:
        with open_image(e01):
            pass
    msg = str(ei.value)
    assert "segment 2" in msg and "linux.E02" in msg and "same folder" in msg


def test_truncated_segment_is_detected(tmp_path):
    e01 = write_ewf(tmp_path, "linux", build_ext4(), segments=2, sectors_per_chunk=8)
    e02 = tmp_path / "linux.E02"
    e02.write_bytes(e02.read_bytes()[:-300])
    with pytest.raises(EwfSegmentError, match="truncated"):
        ewf_segment_set(e01)


def test_importing_a_later_segment_is_refused(tmp_path):
    write_ewf(tmp_path, "linux", build_ext4(), segments=2, sectors_per_chunk=8)
    with pytest.raises(EwfSegmentError, match="not the first"):
        ewf_segment_set(tmp_path / "linux.E02")


def test_swapped_segment_names_are_detected(tmp_path):
    write_ewf(tmp_path, "linux", build_ext4(), segments=3, sectors_per_chunk=8)
    e2, e3 = tmp_path / "linux.E02", tmp_path / "linux.E03"
    a, b = e2.read_bytes(), e3.read_bytes()
    e2.write_bytes(b)
    e3.write_bytes(a)
    with pytest.raises(EwfSegmentError, match="declares itself segment 3"):
        ewf_segment_set(tmp_path / "linux.E01")


@pytest.mark.parametrize("n,ext", [(1, "E01"), (99, "E99"), (100, "EAA"), (101, "EAB"),
                                   (126, "EBA"), (775, "EZZ"), (776, "FAA")])
def test_ewf_segment_naming(n, ext):
    assert _segment_ext(n, "E") == ext
    assert _segment_ext(n, "e") == ext.lower()


# --------------------------------------------------------------------------- #
# filesystem signatures
# --------------------------------------------------------------------------- #

def _sig(kind: str) -> bytes:
    b = bytearray(0x10100)
    if kind in ("ntfs", "bitlocker", "exfat", "refs"):
        b[3:11] = {"ntfs": b"NTFS    ", "bitlocker": b"-FVE-FS-",
                   "exfat": b"EXFAT   ", "refs": b"ReFS\x00\x00\x00\x00"}[kind]
    elif kind.startswith("fat"):
        b[0] = 0xEB
        struct.pack_into("<HB", b, 11, 512, 8)
        b[510:512] = b"\x55\xaa"
        if kind == "fat32":
            b[0x52:0x5A] = b"FAT32   "
        else:
            b[0x36:0x3E] = (b"FAT12   " if kind == "fat12" else b"FAT16   ")
    elif kind.startswith("ext"):
        struct.pack_into("<H", b, 1024 + 56, 0xEF53)
        compat, incompat = {"ext2": (0, 0x2), "ext3": (0x4, 0x2), "ext4": (0x4, 0x2 | 0x40)}[kind]
        struct.pack_into("<II", b, 1024 + 92, compat, incompat)
    elif kind == "xfs":
        b[0:4] = b"XFSB"
    elif kind == "luks":
        b[0:6] = b"LUKS\xba\xbe"
    elif kind == "hfsplus":
        b[1024:1026] = b"H+"
    elif kind == "hfsx":
        b[1024:1026] = b"HX"
    elif kind == "apfs":
        b[32:36] = b"NXSB"
    elif kind == "lvm2":
        b[512:520] = b"LABELONE"
        b[536:544] = b"LVM2 001"
    elif kind == "btrfs":
        b[0x10040:0x10048] = b"_BHRfS_M"
    elif kind == "iso9660":
        b[0x8001:0x8006] = b"CD001"
    elif kind == "swap":
        b[4086:4096] = b"SWAPSPACE2"
    return bytes(b)


@pytest.mark.parametrize("kind", [
    "ntfs", "bitlocker", "exfat", "refs", "fat12", "fat16", "fat32", "ext2", "ext3",
    "ext4", "xfs", "luks", "hfsplus", "hfsx", "apfs", "lvm2", "btrfs", "iso9660", "swap",
])
def test_detect_filesystem(tmp_path, kind):
    img = _write(tmp_path, f"{kind}.img", _sig(kind))
    with open(img, "rb") as fh:
        assert detect_filesystem(fh, 0) == kind


def test_detect_filesystem_nothing(tmp_path):
    with open(_write(tmp_path, "zero.img", b"\x00" * 0x10100), "rb") as fh:
        assert detect_filesystem(fh, 0) is None


# --------------------------------------------------------------------------- #
# volume location
# --------------------------------------------------------------------------- #

def test_bare_ext4_image(tmp_path):
    img = _write(tmp_path, "linux.img", build_ext4())
    with open_image(img) as fh:
        layout = inspect_image(fh)
    assert layout.scheme == "none"
    assert [(v.offset, v.fs_type, v.is_partition) for v in layout.volumes] == [(0, "ext4", False)]
    assert "ext4" in layout.describe()
    assert layout.ext and not layout.ntfs


def test_bare_ntfs_volume(tmp_path):
    img = _write(tmp_path, "vol.raw", _NTFS_BOOT + b"\x00" * 4096)
    with open_image(img) as fh:
        vols = find_ntfs_volumes(fh)
    assert len(vols) == 1
    assert vols[0].offset == 0
    assert vols[0].is_partition is False


def test_no_partition_table_no_filesystem(tmp_path):
    img = _write(tmp_path, "blank.raw", b"\x00" * 65536)
    with open_image(img) as fh:
        assert inspect_image(fh).scheme == "unrecognised"
        with pytest.raises(NoNtfsVolumeError, match="no recognisable filesystem"):
            find_ntfs_volumes(fh)


def test_standalone_mft_is_recognised(tmp_path):
    img = _write(tmp_path, "$MFT", b"FILE" + b"\x00" * 4092)
    with open_image(img) as fh:
        assert inspect_image(fh).scheme == "standalone-mft"


def _mbr(entries) -> bytes:
    mbr = bytearray(512)
    for i, (ptype, lba, count) in enumerate(entries):
        struct.pack_into("<B3sB3sII", mbr, 446 + 16 * i, 0, b"\x00" * 3, ptype,
                         b"\x00" * 3, lba, count)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def test_mbr_with_one_ntfs_partition(tmp_path):
    sector, start_lba = 512, 2048
    total_sectors = start_lba + 8192
    data = bytearray(total_sectors * sector)
    data[0:sector] = _mbr([(0x07, start_lba, total_sectors - start_lba)])
    data[start_lba * sector: start_lba * sector + sector] = _NTFS_BOOT
    img = _write(tmp_path, "disk.raw", bytes(data))
    with open_image(img) as fh:
        vols = find_ntfs_volumes(fh)
    assert len(vols) == 1
    assert vols[0].is_partition is True
    assert vols[0].offset == start_lba * sector


def test_mbr_primary_plus_logical_partition_in_extended(tmp_path):
    """FAT32 primary + an extended partition holding a logical ext4 volume."""
    sector = 512
    data = bytearray(4096 * sector)
    data[0:512] = _mbr([(0x0C, 63, 1000), (0x05, 1100, 2900)])
    data[63 * sector:63 * sector + 512] = _sig("fat32")[:512]
    data[1100 * sector:1101 * sector] = _mbr([(0x83, 63, 600)])   # EBR: logical at +63
    ext = build_ext4()
    data[1163 * sector:1163 * sector + len(ext)] = ext
    img = _write(tmp_path, "disk.raw", bytes(data))
    with open_image(img) as fh:
        layout = inspect_image(fh)
    assert layout.scheme == "MBR"
    found = {(v.offset, v.fs_type) for v in layout.volumes}
    assert (63 * sector, "fat32") in found
    assert (1163 * sector, "ext4") in found
    assert [v.fs_type for v in layout.ext] == ["ext4"]


def _gpt_disk(parts, *, sector=512, total_sectors=4096) -> bytes:
    img = bytearray(total_sectors * sector)
    img[0:512] = _mbr([(0xEE, 1, total_sectors - 1)])
    entries = bytearray(128 * 128)
    for i, (first, last, _content) in enumerate(parts):
        struct.pack_into("<16s16sQQQ", entries, i * 128,
                         uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le,
                         uuid.uuid4().bytes_le, first, last, 0)
        name = f"part{i}".encode("utf-16-le")
        entries[i * 128 + 56:i * 128 + 56 + len(name)] = name
    first_usable = 2 + (len(entries) + sector - 1) // sector
    hdr = bytearray(92)
    struct.pack_into("<8sIIIIQQQQ16sQIII", hdr, 0, b"EFI PART", 0x00010000, 92, 0, 0,
                     1, total_sectors - 1, first_usable, total_sectors - first_usable,
                     uuid.uuid4().bytes_le, 2, 128, 128, zlib.crc32(entries))
    struct.pack_into("<I", hdr, 16, zlib.crc32(hdr))
    img[sector:sector + 92] = hdr
    img[2 * sector:2 * sector + len(entries)] = entries
    for first, _last, content in parts:
        img[first * sector:first * sector + len(content)] = content
    return bytes(img)


def test_gpt_with_ntfs_and_ext4_partitions(tmp_path):
    img = _write(tmp_path, "gpt.raw", _gpt_disk([
        (64, 1023, _NTFS_BOOT), (1024, 4000, build_ext4())]))
    with open_image(img) as fh:
        layout = inspect_image(fh)
    assert layout.scheme == "GPT"
    assert [(v.offset, v.fs_type) for v in layout.volumes] == [(64 * 512, "ntfs"), (1024 * 512, "ext4")]
    assert layout.volumes[0].part_name == "part0"


def test_gpt_on_4k_sector_media(tmp_path):
    img = _write(tmp_path, "gpt4k.raw", _gpt_disk(
        [(16, 200, build_ext4())], sector=4096, total_sectors=256))
    with open_image(img) as fh:
        layout = inspect_image(fh)
    assert layout.scheme == "GPT" and layout.sector_size == 4096
    assert [(v.offset, v.fs_type) for v in layout.volumes] == [(16 * 4096, "ext4")]


def test_real_jean_mbr_and_ntfs_boot_sector(tmp_path):
    """The partition table + NTFS boot sector of a real XP disk (NPS jean)."""
    mbr = (FIXTURES / "jean_mbr.bin").read_bytes()
    vbr = (FIXTURES / "jean_ntfs_vbr.bin").read_bytes()
    img = tmp_path / "jean_head.raw"
    with open(img, "wb") as fh:
        fh.write(mbr)
        fh.seek(32256)
        fh.write(vbr)
        fh.truncate(1 << 20)
    with open_image(img) as fh:
        layout = inspect_image(fh)
    assert layout.scheme == "MBR"
    (vol,) = layout.volumes
    assert (vol.index, vol.offset, vol.fs_type, vol.part_type) == (0, 32256, "ntfs", "0x07")
    assert vol.size == 20948697 * 512        # from the real MBR entry
    assert find_ntfs_volumes(open(img, "rb"))[0].offset == 32256


def test_layout_serialises(tmp_path):
    img = _write(tmp_path, "linux.img", build_ext4())
    with open_image(img) as fh:
        d = inspect_image(fh).to_dict()
    assert d["scheme"] == "none" and d["volumes"][0]["fs_name"] == "ext4"
    assert d["summary"].startswith("raw image")
