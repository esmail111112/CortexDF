"""Open a disk image read-only and work out what is inside it.

Containers (:func:`open_image`):
  * raw / dd / img -- read directly (a *fixed* VHD is raw data plus a footer, so
    it is read the same way);
  * EWF1 / E01 (EnCase / FTK Imager) -- via ``dissect.evidence`` (pure Python),
    including split sets (``.E01`` + ``.E02`` + ...). The whole segment set is
    checked before anything is read: an incomplete set is refused with a
    message naming the first missing segment, never half-read.
  * Everything else that is recognisably *not* a raw image -- EWF2 (``.Ex01``),
    VMDK, VHDX, dynamic VHD, QCOW2, VDI, AFF, ZIP/GZIP/7z -- is refused with a
    specific conversion hint (:class:`UnsupportedImageError`).

Layout (:func:`inspect_image`): a bare filesystem at offset 0, or a partition
table via ``dissect.volume`` (MBR including extended/logical partitions, GPT
with 512- or 4096-byte sectors, APM, BSD). Every volume gets a filesystem
signature check (:func:`detect_filesystem`) so the analyzer can tell the
investigator exactly what it found -- "an ext4 filesystem", "a BitLocker
volume", "an MBR with no recognisable filesystem" -- instead of a generic
"no NTFS volume".
"""

from __future__ import annotations

import re
import struct
from bisect import bisect_right
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Dict, Iterator, List, Optional, Tuple

__all__ = [
    "open_image",
    "inspect_image",
    "find_ntfs_volumes",
    "detect_filesystem",
    "identify_container",
    "ewf_segment_set",
    "ewf_stored_hashes",
    "human_size",
    "Volume",
    "NtfsVolume",
    "ImageLayout",
    "EwfSegment",
    "FS_NAMES",
    "WINDOWS_FS",
    "EXT_FS",
    "ENCRYPTED_FS",
    "DiskImageError",
    "NoNtfsVolumeError",
    "UnsupportedImageError",
    "EwfSegmentError",
]

# --------------------------------------------------------------------------- #
# errors
# --------------------------------------------------------------------------- #


class DiskImageError(Exception):
    """The image could not be opened or read. ``str(exc)`` is investigator-facing."""


class UnsupportedImageError(DiskImageError):
    """A container format CortexDF recognises but cannot read."""


class EwfSegmentError(DiskImageError):
    """An EWF (E01) segment set is incomplete, out of order, or damaged."""


class NoNtfsVolumeError(DiskImageError):
    pass


# --------------------------------------------------------------------------- #
# filesystem signatures
# --------------------------------------------------------------------------- #

FS_NAMES: Dict[str, str] = {
    "ntfs": "NTFS",
    "fat12": "FAT12",
    "fat16": "FAT16",
    "fat32": "FAT32",
    "exfat": "exFAT",
    "refs": "ReFS",
    "ext2": "ext2",
    "ext3": "ext3",
    "ext4": "ext4",
    "xfs": "XFS",
    "btrfs": "Btrfs",
    "hfsplus": "HFS+",
    "hfsx": "HFSX",
    "apfs": "APFS",
    "iso9660": "ISO 9660",
    "bitlocker": "BitLocker-encrypted",
    "luks": "LUKS-encrypted",
    "lvm2": "LVM2 physical volume",
    "swap": "Linux swap",
}
WINDOWS_FS = frozenset({"ntfs"})
EXT_FS = frozenset({"ext2", "ext3", "ext4"})
ENCRYPTED_FS = frozenset({"bitlocker", "luks"})

# ext superblock feature bits that only ext4 sets (any one of them => ext4)
_EXT4_INCOMPAT = 0x0040 | 0x0080 | 0x0200 | 0x0400 | 0x8000  # extents, 64bit, flex_bg, ea_inode, inline_data
_EXT4_RO_COMPAT = 0x0008 | 0x0020 | 0x0040 | 0x0400           # huge_file, dir_nlink, extra_isize, metadata_csum
_EXT3_COMPAT_JOURNAL = 0x0004


def _read_at(fh: BinaryIO, offset: int, length: int) -> bytes:
    try:
        fh.seek(offset)
        data = fh.read(length)
    except (OSError, ValueError, EOFError):
        return b""
    return data or b""


def _fat_kind(boot: bytes) -> Optional[str]:
    if len(boot) < 512 or boot[510:512] != b"\x55\xaa" or boot[0] not in (0xEB, 0xE9):
        return None
    bps = struct.unpack_from("<H", boot, 11)[0]
    spc = boot[13]
    if bps not in (512, 1024, 2048, 4096) or spc == 0 or spc & (spc - 1):
        return None
    if boot[0x52:0x5A] == b"FAT32   ":
        return "fat32"
    label = boot[0x36:0x3E]
    if label.startswith(b"FAT12"):
        return "fat12"
    if label.startswith(b"FAT16") or label.startswith(b"FAT     "):
        return "fat16"
    return None


def detect_filesystem(fh: BinaryIO, offset: int = 0) -> Optional[str]:
    """Return the :data:`FS_NAMES` key of the filesystem at ``offset``, or None."""
    boot = _read_at(fh, offset, 512)
    if len(boot) >= 11:
        oem = boot[3:11]
        if oem == b"NTFS    ":
            return "ntfs"
        if oem == b"-FVE-FS-":
            return "bitlocker"
        if oem == b"EXFAT   ":
            return "exfat"
        if oem == b"ReFS\x00\x00\x00\x00":
            return "refs"
    if boot[:6] == b"LUKS\xba\xbe":
        return "luks"
    if boot[:4] == b"XFSB":
        return "xfs"
    fat = _fat_kind(boot)
    if fat:
        return fat

    sb = _read_at(fh, offset + 1024, 256)
    if len(sb) >= 104 and struct.unpack_from("<H", sb, 56)[0] == 0xEF53:
        compat, incompat, ro_compat = struct.unpack_from("<III", sb, 92)
        if incompat & _EXT4_INCOMPAT or ro_compat & _EXT4_RO_COMPAT:
            return "ext4"
        return "ext3" if compat & _EXT3_COMPAT_JOURNAL else "ext2"
    if sb[:2] == b"H+":
        return "hfsplus"
    if sb[:2] == b"HX":
        return "hfsx"
    if _read_at(fh, offset + 32, 4) == b"NXSB":
        return "apfs"
    label = _read_at(fh, offset + 512, 32)
    if label[:8] == b"LABELONE" and label[24:32] == b"LVM2 001":
        return "lvm2"
    if _read_at(fh, offset + 0x10040, 8) == b"_BHRfS_M":
        return "btrfs"
    if _read_at(fh, offset + 0x8001, 5) == b"CD001":
        return "iso9660"
    if _read_at(fh, offset + 4086, 10) in (b"SWAPSPACE2", b"SWAP-SPACE"):
        return "swap"
    return None


# --------------------------------------------------------------------------- #
# containers
# --------------------------------------------------------------------------- #

_EWF1_SIGS = (b"EVF\x09\x0d\x0a\xff\x00", b"LVF\x09\x0d\x0a\xff\x00")
_EWF2_SIGS = (b"EVF2\x0d\x0a\x81\x00", b"LEF2\x0d\x0a\x81\x00")
_EWF_SUFFIX = re.compile(r"^\.(?:[A-Za-z][0-9]{2}|[A-Za-z][A-Za-z]{2})$")

_CONTAINER_HINTS = {
    "ewf2": (
        "This is an EWF2 image (.Ex01/.Lx01). CortexDF reads EWF1 (.E01) and raw "
        "images only. Convert it to raw with `ewfexport -f raw <file>.Ex01`, or "
        "re-export it as E01 from the acquisition tool (FTK Imager: "
        "File > Export Disk Image > E01), then import the result."
    ),
    "vmdk": "This is a VMware VMDK virtual disk. Convert it to raw with "
            "`qemu-img convert -O raw <file>.vmdk disk.raw` and import disk.raw.",
    "vhdx": "This is a Hyper-V VHDX virtual disk. Convert it to raw with "
            "`qemu-img convert -O raw <file>.vhdx disk.raw` (or Hyper-V "
            "Convert-VHD to a fixed VHD) and import the result.",
    "vhd": "This is a dynamic/differencing VHD virtual disk. Convert it to raw "
           "with `qemu-img convert -O raw <file>.vhd disk.raw` and import disk.raw.",
    "qcow2": "This is a QEMU QCOW2 virtual disk. Convert it to raw with "
             "`qemu-img convert -O raw <file>.qcow2 disk.raw` and import disk.raw.",
    "vdi": "This is a VirtualBox VDI virtual disk. Convert it to raw with "
           "`VBoxManage clonemedium <file>.vdi disk.raw --format RAW` and import disk.raw.",
    "aff": "This is an AFF (Advanced Forensic Format) image. Convert it to raw "
           "with `affconvert -r <file>.aff` and import the raw image.",
    "zip": "This is a ZIP archive, not a disk image. Extract the image from it "
           "first and import the extracted .dd/.raw/.img/.E01 file.",
    "gzip": "This is a gzip-compressed file, not a disk image. Decompress it "
            "first (`gzip -dk <file>`) and import the decompressed image.",
    "7z": "This is a 7-Zip archive, not a disk image. Extract the image from it "
          "first and import the extracted file.",
    "not_ewf": (
        "The file has an EWF extension ({suffix}) but does not start with the "
        "EWF signature, so it is not an EnCase/E01 image (renamed, truncated, or "
        "damaged). Check it against the acquisition log; if it is really a raw "
        "image, rename it to .dd/.raw and import it again."
    ),
}


def identify_container(path: Path | str) -> str:
    """'raw' | 'ewf' | a key of the refusal table (``ewf2``, ``vmdk``, ...)."""
    p = Path(path)
    with open(p, "rb") as fh:
        head = fh.read(512)
        tail = b""
        try:
            fh.seek(-512, 2)
            tail = fh.read(512)
        except OSError:
            pass
    if head[:8] in _EWF1_SIGS:
        return "ewf"
    if head[:8] in _EWF2_SIGS:
        return "ewf2"
    if head[:8] == b"vhdxfile":
        return "vhdx"
    if head[:4] == b"KDMV" or head.startswith(b"# Disk DescriptorFile"):
        return "vmdk"
    if head[:8] == b"conectix":           # dynamic/differencing VHD: footer copy at 0
        return "vhd"
    if tail[:8] == b"conectix" and len(tail) >= 64:
        disk_type = struct.unpack_from(">I", tail, 0x3C)[0]
        if disk_type != 2:               # 2 = fixed: raw data + footer, readable as raw
            return "vhd"
    if head[:4] == b"QFI\xfb":
        return "qcow2"
    if head[:4] == b"<<< " and b"VirtualBox" in head[:64]:
        return "vdi"
    if head[:7] == b"AFF10\r\n":
        return "aff"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if p.suffix.lower() in {".e01", ".ex01", ".s01", ".l01", ".lx01"}:
        return "not_ewf"
    return "raw"


# --------------------------------------------------------------------------- #
# EWF segment sets
# --------------------------------------------------------------------------- #

_DESCRIPTOR = 76


@dataclass
class EwfSegment:
    path: Path
    number: int                   # from the segment's own header (1-based)
    last_section: str             # "done" (final segment) or "next" (more follow)
    chunk_count: int              # chunks covered by this segment's table sections
    media_chunks: Optional[int] = None   # from the volume section (first segment only)
    sections: List[Tuple[str, int, int]] = field(default_factory=list)  # (type, offset, size)


def _segment_ext(number: int, letter: str) -> str:
    """EWF1 naming: E01..E99, then EAA..EZZ, FAA... (case follows ``letter``)."""
    if number < 100:
        return f"{letter}{number:02d}"
    idx = number - 100
    first = chr(ord(letter.upper()) + idx // 676)
    ext = f"{first}{chr(ord('A') + (idx // 26) % 26)}{chr(ord('A') + idx % 26)}"
    return ext if letter.isupper() else ext.lower()


def _walk_segment(path: Path) -> EwfSegment:
    """Read one segment's header and section chain (descriptors only)."""
    with open(path, "rb") as fh:
        head = fh.read(13)
        if len(head) < 13 or head[:8] not in _EWF1_SIGS:
            raise EwfSegmentError(f"{path.name} is not an EWF1 segment (bad signature)")
        number = struct.unpack_from("<H", head, 9)[0]
        size = fh.seek(0, 2)
        offset, sections, last = 13, [], ""
        chunks, media_chunks = 0, None
        while True:
            if offset + _DESCRIPTOR > size:
                raise EwfSegmentError(
                    f"{path.name} is truncated: its section chain points past the "
                    f"end of the file (offset {offset:,} of {size:,} bytes). The file "
                    "was not copied completely -- re-copy it from the original media."
                )
            fh.seek(offset)
            d = fh.read(_DESCRIPTOR)
            stype = d[:16].rstrip(b"\x00").decode("ascii", "replace")
            nxt, ssize = struct.unpack_from("<QQ", d, 16)
            sections.append((stype, offset, ssize))
            if stype == "table":
                fh.seek(offset + _DESCRIPTOR)
                chunks += struct.unpack("<I", fh.read(4))[0]
            elif stype in ("volume", "disk") and media_chunks is None:
                fh.seek(offset + _DESCRIPTOR + 4)
                media_chunks = struct.unpack("<I", fh.read(4))[0]
            if stype in ("done", "next"):
                last = stype
                break
            if nxt <= offset:
                raise EwfSegmentError(
                    f"{path.name} is damaged: section '{stype}' at offset {offset:,} "
                    "does not chain forward and there is no 'done'/'next' section."
                )
            offset = nxt
    return EwfSegment(path=path, number=number, last_section=last,
                      chunk_count=chunks, media_chunks=media_chunks, sections=sections)


def ewf_segment_set(first: Path | str) -> List[EwfSegment]:
    """Return the complete, ordered segment set that starts at ``first``.

    Raises :class:`EwfSegmentError` naming the problem (and the file to look
    for) if ``first`` is not segment 1, a segment is missing, or the set does
    not end with a ``done`` section.
    """
    first = Path(first)
    seg1 = _walk_segment(first)
    if seg1.number != 1:
        raise EwfSegmentError(
            f"{first.name} is segment {seg1.number} of an EWF set, not the first. "
            f"Import the first segment ({first.stem}.{_segment_ext(1, first.suffix[1])}) "
            "with all other segments in the same folder."
        )
    letter = first.suffix[1] if len(first.suffix) > 1 else "E"
    by_name = {}
    for p in first.parent.iterdir():
        if p.is_file() and p.stem == first.stem and _EWF_SUFFIX.match(p.suffix):
            by_name[p.suffix[1:].upper()] = p

    segments = [seg1]
    while segments[-1].last_section == "next":
        n = segments[-1].number + 1
        ext = _segment_ext(n, letter)
        p = by_name.get(ext.upper())
        if p is None:
            have = ", ".join(s.path.name for s in segments)
            raise EwfSegmentError(
                f"The EWF image is split into several segment files and segment {n} "
                f"({first.stem}.{ext}) is missing from {first.parent}. Found: {have}. "
                f"Segment {n - 1} ends with a 'next' section, so more data follows. "
                f"Place every segment file ({first.stem}.{_segment_ext(1, letter)}, "
                f"{first.stem}.{_segment_ext(2, letter)}, ...) in the same folder and "
                "import the first one again."
            )
        seg = _walk_segment(p)
        if seg.number != n:
            raise EwfSegmentError(
                f"{p.name} declares itself segment {seg.number}, but segment {n} was "
                "expected -- the files are mis-named or belong to different images."
            )
        segments.append(seg)
    if segments[-1].last_section != "done":
        raise EwfSegmentError(
            f"{segments[-1].path.name} does not end with a 'done' section: the EWF "
            "image is truncated or damaged."
        )
    media_chunks = seg1.media_chunks
    have_chunks = sum(s.chunk_count for s in segments)
    if media_chunks is not None and have_chunks < media_chunks:
        raise EwfSegmentError(
            f"The EWF segment set covers {have_chunks:,} of the {media_chunks:,} "
            "chunks the image declares -- data is missing (a segment was cut short "
            "or replaced). Re-copy all segment files from the original media."
        )
    return segments


def ewf_stored_hashes(segments: List[EwfSegment]) -> Dict[str, str]:
    """The acquisition-time media hashes EWF stores in its hash/digest sections."""
    out: Dict[str, str] = {}
    for seg in segments:
        with open(seg.path, "rb") as fh:
            for stype, offset, _size in seg.sections:
                if stype not in ("hash", "digest"):
                    continue
                fh.seek(offset + _DESCRIPTOR)
                data = fh.read(36)
                md5 = data[:16]
                if any(md5):
                    out["md5"] = md5.hex()
                if stype == "digest" and any(data[16:36]):
                    out["sha1"] = data[16:36].hex()
    return out


def _clamped_ewf_stream(ewf):
    """``dissect.evidence`` EWFStream, clamped at the media end.

    Upstream ``EWFStream._read`` rounds the final request up to whole sectors
    and then asks for a segment index past the last one (``Missing EWF file
    for segment index``) when a read touches the tail of the image. Clamp the
    request to the media size and stop at the last segment.
    """
    from dissect.util.stream import AlignedStream

    class _ClampedEWFStream(AlignedStream):
        def __init__(self, e) -> None:
            self.ewf = e
            self.sector_size = e.volume.sector_size
            super().__init__(e.size)

        def _read(self, offset: int, length: int) -> bytes:
            length = max(0, min(length, self.size - offset))
            if not length:
                return b""
            out = []
            sector = offset // self.sector_size
            count = (length + self.sector_size - 1) // self.sector_size
            idx = bisect_right(self.ewf._segment_offsets, sector)
            while count > 0 and idx <= len(self.ewf._segment_offsets):
                seg = self.ewf.segment(idx)
                take = min(seg.sector_count - (sector - seg.sector_offset), count)
                out.append(seg.read_sectors(sector, take))
                sector += take
                count -= take
                idx += 1
            return b"".join(out)[:length]

    return _ClampedEWFStream(ewf)


@contextmanager
def open_image(path: Path | str) -> Iterator[BinaryIO]:
    """Yield a **read-only** stream of the media inside a disk image."""
    p = Path(path)
    kind = identify_container(p)
    if kind == "raw":
        with open(p, "rb") as fh:
            yield fh
        return
    if kind != "ewf":
        raise UnsupportedImageError(_CONTAINER_HINTS[kind].format(suffix=p.suffix))

    segments = ewf_segment_set(p)
    handles = [open(s.path, "rb") for s in segments]
    try:
        try:
            from dissect.evidence.ewf import EWF

            stream = _clamped_ewf_stream(EWF(handles))
        except ImportError as exc:
            raise DiskImageError(
                "E01 support needs the `dissect.evidence` package, which is not "
                "installed in this environment (`pip install dissect.evidence`)."
            ) from exc
        except Exception as exc:
            raise EwfSegmentError(
                f"The EWF image {p.name} could not be opened ({type(exc).__name__}: "
                f"{exc}). Its structure is damaged; re-copy it from the original media."
            ) from exc
        yield stream
    finally:
        for h in handles:
            h.close()


# --------------------------------------------------------------------------- #
# layout
# --------------------------------------------------------------------------- #


def human_size(n: Optional[int]) -> str:
    if not n:
        return "0 B"
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


@dataclass
class Volume:
    index: int                    # 0-based partition index, or 0 for a bare volume
    offset: int                   # byte offset of the volume within the image
    size: int                     # volume size in bytes (0 if unknown)
    is_partition: bool            # False => the whole image is one filesystem
    fs_type: Optional[str] = None  # FS_NAMES key, or None if unrecognised
    part_type: Optional[str] = None  # partition-table type ("0x07", GPT type GUID, ...)
    part_name: Optional[str] = None

    @property
    def fs_name(self) -> str:
        return FS_NAMES.get(self.fs_type, "unrecognised") if self.fs_type else "unrecognised"

    def label(self) -> str:
        where = (f"partition #{self.index} at offset {self.offset:,}"
                 if self.is_partition else "the whole image (no partition table)")
        kind = f"{self.fs_name} filesystem" if self.fs_type not in ENCRYPTED_FS | {"lvm2", "swap", None} \
            else (self.fs_name if self.fs_type else "no recognisable filesystem")
        return f"{where}: {kind}" + (f", {human_size(self.size)}" if self.size else "")


NtfsVolume = Volume   # pre-existing name, kept for callers and tests


@dataclass
class ImageLayout:
    media_size: int
    scheme: str                   # "none" | "MBR" | "GPT" | "APM" | "BSD" | "unrecognised" | "standalone-mft"
    volumes: List[Volume] = field(default_factory=list)
    sector_size: int = 512
    scheme_error: Optional[str] = None
    container: str = "raw"        # "raw" | "ewf"
    ewf_segments: List[str] = field(default_factory=list)

    def with_fs(self, kinds) -> List[Volume]:
        return [v for v in self.volumes if v.fs_type in kinds]

    @property
    def ntfs(self) -> List[Volume]:
        return self.with_fs(WINDOWS_FS)

    @property
    def ext(self) -> List[Volume]:
        return self.with_fs(EXT_FS)

    def describe(self) -> str:
        cont = ("EWF/E01 image" + (f" ({len(self.ewf_segments)} segments)"
                                   if len(self.ewf_segments) > 1 else "")
                if self.container == "ewf" else "raw image")
        head = f"{cont}, {human_size(self.media_size)} of media"
        if self.scheme == "standalone-mft":
            return f"{head}; the file is a standalone NTFS $MFT, not a disk image"
        if self.scheme == "none":
            v = self.volumes[0]
            return f"{head}; no partition table -- a {v.fs_name} filesystem occupies the whole image"
        if self.scheme == "unrecognised":
            return f"{head}; no partition table and no recognisable filesystem at offset 0"
        parts = "; ".join(v.label() for v in self.volumes) or "no partitions"
        return f"{head}; {self.scheme} partition table, {len(self.volumes)} partition(s): {parts}"

    def to_dict(self) -> dict:
        return {
            "container": self.container, "ewf_segments": self.ewf_segments,
            "media_size": self.media_size, "scheme": self.scheme,
            "sector_size": self.sector_size, "scheme_error": self.scheme_error,
            "volumes": [dict(index=v.index, offset=v.offset, size=v.size,
                             is_partition=v.is_partition, fs_type=v.fs_type,
                             fs_name=v.fs_name, part_type=v.part_type,
                             part_name=v.part_name) for v in self.volumes],
            "summary": self.describe(),
        }


def _media_size(fh: BinaryIO) -> int:
    size = getattr(fh, "size", None)
    if isinstance(size, int) and size > 0:
        return size
    try:
        keep = fh.tell()
        end = fh.seek(0, 2)
        fh.seek(keep)
        return int(end)
    except (OSError, ValueError):
        return 0


def _part_type(part) -> Optional[str]:
    t = getattr(part, "type", None)
    if t is None:
        return None
    return f"0x{t:02x}" if isinstance(t, int) else str(t)


def inspect_image(fh: BinaryIO) -> ImageLayout:
    """Locate every volume in the media and identify its filesystem."""
    size = _media_size(fh)
    if _read_at(fh, 0, 4) == b"FILE":
        return ImageLayout(media_size=size, scheme="standalone-mft")

    # 1. a filesystem directly at offset 0 (a volume image, not a disk image).
    #    Checked first: FAT/NTFS boot sectors also end in 0x55AA like an MBR.
    fs0 = detect_filesystem(fh, 0)
    if fs0 is not None:
        return ImageLayout(media_size=size, scheme="none", volumes=[
            Volume(index=0, offset=0, size=size, is_partition=False, fs_type=fs0)])

    # 2. a partition table. GPT on 4K-native media is only found with 4096-byte
    #    sectors, which dissect.volume reports as an MBR/0xEE mismatch.
    from dissect.volume.disk.disk import Disk

    disk, sector_size, errors = None, 512, []
    for ss in (512, 4096):
        try:
            fh.seek(0)
            disk = Disk(fh, sector_size=ss)
            sector_size = ss
            break
        except Exception as exc:
            errors.append(f"{ss}-byte sectors: {str(exc).splitlines()[0]}")
    if disk is None:
        return ImageLayout(media_size=size, scheme="unrecognised",
                           scheme_error="; ".join(errors))

    scheme = type(disk.scheme).__name__ if disk.scheme is not None else "unknown"
    volumes: List[Volume] = []
    for i, part in enumerate(disk.partitions):
        offset = getattr(part, "offset", None)
        if offset is None:
            continue
        psize = getattr(part, "size", 0) or 0
        fs = detect_filesystem(fh, offset) if 0 <= offset < max(size, 1) else None
        volumes.append(Volume(
            index=i, offset=offset, size=psize, is_partition=True, fs_type=fs,
            part_type=_part_type(part), part_name=getattr(part, "name", None) or None,
        ))
    return ImageLayout(media_size=size, scheme=scheme, volumes=volumes,
                       sector_size=sector_size)


def find_ntfs_volumes(fh: BinaryIO) -> List[Volume]:
    """Return every NTFS volume in the image, first-found first."""
    layout = inspect_image(fh)
    if layout.ntfs:
        return layout.ntfs
    raise NoNtfsVolumeError(f"no NTFS volume found: {layout.describe()}")
