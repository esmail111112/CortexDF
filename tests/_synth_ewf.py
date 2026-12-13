"""Build format-valid EWF1 (.E01) images for tests -- no libewf, no native code.

Same discipline as ``tests/_synth_disk.py`` (hand-built ``$MFT``, real ``regf``
hives via ``offreg.dll``): this environment has no real E01 and no ``ewfacquire``
to make one, so the fixture is synthesised to the format ``dissect.evidence``
actually parses. The structures mirror ``dissect.evidence.ewf.c_ewf`` exactly.

Layout produced per segment::

    EWFHeader (13 bytes)
    [descriptor: header ] zlib-compressed metadata blob
    [descriptor: disk   ] EWFVolumeSection (1052 bytes)   -- first segment only
    [descriptor: sectors] chunk0 || crc32 || chunk1 || crc32 || ...
    [descriptor: table  ] EWFTableSection + absolute chunk offsets
    [descriptor: hash   ] MD5 of the whole media               -- last segment only
    [descriptor: next   ] (segments before the last) / done (the last)

Chunks are stored uncompressed with the trailing 4-byte checksum EWF1 uses, and
table entries are absolute file offsets (``base_offset = 0``), which is one of
the two layouts the reader supports.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
DESCRIPTOR_SIZE = 76
VOLUME_SIZE = 1052

DEFAULT_SECTOR_SIZE = 512
DEFAULT_SECTORS_PER_CHUNK = 64          # 32 KiB chunks, as EnCase writes


def _descriptor(section_type: bytes, next_offset: int, size: int) -> bytes:
    """76-byte EWFSectionDescriptor: type[16], next u64, size u64, pad[40], crc."""
    body = (
        section_type.ljust(16, b"\x00")
        + struct.pack("<QQ", next_offset, size)
        + b"\x00" * 40
    )
    return body + struct.pack("<I", zlib.adler32(body) & 0xFFFFFFFF)


def _volume_section(chunk_count: int, sectors_per_chunk: int,
                    sector_size: int, total_sectors: int) -> bytes:
    """1052-byte EWFVolumeSection (the 'disk' flavour)."""
    body = struct.pack(
        "<B3sIIIQIII B3sIII B3sII16s",
        0x01,                    # media_type = Fixed
        b"\x00" * 3,             # reserved_1
        chunk_count,
        sectors_per_chunk,
        sector_size,
        total_sectors,
        0, 0, 0,                 # cylinders / heads / sectors
        0x01,                    # media_flags = Image
        b"\x00" * 3,             # unknown_1
        0,                       # palm_start_sector
        0,                       # unknown_2
        0,                       # smart_start_sector
        0x00,                    # compression_level = None
        b"\x00" * 3,             # unknown_3
        0,                       # error_granularity
        0,                       # unknown_4
        b"\x00" * 16,            # uuid
    )
    body += b"\x00" * 963        # pad
    body += b"\x00" * 5          # signature
    body += struct.pack("<I", zlib.adler32(body) & 0xFFFFFFFF)
    assert len(body) == VOLUME_SIZE, len(body)
    return body


def _table_section(entries: list[int]) -> bytes:
    """EWFTableSection: num_entries, _, base_offset, _, crc, entries[]."""
    head = struct.pack("<IIQI", len(entries), 0, 0, 0)
    head += struct.pack("<I", zlib.adler32(head) & 0xFFFFFFFF)
    return head + b"".join(struct.pack("<I", e) for e in entries)


def _header_section() -> bytes:
    """The 'header' section -- zlib-compressed metadata. Content is not parsed
    by the reader beyond decompressing it, but it must be present and valid."""
    text = (
        "1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\n"
        "CortexDF-test\tsynthetic\ttester\t\t\t20240101\t0\t0\t0\n\n"
    )
    return zlib.compress(text.encode("ascii"))


def build_ewf_segments(
    data: bytes,
    *,
    segments: int = 1,
    sector_size: int = DEFAULT_SECTOR_SIZE,
    sectors_per_chunk: int = DEFAULT_SECTORS_PER_CHUNK,
    media_md5: bool = True,
) -> list[bytes]:
    """Serialise ``data`` as ``segments`` EWF1 segment files."""
    if segments < 1:
        raise ValueError("segments must be >= 1")
    chunk_size = sector_size * sectors_per_chunk
    chunks = [data[i:i + chunk_size] for i in range(0, len(data), chunk_size)] or [b""]
    total_sectors = (len(data) + sector_size - 1) // sector_size

    # split chunks across segments, keeping every segment non-empty
    per = max(1, (len(chunks) + segments - 1) // segments)
    groups = [chunks[i:i + per] for i in range(0, len(chunks), per)] or [[b""]]

    out: list[bytes] = []
    for seg_no, group in enumerate(groups, start=1):
        buf = bytearray()
        buf += SIGNATURE + struct.pack("<BHH", 1, seg_no, 0)

        def add(section_type: bytes, payload: bytes, *, last: bool = False) -> None:
            start = len(buf)
            size = DESCRIPTOR_SIZE + len(payload)
            nxt = start if last else start + size
            buf.extend(_descriptor(section_type, nxt, size))
            buf.extend(payload)

        add(b"header", _header_section())
        if seg_no == 1:
            add(b"disk", _volume_section(
                len(chunks), sectors_per_chunk, sector_size, total_sectors))

        # sectors: descriptor, then chunk||crc for each chunk. Entries are the
        # absolute offsets of the chunk payloads (base_offset stays 0).
        sectors_start = len(buf)
        payload = bytearray()
        entries: list[int] = []
        for chunk in group:
            entries.append(sectors_start + DESCRIPTOR_SIZE + len(payload))
            payload += chunk + struct.pack("<I", zlib.adler32(chunk) & 0xFFFFFFFF)
        add(b"sectors", bytes(payload))

        # The table descriptor must start immediately after the last chunk's
        # checksum -- that is how the reader derives the last chunk's size.
        add(b"table", _table_section(entries))
        final = seg_no == len(groups)
        if final and media_md5:
            # 'hash' section: MD5 of the whole media, as acquisition tools store it
            body = hashlib.md5(data).digest() + b"\x00" * 16
            add(b"hash", body + struct.pack("<I", zlib.adler32(body) & 0xFFFFFFFF))
        # a real split set ends every segment but the last with a 'next' section
        add(b"done" if final else b"next", b"", last=True)
        out.append(bytes(buf))
    return out


def write_ewf(
    directory: Path | str,
    stem: str,
    data: bytes,
    *,
    segments: int = 1,
    **kwargs,
) -> Path:
    """Write ``data`` as ``<stem>.E01`` (plus ``.E02`` ...). Returns the .E01."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    blobs = build_ewf_segments(data, segments=segments, **kwargs)
    first: Path | None = None
    for i, blob in enumerate(blobs, start=1):
        # EWF1 segment naming: E01..E99, then EAA..
        ext = f"E{i:02d}" if i < 100 else "EAA"
        path = directory / f"{stem}.{ext}"
        path.write_bytes(blob)
        if first is None:
            first = path
    return first
