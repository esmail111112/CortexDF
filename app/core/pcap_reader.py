"""Packet-capture file framing -- classic pcap and pcapng, optionally gzip'd.

The only module that knows the capture *file* formats. It yields one
:class:`Frame` per recorded packet (timestamp, link type, captured bytes,
original length) and knows nothing about what is inside a frame; protocol
decoding is ``app/core/net_decode.py``'s job.

Why this is in-tree rather than ``dpkt.pcapng.Reader``: Step 0 found that
dpkt 1.9.8's pcapng reader takes the link type and timestamp resolution of the
**first** Interface Description Block only and applies them to every packet.
A pcapng with several interfaces of different link types (Wireshark's own
``pcapng-example.pcapng``: Ethernet + Linux cooked) is then silently mis-decoded
-- 453 of its 631 packets came out wrong. This reader keeps a per-interface
table (link type, ``if_tsresol``, ``if_tsoffset``), resets it at every Section
Header Block, and was cross-checked frame-for-frame (count, bytes, timestamps to
1 us, link type) against scapy's independent reader on 18 real captures.

Forensic behaviour:
  * read-only, streamed in bounded chunks -- memory does not scale with file
    size; progress is reported from the byte position of the underlying file;
  * a capture that ends mid-record (a killed ``tcpdump``) is NOT an error: the
    complete frames are yielded and ``info.truncated_tail`` records it;
  * a block that is structurally impossible (length not a multiple of 4,
    absurdly large, unknown interface) stops the read at that point with the
    reason in ``info.stopped_early`` -- never a silent skip of arbitrary data;
  * frames whose captured length is below their original length (a small
    snaplen) are counted in ``info.snaplen_truncated_frames`` so later stages
    never claim a payload was complete when it was cut.
"""

from __future__ import annotations

import gzip
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Dict, Iterator, List, Optional

__all__ = [
    "CaptureFormatError",
    "Frame",
    "CaptureInfo",
    "CaptureReader",
    "sniff_capture_format",
    "is_capture_file",
    "LINKTYPE_NAMES",
]

# the link-layer types net_decode understands (names for the capture summary)
LINKTYPE_NAMES = {
    0: "NULL (BSD loopback)", 1: "Ethernet", 12: "Raw IP", 14: "Raw IP",
    101: "Raw IP", 108: "OpenBSD loopback", 113: "Linux cooked (SLL)",
    228: "Raw IPv4", 229: "Raw IPv6", 276: "Linux cooked v2 (SLL2)",
    105: "IEEE 802.11", 127: "802.11 + radiotap",
}

# pcap magic -> (struct byte order, fraction-of-second divisor, record header size)
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 10**6, 16),
    b"\xa1\xb2\xc3\xd4": (">", 10**6, 16),
    b"\x4d\x3c\xb2\xa1": ("<", 10**9, 16),   # nanosecond pcap
    b"\xa1\xb2\x3c\x4d": (">", 10**9, 16),
    b"\x34\xcd\xb2\xa1": ("<", 10**6, 24),   # Kuznetsov "modified" pcap
    b"\xa1\xb2\xcd\x34": (">", 10**6, 24),
}
_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_BOM = 0x1A2B3C4D
_GZIP_MAGIC = b"\x1f\x8b"

# A block / record larger than this is corruption, not data (the largest real
# link-layer frame is jumbo-sized; pcapng blocks carry one frame each).
_MAX_BLOCK_BYTES = 64 * 1024 * 1024
_READ_BUFFER = 1024 * 1024


class CaptureFormatError(Exception):
    """The file is not a readable pcap / pcapng capture."""


@dataclass(slots=True)
class Frame:
    index: int                 # 1-based frame number within this file
    ts_ns: Optional[int]       # UTC nanoseconds since the epoch; None if unrecorded
    linktype: int
    data: bytes
    orig_len: int              # length on the wire (>= len(data))
    interface_id: int = 0

    @property
    def snaplen_truncated(self) -> bool:
        return len(self.data) < self.orig_len


@dataclass
class CaptureInfo:
    file_format: str = ""                 # "pcap" | "pcapng"
    gzip_compressed: bool = False
    nanosecond_resolution: bool = False
    byte_order: str = ""                  # "little" | "big"
    sections: int = 0
    interfaces: List[dict] = field(default_factory=list)
    linktypes: Dict[int, int] = field(default_factory=dict)   # linktype -> frames
    frames: int = 0
    frames_without_timestamp: int = 0
    snaplen_truncated_frames: int = 0
    captured_bytes: int = 0
    first_ts_ns: Optional[int] = None
    last_ts_ns: Optional[int] = None
    out_of_order_timestamps: int = 0      # a frame earlier than its predecessor
    truncated_tail: bool = False          # the file ended mid-record
    stopped_early: Optional[str] = None   # structural corruption -> reason


def sniff_capture_format(path) -> Optional[str]:
    """``"pcap"`` / ``"pcapng"`` / ``"gzip"`` from the first bytes, else None."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return None
    if head[:2] == _GZIP_MAGIC:
        return "gzip"
    if head in _PCAP_MAGICS:
        return "pcap"
    if len(head) == 4 and struct.unpack("<I", head)[0] == _PCAPNG_SHB:
        return "pcapng"
    return None


def is_capture_file(path) -> bool:
    """True for a pcap / pcapng file, or a gzip whose content is one."""
    kind = sniff_capture_format(path)
    if kind in ("pcap", "pcapng"):
        return True
    if kind == "gzip":
        try:
            with gzip.open(path, "rb") as gz:
                head = gz.read(4)
        except (OSError, EOFError):
            return False
        return head in _PCAP_MAGICS or (
            len(head) == 4 and struct.unpack("<I", head)[0] == _PCAPNG_SHB)
    return False


class CaptureReader:
    """Stream the frames of one capture file. Use as a context manager."""

    def __init__(self, path) -> None:
        self.path = Path(path)
        self.info = CaptureInfo()
        self.size_bytes = self.path.stat().st_size
        self._raw: Optional[BinaryIO] = None
        self._fh: Optional[BinaryIO] = None
        self._last_ts: Optional[int] = None

    # -- lifecycle --------------------------------------------------
    def __enter__(self) -> "CaptureReader":
        self.open()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def open(self) -> None:
        self._raw = open(self.path, "rb", buffering=_READ_BUFFER)
        head = self._raw.read(2)
        self._raw.seek(0)
        if head == _GZIP_MAGIC:
            self.info.gzip_compressed = True
            self._fh = gzip.GzipFile(fileobj=self._raw, mode="rb")
        else:
            self._fh = self._raw

    def close(self) -> None:
        for f in (self._fh, self._raw):
            try:
                if f is not None:
                    f.close()
            except OSError:
                pass
        self._fh = self._raw = None

    @property
    def bytes_read(self) -> int:
        """Position in the file on disk (compressed bytes for a .gz)."""
        try:
            return self._raw.tell() if self._raw is not None else 0
        except (OSError, ValueError):
            return 0

    # -- iteration --------------------------------------------------
    def frames(self) -> Iterator[Frame]:
        if self._fh is None:
            self.open()
        try:
            head = self._fh.read(4)
        except (OSError, EOFError) as exc:
            raise CaptureFormatError(f"unreadable capture: {exc}") from exc
        if head in _PCAP_MAGICS:
            yield from self._pcap(head)
        elif len(head) == 4 and struct.unpack("<I", head)[0] == _PCAPNG_SHB:
            yield from self._pcapng(head)
        else:
            raise CaptureFormatError(
                "not a pcap or pcapng capture (unrecognised file signature "
                f"{head.hex() or 'empty file'})")

    def _read(self, n: int) -> bytes:
        try:
            return self._fh.read(n)
        except EOFError:        # gzip stream cut short
            self.info.truncated_tail = True
            return b""

    def _account(self, frame: Frame) -> Frame:
        info = self.info
        info.frames += 1
        info.captured_bytes += len(frame.data)
        info.linktypes[frame.linktype] = info.linktypes.get(frame.linktype, 0) + 1
        if frame.snaplen_truncated:
            info.snaplen_truncated_frames += 1
        ts = frame.ts_ns
        if ts is None:
            info.frames_without_timestamp += 1
        else:
            if info.first_ts_ns is None or ts < info.first_ts_ns:
                info.first_ts_ns = ts
            if info.last_ts_ns is None or ts > info.last_ts_ns:
                info.last_ts_ns = ts
            if self._last_ts is not None and ts < self._last_ts:
                info.out_of_order_timestamps += 1
            self._last_ts = ts
        return frame

    # -- classic pcap -----------------------------------------------
    def _pcap(self, magic: bytes) -> Iterator[Frame]:
        order, divisor, rec_len = _PCAP_MAGICS[magic]
        rest = self._read(20)
        if len(rest) < 20:
            raise CaptureFormatError("pcap global header is truncated")
        info = self.info
        info.file_format = "pcap"
        info.sections = 1
        info.byte_order = "little" if order == "<" else "big"
        info.nanosecond_resolution = divisor == 10**9
        _vmaj, _vmin, _zone, _sigfigs, snaplen, network = struct.unpack(
            order + "HHiIII", rest)
        linktype = network & 0x03FFFFFF         # upper bits carry FCS flags
        info.interfaces = [{"interface_id": 0, "linktype": linktype,
                            "snaplen": snaplen, "tsresol": divisor}]
        scale = 10**9 // divisor
        index = 0
        while True:
            hdr = self._read(rec_len)
            if not hdr:
                return
            if len(hdr) < rec_len:
                info.truncated_tail = True
                return
            sec, frac, caplen, origlen = struct.unpack(order + "IIII", hdr[:16])
            if caplen > _MAX_BLOCK_BYTES:
                info.stopped_early = (
                    f"record {index + 1} claims {caplen:,} captured bytes -- "
                    "file is corrupt beyond this point")
                return
            data = self._read(caplen)
            if len(data) < caplen:
                info.truncated_tail = True
                return
            index += 1
            yield self._account(Frame(
                index=index, ts_ns=sec * 10**9 + frac * scale, linktype=linktype,
                data=data, orig_len=max(origlen, caplen)))

    # -- pcapng -----------------------------------------------------
    def _pcapng(self, first4: bytes) -> Iterator[Frame]:
        info = self.info
        info.file_format = "pcapng"
        order = "<"
        ifaces: List[tuple] = []   # (linktype, tsresol, tsoffset_s, snaplen)
        pending = first4
        index = 0
        while True:
            head = pending + self._read(8 - len(pending))
            pending = b""
            if not head:
                return
            if len(head) < 8:
                info.truncated_tail = True
                return
            btype_le = struct.unpack("<I", head[:4])[0]
            if btype_le == _PCAPNG_SHB:
                # the byte-order magic decides how everything in the section
                # (including this block's own length) is read
                bom = self._read(4)
                if len(bom) < 4:
                    info.truncated_tail = True
                    return
                if struct.unpack("<I", bom)[0] == _PCAPNG_BOM:
                    order = "<"
                elif struct.unpack(">I", bom)[0] == _PCAPNG_BOM:
                    order = ">"
                else:
                    raise CaptureFormatError("pcapng section header has no valid byte-order magic")
                blen = struct.unpack(order + "I", head[4:8])[0]
                if blen < 28 or blen % 4 or blen > _MAX_BLOCK_BYTES:
                    info.stopped_early = f"section header block with invalid length {blen}"
                    return
                body = self._read(blen - 12)
                if len(body) < blen - 12:
                    info.truncated_tail = True
                    return
                info.sections += 1
                info.byte_order = "little" if order == "<" else "big"
                ifaces = []
                continue

            btype, blen = struct.unpack(order + "II", head)
            if blen < 12 or blen % 4 or blen > _MAX_BLOCK_BYTES:
                info.stopped_early = (
                    f"block type 0x{btype:08x} after frame {index} has invalid "
                    f"length {blen} -- file is corrupt beyond this point")
                return
            body = self._read(blen - 8)
            if len(body) < blen - 8:
                info.truncated_tail = True
                return
            body = body[:-4]                     # trailing block-total-length copy

            if btype == 1:                       # Interface Description Block
                if len(body) < 8:
                    info.stopped_early = "interface description block too short"
                    return
                linktype, _res, snaplen = struct.unpack(order + "HHI", body[:8])
                tsresol, tsoffset, name = 10**6, 0, None
                for code, val in _options(body[8:], order):
                    if code == 9 and val:
                        v = val[0]
                        tsresol = (2 ** (v & 0x7F)) if v & 0x80 else 10 ** (v & 0x7F)
                    elif code == 14 and len(val) == 8:
                        tsoffset = struct.unpack(order + "q", val)[0]
                    elif code == 2:
                        name = val.decode("utf-8", "replace")
                if tsresol > 10**6:
                    info.nanosecond_resolution = True
                ifaces.append((linktype, tsresol, tsoffset, snaplen))
                info.interfaces.append({
                    "interface_id": len(ifaces) - 1, "section": info.sections,
                    "linktype": linktype, "snaplen": snaplen,
                    "tsresol": tsresol, "name": name,
                })
            elif btype in (6, 2):                 # Enhanced / obsolete Packet Block
                if btype == 6:
                    if len(body) < 20:
                        continue
                    iface, hi, lo, caplen, origlen = struct.unpack(order + "IIIII", body[:20])
                    data_off = 20
                else:
                    if len(body) < 20:
                        continue
                    iface, _drops, hi, lo, caplen, origlen = struct.unpack(
                        order + "HHIIII", body[:20])
                    data_off = 20
                if iface >= len(ifaces):
                    info.stopped_early = (
                        f"packet block references interface {iface}, but only "
                        f"{len(ifaces)} were described -- file is corrupt")
                    return
                linktype, tsresol, tsoffset, _snap = ifaces[iface]
                data = body[data_off:data_off + caplen]
                ticks = (hi << 32) | lo
                ts_ns = tsoffset * 10**9 + (ticks * 10**9) // tsresol
                index += 1
                yield self._account(Frame(
                    index=index, ts_ns=ts_ns, linktype=linktype, data=data,
                    orig_len=max(origlen, len(data)), interface_id=iface))
            elif btype == 3:                      # Simple Packet Block (no timestamp)
                if not ifaces or len(body) < 4:
                    continue
                origlen = struct.unpack(order + "I", body[:4])[0]
                linktype, _r, _o, snaplen = ifaces[0]
                cap = min(origlen, len(body) - 4, snaplen or origlen)
                index += 1
                yield self._account(Frame(
                    index=index, ts_ns=None, linktype=linktype,
                    data=body[4:4 + cap], orig_len=origlen))
            # every other block (NRB, ISB, DSB, custom) carries no packet


def _options(buf: bytes, order: str):
    """(code, value) pairs of a pcapng options list, stopping at opt_endofopt."""
    i = 0
    while i + 4 <= len(buf):
        code, olen = struct.unpack(order + "HH", buf[i:i + 4])
        if code == 0:
            return
        yield code, buf[i + 4:i + 4 + olen]
        i += 4 + ((olen + 3) & ~3)
