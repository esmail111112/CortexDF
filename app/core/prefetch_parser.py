"""Compact Windows Prefetch (SCCA) parser.

Handles every version seen in the wild: 17 (Windows XP / Server 2003),
23 (Vista / 7), 26 (8.1), 30/31 (Win10 1607+ / Win11). Win10+ ``.pf`` files are
MAM/LZXPRESS-Huffman compressed; on Windows we decompress via
``ntdll.RtlDecompressBufferEx``.

File-information offsets follow the libscca format documentation and the
``windowsprefetch`` reference parser: v17 keeps the last-run time directly after
the nine offset/count fields (0x78) with the run count at 0x90; v23 inserts
8 unknown bytes first (0x80 / 0x98); v26+ holds eight run times (0x80..0xC0)
with the run count at 0xD0. v17 was verified against 104 real XP prefetch files
from the NPS "nps-2008-jean" image.

Deliberately shallow per the project brief: executable name, run count,
last-run times (up to 8), volume info, and referenced file paths. No metrics
array, no trace chains.

``windowsprefetch`` was evaluated but has no uncompressed-v30 path and rough
field handling -- this ~180-line module is easier to test and reason about.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from app.core.timeutil import canonical_utc

__all__ = ["PrefetchParser", "PrefetchParseError", "ParsedPrefetch"]

_SIG_SCCA = 0x41434353  # "SCCA"
_MAM_MAGIC = b"MAM\x04"


class PrefetchParseError(Exception):
    pass


@dataclass
class ParsedPrefetch:
    source_file: str
    version: int
    executable_name: str
    prefetch_hash: Optional[str] = None
    run_count: Optional[int] = None
    last_run_times: List[str] = field(default_factory=list)   # ISO-8601 UTC, newest first
    volumes: List[dict] = field(default_factory=list)
    referenced_files: List[str] = field(default_factory=list)

    @property
    def last_run_time(self) -> Optional[str]:
        return self.last_run_times[0] if self.last_run_times else None


# version -> (file_info_offset, file_info_size, last_run_slot_offset, n_time_slots, run_count_offset)
_LAYOUT = {
    17: (84, 68, 84 + 36, 1, 84 + 36 + 8 + 16),
    23: (84, 156, 84 + 36 + 8, 1, 84 + 36 + 8 + 8 + 16),
    26: (84, 224, 84 + 44, 8, 84 + 44 + 64 + 16),
    30: (84, 224, 84 + 44, 8, 84 + 44 + 64 + 16),
    31: (84, 224, 84 + 44, 8, 84 + 44 + 64 + 16),
}


class PrefetchParser:
    def parse_file(self, path: Path | str, *, evidence_id: int = 0, run_id: int = 0) -> ParsedPrefetch:
        raw = Path(path).read_bytes()
        return self.parse_bytes(raw, source_file=Path(path).name)

    def parse_bytes(self, raw: bytes, *, source_file: str = "") -> ParsedPrefetch:
        if raw[:4] == _MAM_MAGIC:
            raw = self._decompress(raw)
        if len(raw) < 84:
            raise PrefetchParseError("file too small to be a prefetch file")

        version, signature = struct.unpack_from("<II", raw, 0)
        if signature != _SIG_SCCA:
            raise PrefetchParseError(f"bad SCCA signature 0x{signature:08x}")
        if version not in _LAYOUT:
            raise PrefetchParseError(f"unsupported prefetch version {version}")

        fi_off, _fi_size, lastrun_off, n_slots, runcount_off = _LAYOUT[version]

        exe = raw[16:76].decode("utf-16-le", "replace").split("\x00", 1)[0]
        pf_hash = f"{struct.unpack_from('<I', raw, 76)[0]:08X}"

        (metrics_off, metrics_count,
         _trace_off, _trace_count,
         fn_off, fn_size,
         vol_off, vol_count, _vol_size) = struct.unpack_from("<IIIIIIIII", raw, fi_off)

        run_count = None
        if runcount_off + 4 <= len(raw):
            run_count = struct.unpack_from("<I", raw, runcount_off)[0]

        times: List[str] = []
        for i in range(n_slots):
            pos = lastrun_off + i * 8
            if pos + 8 > len(raw):
                break
            ft = struct.unpack_from("<Q", raw, pos)[0]
            iso = canonical_utc(ft)
            if iso:
                times.append(iso)
        times.sort(reverse=True)

        referenced = self._filename_strings(raw, fn_off, fn_size)
        volumes = self._volumes(raw, vol_off, vol_count, version)

        return ParsedPrefetch(
            source_file=source_file,
            version=version,
            executable_name=exe,
            prefetch_hash=pf_hash,
            run_count=run_count,
            last_run_times=times,
            volumes=volumes,
            referenced_files=referenced,
        )

    # -- helpers -----------------------------------------
    @staticmethod
    def _filename_strings(raw: bytes, off: int, size: int) -> List[str]:
        if not off or not size or off + size > len(raw):
            return []
        block = raw[off:off + size].decode("utf-16-le", "replace")
        return [s for s in block.split("\x00") if s]

    @staticmethod
    def _volumes(raw: bytes, off: int, count: int, version: int) -> List[dict]:
        if not off or not count or off >= len(raw):
            return []
        entry_size = 40 if version == 17 else (104 if version == 23 else 96)
        out = []
        for i in range(min(count, 16)):
            base = off + i * entry_size
            if base + 20 > len(raw):
                break
            dev_path_off, dev_path_len, created, serial = struct.unpack_from("<IIQI", raw, base)
            device = ""
            if 0 < dev_path_len < 512:
                dp = base + dev_path_off
                if dp + dev_path_len * 2 <= len(raw):
                    device = raw[dp:dp + dev_path_len * 2].decode("utf-16-le", "replace")
            out.append({
                "device": device,
                "serial": f"{serial:08X}",
                "created": canonical_utc(created),
            })
        return out

    @staticmethod
    def _decompress(raw: bytes) -> bytes:
        try:
            import ctypes
        except Exception as exc:  # pragma: no cover
            raise PrefetchParseError(f"cannot import ctypes: {exc}") from exc

        if len(raw) < 8:
            raise PrefetchParseError("truncated MAM header")
        _sig, decompressed_size = struct.unpack_from("<II", raw, 0)
        compressed = raw[8:]

        # The decompressed size is an attacker-controlled 32-bit field: a corrupt
        # or hostile MAM header can claim ~4 GiB and make us allocate that buffer.
        # Real prefetch files are well under a megabyte; cap generously at 64 MiB.
        MAX_DECOMPRESSED = 64 * 1024 * 1024
        if not 0 < decompressed_size <= MAX_DECOMPRESSED:
            raise PrefetchParseError(
                f"implausible MAM decompressed size ({decompressed_size} bytes)"
            )

        try:
            RtlDecompressBufferEx = ctypes.windll.ntdll.RtlDecompressBufferEx
            RtlGetCompressionWorkSpaceSize = ctypes.windll.ntdll.RtlGetCompressionWorkSpaceSize
        except (AttributeError, OSError) as exc:
            raise PrefetchParseError(
                "MAM-compressed prefetch needs Windows ntdll to decompress"
            ) from exc

        COMPRESSION_FORMAT_XPRESS_HUFF = 0x0004
        ws_size = ctypes.c_ulong(0)
        frag_size = ctypes.c_ulong(0)
        RtlGetCompressionWorkSpaceSize(
            ctypes.c_ushort(COMPRESSION_FORMAT_XPRESS_HUFF),
            ctypes.byref(ws_size), ctypes.byref(frag_size),
        )
        workspace = ctypes.create_string_buffer(ws_size.value)
        out = ctypes.create_string_buffer(decompressed_size)
        final = ctypes.c_ulong(0)
        status = RtlDecompressBufferEx(
            ctypes.c_ushort(COMPRESSION_FORMAT_XPRESS_HUFF),
            out, ctypes.c_ulong(decompressed_size),
            compressed, ctypes.c_ulong(len(compressed)),
            ctypes.byref(final), workspace,
        )
        if status != 0:
            raise PrefetchParseError(f"RtlDecompressBufferEx failed: 0x{status & 0xffffffff:08x}")
        return out.raw[:final.value]
