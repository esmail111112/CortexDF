"""Parse an NTFS ``$MFT`` into :class:`DiskMftEntry` rows using ``dissect.ntfs``.

Two entry points:
  * :meth:`MftParser.parse_mft_stream` -- a standalone ``$MFT`` (concatenated
    1024-byte FILE records: what the fixtures are, and what an examiner might
    carve out). Records are walked directly; paths are reconstructed from the
    parent-reference chain within the set.
  * :meth:`MftParser.parse_volume` -- an open NTFS volume (from a disk image);
    uses ``dissect.ntfs.NTFS`` so ``full_path()`` resolves against the live MFT,
    and also returns the raw ``$MFT`` bytes for the analyzer to save.

Deleted entries (record ``IN_USE`` flag clear) are kept -- they are the point
of MFT analysis.
"""

from __future__ import annotations

from typing import BinaryIO, Dict, List, Optional, Tuple

from app.core.models import DiskMftEntry
from app.core.timeutil import canonical_utc

__all__ = ["MftParser", "MftParseError", "FILE_RECORD_SIZE"]

FILE_RECORD_SIZE = 1024
_IN_USE = 0x0001
_SYSTEM_PARENT = 5  # NTFS root directory record number


class MftParseError(Exception):
    pass


class MftParser:
    def __init__(self, *, max_entries: Optional[int] = None) -> None:
        self.max_entries = max_entries  # safety valve for corrupt MFT; None = unlimited

    # -- standalone $MFT ---------------------------------------
    def parse_mft_stream(
        self, fh: BinaryIO, *, evidence_id: int, run_id: int, partition_index: int = 0
    ) -> List[DiskMftEntry]:
        from dissect.ntfs.mft import MftRecord

        data = fh.read()
        if len(data) < FILE_RECORD_SIZE or data[:4] != b"FILE":
            raise MftParseError("input does not start with an NTFS FILE record")

        raw_entries: List[Tuple[object, DiskMftEntry]] = []
        for offset in range(0, len(data) - FILE_RECORD_SIZE + 1, FILE_RECORD_SIZE):
            chunk = data[offset:offset + FILE_RECORD_SIZE]
            if chunk[:4] != b"FILE":
                continue
            try:
                record = MftRecord.from_bytes(chunk)
            except Exception:
                # corrupt record (bad fixup, bad attribute) -- skip just this one
                continue
            entry = self._entry_from_record(
                record, evidence_id, run_id, partition_index,
                default_number=offset // FILE_RECORD_SIZE,
            )
            if entry is not None:
                raw_entries.append((record, entry))
            if self.max_entries is not None and len(raw_entries) >= self.max_entries:
                break

        entries = [e for _, e in raw_entries]
        self._reconstruct_paths(entries)
        return entries

    # -- NTFS volume from a disk image ------------------------
    def parse_volume(
        self, ntfs, *, evidence_id: int, run_id: int, partition_index: int = 0
    ) -> Tuple[List[DiskMftEntry], bytes]:
        """``ntfs`` is a already-open ``dissect.ntfs.NTFS`` instance."""
        from dissect.ntfs.exceptions import Error as NtfsError

        try:
            mft = ntfs.mft
        except Exception as exc:
            raise MftParseError(f"could not access NTFS $MFT: {exc}") from exc

        raw = b""
        try:
            raw = mft.get(0).open().read()
        except Exception:
            raw = b""

        entries: List[DiskMftEntry] = []
        for record in mft.segments():
            try:
                entry = self._entry_from_record(
                    record, evidence_id, run_id, partition_index,
                    default_number=getattr(record, "segment", None),
                )
            except NtfsError:
                continue
            if entry is None:
                continue
            try:
                fp = record.full_path()
                if fp:
                    entry.full_path = fp
            except Exception:
                pass
            entries.append(entry)
            if self.max_entries is not None and len(entries) >= self.max_entries:
                break

        if any(e.full_path is None for e in entries):
            self._reconstruct_paths(entries)
        return entries, raw

    # -- internal --------------------------------------------
    def _entry_from_record(
        self, record, evidence_id, run_id, partition_index, *, default_number
    ) -> Optional[DiskMftEntry]:
        try:
            in_use = bool(record.header.Flags & _IN_USE)
        except Exception:
            return None

        entry_number = getattr(record, "segment", None)
        if entry_number is None:
            entry_number = getattr(record.header, "MftRecordNumber", None) or default_number

        try:
            name = record.filename
        except Exception:
            name = None
        try:
            is_dir = record.is_dir()
        except Exception:
            is_dir = None
        try:
            size = record.size()
        except Exception:
            size = None

        si_m = si_a = si_c = si_e = None
        parent = None
        try:
            from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE as T

            si_list = record.attributes[T.STANDARD_INFORMATION]
            if si_list:
                si = si_list[0]
                si_m = canonical_utc(si.last_modification_time)
                si_a = canonical_utc(si.last_access_time)
                si_c = canonical_utc(si.creation_time)
                si_e = canonical_utc(si.last_change_time)

            fn_list = record.attributes[T.FILE_NAME]
            if fn_list:
                fn = fn_list[0]
                fn_attr = getattr(fn, "attr", None)
                pd = getattr(fn_attr, "ParentDirectory", None)
                if pd is not None:
                    parent = getattr(pd, "SegmentNumberLowPart", None)
                if name is None:
                    name = getattr(fn, "file_name", None)
                # $FILE_NAME carries FileSize too; use it when $DATA gave nothing
                # useful (non-resident metadata missing, or resident + truncated).
                fn_size = getattr(fn_attr, "FileSize", None)
                if (not size) and fn_size:
                    size = fn_size
        except Exception:
            pass

        return DiskMftEntry(
            evidence_id=evidence_id,
            run_id=run_id,
            entry_number=entry_number,
            sequence_number=getattr(record.header, "SequenceNumber", None),
            file_name=name,
            full_path=None,
            is_directory=is_dir,
            is_deleted=(not in_use),
            size_bytes=size,
            si_modified=si_m,
            si_accessed=si_a,
            si_created=si_c,
            si_entry_changed=si_e,
            parent_entry=parent,
            partition_index=partition_index,
        )

    @staticmethod
    def _reconstruct_paths(entries: List[DiskMftEntry]) -> None:
        by_number: Dict[int, DiskMftEntry] = {
            e.entry_number: e for e in entries if e.entry_number is not None
        }

        def resolve(entry: DiskMftEntry, seen: set) -> str:
            name = entry.file_name or f"<entry-{entry.entry_number}>"
            if entry.entry_number == _SYSTEM_PARENT or entry.entry_number in seen:
                return "" if entry.entry_number == _SYSTEM_PARENT else name
            seen.add(entry.entry_number)
            parent = by_number.get(entry.parent_entry) if entry.parent_entry is not None else None
            if parent is None or parent is entry:
                return name
            prefix = resolve(parent, seen)
            return f"{prefix}\\{name}" if prefix else name

        for entry in entries:
            if entry.full_path:
                continue
            path = resolve(entry, set())
            entry.full_path = "\\" + path if path and not path.startswith("\\") else (path or None)
