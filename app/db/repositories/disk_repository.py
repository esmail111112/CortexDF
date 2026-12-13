"""Data access for the normalised Disk analysis tables (Stage 4)."""

from __future__ import annotations

import json
from typing import List, Optional, Sequence

from app.core.models import DiskFsEntry, DiskMftEntry, DiskPrefetchEntry, DiskRegistryEntry
from app.db.repositories.base import Nocase, order_by, Repository, Sort

__all__ = ["DiskRepository"]

_TABLES = ("Disk_MFT_Entries", "Disk_Prefetch_Entries", "Disk_Registry_Entries",
           "Disk_Fs_Entries")
_FS_COLUMNS = ("evidence_id", "run_id", "partition_index", "filesystem", "inode",
               "parent_inode", "file_name", "full_path", "file_type", "size_bytes",
               "mode", "uid", "gid", "link_target", "modified", "accessed",
               "changed", "created", "deleted")


MFT_SORTS = {
    "entry": ("partition_index", "entry_number"), "file_name": (Nocase("file_name"),),
    "full_path": (Nocase("full_path"),), "is_directory": ("is_directory",),
    "is_deleted": ("is_deleted",), "size": ("size_bytes",),
    "modified": ("si_modified",), "accessed": ("si_accessed",),
    "created": ("si_created",), "entry_changed": ("si_entry_changed",),
}
FS_SORTS = {
    "inode": ("partition_index", "inode"), "file_name": (Nocase("file_name"),),
    "full_path": (Nocase("full_path"),), "file_type": ("file_type",), "size": ("size_bytes",),
    "mode": ("mode",), "uid": ("uid",), "gid": ("gid",), "modified": ("modified",),
    "accessed": ("accessed",), "changed": ("changed",), "created": ("created",),
    "link_target": (Nocase("link_target"),),
}


class DiskRepository(Repository):
    # -- $MFT --------------------------------------------------
    def add_mft_entries(self, rows: Sequence[DiskMftEntry]) -> int:
        n = 0
        for r in rows:
            self._execute(
                """
                INSERT INTO Disk_MFT_Entries
                    (evidence_id, run_id, entry_number, sequence_number, file_name,
                     full_path, is_directory, is_deleted, size_bytes, si_modified,
                     si_accessed, si_created, si_entry_changed, parent_entry, partition_index)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r.evidence_id, r.run_id, r.entry_number, r.sequence_number, r.file_name,
                    r.full_path,
                    None if r.is_directory is None else int(r.is_directory),
                    None if r.is_deleted is None else int(r.is_deleted),
                    r.size_bytes, r.si_modified, r.si_accessed, r.si_created,
                    r.si_entry_changed, r.parent_entry, r.partition_index,
                ),
            )
            n += 1
        return n

    def mft_entries_for_evidence(self, evidence_id: int) -> List[DiskMftEntry]:
        return [
            DiskMftEntry.from_row(r)
            for r in self._all(
                "SELECT * FROM Disk_MFT_Entries WHERE evidence_id = ? "
                "ORDER BY partition_index ASC, entry_number ASC",
                (evidence_id,),
            )
        ]

    # -- paginated $MFT read -------------------------------------------
    # A real $MFT parse is 100k-1M+ rows; this table must never be loaded whole
    # into the UI. ``deleted`` / ``is_dir`` are "1"/"0"/None; ``text`` matches
    # file name or full path.
    @staticmethod
    def _mft_filter(
        evidence_id: int, text: Optional[str],
        deleted: Optional[str], is_dir: Optional[str],
    ) -> tuple[str, list]:
        clauses = ["evidence_id = ?"]
        params: list = [evidence_id]
        if deleted in ("0", "1"):
            clauses.append("IFNULL(is_deleted, 0) = ?")
            params.append(int(deleted))
        if is_dir in ("0", "1"):
            clauses.append("IFNULL(is_directory, 0) = ?")
            params.append(int(is_dir))
        if text:
            like = f"%{text.lower()}%"
            clauses.append("(LOWER(file_name) LIKE ? OR LOWER(full_path) LIKE ?)")
            params += [like, like]
        return " AND ".join(clauses), params

    def count_mft(
        self, evidence_id: int, *, text: Optional[str] = None,
        deleted: Optional[str] = None, is_dir: Optional[str] = None,
    ) -> int:
        where, params = self._mft_filter(evidence_id, text, deleted, is_dir)
        row = self._one(f"SELECT COUNT(*) FROM Disk_MFT_Entries WHERE {where}", tuple(params))
        return int(row[0]) if row else 0

    def mft_page(
        self, evidence_id: int, *, text: Optional[str] = None,
        deleted: Optional[str] = None, is_dir: Optional[str] = None,
        offset: int = 0, limit: int = 200, sort: Optional[Sort] = None,
    ) -> List[DiskMftEntry]:
        where, params = self._mft_filter(evidence_id, text, deleted, is_dir)
        order = order_by(MFT_SORTS, sort,
                         default="partition_index ASC, entry_number ASC, id ASC")
        rows = self._page_rows("Disk_MFT_Entries", where, params, order, offset, limit)
        return [DiskMftEntry.from_row(r) for r in rows]

    # -- Prefetch -------------------------------------------
    def add_prefetch_entries(self, rows: Sequence[DiskPrefetchEntry]) -> int:
        n = 0
        for r in rows:
            self._execute(
                """
                INSERT INTO Disk_Prefetch_Entries
                    (evidence_id, run_id, source_file, executable_name, prefetch_hash,
                     run_count, last_run_times, last_run_time, volumes, referenced_files,
                     referenced_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r.evidence_id, r.run_id, r.source_file, r.executable_name,
                    r.prefetch_hash, r.run_count,
                    json.dumps(r.last_run_times), r.last_run_time,
                    json.dumps(r.volumes), json.dumps(r.referenced_files),
                    r.referenced_count,
                ),
            )
            n += 1
        return n

    def prefetch_for_evidence(self, evidence_id: int) -> List[DiskPrefetchEntry]:
        return [
            DiskPrefetchEntry.from_row(r)
            for r in self._all(
                "SELECT * FROM Disk_Prefetch_Entries WHERE evidence_id = ? "
                "ORDER BY last_run_time DESC, id ASC",
                (evidence_id,),
            )
        ]

    def count_prefetch(self, evidence_id: int) -> int:
        row = self._one(
            "SELECT COUNT(*) FROM Disk_Prefetch_Entries WHERE evidence_id = ?", (evidence_id,)
        )
        return int(row[0]) if row else 0

    # -- Registry -----------------------------------------
    def add_registry_entries(self, rows: Sequence[DiskRegistryEntry]) -> int:
        n = 0
        for r in rows:
            self._execute(
                """
                INSERT INTO Disk_Registry_Entries
                    (evidence_id, run_id, hive_name, hive_path, artifact, key_path,
                     value_name, value_data, key_last_write)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r.evidence_id, r.run_id, r.hive_name, r.hive_path, r.artifact,
                    r.key_path, r.value_name, r.value_data, r.key_last_write,
                ),
            )
            n += 1
        return n

    def registry_for_evidence(self, evidence_id: int) -> List[DiskRegistryEntry]:
        return [
            DiskRegistryEntry.from_row(r)
            for r in self._all(
                "SELECT * FROM Disk_Registry_Entries WHERE evidence_id = ? ORDER BY id ASC",
                (evidence_id,),
            )
        ]

    def count_registry(self, evidence_id: int) -> int:
        row = self._one(
            "SELECT COUNT(*) FROM Disk_Registry_Entries WHERE evidence_id = ?", (evidence_id,)
        )
        return int(row[0]) if row else 0

    # -- ext2/3/4 file listing (paged, like $MFT) ---------
    def add_fs_entries(self, rows: Sequence[DiskFsEntry]) -> int:
        sql = (f"INSERT INTO Disk_Fs_Entries ({', '.join(_FS_COLUMNS)}) "
               f"VALUES ({', '.join('?' for _ in _FS_COLUMNS)})")
        n = 0
        for r in rows:
            self._execute(sql, tuple(getattr(r, c) for c in _FS_COLUMNS))
            n += 1
        return n

    @staticmethod
    def _fs_filter(evidence_id: int, text: Optional[str],
                   file_type: Optional[str]) -> tuple[str, list]:
        clauses = ["evidence_id = ?"]
        params: list = [evidence_id]
        if file_type:
            clauses.append("file_type = ?")
            params.append(file_type)
        if text:
            like = f"%{text.lower()}%"
            clauses.append("(LOWER(file_name) LIKE ? OR LOWER(full_path) LIKE ?)")
            params += [like, like]
        return " AND ".join(clauses), params

    def count_fs(self, evidence_id: int, *, text: Optional[str] = None,
                 file_type: Optional[str] = None) -> int:
        where, params = self._fs_filter(evidence_id, text, file_type)
        row = self._one(f"SELECT COUNT(*) FROM Disk_Fs_Entries WHERE {where}", tuple(params))
        return int(row[0]) if row else 0

    def fs_page(self, evidence_id: int, *, text: Optional[str] = None,
                file_type: Optional[str] = None, offset: int = 0,
                limit: int = 200, sort: Optional[Sort] = None) -> List[DiskFsEntry]:
        where, params = self._fs_filter(evidence_id, text, file_type)
        order = order_by(FS_SORTS, sort, default="partition_index ASC, id ASC")
        rows = self._page_rows("Disk_Fs_Entries", where, params, order, offset, limit)
        return [DiskFsEntry.from_row(r) for r in rows]

    def fs_files_for_evidence(self, evidence_id: int) -> List[DiskFsEntry]:
        """Regular files of the ext listing (the IOC extractor's input)."""
        return [
            DiskFsEntry.from_row(r)
            for r in self._all(
                "SELECT * FROM Disk_Fs_Entries WHERE evidence_id = ? "
                "AND file_type = 'file' ORDER BY id ASC",
                (evidence_id,),
            )
        ]

    # -- housekeeping ------------------------------------
    def delete_for_evidence(self, evidence_id: int) -> None:
        with self.db.transaction():
            for table in _TABLES:
                self._execute(
                    f"DELETE FROM {self._safe_table(table)} WHERE evidence_id = ?",
                    (evidence_id,))

    def has_any(self, evidence_id: int) -> bool:
        for table in _TABLES:
            if self._one(
                f"SELECT 1 FROM {self._safe_table(table)} WHERE evidence_id = ? LIMIT 1",
                (evidence_id,),
            ):
                return True
        return False
