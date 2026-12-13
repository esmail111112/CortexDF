"""Data access for the normalised RAM analysis tables (Stage 3).

One repository over the RAM_* tables; they are always written and read
together per evidence item. ``RAM_System_Info`` is the odd one out -- a
single wide row per ``windows.info`` run rather than a record table.
"""

from __future__ import annotations

from typing import List, Optional, Sequence

from app.core.models import (
    RamCommandLine,
    RamDll,
    RamNetworkConnection,
    RamProcess,
    RamSystemInfo,
)
from app.db.repositories.base import Nocase, order_by, Repository, Sort

__all__ = ["RamRepository"]


DLL_SORTS = {
    "pid": ("pid",), "process_name": (Nocase("process_name"),),
    "dll_name": (Nocase("dll_name"),), "dll_path": (Nocase("dll_path"),),
    "base_address": ("base_address",),
}


class RamRepository(Repository):
    # -- processes ------------------------------------------
    def add_processes(self, rows: Sequence[RamProcess]) -> int:
        n = 0
        for r in rows:
            self._execute(
                """
                INSERT INTO RAM_Processes
                    (evidence_id, run_id, pid, ppid, process_name, create_time,
                     exit_time, offset, threads, session_id, wow64, source_plugin)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r.evidence_id, r.run_id, r.pid, r.ppid, r.process_name,
                    r.create_time, r.exit_time, r.offset, r.threads, r.session_id,
                    None if r.wow64 is None else int(r.wow64), r.source_plugin,
                ),
            )
            n += 1
        return n

    def processes_for_evidence(
        self, evidence_id: int, *, source_plugin: Optional[str] = None
    ) -> List[RamProcess]:
        sql = "SELECT * FROM RAM_Processes WHERE evidence_id = ?"
        params: list = [evidence_id]
        if source_plugin:
            sql += " AND source_plugin = ?"
            params.append(source_plugin)
        sql += " ORDER BY pid ASC, id ASC"
        return [RamProcess.from_row(r) for r in self._all(sql, tuple(params))]

    def count_processes(self, evidence_id: int, source_plugin: str) -> int:
        row = self._one(
            "SELECT COUNT(*) FROM RAM_Processes WHERE evidence_id = ? AND source_plugin = ?",
            (evidence_id, source_plugin),
        )
        return int(row[0]) if row else 0

    # -- network -------------------------------------------
    def add_network(self, rows: Sequence[RamNetworkConnection]) -> int:
        n = 0
        for r in rows:
            self._execute(
                """
                INSERT INTO RAM_Network_Connections
                    (evidence_id, run_id, pid, process_name, protocol, local_addr,
                     local_port, remote_addr, remote_port, state, created_time,
                     offset, source_plugin)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r.evidence_id, r.run_id, r.pid, r.process_name, r.protocol,
                    r.local_addr, r.local_port, r.remote_addr, r.remote_port,
                    r.state, r.created_time, r.offset, r.source_plugin,
                ),
            )
            n += 1
        return n

    def network_for_evidence(self, evidence_id: int) -> List[RamNetworkConnection]:
        return [
            RamNetworkConnection.from_row(r)
            for r in self._all(
                "SELECT * FROM RAM_Network_Connections WHERE evidence_id = ? "
                "ORDER BY id ASC",
                (evidence_id,),
            )
        ]

    # -- dlls ---------------------------------------------
    def add_dlls(self, rows: Sequence[RamDll]) -> int:
        n = 0
        for r in rows:
            self._execute(
                """
                INSERT INTO RAM_Dlls
                    (evidence_id, run_id, pid, process_name, dll_name, dll_path,
                     base_address, size, load_time, source_plugin)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r.evidence_id, r.run_id, r.pid, r.process_name, r.dll_name,
                    r.dll_path, r.base_address, r.size, r.load_time, r.source_plugin,
                ),
            )
            n += 1
        return n

    def dlls_for_evidence(
        self, evidence_id: int, *, pid: Optional[int] = None
    ) -> List[RamDll]:
        sql = "SELECT * FROM RAM_Dlls WHERE evidence_id = ?"
        params: list = [evidence_id]
        if pid is not None:
            sql += " AND pid = ?"
            params.append(pid)
        sql += " ORDER BY pid ASC, id ASC"
        return [RamDll.from_row(r) for r in self._all(sql, tuple(params))]

    # -- paginated DLL read (a full image can list 15k+ loaded modules) --
    @staticmethod
    def _dll_filter(evidence_id: int, text: Optional[str]) -> tuple[str, list]:
        clauses = ["evidence_id = ?"]
        params: list = [evidence_id]
        if text:
            like = f"%{text.lower()}%"
            clauses.append(
                "(LOWER(dll_name) LIKE ? OR LOWER(dll_path) LIKE ? "
                "OR LOWER(process_name) LIKE ? OR CAST(pid AS TEXT) LIKE ?)"
            )
            params += [like, like, like, like]
        return " AND ".join(clauses), params

    def count_dlls(self, evidence_id: int, *, text: Optional[str] = None) -> int:
        where, params = self._dll_filter(evidence_id, text)
        row = self._one(f"SELECT COUNT(*) FROM RAM_Dlls WHERE {where}", tuple(params))
        return int(row[0]) if row else 0

    def dlls_page(
        self, evidence_id: int, *, text: Optional[str] = None,
        offset: int = 0, limit: int = 200, sort: Optional[Sort] = None,
    ) -> List[RamDll]:
        where, params = self._dll_filter(evidence_id, text)
        order = order_by(DLL_SORTS, sort, default="pid ASC, id ASC")
        rows = self._page_rows("RAM_Dlls", where, params, order, offset, limit)
        return [RamDll.from_row(r) for r in rows]

    # -- command lines ---------------------------------
    def add_cmdlines(self, rows: Sequence[RamCommandLine]) -> int:
        n = 0
        for r in rows:
            self._execute(
                """
                INSERT INTO RAM_CommandLines
                    (evidence_id, run_id, pid, process_name, command_line, source_plugin)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    r.evidence_id, r.run_id, r.pid, r.process_name,
                    r.command_line, r.source_plugin,
                ),
            )
            n += 1
        return n

    def cmdlines_for_evidence(self, evidence_id: int) -> List[RamCommandLine]:
        return [
            RamCommandLine.from_row(r)
            for r in self._all(
                "SELECT * FROM RAM_CommandLines WHERE evidence_id = ? ORDER BY pid ASC, id ASC",
                (evidence_id,),
            )
        ]

    # -- system info (windows.info) -- one row per run ------------------
    def add_system_info(self, rows: Sequence[RamSystemInfo]) -> int:
        n = 0
        for r in rows:
            self._execute(
                """
                INSERT INTO RAM_System_Info
                    (evidence_id, run_id, os_summary, nt_major_version,
                     nt_minor_version, build_number, major_minor, nt_product_type,
                     nt_system_root, is_64bit, is_pae, machine_type,
                     processor_count, system_time, kernel_base, dtb,
                     kd_version_block, layer_name, memory_layer, symbols,
                     raw_variables)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r.evidence_id, r.run_id, r.os_summary, r.nt_major_version,
                    r.nt_minor_version, r.build_number, r.major_minor, r.nt_product_type,
                    r.nt_system_root,
                    None if r.is_64bit is None else int(r.is_64bit),
                    None if r.is_pae is None else int(r.is_pae),
                    r.machine_type, r.processor_count, r.system_time, r.kernel_base,
                    r.dtb, r.kd_version_block, r.layer_name, r.memory_layer,
                    r.symbols, r.raw_json(),
                ),
            )
            n += 1
        return n

    def system_info_for_evidence(self, evidence_id: int) -> Optional[RamSystemInfo]:
        """The most recent ``windows.info`` result for an evidence item."""
        row = self._one(
            "SELECT * FROM RAM_System_Info WHERE evidence_id = ? "
            "ORDER BY id DESC LIMIT 1",
            (evidence_id,),
        )
        return RamSystemInfo.from_row(row) if row else None

    # -- housekeeping ---------------------------------
    _TABLES = ("RAM_Processes", "RAM_Network_Connections", "RAM_Dlls",
               "RAM_CommandLines", "RAM_System_Info")

    def delete_for_run(self, run_id: int) -> None:
        """Remove any rows a partially-completed run wrote (re-run / rollback)."""
        for table in self._TABLES:
            self._execute(
                f"DELETE FROM {self._safe_table(table)} WHERE run_id = ?", (run_id,))

    def delete_for_evidence(self, evidence_id: int) -> None:
        """Clear all normalised RAM rows for an evidence item (fresh re-analysis)."""
        with self.db.transaction():
            for table in self._TABLES:
                self._execute(
                    f"DELETE FROM {self._safe_table(table)} WHERE evidence_id = ?",
                    (evidence_id,))

    def has_any(self, evidence_id: int) -> bool:
        return self._one(
            "SELECT 1 FROM RAM_Processes WHERE evidence_id = ? LIMIT 1", (evidence_id,)
        ) is not None
