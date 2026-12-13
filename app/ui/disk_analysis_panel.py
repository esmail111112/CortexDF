"""Disk Analysis section of the Evidence Detail dialog (Disk evidence only).

Same shape as the RAM Analysis panel: threaded run with per-module progress,
FindingCards on top, filterable result tables, and a Runs / audit tab showing
which library + operation produced each result set.
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager
from app.core.findings import FindingCategory
from app.ui import theme
from app.ui.analysis_run import run_job
from app.ui.findings_section import FindingsSection
from app.ui.results_table import ResultsTable
from app.ui.workers import DiskAnalysisWorker


class DiskAnalysisPanel(QWidget):
    def __init__(self, manager: CaseManager, evidence_id: int, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id
        self._worker: Optional[DiskAnalysisWorker] = None

        self._run_btn = QPushButton()
        self._run_btn.setDefault(True)
        self._run_btn.clicked.connect(self._run)
        self._status = QLabel()
        self._status.setWordWrap(True)

        header = QHBoxLayout()
        header.addWidget(self._run_btn)
        header.addWidget(self._status, stretch=1)

        self._findings_section = FindingsSection(
            empty_text="No disk analysis findings yet."
        )

        self._tabs = QTabWidget()
        # $MFT is paged (SQL LIMIT/OFFSET): a real parse is 100k-1M+ rows and must
        # never be loaded whole. The "Deleted only" filter replaces the old
        # highlight-deleted-rows colouring.
        self._mft = ResultsTable(
            ["Entry", "Name", "Path", "Dir", "Deleted", "Size",
             "Modified (UTC)", "Accessed (UTC)", "Created (UTC)", "Entry-changed (UTC)"],
            mono_cols=(0, 2, 5, 6, 7, 8, 9),
            placeholder="Filter by file name or path…",
            pager=self._mft_pager, page_size=200,
            sort_keys=("entry", "file_name", "full_path", "is_directory", "is_deleted",
                       "size", "modified", "accessed", "created", "entry_changed"),
        )
        self._mft.add_choice("deleted", "Deleted", [("1", "Deleted only"), ("0", "Live only")])
        self._mft.add_choice("dir", "Kind", [("1", "Directories"), ("0", "Files")])

        self._prefetch = ResultsTable(
            ["Executable", "Runs", "Last run (UTC)", "All run times", "Volumes", "Referenced", "Source .pf"],
            mono_cols=(1, 2, 3, 6),
            placeholder="Filter by executable name…",
        )
        self._registry = ResultsTable(
            ["Artifact", "Hive", "Key path", "Value name", "Value data", "Key last-write (UTC)"],
            mono_cols=(2, 4, 5),
            placeholder="Filter by value name, data or key path…",
        )
        self._registry.add_choice(
            "artifact", "Artifact",
            [("run_key", "Run keys"), ("recentdocs", "RecentDocs"), ("userassist", "UserAssist")],
        )
        # ext2/3/4 file listing -- paged like $MFT (a Linux root fs is 100k+ entries)
        self._files = ResultsTable(
            ["Inode", "Name", "Path", "Type", "Size", "Mode", "UID", "GID",
             "Modified (UTC)", "Accessed (UTC)", "Changed (UTC)", "Created (UTC)",
             "Link target"],
            mono_cols=(0, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12),
            placeholder="Filter by file name or path…",
            pager=self._fs_pager, page_size=200,
            sort_keys=("inode", "file_name", "full_path", "file_type", "size", "mode",
                       "uid", "gid", "modified", "accessed", "changed", "created",
                       "link_target"),
        )
        self._files.add_choice(
            "type", "Type",
            [("file", "Files"), ("dir", "Directories"), ("symlink", "Symlinks")],
        )
        self._runs = ResultsTable(
            ["Module", "Status", "Started (UTC)", "Finished (UTC)",
             "Executed (library / operation)", "Output / error"],
            mono_cols=(2, 3, 4, 5),
            placeholder="Filter runs…",
        )
        self._tabs.addTab(self._mft, "MFT entries")
        self._tabs.addTab(self._prefetch, "Prefetch")
        self._tabs.addTab(self._registry, "Registry")
        self._tabs.addTab(self._files, "Files (ext)")
        self._tabs.addTab(self._runs, "Runs / audit")

        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(self._findings_section)
        split.addWidget(self._tabs)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([340, 760])
        self._findings_section.setMinimumWidth(260)

        layout = QVBoxLayout(self)
        layout.setSpacing(theme.SPACING.M)
        layout.addLayout(header)
        layout.addWidget(split, stretch=1)

        self._reload()

    # -- state -------------------------------------------
    def _reload(self) -> None:
        has_results = self._manager.has_disk_analysis(self._evidence_id)
        running = self._manager.is_analysis_running(self._evidence_id)

        self._run_btn.setText("Re-run Disk Analysis" if has_results else "Run Disk Analysis")
        if not self._manager.evidence_file_available(self._evidence_id):
            self._run_btn.setEnabled(False)
            self._status.setText(
                "The evidence image is not available on this machine (imported "
                "from a metadata-only bundle, or the file is missing). Existing "
                "results are shown below; no new run can be started."
            )
            self._status.setStyleSheet(f"color: {theme.severity_color('WARNING')};")
            self._render_findings()
            self._render_results()
            return
        if running:
            self._run_btn.setEnabled(False)
            self._status.setText("A disk analysis run is in progress for this evidence…")
        else:
            self._run_btn.setEnabled(True)
            self._status.setText(
                "Raw or E01 images  ·  NTFS: $MFT + Prefetch + Registry (Run keys / "
                "RecentDocs / UserAssist)  ·  ext2/3/4: file listing  ·  "
                + ("results present" if has_results else "not yet analysed")
            )
        self._render_findings()
        self._render_results()

    def _render_findings(self) -> None:
        findings = [
            f for f in self._manager.evidence_findings(self._evidence_id, include_superseded=False)
            if f.category == FindingCategory.DISK
        ]
        self._findings_section.set_findings(findings)

    def _render_results(self) -> None:
        m, ev = self._manager, self._evidence_id

        self._mft.reload()  # paged -- see _mft_pager
        self._files.reload()  # paged -- see _fs_pager

        # Show the tabs that fit what was found: an ext-only image has no $MFT /
        # Prefetch / Registry, an NTFS image has no ext listing.
        has_fs = m.disk_fs_count(ev) > 0
        has_windows = (m.disk_mft_count(ev) > 0 or bool(m.disk_prefetch_entries(ev))
                       or bool(m.disk_registry_entries(ev)))
        for widget, visible in ((self._mft, has_windows or not has_fs),
                                (self._prefetch, has_windows or not has_fs),
                                (self._registry, has_windows or not has_fs),
                                (self._files, has_fs)):
            self._tabs.setTabVisible(self._tabs.indexOf(widget), visible)

        pf_records = []
        for p in m.disk_prefetch_entries(ev):
            pf_records.append((
                [p.executable_name, p.run_count, p.last_run_time,
                 ", ".join(p.last_run_times), len(p.volumes or []),
                 p.referenced_count, p.source_file],
                [p.executable_name or "", p.source_file or ""],
                {},
            ))
        self._prefetch.set_records(pf_records)

        reg_records = []
        for r in m.disk_registry_entries(ev):
            reg_records.append((
                [r.artifact, r.hive_name, r.key_path, r.value_name, r.value_data, r.key_last_write],
                [r.value_name or "", r.value_data or "", r.key_path or ""],
                {"artifact": r.artifact},
            ))
        self._registry.set_records(reg_records)

        run_records = []
        for r in m.analysis_runs(ev, "DISK"):
            tail = r.output_path or r.error_message or ""
            run_records.append((
                [r.plugin_or_module, r.status, r.started_at, r.finished_at,
                 r.command_executed, tail],
                [r.plugin_or_module or "", r.status or ""],
                {},
            ))
        self._runs.set_records(run_records)

    # -- data source for the paged $MFT table ------------------
    def _mft_pager(self, text: str, choices: dict, offset: int, limit: int, sort=None):
        ev = self._evidence_id
        rows = self._manager.disk_mft_page(
            ev, text=text or None,
            deleted=choices.get("deleted"), is_dir=choices.get("dir"),
            offset=offset, limit=limit, sort=sort,
        )
        total = self._manager.disk_mft_count(
            ev, text=text or None,
            deleted=choices.get("deleted"), is_dir=choices.get("dir"),
        )
        cells = [
            (e.entry_number, e.file_name, e.full_path,
             "yes" if e.is_directory else "no",
             "yes" if e.is_deleted else "no",
             e.size_bytes, e.si_modified, e.si_accessed, e.si_created, e.si_entry_changed)
            for e in rows
        ]
        return cells, total

    # -- data source for the paged ext file listing ----------
    def _fs_pager(self, text: str, choices: dict, offset: int, limit: int, sort=None):
        ev = self._evidence_id
        ftype = choices.get("type") or None
        rows = self._manager.disk_fs_page(
            ev, text=text or None, file_type=ftype, offset=offset, limit=limit, sort=sort)
        total = self._manager.disk_fs_count(ev, text=text or None, file_type=ftype)
        cells = [
            (e.inode, e.file_name, e.full_path, e.file_type, e.size_bytes, e.mode,
             e.uid, e.gid, e.modified, e.accessed, e.changed, e.created,
             e.link_target or "")
            for e in rows
        ]
        return cells, total

    # -- run --------------------------------------------
    @staticmethod
    def _completion_message(summary) -> str:
        if not summary.outcomes:
            return ("No analysis module could run on this image.\n\n"
                    + (summary.problem or "See the Disk findings for the reason."))
        failed = ", ".join(o.module for o in summary.failed)
        text = (
            f"Completed {len(summary.completed)}/{len(summary.outcomes)} modules.\n"
            + (f"Failed: {failed} (the Disk findings say why and what to do)."
               if failed else "All modules succeeded.")
        )
        if summary.problem:
            text += f"\n\n{summary.problem}"
        return text

    def _run(self) -> None:
        self._run_btn.setEnabled(False)
        self._worker = run_job(
            self, DiskAnalysisWorker(self._manager, self._evidence_id),
            title="Disk Analysis",
            on_cleanup=self._reload,
            on_success=lambda _s: None,
            completion_title="Disk analysis finished",
            completion_message=self._completion_message,
            error_title="Disk analysis could not run",
        )
