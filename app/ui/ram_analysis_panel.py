"""RAM Analysis section of the Evidence Detail dialog (RAM evidence only).

Run Volatility via a background worker, then browse the normalised results in
filterable tables. Reuses the shared ``FilterBar`` / ``FindingCard`` / theme.
"""

from __future__ import annotations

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
from app.core.well_known_ports import known_service
from app.ui import theme
from app.ui.analysis_run import run_job
from app.ui.findings_section import FindingsSection
from app.ui.process_tree_view import ProcessTreeView
from app.ui.results_table import TAG_PORT, ResultsTable, RowTag
from app.ui.workers import RamAnalysisWorker


def _network_port_tag(record: tuple) -> RowTag | None:
    """Signal B: neutral 'known service port' recognition tag (never a verdict).

    ``cells`` for a network row are
    ``[proto, l_addr, l_port, r_addr, r_port, state, pid, owner, source]``.
    """
    cells = record[0]
    for port in (cells[4], cells[2]):  # remote port first, then local
        service = known_service(port)
        if service:
            return RowTag(
                label=service,
                kind=TAG_PORT,
                tooltip=(
                    f"port {port} is a recognised service port ({service}). "
                    "Reference only -- not a security assessment."
                ),
            )
    return None

_TableSection = ResultsTable  # back-compat alias for existing tests


class RamAnalysisPanel(QWidget):
    def __init__(self, manager: CaseManager, evidence_id: int, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id
        self._worker: Optional[RamAnalysisWorker] = None

        self._run_btn = QPushButton()
        self._run_btn.setDefault(True)
        self._run_btn.clicked.connect(self._run)
        self._status = QLabel()
        self._status.setWordWrap(True)

        header = QHBoxLayout()
        header.addWidget(self._run_btn)
        header.addWidget(self._status, stretch=1)

        # windows.info strip -- OS / architecture / acquisition time. This is
        # context for reading everything below it, so it sits at the top rather
        # than in a tab of its own.
        p = theme.palette()
        self._info_strip = QLabel()
        self._info_strip.setWordWrap(True)
        self._info_strip.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        self._info_strip.setStyleSheet(
            f"color: {p.text_primary}; background: {p.bg_raised}; "
            f"border: 1px solid {p.border}; border-radius: 6px; "
            f"padding: 6px 10px;"
        )
        self._info_strip.setVisible(False)

        # findings -- their own bordered zone beside the results (not a banner)
        self._findings_section = FindingsSection(
            empty_text="No RAM analysis findings yet."
        )

        # result tabs
        self._tabs = QTabWidget()
        self._processes = _TableSection(
            ["PID", "PPID", "Process", "Created (UTC)", "Exited (UTC)",
             "Threads", "Session", "Source"],
            mono_cols=(0, 1, 3, 4), placeholder="Filter by process name or PID…",
        )
        self._processes.add_choice(
            "source", "Source",
            [("windows.pslist", "pslist"), ("windows.psscan", "psscan")],
        )
        self._network = _TableSection(
            ["Proto", "Local addr", "L.Port", "Remote addr", "R.Port",
             "State", "PID", "Owner", "Source"],
            mono_cols=(1, 2, 3, 4, 6), placeholder="Filter by remote address, port or owner…",
            tag=_network_port_tag, tag_header="Service",
        )
        self._network.add_choice(
            "proto", "Proto",
            [(p, p) for p in ("TCPv4", "TCPv6", "UDPv4", "UDPv6")],
        )
        self._dlls = _TableSection(
            ["PID", "Process", "DLL", "Path", "Base"],
            mono_cols=(0, 3, 4), placeholder="Filter by DLL name, path or PID…",
            pager=self._dlls_pager, page_size=200,
            sort_keys=("pid", "process_name", "dll_name", "dll_path", "base_address"),
        )
        self._cmdlines = _TableSection(
            ["PID", "Process", "Command line"],
            mono_cols=(0, 2), placeholder="Filter by command line or PID…",
        )
        self._runs = _TableSection(
            ["Plugin", "Status", "Started (UTC)", "Finished (UTC)",
             "Command executed", "Output / error"],
            mono_cols=(2, 3, 4, 5), placeholder="Filter runs…",
        )
        self._proc_tree = ProcessTreeView()
        self._tabs.addTab(self._processes, "Processes")
        self._tabs.addTab(self._proc_tree, "Process tree")
        self._tabs.addTab(self._network, "Network")
        self._tabs.addTab(self._dlls, "DLLs")
        self._tabs.addTab(self._cmdlines, "Command lines")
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
        layout.addWidget(self._info_strip)
        layout.addWidget(split, stretch=1)

        self._reload()

    # -- state ---------------------------------------------
    def _reload(self) -> None:
        env = self._manager.volatility_environment()
        has_results = self._manager.has_ram_analysis(self._evidence_id)
        running = self._manager.is_analysis_running(self._evidence_id)

        self._run_btn.setText("Re-run RAM Analysis" if has_results else "Run RAM Analysis")
        if not self._manager.evidence_file_available(self._evidence_id):
            self._run_btn.setEnabled(False)
            self._status.setText(
                "The evidence image is not available on this machine (this case "
                "was imported from a metadata-only bundle, or the file is "
                "missing). Existing analysis results, if any, are shown below; "
                "no new run can be started."
            )
            self._status.setStyleSheet(f"color: {theme.severity_color('WARNING')};")
            self._render_findings()
            self._render_results()
            return
        if not env.get("ready"):
            self._run_btn.setEnabled(False)
            self._status.setText(
                "Volatility 3 is not available — install it "
                "(`pip install volatility3`) or set $CORTEXDF_VOL. "
                f"(vol binary: {env.get('vol_binary') or 'not found'})"
            )
            self._status.setStyleSheet(f"color: {theme.severity_color('WARNING')};")
        elif running:
            self._run_btn.setEnabled(False)
            self._status.setText("A RAM analysis run is in progress for this evidence…")
            self._status.setStyleSheet("")
        else:
            self._run_btn.setEnabled(True)
            ver = env.get("tool_version") or "(external CLI)"
            self._status.setText(
                f"{env['tool_name']} {ver}"
                + ("  ·  results present" if has_results else "  ·  not yet analysed")
            )
            self._status.setStyleSheet("")

        self._render_findings()
        self._render_results()

    def _render_findings(self) -> None:
        findings = [
            f for f in self._manager.evidence_findings(self._evidence_id, include_superseded=False)
            if f.category == FindingCategory.RAM
        ]
        self._findings_section.set_findings(findings)

    def _render_info_strip(self) -> None:
        info = self._manager.ram_system_info(self._evidence_id)
        if info is None:
            self._info_strip.setVisible(False)
            self._info_strip.setToolTip("")
            return
        bits = [f"<b>{info.os_summary or 'Windows (version not recovered)'}</b>"]
        if info.processor_count:
            bits.append(f"{info.processor_count} CPUs")
        if info.system_time:
            bits.append(f"image taken {info.system_time}")
        if info.nt_system_root:
            bits.append(info.nt_system_root)
        self._info_strip.setText("  ·  ".join(bits))
        # the full Variable/Value set stays one hover away rather than in a tab
        self._info_strip.setToolTip(
            "\n".join(
                f"{k}: {v}" for k, v in sorted((info.raw_variables or {}).items())
            ) or "windows.info"
        )
        self._info_strip.setVisible(True)

    def _render_results(self) -> None:
        ev_id = self._evidence_id
        m = self._manager

        self._render_info_strip()

        # One read, two views. The tree is deliberately NOT paginated: a
        # hierarchy needs the whole set to link parents to children, and this
        # table is bounded by process count (781 rows / 417 processes on the
        # reference image) rather than by artifact volume like RAM_Dlls.
        processes = m.ram_processes(ev_id)
        self._proc_tree.set_processes(processes)

        proc_records = []
        for p in processes:
            plugin_short = (p.source_plugin or "").split(".")[-1]
            proc_records.append((
                [p.pid, p.ppid, p.process_name, p.create_time, p.exit_time,
                 p.threads, p.session_id, plugin_short],
                [str(p.pid or ""), p.process_name or ""],
                {"source": p.source_plugin},
            ))
        self._processes.set_records(proc_records)

        net_records = []
        for c in m.ram_network(ev_id):
            net_records.append((
                [c.protocol, c.local_addr, c.local_port, c.remote_addr, c.remote_port,
                 c.state, c.pid, c.process_name, (c.source_plugin or "").split(".")[-1]],
                [c.remote_addr or "", str(c.remote_port or ""), c.process_name or "",
                 c.local_addr or ""],
                {"proto": c.protocol},
            ))
        self._network.set_records(net_records)

        # DLLs are paged (SQL LIMIT/OFFSET) -- a full image lists 15k+ modules.
        self._dlls.reload()

        cmd_records = []
        for cl in m.ram_cmdlines(ev_id):
            cmd_records.append((
                [cl.pid, cl.process_name, cl.command_line],
                [cl.command_line or "", cl.process_name or "", str(cl.pid or "")],
                {},
            ))
        self._cmdlines.set_records(cmd_records)

        run_records = []
        for r in m.analysis_runs(ev_id, "RAM"):
            tail = r.output_path or r.error_message or ""
            run_records.append((
                [r.plugin_or_module, r.status, r.started_at, r.finished_at,
                 r.command_executed, tail],
                [r.plugin_or_module or "", r.status or ""],
                {},
            ))
        self._runs.set_records(run_records)

    # -- data source for the paged DLL table --------------------
    def _dlls_pager(self, text: str, choices: dict, offset: int, limit: int, sort=None):
        ev_id = self._evidence_id
        text = text or None
        rows = self._manager.ram_dlls_page(ev_id, text=text, offset=offset, limit=limit,
                                           sort=sort)
        total = self._manager.ram_dlls_count(ev_id, text=text)
        cells = [
            (d.pid, d.process_name, d.dll_name, d.dll_path, d.base_address)
            for d in rows
        ]
        return cells, total

    # -- run -----------------------------------------------
    @staticmethod
    def _completion_message(summary) -> str:
        failed = ", ".join(o.plugin for o in summary.failed)
        return (
            f"Completed {len(summary.completed)}/{len(summary.outcomes)} plugins.\n"
            + (f"Failed: {failed}" if failed else "All plugins succeeded.")
        )

    def _run(self) -> None:
        self._run_btn.setEnabled(False)
        self._worker = run_job(
            self, RamAnalysisWorker(self._manager, self._evidence_id),
            title="RAM Analysis",
            on_cleanup=self._reload,
            on_success=lambda _s: None,
            completion_title="RAM analysis finished",
            completion_message=self._completion_message,
            error_title="RAM analysis could not run",
        )
