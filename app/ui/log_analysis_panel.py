"""Log Analysis section of the Evidence Detail dialog (Logs evidence only).

Same shape as RAM/Disk: threaded run with per-module progress, FindingCards on
top (rule-match findings sort first and are WARNING/INFO-coloured, so they
read as the results that matter), a filterable Log_Events table, and a
Runs/audit tab.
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
from app.core.evtx_reader import evtx_available
from app.core.findings import FindingCategory
from app.ui import theme
from app.ui.analysis_run import run_job
from app.ui.findings_section import FindingsSection
from app.ui.results_table import ResultsTable
from app.ui.workers import LogAnalysisWorker


class LogAnalysisPanel(QWidget):
    def __init__(self, manager: CaseManager, evidence_id: int, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id
        self._worker: Optional[LogAnalysisWorker] = None

        self._run_btn = QPushButton()
        self._run_btn.setDefault(True)
        self._run_btn.clicked.connect(self._run)
        self._status = QLabel()
        self._status.setWordWrap(True)

        header = QHBoxLayout()
        header.addWidget(self._run_btn)
        header.addWidget(self._status, stretch=1)

        self._findings_section = FindingsSection(
            empty_text="No log analysis findings yet."
        )

        self._tabs = QTabWidget()
        # Log_Events is paged (SQL LIMIT/OFFSET) -- the real case has 30k+ rows.
        # The "Rule-flagged" filter replaces the old float-to-top + colouring of
        # rows cited by a WARNING/CRITICAL finding (those findings are also shown
        # in full in the Findings zone to the left).
        self._events = ResultsTable(
            ["Source", "Channel / log", "Event ID", "Level", "Timestamp (UTC)",
             "Host", "User", "Summary"],
            mono_cols=(2, 4, 6),
            placeholder="Filter by summary, channel or event ID…",
            pager=self._events_pager,
            page_size=200,
            sort_keys=("source", "channel", "event_id", "level", "timestamp", "host",
                       "user", "summary"),
        )
        self._events.add_choice(
            "source", "Source",
            [("WINDOWS_EVENT", "Windows Events"), ("SYSMON", "Sysmon"), ("NETWORK", "Network")],
        )
        self._events.add_choice(
            "flagged", "Flag", [("1", "Rule-flagged only")],
        )
        self._runs = ResultsTable(
            ["Module", "Status", "Started (UTC)", "Finished (UTC)",
             "Executed (operation)", "Output / error"],
            mono_cols=(2, 3, 4, 5),
            placeholder="Filter runs…",
        )
        self._tabs.addTab(self._events, "Log events")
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
        has_results = self._manager.has_log_analysis(self._evidence_id)
        running = self._manager.is_analysis_running(self._evidence_id)
        lib_ready = evtx_available()

        self._run_btn.setText("Re-run Log Analysis" if has_results else "Run Log Analysis")
        if not self._manager.evidence_file_available(self._evidence_id):
            self._run_btn.setEnabled(False)
            self._status.setText(
                "The evidence is not available on this machine (imported from a "
                "metadata-only bundle, or the file is missing). Existing results "
                "are shown below; no new run can be started."
            )
            self._status.setStyleSheet(f"color: {theme.severity_color('WARNING')};")
            self._render_findings()
            self._render_results()
            return
        if not lib_ready:
            self._run_btn.setEnabled(False)
            self._status.setText(
                "EVTX library (dissect.eventlog) is not available — "
                "install it (`pip install dissect.eventlog`)."
            )
            self._status.setStyleSheet(f"color: {theme.severity_color('WARNING')};")
        elif running:
            self._run_btn.setEnabled(False)
            self._status.setText("A log analysis run is in progress for this evidence…")
            self._status.setStyleSheet("")
        else:
            self._run_btn.setEnabled(True)
            self._status.setText(
                "Windows Events + Sysmon (.evtx) + Windows Firewall log (pfirewall.log)  ·  "
                + ("results present" if has_results else "not yet analysed")
            )
            self._status.setStyleSheet("")

        self._render_findings()
        self._render_results()

    def _render_findings(self) -> None:
        findings = [
            f for f in self._manager.evidence_findings(self._evidence_id, include_superseded=False)
            if f.category == FindingCategory.LOG
        ]
        # FindingsSection orders worst-severity-first, so rule-match findings
        # (WARNING/CRITICAL) already read before the plain INFO summaries.
        self._findings_section.set_findings(findings)

    def _render_results(self) -> None:
        m, ev = self._manager, self._evidence_id

        self._events.reload()  # paged -- see _events_pager

        run_records = []
        for r in m.analysis_runs(ev, "LOG"):
            tail = r.output_path or r.error_message or ""
            run_records.append((
                [r.plugin_or_module, r.status, r.started_at, r.finished_at,
                 r.command_executed, tail],
                [r.plugin_or_module or "", r.status or ""],
                {},
            ))
        self._runs.set_records(run_records)

    # -- data source for the paged Log_Events table ------------
    def _events_pager(self, text: str, choices: dict, offset: int, limit: int, sort=None):
        ev = self._evidence_id
        rows = self._manager.log_events_page(
            ev, source=choices.get("source") or None, text=text or None,
            flagged=choices.get("flagged") == "1", offset=offset, limit=limit, sort=sort,
        )
        total = self._manager.log_events_count(
            ev, source=choices.get("source") or None, text=text or None,
            flagged=choices.get("flagged") == "1",
        )
        cells = [
            (e.source, e.channel_or_log, e.windows_event_id, e.level,
             e.timestamp, e.computer_or_host, e.user, e.summary)
            for e in rows
        ]
        return cells, total

    # -- run --------------------------------------------
    @staticmethod
    def _completion_message(summary) -> str:
        failed = ", ".join(o.module for o in summary.failed)
        return (
            f"Completed {len(summary.completed)}/{len(summary.outcomes)} modules.\n"
            + (f"Failed: {failed}" if failed else "All modules succeeded.")
        )

    def _run(self) -> None:
        self._run_btn.setEnabled(False)
        self._worker = run_job(
            self, LogAnalysisWorker(self._manager, self._evidence_id),
            title="Log Analysis",
            on_cleanup=self._reload,
            on_success=lambda _s: None,
            completion_title="Log analysis finished",
            completion_message=self._completion_message,
            error_title="Log analysis could not run",
        )
