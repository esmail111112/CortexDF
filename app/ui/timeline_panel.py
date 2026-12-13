"""Case-level Timeline view (Stage 6).

Cross-source (RAM + Disk + Log), chronological, paginated. The unified timeline
is served from ``Timeline_Events``; the "Filesystem" view is projected on
demand straight from ``Disk_MFT_Entries`` (NTFS) and ``Disk_Fs_Entries``
(ext2/3/4) -- never materialised, either can be 1M+ rows -- and the "Network
connections" view the same way from ``Net_Connections`` (one port scan is
thousands of connections). The correlation Findings sit in a :class:`FindingsSection` beside the
table, same pattern as the RAM/Disk/Log analysis panels.
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager, TimelineFilters
from app.core.timeline import TimelineEventType
from app.ui import theme
from app.ui.analysis_run import run_job
from app.ui.findings_section import FindingsSection
from app.ui.incomplete_notice import IncompleteAnalysisNotice
from app.ui.results_table import ResultsTable
from app.ui.workers import CorrelationWorker

_VIEW_KEY = "key"
_VIEW_UNIFIED = "unified"
_VIEW_MFT = "mft"
_VIEW_NET = "net"


class TimelinePanel(QWidget):
    def __init__(self, manager: CaseManager, case_id: Optional[str] = None, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._worker: Optional[CorrelationWorker] = None

        self._build_btn = QPushButton()
        self._build_btn.setDefault(True)
        self._build_btn.clicked.connect(self._build)
        self._status = QLabel()
        self._status.setWordWrap(True)
        header = QHBoxLayout()
        header.addWidget(self._build_btn)
        header.addWidget(self._status, stretch=1)

        self._findings_section = FindingsSection(
            empty_text="Build the timeline to run cross-source correlation."
        )

        self._table = ResultsTable(
            ["Time (UTC)", "Event type", "Source", "Evidence", "Summary"],
            mono_cols=(0, 3),
            placeholder="Filter by summary…",
            pager=self._pager,
            page_size=200,
            sort_keys=("timestamp", "event_type", "source_table", "evidence_id", "summary"),
        )
        # Key events first: a real case is 500+ rows and nothing says which
        # ones anything was concluded from. "Key" = linked to a Finding or to a
        # cross-source-corroborated IOC (and so to any attack-chain step).
        # A default view only -- "All events" is one selection away.
        self._table.add_choice("view", "View", [
            (_VIEW_KEY, "Key events (linked to a finding or corroborated IOC)"),
            (_VIEW_UNIFIED, "All events"),
            (_VIEW_MFT, "Filesystem ($MFT + ext, on demand)"),
            (_VIEW_NET, "Network connections (packet captures, on demand)"),
        ], default=_VIEW_KEY, include_all=False)
        self._notice = IncompleteAnalysisNotice()
        self._table.add_choice("event_type", "Type",
                               [(t, t) for t in TimelineEventType.ALL])
        self._table.add_choice("source_table", "Source", [])
        self._table.add_choice("evidence_id", "Evidence", [])

        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(self._findings_section)
        split.addWidget(self._table)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([340, 820])
        self._findings_section.setMinimumWidth(260)

        layout = QVBoxLayout(self)
        layout.setSpacing(theme.SPACING.M)
        layout.addLayout(header)
        layout.addWidget(self._notice)
        layout.addWidget(split, stretch=1)

        self._reload()

    # -- public API --------------------------------------------
    def set_case(self, case_id: Optional[str]) -> None:
        self._case_id = case_id
        self._reload()

    # -- data source for the paged table --------------------------
    def _pager(self, text: str, choices: dict, offset: int, limit: int, sort=None):
        cid = self._case_id
        if cid is None:
            return [], 0
        text = text or None
        etype = choices.get("event_type")
        view = choices.get("view") or _VIEW_KEY
        if view == _VIEW_MFT:
            rows = self._manager.mft_timeline_page(
                cid, event_type=etype, text=text, offset=offset, limit=limit, sort=sort)
            total = self._manager.mft_timeline_count(cid, event_type=etype, text=text)
        elif view == _VIEW_NET:
            # one event per connection start; the Type / Source / Evidence
            # dropdowns describe the materialised timeline and do not apply
            rows = self._manager.net_connection_timeline_page(
                cid, text=text, offset=offset, limit=limit, sort=sort)
            total = self._manager.net_connection_timeline_count(cid, text=text)
        else:
            ev = choices.get("evidence_id")
            filters = TimelineFilters(
                source_table=choices.get("source_table"),
                event_type=etype,
                evidence_id=int(ev) if ev else None,
                text=text,
                key_events_only=(view == _VIEW_KEY),
            )
            rows = self._manager.timeline_page(
                cid, filters=filters, offset=offset, limit=limit, sort=sort)
            total = self._manager.timeline_count(cid, filters=filters)
        cells = [
            (e.timestamp, e.event_type, e.source_table,
             f"#{e.evidence_id}" if e.evidence_id else "", e.summary)
            for e in rows
        ]
        return cells, total

    # -- state ---------------------------------------------------
    def _reload(self) -> None:
        m, cid = self._manager, self._case_id
        if cid is None:
            self._build_btn.setEnabled(False)
            self._build_btn.setText(theme.literal("Build timeline & IOCs"))
            self._status.setText("No case selected.")
            self._findings_section.set_findings([])
            self._table.reload()
            return
        built = m.has_correlation(cid)
        running = self._manager_is_busy()

        self._build_btn.setText(theme.literal(
            "Rebuild timeline & IOCs" if built else "Build timeline & IOCs"))
        self._build_btn.setEnabled(not running)
        if running:
            self._status.setText("A normalization run is in progress for this case…")
        elif not built:
            self._status.setText("Not built yet — RAM / Disk / Log / Network analysis "
                                 "results are unified into one timeline and IOC set here.")
        else:
            at = m.correlation_built_at(cid)
            stale = m.correlation_is_stale(cid)
            total = m.timeline_count(cid)
            key = m.timeline_count(cid, filters=TimelineFilters(key_events_only=True))
            # Nothing linked yet (analysis run but no findings/IOCs citing rows)
            # would open this panel on an empty table. Fall back to the full
            # timeline and say why -- an empty default view looks like a bug.
            fell_back = (key == 0 and total > 0
                         and self._table.filter.choice("view") == _VIEW_KEY
                         and self._table.filter.set_choice("view", _VIEW_UNIFIED))
            if fell_back:
                detail = (f"  No events are linked to a finding, corroborated IOC "
                          f"or attack-chain step yet — showing all {total:,} events.")
            elif key < total:
                detail = (f"  Showing {key:,} key events of {total:,} — switch View "
                          "to “All events” for the rest.")
            else:
                detail = ""
            self._status.setText(
                f"Built {at}." + detail
                + ("  ⚠ An analysis has completed since — rebuild to include it."
                   if stale else "")
            )
        self._notice.set_notice(m.unanalyzed_notice(cid) if cid else None)
        self._refresh_filter_options()
        self._render_findings()
        self._table.reload()

    def _manager_is_busy(self) -> bool:
        from app.core import analysis_lock
        return self._case_id is not None and analysis_lock.is_locked(
            f"case:{self._case_id}"
        )

    def _refresh_filter_options(self) -> None:
        m, cid = self._manager, self._case_id
        try:
            sources = m.timeline_filter_values(cid, "source_table")
        except Exception:
            sources = []
        self._set_combo("source_table", [(s, s) for s in sources])
        evs = [
            (str(e.evidence_id), f"#{e.evidence_id} {e.file_name}")
            for e in m.list_evidence(cid, include_archived=True)
        ]
        self._set_combo("evidence_id", evs)

    def _set_combo(self, key: str, options) -> None:
        combo = self._table.filter._combos.get(key)
        if combo is None:
            return
        blocked = combo.blockSignals(True)
        current = combo.currentData()
        combo.clear()
        combo.addItem("— all —", userData=None)
        for value, label in options:
            combo.addItem(label, userData=value)
        idx = combo.findData(current)
        combo.setCurrentIndex(idx if idx >= 0 else 0)
        combo.blockSignals(blocked)

    def _render_findings(self) -> None:
        if self._case_id is None:
            self._findings_section.set_findings([])
            return
        self._findings_section.set_findings(
            self._manager.correlation_findings(self._case_id)
        )

    # -- build --------------------------------------------------
    @staticmethod
    def _completion_message(summary) -> str:
        return (
            f"{summary.timeline_event_count:,} timeline events from "
            f"{summary.source_row_count:,} source rows.\n"
            f"{summary.ioc_count:,} unique IOCs.\n"
            f"{len(summary.correlation_findings)} cross-source correlation(s)."
        )

    def _build(self) -> None:
        if self._case_id is None:
            return
        self._build_btn.setEnabled(False)
        self._worker = run_job(
            self, CorrelationWorker(self._manager, self._case_id),
            title="Build timeline & IOCs",
            on_cleanup=self._reload,
            on_success=lambda _s: None,
            completion_title="Timeline built",
            completion_message=self._completion_message,
            error_title="Could not build timeline",
        )
