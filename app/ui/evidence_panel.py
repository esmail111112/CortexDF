"""Evidence tab of the case detail view: list + filter + import + open-detail."""

from __future__ import annotations

from typing import List, Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QProgressDialog,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager
from app.core.models import EVIDENCE_TYPES, Evidence
from app.ui import notify, theme
from app.ui import thread_registry
from app.ui.evidence_detail_dialog import EvidenceDetailDialog
from app.ui.filter_bar import FilterBar
from app.ui.import_evidence_dialog import ImportEvidenceDialog
from app.ui.notify import Completion
from app.ui.progress_util import percent
from app.ui.analysis_run import close_progress, run_job
from app.ui.workers import AnalyzeAllWorker, ImportWorker

_EVIDENCE_ID_ROLE = Qt.ItemDataRole.UserRole
_MONO_COLUMNS = {4, 5}  # SHA-256, Imported (UTC)
_COLUMNS = ["Type", "File name", "Analysis", "Size", "SHA-256", "Imported (UTC)",
            "Last verification"]
_COL_ANALYSIS = 2
_COL_VERIFY = 6

# Analysis state badge. An evidence item is only analysed when the
# investigator runs its analyzer; before this column the only way to know was
# to open each item's detail dialog, so a case could quietly be built on one
# analysed item out of several. Status, not severity: only a failed attempt
# borrows the WARNING colour.
_ANALYSIS_BADGE = {
    "ANALYZED": ("Analyzed", "INFO"),
    "NOT_ANALYZED": ("Not analyzed", None),
    "FAILED": ("Analysis failed", "WARNING"),
    "RUNNING": ("Analyzing…", None),
}

# verification status -> (display prefix, Finding-style severity key or None)
_VERIFY_OK = "ok"
_VERIFY_FAILED = "failed"
_VERIFY_NONE = "none"


def _human_size(n: Optional[int]) -> str:
    if not n:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(n)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{n} B"


class EvidencePanel(QWidget):
    def __init__(self, manager: CaseManager, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id: Optional[str] = None
        self._worker: ImportWorker | None = None
        self._rows: List[Evidence] = []

        self._import_btn = QPushButton("Import Evidence")
        self._import_btn.setDefault(True)
        self._import_btn.clicked.connect(self._on_import)
        self._details_btn = QPushButton("Open Details")
        self._details_btn.clicked.connect(self._open_selected)
        self._details_btn.setEnabled(False)
        self._archive_btn = QPushButton("Archive")
        self._archive_btn.clicked.connect(self._on_archive_toggle)
        self._archive_btn.setEnabled(False)
        # Case-level convenience: run each not-yet-analysed item's own analyzer
        # in turn, so nothing is left behind just because it was never opened.
        self._analyze_all_btn = QPushButton("Analyze All Evidence")
        self._analyze_all_btn.clicked.connect(self._on_analyze_all)
        self._analyze_all_btn.setEnabled(False)

        top = QHBoxLayout()
        top.addWidget(self._import_btn)
        top.addWidget(self._details_btn)
        top.addWidget(self._archive_btn)
        top.addWidget(self._analyze_all_btn)
        top.addStretch(1)

        self._filter = FilterBar(search_placeholder="Filter evidence (name, hash, type)…")
        self._filter.add_choice_filter(
            "type", "Type", [(t, t) for t in EVIDENCE_TYPES]
        )
        self._filter.add_choice_filter(
            "analysis", "Analysis",
            [(k, v[0]) for k, v in _ANALYSIS_BADGE.items()],
        )
        self._filter.add_choice_filter(
            "verify", "Integrity",
            [(_VERIFY_OK, "Verified"), (_VERIFY_FAILED, "FAILED"), (_VERIFY_NONE, "Not verified")],
        )
        self._filter.add_toggle("archived", "Show archived")
        self._filter.changed.connect(self._apply_filter)

        self._table = QTableWidget(0, len(_COLUMNS))
        self._table.setHorizontalHeaderLabels(_COLUMNS)
        self._table.verticalHeader().setVisible(False)
        self._table.setAlternatingRowColors(True)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        self._table.horizontalHeader().setStretchLastSection(True)
        self._table.itemSelectionChanged.connect(self._sync_buttons)
        self._table.itemDoubleClicked.connect(lambda *_: self._open_selected())

        self._empty = QLabel("No evidence imported for this case yet.")
        self._empty.setProperty("role", "muted")

        layout = QVBoxLayout(self)
        layout.setSpacing(theme.SPACING.S)
        layout.addLayout(top)
        layout.addWidget(self._filter)
        layout.addWidget(self._empty)
        layout.addWidget(self._table, stretch=1)

    # -- public API --------------------------------------------
    def set_case(self, case_id: Optional[str]) -> None:
        self._case_id = case_id
        self._import_btn.setEnabled(case_id is not None)
        self.refresh()

    def refresh(self) -> None:
        self._rows = (
            self._manager.list_evidence(self._case_id, include_archived=True)
            if self._case_id else []
        )
        self._apply_filter()

    # -- rendering ------------------------------------------
    def _verify_status(self, evidence_id: int) -> tuple[str, str, Optional[str]]:
        """Return (status_key, display_text, severity_key)."""
        last = self._manager.last_verification(evidence_id)
        if last is None:
            return _VERIFY_NONE, "not verified", None
        if last.event_type == "VERIFICATION_FAILED":
            style = theme.severity_style("CRITICAL")
            return _VERIFY_FAILED, f"{style.icon} FAILED  {last.timestamp}", "CRITICAL"
        style = theme.severity_style("INFO")
        return _VERIFY_OK, f"{style.icon} OK  {last.timestamp}", "INFO"

    def _apply_filter(self) -> None:
        self._table.setRowCount(0)
        if self._case_id is None:
            self._empty.setVisible(True)
            return

        show_archived = self._filter.toggle("archived")
        visible = []
        for ev in self._rows:
            if ev.is_archived and not show_archived:
                continue
            status_key, verify_text, severity = self._verify_status(ev.evidence_id)
            analysis = self._manager.evidence_analysis_status(ev.evidence_id)
            if not self._filter.matches(
                [ev.file_name, ev.sha256 or "", ev.evidence_type],
                {"type": ev.evidence_type, "verify": status_key, "analysis": analysis},
            ):
                continue
            visible.append((ev, verify_text, severity, analysis))

        self._empty.setVisible(not visible)
        self._empty.setText(
            "No evidence imported for this case yet."
            if not self._rows
            else "No evidence matches the current filter."
        )
        self._table.setRowCount(len(visible))

        mono = theme.mono_font()
        faint = QColor(theme.palette().text_faint)
        for r, (ev, verify_text, severity, analysis) in enumerate(visible):
            badge_text, badge_severity = _ANALYSIS_BADGE.get(analysis, (analysis, None))
            values = [
                ev.evidence_type,
                ev.file_name + ("  [ARCHIVED]" if ev.is_archived else ""),
                badge_text,
                _human_size(ev.size_bytes),
                ev.sha256_short,
                ev.imported_at,
                verify_text,
            ]
            for c, value in enumerate(values):
                item = QTableWidgetItem(value)
                if value:
                    item.setToolTip(value)   # secondary aid for a column too narrow to read
                if c in _MONO_COLUMNS:
                    item.setFont(mono)
                if c == 0:
                    item.setData(_EVIDENCE_ID_ROLE, ev.evidence_id)
                if ev.is_archived:
                    item.setForeground(faint)
                elif c == _COL_VERIFY and severity is not None:
                    item.setForeground(QColor(theme.severity_color(severity)))
                elif c == _COL_ANALYSIS:
                    if badge_severity is not None:
                        item.setForeground(QColor(theme.severity_color(badge_severity)))
                    elif analysis == "NOT_ANALYZED":
                        item.setForeground(faint)
                    item.setToolTip(
                        "This evidence item has analysis results."
                        if analysis == "ANALYZED" else
                        "Analysis was attempted but produced no results — open the "
                        "item to see why." if analysis == "FAILED" else
                        "An analysis is running for this item." if analysis == "RUNNING"
                        else "Never analyzed. Case-level views (Timeline, IOCs, Risk, "
                             "Attack Chain) contain nothing from this item until it is."
                    )
                self._table.setItem(r, c, item)

        self._table.resizeColumnsToContents()
        self._sync_buttons()

    # -- selection -----------------------------------------
    def _selected_evidence_id(self) -> Optional[int]:
        items = self._table.selectedItems()
        if not items:
            return None
        return self._table.item(items[0].row(), 0).data(_EVIDENCE_ID_ROLE)

    def _selected_evidence(self) -> Optional[Evidence]:
        ev_id = self._selected_evidence_id()
        return next((e for e in self._rows if e.evidence_id == ev_id), None)

    def _sync_buttons(self) -> None:
        ev = self._selected_evidence()
        self._details_btn.setEnabled(ev is not None)
        self._archive_btn.setEnabled(ev is not None)
        self._archive_btn.setText(
            "Unarchive" if (ev is not None and ev.is_archived) else "Archive"
        )
        pending = self.pending_count()
        self._analyze_all_btn.setEnabled(pending > 0)
        self._analyze_all_btn.setText(
            f"Analyze All Evidence ({pending})" if pending else "Analyze All Evidence"
        )

    def pending_count(self) -> int:
        """Evidence items in this case with no analysis results yet."""
        if self._case_id is None:
            return 0
        return self._manager.case_analysis_status(self._case_id)["pending"]

    # -- analyse every not-yet-analysed item --------------------
    def _on_analyze_all(self) -> None:
        if self._case_id is None:
            return
        status = self._manager.case_analysis_status(self._case_id)
        if status["pending"] == 0:
            return
        confirm = QMessageBox.question(
            self,
            "Analyze all evidence",
            f"Run the matching analyzer on {status['pending']} evidence item(s) "
            f"that have no results yet?\n\n"
            f"Already-analyzed items ({status['analyzed']}) are skipped. Each item "
            "is verified before it is analyzed, exactly as when you run it "
            "yourself, and a failure on one does not stop the others.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        self._analyze_all_btn.setEnabled(False)
        self._worker = run_job(
            self, AnalyzeAllWorker(self._manager, self._case_id),
            title="Analyze all evidence",
            on_cleanup=self.refresh,
            on_success=lambda _r: None,
            completion_title="Analysis finished",
            completion_message=self._analyze_all_message,
            error_title="Analyze all evidence failed",
        )

    @staticmethod
    def _analyze_all_message(results) -> Completion:
        done = [r for r in results if r["status"] == "done"]
        failed = [r for r in results if r["status"] == "failed"]
        skipped = [r for r in results if r["status"] == "skipped"]
        lines = [f"Analyzed {len(done)} item(s); skipped {len(skipped)}; "
                 f"failed {len(failed)}."]
        for r in done + failed:
            lines.append(f"  • {r['evidence_type']} {r['file_name']}: {r['detail']}")
        if skipped:
            lines.append("Skipped: " + ", ".join(
                f"{r['file_name']} ({r['detail']})" for r in skipped))
        return Completion("\n".join(lines), ok=not failed)

    def _open_selected(self) -> None:
        evidence_id = self._selected_evidence_id()
        if evidence_id is None:
            return
        dialog = EvidenceDetailDialog(self._manager, evidence_id, self)
        dialog.exec()
        self.refresh()

    def _on_archive_toggle(self) -> None:
        ev = self._selected_evidence()
        if ev is None:
            return
        if ev.is_archived:
            self._manager.unarchive_evidence(ev.evidence_id)
        else:
            confirm = QMessageBox.question(
                self,
                "Archive evidence",
                f"Archive '{ev.file_name}'?\n\n"
                "It will be hidden from this list by default. The stored file "
                "and its hashes are NOT touched, nothing is deleted, and a "
                "chain-of-custody event is recorded. You can unarchive it at "
                "any time.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
            self._manager.archive_evidence(ev.evidence_id)
        self.refresh()

    # -- import --------------------------------------------
    def _on_import(self) -> None:
        if self._case_id is None:
            return
        request = ImportEvidenceDialog.get_import_request(self)
        if request is None:
            return

        progress = QProgressDialog("Importing evidence…", None, 0, 100, self)
        progress.setWindowTitle("Import Evidence")
        progress.setWindowModality(Qt.WindowModality.WindowModal)
        progress.setAutoClose(False)
        progress.setAutoReset(False)
        progress.setMinimumDuration(0)
        progress.setValue(0)

        worker = ImportWorker(
            self._manager,
            self._case_id,
            request["source_path"],
            request["evidence_type"],
            request["acquisition"],
        )
        self._worker = worker

        def on_progress(done: int, total: int, phase: str) -> None:
            pct = percent(done, total)
            progress.setLabelText(f"{phase}… {pct}%")
            progress.setValue(pct)

        def cleanup() -> None:
            close_progress(progress)
            self._worker = None

        def on_ok(evidence) -> None:
            cleanup()
            self.refresh()
            notify.success(
                self,
                "Evidence imported",
                f"{evidence.file_name} imported and verified.\n"
                f"SHA-256: {evidence.sha256}",
            )

        def on_fail(msg: str) -> None:
            cleanup()
            self.refresh()
            notify.failure(self, "Import failed", msg)

        def on_cancelled() -> None:
            cleanup()
            self.refresh()

        def on_duplicate(info) -> None:
            # info is a DuplicateEvidenceInfo -- read-only, no DB access here
            answer = QMessageBox.question(
                self,
                "Duplicate evidence",
                info.message(),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            worker.provide_duplicate_decision(answer == QMessageBox.StandardButton.Yes)

        worker.progress.connect(on_progress)
        worker.succeeded.connect(on_ok)
        worker.failed.connect(on_fail)
        worker.cancelled.connect(on_cancelled)
        worker.duplicate_found.connect(on_duplicate)
        thread_registry.start(worker)
