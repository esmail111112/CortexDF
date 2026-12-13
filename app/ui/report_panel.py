"""Case-level "Report" tab (Stage 8, Part A).

Generate a versioned HTML report, or export it as PDF (1.0.9: laid out by the
app's own Qt text engine -- see app/core/report_pdf.py). Neither ever overwrites
a previous version, and every generation is a REPORT_GENERATED custody event.
List the prior versions and open any of them. A staleness banner appears if the
case's derived data (timeline / IOCs / risk score) was built before a later
analysis run -- the same warning the report itself embeds.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager
from app.ui import theme
from app.ui.analysis_run import run_job
from app.ui.export_import import run_export_dialog
from app.ui.notify import Completion
from app.ui.results_table import ResultsTable
from app.ui.workers import ReportWorker


class ReportPanel(QWidget):
    def __init__(self, manager: CaseManager, case_id: Optional[str] = None, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._worker: Optional[ReportWorker] = None

        self._gen_btn = QPushButton("Generate HTML Report")
        self._gen_btn.setDefault(True)
        self._gen_btn.setToolTip("A new, self-contained HTML version of the case report.")
        self._gen_btn.clicked.connect(lambda: self._generate("HTML"))
        self._pdf_btn = QPushButton("Export as PDF")
        self._pdf_btn.setToolTip(
            "A new PDF version of the case report (A4, page numbers, case ID and "
            "generation time on every page), with its HTML twin beside it.")
        self._pdf_btn.clicked.connect(lambda: self._generate("PDF"))
        self._open_btn = QPushButton("Open selected version")
        self._open_btn.clicked.connect(self._open_selected)
        self._open_btn.setEnabled(False)
        self._export_btn = QPushButton("Export case (.cortexdf)")
        self._export_btn.clicked.connect(self._export_case)

        top = QHBoxLayout()
        top.addWidget(self._gen_btn)
        top.addWidget(self._pdf_btn)
        top.addWidget(self._open_btn)
        top.addStretch(1)
        top.addWidget(self._export_btn)

        self._stale_lbl = QLabel()
        self._stale_lbl.setWordWrap(True)
        self._stale_lbl.setVisible(False)
        p = theme.palette()
        self._stale_lbl.setStyleSheet(
            f"color: {p.text_primary}; background: {p.warning_bg}; "
            f"border: 1px solid {theme.severity_color('WARNING')}; "
            f"border-radius: 6px; padding: 8px 10px; font-weight: {theme.WEIGHT.semibold};"
        )

        self._table = ResultsTable(
            ["Version", "Generated (UTC)", "Format", "Snapshot", "File"],
            mono_cols=(0, 1, 4),
            placeholder="Filter report versions…",
        )
        self._table.table.itemSelectionChanged.connect(
            lambda: self._open_btn.setEnabled(bool(self._table.table.selectedItems()))
        )
        self._table.table.itemDoubleClicked.connect(lambda *_: self._open_selected())

        layout = QVBoxLayout(self)
        layout.setSpacing(theme.SPACING.M)
        layout.addLayout(top)
        layout.addWidget(self._stale_lbl)
        layout.addWidget(self._table, stretch=1)

        self._reload()

    def set_case(self, case_id: Optional[str]) -> None:
        self._case_id = case_id
        self._reload()

    def _export_case(self) -> None:
        if self._case_id is not None:
            run_export_dialog(self, self._manager, self._case_id)
            self._reload()

    # -- state --------------------------------------------------
    def _reload(self) -> None:
        m, cid = self._manager, self._case_id
        self._gen_btn.setEnabled(cid is not None)
        self._pdf_btn.setEnabled(cid is not None)
        self._export_btn.setEnabled(cid is not None)

        if cid is None:
            self._stale_lbl.setVisible(False)
            self._table.set_records([])
            return

        corr_stale = m.correlation_is_stale(cid)
        risk_stale = m.risk_is_stale(cid)
        if corr_stale or risk_stale:
            bits = []
            if corr_stale:
                bits.append("the timeline / IOCs were built before a later analysis run")
            if risk_stale:
                bits.append("the risk score was computed before a later change to its inputs")
            self._stale_lbl.setText(
                "⚠ This case's derived data is stale (" + "; ".join(bits) + "). "
                "A report generated now will say so, and its IOC / timeline / MITRE "
                "/ risk sections may be out of date. Re-run Normalization and Risk "
                "Scoring first for an up-to-date report."
            )
            self._stale_lbl.setVisible(True)
        else:
            self._stale_lbl.setVisible(False)

        records = []
        for r in m.list_reports(cid):
            records.append((
                [f"v{r.report_id}", r.generated_at, r.format,
                 "STALE at gen" if r.was_stale else "current",
                 Path(r.file_path).name],
                [str(r.report_id), r.generated_at, r.format, Path(r.file_path).name],
                {},
            ))
        self._table.set_records(records)

    def _selected_report(self):
        items = self._table.table.selectedItems()
        if not items:
            return None
        vid = self._table.table.item(items[0].row(), 0).text().lstrip("v")
        try:
            return self._manager.get_report(int(vid))
        except (ValueError, TypeError):
            return None

    def _open_selected(self) -> None:
        row = self._selected_report()
        if row is None:
            return
        path = Path(row.file_path)
        if not path.exists():
            QMessageBox.warning(self, "File missing",
                                f"The report file is no longer on disk:\n{path}")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    # -- generate ---------------------------------------------
    def _generate(self, fmt: str = "HTML") -> None:
        if self._case_id is None:
            return
        m, cid = self._manager, self._case_id
        if m.correlation_is_stale(cid) or m.risk_is_stale(cid):
            ans = QMessageBox.question(
                self, "Derived data is stale",
                "The timeline / IOCs / risk score for this case were built before "
                "a later analysis run. Generate the report anyway?\n\n"
                "(The report will be marked STALE and will carry a warning.)",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return

        self._gen_btn.setEnabled(False)
        self._pdf_btn.setEnabled(False)
        self._worker = run_job(
            self, ReportWorker(m, cid, fmt),
            title="Export as PDF" if fmt == "PDF" else "Generate Report",
            on_cleanup=self._reload,
            on_success=lambda _row: None,
            completion_title="Report generated",
            completion_message=lambda row: Completion(
                f"Version v{row.report_id} ({row.format}) written to:\n{row.file_path}"
                + ("\n\nNOTE: derived data was STALE at generation time."
                   if row.was_stale else ""),
                ok=not row.was_stale,
            ),
            error_title="Could not generate report",
        )
