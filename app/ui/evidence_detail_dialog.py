"""Full detail for one evidence item: Overview + the analysis tab for its
type (RAM / Disk / Log / Network Analysis).

The verification result is shown as a :class:`FindingCard` (the shared model),
not a one-off pass/fail label. Critical findings are visually unmissable.
"""

from __future__ import annotations

from typing import Optional, Tuple

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QProgressDialog,
    QPushButton,
    QScrollArea,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

# Remember the analysis dialog's size (w, h) and top-left (x, y) for the rest of
# this app run. Deliberately process-lived only -- not persisted across restarts
# (see the UI brief: "nice-to-have only, don't over-invest").
_SESSION_GEOMETRY: Optional[Tuple[int, int, int, int]] = None

from app.core.case_manager import CaseManager
from app.core.integrity_validator import VerificationPhase
from app.ui import notify, theme
from app.ui import thread_registry
from app.ui.analysis_run import close_progress
from app.ui.disk_analysis_panel import DiskAnalysisPanel
from app.ui.finding_card import FindingCard
from app.ui.log_analysis_panel import LogAnalysisPanel
from app.ui.network_analysis_panel import NetworkAnalysisPanel
from app.ui.progress_util import percent
from app.ui.ram_analysis_panel import RamAnalysisPanel
from app.ui.workers import VerifyWorker


def _text(value: str) -> QLabel:
    """Narrative / label text (sans-serif, selectable)."""
    lbl = QLabel(value)
    lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    lbl.setWordWrap(True)
    return lbl


def _data(value: str) -> QLabel:
    """Technical value to verify/compare (monospace)."""
    lbl = _text(value)
    lbl.setFont(theme.mono_font())
    return lbl


class EvidenceDetailDialog(QDialog):
    def __init__(self, manager: CaseManager, evidence_id: int, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id
        self._worker: VerifyWorker | None = None

        evidence = manager.get_evidence(evidence_id)
        self._evidence_type = evidence.evidence_type if evidence else ""

        self.setWindowTitle(f"Evidence #{evidence_id}")
        self.setModal(True)

        # Full window controls: the OS-standard minimize / maximize / resize
        # affordances, not just a close box. QDialog defaults to a fixed thin
        # frame on Windows, which is what made this window feel un-resizable.
        self.setWindowFlags(
            self.windowFlags()
            | Qt.WindowType.WindowMinimizeButtonHint
            | Qt.WindowType.WindowMaximizeButtonHint
        )
        self.setSizeGripEnabled(True)
        self.setMinimumSize(820, 600)
        if _SESSION_GEOMETRY is not None:
            x, y, w, h = _SESSION_GEOMETRY
            self.resize(w, h)
            self.move(x, y)
        else:
            self.resize(1080, 760)

        self._tabs = QTabWidget()
        self._tabs.addTab(self._build_overview_tab(), "Overview")
        if self._evidence_type == "RAM":
            self._ram_panel = RamAnalysisPanel(manager, evidence_id)
            self._tabs.addTab(self._ram_panel, "RAM Analysis")
        elif self._evidence_type == "Disk":
            self._disk_panel = DiskAnalysisPanel(manager, evidence_id)
            self._tabs.addTab(self._disk_panel, "Disk Analysis")
        elif self._evidence_type == "Logs":
            self._log_panel = LogAnalysisPanel(manager, evidence_id)
            self._tabs.addTab(self._log_panel, "Log Analysis")
        elif self._evidence_type == "Network":
            self._network_panel = NetworkAnalysisPanel(manager, evidence_id)
            self._tabs.addTab(self._network_panel, "Network Analysis")

        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        bottom = QHBoxLayout()
        bottom.addStretch(1)
        bottom.addWidget(close_btn)

        layout = QVBoxLayout(self)
        layout.addWidget(self._tabs, stretch=1)
        layout.addLayout(bottom)

        self._reload()

    def done(self, result: int) -> None:
        # Persist size/position for the next open in this session.
        global _SESSION_GEOMETRY
        _SESSION_GEOMETRY = (self.x(), self.y(), self.width(), self.height())
        super().done(result)

    # -- overview tab ------------------------------------------
    def _build_overview_tab(self) -> QWidget:
        self._meta_form = QFormLayout()
        meta_box = QGroupBox("Evidence")
        meta_box.setLayout(self._meta_form)

        self._acq_form = QFormLayout()
        acq_box = QGroupBox("Acquisition")
        acq_box.setLayout(self._acq_form)

        self._verify_btn = QPushButton("Verify now")
        self._verify_btn.clicked.connect(self._run_verify)
        verify_box = QGroupBox("Integrity")
        verify_layout = QVBoxLayout(verify_box)
        self._finding_holder = QWidget()
        self._finding_holder_layout = QVBoxLayout(self._finding_holder)
        self._finding_holder_layout.setContentsMargins(0, 0, 0, 0)
        verify_layout.addWidget(self._finding_holder)
        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        btn_row.addWidget(self._verify_btn)
        verify_layout.addLayout(btn_row)

        inner = QWidget()
        inner_layout = QVBoxLayout(inner)
        inner_layout.addWidget(meta_box)
        inner_layout.addWidget(acq_box)
        inner_layout.addWidget(verify_box)
        inner_layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(inner)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        return scroll

    # -- rendering --------------------------------------------
    def _clear_form(self, form: QFormLayout) -> None:
        while form.rowCount():
            form.removeRow(0)

    def _clear_layout(self, layout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

    def _reload(self) -> None:
        ev = self._manager.get_evidence(self._evidence_id)
        self._clear_form(self._meta_form)
        if ev is None:
            self._meta_form.addRow("", QLabel("evidence not found"))
            return

        self._meta_form.addRow("File name", _data(ev.file_name))
        self._meta_form.addRow("Type", _text(ev.evidence_type))
        self._meta_form.addRow("Size (bytes)", _data(f"{ev.size_bytes:,}"))
        self._meta_form.addRow("SHA-256", _data(ev.sha256 or ""))
        self._meta_form.addRow("Imported (UTC)", _data(ev.imported_at))
        self._meta_form.addRow("Imported from", _data(ev.source_path))
        self._meta_form.addRow("Stored original", _data(ev.stored_path))

        acq = self._manager.get_acquisition(self._evidence_id)
        self._clear_form(self._acq_form)
        if acq is None:
            self._acq_form.addRow("", QLabel("(no acquisition metadata recorded)"))
        else:
            self._acq_form.addRow("Tool", _text(acq.acquisition_tool or "-"))
            self._acq_form.addRow("Version", _data(acq.tool_version or "-"))
            self._acq_form.addRow("Acquired (UTC)", _data(acq.acquisition_time or "-"))
            self._acq_form.addRow("Source", _text(acq.source_description or "-"))

        self._render_finding()

    def _render_finding(self) -> None:
        self._clear_layout(self._finding_holder_layout)
        finding = self._manager.latest_integrity_finding(self._evidence_id)
        if finding is None:
            lbl = QLabel("Not verified yet.")
            lbl.setProperty("role", "muted")
            self._finding_holder_layout.addWidget(lbl)
            return
        expanded = finding.severity == "CRITICAL"
        self._finding_holder_layout.addWidget(
            FindingCard(finding, start_expanded=expanded)
        )

    # -- verify action ---------------------------------------
    def _run_verify(self) -> None:
        self._verify_btn.setEnabled(False)
        dlg = QProgressDialog("Verifying evidence…", None, 0, 100, self)
        dlg.setWindowTitle("Verify")
        dlg.setWindowModality(Qt.WindowModality.WindowModal)
        dlg.setAutoClose(False)
        dlg.setAutoReset(False)
        dlg.setValue(0)

        worker = VerifyWorker(self._manager, self._evidence_id, VerificationPhase.PRE_ANALYSIS)
        self._worker = worker

        def on_progress(done: int, total: int, phase: str) -> None:
            pct = percent(done, total)
            dlg.setLabelText(f"{phase}… {pct}%")
            dlg.setValue(pct)

        def cleanup() -> None:
            close_progress(dlg)
            self._verify_btn.setEnabled(True)
            self._worker = None

        def on_result(result) -> None:
            cleanup()
            self._reload()
            if result.passed:
                notify.success(
                    self, "Integrity OK",
                    f"SHA-256 matches the recorded value.\n{result.actual_sha256}",
                )
            else:
                notify.failure(
                    self,
                    "INTEGRITY FAILURE",
                    "This evidence file no longer matches its recorded SHA-256.\n\n"
                    f"Expected: {result.expected_sha256}\n"
                    f"Actual:   {result.actual_sha256 or '(unreadable / missing)'}\n\n"
                    "A VERIFICATION_FAILED custody event and a CRITICAL finding have "
                    "been recorded. The file has NOT been modified. Do not proceed "
                    "with analysis until this is resolved.",
                )

        def on_failed(msg: str) -> None:
            cleanup()
            notify.failure(self, "Verification error", msg)

        worker.progress.connect(on_progress)
        worker.finished_result.connect(on_result)
        worker.failed.connect(on_failed)
        thread_registry.start(worker)
