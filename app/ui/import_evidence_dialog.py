"""Dialog to collect everything the importer needs for one evidence file."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from app.core.models import EVIDENCE_TYPES, AcquisitionInput
from app.core.utils import utcnow_iso
from app.ui import theme


class ImportEvidenceDialog(QDialog):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Import Evidence")
        self.setModal(True)
        theme.make_dialog_resizable(self, min_width=560, min_height=480)

        self._source = QLineEdit()
        self._source.setPlaceholderText(
            "Path to the evidence file (or a folder, e.g. several exported logs)"
        )
        self._source.setFont(theme.mono_font())
        browse_file = QPushButton("Browse file...")
        browse_file.clicked.connect(self._pick_file)
        browse_folder = QPushButton("Browse folder...")
        browse_folder.setToolTip(
            "For evidence made of several files -- Logs (e.g. System.evtx + a Sysmon "
            "export + pfirewall.log) or Network (several .pcap / .pcapng files): the "
            "folder is zipped into one hashed original."
        )
        browse_folder.clicked.connect(self._pick_folder)
        source_row = QHBoxLayout()
        source_row.addWidget(self._source, stretch=1)
        source_row.addWidget(browse_file)
        source_row.addWidget(browse_folder)

        self._type = QComboBox()
        self._type.addItems(EVIDENCE_TYPES)

        self._tool = QLineEdit()
        self._tool.setPlaceholderText("e.g. FTK Imager, dd, Magnet RAM Capture")
        self._tool_version = QLineEdit()
        self._acq_time = QLineEdit(utcnow_iso())
        self._acq_time.setToolTip("ISO-8601 UTC; defaults to now")
        self._acq_time.setFont(theme.mono_font())
        self._source_desc = QPlainTextEdit()
        self._source_desc.setPlaceholderText(
            "Free text: machine, owner, how/where acquired, case notes"
        )
        self._source_desc.setTabChangesFocus(True)

        form = QFormLayout()
        form.addRow("Evidence file/folder *", source_row)
        form.addRow("Evidence type *", self._type)
        form.addRow("Acquisition tool", self._tool)
        form.addRow("Tool version", self._tool_version)
        form.addRow("Acquisition time", self._acq_time)
        form.addRow("Source description", self._source_desc)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Import")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)

    # -- helpers ---------------------------------------------------
    def _pick_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select evidence file")
        if path:
            self._source.setText(path)

    def _pick_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select evidence folder")
        if path:
            self._source.setText(path)

    def _on_accept(self) -> None:
        path = self._source.text().strip()
        if not path:
            QMessageBox.warning(self, "Missing field", "Choose an evidence file or folder.")
            return
        p = Path(path)
        if not p.is_file() and not p.is_dir():
            QMessageBox.warning(self, "Not found", f"Not found: {path}")
            return
        self.accept()

    # -- results -------------------------------------------------
    def source_path(self) -> str:
        return self._source.text().strip()

    def evidence_type(self) -> str:
        return self._type.currentText()

    def acquisition(self) -> AcquisitionInput:
        return AcquisitionInput(
            acquisition_tool=self._tool.text().strip(),
            tool_version=self._tool_version.text().strip(),
            acquisition_time=self._acq_time.text().strip(),
            source_description=self._source_desc.toPlainText().strip(),
        )

    @classmethod
    def get_import_request(cls, parent=None) -> Optional[dict]:
        dialog = cls(parent)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        return {
            "source_path": dialog.source_path(),
            "evidence_type": dialog.evidence_type(),
            "acquisition": dialog.acquisition(),
        }
