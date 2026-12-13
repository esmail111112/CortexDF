"""Modal dialog for collecting the fields needed to create a case."""

from __future__ import annotations

from typing import Optional

from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QVBoxLayout,
)

from app.ui import theme


class NewCaseDialog(QDialog):
    def __init__(self, parent=None, *, default_investigator: str = "") -> None:
        super().__init__(parent)
        self.setWindowTitle("New Case")
        self.setModal(True)
        theme.make_dialog_resizable(self, min_width=460, min_height=340)

        self._title = QLineEdit()
        self._title.setPlaceholderText("e.g. Compromised web server - ACME")
        self._investigator = QLineEdit(default_investigator)
        self._description = QPlainTextEdit()
        self._description.setPlaceholderText("Optional summary / scope notes")
        self._description.setTabChangesFocus(True)

        form = QFormLayout()
        form.addRow("Title *", self._title)
        form.addRow("Investigator *", self._investigator)
        form.addRow("Description", self._description)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        if not self._title.text().strip():
            QMessageBox.warning(self, "Missing field", "Title is required.")
            return
        if not self._investigator.text().strip():
            QMessageBox.warning(self, "Missing field", "Investigator is required.")
            return
        self.accept()

    def values(self) -> dict:
        return {
            "title": self._title.text().strip(),
            "investigator_name": self._investigator.text().strip(),
            "description": self._description.toPlainText().strip(),
        }

    @classmethod
    def get_case_details(
        cls, parent=None, *, default_investigator: str = ""
    ) -> Optional[dict]:
        dialog = cls(parent, default_investigator=default_investigator)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            return dialog.values()
        return None
