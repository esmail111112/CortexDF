"""'Not everything has been analysed' notice for the case-level views.

Timeline, IOCs, Risk & MITRE and the Attack Chain are built from whatever
evidence has actually been analysed. In a case with several evidence items it
is easy to analyse one, look at the case-level views, and read them as the
whole picture. This strip says plainly how many items are still unanalysed.

Dismissible per view (the investigator has seen it) but never sticky: if the
number changes -- another item analysed, or new evidence imported -- it comes
back, because the sentence it is making is now a different one.
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QToolButton, QWidget

from app.ui import theme

__all__ = ["IncompleteAnalysisNotice"]


class IncompleteAnalysisNotice(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._dismissed_text: Optional[str] = None
        self._text = ""

        p = theme.palette()
        self.setObjectName("IncompleteNotice")
        self.setStyleSheet(
            f"#IncompleteNotice {{ background: {p.warning_bg}; "
            f"border: 1px solid {theme.severity_color('WARNING')}; "
            f"border-radius: 6px; }}"
        )
        self.label = QLabel()
        self.label.setWordWrap(True)
        self.label.setStyleSheet(f"color: {p.text_primary}; font-weight: {theme.WEIGHT.semibold};")

        self._dismiss = QToolButton()
        self._dismiss.setText("✕")
        self._dismiss.setToolTip("Dismiss (returns if the number changes)")
        self._dismiss.setAutoRaise(True)
        self._dismiss.clicked.connect(self._on_dismiss)

        row = QHBoxLayout(self)
        row.setContentsMargins(10, 6, 6, 6)
        row.setSpacing(theme.SPACING.S)
        row.addWidget(QLabel(theme.severity_style("WARNING").icon))
        row.addWidget(self.label, stretch=1)
        row.addWidget(self._dismiss, alignment=Qt.AlignmentFlag.AlignTop)
        self.setVisible(False)

    # -- API -------------------------------------------------------
    def set_notice(self, text: Optional[str]) -> None:
        """``text`` is ``CaseManager.unanalyzed_notice(case_id)`` (None = complete)."""
        self._text = text or ""
        if not text:
            self.setVisible(False)
            return
        self.label.setText(text)
        self.setVisible(text != self._dismissed_text)

    @property
    def is_dismissed(self) -> bool:
        return bool(self._text) and self._text == self._dismissed_text

    def _on_dismiss(self) -> None:
        self._dismissed_text = self._text
        self.setVisible(False)
