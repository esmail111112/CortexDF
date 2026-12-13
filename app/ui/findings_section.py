"""Shared 'Findings' zone for the analysis panels (RAM / Disk / Log / Network).

Findings are the point of an analysis run, so they get their own bordered,
titled area with a header that shows how many there are and the highest
severity present -- not a thin banner squeezed above the result tabs. The panel
drops this in one side of a splitter; the result tabs take the other.

Cards themselves are the existing :class:`~app.ui.finding_card.FindingCard`;
this is placement + ordering only. Findings render worst-first (CRITICAL,
then WARNING, then INFO), each sub-group by title, with CRITICAL/WARNING cards
starting expanded.
"""

from __future__ import annotations

from typing import Sequence

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QGroupBox,
    QLabel,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app.core.findings import Finding, FindingSeverity
from app.ui import theme
from app.ui.finding_card import FindingCard

__all__ = ["FindingsSection", "sort_findings"]


def sort_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Worst severity first, then by title. Shared so every panel orders alike."""
    return sorted(
        findings,
        key=lambda f: (-FindingSeverity.rank(f.severity), (f.title or "").lower()),
    )


class FindingsSection(QGroupBox):
    def __init__(self, *, empty_text: str = "No findings yet.", parent=None) -> None:
        super().__init__("Findings", parent)
        self._empty_text = empty_text

        self._box = QWidget()
        self._layout = QVBoxLayout(self._box)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(theme.SPACING.S)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self._box)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(theme.SPACING.S, theme.SPACING.M,
                                 theme.SPACING.S, theme.SPACING.S)
        outer.addWidget(scroll, stretch=1)

        self.set_findings([])

    def set_findings(self, findings: Sequence[Finding]) -> None:
        while self._layout.count():
            item = self._layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        ordered = sort_findings(findings)

        if not ordered:
            self.setTitle("Findings")
            lbl = QLabel(self._empty_text)
            lbl.setProperty("role", "muted")
            lbl.setWordWrap(True)
            self._layout.addWidget(lbl)
            self._layout.addStretch(1)
            return

        highest = max(ordered, key=lambda f: FindingSeverity.rank(f.severity)).severity
        icon = theme.severity_style(highest).icon
        self.setTitle(f"{icon}  Findings ({len(ordered)})")

        for f in ordered:
            self._layout.addWidget(
                FindingCard(f, start_expanded=(f.severity in (
                    FindingSeverity.CRITICAL, FindingSeverity.WARNING)))
            )
        self._layout.addStretch(1)
