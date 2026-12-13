"""Reusable card widget that renders one :class:`Finding`.

Headline first (icon + severity + title, coloured from the shared theme), a
plain-language summary, and an expandable "Details" area showing the raw
technical backing in monospace. Every analysis stage from 3 on renders its
findings through this same widget.
"""

from __future__ import annotations

import json
import re
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFormLayout,
    QFrame,
    QLabel,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from app.core.findings import Finding
from app.ui import theme


_ZWSP = "​"
_LONG_TOKEN = re.compile(r"\S{25,}")


def _breakable(text: str, chunk: int = 20) -> str:
    """Display-only: give word-wrap a place to break long unbroken tokens.

    A finding title can quote an IOC verbatim -- a 2,400-character encoded
    command line is one "word", and QLabel only wraps at word boundaries, so
    the card became ~38,000 px wide. Zero-width spaces every ``chunk``
    characters let it wrap. Used only on labels that are not selectable; the
    selectable detail values keep their exact text for copying.
    """
    return _LONG_TOKEN.sub(
        lambda m: _ZWSP.join(m.group(0)[i:i + chunk]
                             for i in range(0, len(m.group(0)), chunk)),
        text or "",
    )


def _fmt_value(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, indent=2, sort_keys=True, default=str)
    return str(value)


class FindingCard(QFrame):
    def __init__(self, finding: Finding, parent=None, *, start_expanded: bool = False) -> None:
        super().__init__(parent)
        self._finding = finding
        style = theme.severity_style(finding.severity)
        p = theme.palette()

        self.setObjectName("FindingCard")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        # A 3px coloured edge on the reading side: severity is legible from the
        # scroll position alone, before any text is read.
        self.setStyleSheet(
            f"#FindingCard {{ border: 1px solid {style.color}; "
            f"border-left: 3px solid {style.color}; "
            f"border-radius: {theme.RADIUS.md}px; background: {style.bg}; }}"
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(4)

        # headline: "<icon> <SEVERITY>  <title>" -- never colour alone
        headline = QLabel(_breakable(f"{style.icon}  {style.label}    {finding.title}"))
        headline.setWordWrap(True)
        headline.setStyleSheet(theme.label_css(
            color=style.color, size=theme.TYPE.h2, weight=theme.WEIGHT.heavy))
        layout.addWidget(headline)

        if finding.summary:
            summary = QLabel(_breakable(finding.summary))
            summary.setWordWrap(True)
            summary.setStyleSheet(f"color: {p.text_primary};")
            layout.addWidget(summary)

        meta_bits = [finding.category]
        if finding.created_at:
            meta_bits.append(finding.created_at)
        if finding.source_reference:
            meta_bits.append(finding.source_reference)
        if finding.is_superseded:
            meta_bits.append(f"superseded by #{finding.superseded_by_id}")
        meta = QLabel("   ·   ".join(meta_bits))
        meta.setWordWrap(True)      # unwrapped, this mono line set an ~840 px card minimum
        meta.setProperty("role", "faint")
        meta.setStyleSheet(theme.label_css(
            color=p.text_faint, size=theme.TYPE.small))
        meta.setFont(theme.mono_font())
        layout.addWidget(meta)

        # -- expandable details --------------------------------
        self._toggle = QToolButton()
        self._toggle.setText("Details")
        self._toggle.setCheckable(True)
        self._toggle.setChecked(start_expanded)
        self._toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self._toggle.setArrowType(Qt.ArrowType.RightArrow)
        self._toggle.toggled.connect(self._on_toggled)
        layout.addWidget(self._toggle, alignment=Qt.AlignmentFlag.AlignLeft)

        self._details = QWidget()
        details_form = QFormLayout(self._details)
        details_form.setContentsMargins(8, 2, 4, 2)
        if finding.details:
            for key in sorted(finding.details):
                caption = QLabel(f"{key}")
                caption.setStyleSheet(f"color: {p.text_secondary};")
                text = _fmt_value(finding.details[key])
                value = QLabel(text)
                value.setWordWrap(True)
                # exact text (selectable, copyable) -- so no break characters;
                # instead it must not dictate the card's width: an unbreakable
                # value is clipped, with the whole value in the tooltip.
                value.setSizePolicy(QSizePolicy.Policy.Ignored,
                                    QSizePolicy.Policy.Preferred)
                if len(text) > 80:
                    value.setToolTip(text[:4000])
                value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                value.setFont(theme.mono_font())
                value.setStyleSheet(f"color: {p.text_primary};")
                details_form.addRow(caption, value)
        else:
            details_form.addRow("", QLabel("(no structured details)"))
        layout.addWidget(self._details)

        self._on_toggled(start_expanded)

    def _on_toggled(self, expanded: bool) -> None:
        self._details.setVisible(expanded)
        self._toggle.setArrowType(
            Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow
        )
