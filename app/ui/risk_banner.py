"""The Risk Score banner -- the score number, its band, and the mandatory
prioritisation-aid disclaimer, as one unit.

Built once here and shared by the "Risk & MITRE" tab and the Overview triage
dashboard. The project brief requires the score is never shown without the
disclaimer right next to it, so there must be exactly one implementation of
"how the score looks".
"""

from __future__ import annotations

from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget

from app.core.case_manager import RISK_DISCLAIMER
from app.ui import theme

# band -> shared severity colour key. The score's own band is deliberately never
# called "critical"; HIGH borrows the critical colour purely as a visual cue.
_BAND_COLOR = {
    "LOW": "info",
    "MODERATE": "info",
    "ELEVATED": "warning",
    "HIGH": "critical",
}


def band_color(band: Optional[str]) -> str:
    """The Risk & MITRE panel's colour for a band -- reused anywhere a band is
    shown (the triage dashboard's cards), so there is one mapping, not two."""
    return theme.severity_color(_BAND_COLOR.get((band or "").upper(), "info"))


class RiskScoreBanner(QWidget):
    """Score number + band + the mandatory disclaimer box.

    Call :meth:`set_score` with a ``RiskResult`` (``.total_score`` / ``.band``)
    or ``None`` for the not-yet-computed placeholder.
    """

    def __init__(self, parent=None) -> None:
        super().__init__(parent)

        # The score number carries the band colour, exactly as it does on a
        # dashboard card. It used to be plain white here and coloured there, so
        # the same value looked like two different things on two screens.
        self.score_num = QLabel("—")
        self.score_num.setStyleSheet(theme.label_css(
            color=theme.palette().text_secondary, size=theme.TYPE.display,
            weight=theme.WEIGHT.heavy))
        self.band_lbl = QLabel("")
        self.band_lbl.setStyleSheet(theme.label_css(
            color=theme.palette().text_secondary, size=theme.TYPE.h1,
            weight=theme.WEIGHT.bold))

        self.disclaimer = QLabel(RISK_DISCLAIMER)
        self.disclaimer.setWordWrap(True)
        p = theme.palette()
        self.disclaimer.setStyleSheet(
            f"color: {p.text_primary}; background: {p.warning_bg}; "
            f"border: 1px solid {theme.severity_color('WARNING')}; "
            f"border-left: 4px solid {theme.severity_color('WARNING')}; "
            f"border-radius: {theme.RADIUS.md}px; padding: 9px 12px; "
            f"font-weight: {theme.WEIGHT.semibold};"
        )

        row = QHBoxLayout()
        row.addWidget(self.score_num)
        row.addWidget(self.band_lbl)
        row.addStretch(1)

        col = QVBoxLayout(self)
        col.setContentsMargins(0, 0, 0, 0)
        col.addLayout(row)
        col.addWidget(self.disclaimer)

    def set_score(self, result) -> None:
        muted = theme.palette().text_secondary
        if result is None:
            self.score_num.setText("—")
            self.band_lbl.setText("")
            for widget, size in ((self.score_num, theme.TYPE.display),
                                 (self.band_lbl, theme.TYPE.h1)):
                widget.setStyleSheet(theme.label_css(
                    color=muted, size=size, weight=theme.WEIGHT.heavy))
            return
        color = band_color(result.band)
        self.score_num.setText(str(result.total_score))
        self.score_num.setStyleSheet(theme.label_css(
            color=color, size=theme.TYPE.display, weight=theme.WEIGHT.heavy))
        self.band_lbl.setText(result.band)
        self.band_lbl.setStyleSheet(theme.label_css(
            color=color, size=theme.TYPE.h1, weight=theme.WEIGHT.heavy))
