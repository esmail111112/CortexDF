"""One case, as a card on the triage dashboard.

The card answers, in reading order, the questions an investigator opens the app
with: which case is this, how bad does it look, what was the worst thing found,
and how current is that picture.

Two badge families sit on a card and they must never be confused:
  * the RISK BAND badge reuses the Risk & MITRE panel's exact colours
    (``risk_banner.band_color``), because it means the same thing there;
  * the STATUS badge uses ``theme.status_style`` -- a neutral blue/slate family
    that deliberately avoids severity red/amber/green, because workflow stage
    says nothing about risk.

A case with no risk score says "Not yet assessed" rather than borrowing a band
it has not earned.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFontMetrics
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.core.case_summary import CaseSummary
from app.core.models import CaseStatus
from app.ui import theme
from app.ui.risk_banner import band_color

__all__ = ["CaseCard", "ElidingLabel", "NOT_ASSESSED_TEXT"]

NOT_ASSESSED_TEXT = "Not yet assessed"
_ARCHIVED_TEXT = "ARCHIVED"


# Smallest a one-line label may be squeezed to before it stops shrinking.
_MIN_TEXT_WIDTH = 80


class ElidingLabel(QLabel):
    """A single-line label that shrinks instead of pinning its parent wide.

    A QLabel with word-wrap off reports its FULL text width as its minimum
    size, so one long finding title sets the minimum width of the card, the
    dashboard and the whole left pane -- measured at 1,356 px for a real
    finding title, against a card that wants to sit at ~440. The full text
    stays in :attr:`full_text` and in the tooltip; only what is drawn is
    elided. Same defect class as the IOC panel's 31,674 px Value column.
    """

    def __init__(self, text: str = "", parent=None) -> None:
        super().__init__(parent)
        self.full_text = ""
        self.setWordWrap(False)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.setMinimumWidth(_MIN_TEXT_WIDTH)
        self.setText(text)

    def setText(self, text: str) -> None:       # noqa: N802 (Qt naming)
        self.full_text = text or ""
        if not self.toolTip():
            self.setToolTip(self.full_text)
        self._elide()

    def _elide(self) -> None:
        width = max(self.width(), _MIN_TEXT_WIDTH)
        metrics = QFontMetrics(self.font())
        QLabel.setText(self, metrics.elidedText(
            self.full_text, Qt.TextElideMode.ElideRight, width))

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._elide()


def _badge(text: str, fg: str, bg: str, *, bold: bool = True) -> QLabel:
    label = QLabel(text)
    label.setStyleSheet(
        f"color: {fg}; background: {bg}; "
        f"border-radius: {theme.RADIUS.sm}px; padding: 2px 8px; "
        f"font-weight: {theme.WEIGHT.bold if bold else theme.WEIGHT.medium}; "
        f"font-size: {theme.TYPE.small}pt;"
    )
    label.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
    return label


class CaseCard(QFrame):
    """A single case tile. Click selects, double-click opens, right-click acts."""

    clicked = Signal(str)            # case_id
    activated = Signal(str)          # case_id (double-click)
    context_menu_requested = Signal(str, object)   # case_id, global QPoint

    def __init__(self, summary: CaseSummary, parent=None) -> None:
        super().__init__(parent)
        self.summary = summary
        self.case_id = summary.case_id
        self._selected = False
        self._hovered = False

        self.setObjectName("CaseCard")
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(
            lambda pos: self.context_menu_requested.emit(
                self.case_id, self.mapToGlobal(pos)))
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        p = theme.palette()
        mono = theme.mono_font()

        # -- row 1: identity + badges ----------------------------------
        # The case id is the card's identity and must not be the thing that
        # gives way when space is tight -- it was rendering as "CASE-2026-..."
        # on a 540 px card with room to spare, because an ElidingLabel offers no
        # width of its own. Reserve exactly the width of a full case id and let
        # the title (which is genuinely variable length) do the eliding.
        self._id_lbl = ElidingLabel(summary.case_id)
        self._id_lbl.setFont(mono)
        self._id_lbl.setMinimumWidth(
            QFontMetrics(mono).horizontalAdvance("CASE-0000-0000") + 2)
        self._id_lbl.setStyleSheet(theme.label_css(
            color=p.text_secondary, size=theme.TYPE.small,
            weight=theme.WEIGHT.bold))

        status = summary.status or CaseStatus.OPEN
        tone = theme.status_style(status)
        self._status_badge = _badge(CaseStatus.label(status), tone.fg, tone.bg)
        self._status_badge.setToolTip(
            f"Workflow status: {CaseStatus.label(status)}. This is where the "
            "case sits in your process — it is not a risk assessment.")

        badges = QHBoxLayout()
        badges.setSpacing(theme.SPACING.XS)
        badges.addWidget(self._id_lbl)
        badges.addStretch(1)
        badges.addWidget(self._status_badge)
        if summary.is_archived:
            archived = _badge(_ARCHIVED_TEXT, p.text_faint, p.bg_hover, bold=False)
            archived.setToolTip(
                "Archived: hidden from the default case list. Reversible; "
                "nothing was deleted.")
            badges.addWidget(archived)

        # -- row 2: title + investigator -------------------------------
        self._title_lbl = ElidingLabel(summary.title or "(untitled)")
        self._title_lbl.setStyleSheet(theme.label_css(
            color=p.text_primary, size=theme.TYPE.h2,
            weight=theme.WEIGHT.semibold))
        self._who_lbl = QLabel(summary.investigator_name or "—")
        self._who_lbl.setStyleSheet(theme.label_css(
            color=p.text_secondary, size=theme.TYPE.small))

        # -- the risk block, right-hand side ---------------------------
        self._risk_box = self._build_risk_box(summary)

        head = QGridLayout()
        head.setContentsMargins(0, 0, 0, 0)
        head.setHorizontalSpacing(theme.SPACING.M)
        head.setVerticalSpacing(2)
        head.addLayout(badges, 0, 0)
        head.addWidget(self._title_lbl, 1, 0)
        head.addWidget(self._who_lbl, 2, 0)
        head.addWidget(self._risk_box, 0, 1, 3, 1, Qt.AlignmentFlag.AlignTop)
        head.setColumnStretch(0, 1)

        # -- the one-line headline finding -----------------------------
        self._finding_lbl = ElidingLabel()
        self._finding_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._render_top_finding(summary, p)

        # -- footer: evidence + freshness ------------------------------
        self._meta_lbl = ElidingLabel(self._meta_text(summary))
        self._meta_lbl.setStyleSheet(theme.label_css(
            color=p.text_faint, size=theme.TYPE.small))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(theme.SPACING.M, theme.SPACING.M,
                                  theme.SPACING.M, theme.SPACING.M)
        layout.setSpacing(theme.SPACING.XS)
        layout.addLayout(head)
        layout.addWidget(self._finding_lbl)
        layout.addWidget(self._meta_lbl)

        self._apply_frame_style()

    # -- pieces ---------------------------------------------------------
    def _build_risk_box(self, summary: CaseSummary) -> QWidget:
        p = theme.palette()
        box = QWidget()
        col = QVBoxLayout(box)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(0)
        col.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)

        if not summary.is_assessed:
            lbl = _badge(NOT_ASSESSED_TEXT, p.text_faint, p.bg_hover, bold=False)
            lbl.setToolTip(
                "No risk score has been computed for this case yet. Build the "
                "timeline and run risk scoring to assess it.")
            col.addWidget(lbl, alignment=Qt.AlignmentFlag.AlignRight)
            return box

        colour = band_color(summary.risk_band)
        band = QLabel(summary.risk_band)
        band.setStyleSheet(theme.label_css(
            color=colour, size=theme.TYPE.body, weight=theme.WEIGHT.heavy))
        band.setAlignment(Qt.AlignmentFlag.AlignRight)
        score = QLabel(str(summary.risk_score))
        score.setStyleSheet(theme.label_css(
            color=colour, size=theme.TYPE.metric, weight=theme.WEIGHT.heavy))
        score.setAlignment(Qt.AlignmentFlag.AlignRight)
        for w in (band, score):
            w.setToolTip(
                f"Risk score {summary.risk_score} ({summary.risk_band}). A "
                "prioritisation aid computed from this case's findings — not a "
                "verdict, and not a measure of certainty.")
        col.addWidget(band)
        col.addWidget(score)
        return box

    def _render_top_finding(self, summary: CaseSummary, p) -> None:
        title = summary.top_finding_title
        if not title:
            self._finding_lbl.setText("No findings recorded yet.")
            self._finding_lbl.setStyleSheet(theme.label_css(
                color=p.text_faint, size=theme.TYPE.small,
                extra="font-style: italic;"))
            return
        style = theme.severity_style(summary.top_finding_severity)
        self._finding_lbl.setText(f"{style.icon} {title}")
        self._finding_lbl.setStyleSheet(theme.label_css(
            color=style.color, size=theme.TYPE.small,
            weight=theme.WEIGHT.medium))
        self._finding_lbl.setToolTip(title)

    @staticmethod
    def _meta_text(summary: CaseSummary) -> str:
        n = summary.evidence_count
        bits = [f"{n} evidence item" + ("" if n == 1 else "s")]
        if summary.last_analyzed_at:
            bits.append(f"last analysed {summary.last_analyzed_at[:16].replace('T', ' ')}")
        else:
            bits.append("never analysed")
        return "   ·   ".join(bits)

    # -- selection ------------------------------------------------------
    def set_selected(self, selected: bool) -> None:
        self._selected = bool(selected)
        self._apply_frame_style()

    @property
    def is_selected(self) -> bool:
        return self._selected

    def _apply_frame_style(self) -> None:
        """Three visually distinct states: resting, hovered, selected.

        The card is the dashboard's primary control and had no hover state at
        all -- the only way to learn it was clickable was to click it. Selected
        keeps the 2px accent border (the strongest signal, since it persists);
        hover is a lighter surface plus a coloured edge, so pointing at a card
        confirms it is live without competing with the selection.
        """
        p = theme.palette()
        if self._selected:
            border, width, bg = p.accent, 2, p.bg_hover
        elif self._hovered:
            border, width, bg = p.border_strong, 1, p.row_hover
        else:
            border, width, bg = p.border, 1, p.bg_raised
        # an archived card reads as set-aside without becoming unreadable
        opacity = "" if not self.summary.is_archived else "color: %s;" % p.text_secondary
        self.setStyleSheet(
            f"#CaseCard {{ background: {bg}; border: {width}px solid {border}; "
            f"border-radius: {theme.RADIUS.lg}px; }} {opacity}"
        )

    # -- input ----------------------------------------------------------
    def enterEvent(self, event) -> None:
        self._hovered = True
        self._apply_frame_style()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._hovered = False
        self._apply_frame_style()
        super().leaveEvent(event)

    @property
    def is_hovered(self) -> bool:
        return self._hovered

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(self.case_id)
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.activated.emit(self.case_id)
        super().mouseDoubleClickEvent(event)
