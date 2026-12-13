"""The triage dashboard: every case as a card, worst first.

This is the first screen of the application, so its job is to answer "what
should I look at?" before the investigator clicks anything. Cards are ordered by
risk band and then score by default, with unassessed cases after every assessed
one — a case with no score is never mixed in among the low-risk ones as though
it had been checked and found harmless.

All the per-card data arrives in ONE batched read
(``CaseManager.case_dashboard`` -> ``CaseRepository.dashboard_rows``): opening
the dashboard costs the same number of queries with 3 cases or 300.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager
from app.core.case_summary import SORT_CHOICES, SORT_PRIORITY, CaseSummary
from app.core.models import CaseStatus
from app.core.risk import BAND_ORDER
from app.ui import theme
from app.ui.case_card import CaseCard, ElidingLabel
from app.ui.filter_bar import FilterBar

__all__ = ["CaseDashboard"]

_UNASSESSED = "__none__"


class CaseDashboard(QWidget):
    """Scrollable grid of :class:`CaseCard`, with filtering and sorting."""

    case_selected = Signal(str)
    case_activated = Signal(str)
    context_menu_requested = Signal(str, object)

    def __init__(self, manager: CaseManager, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._summaries: List[CaseSummary] = []
        self._cards: Dict[str, CaseCard] = {}
        self._selected_id: Optional[str] = None

        # Captions and option labels are kept SHORT on purpose: a one-line
        # FilterBar cannot wrap, so every caption and the widest dropdown entry
        # add straight onto the pane's minimum width (the defect the IOC panel
        # resize audit chased). The full wording lives on the cards.
        self.filter = FilterBar(
            search_placeholder="Filter cases (id, title, investigator)…")
        self.filter.add_choice_filter(
            "status", "Status",
            [(s, CaseStatus.label(s)) for s in CaseStatus.ALL])
        self.filter.add_choice_filter(
            "band", "Risk",
            [(b, b.capitalize() if b != "HIGH" else "High") for b in BAND_ORDER]
            + [(_UNASSESSED, "Unassessed")])
        self.filter.changed.connect(self._render)

        # Sort lives on the SECOND row, not in the filter bar. Measured on the
        # 440 px left pane the window opens with: search + Status + Risk + Sort
        # on one line left the Sort dropdown showing "Risk ban". Sorting is also
        # a different kind of control from filtering -- it changes the order of
        # what you see, not which rows exist -- so the split reads better too.
        self._sort = QComboBox()
        for value, display in SORT_CHOICES:
            self._sort.addItem(display, userData=value)
        self._sort.setCurrentIndex(self._sort.findData(SORT_PRIORITY))
        self._sort.setToolTip(
            "Order of the cards. Risk band puts the case most worth looking at "
            "first; Recent activity puts the most recently touched case first.")
        self._sort.currentIndexChanged.connect(self._render)
        self._sort_caption = QLabel("Sort")
        self._sort_caption.setProperty("role", "muted")

        # its own row rather than the filter bar, for the same width reason
        self._show_archived = QCheckBox("Show archived")
        self._show_archived.setToolTip(
            "Archived cases are hidden from this list by default. Archiving is "
            "reversible and deletes nothing.")
        self._show_archived.stateChanged.connect(lambda *_: self._render())

        # eliding, for the same reason the cards elide: a one-line count label
        # otherwise contributes its full text width to the pane's minimum
        self._heading = ElidingLabel()
        self._heading.setProperty("role", "muted")
        head_row = QHBoxLayout()
        head_row.setContentsMargins(0, 0, 0, 0)
        head_row.addWidget(self._heading, stretch=1)
        head_row.addWidget(self._sort_caption)
        head_row.addWidget(self._sort)
        head_row.addWidget(self._show_archived)
        self._empty = QLabel()
        self._empty.setWordWrap(True)
        self._empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty.setStyleSheet(
            f"color: {theme.palette().text_faint}; padding: 24px;")
        self._empty.setVisible(False)

        self._cards_host = QWidget()
        self._cards_layout = QVBoxLayout(self._cards_host)
        self._cards_layout.setContentsMargins(0, 0, theme.SPACING.S, 0)
        self._cards_layout.setSpacing(theme.SPACING.S)
        self._cards_layout.addStretch(1)

        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self._scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._scroll.setWidget(self._cards_host)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(theme.SPACING.S)
        layout.addWidget(self.filter)
        layout.addLayout(head_row)
        layout.addWidget(self._empty)
        layout.addWidget(self._scroll, stretch=1)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        self.reload()

    # -- data -----------------------------------------------------------
    def reload(self, *, select_case_id: Optional[str] = None) -> None:
        """Re-read every case (one batched query) and redraw."""
        self._summaries = self._manager.case_dashboard()
        if select_case_id:
            self._selected_id = select_case_id
        self._render()

    @property
    def summaries(self) -> List[CaseSummary]:
        return list(self._summaries)

    def visible_case_ids(self) -> List[str]:
        """Case ids as currently drawn, in display order."""
        return [self._cards_layout.itemAt(i).widget().case_id
                for i in range(self._cards_layout.count() - 1)]

    def sort_choice(self) -> str:
        """The active card order (``SORT_PRIORITY`` / ``SORT_ACTIVITY``)."""
        return self._sort.currentData() or SORT_PRIORITY

    def set_sort(self, value: str) -> bool:
        """Select a sort order by value; ``True`` if it existed."""
        index = self._sort.findData(value)
        if index < 0:
            return False
        self._sort.setCurrentIndex(index)
        return True

    @property
    def show_archived(self) -> bool:
        return self._show_archived.isChecked()

    def set_show_archived(self, show: bool) -> None:
        """Show or hide archived cases (they are hidden by default)."""
        self._show_archived.setChecked(bool(show))

    def card_for(self, case_id: str) -> Optional[CaseCard]:
        return self._cards.get(case_id)

    def selected_case_id(self) -> Optional[str]:
        return self._selected_id

    def select(self, case_id: Optional[str]) -> None:
        self._selected_id = case_id
        for cid, card in self._cards.items():
            card.set_selected(cid == case_id)

    # -- rendering ------------------------------------------------------
    def _visible(self) -> List[CaseSummary]:
        show_archived = self._show_archived.isChecked()
        out = []
        for summary in self._summaries:
            if summary.is_archived and not show_archived:
                continue
            band_value = summary.risk_band if summary.is_assessed else _UNASSESSED
            if not self.filter.matches(
                [summary.case_id, summary.title, summary.investigator_name],
                {"status": summary.status, "band": band_value},
            ):
                continue
            out.append(summary)
        from app.core.case_summary import sort_summaries
        return sort_summaries(out, self.sort_choice())

    def _render(self) -> None:
        while self._cards_layout.count() > 1:          # keep the trailing stretch
            item = self._cards_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                # unparent NOW as well as scheduling deletion: deleteLater only
                # runs on the next event-loop pass, and until then the old card
                # is still a child with its old geometry and keeps being
                # painted -- a ghost row under the new list after every filter
                # change.
                widget.setParent(None)
                widget.deleteLater()
        self._cards.clear()

        visible = self._visible()
        for index, summary in enumerate(visible):
            card = CaseCard(summary)
            card.clicked.connect(self._on_card_clicked)
            card.activated.connect(self.case_activated.emit)
            card.context_menu_requested.connect(self.context_menu_requested.emit)
            self._cards[summary.case_id] = card
            self._cards_layout.insertWidget(index, card)

        if self._selected_id not in self._cards:
            self._selected_id = visible[0].case_id if visible else None
        self.select(self._selected_id)

        total = len(self._summaries)
        assessed = sum(1 for s in visible if s.is_assessed)
        self._heading.setText(
            f"{len(visible)} of {total} case(s)"
            + (f"   ·   {assessed} assessed" if visible else ""))
        self._empty.setVisible(not visible)
        self._scroll.setVisible(bool(visible))
        if not visible:
            self._empty.setText(
                "No cases yet — create one to get started."
                if total == 0 else
                "No case matches the current filters.")

    def _on_card_clicked(self, case_id: str) -> None:
        self.select(case_id)
        self.case_selected.emit(case_id)
