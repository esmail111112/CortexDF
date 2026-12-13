"""Reusable filter/search bar for list screens.

A text box plus zero or more dropdown filters. Emits ``changed`` on any edit.
Screens call :meth:`matches` per row to decide visibility. Stage 3+ result
lists plug into this rather than each inventing a filter bar.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

_ALL = "— all —"  # "— all —"
# The search box has stretch=1, but stretch only distributes what is LEFT once
# every caption and dropdown has taken its minimum. Measured on the Timeline
# panel at its 1,100 px working width, the four dropdowns left the search field
# **33 px** -- it rendered as "Fil…" with no room to type, the primary control
# on the bar, unusable, in the shipped build.
#
# Both floors were then chosen together by measuring the panel's resulting
# minimum width against the 1,100 px budget that
# ``tests/test_ui_consistency_audit.py`` enforces:
#
#     search / combo     panel minimum      search box
#        0 / 90            1009 px            33 px   <- as shipped
#      150 / 90            1126 px  TOO WIDE  150 px
#      150 / 80            1086 px            150 px  <- chosen
#      150 / 72            1054 px            150 px
#      120 / 84            1072 px            120 px
#
# 150/80 buys a fully typable search field for 10 px off each dropdown's floor,
# and dropdowns already elide gracefully (their popup keeps its natural width).
_COMBO_MIN_WIDTH = 80   # px a dropdown may shrink to when space is tight
_SEARCH_MIN_WIDTH = 150  # px the search field will not go below


class FilterBar(QWidget):
    changed = Signal()

    def __init__(self, parent=None, *, search_placeholder: str = "Filter…") -> None:
        super().__init__(parent)
        self._search = QLineEdit()
        self._search.setPlaceholderText(search_placeholder)
        self._search.setClearButtonEnabled(True)
        self._search.setMinimumWidth(_SEARCH_MIN_WIDTH)
        self._search.setSizePolicy(QSizePolicy.Policy.Expanding,
                                   QSizePolicy.Policy.Fixed)
        self._search.textChanged.connect(self.changed)

        # row 0: search + dropdowns. A table with many filters puts the rest on
        # row 1 (see add_choice_filter) so the bar never sets a wide minimum.
        self._rows = QVBoxLayout(self)
        self._rows.setContentsMargins(0, 0, 0, 0)
        self._layout = QHBoxLayout()
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.addWidget(self._search, stretch=1)
        self._rows.addLayout(self._layout)
        self._second: Optional[QHBoxLayout] = None

        self._combos: Dict[str, QComboBox] = {}
        self._defaults: Dict[str, int] = {}    # key -> index reset() returns to
        self._toggles: Dict[str, QCheckBox] = {}

    # -- configuration -----------------------------------------
    def add_choice_filter(
        self, key: str, label: str, options: Sequence[Tuple[str, str]],
        *, default: Optional[str] = None, all_label: Optional[str] = _ALL,
        row: int = 0,
    ) -> None:
        """Add a dropdown. ``options`` is a sequence of ``(value, display)``.

        ``default`` pre-selects one of the values (a view that should open on
        something other than "all" -- e.g. the Timeline's key-events default).
        ``all_label=None`` drops the "all" entry for filters where every choice
        is a real view. ``row=1`` puts it on a second line under the search
        field instead of widening the first.
        """
        caption = QLabel(label)
        caption.setProperty("role", "muted")
        combo = QComboBox()
        if all_label is not None:
            combo.addItem(all_label, userData=None)
        for value, display in options:
            combo.addItem(display, userData=value)
        if default is not None:
            index = combo.findData(default)
            if index >= 0:
                combo.setCurrentIndex(index)
        # A combo's minimum width is its widest item by default (~480 px for
        # "Filesystem ($MFT + ext, on demand)"), which pinned whole panels wide.
        # Keep the natural width when there is room, allow shrinking to a
        # small floor, and let the popup list stay wide enough to read.
        combo.setMinimumWidth(_COMBO_MIN_WIDTH)
        combo.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        combo.view().setMinimumWidth(combo.sizeHint().width())
        combo.currentIndexChanged.connect(self.changed)
        target = self._layout
        if row:
            if self._second is None:
                self._second = QHBoxLayout()
                self._second.setContentsMargins(0, 0, 0, 0)
                self._second.addStretch(1)
                self._rows.addLayout(self._second)
            target = self._second
            target.insertWidget(target.count() - 1, caption)   # before the stretch
            target.insertWidget(target.count() - 1, combo)
        else:
            target.addWidget(caption)
            target.addWidget(combo)
        self._combos[key] = combo
        self._defaults[key] = combo.currentIndex()

    def add_toggle(self, key: str, label: str, *, checked: bool = False) -> None:
        """Add a checkbox toggle (e.g. 'Show archived'). Read via :meth:`toggle`."""
        box = QCheckBox(label)
        box.setChecked(checked)
        box.stateChanged.connect(self.changed)
        self._layout.addWidget(box)
        self._toggles[key] = box

    # -- state -----------------------------------------------
    def text(self) -> str:
        return self._search.text().strip().lower()

    def choice(self, key: str) -> Optional[str]:
        combo = self._combos.get(key)
        return combo.currentData() if combo is not None else None

    def set_choice(self, key: str, value: Optional[str]) -> bool:
        """Select ``value`` in dropdown ``key``; ``True`` if it was there.

        Silent: the caller is already re-reading the table, and a second
        ``changed`` signal would just reload it twice.
        """
        combo = self._combos.get(key)
        if combo is None:
            return False
        index = combo.findData(value)
        if index < 0:
            return False
        blocked = combo.blockSignals(True)
        combo.setCurrentIndex(index)
        combo.blockSignals(blocked)
        return True

    def set_choice_options(self, key: str, options: Sequence[Tuple[str, str]],
                           *, all_label: Optional[str] = _ALL) -> None:
        """Replace dropdown ``key``'s options (values that depend on the data),
        keeping the current selection when it is still offered. Silent, like
        :meth:`set_choice`."""
        combo = self._combos.get(key)
        if combo is None:
            return
        blocked = combo.blockSignals(True)
        current = combo.currentData()
        combo.clear()
        if all_label is not None:
            combo.addItem(all_label, userData=None)
        for value, display in options:
            combo.addItem(display, userData=value)
        index = combo.findData(current)
        combo.setCurrentIndex(index if index >= 0 else 0)
        combo.view().setMinimumWidth(combo.sizeHint().width())
        combo.blockSignals(blocked)

    def choices(self) -> Dict[str, Optional[str]]:
        """All dropdown values as ``{key: selected_value_or_None}``."""
        return {key: combo.currentData() for key, combo in self._combos.items()}

    def toggle(self, key: str) -> bool:
        box = self._toggles.get(key)
        return bool(box.isChecked()) if box is not None else False

    def reset(self) -> None:
        blocked = self.blockSignals(True)
        self._search.clear()
        for key, combo in self._combos.items():
            combo.setCurrentIndex(self._defaults.get(key, 0))
        for box in self._toggles.values():
            box.setChecked(False)
        self.blockSignals(blocked)
        self.changed.emit()

    # -- matching -------------------------------------------
    def matches(self, haystacks: Sequence[str], choices: Dict[str, Optional[str]]) -> bool:
        """True if the row passes the text filter and every active dropdown.

        ``haystacks`` -- text fields the search box matches against (any).
        ``choices``  -- ``{filter_key: row_value}``; a filter passes when it is
        set to "all" or ``row_value`` equals the selected value.
        """
        needle = self.text()
        if needle and not any(needle in (h or "").lower() for h in haystacks):
            return False
        for key, row_value in choices.items():
            selected = self.choice(key)
            if selected is not None and row_value != selected:
                return False
        return True
