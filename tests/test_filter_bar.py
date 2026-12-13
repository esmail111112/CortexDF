"""The reusable FilterBar: text + dropdown matching logic."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.ui.filter_bar import FilterBar  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_empty_filter_matches_everything(qapp):
    bar = FilterBar()
    assert bar.matches(["anything"], {}) is True


def test_text_filter_is_case_insensitive_substring(qapp):
    bar = FilterBar()
    bar._search.setText("MEM")
    assert bar.matches(["memory.raw", "RAM"], {}) is True
    assert bar.matches(["disk.img"], {}) is False


def test_choice_filter_matches_exact_value(qapp):
    bar = FilterBar()
    bar.add_choice_filter("type", "Type", [("RAM", "RAM"), ("Disk", "Disk")])
    # default = "all"
    assert bar.choice("type") is None
    assert bar.matches(["x"], {"type": "Disk"}) is True

    bar._combos["type"].setCurrentIndex(1)  # RAM
    assert bar.choice("type") == "RAM"
    assert bar.matches(["x"], {"type": "RAM"}) is True
    assert bar.matches(["x"], {"type": "Disk"}) is False


def test_combined_text_and_choice(qapp):
    bar = FilterBar()
    bar.add_choice_filter("type", "Type", [("RAM", "RAM")])
    bar._search.setText("mem")
    bar._combos["type"].setCurrentIndex(1)
    assert bar.matches(["memory.raw"], {"type": "RAM"}) is True
    assert bar.matches(["memory.raw"], {"type": "Disk"}) is False
    assert bar.matches(["disk.img"], {"type": "RAM"}) is False


def test_changed_signal_fires_on_edit(qapp):
    bar = FilterBar()
    seen = []
    bar.changed.connect(lambda: seen.append(1))
    bar._search.setText("a")
    assert seen


def test_reset_clears_everything(qapp):
    bar = FilterBar()
    bar.add_choice_filter("type", "Type", [("RAM", "RAM")])
    bar._search.setText("x")
    bar._combos["type"].setCurrentIndex(1)
    bar.reset()
    assert bar.text() == ""
    assert bar.choice("type") is None
