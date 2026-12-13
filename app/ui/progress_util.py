"""Shared progress-percentage helper.

One function so every progress dialog's *label text* and *`QProgressBar` value*
are driven by the **same** number, always in ``[0, 100]``. Qt's
``QProgressBar.setValue()`` silently ignores an out-of-range value, so an
unclamped ``101`` would freeze the bar while the label still moved -- the
exact desync this fixes.
"""

from __future__ import annotations

__all__ = ["percent"]


def percent(done: float, total: float) -> int:
    """Return ``done/total`` as an integer percent, clamped to ``[0, 100]``."""
    if not total or total <= 0:
        return 0
    return max(0, min(100, round(done * 100 / total)))
