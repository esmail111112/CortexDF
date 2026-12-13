"""PySide6 UI layer. Talks only to :class:`app.core.case_manager.CaseManager`.

All colour, typography and spacing come from :mod:`app.ui.theme`; no widget
hardcodes a colour. Findings render through :class:`app.ui.finding_card.FindingCard`.
"""

from app.ui import theme  # noqa: F401  (import first so widgets can rely on it)
from app.ui.main_window import MainWindow

__all__ = ["MainWindow", "theme"]
