"""Central visual theme for CortexDF.

One place defines colour, typography and spacing. Widgets never hardcode a
colour -- they read tokens from here, so the light theme is the same widgets
with a different :class:`Palette` and nothing else changes.
(``tests/test_ui_consistency_audit.py`` enforces "no colour literal in app/ui
outside this file".)

Design intent: professional forensic tone -- calm, precise, quiet. Colour is
reserved for *meaning* (severity / status / risk), not decoration. Technical
values (hashes, paths, PIDs, timestamps) render in a monospace font; narrative
text renders in the UI sans-serif.

Contrast is chosen by measurement, not by eye
---------------------------------------------
Every foreground token clears WCAG AA (4.5:1) against every surface it is drawn
on, in **both** palettes. The numbers below are the measured ratios at the time
they were chosen; ``tests/test_theme_contrast.py`` re-derives them and fails if
a future edit drops one under the bar. Before this pass, dark ``text_faint``
sat at 2.78:1 on ``bg_raised`` -- the colour used for every finding-card meta
line, card footer and "n of m rows" caption in the application.

Interaction surfaces are chosen the same way. ``row_hover`` is a deliberate
compromise: a bigger luminance step reads better as hover but drags coloured
cell text down with it, so it is set at the point where an ordinary row is
plainly highlighted (1.18:1 against ``bg_raised``) while severity-coloured text
on a hovered row stays around 4:1 rather than falling to 3.5:1. It is also
tinted toward the accent so a hovered row reads as *interactive* rather than
merely lighter.

Public API
----------
``apply_theme(app, name="dark")``     -- style the whole QApplication
``available_themes()``                -- the palette names a UI may offer
``severity_style(severity)``          -- SeverityStyle for INFO/WARNING/CRITICAL
``severity_color(severity)``          -- just the hex string
``status_style(status)``              -- neutral workflow-status badge colours
``mono_font()`` / ``sans_font()``     -- QFont instances
``apply_mono(widget)``                -- set the mono font on one widget
``palette()``                         -- the active Palette
``TYPE`` / ``WEIGHT`` / ``SPACING``   -- the type and spacing scales
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from PySide6.QtGui import QFont

from app.core.findings import FindingSeverity

__all__ = [
    "Palette",
    "SeverityStyle",
    "TagStyle",
    "Spacing",
    "TypeScale",
    "Weight",
    "apply_theme",
    "available_themes",
    "palette",
    "palette_named",
    "severity_style",
    "severity_color",
    "status_style",
    "neutral_tag_style",
    "mono_font",
    "sans_font",
    "apply_mono",
    "make_dialog_resizable",
    "label_css",
    "literal",
    "build_stylesheet",
    "DEFAULT_THEME",
    "MONO_STACK",
    "SANS_STACK",
    "SPACING",
    "TYPE",
    "WEIGHT",
    "RADIUS",
]

# Font stacks. Qt resolves the first family that exists on the machine.
MONO_STACK = '"Cascadia Mono", "Cascadia Code", "Consolas", "DejaVu Sans Mono", "Menlo", "Courier New", monospace'
SANS_STACK = '"Segoe UI", "Inter", "SF Pro Text", "Ubuntu", "DejaVu Sans", "Helvetica Neue", Arial, sans-serif'

_MONO_FAMILIES = [
    "Cascadia Mono", "Cascadia Code", "Consolas", "DejaVu Sans Mono",
    "Menlo", "Courier New",
]
_SANS_FAMILIES = [
    "Segoe UI", "Inter", "SF Pro Text", "Ubuntu", "DejaVu Sans", "Arial",
]


@dataclass(frozen=True)
class Spacing:
    XS: int = 4
    S: int = 8
    M: int = 12
    L: int = 18
    XL: int = 28


SPACING = Spacing()


@dataclass(frozen=True)
class TypeScale:
    """One ladder of sizes, in points, so hierarchy is decided once.

    Before this existed, screens picked 9/10/12/13/20/40pt ad hoc and a label's
    importance depended on which file it lived in. Steps are far enough apart to
    be told apart at a glance without the interface shouting.
    """

    display: int = 34       # the single risk score on the Risk & MITRE screen
    metric: int = 21        # a number that is the point of its tile (card score)
    h1: int = 15            # screen heading ("Triage — cases by risk")
    h2: int = 12            # section / card title / finding headline
    h3: int = 11            # sub-heading, emphasised label
    body: int = 10          # everything narrative
    small: int = 9          # meta lines, badges, captions
    micro: int = 8          # dense table annotations


TYPE = TypeScale()


@dataclass(frozen=True)
class Weight:
    regular: int = 400
    medium: int = 500
    semibold: int = 600
    bold: int = 700
    heavy: int = 800


WEIGHT = Weight()


@dataclass(frozen=True)
class Radius:
    sm: int = 4
    md: int = 6
    lg: int = 8


RADIUS = Radius()


@dataclass(frozen=True)
class Palette:
    name: str

    # surfaces (back -> front)
    bg_base: str          # window background
    bg_panel: str         # group boxes, side panels
    bg_raised: str        # inputs, cards, table
    bg_hover: str         # hover on a CONTROL (button, menu item)

    # list/table rows
    row_alt: str          # alternating row stripe
    row_hover: str        # the row under the cursor -- accent-tinted

    # lines
    border: str
    border_strong: str

    # text
    text_primary: str
    text_secondary: str
    text_faint: str

    # interaction
    accent: str
    accent_hover: str
    accent_text: str      # text on top of an accent fill
    accent_soft: str      # a quiet accent-tinted surface (selected tab, chip)
    selection_bg: str
    selection_text: str

    # severity (shared with the Finding model)
    info: str
    warning: str
    critical: str
    info_bg: str
    warning_bg: str
    critical_bg: str

    # misc status
    ok: str               # alias used by non-Finding status (verification OK)
    danger: str

    # neutral reference tag -- NOT a severity. Used for recognition-aid badges
    # such as "known service port". Deliberately calm blue-grey, never a
    # warning colour, so it can never be mistaken for a Finding marker.
    tag_fg: str
    tag_bg: str

    @property
    def is_dark(self) -> bool:
        return self.name != "light"


# Measured ratios for the dark palette (foreground : surface), see module
# docstring. text_primary 13.6/12.4/11.0, text_secondary 7.4/6.8/6.0,
# text_faint 5.9/5.3/4.7 on bg_base/bg_panel/bg_raised -- all AA or better.
_DARK = Palette(
    name="dark",
    bg_base="#1b1e24",
    bg_panel="#22262e",
    bg_raised="#2a2f38",
    bg_hover="#3a4250",          # 1.33:1 against bg_raised -- unmistakable
    row_alt="#20242b",           # 1.16:1 stripe
    row_hover="#2d3b4c",         # 1.18:1, tinted toward the accent
    border="#474f5d",            # was #3a404b: 1.29 -> 1.63 against bg_raised
    border_strong="#5f6a7e",     # was #4b5563: 1.78 -> 2.46
    text_primary="#e6e8ec",
    text_secondary="#a4aebc",    # was #9aa4b2
    text_faint="#8f9aab",        # was #6b7280 -- 2.78:1, below AA everywhere
    accent="#4a9eda",            # unchanged: this cyan IS the product identity
    accent_hover="#6bb4e8",
    accent_text="#0d1117",
    accent_soft="#22344a",
    selection_bg="#2f6d97",
    selection_text="#f2f6fa",
    info="#3fb950",
    warning="#d29922",
    critical="#ff6b63",          # was #f85149: 4.01 on bg_raised, below AA
    info_bg="#16281d",
    warning_bg="#2c2512",
    critical_bg="#33191a",
    ok="#3fb950",
    danger="#ff6b63",
    tag_fg="#8aa0c0",
    tag_bg="#242c3a",
)

# The light palette. Same roles, same meanings, re-expressed for a light ground:
# severity stays green/amber/red, workflow status stays in the blue-slate-violet
# family, and the accent keeps the dark theme's hue (~205 deg) simply darkened
# enough to be read as text on white (6.1:1). Every token measured AA.
_LIGHT = Palette(
    name="light",
    bg_base="#eef1f5",           # was #f6f7f9 -- white panels now read as raised
    bg_panel="#ffffff",
    bg_raised="#ffffff",
    bg_hover="#dde6f1",          # 1.26:1 against white
    row_alt="#eff3f8",           # 1.11:1 stripe (was identical to the row: 1.00)
    row_hover="#e3eaf3",         # 1.21:1, tinted toward the accent
    border="#c2ccd8",
    border_strong="#8b97a8",
    text_primary="#161a20",
    text_secondary="#5b6472",
    text_faint="#646d7c",        # was #8a94a3 -- 3.07:1, below AA
    accent="#12679f",            # hue 204, matching dark's 205; 6.06:1 on white
    accent_hover="#177ec2",
    accent_text="#ffffff",
    accent_soft="#e2edf7",
    selection_bg="#cfe4fb",
    selection_text="#0d1117",
    info="#15702f",
    warning="#845400",
    critical="#a81d12",
    info_bg="#e9f5ec",
    warning_bg="#fdf3e2",
    critical_bg="#fdecea",
    ok="#15702f",
    danger="#a81d12",
    tag_fg="#42566f",
    tag_bg="#e8edf4",
)

_PALETTES: Dict[str, Palette] = {"dark": _DARK, "light": _LIGHT}
DEFAULT_THEME = "dark"
_active: Palette = _DARK


def available_themes() -> Tuple[Tuple[str, str], ...]:
    """``((key, human label), ...)`` for a theme picker, in offer order."""
    return (("dark", "Dark"), ("light", "Light"))


def palette() -> Palette:
    return _active


def palette_named(name: str) -> Palette:
    """A palette by name without making it active (used by tests and previews)."""
    return _PALETTES.get(name, _DARK)


@dataclass(frozen=True)
class SeverityStyle:
    key: str
    label: str
    icon: str      # BMP glyph, always shown next to the label (never colour alone)
    color: str     # vivid foreground / border
    bg: str        # subtle fill for cards/badges


def _severity_styles() -> Dict[str, SeverityStyle]:
    p = _active
    return {
        FindingSeverity.INFO: SeverityStyle(
            FindingSeverity.INFO, "INFO", "ℹ", p.info, p.info_bg      # ℹ
        ),
        FindingSeverity.WARNING: SeverityStyle(
            FindingSeverity.WARNING, "WARNING", "⚠", p.warning, p.warning_bg  # ⚠
        ),
        FindingSeverity.CRITICAL: SeverityStyle(
            FindingSeverity.CRITICAL, "CRITICAL", "✖", p.critical, p.critical_bg  # ✖
        ),
    }


def severity_style(severity: Optional[str]) -> SeverityStyle:
    """Look up the shared style for a Finding severity.

    Unknown / missing severity falls back to INFO rather than raising.
    """
    return _severity_styles().get(
        (severity or "").upper(), _severity_styles()[FindingSeverity.INFO]
    )


def severity_color(severity: Optional[str]) -> str:
    return severity_style(severity).color


@dataclass(frozen=True)
class TagStyle:
    """A neutral, non-severity badge (e.g. 'known service port')."""

    fg: str
    bg: str


def neutral_tag_style() -> TagStyle:
    """The calm blue-grey used for recognition-aid tags. Never a severity."""
    return TagStyle(fg=_active.tag_fg, bg=_active.tag_bg)


# -- case workflow status ---------------------------------------------
# Status is WORKFLOW, not risk. These deliberately live in the blue / slate /
# violet family and never touch the severity red-amber-green, so a status badge
# can never be misread as a risk band sitting next to it on the same card.
_STATUS_TONES_DARK = {
    "OPEN": ("#7cc4ff", "#16283a"),
    "IN_PROGRESS": ("#79d4c0", "#122a27"),
    "PAUSED": ("#b6a8d8", "#221f31"),
    "CLOSED": ("#9aa4b2", "#23272f"),
}
_STATUS_TONES_LIGHT = {
    "OPEN": ("#1f5f96", "#e3eefb"),
    "IN_PROGRESS": ("#17705f", "#e2f2ee"),
    "PAUSED": ("#54468a", "#ece8f7"),
    "CLOSED": ("#55606f", "#eceef2"),
}


def status_style(status: Optional[str]) -> TagStyle:
    """Badge colours for a case workflow status -- neutral by design."""
    tones = _STATUS_TONES_LIGHT if _active.name == "light" else _STATUS_TONES_DARK
    fg, bg = tones.get((status or "OPEN").upper(), (_active.tag_fg, _active.tag_bg))
    return TagStyle(fg=fg, bg=bg)


# -- fonts -------------------------------------------------------------
def mono_font(point_size: Optional[int] = None) -> QFont:
    font = QFont()
    font.setFamilies(_MONO_FAMILIES)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setFixedPitch(True)
    if point_size:
        font.setPointSize(point_size)
    return font


def sans_font(point_size: Optional[int] = None) -> QFont:
    font = QFont()
    font.setFamilies(_SANS_FAMILIES)
    font.setStyleHint(QFont.StyleHint.SansSerif)
    if point_size:
        font.setPointSize(point_size)
    return font


def apply_mono(widget) -> None:
    widget.setFont(mono_font())


def label_css(
    *, size: Optional[int] = None, weight: Optional[int] = None,
    color: Optional[str] = None, extra: str = "",
) -> str:
    """Build a small inline stylesheet from the scales, so widgets state
    intent ("h2, semibold, secondary") instead of raw numbers."""
    bits = []
    if color:
        bits.append(f"color: {color};")
    if size:
        bits.append(f"font-size: {size}pt;")
    if weight:
        bits.append(f"font-weight: {weight};")
    if extra:
        bits.append(extra)
    return " ".join(bits)


def literal(text: str) -> str:
    """Escape ``&`` for widgets that read it as a keyboard mnemonic.

    ``QPushButton``, ``QTabBar``, ``QLabel`` with a buddy, menu entries and
    friends treat ``&`` as "underline the next character and make it a
    shortcut". The tab created as ``"Risk & MITRE"`` therefore rendered as
    *Risk_MITRE* with an underlined M, ``"MITRE ATT&CK"`` as *MITRE ATTCK*, and
    the button ``"Rebuild timeline & IOCs"`` as *Rebuild timeline_IOCs*. All
    three were on screen in the shipped build.

    Wrap any *display* string that may contain an ampersand and is going into
    one of those widgets. Plain ``QLabel`` text does not need it.
    """
    return (text or "").replace("&", "&&")


def make_dialog_resizable(dialog, *, min_width: int = 520, min_height: int = 400) -> None:
    """Give a ``QDialog`` real minimize/maximize/resize affordances.

    ``QDialog`` defaults to a fixed thin frame on Windows -- no maximize
    button and no drag-to-resize border -- which reads as "locked" even though
    nothing in the layout actually requires a fixed size. Every non-trivial
    dialog in the app should call this once, right after ``setModal``.
    """
    from PySide6.QtCore import Qt

    dialog.setWindowFlags(
        dialog.windowFlags()
        | Qt.WindowType.WindowMinimizeButtonHint
        | Qt.WindowType.WindowMaximizeButtonHint
    )
    dialog.setSizeGripEnabled(True)
    dialog.setMinimumSize(min_width, min_height)


# -- global stylesheet ----------------------------------------------
def build_stylesheet(p: Palette) -> str:
    """The application-wide QSS for one palette.

    Every interactive control declares ``:hover``, ``:pressed``/``:checked`` and
    ``:focus`` where each applies. Before this pass, buttons had hover and
    pressed but no focus ring, and table rows, tabs, checkboxes, tool buttons
    and headers had no feedback at all -- a keyboard user could not see where
    they were, and a mouse user got no confirmation that a row was live.
    """
    return f"""
    QWidget {{
        background-color: {p.bg_base};
        color: {p.text_primary};
        font-family: {SANS_STACK};
        font-size: {TYPE.body}pt;
    }}
    QMainWindow, QDialog {{ background-color: {p.bg_base}; }}

    QLabel {{ background: transparent; }}
    QLabel[role="h1"] {{
        color: {p.text_primary};
        font-size: {TYPE.h1}pt;
        font-weight: {WEIGHT.bold};
    }}
    QLabel[role="h2"] {{
        color: {p.text_primary};
        font-size: {TYPE.h2}pt;
        font-weight: {WEIGHT.semibold};
    }}
    QLabel[role="h3"] {{
        color: {p.text_secondary};
        font-size: {TYPE.h3}pt;
        font-weight: {WEIGHT.semibold};
    }}
    QLabel[role="muted"] {{ color: {p.text_secondary}; }}
    QLabel[role="faint"]  {{ color: {p.text_faint}; font-size: {TYPE.small}pt; }}

    QGroupBox {{
        background-color: {p.bg_panel};
        border: 1px solid {p.border};
        border-radius: {RADIUS.md}px;
        margin-top: {SPACING.M}px;
        padding: {SPACING.M}px {SPACING.S}px {SPACING.S}px {SPACING.S}px;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        subcontrol-position: top left;
        left: {SPACING.S}px;
        padding: 0 {SPACING.XS}px;
        color: {p.text_secondary};
        font-weight: {WEIGHT.semibold};
    }}

    /* -- text entry ------------------------------------------------ */
    QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QAbstractSpinBox {{
        background-color: {p.bg_raised};
        border: 1px solid {p.border};
        border-radius: {RADIUS.sm}px;
        padding: 5px 7px;
        selection-background-color: {p.selection_bg};
        selection-color: {p.selection_text};
    }}
    QLineEdit:hover, QPlainTextEdit:hover, QTextEdit:hover,
    QComboBox:hover, QAbstractSpinBox:hover {{
        border: 1px solid {p.border_strong};
        background-color: {p.bg_hover};
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus,
    QComboBox:focus, QAbstractSpinBox:focus {{
        border: 1px solid {p.accent};
        background-color: {p.bg_raised};
    }}
    QLineEdit:disabled, QComboBox:disabled, QAbstractSpinBox:disabled {{
        color: {p.text_faint};
        background-color: {p.bg_panel};
        border-color: {p.border};
    }}
    QComboBox::drop-down {{ border: none; width: 18px; }}
    QComboBox QAbstractItemView {{
        background-color: {p.bg_raised};
        border: 1px solid {p.border_strong};
        selection-background-color: {p.selection_bg};
        selection-color: {p.selection_text};
        outline: none;
    }}

    /* -- buttons --------------------------------------------------- */
    QPushButton {{
        background-color: {p.bg_raised};
        color: {p.text_primary};
        border: 1px solid {p.border_strong};
        border-radius: {RADIUS.sm}px;
        /* 16 rather than 14: the longest default button in the app
           ("Rebuild timeline & IOCs") measured 165 px of text inside a 167 px
           button -- 2 px of slack before it clips. */
        padding: 6px 16px;
        font-weight: {WEIGHT.medium};
    }}
    QPushButton:hover {{
        background-color: {p.bg_hover};
        border-color: {p.accent};
        color: {p.text_primary};
    }}
    QPushButton:pressed {{
        background-color: {p.accent_soft};
        border-color: {p.accent};
        padding-top: 7px;
        padding-bottom: 5px;
    }}
    QPushButton:focus {{
        border: 1px solid {p.accent};
        outline: none;
    }}
    QPushButton:disabled {{
        color: {p.text_faint};
        background-color: {p.bg_panel};
        border-color: {p.border};
    }}
    QPushButton:default {{
        background-color: {p.accent};
        color: {p.accent_text};
        border: 1px solid {p.accent};
        font-weight: {WEIGHT.bold};
    }}
    QPushButton:default:hover {{
        background-color: {p.accent_hover};
        border-color: {p.accent_hover};
    }}
    QPushButton:default:pressed {{ background-color: {p.accent}; }}
    QPushButton:default:disabled {{
        background-color: {p.bg_panel};
        color: {p.text_faint};
        border-color: {p.border};
    }}

    /* -- tables / lists / trees ------------------------------------ */
    QTableWidget, QTableView, QListWidget, QTreeWidget, QTreeView {{
        background-color: {p.bg_raised};
        alternate-background-color: {p.row_alt};
        border: 1px solid {p.border};
        border-radius: {RADIUS.md}px;
        gridline-color: {p.border};
        selection-background-color: {p.selection_bg};
        selection-color: {p.selection_text};
        outline: none;
    }}
    QTableWidget::item, QTableView::item,
    QListWidget::item, QTreeWidget::item, QTreeView::item {{
        padding: 4px 6px;
        border: none;
    }}
    QTableWidget::item:hover, QTableView::item:hover,
    QListWidget::item:hover, QTreeWidget::item:hover, QTreeView::item:hover {{
        background-color: {p.row_hover};
    }}
    QTableWidget::item:selected, QTableView::item:selected,
    QListWidget::item:selected, QTreeWidget::item:selected,
    QTreeView::item:selected {{
        background-color: {p.selection_bg};
        color: {p.selection_text};
    }}
    QHeaderView::section {{
        background-color: {p.bg_panel};
        color: {p.text_secondary};
        border: none;
        border-bottom: 2px solid {p.border_strong};
        border-right: 1px solid {p.border};
        padding: 6px 7px;
        font-weight: {WEIGHT.semibold};
    }}
    QHeaderView::section:hover {{
        background-color: {p.bg_hover};
        color: {p.text_primary};
    }}
    QHeaderView::section:pressed {{
        background-color: {p.accent_soft};
        color: {p.text_primary};
    }}
    QTableCornerButton::section {{
        background-color: {p.bg_panel};
        border: none;
        border-bottom: 2px solid {p.border_strong};
    }}

    /* -- tabs ------------------------------------------------------ */
    QTabWidget::pane {{
        border: 1px solid {p.border};
        border-radius: {RADIUS.md}px;
        top: -1px;
    }}
    QTabBar::tab {{
        background: {p.bg_panel};
        color: {p.text_secondary};
        border: 1px solid {p.border};
        border-bottom: none;
        border-top: 2px solid {p.bg_panel};
        border-top-left-radius: {RADIUS.sm}px;
        border-top-right-radius: {RADIUS.sm}px;
        padding: 6px 14px;
        margin-right: 2px;
        font-weight: {WEIGHT.medium};
    }}
    QTabBar::tab:hover:!selected {{
        background: {p.bg_hover};
        color: {p.text_primary};
        border-top-color: {p.border_strong};
    }}
    QTabBar::tab:selected {{
        background: {p.bg_raised};
        color: {p.text_primary};
        border-color: {p.border_strong};
        border-top: 2px solid {p.accent};
        font-weight: {WEIGHT.bold};
    }}
    QTabBar::tab:focus {{ border-top-color: {p.accent_hover}; }}
    QTabBar::tab:disabled {{ color: {p.text_faint}; }}

    /* -- tool buttons ---------------------------------------------- */
    QToolButton {{
        background: transparent;
        border: 1px solid transparent;
        border-radius: {RADIUS.sm}px;
        color: {p.text_secondary};
        padding: 3px 6px;
    }}
    QToolButton:hover {{
        color: {p.text_primary};
        background: {p.bg_hover};
        border-color: {p.border_strong};
    }}
    QToolButton:pressed, QToolButton:checked {{
        color: {p.text_primary};
        background: {p.accent_soft};
        border-color: {p.accent};
    }}
    QToolButton:focus {{ border-color: {p.accent}; }}

    /* -- checkboxes / radios --------------------------------------- */
    QCheckBox, QRadioButton {{ spacing: 7px; background: transparent; }}
    QCheckBox:hover, QRadioButton:hover {{ color: {p.text_primary}; }}
    QCheckBox:disabled, QRadioButton:disabled {{ color: {p.text_faint}; }}
    QCheckBox::indicator, QRadioButton::indicator {{
        width: 15px;
        height: 15px;
        background-color: {p.bg_raised};
        border: 1px solid {p.border_strong};
    }}
    QCheckBox::indicator {{ border-radius: 3px; }}
    QRadioButton::indicator {{ border-radius: 8px; }}
    QCheckBox::indicator:hover, QRadioButton::indicator:hover {{
        border-color: {p.accent};
        background-color: {p.bg_hover};
    }}
    QCheckBox::indicator:checked, QRadioButton::indicator:checked {{
        background-color: {p.accent};
        border-color: {p.accent};
    }}
    QCheckBox::indicator:checked:hover, QRadioButton::indicator:checked:hover {{
        background-color: {p.accent_hover};
        border-color: {p.accent_hover};
    }}
    QCheckBox::indicator:disabled, QRadioButton::indicator:disabled {{
        background-color: {p.bg_panel};
        border-color: {p.border};
    }}

    /* -- progress / status ----------------------------------------- */
    QProgressBar {{
        background-color: {p.bg_raised};
        border: 1px solid {p.border};
        border-radius: {RADIUS.sm}px;
        text-align: center;
        color: {p.text_primary};
        font-weight: {WEIGHT.medium};
    }}
    QProgressBar::chunk {{
        background-color: {p.accent};
        border-radius: 3px;
    }}

    QStatusBar {{
        background-color: {p.bg_panel};
        color: {p.text_secondary};
        border-top: 1px solid {p.border};
    }}
    QStatusBar::item {{ border: none; }}

    /* -- menus ----------------------------------------------------- */
    QMenuBar {{ background-color: {p.bg_panel}; color: {p.text_primary}; }}
    QMenuBar::item {{ padding: 5px 10px; background: transparent; }}
    QMenuBar::item:selected {{
        background-color: {p.bg_hover};
        color: {p.text_primary};
    }}
    QMenuBar::item:pressed {{
        background-color: {p.accent_soft};
        color: {p.text_primary};
    }}
    QMenu {{
        background-color: {p.bg_raised};
        border: 1px solid {p.border_strong};
        padding: 4px;
    }}
    QMenu::item {{ padding: 6px 22px 6px 14px; border-radius: {RADIUS.sm}px; }}
    QMenu::item:selected {{
        background-color: {p.selection_bg};
        color: {p.selection_text};
    }}
    QMenu::item:disabled {{ color: {p.text_faint}; }}
    QMenu::separator {{
        height: 1px;
        background: {p.border};
        margin: 4px 6px;
    }}

    /* -- scrollbars ------------------------------------------------ */
    QScrollBar:vertical {{ background: {p.bg_base}; width: 12px; margin: 0; }}
    QScrollBar::handle:vertical {{
        background: {p.border_strong};
        border-radius: 5px;
        min-height: 24px;
    }}
    QScrollBar::handle:vertical:hover {{ background: {p.text_faint}; }}
    QScrollBar::handle:vertical:pressed {{ background: {p.accent}; }}
    QScrollBar:horizontal {{ background: {p.bg_base}; height: 12px; margin: 0; }}
    QScrollBar::handle:horizontal {{
        background: {p.border_strong};
        border-radius: 5px;
        min-width: 24px;
    }}
    QScrollBar::handle:horizontal:hover {{ background: {p.text_faint}; }}
    QScrollBar::handle:horizontal:pressed {{ background: {p.accent}; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

    QSplitter::handle {{ background: {p.border}; }}
    QSplitter::handle:hover {{ background: {p.accent}; }}

    QToolTip {{
        background-color: {p.bg_raised};
        color: {p.text_primary};
        border: 1px solid {p.border_strong};
        padding: 4px 6px;
    }}
    """


_SHEET_CACHE: Dict[str, str] = {}


def _stylesheet_for(p: Palette) -> str:
    """``build_stylesheet`` memoised per palette -- it is a large f-string that
    never varies for a given palette."""
    if p.name not in _SHEET_CACHE:
        _SHEET_CACHE[p.name] = build_stylesheet(p)
    return _SHEET_CACHE[p.name]


def apply_theme(app, name: str = DEFAULT_THEME, *, force: bool = False) -> Palette:
    """Apply a palette to the whole application. Returns the active Palette.

    Safe to call again at runtime: Qt re-polishes every widget when the
    application stylesheet changes, which is what makes the light/dark switch
    immediate rather than restart-only. Widgets that bake a palette colour into
    their *own* stylesheet are handled by rebuilding them -- see
    ``MainWindow.set_theme``.

    Re-applying the palette that is **already** active is skipped, because
    ``setStyleSheet`` re-polishes every live widget in the process whether or
    not anything changed. That is not free: it is proportional to the number of
    widgets alive, and re-applying the current theme on every call took the test
    suite from 5 to 21 minutes. ``force=True`` re-applies regardless, for a
    caller that has cleared the stylesheet itself.
    """
    global _active
    target = _PALETTES.get(name, _DARK)
    sheet = _stylesheet_for(target)
    if not force and _active is target and app.styleSheet() == sheet:
        return _active
    _active = target
    app.setStyle("Fusion")
    app.setFont(sans_font(TYPE.body))
    app.setStyleSheet(sheet)
    return _active
