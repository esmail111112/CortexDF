"""The case report's visual vocabulary: colours and icons.

Colours are the application's own light-theme severity / accent palette
(``app/ui/theme.py``, ``_LIGHT``) so a report reads like the app it came from;
they are repeated here, not imported, because the report generator runs without
the UI layer. ``tests/test_report_render.py`` fails if the two drift apart.

Icons are a small set of 16x16 line / solid shapes kept as SVG source. The HTML
report inlines them (it stays one self-contained file); the PDF renderer
rasterises the same source (``app/core/report_pdf.py``). Severity is never
carried by colour alone: each level has its own *shape* -- octagon (critical),
triangle (warning), circle (info) -- and is always printed with its text label,
so a grayscale print keeps every distinction. No emoji anywhere: their glyphs
depend on the reader's fonts and do not belong in a document that may be read
by management, counsel or a court.
"""

from __future__ import annotations

from typing import Dict

__all__ = ["COLORS", "BAND_TONE", "SEVERITY_ICON", "ICONS", "icon_svg",
           "band_color", "severity_colors"]

# == app.ui.theme._LIGHT (the tokens the report uses)
COLORS: Dict[str, str] = {
    "text": "#161a20",
    "muted": "#5b6472",
    "faint": "#646d7c",
    "border": "#c2ccd8",
    "border_strong": "#8b97a8",
    "panel": "#eef1f5",
    "row_alt": "#eff3f8",
    "accent": "#12679f",
    "accent_soft": "#e2edf7",
    "info": "#15702f",
    "info_bg": "#e9f5ec",
    "warning": "#845400",
    "warning_bg": "#fdf3e2",
    "critical": "#a81d12",
    "critical_bg": "#fdecea",
}

# risk band -> severity tone; the same mapping as app/ui/risk_banner.py
BAND_TONE = {"LOW": "info", "MODERATE": "info", "ELEVATED": "warning", "HIGH": "critical"}

SEVERITY_ICON = {"CRITICAL": "critical", "WARNING": "warning", "INFO": "info"}


def severity_colors(severity: str) -> tuple:
    tone = {"CRITICAL": "critical", "WARNING": "warning"}.get((severity or "").upper(), "info")
    return COLORS[tone], COLORS[f"{tone}_bg"]


def band_color(band: str) -> str:
    return COLORS[BAND_TONE.get((band or "").upper(), "info")]


_A = COLORS["accent"]
_STROKE = f'stroke="{_A}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"'
_LINE = f'fill="none" {_STROKE}'

# name -> SVG body (16x16 viewBox)
_BODIES: Dict[str, str] = {
    # -- severity: distinct solid shapes, white mark ---------------------
    "critical": (f'<polygon points="5.2,1 10.8,1 15,5.2 15,10.8 10.8,15 5.2,15 1,10.8 1,5.2" '
                 f'fill="{COLORS["critical"]}"/>'
                 '<rect x="7" y="3.8" width="2" height="5.6" rx="0.6" fill="#ffffff"/>'
                 '<rect x="7" y="10.6" width="2" height="2" rx="0.6" fill="#ffffff"/>'),
    "warning": (f'<polygon points="8,1.2 15.2,14.6 0.8,14.6" fill="{COLORS["warning"]}"/>'
                '<rect x="7.1" y="5.4" width="1.8" height="4.8" rx="0.5" fill="#ffffff"/>'
                '<rect x="7.1" y="11.3" width="1.8" height="1.8" rx="0.5" fill="#ffffff"/>'),
    "info": (f'<circle cx="8" cy="8" r="7" fill="{COLORS["info"]}"/>'
             '<rect x="7.1" y="6.8" width="1.8" height="5.4" rx="0.5" fill="#ffffff"/>'
             '<rect x="7.1" y="3.8" width="1.8" height="1.8" rx="0.5" fill="#ffffff"/>'),
    "ok": (f'<circle cx="8" cy="8" r="7" fill="{COLORS["info"]}"/>'
           '<polyline points="4.6,8.3 7,10.6 11.4,5.6" fill="none" stroke="#ffffff" '
           'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'),
    # -- section markers: accent line icons ------------------------------
    "summary": (f'<rect x="3" y="2.5" width="10" height="12" rx="1.2" {_LINE}/>'
                f'<rect x="6" y="1.2" width="4" height="2.6" rx="0.8" {_LINE}/>'
                f'<line x1="5.5" y1="7" x2="10.5" y2="7" {_LINE}/>'
                f'<line x1="5.5" y1="10" x2="10.5" y2="10" {_LINE}/>'),
    "evidence": (f'<rect x="1.8" y="4" width="12.4" height="8" rx="1.5" {_LINE}/>'
                 f'<line x1="4.3" y1="8" x2="8.5" y2="8" {_LINE}/>'
                 f'<circle cx="11.4" cy="8" r="0.9" fill="{_A}"/>'),
    "analysis": (f'<rect x="1.5" y="2.5" width="13" height="11" rx="1.2" {_LINE}/>'
                 f'<polyline points="4.2,6 6.6,8 4.2,10" {_LINE}/>'
                 f'<line x1="8.4" y1="10.2" x2="11.6" y2="10.2" {_LINE}/>'),
    "findings": (f'<line x1="3.2" y1="1.5" x2="3.2" y2="14.5" {_LINE}/>'
                 f'<path d="M3.2 2.4 H12.6 L10.6 5.6 L12.6 8.8 H3.2" {_LINE}/>'),
    "network": (f'<line x1="8" y1="3.4" x2="3.4" y2="12" {_LINE}/>'
                f'<line x1="8" y1="3.4" x2="12.6" y2="12" {_LINE}/>'
                f'<line x1="3.4" y1="12" x2="12.6" y2="12" {_LINE}/>'
                f'<circle cx="8" cy="3.4" r="1.9" fill="#ffffff" {_STROKE}/>'
                f'<circle cx="3.4" cy="12" r="1.9" fill="#ffffff" {_STROKE}/>'
                f'<circle cx="12.6" cy="12" r="1.9" fill="#ffffff" {_STROKE}/>'),
    "iocs": (f'<circle cx="8" cy="8" r="6.3" {_LINE}/>'
             f'<circle cx="8" cy="8" r="2.6" {_LINE}/>'
             f'<line x1="8" y1="0.8" x2="8" y2="4" {_LINE}/>'
             f'<line x1="8" y1="12" x2="8" y2="15.2" {_LINE}/>'
             f'<line x1="0.8" y1="8" x2="4" y2="8" {_LINE}/>'
             f'<line x1="12" y1="8" x2="15.2" y2="8" {_LINE}/>'),
    "timeline": (f'<circle cx="8" cy="8" r="6.5" {_LINE}/>'
                 f'<polyline points="8,4 8,8 11,9.8" {_LINE}/>'),
    "mitre": "".join(
        f'<rect x="{x}" y="{y}" width="3.6" height="3.6" rx="0.6" {_LINE}/>'
        for y in (1.6, 6.2, 10.8) for x in (1.6, 6.2, 10.8)),
    "risk": (f'<path d="M2.2 11.6 A6 6 0 0 1 13.8 11.6" {_LINE}/>'
             f'<line x1="8" y1="11.6" x2="11" y2="6.4" {_LINE}/>'
             f'<circle cx="8" cy="11.6" r="1.1" fill="{_A}"/>'),
    "limitations": (f'<path d="M5.4 2 H2.2 V14 H5.4" {_LINE}/>'
                    f'<path d="M10.6 2 H13.8 V14 H10.6" {_LINE}/>'
                    f'<line x1="6.4" y1="8" x2="9.6" y2="8" {_LINE}/>'),
    "provenance": (f'<circle cx="8" cy="6.4" r="4.6" {_LINE}/>'
                   f'<polyline points="5.8,6.4 7.4,8 10.2,5.2" {_LINE}/>'
                   f'<polyline points="5.2,10.2 4.4,15 8,13.2 11.6,15 10.8,10.2" {_LINE}/>'),
}
ICONS = tuple(_BODIES)


def icon_svg(name: str, size: int = 16) -> str:
    """Standalone SVG markup for icon ``name`` at ``size`` px (square)."""
    body = _BODIES[name]
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" '
            f'width="{size}" height="{size}" role="img" aria-label="{name}">{body}</svg>')
