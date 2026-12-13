"""PDF output of the case report, with the Qt already inside the app.

``QTextDocument`` lays out the report's PDF-mode HTML and ``QPdfWriter`` writes
it: vector text with embedded fonts, A4, fixed margins, a running header (case
ID and report title) and footer (generation time, "Page n of N") drawn on every
page. Tables continue across pages cleanly: a row is never split, and each
table's ``<thead>`` row is repeated at the top of every page it continues on.

Deliberately *not* used:

* **WeasyPrint** -- needs native Pango / cairo / GTK libraries the machine does
  not have, which is why PDF was deferred until 1.0.9;
* **QtWebEngine** (``printToPdf``) -- starts a Chromium subprocess, adds well over
  100 MB, and a helper process spawned by an unsigned forensic tool is exactly
  the behaviour the endpoint antivirus reacted to before.

Qt's rich-text engine supports a subset of HTML / CSS (tables, colours, fonts,
cell borders and padding, images, page breaks; no flex / grid / CSS variables),
so the template renders a PDF variant (``mode == "pdf"``) built only from what it
supports. Icons are the report's SVG icons rasterised at print resolution and
registered as document image resources (``icon:<name>``).

The offscreen Qt platform (tests, headless self-test) has no font database at
all; the Windows system fonts the report uses are then registered explicitly so
the PDF still carries real, embedded text.
"""

from __future__ import annotations

import os
import re
import threading
from pathlib import Path
from typing import Optional

from app.core.report_style import ICONS, icon_svg

__all__ = ["render_pdf", "PAGE_DPI", "icon_px", "PdfRenderError"]

PAGE_DPI = 300                    # layout resolution of the PDF device
ICON_PT = 10.5                    # icon size in points
_MARGINS_MM = (16.0, 24.0, 16.0, 20.0)     # left, top, right, bottom
_BODY_FONT = "Segoe UI"
_SYSTEM_FONTS = ("segoeui.ttf", "segoeuib.ttf", "seguisb.ttf", "segoeuii.ttf",
                 "consola.ttf", "consolab.ttf")


class PdfRenderError(RuntimeError):
    """The PDF could not be produced (reported to the investigator as such)."""


def icon_px(points: float = ICON_PT) -> int:
    """An icon's HTML size (``width`` / ``height``) for a size in points. Qt's
    text engine reads HTML pixels as 1/96 inch and scales them to the device,
    exactly as a browser does -- so this is the CSS pixel size."""
    return int(round(points * 96.0 / 72.0))


def _ensure_app() -> None:
    """Qt's text layout needs a (Gui)Application. The app always has one; a
    headless caller (a script, the report-only self-test) gets one here --
    only possible on the main thread."""
    from PySide6.QtWidgets import QApplication

    if QApplication.instance() is not None:
        return
    if threading.current_thread() is not threading.main_thread():
        raise PdfRenderError("PDF rendering needs the Qt application to be running")
    # headless: nothing is shown, so never open a real window surface
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    QApplication([])               # QApplication, so later widget code still works


def _ensure_fonts() -> None:
    from PySide6.QtGui import QFontDatabase

    families = set(QFontDatabase.families())
    if _BODY_FONT in families and "Consolas" in families:
        return
    fonts_dir = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    for name in _SYSTEM_FONTS:
        path = fonts_dir / name
        if path.is_file():
            QFontDatabase.addApplicationFont(str(path))
    if not QFontDatabase.families():
        raise PdfRenderError("no fonts are available to lay out the PDF")


def _icon_images():
    from PySide6.QtCore import QByteArray, Qt
    from PySide6.QtGui import QImage

    size = int(ICON_PT * PAGE_DPI / 72.0) * 2   # print resolution, oversampled
    out = {}
    for name in ICONS:
        img = QImage.fromData(QByteArray(icon_svg(name, size).encode("utf-8")), "SVG")
        if img.isNull():           # no SVG image plugin: plain text still works
            continue
        out[name] = img.scaled(size, size, Qt.AspectRatioMode.KeepAspectRatio,
                               Qt.TransformationMode.SmoothTransformation)
    return out


def _tables(doc) -> list:
    """Every table of ``doc`` in document order (the order of ``<table`` in
    the HTML -- the report has no nested tables)."""
    from PySide6.QtGui import QTextCursor

    seen, out = set(), []
    block = doc.begin()
    while block.isValid():
        table = QTextCursor(block).currentTable()
        if table is not None:
            key = table.firstPosition()
            if key not in seen:
                seen.add(key)
                out.append(table)
        block = block.next()
    return out


def _row_span(layout, table, row) -> tuple:
    top = bottom = None
    for col in range(table.columns()):
        cell = table.cellAt(row, col)
        first = layout.blockBoundingRect(cell.firstCursorPosition().block())
        last = layout.blockBoundingRect(cell.lastCursorPosition().block())
        top = first.top() if top is None else min(top, first.top())
        bottom = last.bottom() if bottom is None else max(bottom, last.bottom())
    return top, bottom


def _first_straddling_row(doc, page_height: float):
    """``(table index, body row index)`` of the first table row, in document
    order, that starts on one page and ends on the next; ``None`` if there is
    none. Only tables with a header row are considered (the data tables); a
    row taller than most of a page cannot be kept whole and is left alone."""
    layout = doc.documentLayout()
    for t_index, table in enumerate(_tables(doc)):
        head = table.format().headerRowCount()
        if head == 0:
            continue
        for row in range(head, table.rows()):
            top, bottom = _row_span(layout, table, row)
            if bottom - top >= page_height * 0.85:
                continue
            if int(top // page_height) != int((bottom - 1) // page_height):
                return t_index, row - head
    return None


_TABLE_RE = re.compile(r"<table\b[^>]*>", re.IGNORECASE)
_BREAK = 'style="page-break-before: always"'


def _split_table(html: str, t_index: int, body_row: int) -> str:
    """Continue table ``t_index`` on a new page from body row ``body_row``:
    close it before that row and reopen it (same attributes, same ``<thead>``)
    with a page break before -- so a page boundary always falls between rows."""
    opens = list(_TABLE_RE.finditer(html))
    start = opens[t_index]
    open_tag = start.group(0)
    end = html.index("</table>", start.end())
    inner = html[start.end():end]
    if body_row == 0:                       # the whole table moves to the next page
        tag = open_tag[:-1] + " " + _BREAK + ">"
        return html[:start.start()] + tag + html[start.end():]
    head_end = inner.index("</thead>") + len("</thead>")
    thead = inner[inner.index("<thead>"):head_end]
    rows = [m.start() for m in re.finditer(r"<tr\b", inner[head_end:])]
    cut = head_end + rows[body_row]
    tag = open_tag[:-1] + " " + _BREAK + ">"
    inner = inner[:cut] + "</tbody></table>" + tag + thead + "<tbody>" + inner[cut:]
    return html[:start.end()] + inner + html[end:]


def render_pdf(html: str, out_path, *, header_left: str, header_right: str,
               footer_left: str, title: Optional[str] = None,
               max_splits: int = 400) -> int:
    """Lay out ``html`` (the report's PDF-mode HTML) on A4 pages and write it to
    ``out_path``. Returns the number of pages. Writes to ``<out>.part`` first,
    so a failure never leaves a truncated file under the final name."""
    _ensure_app()
    _ensure_fonts()
    from PySide6.QtCore import QMarginsF, QRectF, QSizeF, Qt, QUrl
    from PySide6.QtGui import (QColor, QFont, QPageLayout, QPageSize, QPainter,
                               QPdfWriter, QPen, QTextDocument)

    out_path = Path(out_path)
    tmp = out_path.with_name(out_path.name + ".part")
    writer = QPdfWriter(str(tmp))
    writer.setResolution(PAGE_DPI)
    writer.setCreator("CortexDF")
    if title:
        writer.setTitle(title)
    left, top, right, bottom = _MARGINS_MM
    writer.setPageLayout(QPageLayout(
        QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Portrait,
        QMarginsF(left, top, right, bottom), QPageLayout.Unit.Millimeter))

    body = writer.pageLayout().paintRectPixels(PAGE_DPI)
    w, h = float(body.width()), float(body.height())
    icons = _icon_images()

    def lay_out(markup: str, device=writer) -> QTextDocument:
        d = QTextDocument()
        d.documentLayout().setPaintDevice(device)
        d.setDefaultFont(QFont(_BODY_FONT, 9))
        for name, image in icons.items():
            d.addResource(QTextDocument.ResourceType.ImageResource,
                          QUrl(f"icon:{name}"), image)
        d.setHtml(markup)
        d.setPageSize(QSizeF(w, h))
        return d

    # Qt paginates tables line by line, so a row could start at the foot of one
    # page and end on the next (a finding's title here, its timestamp there).
    # Split each such table in the HTML before the straddling row, until no
    # row straddles; each split moves the rest of the document, hence the loop.
    doc = lay_out(html)
    done = set()
    for _ in range(max_splits):
        hit = _first_straddling_row(doc, h)
        if hit is None or hit in done:      # nothing left, or nothing more to gain
            break
        done.add(hit)
        html = _split_table(html, *hit)
        doc = lay_out(html)
    pages = doc.pageCount()

    mm = PAGE_DPI / 25.4
    small = QFont(_BODY_FONT, 7)
    rule = QPen(QColor("#c2ccd8"))
    rule.setWidthF(0.8 * PAGE_DPI / 72.0)
    painter = QPainter()
    if not painter.begin(writer):
        raise PdfRenderError(f"cannot write {out_path}")
    try:
        for i in range(pages):
            if i:
                writer.newPage()
            painter.save()
            painter.setClipRect(QRectF(0, 0, w, h))
            painter.translate(0, -i * h)
            doc.drawContents(painter, QRectF(0, i * h, w, h))
            painter.restore()
            # running header / footer, in the page margins
            painter.setFont(small)
            painter.setPen(QColor("#5b6472"))
            head = QRectF(0, -top * mm + 6 * mm, w, 8 * mm)
            painter.drawText(head, int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                             header_left)
            painter.drawText(head, int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                             header_right)
            painter.setPen(rule)
            painter.drawLine(0, int(-top * mm + 14.5 * mm), int(w), int(-top * mm + 14.5 * mm))
            painter.drawLine(0, int(h + 5 * mm), int(w), int(h + 5 * mm))
            painter.setPen(QColor("#5b6472"))
            foot = QRectF(0, h + 6 * mm, w, 8 * mm)
            painter.drawText(foot, int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                             footer_left)
            painter.drawText(foot, int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                             f"Page {i + 1} of {pages}")
    finally:
        painter.end()
    del painter, writer
    if not tmp.is_file() or tmp.stat().st_size == 0:
        raise PdfRenderError(f"the PDF writer produced no output for {out_path}")
    os.replace(tmp, out_path)
    return pages
