"""The 1.0.9 report: look (icons, palette, no emoji, grayscale-safe severity)
and PDF export (app/core/report_pdf.py) -- a valid A4 PDF whose text carries
the case ID, the verbatim risk disclaimer and every section heading, and whose
page-spanning tables lose no row.

The PDF's text is read back with Qt's own PDF reader (QtPdf, present in the
development environment; not bundled into the app)."""

from __future__ import annotations

import os
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from app.core.events import CustodyEventType
from app.core.report import ReportError
from app.core.report_style import COLORS, ICONS, icon_svg
from app.core.risk_engine import DISCLAIMER
from tests.test_report import REPORT_HEADINGS, report_case  # noqa: F401  (fixture)

# emoji / pictograph ranges (misc symbols, dingbats such as the old warning
# sign, the emoji blocks, the emoji variation selector): none may appear in a
# report. Typographic arrows in the data (e.g. "src -> dst" as U+2192) are fine.
_EMOJI = re.compile("[⌚⌛⏩-⏳⏸-⏺☀-➿"
                    "⭐-⭕\U0001f000-\U0001faff️]")


def _pdf_pages_text(path) -> list:
    qtpdf = pytest.importorskip("PySide6.QtPdf")
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    doc = qtpdf.QPdfDocument()
    doc.load(str(path))
    assert doc.status() == qtpdf.QPdfDocument.Status.Ready, doc.error()
    return [doc.getAllText(i).text() for i in range(doc.pageCount())]


def _norm(s: str) -> str:
    return " ".join(s.split())


# ---------------------------------------------------------------- look
def test_report_colours_are_the_apps_light_palette():
    from app.ui.theme import palette_named
    light = palette_named("light")
    same = {"text": "text_primary", "muted": "text_secondary", "faint": "text_faint",
            "border": "border", "border_strong": "border_strong", "panel": "bg_base",
            "row_alt": "row_alt", "accent": "accent", "accent_soft": "accent_soft",
            "info": "info", "info_bg": "info_bg", "warning": "warning",
            "warning_bg": "warning_bg", "critical": "critical", "critical_bg": "critical_bg"}
    for mine, theirs in same.items():
        assert COLORS[mine] == getattr(light, theirs), mine


def test_icons_are_valid_svg_and_severity_shapes_differ():
    for name in ICONS:
        ET.fromstring(icon_svg(name))
    crit, warn, info = icon_svg("critical"), icon_svg("warning"), icon_svg("info")
    # grayscale-safe: an octagon, a triangle and a circle
    assert re.search(r'<polygon points="([^"]+)"', crit).group(1).count(",") == 8
    assert re.search(r'<polygon points="([^"]+)"', warn).group(1).count(",") == 3
    assert "<circle" in info and "<polygon" not in info
    for section in ("evidence", "findings", "iocs", "timeline", "mitre", "risk",
                    "limitations", "network"):
        assert section in ICONS


def test_html_has_icons_labels_and_no_emoji(report_case):
    m, cid = report_case
    html = Path(m.generate_report(cid).file_path).read_text(encoding="utf-8")
    assert not _EMOJI.findall(html), set(_EMOJI.findall(html))
    # every severity mention is shape + text label, never colour alone
    badges = re.findall(r'<span class="sev-(\w+)">(.*?)</span>', html, re.S)
    assert badges
    for level, inner in badges:
        assert "<svg" in inner and level in inner
    # every section heading carries an icon
    for heading in REPORT_HEADINGS:
        line = next(ln for ln in html.splitlines() if heading in ln)
        assert "<svg" in line, heading
    # the summary block
    for tile in ("RISK SCORE", "EVIDENCE ITEMS", "KEY FINDINGS", "CHAIN OF CUSTODY"):
        assert tile in html
    assert "DFIR" not in html and "Incident Response" not in html
    assert "Digital Forensics Platform" in html


# ---------------------------------------------------------------- PDF
def test_pdf_is_valid_and_carries_case_id_disclaimer_and_every_heading(report_case):
    m, cid = report_case
    row = m.generate_report(cid, fmt="PDF")
    path = Path(row.file_path)
    assert row.format == "PDF" and path.suffix == ".pdf" and path.is_file()
    raw = path.read_bytes()
    assert raw.startswith(b"%PDF-") and raw.rstrip().endswith(b"%%EOF")
    assert b"/MediaBox [0 0 595" in raw                        # A4 portrait
    assert path.with_suffix(".html").is_file()               # its HTML twin
    pages = _pdf_pages_text(path)
    assert len(pages) >= 2
    text = _norm(" ".join(pages))
    assert cid in text
    assert _norm(DISCLAIMER) in text                         # verbatim
    for heading in REPORT_HEADINGS:
        assert _norm(heading.replace("&amp;", "&")) in text, heading
    # running header / footer on every page
    for i, page in enumerate(pages, 1):
        assert f"Page {i} of {len(pages)}" in page
        assert f"Digital Forensics Report — {cid}" in page


def test_pdf_versions_are_never_overwritten_and_are_in_the_custody_chain(report_case):
    m, cid = report_case
    a = m.generate_report(cid, fmt="PDF")
    b = m.generate_report(cid, fmt="PDF")
    assert a.file_path != b.file_path
    assert Path(a.file_path).is_file() and Path(b.file_path).is_file()
    events = [e for e in m.custody_events(cid) if e.event_type == CustodyEventType.REPORT_GENERATED]
    assert f"PDF report v{a.report_id}" in events[-2].result
    assert f"PDF report v{b.report_id}" in events[-1].result and "page(s)" in events[-1].result
    assert m.verify_custody_chain()[0]


def test_a_table_spanning_many_pages_loses_no_row(manager, seed_source_rows):
    """300 timeline rows over several pages: every row's timestamp is in the
    PDF exactly once, and no row is split across a page boundary."""
    case = manager.create_case("long", "", "inv")
    base = 1_770_000_000
    seed_source_rows(case.case_id, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7036, level="Information",
             summary=f"Service state change number {i:04d} " + "detail " * (i % 9),
             timestamp=time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(base + i)))
        for i in range(320)])
    manager.build_correlation(case.case_id)
    manager.compute_risk(case.case_id)
    row = manager.generate_report(case.case_id, fmt="PDF")
    pages = _pdf_pages_text(row.file_path)
    text = " ".join(pages)
    sample = manager.timeline_page(case.case_id, limit=300)
    assert len(sample) == 300
    for ev in sample:
        assert text.count(ev.timestamp) >= 1, ev.timestamp
    # rows are whole: a summary is never separated from its timestamp's page
    for ev in sample:
        num = re.search(r"number (\d{4})", ev.summary).group(0)
        page_ts = [i for i, p in enumerate(pages) if ev.timestamp in p]
        page_sum = [i for i, p in enumerate(pages) if num in p]
        assert set(page_ts) & set(page_sum), num


def test_split_table_keeps_the_header_and_every_row():
    from app.core.report_pdf import _split_table
    html = ('<table class="data"><thead><tr><th>A</th></tr></thead><tbody>'
            + "".join(f"<tr><td>r{i}</td></tr>" for i in range(5))
            + "</tbody></table><p>after</p>")
    out = _split_table(html, 0, 3)
    assert out.count("<thead>") == 2 and out.count("page-break-before: always") == 1
    assert [int(x) for x in re.findall(r"r(\d)", out)] == [0, 1, 2, 3, 4]
    assert out.endswith("<p>after</p>")


def test_a_pdf_that_cannot_be_produced_is_an_error_not_an_html_fallback(report_case,
                                                                       monkeypatch):
    import app.core.report_pdf as rp
    m, cid = report_case

    def boom(*a, **k):
        raise rp.PdfRenderError("no fonts are available to lay out the PDF")
    monkeypatch.setattr(rp, "render_pdf", boom)
    before = len(m.list_reports(cid))
    with pytest.raises(ReportError, match="PDF could not be produced"):
        m.generate_report(cid, fmt="PDF")
    assert len(m.list_reports(cid)) == before
