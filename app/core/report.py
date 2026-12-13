"""Stage 8 Part A -- Case Report Generator.

One self-contained HTML report per generation, from a Jinja2 template, written
to ``data/<case_id>/reports/`` and logged in the ``Reports`` table. Reports are
**never overwritten** -- each call is a new timestamped version.

PDF (1.0.9): the same template renders a PDF variant, laid out by Qt's own
text engine and written with ``QPdfWriter`` (``app/core/report_pdf.py``) -- A4,
page numbers, a running header / footer with the case ID and generation time.
No new native dependency: WeasyPrint needed GTK libraries and QtWebEngine a
Chromium subprocess, and neither is used. A PDF generation writes both
``<base>.pdf`` and its ``<base>.html`` twin; the ``Reports`` row and the custody
event name the PDF.

The generator only *reads*. It takes the ``CaseManager`` so it can reuse every
existing read facade (staleness checks, traceability resolvers, ...) instead of
re-deriving them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional

if TYPE_CHECKING:  # avoid importing the repo layer at module load
    from app.db.repositories import ReportRow

from app.core.events import CustodyEventType
from app.core.findings import FindingSeverity
from app.core.mitre import BEACONING_NOTE, PROCESS_DISCREPANCY_NOTE
from app.core.risk_engine import DISCLAIMER
from app.core.report_style import (
    COLORS,
    SEVERITY_ICON,
    band_color as _band_color,
    icon_svg,
)
from app.core.utils import utcnow_iso
from app.paths import resource_path

__all__ = ["ReportGenerator", "LIMITATIONS", "TIMELINE_EXCERPT_CAP", "ReportError",
           "SOURCE_LABELS"]

TOOL_TAG = "CortexDF/ReportGenerator"
# read-only bundled resource -- see app/paths.resource_path
TEMPLATE_DIR = resource_path("app", "report_templates")
TIMELINE_EXCERPT_CAP = 300          # chronological sample rows embedded
TIMELINE_LINKED_CAP = 500           # finding-linked rows embedded
IOC_EXCERPT_CAP = 200              # single-source IOC rows embedded (most-seen first)
NETWORK_FILES_CAP = 100            # reconstructed-object rows embedded per capture
NETWORK_TOP_N = 15                 # "most frequent" rows per network summary list
ProgressHook = Callable[[int, int, str], None]

# What is actually true of the built system (not generic boilerplate). Shown in
# the report's Limitations section.
LIMITATIONS = [
    "Disk analysis reads raw/dd and E01 (EWF1, incl. split) images. It parses NTFS "
    "($MFT, Prefetch, Registry) and lists ext2/3/4 files; other filesystems are "
    "detected and named but not parsed, and EWF2 / virtual-disk containers must be "
    "converted to raw first. Multi-partition images are flagged but only the first "
    "NTFS volume is parsed.",
    "Registry analysis covers a fixed set of autostart / recent-activity keys "
    "(Run, RunOnce, RecentDocs, UserAssist) -- it is not a full hive walk.",
    "$MFT entries are not stored in the unified timeline (a volume holds 100,000 to "
    "1,000,000 of them); they are queryable on demand in the application's Timeline "
    "view.",
    "IOC extraction produces six deterministic types (IP address, file path, "
    "command line, DLL name, registry persistence value, domain). DOMAIN and FILE_HASH "
    "have narrower coverage: domains come only from packet-capture evidence (DNS "
    "queries, TLS server names, HTTP Host headers), so a case without a capture has "
    "none; FILE_HASH is not an IOC type -- objects rebuilt from HTTP are hashed in the "
    "Network Analysis results, but their hashes are not extracted as IOCs.",
    "Network analysis reads pcap and pcapng captures (gzip-compressed, or several in a "
    "zip, included). It decodes Ethernet (incl. VLAN, PPPoE, MPLS), Linux cooked v1/v2, "
    "loopback and raw-IP link layers; 802.11 captures are not decoded. Nothing is "
    "decrypted: HTTPS content is unreadable and only TLS handshake metadata (server "
    "name, versions) is recorded; HTTP/2 and QUIC are not parsed; IPv6 fragments are "
    "not reassembled.",
    "HTTP objects are rebuilt only from unencrypted HTTP/1.x, and only when every byte "
    "is in the capture (no packet loss, no snaplen truncation, within a 128 MiB "
    "per-connection cap). Objects that are only partly present are listed as "
    "incomplete, never partially rebuilt.",
    "Regular-interval (beaconing) and port-scan-shaped detections are fixed-threshold "
    "timing / count measurements (at least 20 connections to one destination with an "
    "interval spread of at most 10% of the mean; failed attempts on at least 15 ports of "
    "one host within 5 minutes). Beacons with more jitter or carried inside one "
    "long-lived connection, and slower or distributed scans, are not detected; a "
    "detection is a measurement, not a verdict.",
    "Packet-capture connection starts are not stored in the unified timeline (one port "
    "scan is thousands of connections); they are queryable on demand. DNS queries, HTTP "
    "requests and TLS handshakes are stored.",
    "RAM analysis depends on Volatility 3 having (or being able to download) the "
    "correct symbol table for the image's OS build. Network-connection recovery "
    "on recent Windows builds uses windows.netstat where windows.netscan returns "
    "nothing.",
    "Windows Event Log rule matching is exact event-ID/channel matching for five "
    "documented patterns; it is not a general detection engine, and depends on "
    "the relevant audit policies having been enabled on the source host.",
    "MITRE ATT&CK mappings are derived only from the deterministic signals "
    "present in this case -- this is not a claim of comprehensive technique "
    "coverage. Ambiguous signals (e.g. a psscan/pslist process-count "
    "discrepancy) are reported as notes, not mapped to a technique.",
    "The Risk Score is a rule-based prioritization aid with transparent, "
    "intentionally approximate weights. It is not a verdict.",
    "The PDF version of this report is laid out by the application's built-in Qt text "
    "engine from the same content as the HTML version; the HTML version is the reference "
    "rendering.",
    "The chain of custody is a single global hash chain across all cases in the "
    "shared database; a tampered event anywhere invalidates every later event.",
    "A .cortexdf export bundle carries this case's custody subsequence with its "
    "original hashes; it is verified only for internal self-consistency. It does "
    "not prove the integrity of the originating installation's other cases, nor "
    "that no event was omitted between the exported ones.",
    "Bundle signatures use an Ed25519 key generated per installation. They prove "
    "the bundle was produced by that installation and is unaltered since -- there "
    "is no certificate authority or published-key infrastructure, so they are "
    "not independently third-party-verifiable.",
    "The case database is encrypted at rest (SQLCipher / AES-256), but its key is "
    "held in the operating system's credential store and is therefore bound to "
    "the OS user account, not to an application password -- anything running as "
    "that user can read the case data. The evidence originals beside the database "
    "are stored unencrypted; OS full-disk encryption remains the protection for "
    "those.",
]

_SEVERITY_ORDER = [FindingSeverity.CRITICAL, FindingSeverity.WARNING, FindingSeverity.INFO]

_RUN_CUSTODY_EVENTS = {
    CustodyEventType.NORMALIZATION_STARTED, CustodyEventType.NORMALIZATION_COMPLETED,
    CustodyEventType.RISK_SCORING_STARTED, CustodyEventType.RISK_SCORING_COMPLETED,
}
_VERIFY_EVENTS = {CustodyEventType.EVIDENCE_VERIFIED, CustodyEventType.VERIFICATION_FAILED}


@dataclass
class ReportContext:
    """Everything the template renders. Plain dicts/lists -- JSON-safe."""
    generated_at: str
    case: Dict[str, Any]
    evidence: List[Dict[str, Any]]
    analysis_runs: List[Dict[str, Any]]
    stage_events: List[Dict[str, Any]]
    findings_by_severity: List[Dict[str, Any]]
    finding_count: int
    iocs_correlated: List[Dict[str, Any]]
    iocs_single: List[Dict[str, Any]]
    iocs_single_total: int
    ioc_total: int
    timeline_total: int
    timeline_linked: List[Dict[str, Any]]
    timeline_sample: List[Dict[str, Any]]
    mitre: List[Dict[str, Any]]
    mitre_notes: List[str]
    risk: Optional[Dict[str, Any]]
    disclaimer: str
    limitations: List[str]
    snapshot: Dict[str, Any]
    custody: Dict[str, Any]
    network: Optional[Dict[str, Any]] = None   # present only for a case with a capture


class ReportError(RuntimeError):
    """A report could not be produced (reported to the investigator)."""


# Human names for the stored tables a timeline event / IOC came from -- the
# report is read by people who never see the database schema.
SOURCE_LABELS = {
    "RAM_Processes": "RAM: processes",
    "RAM_Network_Connections": "RAM: network connections",
    "RAM_Dlls": "RAM: loaded DLLs",
    "RAM_CommandLines": "RAM: command lines",
    "Disk_MFT_Entries": "Disk: $MFT",
    "Disk_Prefetch_Entries": "Disk: Prefetch",
    "Disk_Registry_Entries": "Disk: Registry",
    "Disk_Fs_Entries": "Disk: file listing",
    "Log_Events": "Logs: events",
    "Net_Connections": "Network: connections",
    "Net_Dns_Queries": "Network: DNS",
    "Net_Http_Requests": "Network: HTTP",
    "Net_Tls_Handshakes": "Network: TLS",
    "Net_Files": "Network: HTTP objects",
}
_IOC_LABELS = {
    "IP_ADDRESS": "IP address", "FILE_PATH": "File path", "COMMAND_LINE": "Command line",
    "DLL_NAME": "DLL name", "REGISTRY_PERSISTENCE_VALUE": "Registry Run/RunOnce",
    "DOMAIN": "Domain",
}
_EVENT_LABELS = {
    CustodyEventType.NORMALIZATION_STARTED: "Timeline and IOC build started",
    CustodyEventType.NORMALIZATION_COMPLETED: "Timeline and IOC build completed",
    CustodyEventType.RISK_SCORING_STARTED: "Risk scoring started",
    CustodyEventType.RISK_SCORING_COMPLETED: "Risk scoring completed",
}
_FILE_STATUS_LABELS = {"RECONSTRUCTED": "Reconstructed", "INCOMPLETE": "Incomplete",
                       "NOT_SAVED": "Hashed, not saved"}

# per-rendering layout numbers (HTML pixels: 1/96 inch in a browser and in Qt's
# PDF layout alike). Qt ignores CSS padding on cells, hence cellpadding.
_LAYOUT = {
    "html": {"cellpad": 4, "calloutpad": 9, "kvpad": 2, "tilepad": 8, "tilespace": 6,
             "bw": "1px"},
    "pdf": {"cellpad": 3, "calloutpad": 7, "kvpad": 1, "tilepad": 6, "tilespace": 5,
            "bw": "1px"},
}


def _f(finding) -> Dict[str, Any]:
    return {
        "finding_id": finding.finding_id, "category": finding.category,
        "severity": finding.severity, "title": finding.title,
        "summary": finding.summary, "created_at": finding.created_at,
        "source_reference": finding.source_reference,
        "details": finding.details or {},
    }


class ReportGenerator:
    def __init__(self, manager, data_root: Path | str) -> None:
        self._m = manager
        self._data_root = Path(data_root)

    # -- gather ---------------------------------------------------
    def gather(self, case_id: str) -> ReportContext:
        m = self._m
        case = m.get_case(case_id)
        if case is None:
            raise ValueError(f"no such case: {case_id!r}")

        # -- evidence + verification history --------------------
        evidence = []
        for ev in m.list_evidence(case_id, include_archived=True):
            hist = [
                {"timestamp": e.timestamp, "event_type": e.event_type,
                 "result": e.result or "", "actor": e.actor}
                for e in m.evidence_custody_events(ev.evidence_id)
                if e.event_type in _VERIFY_EVENTS
            ]
            evidence.append({
                "evidence_id": ev.evidence_id, "file_name": ev.file_name,
                "evidence_type": ev.evidence_type, "size_bytes": ev.size_bytes,
                "sha256": ev.sha256, "imported_at": ev.imported_at,
                "source_path": ev.source_path, "stored_path": ev.stored_path,
                "archived": bool(ev.archived_at),
                "verification_history": hist,
                "ever_failed": any(h["event_type"] == CustodyEventType.VERIFICATION_FAILED
                                   for h in hist),
                "last_verification": (hist[-1] if hist else None),
            })

        # -- what was run --------------------------------------
        runs = [
            {"evidence_id": r.evidence_id, "analyzer_type": r.analyzer_type,
             "tool_name": r.tool_name, "tool_version": r.tool_version,
             "plugin_or_module": r.plugin_or_module, "status": r.status,
             "started_at": r.started_at, "finished_at": r.finished_at,
             "command_executed": r.command_executed}
            for r in m.case_analysis_runs(case_id)
        ]
        stage_events = [
            {"timestamp": e.timestamp, "event_type": e.event_type,
             "result": e.result or "", "tool_used": e.tool_used or "", "actor": e.actor}
            for e in m.custody_events(case_id)
            if e.event_type in _RUN_CUSTODY_EVENTS
        ]

        # -- findings grouped -----------------------------------
        findings = m.case_findings(case_id, include_superseded=False)
        by_sev = []
        for sev in _SEVERITY_ORDER:
            group = [_f(f) for f in findings if f.severity == sev]
            if not group:
                continue
            cats: Dict[str, list] = {}
            for f in group:
                cats.setdefault(f["category"], []).append(f)
            by_sev.append({
                "severity": sev,
                "count": len(group),
                "categories": [{"category": c, "findings": fs} for c, fs in sorted(cats.items())],
            })

        # -- IOCs: correlated vs single ------------------------
        # "Corroborated across sources" == the IOC has a Stage-6 cross-source
        # correlation Finding (>1 distinct source *table*). A high source_count
        # alone only means "seen in many rows" (often the same table) and does
        # NOT count. The correlation-Finding set is small, so the corroborated
        # IOCs are fetched by exact value; only a bounded, most-seen-first
        # excerpt of the (potentially tens-of-thousands) single-source IOCs is
        # materialised -- the full set stays in the application's IOC browser.
        correlated_keys = {}
        for f in m.correlation_findings(case_id):
            d = f.details or {}
            if d.get("value"):
                correlated_keys[(d.get("ioc_type"), d["value"])] = d.get("source_tables", [])
        iocs_c = []
        for (ioc_type, value), tables in correlated_keys.items():
            i = m.ioc_by_value(case_id, ioc_type, value)
            if i is None:
                continue
            iocs_c.append({
                "ioc_type": i.ioc_type, "value": i.value,
                "first_seen": i.first_seen, "last_seen": i.last_seen,
                "source_count": i.source_count, "source_tables": tables,
            })
        iocs_c.sort(key=lambda r: (r["ioc_type"], r["value"].lower()))
        iocs_s = [
            {"ioc_type": i.ioc_type, "value": i.value,
             "first_seen": i.first_seen, "last_seen": i.last_seen,
             "source_count": i.source_count}
            for i in m.top_single_source_iocs(
                case_id, exclude=list(correlated_keys), limit=IOC_EXCERPT_CAP)
        ]
        ioc_total = m.ioc_count(case_id)
        iocs_single_total = ioc_total - len(iocs_c)

        # -- timeline excerpt ---------------------------------
        timeline_total = m.timeline_count(case_id) if m.has_correlation(case_id) else 0
        linked_refs: list = []
        if timeline_total:
            for f in findings:
                linked_refs += m._finding_sources.for_finding(f.finding_id)
            linked = m._timeline.events_for_refs(
                case_id, linked_refs, limit=TIMELINE_LINKED_CAP)
            sample = m.timeline_page(case_id, offset=0, limit=TIMELINE_EXCERPT_CAP)
        else:
            linked, sample = [], []
        tl = lambda e: {"timestamp": e.timestamp, "event_type": e.event_type,
                        "source_table": e.source_table, "evidence_id": e.evidence_id,
                        "summary": e.summary}
        timeline_linked = [tl(e) for e in linked]
        timeline_sample = [tl(e) for e in sample]

        # -- MITRE -------------------------------------------
        mitre = [
            {"technique_id": mp.technique_id, "technique_name": mp.technique_name,
             "tactic": mp.tactic, "rationale": mp.rationale,
             "finding_id": mp.finding_id, "ioc_id": mp.ioc_id}
            for mp in m.mitre_mappings(case_id)
        ]
        mitre_notes = []
        if any(f.category == "RAM" and "psscan found" in (f.title or "") for f in findings):
            mitre_notes.append(PROCESS_DISCREPANCY_NOTE)
        if any(f.category == "NETWORK" and (f.details or {}).get("pattern") == "beaconing"
               for f in findings):
            mitre_notes.append(BEACONING_NOTE)

        # -- risk ------------------------------------------
        risk = None
        rs = m.risk_score(case_id)
        if rs is not None:
            rf = next((f for f in m.risk_findings(case_id)
                       if f.category == "RISK"), None)
            rd = (rf.details if rf else {}) or {}
            risk = {
                "total_score": rs.total_score, "band": rs.band,
                "computed_at": rs.computed_at,
                "components": [
                    {"key": c.component_key, "points": c.points, "reason": c.reason,
                     "finding_id": c.finding_id, "ioc_id": c.ioc_id,
                     "mapping_id": c.mapping_id}
                    for c in rs.components
                ],
                "activity_window": rd.get("activity_window", [None, None]),
                "implausible_timestamps_ignored": rd.get("implausible_timestamps_ignored", 0),
            }

        # -- snapshot + staleness -------------------------
        corr_stale = m.correlation_is_stale(case_id)
        risk_stale = m.risk_is_stale(case_id)
        snapshot = {
            "risk_computed_at": m.risk_computed_at(case_id),
            "correlation_built_at": m.correlation_built_at(case_id),
            "risk_is_stale": risk_stale,
            "correlation_is_stale": corr_stale,
            "any_stale": bool(risk_stale or corr_stale),
        }

        ok, bad_id = m.verify_custody_chain()
        custody = {"intact": ok, "broken_at_event_id": bad_id,
                   "total_events": len(m.custody_events(case_id))}
        # If this case arrived via a .cortexdf import, its original custody
        # subsequence is held verbatim in Imported_Custody_Events and is verified
        # for internal self-consistency only -- NOT a global cross-case replay.
        if m.case_has_imported_custody(case_id):
            sub_ok, first_bad = m.verify_imported_custody_subsequence(case_id)
            imported = m.imported_custody_events(case_id)
            custody["imported"] = {
                "present": True,
                "event_count": len(imported),
                "subsequence_self_consistent": sub_ok,
                "first_inconsistent_origin_event_id": first_bad,
                "note": (
                    "This case was imported from a .cortexdf bundle. Its custody "
                    "chain is internally verified (each event's hash derives "
                    "correctly from its fields and its predecessor's hash); it "
                    "does not prove the integrity of the originating "
                    "installation's other cases."
                ),
            }
        else:
            custody["imported"] = {"present": False}

        return ReportContext(
            generated_at=utcnow_iso(),
            case={"case_id": case.case_id, "title": case.title,
                  "description": case.description, "investigator_name": case.investigator_name,
                  "created_at": case.created_at, "status": case.status,
                  "archived": bool(case.archived_at)},
            evidence=evidence, analysis_runs=runs, stage_events=stage_events,
            findings_by_severity=by_sev, finding_count=len(findings),
            iocs_correlated=iocs_c, iocs_single=iocs_s,
            iocs_single_total=iocs_single_total, ioc_total=ioc_total,
            timeline_total=timeline_total, timeline_linked=timeline_linked,
            timeline_sample=timeline_sample,
            mitre=mitre, mitre_notes=mitre_notes,
            risk=risk, disclaimer=DISCLAIMER, limitations=LIMITATIONS,
            snapshot=snapshot, custody=custody,
            network=self._network_section(case_id, findings),
        )

    def _network_section(self, case_id: str, findings) -> Optional[Dict[str, Any]]:
        """Per packet-capture evidence item: what was read, what was found, and
        what could not be read. None when the case holds no capture, so the
        report of every other case is unchanged."""
        m = self._m
        captures = [e for e in m.list_evidence(case_id, include_archived=True)
                    if e.evidence_type == "Network"]
        if not captures:
            return None
        items = []
        for ev in captures:
            eid = ev.evidence_id
            infos = m.network_capture_info(eid)
            files = m.net_files_page(eid, limit=NETWORK_FILES_CAP)
            pattern = [_f(f) for f in findings
                       if f.evidence_id == eid and f.category == "NETWORK"
                       and (f.details or {}).get("pattern") in ("beaconing", "port_scan", "rollup")]
            items.append({
                "evidence_id": eid, "file_name": ev.file_name,
                "analysed": m.has_network_analysis(eid),
                "counts": m.network_counts(eid),
                "captures": [{
                    "source_file": i.source_file, "file_format": i.file_format,
                    "gzip": i.gzip_compressed, "frames": i.frame_count,
                    "first_packet": i.first_packet, "last_packet": i.last_packet,
                    "linktypes": i.linktypes,
                    "snaplen_truncated_frames": i.snaplen_truncated_frames,
                    "truncated_tail": i.truncated_tail, "stopped_early": i.stopped_early,
                    "not_decoded": {k: v for k, v in (i.decode_stats or {}).items()},
                } for i in infos],
                "top_dns": m.network_top_values([eid], "Net_Dns_Queries", "query_name",
                                                limit=NETWORK_TOP_N),
                "top_sni": m.network_top_values([eid], "Net_Tls_Handshakes", "server_name",
                                                limit=NETWORK_TOP_N),
                "top_http_hosts": m.network_top_values([eid], "Net_Http_Requests", "host",
                                                       limit=NETWORK_TOP_N),
                "top_destinations": m.network_top_values([eid], "Net_Connections", "dst_ip",
                                                         limit=NETWORK_TOP_N),
                "files": [{
                    "timestamp": f.timestamp, "direction": f.direction, "status": f.status,
                    "file_name": f.file_name, "host": f.host, "uri": f.uri,
                    "size_bytes": f.size_bytes, "transferred_bytes": f.transferred_bytes,
                    "sha256": f.sha256, "status_reason": f.status_reason,
                } for f in files],
                "files_total": m.net_files_count(eid),
                "pattern_findings": pattern,
                "protocols": m.network_protocol_summary(eid, classify=False),
            })
        return {"items": items, "files_cap": NETWORK_FILES_CAP}

    # -- render + persist -------------------------------------
    def _render(self, ctx: ReportContext, mode: str = "html") -> str:
        """The report as HTML: ``mode="html"`` for the browser (icons inline),
        ``mode="pdf"`` for Qt's text engine (icons as image resources)."""
        from jinja2 import Environment, FileSystemLoader, select_autoescape
        from markupsafe import Markup

        from app.version import __version__

        env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html", "xml", "j2"]),
            trim_blocks=True, lstrip_blocks=True,
        )
        env.filters["humansize"] = _humansize
        env.filters["prettyjson"] = lambda v: json.dumps(v, indent=2, default=str)
        env.filters["source_label"] = lambda t: SOURCE_LABELS.get(t, t or "—")
        env.filters["ioc_label"] = lambda t: _IOC_LABELS.get(t, t)
        env.filters["event_label"] = lambda t: _EVENT_LABELS.get(t, t)
        env.filters["status_label"] = lambda t: _FILE_STATUS_LABELS.get(t, t)

        if mode == "pdf":
            from app.core.report_pdf import icon_px

            def icon(name: str, size: float = 10.5) -> Markup:
                px = icon_px(size)
                return Markup(f'<img src="icon:{name}" width="{px}" height="{px}">')
        else:
            def icon(name: str, size: float = 12) -> Markup:
                svg = icon_svg(name, int(size))
                return Markup(svg.replace("<svg ", '<svg class="ico" ', 1))

        risk_section_no = 8 + (1 if ctx.network else 0)
        return env.get_template("case_report.html.j2").render(
            ctx=ctx, mode=mode, c=COLORS, icon=icon, sev_icon=SEVERITY_ICON,
            band_color=_band_color, app_version=__version__,
            risk_section_no=risk_section_no, **_LAYOUT[mode])

    def generate(
        self, case_id: str, *, fmt: str = "HTML",
        progress: Optional[ProgressHook] = None,
    ) -> "ReportRow":
        from app.db.repositories import ReportRepository

        fmt = (fmt or "HTML").upper()
        if progress:
            progress(0, 3, "Gathering case data…")
        ctx = self.gather(case_id)

        if progress:
            progress(1, 3, "Rendering report…")
        htmltext = self._render(ctx, "html")

        out_dir = self._data_root / case_id / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%f")
        base = f"report_{case_id}_{stamp}"
        # never overwrite a previous version, even on a same-microsecond collision
        n = 0
        while (out_dir / f"{base}.html").exists() or (out_dir / f"{base}.pdf").exists():
            n += 1
            base = f"report_{case_id}_{stamp}-{n}"

        html_path = out_dir / f"{base}.html"
        html_path.write_text(htmltext, encoding="utf-8")

        actual_fmt = "HTML"
        file_path = html_path
        pages = None
        if fmt == "PDF":
            from app.core.report_pdf import PdfRenderError, render_pdf

            if progress:
                progress(2, 4, "Laying out the PDF…")
            pdf_path = out_dir / f"{base}.pdf"
            try:
                pages = render_pdf(
                    self._render(ctx, "pdf"), pdf_path,
                    header_left=f"Digital Forensics Report — {case_id}",
                    header_right=ctx.case.get("title") or "",
                    footer_left=f"CortexDF · generated {ctx.generated_at} UTC",
                    title=f"Digital Forensics Report — {case_id}")
            except PdfRenderError as exc:
                html_path.unlink(missing_ok=True)
                raise ReportError(f"the PDF could not be produced: {exc}") from exc
            actual_fmt, file_path = "PDF", pdf_path

        if progress:
            progress(2, 3, "Recording report version…")
        repo = ReportRepository(self._m.db)
        row = repo.add(
            case_id=case_id, generated_at=ctx.generated_at, fmt=actual_fmt,
            file_path=str(file_path),
            risk_computed_at=ctx.snapshot["risk_computed_at"],
            correlation_built_at=ctx.snapshot["correlation_built_at"],
            was_stale=ctx.snapshot["any_stale"],
        )
        self._m._custody.append(
            actor=self._m.actor, event_type=CustodyEventType.REPORT_GENERATED,
            case_id=case_id,
            result=f"{actual_fmt} report v{row.report_id} -> {file_path.name}"
                   + (f" ({pages} page(s); HTML copy {html_path.name})" if pages else "")
                   + ("  (inputs were STALE at generation time)" if ctx.snapshot["any_stale"] else ""),
            tool_used=TOOL_TAG,
        )
        if progress:
            progress(3, 3, "Done.")
        return row


def _humansize(n: Optional[int]) -> str:
    if not n:
        return "0 B"
    v = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024 or unit == "TB":
            return f"{v:.0f} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024
    return f"{n} B"
