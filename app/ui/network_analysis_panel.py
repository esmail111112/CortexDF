"""Network Analysis section of the Evidence Detail dialog (Network evidence only).

Same shape as the RAM / Disk / Log panels: a threaded run with progress, the
capture summary in an info strip (what was read, and what could not be), the
Findings zone on the left -- regular-interval and port-scan-shaped Findings are
WARNING, so they sort to the top of it -- and the results on the right as
paged, filterable tables: a per-protocol summary, Connections, DNS, HTTP, TLS,
reconstructed files, and the Runs / audit trail. Every table is SQL-paged (a
capture can hold far more rows than a widget should) and sorts on the server
when a column header is clicked.

Each connection carries the application protocol that ran over it and the
basis for saying so -- *observed* (a TLS / HTTP / DNS message was parsed on
that flow) or a *port guess* (only a well-known port matched). The two are
never blended: the Protocols tab counts them separately and the Connections
table marks every port guess as one.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager
from app.core.findings import FindingCategory
from app.core.net_flows import TCP_STATE_DESCRIPTIONS
from app.core.pcap_reader import LINKTYPE_NAMES
from app.core.well_known_ports import known_service
from app.db.repositories.network_repository import BASIS_OBSERVED, BASIS_PORT
from app.ui import notify, theme
from app.ui.analysis_run import run_job
from app.ui.findings_section import FindingsSection
from app.ui.results_table import TAG_PORT, ResultsTable, RowTag
from app.ui.workers import NetworkAnalysisWorker

_PROTOCOLS = ("TCP", "UDP", "ICMP", "ICMPv6")
_RCODES = ("NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR", "(no response)")
_QTYPES = ("A", "AAAA", "CNAME", "MX", "NS", "PTR", "SRV", "TXT", "HTTPS", "SOA", "ANY")
_METHODS = ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT")
_FILE_STATUS = (("RECONSTRUCTED", "Reconstructed"), ("INCOMPLETE", "Incomplete"),
                ("NOT_SAVED", "Hashed, not saved"))
_BASIS = ((BASIS_OBSERVED, "Observed (protocol parsed)"),
          (BASIS_PORT, "Port guess only"))
_PORT_GUESS = " (port guess)"


def _app_protocol_cell(c) -> str:
    """The App-protocol cell: an observed protocol plain, a port guess marked."""
    if not c.app_protocol:
        return ""
    return c.app_protocol + (_PORT_GUESS if c.app_protocol_basis == BASIS_PORT else "")


def _port_tag(record: tuple) -> Optional[RowTag]:
    """Neutral 'known service port' recognition tag on a connection row --
    the same Signal-B tag as the RAM network table. Reference, not a verdict."""
    cells = record[0]
    for port in (cells[6], cells[4]):      # destination port first, then source
        service = known_service(port)
        if service:
            return RowTag(label=service, kind=TAG_PORT, tooltip=(
                f"port {port} is a recognised service port ({service}). "
                "Reference only -- not a security assessment."))
    return None


def _dash(v) -> str:
    return "" if v is None else str(v)


class NetworkAnalysisPanel(QWidget):
    def __init__(self, manager: CaseManager, evidence_id: int, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id
        self._worker = None

        self._run_btn = QPushButton()
        self._run_btn.setDefault(True)
        self._run_btn.clicked.connect(self._run)
        self._status = QLabel()
        self._status.setWordWrap(True)
        header = QHBoxLayout()
        header.addWidget(self._run_btn)
        header.addWidget(self._status, stretch=1)

        # capture summary -- how much of the file was read and what was not
        # decoded frames the reading of everything below, so it sits on top
        p = theme.palette()
        self._info_strip = QLabel()
        self._info_strip.setWordWrap(True)
        self._info_strip.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._info_strip.setStyleSheet(
            f"color: {p.text_primary}; background: {p.bg_raised}; "
            f"border: 1px solid {p.border}; border-radius: 6px; padding: 6px 10px;")
        self._info_strip.setVisible(False)

        self._findings_section = FindingsSection(
            empty_text="No network analysis findings yet.")

        self._tabs = QTabWidget()
        # per application protocol; a row click filters Connections to it
        self._protocols = ResultsTable(
            ["Protocol", "Connections", "Observed", "Port guess", "Packets", "Bytes",
             "First seen (UTC)", "Last seen (UTC)"],
            mono_cols=(1, 2, 3, 4, 5, 6, 7),
            placeholder="Filter protocols…")
        self._protocols.table.setToolTip(
            "Observed: the protocol was parsed on the connection (a TLS ClientHello, "
            "an HTTP request, a DNS message). Port guess: only a well-known port "
            "matched -- anything can listen on any port.\n"
            "Click a row to list its connections.")
        self._protocols.table.cellClicked.connect(self._on_protocol_clicked)

        self._connections = ResultsTable(
            ["First seen (UTC)", "Protocol", "App protocol", "Source", "Src port",
             "Destination", "Dst port", "State", "Packets", "Bytes", "Duration (s)",
             "Flow"],
            mono_cols=(0, 3, 4, 5, 6, 8, 9, 10, 11),
            placeholder="Filter by address or port…",
            pager=self._connections_pager, page_size=200,
            sort_keys=("first_seen", "protocol", "app_protocol", "src_ip", "src_port",
                       "dst_ip", "dst_port", "state", "packets", "bytes", "duration",
                       "flow"),
            tag=_port_tag, tag_header="Service")
        self._connections.add_choice("protocol", "Protocol", [(x, x) for x in _PROTOCOLS])
        # on a second line: five dropdowns in one row would widen the panel
        self._connections.add_choice("app_protocol", "App protocol", [], row=1)
        self._connections.add_choice("app_basis", "Basis", list(_BASIS), row=1)
        self._connections.add_choice(
            "state", "TCP state",
            [(k, f"{k} — {v}") for k, v in TCP_STATE_DESCRIPTIONS.items()])
        self._connections.add_choice(
            "flagged", "Flag", [("1", "Pattern-flagged only")])

        self._dns = ResultsTable(
            ["Time (UTC)", "Client", "Server", "Query", "Type", "Response",
             "Resolved addresses", "Answers"],
            mono_cols=(0, 1, 2, 6),
            placeholder="Filter by name or address…",
            pager=self._dns_pager, page_size=200,
            sort_keys=("timestamp", "client_ip", "server_ip", "query_name", "query_type",
                       "rcode", "resolved_ips", "answers"))
        self._dns.add_choice("rcode", "Response", [(x, x) for x in _RCODES])
        self._dns.add_choice("qtype", "Type", [(x, x) for x in _QTYPES])

        self._http = ResultsTable(
            ["Time (UTC)", "Client", "Server", "Method", "Host", "URI", "Status",
             "Response bytes", "Body complete", "User-Agent"],
            mono_cols=(0, 1, 2, 6, 7),
            placeholder="Filter by host, URI, user-agent or status…",
            pager=self._http_pager, page_size=200,
            sort_keys=("timestamp", "client_ip", "server", "method", "host", "uri",
                       "status", "response_bytes", "complete", "user_agent"))
        self._http.add_choice("method", "Method", [(x, x) for x in _METHODS])

        self._tls = ResultsTable(
            ["Time (UTC)", "Client", "Server", "Port", "Server name (SNI)", "ALPN",
             "Offered versions", "Negotiated", "Cipher suite"],
            mono_cols=(0, 1, 2, 3, 8),
            placeholder="Filter by server name or address…",
            pager=self._tls_pager, page_size=200,
            sort_keys=("timestamp", "client_ip", "server_ip", "server_port", "server_name",
                       "alpn", "offered_versions", "negotiated", "cipher_suite"))
        self._tls.add_choice("sni", "SNI", [("with", "With a server name"),
                                            ("without", "Without a server name")])

        self._files = ResultsTable(
            ["Time (UTC)", "Status", "Direction", "Name", "Host", "URI", "Size",
             "SHA-256", "Reason / stored as"],
            mono_cols=(0, 6, 7),
            placeholder="Filter by name, host, URI, type or hash…",
            pager=self._files_pager, page_size=200,
            sort_keys=("timestamp", "status", "direction", "file_name", "host", "uri",
                       "size", "sha256", "reason"))
        self._files.add_choice("status", "Status", list(_FILE_STATUS))
        self._files_rows: list = []          # the NetFile behind each row shown
        self._open_files_btn = QPushButton("Open files folder")
        self._open_files_btn.setToolTip(
            "Opens the folder that holds the reconstructed objects. They are stored "
            "neutralised (encoded, with a hash check), never as the raw bytes that "
            "crossed the network: a captured payload is often live malware.")
        self._open_files_btn.clicked.connect(self._open_files_folder)
        self._export_btn = QPushButton("Export original…")
        self._export_btn.setToolTip(
            "Write the selected object in its original form (verified against its "
            "SHA-256) to a location you choose. Recorded in the chain of custody.")
        self._export_btn.clicked.connect(self._export_selected_file)
        files_page = QWidget()
        fl = QVBoxLayout(files_page)
        fl.setContentsMargins(0, 0, 0, 0)
        fl.setSpacing(theme.SPACING.S)
        fl.addWidget(self._files, stretch=1)
        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        btn_row.addWidget(self._export_btn)
        btn_row.addWidget(self._open_files_btn)
        fl.addLayout(btn_row)

        self._runs = ResultsTable(
            ["Module", "Status", "Started (UTC)", "Finished (UTC)",
             "Executed (operation)", "Output / error"],
            mono_cols=(2, 3, 4, 5), placeholder="Filter runs…")

        self._tabs.addTab(self._protocols, "Protocols")
        self._tabs.addTab(self._connections, "Connections")
        self._tabs.addTab(self._dns, "DNS")
        self._tabs.addTab(self._http, "HTTP")
        self._tabs.addTab(self._tls, "TLS")
        self._tabs.addTab(files_page, "Files")
        self._tabs.addTab(self._runs, "Runs / audit")

        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(self._findings_section)
        split.addWidget(self._tabs)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([340, 820])
        self._findings_section.setMinimumWidth(260)

        layout = QVBoxLayout(self)
        layout.setSpacing(theme.SPACING.M)
        layout.addLayout(header)
        layout.addWidget(self._info_strip)
        layout.addWidget(split, stretch=1)

        self._reload()

    # -- state -------------------------------------------------------
    def _reload(self) -> None:
        m, ev = self._manager, self._evidence_id
        has_results = m.has_network_analysis(ev)
        running = m.is_analysis_running(ev)
        env = m.network_environment()
        self._run_btn.setText("Re-run Network Analysis" if has_results
                              else "Run Network Analysis")
        warn = f"color: {theme.severity_color('WARNING')};"
        if not m.evidence_file_available(ev):
            self._run_btn.setEnabled(False)
            self._status.setText(
                "The evidence is not available on this machine (imported from a "
                "metadata-only bundle, or the file is missing). Existing results "
                "are shown below; no new run can be started.")
            self._status.setStyleSheet(warn)
        elif not env["available"]:
            self._run_btn.setEnabled(False)
            self._status.setText("The packet-decoding library (dpkt) is not available "
                                 "— install it (`pip install dpkt`).")
            self._status.setStyleSheet(warn)
        elif running:
            self._run_btn.setEnabled(False)
            self._status.setText("A network analysis run is in progress for this evidence…")
            self._status.setStyleSheet("")
        else:
            self._run_btn.setEnabled(True)
            self._status.setText(
                "Packet capture (pcap / pcapng): connections, DNS, HTTP, TLS server "
                "names, HTTP objects, traffic patterns  ·  "
                + ("results present" if has_results else "not yet analysed"))
            self._status.setStyleSheet("")
        self._render_findings()
        self._render_results()

    def _render_findings(self) -> None:
        self._findings_section.set_findings([
            f for f in self._manager.evidence_findings(self._evidence_id,
                                                       include_superseded=False)
            if f.category == FindingCategory.NETWORK
        ])

    def _render_info_strip(self) -> None:
        infos = self._manager.network_capture_info(self._evidence_id)
        if not infos:
            self._info_strip.setVisible(False)
            self._info_strip.setToolTip("")
            return
        frames = sum(i.frame_count for i in infos)
        first = min((i.first_packet for i in infos if i.first_packet), default=None)
        last = max((i.last_packet for i in infos if i.last_packet), default=None)
        links: dict = {}
        for i in infos:
            for lt, n in (i.linktypes or {}).items():
                links[int(lt)] = links.get(int(lt), 0) + n
        fmts = sorted({(i.file_format or "?") + (" (gzip)" if i.gzip_compressed else "")
                       for i in infos})
        c = self._manager.network_counts(self._evidence_id)
        bits = [f"<b>{', '.join(fmts)}</b>",
                f"{len(infos)} file(s)" if len(infos) > 1 else None,
                f"{frames:,} packets",
                f"{first or '?'} → {last or '?'}",
                "link: " + ", ".join(f"{LINKTYPE_NAMES.get(k, k)} ({v:,})"
                                     for k, v in sorted(links.items())),
                f"{c['connections']:,} connections · {c['dns']:,} DNS · "
                f"{c['http']:,} HTTP · {c['tls']:,} TLS · "
                f"{c['files_reconstructed']:,} objects rebuilt"]
        warns = []
        if any(i.stopped_early for i in infos):
            warns.append("read stopped early (damaged file)")
        if any(i.truncated_tail for i in infos):
            warns.append("file ends mid-packet")
        snap = sum(i.snaplen_truncated_frames for i in infos)
        if snap:
            warns.append(f"{snap:,} packets cut by snaplen")
        text = "  ·  ".join(b for b in bits if b)
        if warns:
            text += (f"  ·  <span style='color: {theme.severity_color('WARNING')};'>"
                     + "; ".join(warns) + "</span>")
        self._info_strip.setText(text)
        tips = []
        for i in infos:
            tips.append(f"{i.source_file}: {i.file_format}, {i.frame_count:,} frames"
                        + (f", stopped early: {i.stopped_early}" if i.stopped_early else ""))
            for k, v in sorted((i.decode_stats or {}).items()):
                tips.append(f"    {k}: {v:,}")
        self._info_strip.setToolTip("\n".join(tips))
        self._info_strip.setVisible(True)

    def _render_results(self) -> None:
        self._render_info_strip()
        self._render_protocols()
        for t in (self._connections, self._dns, self._http, self._tls, self._files):
            t.reload()
        runs = []
        for r in self._manager.analysis_runs(self._evidence_id, "NETWORK"):
            tail = r.output_path or r.error_message or ""
            runs.append(([r.plugin_or_module, r.status, r.started_at, r.finished_at,
                          r.command_executed, tail],
                         [r.plugin_or_module or "", r.status or ""], {}))
        self._runs.set_records(runs)
        has_files = self._files_folder() is not None
        self._open_files_btn.setEnabled(has_files)
        self._export_btn.setEnabled(has_files)

    def _render_protocols(self) -> None:
        summary = self._manager.network_protocol_summary(self._evidence_id)
        records = []
        for r in summary:
            name = r["app_protocol"]
            records.append(([name, r["connections"], r["observed"], r["port_inferred"],
                             r["packets"] or 0, r["bytes"] or 0,
                             r["first_seen"] or "", r["last_seen"] or ""],
                            [name], {}))
        self._protocols.set_records(records)
        self._connections.filter.set_choice_options(
            "app_protocol", [(r["app_protocol"], r["app_protocol"]) for r in summary])

    def _on_protocol_clicked(self, row: int, _col: int) -> None:
        item = self._protocols.table.item(row, 0)
        if item is None:
            return
        self.show_protocol(item.text())

    def show_protocol(self, protocol: str) -> None:
        """List the connections of one application protocol (Protocols tab
        click-through)."""
        f = self._connections.filter
        f.set_choice("app_protocol", protocol)
        f.set_choice("app_basis", None)
        self._connections.reload()
        self._tabs.setCurrentWidget(self._connections)

    # -- pagers ---------------------------------------------------------
    def _connections_pager(self, text, choices, offset, limit, sort=None):
        m, ev = self._manager, self._evidence_id
        kw = dict(text=text or None, protocol=choices.get("protocol") or None,
                  state=choices.get("state") or None,
                  flagged=choices.get("flagged") == "1",
                  app_protocol=choices.get("app_protocol") or None,
                  app_basis=choices.get("app_basis") or None)
        rows = m.net_connections_page(ev, offset=offset, limit=limit, sort=sort, **kw)
        cells = [(c.first_seen, c.protocol, _app_protocol_cell(c), c.src_ip,
                  _dash(c.src_port), c.dst_ip,
                  _dash(c.dst_port),
                  (c.state or "") + (" (direction inferred)" if c.direction_inferred else ""),
                  f"{c.src_packets} / {c.dst_packets}",
                  f"{c.src_bytes:,} / {c.dst_bytes:,}",
                  _dash(c.duration_s), c.flow_id) for c in rows]
        return cells, m.net_connections_count(ev, **kw)

    def _dns_pager(self, text, choices, offset, limit, sort=None):
        m, ev = self._manager, self._evidence_id
        kw = dict(text=text or None, rcode=choices.get("rcode") or None,
                  qtype=choices.get("qtype") or None)
        rows = m.net_dns_page(ev, offset=offset, limit=limit, sort=sort, **kw)
        cells = [(q.timestamp, q.client_ip, q.server_ip, q.query_name, q.query_type,
                  q.rcode or "(no response)", ", ".join(q.resolved_ips),
                  "; ".join(f"{a.get('type')} {a.get('value')}" for a in q.answers
                            if a.get("type") not in ("A", "AAAA"))) for q in rows]
        return cells, m.net_dns_count(ev, **kw)

    def _http_pager(self, text, choices, offset, limit, sort=None):
        m, ev = self._manager, self._evidence_id
        kw = dict(text=text or None, method=choices.get("method") or None)
        rows = m.net_http_page(ev, offset=offset, limit=limit, sort=sort, **kw)
        cells = [(r.timestamp, r.client_ip, f"{r.server_ip}:{r.server_port}", r.method,
                  r.host, r.uri, _dash(r.status_code) or "(no response)",
                  _dash(r.response_body_bytes),
                  {True: "yes", False: "no", None: ""}[r.response_complete],
                  r.user_agent) for r in rows]
        return cells, m.net_http_count(ev, **kw)

    def _tls_pager(self, text, choices, offset, limit, sort=None):
        m, ev = self._manager, self._evidence_id
        kw = dict(text=text or None, sni=choices.get("sni") or None)
        rows = m.net_tls_page(ev, offset=offset, limit=limit, sort=sort, **kw)
        cells = [(h.timestamp, h.client_ip, h.server_ip, _dash(h.server_port),
                  h.server_name or "(none sent)", ", ".join(h.alpn),
                  ", ".join(h.offered_versions) or _dash(h.client_version),
                  h.server_version or ("(no ServerHello captured)"
                                       if not h.server_hello_seen else ""),
                  _dash(h.cipher_suite)) for h in rows]
        return cells, m.net_tls_count(ev, **kw)

    def _files_pager(self, text, choices, offset, limit, sort=None):
        m, ev = self._manager, self._evidence_id
        kw = dict(text=text or None, status=choices.get("status") or None)
        rows = m.net_files_page(ev, offset=offset, limit=limit, sort=sort, **kw)
        self._files_rows = rows
        cells = [(f.timestamp, f.status, f.direction, f.file_name, f.host, f.uri,
                  _dash(f.size_bytes if f.size_bytes is not None else f.transferred_bytes),
                  _dash(f.sha256),
                  f.status_reason or (Path(f.stored_path).name if f.stored_path else ""))
                 for f in rows]
        return cells, m.net_files_count(ev, **kw)

    # -- files folder ---------------------------------------------------
    def _files_folder(self) -> Optional[Path]:
        rows = self._manager.net_files_page(self._evidence_id, status="RECONSTRUCTED", limit=1)
        if rows and rows[0].stored_path and Path(rows[0].stored_path).parent.is_dir():
            return Path(rows[0].stored_path).parent
        return None

    def _open_files_folder(self) -> None:
        folder = self._files_folder()
        if folder is not None:
            # the folder, never a file: a reconstructed object is never opened
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    def _selected_file(self):
        row = self._files.table.currentRow()
        if 0 <= row < len(self._files_rows):
            return self._files_rows[row]
        return None

    def _export_selected_file(self) -> None:
        nf = self._selected_file()
        if nf is None or nf.status != "RECONSTRUCTED":
            QMessageBox.information(
                self, "Export original",
                "Select a reconstructed object in the table first. Objects that "
                "are incomplete or were not saved have only their hash recorded.")
            return
        answer = QMessageBox.warning(
            self, "Export original",
            f"“{nf.file_name}” will be written in its original form "
            f"(SHA-256 {nf.sha256}).\n\nIt came from captured traffic and may be "
            "live malware: your antivirus may quarantine it, and it must never be "
            "opened outside an isolated analysis environment.\n\nContinue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        dest, _ = QFileDialog.getSaveFileName(
            self, "Export original object", f"{nf.file_name}.bin")
        if not dest:
            return
        try:
            sha = self._manager.export_network_object(nf.id, dest)
        except Exception as exc:
            notify.failure(self, "Export original", f"Not exported: {exc}")
            return
        notify.success(self, "Original exported",
                       f"Written to {dest}\nSHA-256 {sha} (verified).")

    # -- run --------------------------------------------------------------
    @staticmethod
    def _completion_message(summary) -> str:
        failed = ", ".join(o.module for o in summary.failed)
        return (
            f"Completed {len(summary.completed)}/{len(summary.outcomes)} modules.\n"
            f"{len(summary.beacons)} regular-interval series, "
            f"{len(summary.port_scans)} port-scan-shaped window(s).\n"
            + (f"Failed: {failed}" if failed else "All modules succeeded."))

    def _run(self) -> None:
        self._run_btn.setEnabled(False)
        self._worker = run_job(
            self, NetworkAnalysisWorker(self._manager, self._evidence_id),
            title="Network Analysis",
            on_cleanup=self._reload,
            on_success=lambda _s: None,
            completion_title="Network analysis finished",
            completion_message=self._completion_message,
            error_title="Network analysis could not run",
        )
