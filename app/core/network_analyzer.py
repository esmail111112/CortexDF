"""Network Analyzer -- packet captures (PCAP / PCAPNG), the fourth evidence type.

Same shape as the RAM / Disk / Log analyzers: run under **one**
``analysis_guard(evidence_id)`` held by ``CaseManager.run_network_analysis``
(which also runs PRE_ANALYSIS verification through
``open_evidence_for_analysis`` -- no analyzer takes a raw path), one
``Analysis_Runs`` row per sub-module, each sub-module failing independently
with a ``NETWORK``/``WARNING`` Finding while the others carry on, and a re-run
deleting this evidence's network rows and superseding its prior Findings.

Sub-modules:

  connections -- every conversation (``net_flows``), plus one
                 ``Net_Capture_Info`` row per capture file read
  dns         -- DNS transactions (``net_dns``)
  http        -- unencrypted HTTP/1.x requests + responses (``net_http``)
  tls         -- TLS ClientHello / ServerHello: SNI etc., nothing decrypted (``net_tls``)
  files       -- HTTP objects rebuilt to ``evidence/derived/network/<id>/files/``
                 when every byte is in the capture
  patterns    -- regular-interval connections and port-scan-shaped activity
                 (``net_patterns``), as factual Findings

The capture is read ONCE: every packet is handed to each packet module in
turn, each call guarded so that an unexpected error disables that module only.
Memory is bounded by concurrently-open connections and the per-stream
reconstruction cap, not by the size of the capture; rows are written in short
batches so the database is never locked for the length of a read.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from app.core.analysis import AnalysisRun, AnalyzerType
from app.core.carved_store import NEUTRALISED_SUFFIX, write_neutralised
from app.core.events import CustodyEventType
from app.core.fileops import safe_extract_zip, writable_output_dir
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.models import (
    Evidence,
    NetCaptureInfo,
    NetConnection,
    NetDnsQuery,
    NetFile,
    NetHttpRequest,
    NetTlsHandshake,
)
from app.core.net_decode import PROTO_NAMES, PROTO_TCP, PacketDecoder, dpkt_available, dpkt_version
from app.core.net_dns import DnsCollector, DnsTransaction
from app.core.net_flows import Flow, FlowTracker, TCP_STATE_DESCRIPTIONS
from app.core.net_http import HttpCollector, HttpTransaction, decode_content, safe_object_name
from app.core.net_patterns import (
    BEACON_MAX_INTERVAL_CV,
    BEACON_MIN_CONNECTIONS,
    BEACON_MIN_MEAN_INTERVAL_S,
    PORT_SCAN_MIN_PORTS,
    PORT_SCAN_WINDOW,
    BeaconSeries,
    PortScan,
    detect_beacons,
    detect_port_scans,
)
from app.core.net_tls import TlsCollector, TlsHandshake
from app.core.pcap_reader import CaptureFormatError, CaptureReader, LINKTYPE_NAMES, is_capture_file
from app.core.utils import utcnow_iso
from app.core.well_known_ports import WELL_KNOWN_PORTS, known_service
from app.db.connection import Database
from app.db.repositories import (
    AnalysisRunsRepository,
    ChainOfCustodyRepository,
    FindingSourcesRepository,
    FindingsRepository,
    NetworkRepository,
)

__all__ = [
    "NetworkAnalyzer",
    "NetworkAnalysisSummary",
    "NetworkModuleOutcome",
    "NetworkArtifacts",
    "NETWORK_MODULES",
    "TOOL_TAG",
    "MAX_TOTAL_RECONSTRUCTED_BYTES",
    "MAX_PATTERN_FINDINGS",
    "EXTRACTED_SUFFIX",
]

TOOL_TAG = "CortexDF/NetworkAnalyzer"
NETWORK_MODULES = ("connections", "dns", "http", "tls", "files", "patterns")

# Disk used by one evidence item's reconstructed objects. Beyond it objects are
# still hashed and recorded, just not written (status NOT_SAVED, reason given).
MAX_TOTAL_RECONSTRUCTED_BYTES = 4 * 1024 ** 3
# Reconstructed objects are stored neutralised (app/core/carved_store.py), under
# a suffix nothing opens; the name as transferred is kept in Net_Files.file_name.
EXTRACTED_SUFFIX = NEUTRALISED_SUFFIX
# One Finding per detected series / scan window up to this many per pattern;
# any further ones are listed in a single roll-up Finding, never dropped.
MAX_PATTERN_FINDINGS = 25
_MAX_FINDING_LINKS = 500          # finding_sources rows per pattern Finding
_MAX_PREVIEW = 50
_BATCH = 5000
_PROGRESS_EVERY = 2000            # frames between progress callbacks

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _canon(ns: Optional[int]) -> Optional[str]:
    """Nanoseconds -> canonical UTC (``timeutil.CANONICAL_FORMAT``: microsecond
    precision, ``Z``). Follows ``canonical_utc``'s rule that anything at or
    before 1970 is a sentinel, not a time. Called for every row, so it formats
    directly instead of going through ``strftime``."""
    if ns is None:
        return None
    sec, rem = divmod(int(ns), 10**9)
    try:
        t = _EPOCH + timedelta(seconds=sec)
    except OverflowError:
        return None
    if t.year <= 1970:
        return None
    return (f"{t.year:04d}-{t.month:02d}-{t.day:02d}T{t.hour:02d}:{t.minute:02d}:"
            f"{t.second:02d}.{rem // 1000:06d}Z")


def _proto(p: int) -> str:
    return PROTO_NAMES.get(p, str(p))


@dataclass
class NetworkModuleOutcome:
    module: str
    status: str = "FAILED"
    run_id: Optional[int] = None
    row_count: int = 0
    output_path: Optional[str] = None
    command: str = ""
    error_message: Optional[str] = None
    detail: dict = field(default_factory=dict)


@dataclass
class NetworkAnalysisSummary:
    evidence_id: int
    case_id: str
    outcomes: List[NetworkModuleOutcome] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    output_dir: str = ""
    capture_infos: List[NetCaptureInfo] = field(default_factory=list)
    packets_decoded: int = 0
    beacons: List[BeaconSeries] = field(default_factory=list)
    port_scans: List[PortScan] = field(default_factory=list)

    @property
    def completed(self) -> List[NetworkModuleOutcome]:
        return [o for o in self.outcomes if o.status == "COMPLETED"]

    @property
    def failed(self) -> List[NetworkModuleOutcome]:
        return [o for o in self.outcomes if o.status == "FAILED"]

    @property
    def any_succeeded(self) -> bool:
        return bool(self.completed)

    def outcome(self, module: str) -> Optional[NetworkModuleOutcome]:
        return next((o for o in self.outcomes if o.module == module), None)


ProgressHook = Callable[[int, int, str], None]


# ---------------------------------------------------------------- artifacts
class NetworkArtifacts:
    """Where the capture files are: the verified evidence path is one capture
    file (``.pcap`` / ``.pcapng`` / either gzip'd), or a ``.zip`` of several
    (a folder imported as evidence is zipped by the importer). Files are
    recognised by their signature, not their extension. The test seam, like
    ``LogArtifacts`` / ``ImageArtifacts``."""

    def __init__(self, path) -> None:
        self.path = Path(path)
        self._extract_dir: Optional[str] = None

    def captures(self) -> List[Tuple[str, Path]]:
        if self.path.is_file() and self.path.suffix.lower() == ".zip":
            if self._extract_dir is None:
                self._extract_dir = tempfile.mkdtemp(prefix="cortexdf_pcap_")
                # evidence is untrusted: refuses any member outside the dir
                safe_extract_zip(self.path, self._extract_dir)
            root = Path(self._extract_dir)
            files = sorted(p for p in root.rglob("*") if p.is_file())
            return [(str(p.relative_to(root)).replace("\\", "/"), p)
                    for p in files if is_capture_file(p)]
        if self.path.is_dir():
            files = sorted(p for p in self.path.rglob("*") if p.is_file())
            return [(str(p.relative_to(self.path)).replace("\\", "/"), p)
                    for p in files if is_capture_file(p)]
        if self.path.is_file():
            return [(self.path.name, self.path)]
        return []

    def cleanup(self) -> None:
        if self._extract_dir:
            shutil.rmtree(self._extract_dir, ignore_errors=True)
            self._extract_dir = None


# ---------------------------------------------------------------- module state
class _Module:
    """Run bookkeeping + a guard: an unexpected exception disables the module
    (recorded with where it happened) instead of ending the whole read."""

    def __init__(self, outcome: NetworkModuleOutcome) -> None:
        self.outcome = outcome
        self.failed: Optional[str] = None
        self.batch: list = []
        self.rows = 0

    def guard(self, fn, *args, where: str = "") -> None:
        if self.failed is not None:
            return
        try:
            fn(*args)
        except Exception as exc:        # isolate: one module, not the read
            self.failed = f"{type(exc).__name__}: {exc}" + (f" ({where})" if where else "")


class NetworkAnalyzer:
    def __init__(
        self,
        db: Database,
        data_root: Path | str,
        *,
        actor: str,
        artifacts_factory: Callable[[str], NetworkArtifacts] = NetworkArtifacts,
        modules: tuple = NETWORK_MODULES,
    ) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self.artifacts_factory = artifacts_factory
        self.modules = tuple(modules)
        self._runs = AnalysisRunsRepository(db)
        self._net = NetworkRepository(db)
        self._findings = FindingsRepository(db)
        self._finding_sources = FindingSourcesRepository(db)
        self._custody = ChainOfCustodyRepository(db)

    def output_dir(self, case_id: str, evidence_id: int) -> Path:
        return self.data_root / case_id / "evidence" / "derived" / "network" / str(evidence_id)

    # -- entry point -------------------------------------------------------
    def analyze(
        self,
        evidence: Evidence,
        source_path: str,
        *,
        actor: Optional[str] = None,
        progress: Optional[ProgressHook] = None,
    ) -> NetworkAnalysisSummary:
        actor = actor or self.actor
        case_id, evidence_id = evidence.case_id, evidence.evidence_id
        out_dir = writable_output_dir(self.output_dir(case_id, evidence_id))
        summary = NetworkAnalysisSummary(evidence_id=evidence_id, case_id=case_id,
                                         output_dir=str(out_dir))

        prior_finding_ids = [
            f.finding_id
            for f in self._findings.list_for_evidence(evidence_id, include_superseded=False)
            if f.category == FindingCategory.NETWORK
        ]
        self._net.delete_for_evidence(evidence_id)

        self._custody.append(
            actor=actor, event_type=CustodyEventType.ANALYSIS_STARTED,
            case_id=case_id, evidence_id=evidence_id,
            result=f"Network analysis: {', '.join(self.modules)}", tool_used=TOOL_TAG,
        )

        mods: Dict[str, _Module] = {}
        for name in self.modules:
            oc = NetworkModuleOutcome(module=name, command=self._command(name, evidence_id))
            oc.run_id = self._start_run(evidence, name, oc.command).run_id
            mods[name] = _Module(oc)

        artifacts = self.artifacts_factory(source_path)
        try:
            if not dpkt_available():
                for m in mods.values():
                    m.failed = "dpkt is not importable (pip install dpkt)"
            else:
                try:
                    captures = artifacts.captures()
                except Exception as exc:
                    captures = []
                    reason = f"could not enumerate capture files: {exc}"
                else:
                    reason = ("no pcap / pcapng capture found in this evidence "
                              "(files are recognised by signature, not extension)")
                if not captures:
                    for m in mods.values():
                        m.failed = reason
                else:
                    self._read_captures(evidence, captures, mods, out_dir, summary, progress)

            if "patterns" in mods:
                if progress:
                    progress(990, 1000, "Detecting traffic patterns…")
                self._run_patterns(evidence, mods, summary)

            # outputs + run rows
            for name, m in mods.items():
                self._close_module(evidence, m, out_dir)
                summary.outcomes.append(m.outcome)

            with self.db.transaction():
                summary.findings.extend(self._summary_findings(evidence, summary, mods))
                summary.findings.extend(self._pattern_findings(evidence, summary))
                if prior_finding_ids and summary.findings:
                    anchor = summary.findings[0].finding_id
                    for old_id in prior_finding_ids:
                        if old_id is not None and old_id != anchor:
                            self._findings.supersede(old_id, anchor)

            self._custody.append(
                actor=actor, event_type=CustodyEventType.ANALYSIS_COMPLETED,
                case_id=case_id, evidence_id=evidence_id,
                result=(
                    f"{len(summary.completed)}/{len(self.modules)} modules ok; "
                    f"failed: {', '.join(o.module for o in summary.failed) or 'none'}"
                ),
                tool_used=TOOL_TAG,
            )
            if progress:
                progress(1000, 1000, "Done.")
            return summary
        finally:
            artifacts.cleanup()

    # -- run bookkeeping -------------------------------------------------
    @staticmethod
    def _command(module: str, evidence_id: int) -> str:
        lib = f"dpkt {dpkt_version() or '?'}"
        return {
            "connections": f"{lib} + CortexDF pcap/pcapng reader :: connections "
                           "(Zeek inactivity timeouts: TCP 5 min, UDP 1 min, ICMP 1 min)",
            "dns": f"{lib} :: DNS on port 53 (UDP, and whole messages over TCP)",
            "http": "CortexDF HTTP/1.x parser over reassembled TCP streams (unencrypted only)",
            "tls": "CortexDF TLS ClientHello/ServerHello parser :: SNI, ALPN, versions "
                   "(no decryption)",
            "files": "CortexDF HTTP object reconstruction :: "
                     f"evidence/derived/network/{evidence_id}/files/",
            "patterns": (
                "CortexDF deterministic patterns :: regular-interval connections "
                f"(>= {BEACON_MIN_CONNECTIONS} connections, interval CV <= "
                f"{BEACON_MAX_INTERVAL_CV:.2f}, mean >= {BEACON_MIN_MEAN_INTERVAL_S:g} s) + "
                f"port-scan-shaped activity (>= {PORT_SCAN_MIN_PORTS} distinct ports of "
                f"failed attempts within {int(PORT_SCAN_WINDOW.total_seconds() // 60)} min)"),
        }[module]

    def _start_run(self, evidence: Evidence, module: str, command: str) -> AnalysisRun:
        return self._runs.start(AnalysisRun(
            case_id=evidence.case_id, evidence_id=evidence.evidence_id,
            analyzer_type=AnalyzerType.NETWORK, tool_name="cortexdf-network",
            tool_version=dpkt_version(), plugin_or_module=module,
            command_executed=command, started_at=utcnow_iso(),
        ))

    def _close_module(self, evidence: Evidence, m: _Module, out_dir: Path) -> None:
        oc = m.outcome
        oc.row_count = m.rows
        if m.failed is not None:
            oc.status = "FAILED"
            oc.error_message = m.failed[:1500]
            self._runs.mark_failed(oc.run_id, oc.error_message)
            return
        try:
            path = self._write_output(evidence, oc.module, out_dir, oc.detail)
        except OSError as exc:
            oc.status = "FAILED"
            oc.error_message = f"could not write the module output: {exc}"
            self._runs.mark_failed(oc.run_id, oc.error_message)
            return
        oc.output_path = str(path)
        oc.status = "COMPLETED"
        self._runs.mark_completed(oc.run_id, str(path))

    def _write_output(self, evidence: Evidence, module: str, out_dir: Path, detail: dict) -> Path:
        """The module's raw result, streamed from the rows it wrote (JSON Lines
        for the row modules; one JSON document for patterns)."""
        eid = evidence.evidence_id
        if module == "patterns":
            path = out_dir / "patterns.json"
            path.write_text(json.dumps(detail, indent=1, default=str), encoding="utf-8")
            return path
        path = out_dir / f"{module}.jsonl"
        table = {"connections": "Net_Connections", "dns": "Net_Dns_Queries",
                 "http": "Net_Http_Requests", "tls": "Net_Tls_Handshakes",
                 "files": "Net_Files"}[module]
        with open(path, "w", encoding="utf-8") as fh:
            for chunk in self._net.raw_rows(table, eid, chunk=_BATCH):
                fh.writelines(json.dumps(r, default=str) + "\n" for r in chunk)
        return path

    # -- the single pass ---------------------------------------------------
    def _read_captures(self, evidence, captures, mods, out_dir, summary, progress) -> None:
        conn_m, dns_m, http_m = mods.get("connections"), mods.get("dns"), mods.get("http")
        tls_m, files_m = mods.get("tls"), mods.get("files")
        # one stored file per distinct object: the same content transferred
        # 1,000 times (a polled script, a favicon) is written once, and every
        # Net_Files row that carried it points at that one copy
        files_state = {"saved_bytes": 0, "dir": out_dir / "files", "by_sha": {}}

        def flush(m: Optional[_Module], writer, *, force: bool = False) -> None:
            if m is None or not m.batch or (len(m.batch) < _BATCH and not force):
                return
            rows, m.batch = m.batch, []
            if m.failed is not None:
                return

            def _write():
                with self.db.transaction():
                    writer(rows)
                m.rows += len(rows)
            m.guard(_write, where="writing rows")

        # -- sinks -----------------------------------------------------
        def on_flow_close(flow: Flow) -> None:
            if http_m is not None:
                http_m.guard(http.on_flow_end, flow)
            if tls_m is not None:
                tls_m.guard(tls.on_flow_end, flow)
            if conn_m is not None:
                conn_m.guard(lambda: conn_m.batch.append(self._conn_row(evidence, conn_m, flow)))
                flush(conn_m, self._net.add_connections)

        def on_dns(tx: DnsTransaction) -> None:
            dns_m.batch.append(self._dns_row(evidence, dns_m, tx))
            flush(dns_m, self._net.add_dns)

        def on_tls(h: TlsHandshake) -> None:
            tls_m.batch.append(self._tls_row(evidence, tls_m, h))
            flush(tls_m, self._net.add_tls)

        def on_http(tx: HttpTransaction) -> None:
            http_m.batch.append(self._http_row(evidence, http_m, tx))
            flush(http_m, self._net.add_http)
            if files_m is not None:
                files_m.guard(self._files_from, evidence, files_m, tx, files_state)
                flush(files_m, self._net.add_files)

        tracker = FlowTracker(on_flow_close)
        dns = DnsCollector(lambda tx: dns_m.guard(on_dns, tx)) if dns_m else None
        tls = TlsCollector(lambda h: tls_m.guard(on_tls, h)) if tls_m else None
        http = HttpCollector(lambda tx: http_m.guard(on_http, tx)) if http_m else None

        total_bytes = sum(max(p.stat().st_size, 1) for _n, p in captures)
        done_bytes = 0
        cap_run_id = conn_m.outcome.run_id if conn_m else mods[next(iter(mods))].outcome.run_id
        read_errors: List[str] = []
        decode_totals: Dict[str, int] = {}

        for name, path in captures:
            for c in (tracker, dns, tls, http):
                if c is not None:
                    c.source_file = name
            decoder = PacketDecoder()
            reader = CaptureReader(path)
            n = 0
            try:
                with reader:
                    for frame in reader.frames():
                        n += 1
                        if progress and n % _PROGRESS_EVERY == 0:
                            permille = min(980, (done_bytes + reader.bytes_read) * 980 // total_bytes)
                            progress(permille, 1000,
                                     f"Reading {name}: {reader.info.frames:,} packets, "
                                     f"{tracker.next_flow_id - 1:,} connections…")
                        pkt = decoder.decode(frame)
                        if pkt is None:
                            continue
                        summary.packets_decoded += 1
                        flow, from_orig = tracker.update(pkt)
                        if dns is not None and dns.wants(pkt):
                            dns_m.guard(dns.on_packet, pkt, flow, where=f"{name} frame {frame.index}")
                        if pkt.proto == PROTO_TCP:
                            if tls is not None:
                                tls_m.guard(tls.on_packet, pkt, flow, from_orig,
                                            where=f"{name} frame {frame.index}")
                            if http is not None:
                                http_m.guard(http.on_packet, pkt, flow, from_orig,
                                             where=f"{name} frame {frame.index}")
                        if n % _PROGRESS_EVERY == 0 and dns is not None:
                            dns_m.guard(dns.expire, pkt.ts_ns)
            except CaptureFormatError as exc:
                read_errors.append(f"{name}: {exc}")
                if reader.info.frames == 0:
                    done_bytes += path.stat().st_size
                    continue
                reader.info.stopped_early = reader.info.stopped_early or str(exc)
            except OSError as exc:
                read_errors.append(f"{name}: {exc}")
                reader.info.stopped_early = reader.info.stopped_early or f"read error: {exc}"
            decoder.finish()
            done_bytes += path.stat().st_size
            for k, v in decoder.stats.items():
                decode_totals[k] = decode_totals.get(k, 0) + v
            info = self._capture_info(evidence, cap_run_id, name, reader.info, decoder.stats)
            summary.capture_infos.append(info)
            with self.db.transaction():
                self._net.add_capture_info(info)

        tracker.finish()                     # emits the still-open connections
        for c, m in ((dns, dns_m), (tls, tls_m), (http, http_m)):
            if c is not None:
                m.guard(c.finish)
        for m, writer in ((conn_m, self._net.add_connections), (dns_m, self._net.add_dns),
                          (tls_m, self._net.add_tls), (http_m, self._net.add_http),
                          (files_m, self._net.add_files)):
            flush(m, writer, force=True)
        if conn_m is not None and conn_m.failed is None:
            # what ran over each connection, observed or port-inferred
            def _classify():
                with self.db.transaction():
                    conn_m.outcome.detail["app_protocol_basis"] = (
                        self._net.classify_app_protocols(evidence.evidence_id,
                                                         WELL_KNOWN_PORTS))
            conn_m.guard(_classify, where="classifying application protocols")

        frames = sum(i.frame_count for i in summary.capture_infos)
        if frames == 0:
            reason = "; ".join(read_errors) or "the capture contains no packets"
            for m in mods.values():
                if m.failed is None and m.outcome.module != "patterns":
                    m.failed = reason
        # details the module summaries report
        if conn_m:
            conn_m.outcome.detail.update({
                "capture_files": len(summary.capture_infos), "frames": frames,
                "packets_decoded": summary.packets_decoded,
                "not_decoded": decode_totals, "read_errors": read_errors})
        if dns:
            dns_m.outcome.detail.update(dns.stats)
        if tls:
            tls_m.outcome.detail.update(tls.stats)
        if http:
            http_m.outcome.detail.update(http.stats)
        if files_m:
            files_m.outcome.detail["saved_bytes"] = files_state["saved_bytes"]

    # -- row builders ------------------------------------------------------
    @staticmethod
    def _conn_row(evidence, m: _Module, f: Flow) -> NetConnection:
        dur = None
        if f.first_ns is not None and f.last_ns is not None:
            dur = round((f.last_ns - f.first_ns) / 1e9, 6)
        return NetConnection(
            evidence_id=evidence.evidence_id, run_id=m.outcome.run_id, flow_id=f.flow_id,
            protocol=_proto(f.proto), ip_version=6 if ":" in f.orig_ip else 4,
            src_ip=f.orig_ip, src_port=f.orig_port, dst_ip=f.resp_ip, dst_port=f.resp_port,
            first_seen=_canon(f.first_ns), last_seen=_canon(f.last_ns), duration_s=dur,
            src_packets=f.orig_pkts, dst_packets=f.resp_pkts,
            src_bytes=f.orig_bytes, dst_bytes=f.resp_bytes, state=f.state(),
            direction_inferred=f.direction_inferred, first_frame=f.first_frame,
            source_file=f.source_file)

    @staticmethod
    def _dns_row(evidence, m: _Module, tx: DnsTransaction) -> NetDnsQuery:
        return NetDnsQuery(
            evidence_id=evidence.evidence_id, run_id=m.outcome.run_id, flow_id=tx.flow_id,
            timestamp=_canon(tx.ts_ns), query_timestamp=_canon(tx.query_ts_ns),
            response_timestamp=_canon(tx.response_ts_ns), transport=tx.transport,
            client_ip=tx.client_ip, client_port=tx.client_port, server_ip=tx.server_ip,
            server_port=tx.server_port, transaction_id=tx.transaction_id,
            query_name=tx.query_name, query_type=tx.query_type, rcode=tx.rcode,
            answers=tx.answers, resolved_ips=tx.resolved_ips,
            answer_count=len(tx.answers), retransmissions=tx.retransmissions,
            source_file=tx.source_file)

    @staticmethod
    def _tls_row(evidence, m: _Module, h: TlsHandshake) -> NetTlsHandshake:
        return NetTlsHandshake(
            evidence_id=evidence.evidence_id, run_id=m.outcome.run_id, flow_id=h.flow_id,
            timestamp=_canon(h.ts_ns), client_ip=h.client_ip, client_port=h.client_port,
            server_ip=h.server_ip, server_port=h.server_port, server_name=h.server_name,
            alpn=h.alpn, client_version=h.client_version,
            offered_versions=h.offered_versions, cipher_suite_count=h.cipher_suite_count,
            server_hello_seen=h.server_hello_seen, server_version=h.server_version,
            cipher_suite=h.cipher_suite, source_file=h.source_file)

    @staticmethod
    def _http_row(evidence, m: _Module, tx: HttpTransaction) -> NetHttpRequest:
        rb = tx.response_body
        return NetHttpRequest(
            evidence_id=evidence.evidence_id, run_id=m.outcome.run_id, flow_id=tx.flow_id,
            transaction_index=tx.transaction_index, timestamp=_canon(tx.request_ts_ns),
            client_ip=tx.client_ip, client_port=tx.client_port, server_ip=tx.server_ip,
            server_port=tx.server_port, method=tx.method, host=tx.host, uri=tx.uri,
            http_version=tx.version, user_agent=tx.user_agent, referer=tx.referer,
            request_content_type=tx.request_content_type,
            request_body_bytes=len(tx.request_body.data) if tx.request_body else 0,
            status_code=tx.status_code, reason=tx.reason,
            response_timestamp=_canon(tx.response_ts_ns),
            response_content_type=tx.response_content_type,
            response_body_bytes=len(rb.data) if rb is not None else None,
            response_complete=(rb.complete if rb is not None else None),
            source_file=tx.source_file)

    # -- files ---------------------------------------------------------------
    def _files_from(self, evidence, m: _Module, tx: HttpTransaction, state: dict) -> None:
        parts = []
        if tx.request_body is not None and tx.request_body.data:
            parts.append(("request", tx.request_body, tx.request_content_type,
                          tx.request_content_encoding, None, tx.request_ts_ns))
        rb = tx.response_body
        # an object is recorded when some of it was captured or its length was
        # declared; an empty body of unknown length (a redirect whose connection
        # end is not in the capture) is not evidence that an object existed
        if rb is not None and (rb.data or (not rb.complete and rb.declared_length)):
            parts.append(("response", rb, tx.response_content_type,
                          tx.response_content_encoding, tx.content_disposition,
                          tx.response_ts_ns))
        for direction, body, ctype, cenc, cdisp, ts in parts:
            nf = NetFile(
                evidence_id=evidence.evidence_id, run_id=m.outcome.run_id,
                flow_id=tx.flow_id, transaction_index=tx.transaction_index,
                direction=direction, status="INCOMPLETE", timestamp=_canon(ts),
                client_ip=tx.client_ip, server_ip=tx.server_ip, server_port=tx.server_port,
                host=tx.host, uri=tx.uri, file_name=safe_object_name(tx.uri, cdisp),
                content_type=ctype, content_encoding=cenc,
                declared_length=body.declared_length, transferred_bytes=len(body.data),
                source_file=tx.source_file)
            if not body.complete:
                nf.status_reason = body.reason
                m.batch.append(nf)
                continue
            content = body.data
            decoded, note = decode_content(body.data, cenc)
            if decoded is not None:
                nf.transfer_sha256 = hashlib.sha256(body.data).hexdigest()
                content = decoded
            nf.sha256 = hashlib.sha256(content).hexdigest()
            nf.size_bytes = len(content)
            if state["saved_bytes"] + len(content) > MAX_TOTAL_RECONSTRUCTED_BYTES:
                nf.status = "NOT_SAVED"
                nf.status_reason = (
                    f"complete, but the {MAX_TOTAL_RECONSTRUCTED_BYTES // 1024 ** 3} GiB "
                    "per-evidence reconstruction limit was reached (hash recorded)")
                m.batch.append(nf)
                continue
            known = state["by_sha"].get(nf.sha256)
            if known is not None:
                nf.status = "RECONSTRUCTED"
                nf.stored_path = known
                nf.status_reason = note
                m.batch.append(nf)
                continue
            target = state["dir"] / f"{nf.sha256[:16]}__{nf.file_name}{EXTRACTED_SUFFIX}"
            try:
                if not state["by_sha"]:
                    target.parent.mkdir(parents=True, exist_ok=True)
                if not target.exists():
                    tmp = target.with_name(target.name + ".part")
                    with open(tmp, "wb") as fh:
                        # never the raw bytes: a capture's payload is often live
                        # malware, and an antivirus kills the process writing it
                        write_neutralised(fh, content)
                    os.replace(tmp, target)
                    state["saved_bytes"] += len(content)
                nf.status = "RECONSTRUCTED"
                nf.stored_path = str(target)
                nf.status_reason = note
                state["by_sha"][nf.sha256] = str(target)
            except OSError as exc:
                nf.status = "NOT_SAVED"
                nf.status_reason = (
                    "complete (hash recorded), but writing it was refused by the "
                    f"operating system -- an antivirus may have blocked it: {exc}")
            m.batch.append(nf)

    # -- capture info ----------------------------------------------------------
    @staticmethod
    def _capture_info(evidence, run_id, name, info, stats) -> NetCaptureInfo:
        return NetCaptureInfo(
            evidence_id=evidence.evidence_id, run_id=run_id, source_file=name,
            file_format=info.file_format, gzip_compressed=info.gzip_compressed,
            byte_order=info.byte_order, sections=info.sections,
            interfaces=info.interfaces, linktypes=dict(info.linktypes),
            frame_count=info.frames, captured_bytes=info.captured_bytes,
            first_packet=_canon(info.first_ts_ns), last_packet=_canon(info.last_ts_ns),
            snaplen_truncated_frames=info.snaplen_truncated_frames,
            frames_without_timestamp=info.frames_without_timestamp,
            out_of_order_timestamps=info.out_of_order_timestamps,
            truncated_tail=info.truncated_tail, stopped_early=info.stopped_early,
            decode_stats=dict(stats))

    # -- patterns ------------------------------------------------------------
    def _run_patterns(self, evidence, mods, summary) -> None:
        m = mods["patterns"]
        conn = mods.get("connections")
        if conn is None or conn.failed is not None:
            m.failed = m.failed or "connection data is unavailable (the connections module did not complete)"
            return

        def _detect():
            eid = evidence.evidence_id
            summary.beacons = detect_beacons(
                self._net.beacon_candidate_rows(eid, min_connections=BEACON_MIN_CONNECTIONS))
            summary.port_scans = detect_port_scans(
                self._net.scan_candidate_rows(eid, min_ports=PORT_SCAN_MIN_PORTS))
            m.rows = len(summary.beacons) + len(summary.port_scans)
            m.outcome.detail.update({
                "thresholds": {
                    "beacon_min_connections": BEACON_MIN_CONNECTIONS,
                    "beacon_max_interval_cv": BEACON_MAX_INTERVAL_CV,
                    "beacon_min_mean_interval_s": BEACON_MIN_MEAN_INTERVAL_S,
                    "port_scan_min_ports": PORT_SCAN_MIN_PORTS,
                    "port_scan_window_s": PORT_SCAN_WINDOW.total_seconds(),
                },
                "regular_interval_series": [
                    {k: v for k, v in asdict(b).items() if k != "connection_ids"}
                    | {"connection_count": len(b.connection_ids)} for b in summary.beacons],
                "port_scans": [
                    {k: v for k, v in asdict(s).items() if k != "connection_ids"}
                    for s in summary.port_scans],
            })
        m.guard(_detect)

    # -- findings --------------------------------------------------------------
    def _finding(self, evidence, severity, title, summary_text, details) -> Finding:
        return self._findings.add(Finding(
            case_id=evidence.case_id, evidence_id=evidence.evidence_id,
            category=FindingCategory.NETWORK, severity=severity, title=title,
            summary=summary_text, details=details, source_reference=TOOL_TAG,
        ))

    def _summary_findings(self, evidence, summary: NetworkAnalysisSummary, mods) -> List[Finding]:
        out: List[Finding] = []
        eid = evidence.evidence_id
        counts = self._net.counts(eid)
        for oc in summary.outcomes:
            if oc.status == "FAILED":
                out.append(self._finding(
                    evidence, FindingSeverity.WARNING,
                    f"Network analysis: {oc.module} module failed to run",
                    f"The {oc.module} sub-module did not complete, so its results are "
                    "missing from this analysis.",
                    {"module": oc.module, "error": (oc.error_message or "")[:1500]}))

        done = {o.module: o for o in summary.completed}
        if "connections" in done:
            d = done["connections"].detail
            infos = summary.capture_infos
            first = min((i.first_packet for i in infos if i.first_packet), default=None)
            last = max((i.last_packet for i in infos if i.last_packet), default=None)
            notes = self._capture_notes(infos, d.get("not_decoded", {}))
            out.append(self._finding(
                evidence, FindingSeverity.INFO,
                f"Network analysis: {counts['connections']:,} connections from "
                f"{d.get('frames', 0):,} packets",
                (f"{len(infos)} capture file(s), {first or '?'} to {last or '?'}. "
                 f"{d.get('packets_decoded', 0):,} packets carried IP traffic."
                 + (" " + " ".join(notes) if notes else "")),
                {"module": "connections", "rows": counts["connections"],
                 "frames": d.get("frames"), "packets_decoded": d.get("packets_decoded"),
                 "capture_files": [i.source_file for i in infos],
                 "first_packet": first, "last_packet": last,
                 "not_decoded": d.get("not_decoded", {}),
                 "tcp_states": TCP_STATE_DESCRIPTIONS}))
            stopped = [i for i in infos if i.stopped_early]
            if stopped:
                out.append(self._finding(
                    evidence, FindingSeverity.WARNING,
                    "Network analysis: capture file is damaged -- read stopped early",
                    "The capture could not be read to its end. Everything before the damaged "
                    "point was analysed; nothing after it was. " + "; ".join(
                        f"{i.source_file}: {i.stopped_early}" for i in stopped),
                    {"files": [{"file": i.source_file, "reason": i.stopped_early,
                                "frames_read": i.frame_count} for i in stopped]}))
        if "dns" in done:
            d = done["dns"].detail
            out.append(self._finding(
                evidence, FindingSeverity.INFO,
                f"Network analysis: {counts['dns']:,} DNS transactions",
                f"{d.get('queries', 0):,} queries and {d.get('responses', 0):,} responses "
                f"seen; {d.get('unanswered', 0):,} queries had no response in the capture"
                + (f", {d.get('malformed', 0):,} messages could not be parsed"
                   if d.get("malformed") else "") + ".",
                {"module": "dns", "rows": counts["dns"], **d}))
        if "http" in done:
            d = done["http"].detail
            out.append(self._finding(
                evidence, FindingSeverity.INFO,
                f"Network analysis: {counts['http']:,} unencrypted HTTP requests",
                f"{d.get('connections', 0):,} HTTP/1.x connection(s) reassembled"
                + (f"; {d.get('streams_with_gaps', 0):,} had bytes missing from the capture"
                   if d.get("streams_with_gaps") else "") + ". Encrypted (HTTPS) traffic "
                "is not readable -- its hostnames are in the TLS results.",
                {"module": "http", "rows": counts["http"], **d}))
        if "tls" in done:
            d = done["tls"].detail
            out.append(self._finding(
                evidence, FindingSeverity.INFO,
                f"Network analysis: {counts['tls']:,} TLS handshakes "
                f"({d.get('with_sni', 0):,} with a server name)",
                "Server names (SNI) read from the cleartext ClientHello. No traffic was "
                "decrypted.",
                {"module": "tls", "rows": counts["tls"], **d}))
        if "files" in done:
            files = self._net.files_for_evidence(eid)
            by_status: Dict[str, int] = {}
            for f in files:
                by_status[f.status] = by_status.get(f.status, 0) + 1
            out.append(self._finding(
                evidence, FindingSeverity.INFO,
                f"Network analysis: {by_status.get('RECONSTRUCTED', 0):,} HTTP object(s) "
                "reconstructed",
                (f"{by_status.get('INCOMPLETE', 0):,} further object(s) were only partly "
                 "in the capture and were not rebuilt"
                 + (f"; {by_status['NOT_SAVED']:,} complete object(s) were hashed but not "
                    "written (see each row's reason)" if by_status.get("NOT_SAVED") else "")
                 + f". Objects are stored neutralised (encoded, '{EXTRACTED_SUFFIX}'), "
                   "never as the raw bytes that crossed the network; 'Export original' "
                   "writes one out on request."),
                {"module": "files", "by_status": by_status,
                 "saved_bytes": done["files"].detail.get("saved_bytes", 0)}))
        if "patterns" in done:
            out.append(self._finding(
                evidence, FindingSeverity.INFO,
                f"Network analysis: {len(summary.beacons)} regular-interval series, "
                f"{len(summary.port_scans)} port-scan-shaped window(s)",
                ("Deterministic timing / count measurements over the recorded connections "
                 f"(regular interval: >= {BEACON_MIN_CONNECTIONS} connections to one "
                 f"destination with interval spread <= {BEACON_MAX_INTERVAL_CV:.0%} of the "
                 f"mean; port scan: failed attempts on >= {PORT_SCAN_MIN_PORTS} distinct "
                 f"ports of one host within {int(PORT_SCAN_WINDOW.total_seconds() // 60)} "
                 "minutes). A count of zero means no series met the thresholds, not that "
                 "the traffic is benign."),
                {"module": "patterns", **done["patterns"].detail}))
        return out

    @staticmethod
    def _capture_notes(infos, not_decoded: dict) -> List[str]:
        notes = []
        if any(i.truncated_tail for i in infos):
            notes.append("The capture file ends mid-packet (the capture was stopped "
                         "abruptly); the incomplete last record was ignored.")
        snap = sum(i.snaplen_truncated_frames for i in infos)
        if snap:
            notes.append(f"{snap:,} packet(s) were cut short by the capture's snaplen -- "
                         "their payloads are incomplete and are never reconstructed.")
        unsupported = {k: v for k, v in not_decoded.items() if k.startswith("unsupported_linktype_")}
        for k, v in unsupported.items():
            lt = int(k.rsplit("_", 1)[1])
            notes.append(f"{v:,} frame(s) of link type {lt} "
                         f"({LINKTYPE_NAMES.get(lt, 'unknown')}) are not decoded.")
        if not_decoded.get("ipv4_overlapping_fragment_datagrams"):
            notes.append(f"{not_decoded['ipv4_overlapping_fragment_datagrams']:,} IPv4 "
                         "datagram(s) arrived as OVERLAPPING fragments (first-arriving "
                         "bytes were kept).")
        return notes

    def _pattern_findings(self, evidence, summary: NetworkAnalysisSummary) -> List[Finding]:
        out: List[Finding] = []
        for b in summary.beacons[:MAX_PATTERN_FINDINGS]:
            svc = known_service(b.resp_port) if b.resp_port is not None else None
            dest = f"{b.resp_ip}:{b.resp_port}" if b.resp_port is not None else b.resp_ip
            f = self._finding(
                evidence, FindingSeverity.WARNING,
                f"Regular-interval connections: {b.orig_ip} -> {dest}/{b.protocol}, "
                f"{b.count} connections about every {b.mean_interval_s:,.1f} s",
                (f"{b.count} connections from {b.orig_ip} to {dest} ({b.protocol}"
                 + (f", {svc}" if svc else "") + f") started at a near-constant interval "
                 f"between {b.first} and {b.last}: mean {b.mean_interval_s:,.2f} s, "
                 f"standard deviation {b.stdev_interval_s:,.2f} s (spread {b.cv:.1%} of the "
                 f"mean). This is a factual timing measurement: automated software such as "
                 f"update checks, time sync and telemetry produces it, and so do "
                 f"command-and-control beacons. It is not a maliciousness judgement."),
                {"pattern": "beaconing", "src_ip": b.orig_ip, "dst_ip": b.resp_ip,
                 "dst_port": b.resp_port, "protocol": b.protocol, "service": svc,
                 "connection_count": b.count, "first": b.first, "last": b.last,
                 "mean_interval_s": round(b.mean_interval_s, 6),
                 "stdev_interval_s": round(b.stdev_interval_s, 6),
                 "interval_cv": round(b.cv, 6),
                 "min_interval_s": round(b.min_interval_s, 6),
                 "max_interval_s": round(b.max_interval_s, 6),
                 "thresholds": {"min_connections": BEACON_MIN_CONNECTIONS,
                                "max_interval_cv": BEACON_MAX_INTERVAL_CV,
                                "min_mean_interval_s": BEACON_MIN_MEAN_INTERVAL_S},
                 "connection_ids": b.connection_ids[:_MAX_PREVIEW],
                 "connection_ids_truncated": len(b.connection_ids) > _MAX_PREVIEW})
            self._finding_sources.add_many(
                f.finding_id, "Net_Connections", b.connection_ids[:_MAX_FINDING_LINKS])
            out.append(f)
        for s in summary.port_scans[:MAX_PATTERN_FINDINGS]:
            f = self._finding(
                evidence, FindingSeverity.WARNING,
                f"Port-scan-shaped activity: {s.orig_ip} -> {s.resp_ip}, "
                f"{s.distinct_ports} distinct ports",
                (f"{s.orig_ip} made {s.failed_attempts} connection attempt(s) that went "
                 f"unanswered or were rejected, to {s.distinct_ports} distinct "
                 f"port(s) of {s.resp_ip}, between {s.window_start} and {s.window_end} "
                 f"({'/'.join(s.protocols)}). That count meets the threshold of "
                 f"{PORT_SCAN_MIN_PORTS} ports within "
                 f"{int(PORT_SCAN_WINDOW.total_seconds() // 60)} minutes (Zeek's scan "
                 "defaults). It is a factual count of connection attempts, not a "
                 "judgement of intent -- vulnerability scanners and inventory tools "
                 "produce it too."),
                {"pattern": "port_scan", "src_ip": s.orig_ip, "dst_ip": s.resp_ip,
                 "distinct_ports": s.distinct_ports, "failed_attempts": s.failed_attempts,
                 "window_start": s.window_start, "window_end": s.window_end,
                 "protocols": s.protocols, "ports_sample": s.ports_sample,
                 "thresholds": {"min_ports": PORT_SCAN_MIN_PORTS,
                                "window_s": PORT_SCAN_WINDOW.total_seconds(),
                                "counted_states": ["TCP S0", "TCP REJ", "UDP no reply"]},
                 "connection_ids": s.connection_ids[:_MAX_PREVIEW],
                 "connection_ids_truncated": len(s.connection_ids) > _MAX_PREVIEW})
            self._finding_sources.add_many(
                f.finding_id, "Net_Connections", s.connection_ids[:_MAX_FINDING_LINKS])
            out.append(f)
        extra_b = summary.beacons[MAX_PATTERN_FINDINGS:]
        extra_s = summary.port_scans[MAX_PATTERN_FINDINGS:]
        if extra_b or extra_s:
            out.append(self._finding(
                evidence, FindingSeverity.WARNING,
                f"Network analysis: {len(extra_b) + len(extra_s)} further pattern "
                "match(es) not listed individually",
                f"More than {MAX_PATTERN_FINDINGS} series / windows of one kind met the "
                "thresholds. The remainder are listed in this finding's details and in "
                "the patterns module output -- none were discarded.",
                {"pattern": "rollup",
                 "regular_interval_series": [
                     {"src_ip": b.orig_ip, "dst_ip": b.resp_ip, "dst_port": b.resp_port,
                      "protocol": b.protocol, "count": b.count,
                      "mean_interval_s": round(b.mean_interval_s, 3)} for b in extra_b],
                 "port_scans": [
                     {"src_ip": s.orig_ip, "dst_ip": s.resp_ip,
                      "distinct_ports": s.distinct_ports, "window_start": s.window_start}
                     for s in extra_s]}))
        return out
