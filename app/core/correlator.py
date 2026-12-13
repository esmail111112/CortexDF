"""Stage 6 orchestrator -- normalise, extract IOCs, correlate, per case.

Unlike the RAM/Disk/Log analyzers this runs at the **case** level: it reads
every evidence item's Stage 3-5 results and rebuilds one shared
``Timeline_Events`` set and one ``IOCs`` set. It therefore does not use
``Analysis_Runs`` (that table is per-evidence); its audit trail is a case-level
``Chain_Of_Custody`` ``NORMALIZATION_*`` pair plus summary Findings.

A rebuild is idempotent: prior ``Timeline_Events`` / ``IOCs`` for the case are
deleted and re-projected, and prior Stage-6 Findings are superseded (never
edited). Archived cases / evidence are included -- their underlying data is
untouched by archiving.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

from app.core import analysis_lock
from app.core.events import CustodyEventType
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.common_artifacts import (
    CASE_COMMON_RATIO_THRESHOLD,
    FREQUENCY_TYPES,
    is_standard_location,
    frequency_key,
    is_case_common,
    is_common_artifact,
    module_key,
    module_process_frequency,
)
from app.core.ioc_extraction import (
    IOC,
    MAX_NETWORK_IOC_LINKS,
    DomainAccumulator,
    IocType,
    aggregate,
    extract_command_lines,
    extract_dll_names,
    extract_file_paths_from_dlls,
    extract_file_paths_from_fs,
    extract_file_paths_from_mft,
    extract_ips_from_logs,
    extract_ips_from_net_connections,
    extract_ips_from_network,
    extract_registry_persistence,
)
from app.core.net_http import host_without_port
from app.core.timeline import (
    project_disk_prefetch,
    project_disk_registry,
    project_log_events,
    project_net_dns,
    project_net_http,
    project_net_tls,
    project_ram_network,
    project_ram_processes,
)
from app.core.utils import utcnow_iso
from app.db.connection import Database
from app.db.repositories import (
    CaseRepository,
    ChainOfCustodyRepository,
    DiskRepository,
    EvidenceRepository,
    FindingSourcesRepository,
    FindingsRepository,
    IocRepository,
    LogRepository,
    NetworkRepository,
    RamRepository,
    TimelineRepository,
)

__all__ = ["Correlator", "CorrelationSummary", "TOOL_TAG"]

TOOL_TAG = "CortexDF/Correlator"
_MAX_FINDING_SOURCE_LINKS = 200  # cap finding_sources rows per correlation finding

# Appended to the IOC summary Finding when ubiquitous system artifacts were
# demoted. Frequency, never a verdict -- see app/core/common_artifacts.py.
_COMMON_NOTE = (
    "\n\n{n} further value(s) are held out of the default IOC list by "
    "one or more of three mechanisms: {static} named on the static reference "
    "list of ubiquitous Windows modules, {case} measured as present in at "
    "least {pct:.0%} of the processes enumerated in this case, and {location} "
    "residing in a standard Windows/Program Files directory. The first two "
    "are frequency measurements and the third is a statement about location "
    "only -- none of them says an artifact is benign, and malicious files "
    "can and do hide in standard directories. Every value is kept in the "
    "case and can be shown with the IOC panel's \"show common system "
    "artifacts\" toggle, which labels each row with the reason it was "
    "demoted."
)

ProgressHook = Callable[[int, int, str], None]

_IOC_TYPE_LABEL = {
    IocType.IP_ADDRESS: "IP address",
    IocType.FILE_PATH: "file path",
    IocType.COMMAND_LINE: "command line",
    IocType.DLL_NAME: "DLL name",
    IocType.REGISTRY_PERSISTENCE_VALUE: "registry Run/RunOnce value",
    IocType.DOMAIN: "domain",
}
_SOURCE_LABEL = {
    "RAM_Network_Connections": "RAM network connections",
    "RAM_Dlls": "RAM loaded DLLs",
    "RAM_CommandLines": "RAM command lines",
    "Log_Events": "log events",
    "Disk_MFT_Entries": "disk $MFT",
    "Disk_Fs_Entries": "disk ext file listing",
    "Disk_Registry_Entries": "disk registry",
    "Net_Connections": "packet-capture connections",
    "Net_Dns_Queries": "packet-capture DNS queries",
    "Net_Http_Requests": "packet-capture HTTP requests",
    "Net_Tls_Handshakes": "packet-capture TLS handshakes",
}


@dataclass
class CorrelationSummary:
    case_id: str
    timeline_event_count: int = 0
    source_row_count: int = 0
    ioc_count: int = 0               # every IOC, including demoted ones
    ioc_meaningful_count: int = 0    # excluding ubiquitous system artifacts
    ioc_common_count: int = 0        # the demoted ones (kept, just not headline)
    ioc_static_common_count: int = 0  # ... of which named on the static list
    ioc_case_common_count: int = 0    # ... of which measured common in this case
    ioc_location_count: int = 0       # ... of which in a standard install location
    ioc_source_link_count: int = 0
    per_source: dict = field(default_factory=dict)   # source_table -> timeline rows
    correlation_findings: List[Finding] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    built_at: str = ""


def _assign_standard_locations(iocs) -> None:
    """Mark artifacts that sit in a standard Windows / Program Files location.

    A LOCATION fact and nothing more -- it does not say the file is safe, and
    the UI is required to say so (see LOCATION_NOTE in common_artifacts.py).

    ``FILE_PATH`` is decided by its own path. A ``DLL_NAME`` has no location of
    its own, so it is rolled up from the paths carrying that file name in this
    case, and ONLY when every one of them is in a standard location: if the
    same name was also seen somewhere unusual, the name stays in the default
    view. That is deliberately the conservative direction.
    """
    standard_by_name: dict = {}
    for ioc in iocs:
        if ioc.ioc_type != IocType.FILE_PATH:
            continue
        ioc.is_standard_location = is_standard_location(ioc.ioc_type, ioc.value)
        standard_by_name.setdefault(module_key(ioc.value), []).append(
            ioc.is_standard_location)

    for ioc in iocs:
        if ioc.ioc_type != IocType.DLL_NAME:
            continue
        seen = standard_by_name.get(module_key(ioc.value))
        ioc.is_standard_location = bool(seen) and all(seen)


def _assign_display_groups(iocs) -> None:
    """Give the DLL_NAME and FILE_PATH IOCs produced from the SAME ``RAM_Dlls``
    rows one shared key, so the panel can show them as a single row.

    Pairing is by provenance, not by name matching: the two extractors emit
    from the same source row, so a shared row id proves they describe the same
    loaded module. A name that resolved to more than one distinct path in the
    case is left ungrouped -- on the real image 440 of 1,898 names did (a DLL
    shipped in several product directories), and collapsing those would imply
    one file where there were several. Nothing about the stored IOCs or their
    ``ioc_sources`` links changes; this is a display key only.
    """
    by_row: dict = {}
    for ioc in iocs:
        if ioc.ioc_type not in FREQUENCY_TYPES:
            continue
        for hit in ioc.sources:
            if hit.source_table == "RAM_Dlls" and hit.source_row_id is not None:
                by_row.setdefault(hit.source_row_id, {})[ioc.ioc_type] = ioc

    names: dict = {}    # module name -> {id(ioc): ioc}
    paths: dict = {}    # module name -> {normalised path: {id(ioc): ioc}}
    for pair in by_row.values():
        name_ioc = pair.get(IocType.DLL_NAME)
        path_ioc = pair.get(IocType.FILE_PATH)
        if name_ioc is None or path_ioc is None:
            continue
        key = module_key(name_ioc.value)
        names.setdefault(key, {})[id(name_ioc)] = name_ioc
        paths.setdefault(key, {}).setdefault(
            frequency_key(IocType.FILE_PATH, path_ioc.value), {})[id(path_ioc)] = path_ioc

    for key, by_path in paths.items():
        if len(by_path) != 1:          # ambiguous -- leave every row on its own
            continue
        group = f"module:{key}"
        for ioc in names.get(key, {}).values():
            ioc.display_group = group
        for members in by_path.values():
            for ioc in members.values():
                ioc.display_group = group


class Correlator:
    def __init__(self, db: Database, data_root: Path | str, *, actor: str) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self._cases = CaseRepository(db)
        self._evidence = EvidenceRepository(db)
        self._ram = RamRepository(db)
        self._disk = DiskRepository(db)
        self._logs = LogRepository(db)
        self._net = NetworkRepository(db)
        self._timeline = TimelineRepository(db)
        self._iocs = IocRepository(db)
        self._findings = FindingsRepository(db)
        self._finding_sources = FindingSourcesRepository(db)
        self._custody = ChainOfCustodyRepository(db)

    # -- entry point ------------------------------------------------
    def build(
        self, case_id: str, *, actor: Optional[str] = None,
        progress: Optional[ProgressHook] = None,
    ) -> CorrelationSummary:
        with analysis_lock.analysis_guard(f"case:{case_id}", label="normalization"):
            return self._build(case_id, actor or self.actor, progress)

    def _build(self, case_id, actor, progress) -> CorrelationSummary:
        case = self._cases.get(case_id)
        if case is None:
            raise ValueError(f"no such case: {case_id!r}")

        built_at = utcnow_iso()
        summary = CorrelationSummary(case_id=case_id, built_at=built_at)

        self._custody.append(
            actor=actor, event_type=CustodyEventType.NORMALIZATION_STARTED,
            case_id=case_id, result="rebuilding timeline + IOCs", tool_used=TOOL_TAG,
        )

        evidence = self._evidence.list_for_case(case_id, include_archived=True)
        prior = [
            f for f in self._findings.list_for_case(case_id, include_superseded=False)
            if f.source_reference == TOOL_TAG
        ]

        # 1. wipe derived caches for this case
        self._timeline.delete_for_case(case_id)
        self._iocs.delete_for_case(case_id)

        # 2. project timeline + collect IOC hits, one pass per evidence
        tl_events = []
        ioc_hits = []
        all_dlls = []          # every RAM_Dlls row in the case: the population
                               # case-relative frequency is measured against
        per_source: Counter = Counter()
        src_rows = 0
        net_tl_count = 0        # network events are written as they are projected
        has_network = False
        total = max(len(evidence), 1)

        for i, ev in enumerate(evidence):
            if progress:
                progress(i, total, f"Normalising evidence #{ev.evidence_id} ({ev.evidence_type})…")
            eid, etype = ev.evidence_id, ev.evidence_type

            if etype == "RAM":
                procs = self._ram.processes_for_evidence(eid)
                cmds = self._ram.cmdlines_for_evidence(eid)
                net = self._ram.network_for_evidence(eid)
                dlls = self._ram.dlls_for_evidence(eid)
                cmd_by_pid = {c.pid: c.command_line for c in cmds if c.command_line}
                src_rows += len(procs) + len(net)

                ev_tl = project_ram_processes(procs, case_id=case_id, cmdline_by_pid=cmd_by_pid)
                ev_tl += project_ram_network(net, case_id=case_id)
                tl_events += ev_tl

                all_dlls += dlls
                ioc_hits += extract_ips_from_network(net)
                ioc_hits += extract_file_paths_from_dlls(dlls)
                ioc_hits += extract_dll_names(dlls)
                ioc_hits += extract_command_lines(cmds)

            elif etype == "Disk":
                pf = self._disk.prefetch_for_evidence(eid)
                reg = self._disk.registry_for_evidence(eid)
                mft = self._disk.mft_entries_for_evidence(eid)
                src_rows += len(pf) + len(reg)

                ev_tl = project_disk_prefetch(pf, case_id=case_id)
                ev_tl += project_disk_registry(reg, case_id=case_id)
                tl_events += ev_tl

                ioc_hits += extract_file_paths_from_mft(mft)
                ioc_hits += extract_file_paths_from_fs(
                    self._disk.fs_files_for_evidence(eid))
                ioc_hits += extract_registry_persistence(reg)
                # MFT and the ext listing are NOT projected into Timeline_Events
                # (see timeline.py) -- both are served by the on-demand view

            elif etype == "Logs":
                logs = self._logs.events_for_evidence(eid)
                src_rows += len(logs)
                ev_tl = project_log_events(logs, case_id=case_id)
                tl_events += ev_tl
                ioc_hits += extract_ips_from_logs(logs)
            elif etype == "Network":
                has_network = True
                n_rows, n_events, hits = self._project_network(case_id, eid, built_at, per_source)
                src_rows += n_rows
                net_tl_count += n_events
                ioc_hits += hits
                ev_tl = []
            else:
                ev_tl = []

            for e in ev_tl:
                per_source[e.source_table] += 1

        if progress:
            progress(total, total, "Writing timeline + IOCs…")

        # 3. persist timeline
        with self.db.transaction():
            tl_count = self._timeline.add_events(tl_events, built_at=built_at)
        tl_count += net_tl_count

        # 4. aggregate + persist IOCs
        iocs = aggregate(case_id, ioc_hits, built_at=built_at)
        # Frequency demotion (app/core/common_artifacts.py), two mechanisms:
        #   is_common      -- named on the static reference list
        #   is_case_common -- measured ubiquitous in THIS case
        # Both are statistical facts used to keep the DEFAULT view readable.
        # Neither is a maliciousness judgement and neither drops anything: the
        # rows stay, the panel's toggle brings them back, and each one carries
        # the reason it was demoted.
        freq_by_key, process_total = module_process_frequency(all_dlls)
        for ioc in iocs:
            ioc.is_common = is_common_artifact(ioc.ioc_type, ioc.value)
            if ioc.ioc_type in FREQUENCY_TYPES and process_total:
                seen = freq_by_key.get(frequency_key(ioc.ioc_type, ioc.value))
                if seen:
                    ioc.case_common_seen = seen
                    ioc.case_common_total = process_total
                    ioc.case_common_ratio = seen / process_total
                    ioc.is_case_common = is_case_common(seen, process_total)
        _assign_standard_locations(iocs)
        _assign_display_groups(iocs)
        common = [i for i in iocs if i.is_demoted]
        with self.db.transaction():
            for ioc in iocs:
                self._iocs.add(ioc)

        summary.timeline_event_count = tl_count
        summary.source_row_count = src_rows
        summary.ioc_count = len(iocs)
        summary.ioc_common_count = len(common)
        summary.ioc_static_common_count = sum(1 for i in common if i.is_common)
        summary.ioc_case_common_count = sum(1 for i in common if i.is_case_common)
        summary.ioc_location_count = sum(
            1 for i in common if i.is_standard_location)
        summary.ioc_meaningful_count = len(iocs) - len(common)
        summary.ioc_source_link_count = sum(i.source_count for i in iocs)
        summary.per_source = dict(per_source)

        # 5. correlation Findings (deterministic: IOC value spans >1 source table)
        with self.db.transaction():
            summary.correlation_findings = self._correlation_findings(case_id, iocs)
            summary.findings = list(summary.correlation_findings)
            summary.findings += self._summary_findings(
                case_id, summary, len(iocs), has_network=has_network,
                has_domains=any(i.ioc_type == IocType.DOMAIN for i in iocs))

            if prior and summary.findings:
                anchor = summary.findings[0].finding_id
                for old in prior:
                    if old.finding_id is not None and old.finding_id != anchor:
                        self._findings.supersede(old.finding_id, anchor)

        self._custody.append(
            actor=actor, event_type=CustodyEventType.NORMALIZATION_COMPLETED,
            case_id=case_id,
            result=(
                f"{tl_count} timeline events from {src_rows} source rows; "
                f"{summary.ioc_meaningful_count} IOCs "
                f"(+{summary.ioc_common_count} common system artifacts demoted); "
                f"{len(summary.correlation_findings)} cross-source correlation(s)"
            ),
            tool_used=TOOL_TAG,
        )
        return summary

    # -- network (packet captures) ----------------------------------
    _NET_CHUNK = 5000

    def _project_network(self, case_id, eid, built_at, per_source):
        """Stream one capture's DNS / HTTP / TLS rows in chunks: each chunk is
        projected into Timeline_Events and written straight away, and feeds
        the DOMAIN accumulator -- so build memory tracks the chunk and the
        distinct names, not the capture. Connection starts are NOT projected
        (on demand only, see timeline.py); connections feed IP_ADDRESS IOCs
        through one aggregated query with capped links.

        Returns ``(source rows read, timeline events written, IOC hits)``."""
        domains = DomainAccumulator()
        rows = events = 0
        streams = (
            (self._net.stream_dns, project_net_dns,
             lambda r: domains.add("Net_Dns_Queries", r.id, r.query_name, r.timestamp)),
            (self._net.stream_http, project_net_http,
             lambda r: domains.add("Net_Http_Requests", r.id, host_without_port(r.host),
                                   r.timestamp)),
            (self._net.stream_tls, project_net_tls,
             lambda r: domains.add("Net_Tls_Handshakes", r.id, r.server_name, r.timestamp)),
        )
        for stream, project, to_ioc in streams:
            for chunk in stream(eid, chunk=self._NET_CHUNK):
                rows += len(chunk)
                for r in chunk:
                    to_ioc(r)
                tl = project(chunk, case_id=case_id)
                with self.db.transaction():
                    events += self._timeline.add_events(tl, built_at=built_at)
                for e in tl:
                    per_source[e.source_table] += 1
        hits = extract_ips_from_net_connections(
            self._net.ip_aggregates(eid, link_cap=MAX_NETWORK_IOC_LINKS))
        hits += domains.hits()
        return rows, events, hits

    # -- findings --------------------------------------------------
    def _correlation_findings(self, case_id: str, iocs: List[IOC]) -> List[Finding]:
        out: List[Finding] = []
        for ioc in iocs:
            if not ioc.is_multi_source:
                continue
            tables = sorted(ioc.source_tables)
            table_phrase = " and ".join(_SOURCE_LABEL.get(t, t) for t in tables)
            type_label = _IOC_TYPE_LABEL.get(ioc.ioc_type, ioc.ioc_type)
            counts: Counter = Counter()
            for h in ioc.sources:
                counts[h.source_table] += h.row_count

            f = self._findings.add(Finding(
                case_id=case_id, evidence_id=None,
                category=FindingCategory.IOC, severity=FindingSeverity.WARNING,
                title=f"IOC corroborated across sources: {ioc.value}",
                summary=(
                    f"The {type_label} '{ioc.value}' appears in "
                    f"{len(ioc.independent_sources)} "
                    f"independent source types ({table_phrase}). This is a factual "
                    f"cross-source count, not a maliciousness judgement."
                ),
                details={
                    "ioc_type": ioc.ioc_type, "value": ioc.value,
                    "source_count": ioc.source_count,
                    "source_tables": tables,
                    "rows_per_source": dict(counts),
                    "first_seen": ioc.first_seen, "last_seen": ioc.last_seen,
                },
                source_reference=TOOL_TAG,
            ))
            out.append(f)

            by_table: dict = defaultdict(list)
            for h in ioc.sources:
                by_table[h.source_table].append(h.source_row_id)
            for tbl, ids in by_table.items():
                self._finding_sources.add_many(
                    f.finding_id, tbl, ids[:_MAX_FINDING_SOURCE_LINKS]
                )
        return out

    def _summary_findings(
        self, case_id: str, summary: CorrelationSummary, ioc_count: int,
        *, has_network: bool = False, has_domains: bool = False,
    ) -> List[Finding]:
        # the wording is unchanged for a case with no packet capture
        tl_text = ("RAM, Disk and Log rows unified into one chronological view "
                   "(disk $MFT and ext file listings are queried on demand, "
                   "not materialised).")
        if has_network:
            tl_text += (" Packet-capture DNS queries, HTTP requests and TLS handshakes "
                        "are included; connection starts are queried on demand, not "
                        "materialised.")
        ioc_text = ("Deterministically extracted IP addresses, file paths, "
                    "command lines, DLL names and registry persistence values.")
        if has_domains:
            ioc_text = ("Deterministically extracted IP addresses, file paths, "
                        "command lines, DLL names, registry persistence values and "
                        "domains (from packet-capture DNS, TLS and HTTP).")
        return [
            self._findings.add(Finding(
                case_id=case_id, evidence_id=None,
                category=FindingCategory.TIMELINE, severity=FindingSeverity.INFO,
                title=(
                    f"Normalization: built {summary.timeline_event_count:,} timeline "
                    f"events from {summary.source_row_count:,} source rows"
                ),
                summary=tl_text,
                details={
                    "timeline_event_count": summary.timeline_event_count,
                    "source_row_count": summary.source_row_count,
                    "per_source": summary.per_source,
                },
                source_reference=TOOL_TAG,
            )),
            self._findings.add(Finding(
                case_id=case_id, evidence_id=None,
                category=FindingCategory.IOC, severity=FindingSeverity.INFO,
                title=(
                    f"IOC extraction: found {summary.ioc_meaningful_count:,} unique "
                    f"IOCs across {summary.ioc_source_link_count:,} source rows"
                ),
                summary=(
                    ioc_text
                    + (_COMMON_NOTE.format(
                        n=f"{summary.ioc_common_count:,}",
                        static=f"{summary.ioc_static_common_count:,}",
                        case=f"{summary.ioc_case_common_count:,}",
                        location=f"{summary.ioc_location_count:,}",
                        pct=CASE_COMMON_RATIO_THRESHOLD)
                       if summary.ioc_common_count else "")
                ),
                details={
                    "ioc_count": summary.ioc_meaningful_count,
                    "ioc_count_including_common": ioc_count,
                    "common_system_artifacts_demoted": summary.ioc_common_count,
                    "demoted_by_static_list": summary.ioc_static_common_count,
                    "demoted_by_case_frequency": summary.ioc_case_common_count,
                    "demoted_by_standard_location": summary.ioc_location_count,
                    "case_frequency_threshold": CASE_COMMON_RATIO_THRESHOLD,
                    "ioc_source_link_count": summary.ioc_source_link_count,
                },
                source_reference=TOOL_TAG,
            )),
        ]
