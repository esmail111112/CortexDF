"""Log Analyzer -- Windows Events, Sysmon, and the Windows Firewall log.

Same shape as the Disk Analyzer: three sub-modules run in sequence under
**one** ``analysis_guard(evidence_id)`` (held by ``CaseManager.run_log_analysis``).
Each sub-module gets its own ``Analysis_Runs`` row and fails independently: a
module that can't run (no `.evtx` files present, unreadable, wrong format) is
marked ``FAILED`` with an ``error_message`` and produces a ``LOG``/``WARNING``
Finding; the others still run.

Rule matching (``log_rules.py``) is deterministic event-ID/channel matching --
in scope this stage per the brief, unlike RAM/Disk's deferred heuristics.
Every rule Finding carries the matching ``Log_Events`` row ids (+ a readable
preview) in ``details`` so an investigator can jump straight to the source
events -- the Finding-to-source-event link Stage 4 flagged as missing for
RAM/Disk.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

from app.core.analysis import AnalysisRun, AnalyzerType
from app.core.evtx_reader import (
    SYSMON_CHANNEL,
    EvtxReadError,
    evtx_available,
    iter_evtx_records,
    peek_channel,
)
from app.core.events import CustodyEventType
from app.core.fileops import writable_output_dir
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.log_artifacts import LogArtifacts
from app.core.log_parsers import FirewallLogError, FirewallLogParser, SysmonParser, WindowsEventsParser
from app.core.log_rules import RULES, match_rules
from app.core.models import Evidence, LogEvent
from app.core.utils import utcnow_iso
from app.db.connection import Database
from app.db.repositories import (
    AnalysisRunsRepository,
    ChainOfCustodyRepository,
    EvidenceRepository,
    FindingSourcesRepository,
    FindingsRepository,
    LogRepository,
)

__all__ = ["LogAnalyzer", "LogAnalysisSummary", "ModuleOutcome", "LOG_MODULES"]

TOOL_TAG = "CortexDF/LogAnalyzer"
LOG_MODULES = ("windows_events", "sysmon", "network")
_MAX_FINDING_EVENTS = 50  # cap the preview list in a rule Finding's details


@dataclass
class ModuleOutcome:
    module: str
    status: str = "FAILED"
    run_id: Optional[int] = None
    row_count: int = 0
    output_path: Optional[str] = None
    command: str = ""
    error_message: Optional[str] = None
    files_seen: int = 0


@dataclass
class LogAnalysisSummary:
    evidence_id: int
    case_id: str
    outcomes: List[ModuleOutcome] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    output_dir: str = ""

    @property
    def completed(self) -> List[ModuleOutcome]:
        return [o for o in self.outcomes if o.status == "COMPLETED"]

    @property
    def failed(self) -> List[ModuleOutcome]:
        return [o for o in self.outcomes if o.status == "FAILED"]

    @property
    def any_succeeded(self) -> bool:
        return bool(self.completed)


ProgressHook = Callable[[int, int, str], None]


class LogAnalyzer:
    def __init__(
        self,
        db: Database,
        data_root: Path | str,
        *,
        actor: str,
        artifacts_factory: Callable[[str], LogArtifacts] = LogArtifacts,
        modules: tuple = LOG_MODULES,
    ) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self.artifacts_factory = artifacts_factory
        self.modules = tuple(modules)
        self._evidence = EvidenceRepository(db)
        self._runs = AnalysisRunsRepository(db)
        self._logs = LogRepository(db)
        self._findings = FindingsRepository(db)
        self._finding_sources = FindingSourcesRepository(db)
        self._custody = ChainOfCustodyRepository(db)

    def output_dir(self, case_id: str, evidence_id: int) -> Path:
        return self.data_root / case_id / "evidence" / "derived" / "logs" / str(evidence_id)

    # -- entry point --------------------------------------
    def analyze(
        self,
        evidence: Evidence,
        source_path: str,
        *,
        actor: Optional[str] = None,
        progress: Optional[ProgressHook] = None,
    ) -> LogAnalysisSummary:
        actor = actor or self.actor
        case_id, evidence_id = evidence.case_id, evidence.evidence_id
        # imported (read-only) module JSON is the origin's record: a re-run
        # writes beside it in rerun-<time>/ instead of failing on it
        out_dir = writable_output_dir(self.output_dir(case_id, evidence_id))

        summary = LogAnalysisSummary(evidence_id=evidence_id, case_id=case_id, output_dir=str(out_dir))

        prior_finding_ids = [
            f.finding_id
            for f in self._findings.list_for_evidence(evidence_id, include_superseded=False)
            if f.category == FindingCategory.LOG
        ]
        self._logs.delete_for_evidence(evidence_id)

        artifacts = self.artifacts_factory(source_path)
        try:
            self._custody.append(
                actor=actor, event_type=CustodyEventType.ANALYSIS_STARTED,
                case_id=case_id, evidence_id=evidence_id,
                result=f"Log analysis: {', '.join(self.modules)}", tool_used=TOOL_TAG,
            )

            all_events: List[LogEvent] = []
            total = len(self.modules)
            for i, module in enumerate(self.modules):
                if progress:
                    progress(i, total, f"Running {module} module…")
                runner = {
                    "windows_events": self._run_windows_events,
                    "sysmon": self._run_sysmon,
                    "network": self._run_network,
                }[module]
                outcome, events = runner(evidence, artifacts, out_dir)
                summary.outcomes.append(outcome)
                all_events.extend(events)
            if progress:
                progress(total, total, "Matching rules and summarising…")

            summary.findings.extend(self._summary_findings(evidence, summary))
            summary.findings.extend(self._rule_findings(evidence, all_events))

            if prior_finding_ids and summary.findings:
                anchor = summary.findings[0].finding_id
                for old_id in prior_finding_ids:
                    if old_id is not None and old_id != anchor:
                        self._findings.supersede(old_id, anchor)

            self._custody.append(
                actor=actor, event_type=CustodyEventType.ANALYSIS_COMPLETED,
                case_id=case_id, evidence_id=evidence_id,
                result=(
                    f"{len(summary.completed)}/{total} modules ok; "
                    f"failed: {', '.join(o.module for o in summary.failed) or 'none'}"
                ),
                tool_used=TOOL_TAG,
            )
            return summary
        finally:
            # a .zip evidence file is expanded into a temp dir -- always remove it
            cleanup = getattr(artifacts, "cleanup", None)
            if callable(cleanup):
                cleanup()

    # -- run bookkeeping -----------------------------
    def _start_run(self, evidence: Evidence, module: str, command: str) -> AnalysisRun:
        return self._runs.start(AnalysisRun(
            case_id=evidence.case_id, evidence_id=evidence.evidence_id,
            analyzer_type=AnalyzerType.LOG, tool_name="cortexdf-log",
            tool_version=None, plugin_or_module=module,
            command_executed=command, started_at=utcnow_iso(),
        ))

    def _fail(self, evidence, outcome: ModuleOutcome, message: str) -> ModuleOutcome:
        outcome.status = "FAILED"
        outcome.error_message = message
        if outcome.run_id is not None:
            self._runs.mark_failed(outcome.run_id, message)
        self._findings.add(Finding(
            case_id=evidence.case_id, evidence_id=evidence.evidence_id,
            category=FindingCategory.LOG, severity=FindingSeverity.WARNING,
            title=f"Log analysis: {outcome.module} module failed to run",
            summary=f"The {outcome.module} sub-module did not complete, so its "
                    "results are missing from this analysis.",
            details={"module": outcome.module, "error": message[:1500]},
            source_reference=TOOL_TAG,
        ))
        return outcome

    @staticmethod
    def _write_json(path: Path, rows: List[LogEvent]) -> None:
        path.write_text(
            json.dumps([asdict(r) for r in rows], indent=1, default=str), encoding="utf-8"
        )

    # -- Windows Events module -------------------------
    def _run_windows_events(self, evidence, artifacts, out_dir: Path):
        outcome = ModuleOutcome(module="windows_events", command="dissect.eventlog :: parse *.evtx (non-Sysmon)")
        run = self._start_run(evidence, "windows_events", outcome.command)
        outcome.run_id = run.run_id

        if not evtx_available():
            return self._fail(evidence, outcome, "dissect.eventlog is not importable"), []

        parser = WindowsEventsParser()
        events: List[LogEvent] = []
        try:
            files = list(artifacts.iter_evtx())
        except Exception as exc:
            return self._fail(evidence, outcome, f"could not enumerate .evtx files: {exc}"), []

        outcome.files_seen = len(files)
        errors = []
        for name, path in files:
            try:
                channel = peek_channel(path)
            except EvtxReadError as exc:
                errors.append(f"{name}: {exc}")
                continue
            if channel == SYSMON_CHANNEL:
                continue  # handled by the sysmon module
            try:
                records = list(iter_evtx_records(path))
            except EvtxReadError as exc:
                errors.append(f"{name}: {exc}")
                continue
            events.extend(parser.parse(
                records, evidence_id=evidence.evidence_id, run_id=run.run_id, source_file=name,
            ))

        if not files:
            return self._fail(evidence, outcome, "no .evtx files found in this evidence"), []
        if not events and errors:
            return self._fail(evidence, outcome, "; ".join(errors)[:1500]), []

        with self.db.transaction():
            outcome.row_count = len(self._logs.add_events(events))

        json_path = out_dir / "windows_events.json"
        self._write_json(json_path, events)
        outcome.output_path = str(json_path)
        outcome.status = "COMPLETED"
        self._runs.mark_completed(run.run_id, str(json_path))
        return outcome, events

    # -- Sysmon module ---------------------------------
    def _run_sysmon(self, evidence, artifacts, out_dir: Path):
        outcome = ModuleOutcome(module="sysmon", command=f"dissect.eventlog :: parse {SYSMON_CHANNEL}")
        run = self._start_run(evidence, "sysmon", outcome.command)
        outcome.run_id = run.run_id

        if not evtx_available():
            return self._fail(evidence, outcome, "dissect.eventlog is not importable"), []

        parser = SysmonParser()
        events: List[LogEvent] = []
        try:
            files = list(artifacts.iter_evtx())
        except Exception as exc:
            return self._fail(evidence, outcome, f"could not enumerate .evtx files: {exc}"), []

        sysmon_files = 0
        errors = []
        for name, path in files:
            try:
                channel = peek_channel(path)
            except EvtxReadError as exc:
                errors.append(f"{name}: {exc}")
                continue
            if channel != SYSMON_CHANNEL:
                continue
            sysmon_files += 1
            try:
                records = list(iter_evtx_records(path))
            except EvtxReadError as exc:
                errors.append(f"{name}: {exc}")
                continue
            events.extend(parser.parse(
                records, evidence_id=evidence.evidence_id, run_id=run.run_id, source_file=name,
            ))
        outcome.files_seen = sysmon_files

        if sysmon_files == 0:
            return self._fail(
                evidence, outcome,
                f"no {SYSMON_CHANNEL} channel present in this evidence "
                "(Sysmon not installed, or its log wasn't collected)",
            ), []

        with self.db.transaction():
            outcome.row_count = len(self._logs.add_events(events))

        json_path = out_dir / "sysmon.json"
        self._write_json(json_path, events)
        outcome.output_path = str(json_path)
        outcome.status = "COMPLETED"
        self._runs.mark_completed(run.run_id, str(json_path))
        return outcome, events

    # -- Network (Windows Firewall) module -------------
    def _run_network(self, evidence, artifacts, out_dir: Path):
        outcome = ModuleOutcome(module="network", command="CortexDF W3C firewall-log parser :: pfirewall.log")
        run = self._start_run(evidence, "network", outcome.command)
        outcome.run_id = run.run_id

        parser = FirewallLogParser()
        events: List[LogEvent] = []
        try:
            files = list(artifacts.iter_firewall_logs())
        except Exception as exc:
            return self._fail(evidence, outcome, f"could not enumerate firewall logs: {exc}"), []

        outcome.files_seen = len(files)
        if not files:
            return self._fail(
                evidence, outcome,
                "no Windows Firewall log (pfirewall.log, W3C format) found in this "
                "evidence -- other network log formats are out of scope this stage",
            ), []

        errors = []
        for name, path in files:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    events.extend(parser.parse(
                        fh, evidence_id=evidence.evidence_id, run_id=run.run_id, source_file=name,
                    ))
            except (OSError, FirewallLogError) as exc:
                errors.append(f"{name}: {exc}")

        if not events:
            return self._fail(evidence, outcome, "; ".join(errors)[:1500] or "no rows parsed"), []

        with self.db.transaction():
            outcome.row_count = len(self._logs.add_events(events))

        json_path = out_dir / "network.json"
        self._write_json(json_path, events)
        outcome.output_path = str(json_path)
        outcome.status = "COMPLETED"
        self._runs.mark_completed(run.run_id, str(json_path))
        return outcome, events

    # -- findings ---------------------------------------
    def _summary_findings(self, evidence, summary: LogAnalysisSummary) -> List[Finding]:
        out = []
        labels = {
            "windows_events": "Windows Events", "sysmon": "Sysmon", "network": "firewall events",
        }
        for o in summary.completed:
            out.append(self._findings.add(Finding(
                case_id=evidence.case_id, evidence_id=evidence.evidence_id,
                category=FindingCategory.LOG, severity=FindingSeverity.INFO,
                title=f"Log analysis: parsed {o.row_count:,} {labels.get(o.module, o.module)}",
                summary=f"{o.module} sub-module completed ({o.files_seen} file(s)).",
                details={"module": o.module, "rows": o.row_count, "files_seen": o.files_seen},
                source_reference=TOOL_TAG,
            )))
        return out

    def _rule_findings(self, evidence, events: List[LogEvent]) -> List[Finding]:
        out = []
        hits = match_rules(events)
        rule_by_key = {r.key: r for r in RULES}
        for key, matched in hits.items():
            rule = rule_by_key[key]
            preview = [
                {"log_event_id": e.id, "windows_event_id": e.windows_event_id,
                 "timestamp": e.timestamp, "summary": e.summary}
                for e in matched[:_MAX_FINDING_EVENTS]
            ]
            finding = self._findings.add(Finding(
                case_id=evidence.case_id, evidence_id=evidence.evidence_id,
                category=FindingCategory.LOG, severity=rule.severity,
                title=f"{rule.title}: {len(matched)} matching event(s)",
                summary=rule.description,
                details={
                    "rule": key, "match_count": len(matched),
                    "log_event_ids": [e.id for e in matched],
                    "events_preview": preview,
                    "truncated": len(matched) > _MAX_FINDING_EVENTS,
                },
                source_reference=TOOL_TAG,
            ))
            # Stage 6: the generic Finding->source-row link (kept alongside
            # details.log_event_ids, which the Signal-A row-priority UI reads).
            self._finding_sources.add_many(
                finding.finding_id, "Log_Events", [e.id for e in matched if e.id]
            )
            out.append(finding)
        return out
