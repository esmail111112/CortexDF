"""RAM Analyzer -- run Volatility 3 plugins and normalise the output.

Scope for Stage 3: *run* the analysis and *store* the data. It does not hunt
for suspicious activity -- that is Stage 6 (IOC) / Stage 7 (Risk). The only
Findings produced are summary counts plus the one well-known, non-speculative
``psscan`` vs ``pslist`` discrepancy check.

Flow per :meth:`analyze` call:
  * write an ``ANALYSIS_STARTED`` custody event
  * for each plugin: ``Analysis_Runs`` row (RUNNING) -> subprocess -> save raw
    JSON to ``derived/volatility/<evidence_id>/<plugin>.json`` -> parse ->
    insert normalised rows -> mark COMPLETED, or mark FAILED + WARNING Finding.
    A failing plugin never aborts the others.
  * discrepancy check -> optional WARNING Finding
  * write ``ANALYSIS_COMPLETED`` custody event

Re-running replaces the normalised rows for the evidence item and supersedes
the previous run's Findings (append-only: old rows are pointed at the new
summary Finding, never edited).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from app.core.analysis import AnalysisRun, AnalyzerType
from app.core.events import CustodyEventType
from app.core.fileops import writable_output_dir
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.models import Evidence
from app.core.utils import utcnow_iso
from app.core.volatility_parser import (
    INFO_PLUGIN,
    NETWORK_PLUGINS,
    PROCESS_PLUGINS,
    VolatilityParser,
)
from app.core.volatility_runner import (
    RunResult,
    VolatilityNotAvailable,
    VolatilityRunner,
)
from app.db.connection import Database
from app.db.repositories import (
    AnalysisRunsRepository,
    ChainOfCustodyRepository,
    EvidenceRepository,
    FindingsRepository,
    RamRepository,
)

__all__ = ["RamAnalyzer", "RamAnalysisSummary", "PluginOutcome", "DEFAULT_PLUGINS"]

TOOL_TAG = "CortexDF/RamAnalyzer"

# netstat is included alongside netscan: on modern Windows (Win11 24H2 /
# build 26100) netscan's pool scanning frequently returns nothing while
# netstat works. Same JSON schema; rows are tagged by source_plugin.
DEFAULT_PLUGINS = (
    # info runs first: it is cheap (~3s, no full scan) and its OS / build /
    # acquisition-time context frames how everything below is read.
    "windows.info",
    "windows.pslist",
    "windows.psscan",
    "windows.netscan",
    "windows.netstat",
    "windows.dlllist",
    "windows.cmdline",
)

# progress(done, total, message)
ProgressHook = Callable[[int, int, str], None]


@dataclass
class PluginOutcome:
    plugin: str
    status: str                 # COMPLETED | FAILED
    run_id: Optional[int] = None
    row_count: int = 0
    output_path: Optional[str] = None
    command: str = ""
    duration_seconds: float = 0.0
    error_message: Optional[str] = None


@dataclass
class RamAnalysisSummary:
    evidence_id: int
    case_id: str
    tool_name: str
    tool_version: Optional[str]
    outcomes: List[PluginOutcome] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    output_dir: str = ""

    @property
    def completed(self) -> List[PluginOutcome]:
        return [o for o in self.outcomes if o.status == "COMPLETED"]

    @property
    def failed(self) -> List[PluginOutcome]:
        return [o for o in self.outcomes if o.status == "FAILED"]

    @property
    def any_succeeded(self) -> bool:
        return bool(self.completed)


class RamAnalyzer:
    def __init__(
        self,
        db: Database,
        data_root: Path | str,
        *,
        actor: str,
        runner: Optional[VolatilityRunner] = None,
        plugins: tuple = DEFAULT_PLUGINS,
    ) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self.runner = runner or VolatilityRunner()
        self.plugins = tuple(plugins)
        self._evidence = EvidenceRepository(db)
        self._runs = AnalysisRunsRepository(db)
        self._ram = RamRepository(db)
        self._findings = FindingsRepository(db)
        self._custody = ChainOfCustodyRepository(db)

    # -- paths ---------------------------------------------
    def output_dir(self, case_id: str, evidence_id: int) -> Path:
        return (
            self.data_root / case_id / "evidence" / "derived"
            / "volatility" / str(evidence_id)
        )

    # -- main entry point --------------------------------
    def analyze(
        self,
        evidence: Evidence,
        image_path: str,
        *,
        actor: Optional[str] = None,
        progress: Optional[ProgressHook] = None,
    ) -> RamAnalysisSummary:
        actor = actor or self.actor
        if not self.runner.available:
            raise VolatilityNotAvailable(
                "Volatility 3 ('vol') is not available; cannot run RAM analysis."
            )

        case_id = evidence.case_id
        evidence_id = evidence.evidence_id
        # imported (read-only) plugin JSON is the origin's record: a re-run
        # writes beside it in rerun-<time>/ instead of failing on it
        out_dir = writable_output_dir(self.output_dir(case_id, evidence_id))

        summary = RamAnalysisSummary(
            evidence_id=evidence_id,
            case_id=case_id,
            tool_name=self.runner.tool_name,
            tool_version=self.runner.tool_version,
            output_dir=str(out_dir),
        )

        prior_finding_ids = [
            f.finding_id
            for f in self._findings.list_for_evidence(evidence_id, include_superseded=False)
            if f.category == FindingCategory.RAM
        ]
        # Replace normalised rows from any earlier run of this evidence.
        self._ram.delete_for_evidence(evidence_id)

        self._custody.append(
            actor=actor,
            event_type=CustodyEventType.ANALYSIS_STARTED,
            case_id=case_id,
            evidence_id=evidence_id,
            result=f"RAM analysis: {', '.join(self.plugins)}",
            tool_used=f"{self.runner.tool_name} {self.runner.tool_version or ''}".strip(),
        )

        total = len(self.plugins)
        for index, plugin in enumerate(self.plugins):
            if progress:
                progress(index, total, f"Running {plugin}…")
            summary.outcomes.append(
                self._run_one_plugin(evidence, image_path, plugin, out_dir, actor)
            )
        if progress:
            progress(total, total, "Summarising…")

        summary.findings.extend(self._summary_findings(evidence, summary))
        discrepancy = self._discrepancy_finding(evidence, summary)
        if discrepancy is not None:
            summary.findings.append(discrepancy)

        # Supersede the previous run's findings (append-only history).
        if prior_finding_ids and summary.findings:
            anchor = summary.findings[0].finding_id
            for old_id in prior_finding_ids:
                if old_id is not None and old_id != anchor:
                    self._findings.supersede(old_id, anchor)

        self._custody.append(
            actor=actor,
            event_type=CustodyEventType.ANALYSIS_COMPLETED,
            case_id=case_id,
            evidence_id=evidence_id,
            result=(
                f"{len(summary.completed)}/{total} plugins ok; "
                f"failed: {', '.join(o.plugin for o in summary.failed) or 'none'}"
            ),
            tool_used=TOOL_TAG,
        )
        return summary

    # -- one plugin -------------------------------------
    def _run_one_plugin(
        self,
        evidence: Evidence,
        image_path: str,
        plugin: str,
        out_dir: Path,
        actor: str,
    ) -> PluginOutcome:
        command = self.runner.build_command(plugin, image_path)
        run = self._runs.start(
            AnalysisRun(
                case_id=evidence.case_id,
                evidence_id=evidence.evidence_id,
                analyzer_type=AnalyzerType.RAM,
                tool_name=self.runner.tool_name,
                tool_version=self.runner.tool_version,
                plugin_or_module=plugin,
                command_executed=" ".join(command),
                started_at=utcnow_iso(),
            )
        )
        outcome = PluginOutcome(
            plugin=plugin, status="FAILED", run_id=run.run_id,
            command=" ".join(command),
        )

        result = self.runner.run_plugin(plugin, image_path, out_dir / f"{plugin}.json")
        outcome.duration_seconds = result.duration_seconds

        if not result.ok:
            outcome.error_message = self._describe_failure(result)
            self._runs.mark_failed(run.run_id, outcome.error_message)
            self._findings.add(
                Finding(
                    case_id=evidence.case_id,
                    evidence_id=evidence.evidence_id,
                    category=FindingCategory.RAM,
                    severity=FindingSeverity.WARNING,
                    title=f"RAM analysis: {plugin} failed to run",
                    summary=(
                        f"The Volatility plugin {plugin} did not complete, so its "
                        "results are missing from this analysis."
                    ),
                    details={
                        "plugin": plugin,
                        "command": " ".join(command),
                        "returncode": result.returncode,
                        "timed_out": result.timed_out,
                        "stderr": result.stderr[-1500:],
                    },
                    source_reference=f"{self.runner.tool_name} {self.runner.tool_version or ''}".strip(),
                )
            )
            return outcome

        # parse + store
        try:
            rows = self._parse_and_store(evidence, run.run_id, plugin, Path(result.output_path))
        except Exception as exc:  # malformed JSON, unexpected structure
            outcome.error_message = f"output parse error: {exc}"
            self._runs.mark_failed(run.run_id, outcome.error_message)
            self._ram.delete_for_run(run.run_id)
            self._findings.add(
                Finding(
                    case_id=evidence.case_id,
                    evidence_id=evidence.evidence_id,
                    category=FindingCategory.RAM,
                    severity=FindingSeverity.WARNING,
                    title=f"RAM analysis: {plugin} output could not be parsed",
                    summary=f"{plugin} ran but its JSON output was not in the expected shape.",
                    details={"plugin": plugin, "error": str(exc),
                             "output_path": result.output_path},
                    source_reference=self.runner.tool_name,
                )
            )
            return outcome

        outcome.status = "COMPLETED"
        outcome.row_count = rows
        outcome.output_path = result.output_path
        self._runs.mark_completed(run.run_id, result.output_path)
        return outcome

    def _parse_and_store(
        self, evidence: Evidence, run_id: int, plugin: str, json_path: Path
    ) -> int:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace") or "[]")
        parsed = VolatilityParser.parse(
            plugin, data, evidence_id=evidence.evidence_id, run_id=run_id
        )
        with self.db.transaction():
            if plugin in PROCESS_PLUGINS:
                return self._ram.add_processes(parsed)
            if plugin in NETWORK_PLUGINS:
                return self._ram.add_network(parsed)
            if plugin == "windows.dlllist":
                return self._ram.add_dlls(parsed)
            if plugin == "windows.cmdline":
                return self._ram.add_cmdlines(parsed)
            if plugin == INFO_PLUGIN:
                # zero rows is a legitimate outcome: the plugin ran but the
                # image yielded no Variable/Value pairs.
                return self._ram.add_system_info(parsed)
        raise ValueError(f"no storage mapping for plugin {plugin!r}")

    # -- findings --------------------------------------
    def _summary_findings(
        self, evidence: Evidence, summary: RamAnalysisSummary
    ) -> List[Finding]:
        out: List[Finding] = []
        by_plugin: Dict[str, PluginOutcome] = {o.plugin: o for o in summary.outcomes}

        # processes -- one combined finding
        pslist = by_plugin.get("windows.pslist")
        psscan = by_plugin.get("windows.psscan")
        if pslist and pslist.status == "COMPLETED" or psscan and psscan.status == "COMPLETED":
            parts = []
            if pslist and pslist.status == "COMPLETED":
                parts.append(f"{pslist.row_count} (pslist)")
            if psscan and psscan.status == "COMPLETED":
                parts.append(f"{psscan.row_count} (psscan)")
            out.append(
                self._findings.add(
                    Finding(
                        case_id=evidence.case_id,
                        evidence_id=evidence.evidence_id,
                        category=FindingCategory.RAM,
                        severity=FindingSeverity.INFO,
                        title=f"RAM analysis: found {' / '.join(parts)} processes",
                        summary="Process listing completed.",
                        details={
                            "pslist_count": pslist.row_count if pslist else None,
                            "psscan_count": psscan.row_count if psscan else None,
                        },
                        source_reference=TOOL_TAG,
                    )
                )
            )

        # network -- combined across netscan/netstat
        net_total = sum(
            o.row_count for o in summary.outcomes
            if o.plugin in NETWORK_PLUGINS and o.status == "COMPLETED"
        )
        net_ran = [o for o in summary.outcomes if o.plugin in NETWORK_PLUGINS and o.status == "COMPLETED"]
        if net_ran:
            out.append(
                self._findings.add(
                    Finding(
                        case_id=evidence.case_id,
                        evidence_id=evidence.evidence_id,
                        category=FindingCategory.RAM,
                        severity=FindingSeverity.INFO,
                        title=f"RAM analysis: found {net_total} network connections",
                        summary="Network connection recovery completed.",
                        details={o.plugin: o.row_count for o in net_ran},
                        source_reference=TOOL_TAG,
                    )
                )
            )

        # system info -- the finding carries the OS label so it reads usefully
        # in the Findings list without opening the panel
        info = by_plugin.get(INFO_PLUGIN)
        if info and info.status == "COMPLETED":
            sysinfo = self._ram.system_info_for_evidence(evidence.evidence_id)
            label = (sysinfo.os_summary if sysinfo and sysinfo.os_summary
                     else "system information recovered")
            out.append(
                self._findings.add(
                    Finding(
                        case_id=evidence.case_id,
                        evidence_id=evidence.evidence_id,
                        category=FindingCategory.RAM,
                        severity=FindingSeverity.INFO,
                        title=f"RAM analysis: image is {label}",
                        summary=("Operating system, architecture and acquisition "
                                 "context recovered from the memory image."),
                        details={
                            "plugin": INFO_PLUGIN,
                            "os_summary": getattr(sysinfo, "os_summary", None),
                            "build_number": getattr(sysinfo, "build_number", None),
                            "processor_count": getattr(sysinfo, "processor_count", None),
                            "system_time": getattr(sysinfo, "system_time", None),
                        },
                        source_reference=TOOL_TAG,
                    )
                )
            )

        for plugin, label in (("windows.dlllist", "loaded DLLs"),
                              ("windows.cmdline", "process command lines")):
            o = by_plugin.get(plugin)
            if o and o.status == "COMPLETED":
                out.append(
                    self._findings.add(
                        Finding(
                            case_id=evidence.case_id,
                            evidence_id=evidence.evidence_id,
                            category=FindingCategory.RAM,
                            severity=FindingSeverity.INFO,
                            title=f"RAM analysis: found {o.row_count} {label}",
                            summary=f"{plugin} completed.",
                            details={"plugin": plugin, "rows": o.row_count},
                            source_reference=TOOL_TAG,
                        )
                    )
                )
        return out

    def _discrepancy_finding(
        self, evidence: Evidence, summary: RamAnalysisSummary
    ) -> Optional[Finding]:
        by_plugin = {o.plugin: o for o in summary.outcomes}
        pslist = by_plugin.get("windows.pslist")
        psscan = by_plugin.get("windows.psscan")
        if not (pslist and psscan and pslist.status == "COMPLETED" and psscan.status == "COMPLETED"):
            return None
        delta = psscan.row_count - pslist.row_count
        if delta <= 0:
            return None
        return self._findings.add(
            Finding(
                case_id=evidence.case_id,
                evidence_id=evidence.evidence_id,
                category=FindingCategory.RAM,
                severity=FindingSeverity.WARNING,
                title=f"psscan found {delta} more process(es) than pslist",
                summary=(
                    "windows.psscan recovered more processes than windows.pslist. "
                    "This commonly reflects recently-exited processes, but can also "
                    "indicate processes hidden from the active list (DKOM). Worth a "
                    "closer look; not conclusive on its own."
                ),
                details={
                    "pslist_count": pslist.row_count,
                    "psscan_count": psscan.row_count,
                    "difference": delta,
                },
                source_reference=TOOL_TAG,
            )
        )

    @staticmethod
    def _describe_failure(result: RunResult) -> str:
        if result.timed_out:
            return f"timed out after the configured limit; last stderr: {result.stderr[-800:]}"
        head = f"exit code {result.returncode}"
        if result.stderr:
            head += f"; stderr: {result.stderr[-1500:]}"
        return head
