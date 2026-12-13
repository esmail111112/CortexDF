"""CaseManager -- the core use-case facade the UI talks to.

Responsibilities:
  * the on-disk case folder layout,
  * orchestrating case create/open (case row + chain-of-custody event), and
  * a thin facade over the Stage 2 evidence importer / integrity validator so
    the UI still imports exactly one class.

The UI calls into this class; it never reaches past it to a repository or the
database.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from app.core.events import CustodyEventType
from app.core.evidence_importer import (
    DuplicateEvidenceInfo,
    EvidenceDuplicateError,
    EvidenceImportCancelled,
    EvidenceImporter,
    EvidenceImportError,
    EvidenceIntegrityError,
)
from app.core import analysis_lock
from app.core.analysis import AnalysisRun, AnalyzerType
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.ids import format_case_id, is_valid_case_id
from app.core.integrity_validator import (
    IntegrityValidator,
    VerificationPhase,
    VerificationResult,
)
from app.paths import guard_data_path
from app.core.disk_analyzer import DiskAnalysisSummary, DiskAnalyzer
from app.core.log_analyzer import LogAnalysisSummary, LogAnalyzer
from app.core.network_analyzer import NetworkAnalysisSummary, NetworkAnalyzer
from app.core.correlator import TOOL_TAG as CORRELATOR_TOOL_TAG
from app.core.correlator import CorrelationSummary, Correlator
from app.core.ioc_extraction import IOC, IocGroup, IocType
from app.core.timeline import TimelineEvent, TimelineEventType
from app.core.mitre import MitreMapping
from app.core.risk import RiskComponent, RiskResult
from app.core.risk_engine import TOOL_TAG as RISK_ENGINE_TOOL_TAG
from app.core.risk_engine import DISCLAIMER as RISK_DISCLAIMER
from app.core.risk_engine import RiskComputeSummary, RiskEngine
from app.core.report import ReportGenerator
from app.core.case_export import CaseExporter, ExportSummary, SizeEstimate
from app.core.case_import import (
    BundleSchemaError,
    CaseIdCollisionError,
    CaseImporter,
    ImportPreview,
    ImportSummary,
)
from app.core.bundle import (
    BundleDecryptError,
    BundleError,
    BundleVerificationError,
)
from app.core import signing as _signing
from app.core.case_summary import (
    SORT_ACTIVITY,
    SORT_PRIORITY,
    CaseSummary,
    sort_summaries,
)
from app.core.models import (
    Acquisition,
    AcquisitionInput,
    Case,
    CaseStatus,
    CustodyEvent,
    DiskMftEntry,
    DiskPrefetchEntry,
    DiskRegistryEntry,
    Evidence,
    LogEvent,
    RamCommandLine,
    RamDll,
    RamNetworkConnection,
    RamProcess,
)
from app.core.ram_analyzer import RamAnalysisSummary, RamAnalyzer
from app.core.utils import utcnow_iso
from app.core.volatility_runner import VolatilityNotAvailable, volatility_environment
from app.db.connection import Database
from app.db.repositories import (
    AcquisitionRepository,
    AiInsightsRepository,
    AnalysisRunsRepository,
    CaseRepository,
    ChainOfCustodyRepository,
    DiskRepository,
    EvidenceRepository,
    FindingSourcesRepository,
    FindingsRepository,
    ImportedCustodyEvent,
    ImportedCustodyRepository,
    IocRepository,
    LogRepository,
    MitreRepository,
    NetworkRepository,
    RamRepository,
    ReportRepository,
    RiskRepository,
    TimelineFilters,
    TimelineRepository,
)

__all__ = [
    "CaseManager",
    "CaseManagerError",
    "CaseNotFoundError",
    "EvidenceNotReadyError",
    "EvidenceImportError",
    "EvidenceIntegrityError",
    "EvidenceDuplicateError",
    "EvidenceImportCancelled",
    "DuplicateEvidenceInfo",
    "AcquisitionInput",
    "VerificationPhase",
    "VerificationResult",
    "Finding",
    "FindingCategory",
    "FindingSeverity",
    "AnalyzerType",
    "VolatilityNotAvailable",
    "CorrelationSummary",
    "TimelineEvent",
    "TimelineEventType",
    "TimelineFilters",
    "IOC",
    "IocGroup",
    "CaseSummary",
    "SORT_PRIORITY",
    "SORT_ACTIVITY",
    "IocType",
    "MitreMapping",
    "RiskComputeSummary",
    "RiskResult",
    "RiskComponent",
    "RISK_DISCLAIMER",
    "ExportSummary",
    "ImportPreview",
    "ImportSummary",
    "SizeEstimate",
    "ImportedCustodyEvent",
    "CaseIdCollisionError",
    "BundleError",
    "BundleVerificationError",
    "BundleDecryptError",
    "BundleSchemaError",
    "DEFAULT_ACTOR",
    "CASE_SUBDIRS",
    "TOOL_TAG",
]

DEFAULT_ACTOR = "system"
TOOL_TAG = "CortexDF/CaseManager"

# Folder layout created under data/<case_id>/ for every case.
CASE_SUBDIRS = (
    "evidence/original",   # read-only originals
    "evidence/verified",   # hash-verified working copies (Stage 2+)
    "evidence/derived",    # analysis-time derived artifacts (Stage 3+)
    "analysis",            # analyzer outputs
    "reports",             # generated reports (Stage 8)
    "audit",               # exported chain-of-custody / audit material
)


class CaseManagerError(Exception):
    """Base class for CaseManager errors."""


class CaseNotFoundError(CaseManagerError):
    def __init__(self, case_id: str) -> None:
        super().__init__(f"No such case: {case_id!r}")
        self.case_id = case_id


class EvidenceNotReadyError(CaseManagerError):
    """Evidence failed pre-analysis verification -- analysis must not proceed."""

    def __init__(self, evidence_id: int, result: VerificationResult) -> None:
        super().__init__(
            f"evidence #{evidence_id} failed PRE_ANALYSIS verification "
            f"(expected {result.expected_sha256[:12]}…, "
            f"got {result.actual_sha256[:12] or 'unreadable'}…) -- analysis blocked"
        )
        self.evidence_id = evidence_id
        self.result = result


class CaseManager:
    def __init__(
        self,
        db: Database,
        data_root: Path | str,
        *,
        actor: str = DEFAULT_ACTOR,
        allow_production_data: bool = False,
    ) -> None:
        # Structural safeguard: only app/main.py may point CortexDF at the real
        # <project_root>/data tree. Tests / scratch code must use tmp_path.
        guard_data_path(
            data_root, allow_production_data=allow_production_data, what="data_root"
        )
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self._cases = CaseRepository(db)
        self._evidence = EvidenceRepository(db)
        self._acquisitions = AcquisitionRepository(db)
        self._custody = ChainOfCustodyRepository(db)
        self._findings = FindingsRepository(db)
        self._runs = AnalysisRunsRepository(db)
        self._ram = RamRepository(db)
        self._disk = DiskRepository(db)
        self._logs = LogRepository(db)
        self._net = NetworkRepository(db)
        self._timeline = TimelineRepository(db)
        self._iocs = IocRepository(db)
        self._finding_sources = FindingSourcesRepository(db)
        self._mitre = MitreRepository(db)
        self._risk = RiskRepository(db)
        self._reports = ReportRepository(db)
        self._imported_custody = ImportedCustodyRepository(db)
        self._ai_insights = AiInsightsRepository(db)
        self._importer = EvidenceImporter(db, self.data_root, actor=actor)
        self._validator = IntegrityValidator(db, self.data_root, actor=actor)
        self._ram_analyzer = RamAnalyzer(db, self.data_root, actor=actor)
        self._disk_analyzer = DiskAnalyzer(db, self.data_root, actor=actor)
        self._log_analyzer = LogAnalyzer(db, self.data_root, actor=actor)
        self._network_analyzer = NetworkAnalyzer(db, self.data_root, actor=actor)
        self._correlator = Correlator(db, self.data_root, actor=actor)
        self._risk_engine = RiskEngine(db, self.data_root, actor=actor)
        self._report_gen = ReportGenerator(self, self.data_root)
        self._exporter = CaseExporter(db, self.data_root, actor=actor)
        self._importer_bundle = CaseImporter(db, self.data_root, actor=actor)

    # -- paths -------------------------------------------------------
    def case_dir(self, case_id: str) -> Path:
        return self.data_root / case_id

    def _create_folder_structure(self, case_id: str) -> Path:
        base = self.case_dir(case_id)
        for sub in CASE_SUBDIRS:
            (base / sub).mkdir(parents=True, exist_ok=True)
        return base

    # -- case use cases -------------------------------------------
    def create_case(
        self,
        title: str,
        description: str = "",
        investigator_name: str = "",
        *,
        actor: Optional[str] = None,
    ) -> Case:
        title = (title or "").strip()
        investigator_name = (investigator_name or "").strip()
        if not title:
            raise CaseManagerError("case title is required")
        if not investigator_name:
            raise CaseManagerError("investigator name is required")

        actor = actor or self.actor
        year = datetime.now(timezone.utc).year

        with self.db.transaction():
            sequence = self._cases.allocate_sequence_for_year(year)
            case_id = format_case_id(year, sequence)
            case = Case(
                case_id=case_id,
                title=title,
                description=(description or "").strip(),
                investigator_name=investigator_name,
                created_at=utcnow_iso(),
                status=CaseStatus.OPEN,
            )
            self._cases.add(case)
            self._custody.append(
                actor=actor,
                event_type=CustodyEventType.CASE_CREATED,
                case_id=case_id,
                result="success",
                tool_used=TOOL_TAG,
            )

        self._create_folder_structure(case_id)
        return case

    def list_cases(self, *, include_archived: bool = False) -> List[Case]:
        return self._cases.list(include_archived=include_archived)

    def open_case(self, case_id: str, *, actor: Optional[str] = None) -> Case:
        if not is_valid_case_id(case_id):
            raise CaseManagerError(f"malformed case id: {case_id!r}")
        case = self._cases.get(case_id)
        if case is None:
            raise CaseNotFoundError(case_id)

        self._create_folder_structure(case_id)
        self._custody.append(
            actor=actor or self.actor,
            event_type=CustodyEventType.CASE_OPENED,
            case_id=case_id,
            result="success",
            tool_used=TOOL_TAG,
        )
        return case

    def get_case(self, case_id: str) -> Optional[Case]:
        """Fetch a case without writing an audit event (for read-only UI refresh)."""
        return self._cases.get(case_id)

    # -- evidence facade (Stage 2) -------------------------------
    def import_evidence(
        self,
        case_id: str,
        source_path: Path | str,
        evidence_type: str,
        acquisition: Optional[AcquisitionInput] = None,
        *,
        progress=None,
        on_duplicate=None,
    ) -> Evidence:
        return self._importer.import_file(
            case_id,
            source_path,
            evidence_type,
            acquisition,
            actor=self.actor,
            progress=progress,
            on_duplicate=on_duplicate,
        )

    def list_evidence(
        self, case_id: str, *, include_archived: bool = False
    ) -> List[Evidence]:
        return self._evidence.list_for_case(case_id, include_archived=include_archived)

    def get_evidence(self, evidence_id: int) -> Optional[Evidence]:
        return self._evidence.get(evidence_id)

    def evidence_file_available(self, evidence_id: int) -> bool:
        """True if the stored original file actually exists on disk.

        False for a record imported from a metadata-only ``.cortexdf`` bundle
        (its ``stored_path`` is a "(not bundled: ...)" placeholder) or for a
        file that has since gone missing. Analysis panels use this to degrade
        gracefully instead of erroring.
        """
        ev = self._evidence.get(evidence_id)
        if ev is None:
            return False
        sp = ev.stored_path or ""
        if sp.startswith("(not bundled"):
            return False
        return Path(sp).is_file()

    # -- archive (reversible; never deletes a row or a file) -----
    def archive_case(self, case_id: str, *, actor: Optional[str] = None) -> Case:
        case = self._cases.get(case_id)
        if case is None:
            raise CaseNotFoundError(case_id)
        if case.is_archived:
            raise CaseManagerError(f"{case_id} is already archived")
        with self.db.transaction():
            self._cases.set_archived(case_id, utcnow_iso())
            self._custody.append(
                actor=actor or self.actor,
                event_type=CustodyEventType.CASE_ARCHIVED,
                case_id=case_id,
                result="archived (reversible; no data deleted)",
                tool_used=TOOL_TAG,
            )
        return self._cases.get(case_id)

    def unarchive_case(self, case_id: str, *, actor: Optional[str] = None) -> Case:
        case = self._cases.get(case_id)
        if case is None:
            raise CaseNotFoundError(case_id)
        if not case.is_archived:
            raise CaseManagerError(f"{case_id} is not archived")
        with self.db.transaction():
            self._cases.set_archived(case_id, None)
            self._custody.append(
                actor=actor or self.actor,
                event_type=CustodyEventType.CASE_UNARCHIVED,
                case_id=case_id,
                result="unarchived",
                tool_used=TOOL_TAG,
            )
        return self._cases.get(case_id)

    # -- workflow status (orthogonal to archiving) ---------------------
    def set_case_status(
        self, case_id: str, status: str, *, actor: Optional[str] = None
    ) -> Case:
        """Move a case to a workflow stage, recording old -> new in custody.

        Independent of archiving: this never touches ``archived_at``, and a
        CLOSED case stays fully visible and readable. Nothing is deleted by any
        status.
        """
        if not CaseStatus.is_valid(status):
            raise CaseManagerError(
                f"unknown case status {status!r}; expected one of "
                + ", ".join(CaseStatus.ALL))
        case = self._cases.get(case_id)
        if case is None:
            raise CaseNotFoundError(case_id)
        if case.status == status:
            raise CaseManagerError(f"{case_id} is already {status}")
        previous = case.status
        with self.db.transaction():
            self._cases.set_status(case_id, status)
            self._custody.append(
                actor=actor or self.actor,
                event_type=CustodyEventType.CASE_STATUS_CHANGED,
                case_id=case_id,
                result=f"status {previous} -> {status}",
                tool_used=TOOL_TAG,
            )
        return self._cases.get(case_id)

    def close_and_archive(self, case_id: str, *, actor: Optional[str] = None) -> Case:
        """Close the case AND archive it, in one transaction.

        The convenience action behind "close permanently" -- and deliberately
        the strongest thing the app can do to a case. Both halves are
        reversible and no data is removed; if one half fails neither is
        applied. Whichever half is already done is left alone rather than
        failing the other.
        """
        case = self._cases.get(case_id)
        if case is None:
            raise CaseNotFoundError(case_id)
        if case.status == CaseStatus.CLOSED and case.is_archived:
            raise CaseManagerError(f"{case_id} is already closed and archived")
        actor = actor or self.actor
        with self.db.transaction():
            if case.status != CaseStatus.CLOSED:
                self._cases.set_status(case_id, CaseStatus.CLOSED)
                self._custody.append(
                    actor=actor,
                    event_type=CustodyEventType.CASE_STATUS_CHANGED,
                    case_id=case_id,
                    result=f"status {case.status} -> {CaseStatus.CLOSED} "
                           "(close & archive)",
                    tool_used=TOOL_TAG,
                )
            if not case.is_archived:
                self._cases.set_archived(case_id, utcnow_iso())
                self._custody.append(
                    actor=actor,
                    event_type=CustodyEventType.CASE_ARCHIVED,
                    case_id=case_id,
                    result="archived (reversible; no data deleted)",
                    tool_used=TOOL_TAG,
                )
        return self._cases.get(case_id)

    def archive_evidence(
        self, evidence_id: int, *, actor: Optional[str] = None
    ) -> Evidence:
        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            raise CaseManagerError(f"no such evidence: {evidence_id!r}")
        if evidence.is_archived:
            raise CaseManagerError(f"evidence #{evidence_id} is already archived")
        with self.db.transaction():
            self._evidence.set_archived(evidence_id, utcnow_iso())
            self._custody.append(
                actor=actor or self.actor,
                event_type=CustodyEventType.EVIDENCE_ARCHIVED,
                case_id=evidence.case_id,
                evidence_id=evidence_id,
                result=f"archived {evidence.file_name} (reversible; file untouched)",
                tool_used=TOOL_TAG,
            )
        return self._evidence.get(evidence_id)

    def unarchive_evidence(
        self, evidence_id: int, *, actor: Optional[str] = None
    ) -> Evidence:
        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            raise CaseManagerError(f"no such evidence: {evidence_id!r}")
        if not evidence.is_archived:
            raise CaseManagerError(f"evidence #{evidence_id} is not archived")
        with self.db.transaction():
            self._evidence.set_archived(evidence_id, None)
            self._custody.append(
                actor=actor or self.actor,
                event_type=CustodyEventType.EVIDENCE_UNARCHIVED,
                case_id=evidence.case_id,
                evidence_id=evidence_id,
                result=f"unarchived {evidence.file_name}",
                tool_used=TOOL_TAG,
            )
        return self._evidence.get(evidence_id)

    def get_acquisition(self, evidence_id: int) -> Optional[Acquisition]:
        return self._acquisitions.get_for_evidence(evidence_id)

    def verify_evidence(
        self,
        evidence_id: int,
        phase: VerificationPhase | str = VerificationPhase.PRE_ANALYSIS,
        *,
        progress=None,
    ) -> VerificationResult:
        return self._validator.verify_evidence(
            evidence_id, phase, actor=self.actor, progress=progress
        )

    def last_verification(self, evidence_id: int) -> Optional[CustodyEvent]:
        return self._validator.last_verification(evidence_id)

    def evidence_custody_events(self, evidence_id: int) -> List[CustodyEvent]:
        return self._custody.list_for_evidence(evidence_id)

    # -- findings facade (shared by Stage 2+) --------------------
    def case_findings(
        self, case_id: str, *, include_superseded: bool = True
    ) -> List[Finding]:
        return self._findings.list_for_case(
            case_id, include_superseded=include_superseded
        )

    def evidence_findings(
        self, evidence_id: int, *, include_superseded: bool = True
    ) -> List[Finding]:
        return self._findings.list_for_evidence(
            evidence_id, include_superseded=include_superseded
        )

    def get_finding(self, finding_id: int) -> Optional[Finding]:
        return self._findings.get(finding_id)

    def case_dashboard(
        self, *, include_archived: bool = True, sort: str = SORT_PRIORITY
    ) -> List["CaseSummary"]:
        """Every case with its triage summary, in a fixed number of queries.

        The dashboard draws one card per case; doing this per card would be a
        query per card per field. See ``CaseRepository.dashboard_rows``.
        """
        rows = self._cases.dashboard_rows()
        summaries = [CaseSummary.from_row(r) for r in rows]
        if not include_archived:
            summaries = [s for s in summaries if not s.is_archived]
        return sort_summaries(summaries, sort)

    def highest_finding_severity(self, case_id: str) -> Optional[str]:
        """Most severe active finding for a case (for at-a-glance list markers)."""
        return self._findings.highest_severity_for_case(case_id)

    def latest_integrity_finding(self, evidence_id: int) -> Optional[Finding]:
        return self._validator.last_integrity_finding(evidence_id)

    # -- analysis gate + RAM analyzer (Stage 3) -----------------
    def open_evidence_for_analysis(self, evidence_id: int) -> str:
        """The one door every analyzer uses to reach an evidence file.

        Runs PRE_ANALYSIS verification and returns ``stored_path`` only if it
        passes. On failure it raises :class:`EvidenceNotReadyError` -- it never
        returns a path for unverified evidence. No analyzer takes a raw path.
        """
        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            raise CaseManagerError(f"no such evidence: {evidence_id!r}")

        result = self._validator.verify_evidence(
            evidence_id, VerificationPhase.PRE_ANALYSIS, actor=self.actor
        )
        if not result.passed:
            raise EvidenceNotReadyError(evidence_id, result)
        return evidence.stored_path

    # -- analysis status, per evidence and per case ---------------
    # Each evidence item is analysed by the investigator opening it and running
    # its analyzer. A case where only one item was ever analysed still produces
    # a timeline, IOCs, a risk score and an attack chain -- built from that one
    # item. These read-only helpers make that visible (Evidence list badges,
    # the "N of M" notice on the case-level views) and drive "Analyse all".
    ANALYSIS_ANALYZED = "ANALYZED"
    ANALYSIS_NOT_ANALYZED = "NOT_ANALYZED"
    ANALYSIS_FAILED = "FAILED"
    ANALYSIS_RUNNING = "RUNNING"

    _ANALYZER_FOR_TYPE = {"RAM": "run_ram_analysis", "Disk": "run_disk_analysis",
                          "Logs": "run_log_analysis", "Network": "run_network_analysis"}

    def has_analysis_results(self, evidence_id: int) -> bool:
        """True when this evidence item has normalised rows from its analyzer."""
        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            return False
        check = {
            "RAM": self.has_ram_analysis,
            "Disk": self.has_disk_analysis,
            "Logs": self.has_log_analysis,
            "Network": self.has_network_analysis,
        }.get(evidence.evidence_type)
        return bool(check and check(evidence_id))

    def evidence_analysis_status(self, evidence_id: int) -> str:
        """``ANALYZED`` / ``NOT_ANALYZED`` / ``FAILED`` / ``RUNNING``.

        FAILED means analysis runs exist for the item but produced no stored
        rows -- an analysis that was attempted and yielded nothing (a failed
        module, or an image the analyzer cannot read; the item's own findings
        say which).
        """
        if self.is_analysis_running(evidence_id):
            return self.ANALYSIS_RUNNING
        if self.has_analysis_results(evidence_id):
            return self.ANALYSIS_ANALYZED
        # runs exist but nothing was stored: the analyzer was tried and came
        # back with nothing (a failed module, or an image it cannot read). That
        # reads very differently from never having been started.
        if self._runs.list_for_evidence(evidence_id):
            return self.ANALYSIS_FAILED
        return self.ANALYSIS_NOT_ANALYZED

    def case_analysis_status(self, case_id: str) -> dict:
        """Per-evidence analysis state for a case, plus the totals the UI shows."""
        items = []
        for ev in self._evidence.list_for_case(case_id, include_archived=False):
            items.append({
                "evidence_id": ev.evidence_id,
                "file_name": ev.file_name,
                "evidence_type": ev.evidence_type,
                "status": self.evidence_analysis_status(ev.evidence_id),
            })
        counts = {s: sum(1 for i in items if i["status"] == s)
                  for s in (self.ANALYSIS_ANALYZED, self.ANALYSIS_NOT_ANALYZED,
                            self.ANALYSIS_FAILED, self.ANALYSIS_RUNNING)}
        pending = counts[self.ANALYSIS_NOT_ANALYZED] + counts[self.ANALYSIS_FAILED]
        return {
            "items": items,
            "total": len(items),
            "analyzed": counts[self.ANALYSIS_ANALYZED],
            "not_analyzed": counts[self.ANALYSIS_NOT_ANALYZED],
            "failed": counts[self.ANALYSIS_FAILED],
            "running": counts[self.ANALYSIS_RUNNING],
            "pending": pending,
            "complete": pending == 0 and len(items) > 0,
        }

    def unanalyzed_notice(self, case_id: str) -> Optional[str]:
        """One line for the case-level views, or None when nothing is missing.

        Timeline / IOCs / Risk / Attack Chain are built from whatever has been
        analysed; this is what stops that reading as the whole picture.
        """
        st = self.case_analysis_status(case_id)
        if st["total"] == 0 or st["pending"] == 0:
            return None
        return (
            f"{st['pending']} of {st['total']} evidence items haven't been "
            f"analysed yet \u2014 results below don't include them."
        )

    def analyze_all_evidence(
        self, case_id: str, *, progress=None, include_analyzed: bool = False,
    ) -> List[dict]:
        """Run each evidence item's own analyzer, one after another.

        Skips items that already have results (unless ``include_analyzed``) and
        items whose type has no analyzer, and never lets one failure stop the
        rest: every entry records ``status`` (done / skipped / failed) with the
        reason. ``progress(done, total, message)``.
        """
        items = self.case_analysis_status(case_id)["items"]
        results: List[dict] = []
        for i, item in enumerate(items):
            eid, etype = item["evidence_id"], item["evidence_type"]
            if progress:
                progress(i, len(items), f"Analysing {etype} #{eid} ({item['file_name']})...")
            entry = {"evidence_id": eid, "evidence_type": etype,
                     "file_name": item["file_name"], "status": "skipped", "detail": ""}
            if item["status"] == self.ANALYSIS_ANALYZED and not include_analyzed:
                entry["detail"] = "already analysed"
            elif item["status"] == self.ANALYSIS_RUNNING:
                entry["detail"] = "an analysis is already running for this evidence"
            elif etype not in self._ANALYZER_FOR_TYPE:
                entry["detail"] = f"no analyzer for evidence type {etype!r}"
            else:
                try:
                    summary = getattr(self, self._ANALYZER_FOR_TYPE[etype])(eid)
                    entry["status"] = "done"
                    entry["detail"] = self._analysis_outcome_text(summary)
                except Exception as exc:
                    entry["status"] = "failed"
                    entry["detail"] = f"{type(exc).__name__}: {exc}"
            results.append(entry)
        if progress:
            progress(len(items), len(items), "Done.")
        return results

    @staticmethod
    def _analysis_outcome_text(summary) -> str:
        outcomes = getattr(summary, "outcomes", None)
        if outcomes is not None:
            ok = sum(1 for o in outcomes if o.status == "COMPLETED")
            return f"{ok}/{len(outcomes)} modules completed"
        completed = getattr(summary, "completed", None)
        if completed is not None:
            return f"{len(completed)} plugin(s) completed"
        return "completed"

    def is_analysis_running(self, evidence_id: int) -> bool:
        return analysis_lock.is_locked(evidence_id) or self._runs.has_running(evidence_id)

    def volatility_environment(self) -> dict:
        return volatility_environment()

    def run_ram_analysis(
        self, evidence_id: int, *, progress=None
    ) -> RamAnalysisSummary:
        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            raise CaseManagerError(f"no such evidence: {evidence_id!r}")
        if evidence.evidence_type != "RAM":
            raise CaseManagerError(
                f"evidence #{evidence_id} is {evidence.evidence_type!r}, not RAM"
            )

        # Gate: verify, then hold the per-evidence analysis lock for the run.
        with analysis_lock.analysis_guard(evidence_id, label="RAM analysis"):
            image_path = self.open_evidence_for_analysis(evidence_id)
            return self._closing_failed_runs(evidence, "RAM analysis", lambda: (
                self._ram_analyzer.analyze(
                    evidence, image_path, actor=self.actor, progress=progress)))

    def _closing_failed_runs(self, evidence, label: str, run):
        """Run one analyzer. If it dies unexpectedly, leave nothing half-open:
        its still-RUNNING ``Analysis_Runs`` rows are closed as FAILED with the
        error and an ANALYSIS_FAILED custody event is written -- otherwise the
        evidence reads as "analysis in progress" forever. The error is re-raised
        unchanged. (One implementation for the RAM, Disk, Log and Network analyzers.)"""
        try:
            return run()
        except Exception as exc:
            message = f"{label} aborted: {type(exc).__name__}: {exc}"
            closed = self._runs.fail_running(evidence.evidence_id, message)
            if closed:
                self._custody.append(
                    actor=self.actor, event_type=CustodyEventType.ANALYSIS_FAILED,
                    case_id=evidence.case_id, evidence_id=evidence.evidence_id,
                    result=f"{message[:900]}; {closed} unfinished run(s) closed as FAILED",
                    tool_used=TOOL_TAG,
                )
            raise

    # -- Disk analyzer (Stage 4) --------------------------------
    def run_disk_analysis(
        self, evidence_id: int, *, progress=None
    ) -> DiskAnalysisSummary:
        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            raise CaseManagerError(f"no such evidence: {evidence_id!r}")
        if evidence.evidence_type != "Disk":
            raise CaseManagerError(
                f"evidence #{evidence_id} is {evidence.evidence_type!r}, not Disk"
            )
        with analysis_lock.analysis_guard(evidence_id, label="Disk analysis"):
            image_path = self.open_evidence_for_analysis(evidence_id)
            return self._closing_failed_runs(evidence, "Disk analysis", lambda: (
                self._disk_analyzer.analyze(
                    evidence, image_path, actor=self.actor, progress=progress)))

    def has_disk_analysis(self, evidence_id: int) -> bool:
        return self._disk.has_any(evidence_id)

    def disk_mft_entries(self, evidence_id: int) -> List[DiskMftEntry]:
        return self._disk.mft_entries_for_evidence(evidence_id)

    def disk_mft_count(
        self, evidence_id: int, *, text: Optional[str] = None,
        deleted: Optional[str] = None, is_dir: Optional[str] = None,
    ) -> int:
        return self._disk.count_mft(
            evidence_id, text=text, deleted=deleted, is_dir=is_dir)

    def disk_mft_page(
        self, evidence_id: int, *, text: Optional[str] = None,
        deleted: Optional[str] = None, is_dir: Optional[str] = None,
        offset: int = 0, limit: int = 200, sort=None,
    ) -> List[DiskMftEntry]:
        return self._disk.mft_page(
            evidence_id, text=text, deleted=deleted, is_dir=is_dir,
            offset=offset, limit=limit, sort=sort)

    def disk_fs_count(
        self, evidence_id: int, *, text: Optional[str] = None,
        file_type: Optional[str] = None,
    ) -> int:
        return self._disk.count_fs(evidence_id, text=text, file_type=file_type)

    def disk_fs_page(
        self, evidence_id: int, *, text: Optional[str] = None,
        file_type: Optional[str] = None, offset: int = 0, limit: int = 200, sort=None,
    ):
        return self._disk.fs_page(
            evidence_id, text=text, file_type=file_type, offset=offset, limit=limit, sort=sort)

    def evidence_segments(self, evidence_id: int):
        """Further segment files of a split E01 (empty for single-file evidence)."""
        return self._evidence.segments_for(evidence_id)

    def disk_prefetch_entries(self, evidence_id: int) -> List[DiskPrefetchEntry]:
        return self._disk.prefetch_for_evidence(evidence_id)

    def disk_registry_entries(self, evidence_id: int) -> List[DiskRegistryEntry]:
        return self._disk.registry_for_evidence(evidence_id)

    # -- Log analyzer (Stage 5) ----------------------------------
    def run_log_analysis(
        self, evidence_id: int, *, progress=None
    ) -> LogAnalysisSummary:
        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            raise CaseManagerError(f"no such evidence: {evidence_id!r}")
        if evidence.evidence_type != "Logs":
            raise CaseManagerError(
                f"evidence #{evidence_id} is {evidence.evidence_type!r}, not Logs"
            )
        with analysis_lock.analysis_guard(evidence_id, label="Log analysis"):
            source_path = self.open_evidence_for_analysis(evidence_id)
            return self._closing_failed_runs(evidence, "Log analysis", lambda: (
                self._log_analyzer.analyze(
                    evidence, source_path, actor=self.actor, progress=progress)))

    def has_log_analysis(self, evidence_id: int) -> bool:
        return self._logs.has_any(evidence_id)

    def log_events(self, evidence_id: int, *, source: Optional[str] = None) -> List[LogEvent]:
        return self._logs.events_for_evidence(evidence_id, source=source)

    def log_events_count(
        self, evidence_id: int, *, source: Optional[str] = None,
        text: Optional[str] = None, flagged: Optional[bool] = None,
    ) -> int:
        return self._logs.count_events(
            evidence_id, source=source, text=text, flagged=flagged)

    def log_events_page(
        self, evidence_id: int, *, source: Optional[str] = None,
        text: Optional[str] = None, flagged: Optional[bool] = None,
        offset: int = 0, limit: int = 200, sort=None,
    ) -> List[LogEvent]:
        return self._logs.events_page(
            evidence_id, source=source, text=text, flagged=flagged,
            offset=offset, limit=limit, sort=sort)

    def get_log_events(self, ids: List[int]) -> List[LogEvent]:
        return self._logs.get_many(ids)

    # -- Network analyzer (packet captures) -----------------------
    def run_network_analysis(
        self, evidence_id: int, *, progress=None
    ) -> NetworkAnalysisSummary:
        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            raise CaseManagerError(f"no such evidence: {evidence_id!r}")
        if evidence.evidence_type != "Network":
            raise CaseManagerError(
                f"evidence #{evidence_id} is {evidence.evidence_type!r}, not Network"
            )
        with analysis_lock.analysis_guard(evidence_id, label="Network analysis"):
            source_path = self.open_evidence_for_analysis(evidence_id)
            return self._closing_failed_runs(evidence, "Network analysis", lambda: (
                self._network_analyzer.analyze(
                    evidence, source_path, actor=self.actor, progress=progress)))

    def has_network_analysis(self, evidence_id: int) -> bool:
        return self._net.has_any(evidence_id)

    def network_environment(self) -> dict:
        """Whether the packet-decoding library is present (for the panel)."""
        from app.core.net_decode import dpkt_available, dpkt_version
        return {"available": dpkt_available(), "dpkt_version": dpkt_version()}

    def network_counts(self, evidence_id: int) -> dict:
        return self._net.counts(evidence_id)

    def network_capture_info(self, evidence_id: int):
        return self._net.capture_info_for_evidence(evidence_id)

    def net_connections_count(self, evidence_id: int, *, text=None, protocol=None,
                              state=None, flagged=None, app_protocol=None,
                              app_basis=None) -> int:
        return self._net.count_connections(
            evidence_id, text=text, protocol=protocol, state=state, flagged=flagged,
            app_protocol=app_protocol, app_basis=app_basis)

    def net_connections_page(self, evidence_id: int, *, text=None, protocol=None,
                             state=None, flagged=None, app_protocol=None, app_basis=None,
                             offset: int = 0, limit: int = 200, sort=None):
        return self._net.connections_page(
            evidence_id, text=text, protocol=protocol, state=state, flagged=flagged,
            app_protocol=app_protocol, app_basis=app_basis,
            offset=offset, limit=limit, sort=sort)

    def network_protocol_summary(self, evidence_id: int, *,
                                 classify: bool = True) -> List[dict]:
        """Per application protocol: connections, packets, bytes, first / last
        seen, observed vs port-inferred (see migration 024). Connections stored
        by 1.0.7 or earlier are classified here first, from their stored rows --
        unless ``classify=False`` (the report generator only reads)."""
        if classify:
            self.ensure_app_protocols(evidence_id)
        return self._net.app_protocol_summary(evidence_id)

    def ensure_app_protocols(self, evidence_id: int) -> bool:
        """Classify connections that predate migration 024. Derived data only
        (the capture is not re-read); returns True if anything was done."""
        if not self._net.needs_app_protocol(evidence_id):
            return False
        from app.core.well_known_ports import WELL_KNOWN_PORTS
        with self.db.transaction():
            self._net.classify_app_protocols(evidence_id, WELL_KNOWN_PORTS)
        return True

    def net_dns_count(self, evidence_id: int, *, text=None, rcode=None, qtype=None) -> int:
        return self._net.count_dns(evidence_id, text=text, rcode=rcode, qtype=qtype)

    def net_dns_page(self, evidence_id: int, *, text=None, rcode=None, qtype=None,
                     offset: int = 0, limit: int = 200, sort=None):
        return self._net.dns_page(evidence_id, text=text, rcode=rcode, qtype=qtype,
                                  offset=offset, limit=limit, sort=sort)

    def net_http_count(self, evidence_id: int, *, text=None, method=None) -> int:
        return self._net.count_http(evidence_id, text=text, method=method)

    def net_http_page(self, evidence_id: int, *, text=None, method=None,
                      offset: int = 0, limit: int = 200, sort=None):
        return self._net.http_page(evidence_id, text=text, method=method,
                                   offset=offset, limit=limit, sort=sort)

    def net_tls_count(self, evidence_id: int, *, text=None, sni=None) -> int:
        return self._net.count_tls(evidence_id, text=text, sni=sni)

    def net_tls_page(self, evidence_id: int, *, text=None, sni=None,
                     offset: int = 0, limit: int = 200, sort=None):
        return self._net.tls_page(evidence_id, text=text, sni=sni,
                                  offset=offset, limit=limit, sort=sort)

    def net_files_count(self, evidence_id: int, *, text=None, status=None) -> int:
        return self._net.count_files(evidence_id, text=text, status=status)

    def net_files_page(self, evidence_id: int, *, text=None, status=None,
                       offset: int = 0, limit: int = 200, sort=None):
        return self._net.files_page(evidence_id, text=text, status=status,
                                    offset=offset, limit=limit, sort=sort)

    def export_network_object(self, file_id: int, dest, *,
                              actor: Optional[str] = None) -> str:
        """Write one reconstructed network object, in its original (possibly
        malicious) form, to ``dest``; returns the SHA-256 written.

        Objects are stored neutralised (app/core/carved_store.py) so that the
        case folder never holds live payloads; this is the one explicit way
        back to the original bytes, and it is recorded in the chain of custody.
        """
        from app.core.carved_store import export_original
        nf = self._net.get_file(file_id)
        if nf is None:
            raise CaseManagerError(f"no such network object: {file_id!r}")
        if nf.status != "RECONSTRUCTED" or not nf.stored_path:
            raise CaseManagerError(
                f"network object #{file_id} was not stored ({nf.status}); only its "
                "hash was recorded")
        sha = export_original(nf.stored_path, dest)
        if nf.sha256 and sha != nf.sha256:
            Path(dest).unlink(missing_ok=True)
            raise CaseManagerError(
                f"network object #{file_id} does not match its recorded SHA-256 "
                "and was not exported")
        evidence = self._evidence.get(nf.evidence_id)
        self._custody.append(
            actor=actor or self.actor,
            event_type=CustodyEventType.OBJECT_EXPORTED,
            case_id=evidence.case_id if evidence else None,
            evidence_id=nf.evidence_id,
            result=(f"exported reconstructed object {nf.file_name!r} "
                    f"(sha256 {sha}) to {dest}"),
            tool_used=TOOL_TAG,
        )
        return sha

    def network_top_values(self, evidence_ids, table: str, column: str, *, limit: int = 15):
        """Most frequent values of one network column (report / summaries)."""
        return self._net.top_values(evidence_ids, table, column, limit=limit)

    # -- analysis read models --------------------------------
    def analysis_runs(self, evidence_id: int, analyzer_type: Optional[str] = None):
        return self._runs.list_for_evidence(evidence_id, analyzer_type=analyzer_type)

    def case_analysis_runs(self, case_id: str):
        """Every Analysis_Runs row for a case (all evidence, all analyzer types)."""
        return self._runs.list_for_case(case_id)

    def ram_processes(
        self, evidence_id: int, *, source_plugin: Optional[str] = None
    ) -> List[RamProcess]:
        return self._ram.processes_for_evidence(evidence_id, source_plugin=source_plugin)

    def ram_network(self, evidence_id: int) -> List[RamNetworkConnection]:
        return self._ram.network_for_evidence(evidence_id)

    def ram_dlls(self, evidence_id: int, *, pid: Optional[int] = None) -> List[RamDll]:
        return self._ram.dlls_for_evidence(evidence_id, pid=pid)

    def ram_dlls_count(self, evidence_id: int, *, text: Optional[str] = None) -> int:
        return self._ram.count_dlls(evidence_id, text=text)

    def ram_dlls_page(
        self, evidence_id: int, *, text: Optional[str] = None,
        offset: int = 0, limit: int = 200, sort=None,
    ) -> List[RamDll]:
        return self._ram.dlls_page(
            evidence_id, text=text, offset=offset, limit=limit, sort=sort)

    def ram_cmdlines(self, evidence_id: int) -> List[RamCommandLine]:
        return self._ram.cmdlines_for_evidence(evidence_id)

    def ram_system_info(self, evidence_id: int):
        """The ``windows.info`` result for an evidence item, or None."""
        return self._ram.system_info_for_evidence(evidence_id)

    def has_ram_analysis(self, evidence_id: int) -> bool:
        return self._ram.has_any(evidence_id)

    # -- Stage 6: normalization / timeline / IOCs (case-level) ----
    def build_correlation(
        self, case_id: str, *, progress=None
    ) -> "CorrelationSummary":
        if self._cases.get(case_id) is None:
            raise CaseNotFoundError(case_id)
        return self._correlator.build(case_id, actor=self.actor, progress=progress)

    def has_correlation(self, case_id: str) -> bool:
        return self._timeline.has_any(case_id) or self._iocs.has_any(case_id)

    def correlation_is_stale(self, case_id: str) -> bool:
        """True if any evidence analysis finished after the last timeline build."""
        built = self.correlation_built_at(case_id)
        if built is None:
            return False
        runs = self._runs.list_for_case(case_id)
        latest = max((r.finished_at for r in runs if r.finished_at), default=None)
        return bool(latest and latest > built)

    def correlation_built_at(self, case_id: str) -> Optional[str]:
        """When the last Timeline + IOC build ran, read from the timeline rows.

        One exception, confined to cases that hold packet-capture evidence: a
        build over captures of nothing but connection attempts materialises no
        timeline event (connection starts are on demand), so the time is taken
        from the IOC set that same build wrote. Every other case gets exactly
        the value it always did."""
        built = self._timeline.last_built_at(case_id)
        if built is None and self._network_evidence_ids(case_id):
            built = self._iocs.last_built_at(case_id)
        return built

    # timeline -- always paginated
    def timeline_count(
        self, case_id: str, *, filters: Optional["TimelineFilters"] = None
    ) -> int:
        return self._timeline.count(case_id, filters)

    def timeline_page(
        self, case_id: str, *, filters: Optional["TimelineFilters"] = None,
        offset: int = 0, limit: int = 200, sort=None,
    ) -> List["TimelineEvent"]:
        return self._timeline.page(
            case_id, filters=filters, offset=offset, limit=limit, sort=sort
        )

    def timeline_filter_values(self, case_id: str, column: str) -> List:
        return self._timeline.distinct(case_id, column)

    def _disk_evidence_ids(self, case_id: str) -> List[int]:
        return [
            e.evidence_id
            for e in self._evidence.list_for_case(case_id, include_archived=True)
            if e.evidence_type == "Disk"
        ]

    def mft_timeline_count(
        self, case_id: str, *, event_type: Optional[str] = None,
        text: Optional[str] = None,
    ) -> int:
        return self._timeline.mft_count(
            self._disk_evidence_ids(case_id), event_type=event_type, text=text
        )

    def mft_timeline_page(
        self, case_id: str, *, event_type: Optional[str] = None,
        text: Optional[str] = None, offset: int = 0, limit: int = 200, sort=None,
    ) -> List["TimelineEvent"]:
        return self._timeline.mft_page(
            case_id, self._disk_evidence_ids(case_id),
            event_type=event_type, text=text, offset=offset, limit=limit, sort=sort,
        )

    # on-demand network connection timeline (never materialised, see timeline.py)
    def _network_evidence_ids(self, case_id: str) -> List[int]:
        return [
            e.evidence_id
            for e in self._evidence.list_for_case(case_id, include_archived=True)
            if e.evidence_type == "Network"
        ]

    def net_connection_timeline_count(
        self, case_id: str, *, text: Optional[str] = None,
    ) -> int:
        return self._timeline.net_connections_count(
            self._network_evidence_ids(case_id), text=text)

    def net_connection_timeline_page(
        self, case_id: str, *, text: Optional[str] = None,
        offset: int = 0, limit: int = 200, sort=None,
    ) -> List["TimelineEvent"]:
        return self._timeline.net_connections_page(
            case_id, self._network_evidence_ids(case_id), text=text,
            offset=offset, limit=limit, sort=sort)

    # IOCs
    def list_iocs(
        self, case_id: str, *, ioc_type: Optional[str] = None,
        include_common: bool = True,
    ) -> List["IOC"]:
        return self._iocs.list_for_case(
            case_id, ioc_type=ioc_type, include_common=include_common)

    def ioc_count(
        self, case_id: str, *, ioc_type: Optional[str] = None, text: Optional[str] = None,
        include_common: bool = True,
    ) -> int:
        return self._iocs.count(
            case_id, ioc_type=ioc_type, text=text, include_common=include_common)

    def ioc_common_count(
        self, case_id: str, *, ioc_type: Optional[str] = None, text: Optional[str] = None
    ) -> int:
        """IOCs demoted as ubiquitous Windows system artifacts -- kept in the
        data, just not in the default view (app/core/common_artifacts.py)."""
        return self._iocs.common_count(case_id, ioc_type=ioc_type, text=text)

    def ioc_demotion_breakdown(self, case_id: str) -> dict:
        """``{total, static, case, both}`` demoted IOCs -- the static reference
        list, case-relative frequency, or both. Frequency facts, not verdicts."""
        return self._iocs.demotion_breakdown(case_id)

    def ioc_meaningful_count(self, case_id: str) -> int:
        """The headline IOC number: everything except the demoted artifacts."""
        return self._iocs.meaningful_count(case_id)

    def ioc_page(
        self, case_id: str, *, ioc_type: Optional[str] = None, text: Optional[str] = None,
        offset: int = 0, limit: int = 200, include_common: bool = True,
    ) -> List["IOC"]:
        return self._iocs.page(
            case_id, ioc_type=ioc_type, text=text, offset=offset, limit=limit,
            include_common=include_common)

    def ioc_group_count(
        self, case_id: str, *, ioc_type: Optional[str] = None, text: Optional[str] = None,
        include_common: bool = True,
    ) -> int:
        """Display rows, not IOCs: a module's DLL name and file path count once."""
        return self._iocs.group_count(
            case_id, ioc_type=ioc_type, text=text, include_common=include_common)

    def ioc_page_groups(
        self, case_id: str, *, ioc_type: Optional[str] = None, text: Optional[str] = None,
        offset: int = 0, limit: int = 200, sort=None, include_common: bool = True,
    ) -> List["IocGroup"]:
        return self._iocs.page_groups(
            case_id, ioc_type=ioc_type, text=text, offset=offset, limit=limit, sort=sort,
            include_common=include_common)

    def top_single_source_iocs(
        self, case_id: str, *, exclude=(), limit: int = 200
    ) -> List["IOC"]:
        """Highest-``source_count`` IOCs not in ``exclude`` (``(ioc_type, value)``
        pairs). For the report's bounded IOC excerpt."""
        return self._iocs.top_single_source(case_id, exclude, limit=limit)

    def ioc_types(self, case_id: str) -> List[str]:
        return self._iocs.types_for_case(case_id)

    def get_ioc(self, ioc_id: int) -> Optional["IOC"]:
        return self._iocs.get(ioc_id)

    def ioc_by_value(self, case_id: str, ioc_type: str, value: str) -> Optional["IOC"]:
        return self._iocs.get_by_value(case_id, ioc_type, value)

    def ioc_multi_source_count(self, case_id: str) -> int:
        return self._iocs.multi_source_count(case_id)

    def ioc_source_rows(self, ioc_id: int) -> List[dict]:
        """Resolve an IOC's contributing rows to displayable dicts."""
        return self._resolve_source_rows(self._iocs.sources_for(ioc_id))

    def finding_source_rows(self, finding_id: int) -> List[dict]:
        return self._resolve_source_rows(self._finding_sources.for_finding(finding_id))

    def _resolve_source_rows(self, refs: List) -> List[dict]:
        out = []
        for source_table, row_id in refs:
            row = self._one_source_row(source_table, row_id)
            out.append({
                "source_table": source_table,
                "source_row_id": row_id,
                "row": row,
            })
        return out

    def _one_source_row(self, source_table: str, row_id: int) -> Optional[dict]:
        pk = "id"
        if source_table == "Log_Events":
            pk = "id"
        allowed = {
            "RAM_Processes", "RAM_Network_Connections", "RAM_Dlls",
            "RAM_CommandLines", "Disk_MFT_Entries", "Disk_Prefetch_Entries",
            "Disk_Registry_Entries", "Disk_Fs_Entries", "Log_Events",
            "Net_Connections", "Net_Dns_Queries", "Net_Http_Requests",
            "Net_Tls_Handshakes", "Net_Files",
        }
        if source_table not in allowed:
            return None
        row = self.db.query_one(
            f"SELECT * FROM {source_table} WHERE {pk} = ?", (row_id,)
        )
        return dict(row) if row is not None else None

    def correlation_findings(
        self, case_id: str, *, include_superseded: bool = False
    ) -> List[Finding]:
        return [
            f for f in self._findings.list_for_case(
                case_id, include_superseded=include_superseded)
            if f.source_reference == CORRELATOR_TOOL_TAG
        ]

    # -- Stage 7: MITRE mapping + risk scoring (case-level) -------
    def compute_risk(self, case_id: str, *, progress=None) -> "RiskComputeSummary":
        if self._cases.get(case_id) is None:
            raise CaseNotFoundError(case_id)
        return self._risk_engine.compute(case_id, actor=self.actor, progress=progress)

    def has_risk_score(self, case_id: str) -> bool:
        return self._risk.has_any(case_id) or self._mitre.has_any(case_id)

    def risk_score(self, case_id: str) -> Optional["RiskResult"]:
        return self._risk.latest_for_case(case_id)

    def risk_components(self, case_id: str) -> List["RiskComponent"]:
        result = self._risk.latest_for_case(case_id)
        return result.components if result else []

    def mitre_mappings(self, case_id: str) -> List["MitreMapping"]:
        return self._mitre.list_for_case(case_id)

    def risk_computed_at(self, case_id: str) -> Optional[str]:
        return self._risk.last_computed_at(case_id)

    def risk_is_stale(self, case_id: str) -> bool:
        """True if a correlation build or analysis finished after the last score."""
        computed = self._risk.last_computed_at(case_id)
        if computed is None:
            return False
        candidates = []
        tl = self.correlation_built_at(case_id)
        if tl:
            candidates.append(tl)
        runs = self._runs.list_for_case(case_id)
        candidates += [r.finished_at for r in runs if r.finished_at]
        latest = max(candidates, default=None)
        return bool(latest and latest > computed)

    def risk_findings(
        self, case_id: str, *, include_superseded: bool = False
    ) -> List[Finding]:
        return [
            f for f in self._findings.list_for_case(
                case_id, include_superseded=include_superseded)
            if f.source_reference == RISK_ENGINE_TOOL_TAG
        ]

    # -- Attack-chain reconstruction (read/aggregation layer over Stage 7) ---
    # Pure read: computed on demand from MITRE_Mappings + finding_sources /
    # ioc_sources + Timeline_Events (with a direct source-table timestamp
    # fallback). Nothing is persisted; it is exactly as fresh as the Risk Score.
    _SOURCE_TS_COLUMNS = {
        "Log_Events": ("timestamp",),
        "Disk_MFT_Entries": ("si_created", "si_modified", "si_accessed", "si_entry_changed"),
        "Disk_Fs_Entries": ("created", "modified", "accessed", "changed"),
        "Disk_Registry_Entries": ("key_last_write",),
        "Disk_Prefetch_Entries": ("last_run_time",),
        "RAM_Processes": ("create_time", "exit_time"),
        "RAM_Network_Connections": ("created_time",),
        "RAM_Dlls": ("load_time",),
        "RAM_CommandLines": (),
        "Net_Connections": ("first_seen",),
        "Net_Dns_Queries": ("timestamp",),
        "Net_Http_Requests": ("timestamp",),
        "Net_Tls_Handshakes": ("timestamp",),
        "Net_Files": ("timestamp",),
    }

    def attack_chain(self, case_id: str):
        """Build the case's chronological, corroboration-scored ATT&CK chain."""
        from app.core import attack_chain as ac

        if self._cases.get(case_id) is None:
            raise CaseNotFoundError(case_id)

        mappings = self._mitre.list_for_case(case_id)

        refs_by_mapping: dict = {}
        all_refs: set = set()
        for m in mappings:
            refs: list = []
            if m.finding_id is not None:
                refs = self._finding_sources.for_finding(m.finding_id)
            elif m.ioc_id is not None:
                refs = self._iocs.sources_for(m.ioc_id)
            refs_by_mapping[m.mapping_id] = refs
            all_refs.update(refs)

        # 1. timestamps via the materialised timeline (fast, batched)
        ts_by_ref: dict = dict(
            self._timeline.min_timestamp_by_ref(case_id, list(all_refs))
        )
        # 2. fallback: read the source table directly for anything the timeline
        #    does not cover (MFT is never materialised; a row whose timestamp
        #    failed to parse was dropped; a registry key with no last-write).
        for ref in all_refs:
            if ref in ts_by_ref and ts_by_ref[ref]:
                continue
            ts_by_ref[ref] = self._source_row_timestamp(*ref)

        notes = self._attack_chain_notes(case_id, mappings)
        corroborating = self._corroborating_evidence(
            case_id, mappings, refs_by_mapping, ts_by_ref)

        return ac.build_attack_chain(
            case_id,
            mappings=mappings,
            refs_by_mapping=refs_by_mapping,
            timestamps_by_ref=ts_by_ref,
            notes=notes,
            corroborating_by_mapping=corroborating,
        )

    def _corroborating_evidence(self, case_id, mappings, refs_by_mapping, ts_by_ref) -> dict:
        """Run the deterministic corroboration search per node. Additive and
        fully separated -- does not touch the trigger resolution above."""
        from app.core.corroboration import CorroborationSearcher, technique_has_rule

        searcher = None
        out: dict = {}
        for m in mappings:
            if m.mapping_id is None or not technique_has_rule(m.technique_id):
                continue
            trigger_rows = []
            for (st, sid) in refs_by_mapping.get(m.mapping_id, []):
                row = self._one_source_row(st, sid) or {}
                row = dict(row)
                row["_table"] = st
                row["_row_id"] = sid
                row["_timestamp"] = ts_by_ref.get((st, sid))
                try:
                    row["_details"] = json.loads(row.get("details") or "{}")
                except (TypeError, ValueError):
                    row["_details"] = {}
                if m.ioc_id is not None:   # registry key fn also accepts the IOC value
                    ioc = self._iocs.get(m.ioc_id)
                    row["_ioc_value"] = ioc.value if ioc else None
                trigger_rows.append(row)
            if not trigger_rows:
                continue
            if searcher is None:
                searcher = CorroborationSearcher(self.db)
            hits = searcher.search(case_id, m.technique_id, trigger_rows)
            if hits:
                out[m.mapping_id] = hits
        return out

    def _source_row_timestamp(self, source_table: str, row_id: int):
        """Earliest usable canonical-UTC timestamp for one source row, read
        straight from its own table. ``None`` if the table has no time column
        or the row's time is unusable."""
        from app.core.timeutil import canonical_utc

        cols = self._SOURCE_TS_COLUMNS.get(source_table)
        if not cols:
            return None
        row = self._one_source_row(source_table, row_id)
        if row is None:
            return None
        candidates = []
        for col in cols:
            norm = canonical_utc(row.get(col))
            if norm:
                candidates.append(norm)
        if source_table == "Disk_Prefetch_Entries" and row.get("last_run_times"):
            try:
                for raw in json.loads(row["last_run_times"]):
                    norm = canonical_utc(raw)
                    if norm:
                        candidates.append(norm)
            except (TypeError, ValueError):
                pass
        return min(candidates) if candidates else None

    # -- Pivot Search (read-only cross-reference over existing data) ---------
    def pivot_search(self, case_id: str, value, value_type=None):
        """Find every place ``value`` appears across the whole case.

        Strictly read-only: queries only, writes nothing. Exact normalized-value
        equality (``pivot_search.normalize_pivot_value``); no fuzzy matching, no
        ranking. Raises ``PivotValueTooShort`` for values under the minimum
        length. Runs a few scoped scans -- call it from a background thread.
        """
        from app.core.pivot_search import PivotSearch

        if self._cases.get(case_id) is None:
            raise CaseNotFoundError(case_id)
        return PivotSearch(self.db).search(case_id, value, value_type)

    def _attack_chain_notes(self, case_id: str, mappings) -> list:
        """Risk-Score components that raised the score but map to no ATT&CK
        technique (e.g. the psscan/pslist discrepancy, or a cross-source IOC
        correlation). Shown beside the chain, never as chain nodes."""
        from app.core.attack_chain import ChainNote

        result = self._risk.latest_for_case(case_id)
        if result is None:
            return []
        mapped_findings = {m.finding_id for m in mappings if m.finding_id is not None}
        mapped_iocs = {m.ioc_id for m in mappings if m.ioc_id is not None}
        _scoring_artifacts = {"MITRE_TECHNIQUE", "RECENT_PERSISTENCE_ACTIVITY"}

        notes = []
        for c in result.components:
            if c.component_key in _scoring_artifacts or c.mapping_id is not None:
                continue
            if c.finding_id is not None and c.finding_id in mapped_findings:
                continue
            if c.ioc_id is not None and c.ioc_id in mapped_iocs:
                continue
            notes.append(ChainNote(
                component_key=c.component_key, points=c.points, reason=c.reason,
                finding_id=c.finding_id, ioc_id=c.ioc_id,
            ))
        return notes

    # -- Stage 8: report generation (case-level) -----------------
    def generate_report(self, case_id: str, *, fmt: str = "HTML", progress=None):
        if self._cases.get(case_id) is None:
            raise CaseNotFoundError(case_id)
        return self._report_gen.generate(case_id, fmt=fmt, progress=progress)

    def list_reports(self, case_id: str):
        return self._reports.list_for_case(case_id)

    def get_report(self, report_id: int):
        return self._reports.get(report_id)

    # -- Optional: AI Case Explanation (local Ollama) -----------
    # Narrates ALREADY-COMPUTED structured data (Attack Chain / Risk Score /
    # MITRE) into prose. Never analyses raw evidence; never a Finding. Degrades
    # to "unavailable" cleanly when Ollama is not installed / not running.
    def ai_explanation_environment(self) -> dict:
        """What the UI needs to decide whether to offer the feature.

        ``{'available': bool, 'endpoint': str, 'models': [str], 'model': str|None,
           'reason': str}`` -- ``available`` is True only when a local Ollama
        answers AND at least one model is pulled.
        """
        from app.core.ai_explanation import pick_model
        from app.core.ollama_client import (
            OLLAMA_DEFAULT_ENDPOINT, OllamaClient, NonLocalEndpointError,
        )

        try:
            client = OllamaClient()
        except NonLocalEndpointError as exc:
            return {"available": False, "endpoint": OLLAMA_DEFAULT_ENDPOINT,
                    "models": [], "model": None, "reason": str(exc)}

        if not client.is_available():
            return {
                "available": False, "endpoint": client.endpoint, "models": [],
                "model": None,
                "reason": ("Ollama not detected at " + client.endpoint
                           + " — install it from https://ollama.com and pull a "
                             "small model (e.g. `ollama pull llama3.2:3b`)."),
            }
        names = client.model_names()
        if not names:
            return {
                "available": False, "endpoint": client.endpoint, "models": [],
                "model": None,
                "reason": ("Ollama is running but no model is pulled. Run "
                           "`ollama pull llama3.2:3b` (a ~2 GB 3B-class model, "
                           "the practical choice for narration on typical "
                           "hardware)."),
            }
        return {
            "available": True, "endpoint": client.endpoint, "models": names,
            "model": pick_model(names), "reason": "",
        }

    def ai_explanation_scopes_ready(self, case_id: str) -> dict:
        """Which scopes have enough computed data to narrate."""
        if self._cases.get(case_id) is None:
            raise CaseNotFoundError(case_id)
        from app.core.ai_explanation import SCOPE_ATTACK_CHAIN, SCOPE_CASE_SUMMARY
        has_risk = self.has_risk_score(case_id)
        return {
            SCOPE_CASE_SUMMARY: has_risk or bool(self.case_findings(case_id)),
            SCOPE_ATTACK_CHAIN: bool(self._mitre.list_for_case(case_id)),
        }

    def generate_ai_explanation(
        self, case_id: str, scope: str, *, model: Optional[str] = None,
        progress=None, cancel=None,
    ) -> "AiInsight":
        """Assemble the structured payload for ``scope``, narrate it via the
        local model, and append an ``AI_Insights`` row. Returns the new row."""
        if self._cases.get(case_id) is None:
            raise CaseNotFoundError(case_id)
        from app.core.ai_explanation import (
            SCOPE_ATTACK_CHAIN, SCOPE_CASE_SUMMARY, AiExplanationService,
            build_attack_chain_input, build_case_summary_input, pick_model,
        )
        from app.core.ollama_client import (
            GenerationCancelled, NonLocalEndpointError, OllamaClient,
        )

        def _check_cancel(token) -> None:
            # the pre-flight (probe, model list, payload) runs before the
            # socket exists; a Cancel pressed meanwhile stops here
            if token is not None and token.cancelled:
                raise GenerationCancelled("AI generation cancelled")

        try:
            client = OllamaClient()
        except NonLocalEndpointError:
            raise CaseManagerError(
                "the configured Ollama endpoint is not local; AI explanation "
                "is disabled")
        if not client.is_available():
            raise CaseManagerError("Ollama is not reachable on this machine")
        names = client.model_names()
        chosen = model or pick_model(names)
        if not chosen:
            raise CaseManagerError("no Ollama model is available to run")
        _check_cancel(cancel)

        if scope == SCOPE_CASE_SUMMARY:
            payload = build_case_summary_input(
                case_id,
                risk_result=self._risk.latest_for_case(case_id),
                findings=self.case_findings(case_id, include_superseded=False),
                mitre_mappings=self._mitre.list_for_case(case_id),
            )
        elif scope == SCOPE_ATTACK_CHAIN:
            payload = build_attack_chain_input(self.attack_chain(case_id))
        else:
            raise CaseManagerError(f"unknown AI explanation scope: {scope!r}")

        _check_cancel(cancel)
        service = AiExplanationService(client, chosen)
        result = service.generate(payload, on_progress=progress, cancel=cancel)

        return self._ai_insights.add(
            case_id=case_id, scope=result.scope,
            model_name=result.model_name, model_version=result.model_version,
            input_data_hash=result.input_data_hash,
            generated_text=result.text, generated_at=result.generated_at,
        )

    def list_ai_insights(self, case_id: str, *, scope: Optional[str] = None):
        return self._ai_insights.list_for_case(case_id, scope=scope)

    def latest_ai_insight(self, case_id: str, scope: str):
        return self._ai_insights.latest_for_scope(case_id, scope)

    def ai_insight(self, insight_id: int):
        return self._ai_insights.get(insight_id)

    def mark_ai_insight_reviewed(self, insight_id: int, *, note: Optional[str] = None):
        insight = self._ai_insights.get(insight_id)
        if insight is None:
            raise CaseManagerError(f"no such AI insight: {insight_id!r}")
        return self._ai_insights.mark_reviewed(insight_id, note=note)

    # -- Stage 8 Part B: export / import (.cortexdf) -------------
    def export_case(self, case_id: str, out_path, passphrase: str, *,
                    include_evidence: bool = True, progress=None,
                    key_dir=None) -> "ExportSummary":
        if self._cases.get(case_id) is None:
            raise CaseNotFoundError(case_id)
        exporter = self._exporter
        if key_dir is not None:
            exporter = CaseExporter(self.db, self.data_root, actor=self.actor,
                                    key_dir=key_dir)
        return exporter.export(case_id, out_path, passphrase,
                               include_evidence=include_evidence, progress=progress)

    def estimate_export_size(self, case_id: str, *, include_evidence: bool = True):
        """Pre-flight size estimate shown before an export commits."""
        if self._cases.get(case_id) is None:
            raise CaseNotFoundError(case_id)
        return self._exporter.estimate_size(case_id, include_evidence=include_evidence)

    def verify_bundle(self, bundle_path):
        return self._importer_bundle.verify(bundle_path)

    def inspect_bundle(self, bundle_path, passphrase: str) -> "ImportPreview":
        return self._importer_bundle.inspect(bundle_path, passphrase)

    def import_case(self, bundle_path, passphrase: str, *, new_case_id=None,
                    progress=None) -> "ImportSummary":
        return self._importer_bundle.import_bundle(
            bundle_path, passphrase, new_case_id=new_case_id, progress=progress)

    def next_case_id_for_import(self) -> str:
        return self._importer_bundle.next_case_id()

    def signing_key_fingerprint(self, key_dir=None) -> str:
        key = _signing.ensure_keypair(key_dir)
        return _signing.fingerprint(_signing.public_pem(key))

    # -- audit helpers ------------------------------------------
    def custody_events(self, case_id: str) -> List[CustodyEvent]:
        return self._custody.list_for_case(case_id)

    def verify_custody_chain(self):
        """Replay the whole global cross-case Chain_Of_Custody."""
        return self._custody.verify_chain()

    def imported_custody_events(self, case_id: str):
        """The custody subsequence(s) that arrived with imported bundles for
        this case, stored verbatim with their ORIGINAL hashes."""
        return self._imported_custody.list_for_case(case_id)

    def verify_imported_custody_subsequence(self, case_id: str):
        """Re-check the internal self-consistency of an imported case's custody
        subsequence: each event's ``event_hash`` must derive from its own fields
        plus its stored ``previous_event_hash``, in order. Returns
        ``(True, None)`` or ``(False, first_failing_origin_event_id)``.

        This is NOT a global chain replay. Per the bundle note: this proves the
        imported subsequence was not altered; it does not prove the integrity of
        the originating installation's other cases.
        """
        return self._imported_custody.verify_subsequence(case_id)

    def case_has_imported_custody(self, case_id: str) -> bool:
        return self._imported_custody.has_any(case_id)
