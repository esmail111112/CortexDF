"""Stage 7 orchestrator -- MITRE mapping + Risk Score, per case.

Case-level, like the Stage 6 correlator: holds a ``"risk:<case_id>"``
``analysis_lock`` key, records a ``RISK_SCORING_*`` ``Chain_Of_Custody`` pair
(no ``Analysis_Runs`` row -- not evidence-specific), and supersedes prior
Stage-7 summary Findings on recompute rather than editing them.

MITRE mapping runs first because the Risk Score's "MITRE technique present"
component depends on it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

from app.core import analysis_lock
from app.core.correlator import TOOL_TAG as CORRELATOR_TOOL_TAG
from app.core.events import CustodyEventType
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.ioc_extraction import IocType
from app.core.mitre import MitreMapping, map_findings
from app.core.risk import RiskResult, score_case
from app.core.utils import utcnow_iso
from app.db.connection import Database
from app.db.repositories import (
    CaseRepository,
    ChainOfCustodyRepository,
    EvidenceRepository,
    FindingsRepository,
    IocRepository,
    LogRepository,
    MitreRepository,
    RiskRepository,
)

__all__ = ["RiskEngine", "RiskComputeSummary", "TOOL_TAG"]

TOOL_TAG = "CortexDF/RiskEngine"

ProgressHook = Callable[[int, int, str], None]

# The mandatory framing, kept in one place so the summary Finding and the UI
# use identical words.
DISCLAIMER = (
    "Prioritization aid only — not a legal, technical, or final determination. "
    "Review the evidence behind this score."
)


@dataclass
class RiskComputeSummary:
    case_id: str
    total_score: int = 0
    band: str = "LOW"
    mapping_count: int = 0
    distinct_technique_count: int = 0
    component_count: int = 0
    dropped_timestamps: int = 0
    mappings: List[MitreMapping] = field(default_factory=list)
    risk: Optional[RiskResult] = None
    findings: List[Finding] = field(default_factory=list)
    built_at: str = ""


class RiskEngine:
    def __init__(self, db: Database, data_root: Path | str, *, actor: str) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self._cases = CaseRepository(db)
        self._evidence = EvidenceRepository(db)
        self._logs = LogRepository(db)
        self._iocs = IocRepository(db)
        self._findings = FindingsRepository(db)
        self._mitre = MitreRepository(db)
        self._risk = RiskRepository(db)
        self._custody = ChainOfCustodyRepository(db)

    def compute(
        self, case_id: str, *, actor: Optional[str] = None,
        progress: Optional[ProgressHook] = None,
    ) -> RiskComputeSummary:
        with analysis_lock.analysis_guard(f"risk:{case_id}", label="risk scoring"):
            return self._compute(case_id, actor or self.actor, progress)

    def _compute(self, case_id, actor, progress) -> RiskComputeSummary:
        if self._cases.get(case_id) is None:
            raise ValueError(f"no such case: {case_id!r}")

        built_at = utcnow_iso()
        summary = RiskComputeSummary(case_id=case_id, built_at=built_at)

        self._custody.append(
            actor=actor, event_type=CustodyEventType.RISK_SCORING_STARTED,
            case_id=case_id, result="mapping ATT&CK + scoring", tool_used=TOOL_TAG,
        )

        if progress:
            progress(0, 3, "Gathering signals…")

        findings = self._findings.list_for_case(case_id, include_superseded=False)
        iocs = self._iocs.list_for_case(case_id)
        log_evidence_ids = [
            e.evidence_id
            for e in self._evidence.list_for_case(case_id, include_archived=True)
            if e.evidence_type == "Logs"
        ]
        failed_logons = self._logs.events_by_windows_id(log_evidence_ids, 4625)
        reg_iocs = [i for i in iocs if i.ioc_type == IocType.REGISTRY_PERSISTENCE_VALUE]
        log_findings = [f for f in findings if f.category == FindingCategory.LOG]
        network_findings = [f for f in findings if f.category == FindingCategory.NETWORK]
        correlation_ids = {
            f.finding_id for f in findings
            if f.source_reference == CORRELATOR_TOOL_TAG
            and f.severity != FindingSeverity.INFO   # the WARNING correlation ones
        }

        prior = [
            f for f in findings if f.source_reference == TOOL_TAG
        ]

        # 1. MITRE mapping ------------------------------------------------
        if progress:
            progress(1, 3, "Mapping ATT&CK techniques…")
        self._mitre.delete_for_case(case_id)
        mappings = map_findings(
            case_id,
            log_findings=log_findings,
            registry_persistence_iocs=reg_iocs,
            failed_logon_events=failed_logons,
            network_findings=network_findings,
        )
        with self.db.transaction():
            self._mitre.add_many(mappings)   # sets mapping_id
        summary.mappings = mappings
        summary.mapping_count = len(mappings)
        summary.distinct_technique_count = len({m.technique_id for m in mappings})

        # 2. Risk score -------------------------------------------------
        if progress:
            progress(2, 3, "Computing risk score…")
        self._risk.delete_for_case(case_id)
        result: RiskResult = score_case(
            case_id,
            findings=findings, iocs=iocs, mappings=mappings,
            correlation_finding_ids=correlation_ids,
        )
        result.computed_at = built_at
        with self.db.transaction():
            self._risk.add(result)
        summary.risk = result
        summary.total_score = result.total_score
        summary.band = result.band
        summary.component_count = len(result.components)
        summary.dropped_timestamps = result.dropped_timestamps

        # 3. summary Findings (append-only; supersede prior) -----------
        with self.db.transaction():
            summary.findings = self._summary_findings(case_id, summary)
            if prior and summary.findings:
                anchor = summary.findings[0].finding_id
                for old in prior:
                    if old.finding_id is not None and old.finding_id != anchor:
                        self._findings.supersede(old.finding_id, anchor)

        if progress:
            progress(3, 3, "Done.")
        self._custody.append(
            actor=actor, event_type=CustodyEventType.RISK_SCORING_COMPLETED,
            case_id=case_id,
            result=(
                f"risk score {result.total_score} ({result.band}); "
                f"{summary.mapping_count} ATT&CK mapping(s), "
                f"{summary.distinct_technique_count} distinct technique(s); "
                f"{summary.dropped_timestamps} implausible timestamp(s) ignored"
            ),
            tool_used=TOOL_TAG,
        )
        return summary

    def _summary_findings(
        self, case_id: str, summary: RiskComputeSummary
    ) -> List[Finding]:
        risk = summary.risk
        top = sorted(risk.components, key=lambda c: c.points, reverse=True)[:3]
        top_txt = "; ".join(f"{c.component_key} (+{c.points})" for c in top) or "none"
        out = [
            self._findings.add(Finding(
                case_id=case_id, evidence_id=None,
                category=FindingCategory.RISK, severity=FindingSeverity.INFO,
                title=f"Risk score: {risk.total_score} ({risk.band})",
                summary=f"{DISCLAIMER} Top contributors: {top_txt}.",
                details={
                    "total_score": risk.total_score, "band": risk.band,
                    "component_count": len(risk.components),
                    "components": [
                        {"key": c.component_key, "points": c.points, "reason": c.reason}
                        for c in risk.components
                    ],
                    "activity_window": list(risk.activity_window),
                    "implausible_timestamps_ignored": risk.dropped_timestamps,
                    "disclaimer": DISCLAIMER,
                },
                source_reference=TOOL_TAG,
            )),
        ]
        if summary.mappings:
            techs = sorted({(m.technique_id, m.technique_name) for m in summary.mappings})
            out.append(self._findings.add(Finding(
                case_id=case_id, evidence_id=None,
                category=FindingCategory.MITRE, severity=FindingSeverity.INFO,
                title=(
                    f"MITRE ATT&CK: {summary.distinct_technique_count} technique(s) "
                    f"mapped from deterministic signals"
                ),
                summary="Only well-documented techniques with verified IDs are "
                        "mapped; ambiguous signals are not attributed.",
                details={
                    "techniques": [{"id": t, "name": n} for t, n in techs],
                    "mapping_count": summary.mapping_count,
                },
                source_reference=TOOL_TAG,
            )))
        return out
