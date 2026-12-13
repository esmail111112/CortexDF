"""Integrity Validator -- re-hash a stored original and compare to the record.

Callable at three points in an evidence item's life:

  * ``POST_IMPORT``  -- self-check right after import (wired into the UI now)
  * ``PRE_ANALYSIS`` -- "verify before analysis"; analyzers call this from Stage 3
  * ``PRE_EXPORT``   -- before export; export itself does not exist yet (stub)

Every call writes, in one transaction:
  * a ``Chain_Of_Custody`` event -- the legal/audit trail
    (``EVIDENCE_VERIFIED`` / ``VERIFICATION_FAILED``), and
  * a :class:`~app.core.findings.Finding` -- the investigator-facing
    "what did we discover" surface.

Both are written on failure; they serve different purposes. The evidence file
is **never** modified or deleted, even on mismatch -- it is flagged, not fixed.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from app.core.events import CustodyEventType
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.hashing import ProgressCallback, sha256_file
from app.core.models import CustodyEvent, Evidence
from app.core.utils import utcnow_iso
from app.db.connection import Database
from app.db.repositories import (
    ChainOfCustodyRepository,
    EvidenceRepository,
    FindingsRepository,
)

__all__ = [
    "IntegrityValidator",
    "VerificationPhase",
    "VerificationResult",
    "IntegrityValidatorError",
]

TOOL_TAG = "CortexDF/IntegrityValidator"


class VerificationPhase(str, Enum):
    POST_IMPORT = "post_import"
    PRE_ANALYSIS = "pre_analysis"
    PRE_EXPORT = "pre_export"


class IntegrityValidatorError(Exception):
    """Raised for programmer errors (unknown evidence id), not hash mismatches."""


@dataclass
class VerificationResult:
    evidence_id: int
    passed: bool
    phase: str
    expected_sha256: str
    actual_sha256: str
    file_path: str
    checked_at: str
    detail: str = ""
    finding: Optional[Finding] = None
    segment_file: Optional[str] = None   # set when a further EWF segment failed
    segments_verified: int = 0           # further EWF segments that matched

    @property
    def summary(self) -> str:
        state = "PASS" if self.passed else "FAIL"
        return f"[{state}] evidence #{self.evidence_id} ({self.phase}) at {self.checked_at}"


class IntegrityValidator:
    def __init__(self, db: Database, data_root: Path | str, *, actor: str) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self._evidence = EvidenceRepository(db)
        self._custody = ChainOfCustodyRepository(db)
        self._findings = FindingsRepository(db)

    # -- main entry point ------------------------------------------
    def verify_evidence(
        self,
        evidence_id: int,
        phase: VerificationPhase | str = VerificationPhase.PRE_ANALYSIS,
        *,
        actor: Optional[str] = None,
        progress: Optional[ProgressCallback] = None,
    ) -> VerificationResult:
        actor = actor or self.actor
        phase_value = phase.value if isinstance(phase, VerificationPhase) else str(phase)

        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            raise IntegrityValidatorError(f"no such evidence: {evidence_id!r}")

        path = Path(evidence.stored_path)
        checked_at = utcnow_iso()

        if not path.is_file():
            result = VerificationResult(
                evidence_id=evidence_id,
                passed=False,
                phase=phase_value,
                expected_sha256=evidence.sha256 or "",
                actual_sha256="",
                file_path=str(path),
                checked_at=checked_at,
                detail="stored evidence file is missing",
            )
        else:
            actual = sha256_file(path, progress=progress, phase="verifying")
            passed = actual == evidence.sha256
            result = VerificationResult(
                evidence_id=evidence_id,
                passed=passed,
                phase=phase_value,
                expected_sha256=evidence.sha256 or "",
                actual_sha256=actual,
                file_path=str(path),
                checked_at=checked_at,
                detail="" if passed else "SHA-256 mismatch; evidence integrity NOT confirmed",
            )

        # A split E01 is one evidence item stored as several files: segment 1 is
        # the row above, segments 2..N were hashed at import (Evidence_Segments)
        # and must all still match for the evidence to count as verified.
        if result.passed:
            for seg in self._evidence.segments_for(evidence_id):
                seg_path = Path(seg.stored_path)
                label = f"EWF segment {seg.segment_number} ({seg.file_name})"
                if not seg_path.is_file():
                    actual_seg, why = "", f"{label} is missing"
                else:
                    actual_seg = sha256_file(seg_path, progress=progress,
                                             phase=f"verifying segment {seg.segment_number}")
                    if actual_seg == seg.sha256:
                        result.segments_verified += 1
                        continue
                    why = f"{label}: SHA-256 mismatch; evidence integrity NOT confirmed"
                result = VerificationResult(
                    evidence_id=evidence_id, passed=False, phase=phase_value,
                    expected_sha256=seg.sha256, actual_sha256=actual_seg,
                    file_path=str(seg_path), checked_at=checked_at, detail=why,
                    segment_file=seg.file_name,
                    segments_verified=result.segments_verified,
                )
                break

        # Custody event + Finding are written together or not at all.
        with self.db.transaction():
            self._log_custody(evidence, result, actor)
            result.finding = self._record_finding(evidence, result)
        return result

    # -- convenience phase wrappers -------------------------------
    def verify_after_import(self, evidence_id: int, **kw) -> VerificationResult:
        return self.verify_evidence(evidence_id, VerificationPhase.POST_IMPORT, **kw)

    def verify_before_analysis(self, evidence_id: int, **kw) -> VerificationResult:
        return self.verify_evidence(evidence_id, VerificationPhase.PRE_ANALYSIS, **kw)

    def verify_before_export(self, evidence_id: int, **kw) -> VerificationResult:
        # Export is Stage 8; the hook and its custody logging already work.
        return self.verify_evidence(evidence_id, VerificationPhase.PRE_EXPORT, **kw)

    # -- history --------------------------------------------------
    def last_verification(self, evidence_id: int) -> Optional[CustodyEvent]:
        return self._custody.last_verification(evidence_id)

    def last_integrity_finding(self, evidence_id: int) -> Optional[Finding]:
        return self._findings.latest_for_evidence(evidence_id, FindingCategory.INTEGRITY)

    # -- internal ------------------------------------------------
    def _log_custody(self, evidence: Evidence, result: VerificationResult, actor: str) -> None:
        if result.passed:
            event_type = CustodyEventType.EVIDENCE_VERIFIED
            detail = f"phase={result.phase}; sha256={result.actual_sha256}"
            if result.segments_verified:
                detail += f"; further EWF segments verified={result.segments_verified}"
        else:
            event_type = CustodyEventType.VERIFICATION_FAILED
            detail = (
                f"phase={result.phase}; "
                f"expected={result.expected_sha256}; "
                f"actual={result.actual_sha256 or 'N/A'}; "
                f"{result.detail}"
            )
        self._custody.append(
            actor=actor,
            event_type=event_type,
            case_id=evidence.case_id,
            evidence_id=evidence.evidence_id,
            result=detail,
            tool_used=TOOL_TAG,
        )

    def _record_finding(self, evidence: Evidence, result: VerificationResult) -> Finding:
        details = {
            "phase": result.phase,
            "expected_sha256": result.expected_sha256,
            "actual_sha256": result.actual_sha256,
            "file_name": evidence.file_name,
            "evidence_type": evidence.evidence_type,
            "stored_path": result.file_path,
            "checked_at": result.checked_at,
        }
        if result.segments_verified:
            details["segments_verified"] = result.segments_verified
        if result.passed:
            severity = FindingSeverity.INFO
            title = "Evidence verified: hash matches"
            also = (f" (and of its {result.segments_verified} further EWF segment file(s))"
                    if result.segments_verified else "")
            summary = (
                f"SHA-256 of {evidence.file_name}{also} matches the value recorded at "
                f"import ({result.phase.replace('_', ' ')} check)."
            )
        else:
            severity = FindingSeverity.CRITICAL
            if result.segment_file:
                details["segment_file"] = result.segment_file
                state = "hash mismatch" if result.actual_sha256 else "missing"
                title = f"Verification failed: EWF segment {result.segment_file} {state}"
                summary = (
                    f"{result.detail}. {evidence.file_name} is a split E01 image and "
                    "every segment file is part of the evidence: its integrity cannot "
                    "be confirmed, so it will not be analysed until this is resolved "
                    f"(expected at {result.file_path})."
                )
            elif result.actual_sha256:
                title = f"Verification failed: hash mismatch on {evidence.file_name}"
                summary = (
                    f"The stored original {evidence.file_name} no longer matches its "
                    "recorded SHA-256. Evidence integrity cannot be confirmed; do not "
                    "proceed with analysis until resolved."
                )
            else:
                title = f"Verification failed: evidence file missing ({evidence.file_name})"
                summary = (
                    f"The stored original for {evidence.file_name} could not be read "
                    f"at {result.file_path}."
                )
            details["reason"] = result.detail

        return self._findings.add(
            Finding(
                case_id=evidence.case_id,
                evidence_id=evidence.evidence_id,
                category=FindingCategory.INTEGRITY,
                severity=severity,
                title=title,
                summary=summary,
                details=details,
                source_reference=TOOL_TAG,
                created_at=result.checked_at,
            )
        )
