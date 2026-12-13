"""Canonical chain-of-custody event type names.

Centralised so later stages (analysis, export, reporting) add their event
types here rather than sprinkling string literals through the codebase.
"""

from __future__ import annotations

__all__ = ["CustodyEventType"]


class CustodyEventType:
    # -- Stage 1: cases ------------------------------------------------
    CASE_CREATED = "CASE_CREATED"
    CASE_OPENED = "CASE_OPENED"

    # -- Stage 2: evidence import + integrity ------------------------
    EVIDENCE_IMPORTED = "EVIDENCE_IMPORTED"
    EVIDENCE_VERIFIED = "EVIDENCE_VERIFIED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"

    # -- Stage 3: analysis -----------------------------------------
    ANALYSIS_STARTED = "ANALYSIS_STARTED"
    ANALYSIS_COMPLETED = "ANALYSIS_COMPLETED"
    ANALYSIS_FAILED = "ANALYSIS_FAILED"

    # -- archive (reversible; nothing is ever deleted) -------------
    CASE_STATUS_CHANGED = "CASE_STATUS_CHANGED"
    CASE_ARCHIVED = "CASE_ARCHIVED"
    CASE_UNARCHIVED = "CASE_UNARCHIVED"
    EVIDENCE_ARCHIVED = "EVIDENCE_ARCHIVED"
    EVIDENCE_UNARCHIVED = "EVIDENCE_UNARCHIVED"

    # -- Stage 6: normalization / correlation (case-level) ---------
    NORMALIZATION_STARTED = "NORMALIZATION_STARTED"
    NORMALIZATION_COMPLETED = "NORMALIZATION_COMPLETED"

    # -- Stage 7: MITRE mapping + risk scoring (case-level) --------
    RISK_SCORING_STARTED = "RISK_SCORING_STARTED"
    RISK_SCORING_COMPLETED = "RISK_SCORING_COMPLETED"

    # -- Stage 8: reporting + export/import (case-level) ----------
    REPORT_GENERATED = "REPORT_GENERATED"
    EXPORT_BOUNDARY = "EXPORT_BOUNDARY"
    CASE_EXPORTED = "CASE_EXPORTED"
    IMPORT_COMPLETED = "IMPORT_COMPLETED"

    # -- an object rebuilt from evidence written out in its original form
    #    (stored neutralised; re-created only on an explicit investigator action)
    OBJECT_EXPORTED = "OBJECT_EXPORTED"
