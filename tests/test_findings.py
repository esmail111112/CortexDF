"""The unified Finding model: repository CRUD + the Stage 2 integrity retrofit."""

from __future__ import annotations

import pytest

from app.core.events import CustodyEventType
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.integrity_validator import VerificationPhase
from app.core.models import AcquisitionInput
from app.db.repositories import FindingsRepository

ACQ = AcquisitionInput(acquisition_tool="dd")


# --------------------------------------------------------------------------
# Repository CRUD
# --------------------------------------------------------------------------
def test_findings_repository_add_and_get(db, manager):
    case = manager.create_case("Findings CRUD", "", "inv")
    repo = FindingsRepository(db)

    finding = repo.add(
        Finding(
            case_id=case.case_id,
            category=FindingCategory.RAM,
            severity=FindingSeverity.WARNING,
            title="Found 2 unsigned drivers loaded",
            summary="Two kernel modules without a valid signature were present.",
            details={"modules": ["evil.sys", "rootkit.sys"], "pids": [4, 88]},
            source_reference="CortexDF/RamAnalyzer 0.1",
        )
    )

    assert finding.finding_id is not None
    assert finding.created_at is not None and finding.created_at.endswith("Z")

    fetched = repo.get(finding.finding_id)
    assert fetched.title == "Found 2 unsigned drivers loaded"
    assert fetched.details == {"modules": ["evil.sys", "rootkit.sys"], "pids": [4, 88]}
    assert fetched.severity == FindingSeverity.WARNING
    assert fetched.evidence_id is None
    assert fetched.is_superseded is False


def test_findings_repository_list_filters(db, manager, make_file):
    case = manager.create_case("Findings list", "", "inv")
    ev = manager.import_evidence(case.case_id, make_file(2000, name="m.raw"), "RAM", ACQ)
    repo = FindingsRepository(db)

    a = repo.add(Finding(case_id=case.case_id, category=FindingCategory.IOC,
                         severity=FindingSeverity.INFO, title="IOC scan clean"))
    b = repo.add(Finding(case_id=case.case_id, evidence_id=ev.evidence_id,
                         category=FindingCategory.RAM, severity=FindingSeverity.CRITICAL,
                         title="Malicious process"))

    case_ids = [f.finding_id for f in repo.list_for_case(case.case_id)]
    # includes the two here plus the INTEGRITY finding from import verification
    assert a.finding_id in case_ids and b.finding_id in case_ids

    ev_findings = repo.list_for_evidence(ev.evidence_id)
    titles = {f.title for f in ev_findings}
    assert "Malicious process" in titles
    assert "Evidence verified: hash matches" in titles  # from POST_IMPORT
    assert "IOC scan clean" not in titles  # not tied to this evidence


def test_findings_supersede_is_the_only_mutation(db, manager):
    case = manager.create_case("Supersede", "", "inv")
    repo = FindingsRepository(db)

    old = repo.add(Finding(case_id=case.case_id, category=FindingCategory.RISK,
                           severity=FindingSeverity.WARNING, title="Risk score 42 (draft)"))
    new = repo.add(Finding(case_id=case.case_id, category=FindingCategory.RISK,
                           severity=FindingSeverity.CRITICAL, title="Risk score 87 (re-run)"))

    repo.supersede(old.finding_id, new.finding_id)

    assert repo.get(old.finding_id).superseded_by_id == new.finding_id
    assert repo.get(old.finding_id).is_superseded is True
    assert repo.get(new.finding_id).is_superseded is False

    active = repo.list_for_case(case.case_id, include_superseded=False)
    assert [f.finding_id for f in active] == [new.finding_id]

    # content is untouched by supersession
    assert repo.get(old.finding_id).title == "Risk score 42 (draft)"


# --------------------------------------------------------------------------
# Stage 2 retrofit: verification produces a Finding
# --------------------------------------------------------------------------
def test_verification_pass_produces_info_finding(manager, case, make_file):
    src = make_file(30_000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    result = manager.verify_evidence(ev.evidence_id, VerificationPhase.PRE_ANALYSIS)

    assert result.finding is not None
    f = result.finding
    assert f.category == FindingCategory.INTEGRITY
    assert f.severity == FindingSeverity.INFO
    assert f.title == "Evidence verified: hash matches"
    assert f.evidence_id == ev.evidence_id
    assert f.case_id == case.case_id
    assert f.details["expected_sha256"] == ev.sha256
    assert f.details["actual_sha256"] == ev.sha256
    assert f.source_reference == "CortexDF/IntegrityValidator"

    # persisted and retrievable via the facade
    assert manager.latest_integrity_finding(ev.evidence_id).finding_id == f.finding_id


def test_verification_failure_writes_both_finding_and_custody_event(manager, case, make_file):
    import os
    import stat
    from pathlib import Path

    src = make_file(30_000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    stored = Path(ev.stored_path)
    os.chmod(stored, stat.S_IWUSR | stat.S_IRUSR)
    stored.write_bytes(b"tampered" * 4000)

    result = manager.verify_evidence(ev.evidence_id, VerificationPhase.PRE_ANALYSIS)

    # -- the Finding --
    f = result.finding
    assert f.severity == FindingSeverity.CRITICAL
    assert f.category == FindingCategory.INTEGRITY
    assert "hash mismatch" in f.title.lower()
    assert "mem.raw" in f.title
    assert f.details["expected_sha256"] == ev.sha256
    assert f.details["actual_sha256"] == result.actual_sha256
    assert f.details["actual_sha256"] != ev.sha256
    assert f.evidence_id == ev.evidence_id

    # -- the custody event (separate audit trail) --
    custody = manager.last_verification(ev.evidence_id)
    assert custody.event_type == CustodyEventType.VERIFICATION_FAILED
    assert custody.evidence_id == ev.evidence_id

    # both reference the same evidence item
    assert f.evidence_id == custody.evidence_id == ev.evidence_id

    # custody chain still cryptographically intact
    assert manager.verify_custody_chain()[0] is True


def test_verification_failure_missing_file_is_critical_finding(manager, case, make_file):
    from app.core.fileops import safe_unlink
    from pathlib import Path

    src = make_file(10_000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)
    safe_unlink(Path(ev.stored_path))

    result = manager.verify_evidence(ev.evidence_id, VerificationPhase.PRE_EXPORT)
    assert result.finding.severity == FindingSeverity.CRITICAL
    assert "missing" in result.finding.title.lower()
    assert result.finding.details["actual_sha256"] == ""


def test_import_creates_one_integrity_finding(manager, case, make_file):
    """The automatic POST_IMPORT check leaves exactly one INTEGRITY finding."""
    src = make_file(5000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    integrity = [
        f for f in manager.evidence_findings(ev.evidence_id)
        if f.category == FindingCategory.INTEGRITY
    ]
    assert len(integrity) == 1
    assert integrity[0].severity == FindingSeverity.INFO
    assert integrity[0].details["phase"] == "post_import"
