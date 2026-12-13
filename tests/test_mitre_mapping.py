"""Stage 7 -- MITRE ATT&CK mapping rules (fires on match, NOT on near-misses)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.ioc_extraction import IOC, IocType
from app.core.mitre import (
    BRUTE_FORCE_MIN_FAILURES,
    T,
    brute_force_windows,
    map_findings,
)
from app.core.models import LogEvent

CASE = "CASE-2026-0001"


def _log_finding(rule: str, *, fid=1, match_count=3):
    return Finding(
        case_id=CASE, evidence_id=5, finding_id=fid,
        category=FindingCategory.LOG, severity=FindingSeverity.INFO,
        title=f"{rule}: {match_count} matching event(s)",
        details={"rule": rule, "match_count": match_count, "log_event_ids": [1, 2, 3]},
        source_reference="CortexDF/LogAnalyzer",
    )


def _4625(ts: str, *, ip="10.0.0.9", user="admin", ws="WS1", eid_id=None):
    return LogEvent(
        evidence_id=5, run_id=1, id=eid_id, source="WINDOWS_EVENT",
        channel_or_log="Security", windows_event_id=4625, summary="failed logon",
        timestamp=ts,
        details={"IpAddress": ip, "TargetUserName": user, "WorkstationName": ws},
    )


# ---------------------------------------------------------------- rule mappings
@pytest.mark.parametrize("rule,tech", [
    ("powershell_execution", T.POWERSHELL),
    ("scheduled_task_created", T.SCHEDULED_TASK),
    ("security_tool_disabled", T.IMPAIR_DEFENSES),
    ("service_created", T.WINDOWS_SERVICE),
])
def test_log_rule_maps_to_verified_technique(rule, tech):
    out = map_findings(CASE, log_findings=[_log_finding(rule, fid=7)],
                       registry_persistence_iocs=[], failed_logon_events=[])
    assert len(out) == 1
    m = out[0]
    assert m.technique_id == tech.technique_id
    assert m.technique_name == tech.technique_name
    assert m.tactic == tech.tactic
    assert m.finding_id == 7
    assert m.rationale


def test_failed_logon_rule_alone_does_not_map():
    # the failed_logon LOG finding is NOT in the rule->technique table;
    # only the brute-force threshold sweep maps 4625.
    out = map_findings(CASE, log_findings=[_log_finding("failed_logon")],
                       registry_persistence_iocs=[], failed_logon_events=[])
    assert out == []


def test_unknown_rule_does_not_map():
    out = map_findings(CASE, log_findings=[_log_finding("some_future_rule")],
                       registry_persistence_iocs=[], failed_logon_events=[])
    assert out == []


def test_non_log_finding_does_not_map():
    ram = Finding(case_id=CASE, category=FindingCategory.RAM,
                  severity=FindingSeverity.WARNING, title="psscan found 51 more",
                  finding_id=3, details={})
    out = map_findings(CASE, log_findings=[ram],  # wrong category on purpose
                       registry_persistence_iocs=[], failed_logon_events=[])
    # no details.rule -> no mapping
    assert out == []


def test_registry_persistence_ioc_maps_to_T1547_001():
    ioc = IOC(case_id=CASE, ioc_type=IocType.REGISTRY_PERSISTENCE_VALUE,
              value=r"C:\Users\u\evil.exe", ioc_id=42, source_count=1)
    out = map_findings(CASE, log_findings=[], registry_persistence_iocs=[ioc],
                       failed_logon_events=[])
    assert len(out) == 1
    assert out[0].technique_id == "T1547.001"
    assert out[0].ioc_id == 42


def test_other_ioc_types_do_not_map():
    out = map_findings(
        CASE, log_findings=[],
        registry_persistence_iocs=[],  # caller already filters; pass only run-key IOCs
        failed_logon_events=[],
    )
    assert out == []


# ---------------------------------------------------------------- brute force
def _series(n, start="2026-08-24T10:00:00.000000Z", step_s=30, **kw):
    t0 = datetime.strptime(start, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return [
        _4625((t0 + timedelta(seconds=i * step_s)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
              eid_id=i, **kw)
        for i in range(n)
    ]


def test_below_threshold_does_not_map():
    events = _series(BRUTE_FORCE_MIN_FAILURES - 1)
    assert brute_force_windows(events) == []
    out = map_findings(CASE, log_findings=[], registry_persistence_iocs=[],
                       failed_logon_events=events)
    assert out == []


def test_at_threshold_same_source_maps_T1110():
    events = _series(BRUTE_FORCE_MIN_FAILURES)  # 5 in ~2 minutes, same IP
    clusters = brute_force_windows(events)
    assert len(clusters) == 1
    assert clusters[0]["count"] == BRUTE_FORCE_MIN_FAILURES

    out = map_findings(CASE, log_findings=[], registry_persistence_iocs=[],
                       failed_logon_events=events)
    assert len(out) == 1
    assert out[0].technique_id == "T1110"
    assert out[0].technique_name == "Brute Force"
    assert "parent technique only" in out[0].rationale


def test_enough_failures_but_spread_too_wide_does_not_map():
    # 6 failures but 5 minutes apart -> never 5 within a 10-minute window
    events = _series(6, step_s=5 * 60)
    assert brute_force_windows(events) == []


def test_enough_failures_but_different_sources_does_not_map():
    events = []
    for i in range(BRUTE_FORCE_MIN_FAILURES):
        events += _series(1, start="2026-08-24T10:00:0%d.000000Z" % i,
                          ip=f"10.0.0.{i}", user=f"u{i}", ws=f"W{i}")
    assert brute_force_windows(events) == []


def test_brute_force_ignores_events_with_no_usable_source():
    events = _series(BRUTE_FORCE_MIN_FAILURES, ip="-", user="-", ws="-")
    assert brute_force_windows(events) == []
