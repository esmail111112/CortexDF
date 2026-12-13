"""Stage 7 -- Risk Scoring: aggregation, traceability, determinism, sanity-bound."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.core.correlator import TOOL_TAG as CORRELATOR_TAG
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.ioc_extraction import IOC, IocType
from app.core.risk import WEIGHTS, band_for, score_case
from app.core.risk_engine import DISCLAIMER, TOOL_TAG as RISK_TAG

CASE = "CASE-2026-0001"
GARBAGE_TS = "2937-08-06T04:54:06.000000Z"   # the real RAM_Dlls.load_time bug from Stage 6


def _f(cat, sev, title, *, fid, **details):
    return Finding(case_id=CASE, category=cat, severity=sev, title=title,
                   finding_id=fid, details=details, source_reference="x")


def _ioc(t, v, *, iid, first_seen=None, last_seen=None, sc=1):
    return IOC(case_id=CASE, ioc_type=t, value=v, ioc_id=iid,
              first_seen=first_seen, last_seen=last_seen, source_count=sc)


# ---------------------------------------------------------------- pure scorer
def test_band_thresholds():
    assert band_for(0) == "LOW"
    assert band_for(14) == "LOW"
    assert band_for(15) == "MODERATE"
    assert band_for(39) == "MODERATE"
    assert band_for(40) == "ELEVATED"
    assert band_for(75) == "HIGH"
    assert band_for(200) == "HIGH"


def test_aggregation_and_traceability():
    findings = [
        _f(FindingCategory.LOG, FindingSeverity.WARNING,
           "security_tool_disabled: 2 matching event(s)", fid=1,
           rule="security_tool_disabled", match_count=2),
        _f(FindingCategory.LOG, FindingSeverity.INFO,
           "service_created: 79 matching event(s)", fid=2,
           rule="service_created", match_count=79),
        _f(FindingCategory.RAM, FindingSeverity.WARNING,
           "psscan found 51 more process(es) than pslist", fid=3),
    ]
    iocs = [_ioc(IocType.REGISTRY_PERSISTENCE_VALUE, r"C:\a.exe", iid=10),
            _ioc(IocType.REGISTRY_PERSISTENCE_VALUE, r"C:\b.exe", iid=11)]
    res = score_case(CASE, findings=findings, iocs=iocs, mappings=[])

    keys = {c.component_key for c in res.components}
    assert keys == {"SECURITY_TOOL_DISABLED", "SERVICE_CREATION",
                    "PROCESS_HIDING_DISCREPANCY", "REGISTRY_PERSISTENCE"}
    by_key = {c.component_key: c for c in res.components if c.component_key != "REGISTRY_PERSISTENCE"}
    assert by_key["SECURITY_TOOL_DISABLED"].points == WEIGHTS["SECURITY_TOOL_DISABLED"]
    assert by_key["SECURITY_TOOL_DISABLED"].finding_id == 1
    assert by_key["PROCESS_HIDING_DISCREPANCY"].finding_id == 3
    reg = [c for c in res.components if c.component_key == "REGISTRY_PERSISTENCE"]
    assert {c.ioc_id for c in reg} == {10, 11}

    expected = (WEIGHTS["SECURITY_TOOL_DISABLED"] + WEIGHTS["SERVICE_CREATION"]
                + WEIGHTS["PROCESS_HIDING_DISCREPANCY"] + 2 * WEIGHTS["REGISTRY_PERSISTENCE"])
    assert res.total_score == expected


def test_deterministic_same_inputs_same_score():
    findings = [_f(FindingCategory.LOG, FindingSeverity.INFO,
                   "powershell_execution: 1 matching event(s)", fid=1,
                   rule="powershell_execution", match_count=1)]
    a = score_case(CASE, findings=findings, iocs=[], mappings=[])
    b = score_case(CASE, findings=findings, iocs=[], mappings=[])
    assert a.total_score == b.total_score
    assert [(c.component_key, c.points) for c in a.components] == \
           [(c.component_key, c.points) for c in b.components]


def test_caps_are_enforced():
    iocs = [_ioc(IocType.REGISTRY_PERSISTENCE_VALUE, f"C:\\p{i}.exe", iid=i)
            for i in range(20)]
    res = score_case(CASE, findings=[], iocs=iocs, mappings=[])
    reg_total = sum(c.points for c in res.components
                    if c.component_key == "REGISTRY_PERSISTENCE")
    assert reg_total == 30  # _CAPS["REGISTRY_PERSISTENCE"]


def test_cross_source_correlation_finding_contributes():
    corr = _f(FindingCategory.IOC, FindingSeverity.WARNING,
              "IOC corroborated across sources: 1.2.3.4", fid=9,
              source_tables=["RAM_Network_Connections", "Log_Events"])
    res = score_case(CASE, findings=[corr], iocs=[], mappings=[],
                     correlation_finding_ids={9})
    comp = [c for c in res.components if c.component_key == "CROSS_SOURCE_IOC"]
    assert len(comp) == 1 and comp[0].finding_id == 9
    assert comp[0].points == WEIGHTS["CROSS_SOURCE_IOC"]


# ---------------------------------------------------------------- sanity-bound
def test_far_future_timestamp_is_excluded_from_activity_window():
    iocs = [
        _ioc(IocType.DLL_NAME, "ntdll.dll", iid=1, last_seen=GARBAGE_TS),
        _ioc(IocType.FILE_PATH, r"C:\x.dll", iid=2,
             first_seen="2026-08-24T09:00:00.000000Z",
             last_seen="2026-08-24T10:00:00.000000Z"),
    ]
    res = score_case(CASE, findings=[], iocs=iocs, mappings=[])
    assert res.dropped_timestamps == 1
    assert res.activity_window == ("2026-08-24T09:00:00.000000Z",
                                   "2026-08-24T10:00:00.000000Z")
    # the 2937 value never becomes "newest"
    assert res.activity_window[1] < "2100"


def test_only_garbage_timestamps_gives_empty_window_and_no_recency_bonus():
    from app.core.mitre import MitreMapping
    ioc = _ioc(IocType.REGISTRY_PERSISTENCE_VALUE, r"C:\evil.exe", iid=5,
               last_seen=GARBAGE_TS)
    mapping = MitreMapping(case_id=CASE, technique_id="T1547.001",
                           technique_name="Registry Run Keys / Startup Folder",
                           tactic="Persistence, Privilege Escalation",
                           rationale="run key", ioc_id=5, mapping_id=1)
    res = score_case(CASE, findings=[], iocs=[ioc], mappings=[mapping])
    assert res.activity_window == (None, None)
    assert res.dropped_timestamps == 1
    assert not any(c.component_key == "RECENT_PERSISTENCE_ACTIVITY"
                   for c in res.components)
    # score still computed from the non-recency components
    assert any(c.component_key == "REGISTRY_PERSISTENCE" for c in res.components)


def test_plausible_recent_persistence_earns_the_recency_bonus():
    from app.core.mitre import MitreMapping
    now = datetime(2026, 8, 25, tzinfo=timezone.utc)
    recent = (now - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    ioc = _ioc(IocType.REGISTRY_PERSISTENCE_VALUE, r"C:\evil.exe", iid=5,
               last_seen=recent)
    mapping = MitreMapping(case_id=CASE, technique_id="T1547.001",
                           technique_name="Registry Run Keys / Startup Folder",
                           tactic="Persistence", rationale="run key",
                           ioc_id=5, mapping_id=1)
    res = score_case(CASE, findings=[], iocs=[ioc], mappings=[mapping], now=now)
    assert any(c.component_key == "RECENT_PERSISTENCE_ACTIVITY" for c in res.components)


# ---------------------------------------------------------------- engine e2e
@pytest.fixture()
def risk_case(manager):
    case = manager.create_case("Risk", "", "inv")
    cid = case.case_id
    add = manager._findings.add
    add(Finding(case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
                title="service_created: 3 matching event(s)",
                details={"rule": "service_created", "match_count": 3, "log_event_ids": []},
                source_reference="CortexDF/LogAnalyzer"))
    add(Finding(case_id=cid, category=FindingCategory.RAM, severity=FindingSeverity.WARNING,
                title="psscan found 12 more process(es) than pslist",
                details={"pslist_count": 300, "psscan_count": 312},
                source_reference="CortexDF/RamAnalyzer"))
    add(Finding(case_id=cid, category=FindingCategory.IOC, severity=FindingSeverity.WARNING,
                title="IOC corroborated across sources: 203.0.113.5",
                details={"source_tables": ["RAM_Network_Connections", "Log_Events"]},
                source_reference=CORRELATOR_TAG))
    manager._iocs.add(IOC(case_id=cid, ioc_type=IocType.REGISTRY_PERSISTENCE_VALUE,
                          value=r"C:\Users\u\evil.exe", source_count=1,
                          built_at="2026-09-02T00:00:00.000000Z",
                          last_seen="2026-08-24T10:00:00.000000Z"))
    return manager, cid


def test_engine_computes_persists_and_traces(risk_case):
    m, cid = risk_case
    assert m.has_risk_score(cid) is False

    summ = m.compute_risk(cid)
    assert summ.total_score > 0
    assert summ.band == m.risk_score(cid).band

    comps = m.risk_components(cid)
    keys = {c.component_key for c in comps}
    assert {"SERVICE_CREATION", "PROCESS_HIDING_DISCREPANCY", "CROSS_SOURCE_IOC",
            "REGISTRY_PERSISTENCE"}.issubset(keys)
    # every component has a link + a human reason
    assert all(c.reason for c in comps)
    assert all((c.finding_id or c.ioc_id or c.mapping_id) for c in comps)

    # MITRE: registry persistence IOC -> T1547.001
    techs = {mp.technique_id for mp in m.mitre_mappings(cid)}
    assert "T1543.003" in techs  # service creation
    assert "T1547.001" in techs  # run key
    assert any(c.component_key == "MITRE_TECHNIQUE" for c in comps)

    # custody + summary findings + disclaimer
    types = [e.event_type for e in m.custody_events(cid)]
    assert "RISK_SCORING_STARTED" in types and "RISK_SCORING_COMPLETED" in types
    rf = m.risk_findings(cid)
    assert any(f.category == FindingCategory.RISK for f in rf)
    assert any(f.category == FindingCategory.MITRE for f in rf)
    assert DISCLAIMER in next(f.summary for f in rf if f.category == FindingCategory.RISK)


def test_recompute_supersedes_not_duplicates(risk_case):
    m, cid = risk_case
    m.compute_risk(cid)
    m.compute_risk(cid)

    # exactly one active Risk_Scores row, prior findings superseded
    assert len([f for f in m.risk_findings(cid, include_superseded=False)]) == 2
    superseded = [f for f in m.risk_findings(cid, include_superseded=True) if f.is_superseded]
    assert superseded
    # MITRE table rebuilt, not doubled
    from collections import Counter
    c = Counter(mp.technique_id for mp in m.mitre_mappings(cid))
    assert all(v == 1 for v in c.values())


def test_recompute_is_deterministic(risk_case):
    m, cid = risk_case
    s1 = m.compute_risk(cid).total_score
    s2 = m.compute_risk(cid).total_score
    assert s1 == s2
