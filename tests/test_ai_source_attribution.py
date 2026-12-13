"""The AI narration must say WHICH analysis produced each point.

Real narration described "process scanning discrepancy" and "registry
persistence" without attribution, which read as one disk story -- the
process-scan discrepancy is a RAM finding. The category is already on every
Finding and derivable for every risk component; this pins that it reaches the
model's payload and that the prompt demands it be used.
"""

from __future__ import annotations

import json

from app.core.ai_explanation import (
    AI_SYSTEM_PROMPT,
    SOURCE_LABELS,
    build_case_summary_input,
    render_prompt,
    source_label,
)
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.risk import RiskComponent, RiskResult


def _finding(category, title, severity=FindingSeverity.WARNING, fid=1):
    return Finding(case_id="CASE-2026-0001", finding_id=fid, category=category,
                   severity=severity, title=title, summary="", details={},
                   source_reference="test")


def _payload():
    findings = [
        _finding(FindingCategory.RAM,
                 "psscan found 3 process(es) that pslist did not", fid=1),
        _finding(FindingCategory.DISK,
                 "Disk analysis: found 4 Run-key persistence entries", fid=2),
        _finding(FindingCategory.LOG, "service_created: 2 matching event(s)", fid=3),
        _finding(FindingCategory.IOC, "IOC corroborated across sources: 203.0.113.9",
                 severity=FindingSeverity.INFO, fid=4),
    ]
    risk = RiskResult(
        case_id="CASE-2026-0001", total_score=42, band="ELEVATED",
        computed_at="2026-08-24T11:00:00.000000Z",
        components=[
            RiskComponent(component_key="ram_process_discrepancy", points=15,
                          reason="psscan/pslist discrepancy", finding_id=1,
                          source_table="RAM_Processes"),
            RiskComponent(component_key="registry_persistence", points=12,
                          reason="Run key written", finding_id=2),
            RiskComponent(component_key="log_service_created", points=15,
                          reason="7045 events", source_table="Log_Events"),
        ],
    )
    return build_case_summary_input("CASE-2026-0001", risk_result=risk,
                                    findings=findings, mitre_mappings=[])


def test_every_source_of_findings_is_named_with_its_counts():
    data = _payload()
    by_source = {e["source"]: e for e in data["findings_by_source"]}
    assert by_source["RAM"]["source_label"] == "RAM analysis"
    assert by_source["RAM"]["by_severity"] == {"WARNING": 1}
    assert by_source["DISK"]["source_label"] == "Disk analysis"
    assert by_source["LOG"]["source_label"] == "Log analysis"
    assert by_source["IOC"]["source_label"] == "Cross-source correlation"
    assert by_source["IOC"]["by_severity"] == {"INFO": 1}
    # a sentence the narration can restate without mis-pairing the counts
    assert by_source["RAM"]["summary"] ==         "RAM analysis produced 1 WARNING (1 finding(s) in total)"
    # worst severity first, so the model leads with what matters
    assert data["findings_by_source"][0]["source"] in {"RAM", "DISK", "LOG"}
    # the payload still carries no finding titles or row content
    import json as _json
    blob = _json.dumps(data)
    assert '"title"' not in blob and '"details"' not in blob


def test_the_payload_names_every_analysis_that_contributed():
    data = _payload()
    assert data["contributing_analyses"] == [
        "Cross-source correlation", "Disk analysis", "Log analysis", "RAM analysis"]
    assert data["findings_summary"]["by_source"] == {
        "Cross-source correlation": 1, "Disk analysis": 1,
        "Log analysis": 1, "RAM analysis": 1}


def test_correlation_categories_collapse_to_one_source():
    """IOC and TIMELINE findings are both cross-source correlation; the model
    must not be told about two separate analyses."""
    from app.core.findings import Finding as F
    findings = [
        _finding(FindingCategory.IOC, "IOC corroborated", fid=1),
        _finding(FindingCategory.TIMELINE, "Normalization: built 10 events", fid=2),
    ]
    data = build_case_summary_input("CASE-2026-0001", risk_result=None,
                                    findings=findings, mitre_mappings=[])
    labels = [e["source_label"] for e in data["findings_by_source"]]
    assert labels == ["Cross-source correlation"]
    assert data["findings_by_source"][0]["finding_count"] == 2
    assert data["contributing_analyses"] == ["Cross-source correlation"]


def test_a_component_that_belongs_to_no_single_analysis_says_so():
    from app.core.risk import RiskComponent as RC, RiskResult as RR
    risk = RR(case_id="CASE-2026-0001", total_score=3, band="LOW",
              computed_at="2026-08-24T11:00:00.000000Z",
              components=[RC(component_key="MITRE_TECHNIQUE", points=3,
                             reason="ATT&CK T1543.003", mapping_id=7),
                          RC(component_key="CASE_WIDE", points=1, reason="spans the case")])
    data = build_case_summary_input("CASE-2026-0001", risk_result=risk,
                                    findings=[], mitre_mappings=[])
    comps = {c["name"]: c for c in data["risk_score"]["components"]}
    assert comps["MITRE_TECHNIQUE"]["source_label"] == "MITRE ATT&CK mapping"
    assert comps["CASE_WIDE"]["source"] is None
    assert comps["CASE_WIDE"]["source_label"] == "the case as a whole (not one analysis)"


def test_risk_components_are_attributed_by_table_or_by_their_finding():
    comps = {c["name"]: c for c in _payload()["risk_score"]["components"]}
    # from its own source table ...
    assert comps["ram_process_discrepancy"]["source_label"] == "RAM analysis"
    assert comps["log_service_created"]["source_label"] == "Log analysis"
    # ... and from the category of the finding it was scored from
    assert comps["registry_persistence"]["source"] == "DISK"
    assert comps["registry_persistence"]["source_label"] == "Disk analysis"


def test_the_prompt_requires_explicit_attribution():
    assert "ATTRIBUTE EVERY POINT" in AI_SYSTEM_PROMPT
    for phrase in ("RAM analysis found", "Disk analysis found", "Log analysis found"):
        assert phrase in AI_SYSTEM_PROMPT
    assert "never imply one analyzer found something another did" in AI_SYSTEM_PROMPT
    # the existing grounding rules are untouched
    assert "Use ONLY the facts in the DATA block" in AI_SYSTEM_PROMPT
    assert "Never assert causation" in AI_SYSTEM_PROMPT


def test_the_rendered_prompt_shows_the_model_the_sources():
    prompt = render_prompt(_payload())
    assert "RAM analysis" in prompt and "Disk analysis" in prompt
    body = prompt[prompt.index("{"):]
    data = json.loads(body[:body.rindex("}") + 1])
    assert data["findings_by_source"][0]["source_label"] in SOURCE_LABELS.values()
    assert all("title" not in e for e in data["findings_by_source"])


def test_source_label_is_defined_for_every_finding_category():
    for category in FindingCategory.ALL:
        assert source_label(category) != category, category


def test_each_risk_component_carries_a_ready_attributed_sentence():
    """The model mis-credited a Log-analysis component to RAM analysis when it
    had to pair source_label with reason itself; the payload now states it."""
    comps = {c["name"]: c for c in _payload()["risk_score"]["components"]}
    assert comps["log_service_created"]["attributed"] == \
        "Log analysis found: 7045 events (+15 points)"
    assert comps["ram_process_discrepancy"]["attributed"].startswith("RAM analysis found:")
    assert comps["registry_persistence"]["attributed"].startswith("Disk analysis found:")
    # the separate fields are still there; the sentence adds no new facts
    for c in comps.values():
        assert c["reason"] in c["attributed"] and c["source_label"] in c["attributed"]
