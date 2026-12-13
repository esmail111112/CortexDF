"""AI Case Explanation module -- grounding, endpoint safety, persistence,
human-review tracking, and graceful degradation.

The core suite never needs a real Ollama: a stub client stands in. One
``@pytest.mark.integration`` test exercises a real local Ollama when present
and is skipped by default, like the other real-environment tests.
"""

from __future__ import annotations

import json
import os

import pytest

from app.core import ai_explanation as aix
from app.core.ai_explanation import (
    AI_SYSTEM_PROMPT,
    SCOPE_ATTACK_CHAIN,
    SCOPE_CASE_SUMMARY,
    AiExplanationService,
    build_attack_chain_input,
    build_case_summary_input,
    input_data_hash,
    pick_model,
    render_prompt,
)
from app.core.attack_chain import AttackChain, ChainNode, ChainNote
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.mitre import MitreMapping
from app.core.ollama_client import (
    NonLocalEndpointError,
    OllamaClient,
    endpoint_is_local,
)
from app.core.risk import RiskComponent, RiskResult
from app.db.repositories.ai_insights_repository import AiInsightsRepository


# --------------------------------------------------------------------------- #
# stub Ollama
# --------------------------------------------------------------------------- #
class _StubResult:
    def __init__(self, text):
        self.text = text
        self.model = "stub"
        self.created_at = None
        self.eval_count = 42
        self.eval_duration_ns = 1_000_000_000
        self.prompt_eval_count = 100
        self.total_duration_ns = 2_000_000_000
        self.done_reason = "stop"
        self.tokens_per_second = 42.0


class StubOllama:
    """Records exactly what it was asked to generate."""

    def __init__(self, *, text="A short, grounded narrative.", models=("llama3.2:3b",),
                 available=True, endpoint="http://localhost:11434"):
        self.endpoint = endpoint
        self._text = text
        self._models = list(models)
        self._available = available
        self.calls = []

    def is_available(self):
        return self._available

    def model_names(self):
        return list(self._models) if self._available else []

    def version(self):
        return "0.0.0-stub" if self._available else None

    def generate(self, *, model, prompt, system=None, options=None, on_token=None,
                 cancel=None):
        self.calls.append({"model": model, "prompt": prompt, "system": system,
                           "options": options})
        if on_token:
            for word in self._text.split():
                on_token(word + " ")
        return _StubResult(self._text)


# --------------------------------------------------------------------------- #
# fixtures: realistic already-computed structures
# --------------------------------------------------------------------------- #
@pytest.fixture()
def risk_result():
    r = RiskResult(case_id="CASE-2026-0001", total_score=16, band="MODERATE",
                   computed_at="2026-09-06T00:00:00.000000Z")
    r.components = [
        RiskComponent(component_key="PROCESS_HIDING_DISCREPANCY", points=8,
                      reason="psscan lists more processes than pslist", mapping_id=None),
        RiskComponent(component_key="SERVICE_CREATION", points=5,
                      reason="a Windows service was created (EID 7045)", finding_id=30),
        RiskComponent(component_key="MITRE_TECHNIQUE", points=3,
                      reason="1 ATT&CK technique mapped", mapping_id=1),
    ]
    return r


@pytest.fixture()
def findings_list():
    def f(cat, sev):
        return Finding(case_id="CASE-2026-0001", category=cat, severity=sev,
                       title="t", source_reference="x")
    return [
        f(FindingCategory.LOG, FindingSeverity.WARNING),
        f(FindingCategory.LOG, FindingSeverity.INFO),
        f(FindingCategory.RAM, FindingSeverity.INFO),
        f(FindingCategory.INTEGRITY, FindingSeverity.CRITICAL),
    ]


@pytest.fixture()
def mitre_list():
    return [MitreMapping(
        case_id="CASE-2026-0001", technique_id="T1543.003",
        technique_name="Create or Modify System Process: Windows Service",
        tactic="Persistence, Privilege Escalation",
        rationale="A service-creation log rule matched (4 events, finding #30).",
        finding_id=30, mapping_id=1)]


class _FakeCorrob:
    """Stands in for corroboration.CorroboratingMatch."""
    def __init__(self):
        self.source_table = "RAM_Processes"
        self.source_row_id = 991
        self.timestamp = "2026-08-24T10:00:05.000000Z"
        self.matched_field = "process_name"
        self.matched_value = "sinister-service.exe"
        self.search_key = "sinister-service.exe"
        self.from_trigger = ("Log_Events", 12)


@pytest.fixture()
def attack_chain_obj():
    node = ChainNode(
        mapping_id=1, technique_id="T1543.003",
        technique_name="Create or Modify System Process: Windows Service",
        tactics=["Persistence", "Privilege Escalation"],
        rationale="A service-creation log rule matched (4 events, finding #30).",
        trigger="finding #30", timestamp="2026-08-24T10:00:00.000000Z",
        categories=["LOG"],
        contributing_rows=[
            ("Log_Events", 12, "2026-08-24T10:00:00.000000Z"),
            ("Log_Events", 13, "2026-08-24T10:01:00.000000Z"),
        ],
        corroborating_evidence=[_FakeCorrob()],
    )
    return AttackChain(
        case_id="CASE-2026-0001", nodes=[node], undated_nodes=[],
        notes=[ChainNote(component_key="PROCESS_HIDING_DISCREPANCY", points=8,
                         reason="psscan lists more processes than pslist")],
    )


# ============================================================ 1. grounding
def test_system_prompt_carries_the_hard_grounding_rules():
    sp = AI_SYSTEM_PROMPT.lower()
    assert "only the facts" in sp
    assert "never assert causation" in sp
    assert "led to" in sp and "caused" in sp                 # the banned words
    assert "attribution" in sp and "intent" in sp
    assert "thin" in sp and "speculation" in sp              # thin-input rule


def test_case_summary_input_has_only_computed_data(risk_result, findings_list, mitre_list):
    payload = build_case_summary_input(
        "CASE-2026-0001", risk_result=risk_result,
        findings=findings_list, mitre_mappings=mitre_list)

    assert set(payload) == {"scope", "case_id", "risk_score", "findings_summary",
                            "mitre", "contributing_analyses", "findings_by_source"}
    assert payload["findings_summary"]["by_severity"] == {
        "CRITICAL": 1, "INFO": 2, "WARNING": 1}
    assert payload["findings_summary"]["by_category"] == {
        "INTEGRITY": 1, "LOG": 2, "RAM": 1}
    # component reasons travel (the brief asks for the full breakdown with reasons)
    keys = {c["name"] for c in payload["risk_score"]["components"]}
    assert "PROCESS_HIDING_DISCREPANCY" in keys
    # no finding titles / row content
    blob = json.dumps(payload)
    assert '"title"' not in blob and '"details"' not in blob


def test_attack_chain_input_excludes_raw_rows_but_keeps_artifact_matches(attack_chain_obj):
    payload = build_attack_chain_input(attack_chain_obj)
    step = payload["steps"][0]

    # structural: no per-row dicts, only counts + table names
    assert step["triggering_source_row_count"] == 2
    assert "contributing_rows" not in json.dumps(payload)
    assert "search_key" not in json.dumps(payload)
    assert "from_trigger" not in json.dumps(payload)
    # the corroboration search result IS summarised at artifact level
    nm = step["nearby_time_proximate_matches"]
    assert nm and nm[0]["artifact_value"] == "sinister-service.exe"
    assert nm[0]["source_table"] == "RAM_Processes"
    # disclaimer travels so the model is reminded in-band
    assert "chronological sequence" in payload["disclaimer"].lower()


def test_render_prompt_is_exactly_instruction_plus_verbatim_payload(attack_chain_obj):
    payload = build_attack_chain_input(attack_chain_obj)
    prompt = render_prompt(payload)
    pretty = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, default=str)
    assert prompt.endswith(f"DATA:\n```json\n{pretty}\n```\n")
    # nothing outside the DATA block except the fixed intro
    assert prompt.count("```json") == 1


def test_service_sends_only_the_payload_and_the_system_prompt(attack_chain_obj):
    payload = build_attack_chain_input(attack_chain_obj)
    stub = StubOllama(text="Step one, a service was created. Then, five seconds "
                           "later, a matching process name appeared in RAM.")
    svc = AiExplanationService(stub, "llama3.2:3b")
    result = svc.generate(payload)

    assert len(stub.calls) == 1
    call = stub.calls[0]
    assert call["system"] == AI_SYSTEM_PROMPT
    assert call["prompt"] == render_prompt(payload)
    assert result.input_data_hash == input_data_hash(payload)
    assert result.model_name == "llama3.2" and result.model_version == "llama3.2:3b"
    assert result.text.startswith("Step one")


def test_input_data_hash_is_stable_and_content_sensitive(attack_chain_obj):
    p1 = build_attack_chain_input(attack_chain_obj)
    p2 = build_attack_chain_input(attack_chain_obj)
    assert input_data_hash(p1) == input_data_hash(p2)
    p2["steps"][0]["technique_id"] = "T9999"
    assert input_data_hash(p1) != input_data_hash(p2)


def test_progress_is_reported_during_generation(attack_chain_obj):
    seen = []
    stub = StubOllama(text="one two three four five")
    AiExplanationService(stub, "llama3.2:3b").generate(
        build_attack_chain_input(attack_chain_obj),
        on_progress=lambda d, t, m: seen.append((d, t, m)))
    assert seen and seen[-1][0] == 100
    assert any("token" in m for _d, _t, m in seen)


# ============================================================ 2. endpoint safety
@pytest.mark.parametrize("url", [
    "http://localhost:11434", "http://127.0.0.1:11434", "http://[::1]:11434",
    "http://localhost", "https://127.0.0.1:8443",
])
def test_local_endpoints_are_accepted(url):
    assert endpoint_is_local(url)
    OllamaClient(url)   # must not raise


@pytest.mark.parametrize("url", [
    "http://10.0.0.5:11434", "http://ollama.example.com:11434",
    "http://192.168.1.20:11434", "https://api.some-cloud.ai",
    "http://169.254.1.1:11434",
])
def test_non_local_endpoint_is_refused_by_default(url, monkeypatch):
    monkeypatch.delenv("CORTEXDF_ALLOW_REMOTE_OLLAMA", raising=False)
    assert not endpoint_is_local(url)
    with pytest.raises(NonLocalEndpointError):
        OllamaClient(url)


def test_non_local_endpoint_allowed_only_with_the_explicit_override(monkeypatch):
    url = "http://10.0.0.5:11434"
    monkeypatch.setenv("CORTEXDF_ALLOW_REMOTE_OLLAMA", "1")
    OllamaClient(url)                       # env override
    monkeypatch.delenv("CORTEXDF_ALLOW_REMOTE_OLLAMA")
    OllamaClient(url, allow_remote=True)    # explicit arg
    with pytest.raises(NonLocalEndpointError):
        OllamaClient(url, allow_remote=False)


def test_manager_ai_client_is_none_when_endpoint_is_non_local(manager, monkeypatch):
    monkeypatch.setenv("CORTEXDF_OLLAMA_ENDPOINT", "http://10.1.2.3:11434")
    monkeypatch.delenv("CORTEXDF_ALLOW_REMOTE_OLLAMA", raising=False)
    env = manager.ai_explanation_environment()
    assert env["available"] is False
    assert "non-local" in env["reason"].lower() or "loopback" in env["reason"].lower()


# ============================================================ 3. persistence
@pytest.fixture()
def repo_case(manager):
    cid = manager.create_case("ai-repo", "", "inv").case_id
    return AiInsightsRepository(manager.db), cid


def test_ai_insight_row_written_with_every_required_field(repo_case):
    repo, cid = repo_case
    ins = repo.add(
        case_id=cid, scope=SCOPE_CASE_SUMMARY,
        model_name="llama3.2", model_version="llama3.2:3b",
        input_data_hash="a" * 64, generated_text="A grounded summary.")
    got = repo.get(ins.insight_id)
    assert got.case_id == cid
    assert got.scope == "CASE_SUMMARY"
    assert got.model_name == "llama3.2" and got.model_version == "llama3.2:3b"
    assert got.input_data_hash == "a" * 64
    assert got.generated_text == "A grounded summary."
    assert got.generated_at            # ISO string set
    assert got.human_reviewed is False
    assert got.human_reviewed_at is None and got.human_reviewer_note is None


def test_regeneration_appends_a_new_row_never_overwrites(repo_case):
    repo, cid = repo_case
    a = repo.add(case_id=cid, scope=SCOPE_ATTACK_CHAIN,
                 model_name="m", model_version="m:1", input_data_hash="1" * 64,
                 generated_text="first narrative")
    b = repo.add(case_id=cid, scope=SCOPE_ATTACK_CHAIN,
                 model_name="m", model_version="m:1", input_data_hash="2" * 64,
                 generated_text="second narrative")
    assert a.insight_id != b.insight_id
    rows = repo.list_for_case(cid, scope=SCOPE_ATTACK_CHAIN)
    assert [r.generated_text for r in rows] == ["second narrative", "first narrative"]
    assert repo.get(a.insight_id).generated_text == "first narrative"   # untouched
    assert repo.latest_for_scope(cid, SCOPE_ATTACK_CHAIN).insight_id == b.insight_id


def test_mark_reviewed_updates_only_the_review_fields(repo_case):
    repo, cid = repo_case
    ins = repo.add(case_id=cid, scope=SCOPE_CASE_SUMMARY,
                   model_name="m", model_version="m:1", input_data_hash="0" * 64,
                   generated_text="text stays put")
    updated = repo.mark_reviewed(ins.insight_id, note="checked against the chain")
    assert updated.human_reviewed is True
    assert updated.human_reviewed_at
    assert updated.human_reviewer_note == "checked against the chain"
    assert updated.generated_text == "text stays put"   # unchanged
    assert updated.input_data_hash == "0" * 64


# ============================================================ 4. manager end-to-end
@pytest.fixture()
def chain_case(manager, seed_source_rows):
    case = manager.create_case("ai-e2e", "", "inv")
    cid = case.case_id
    eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7045, summary=f"Service Control Manager {i}",
             timestamp=f"2026-01-0{i+1}T09:00:00.000000Z")
        for i in range(4)])
    rows = [r["id"] for r in manager.db.query_all(
        "SELECT id FROM Log_Events WHERE evidence_id = ?", (eid,))]
    f = manager._findings.add(Finding(
        case_id=cid, evidence_id=eid, category=FindingCategory.LOG,
        severity=FindingSeverity.INFO, title="Service creation: 4 matching event(s)",
        details={"rule": "service_created", "match_count": 4},
        source_reference="CortexDF/LogAnalyzer"))
    manager._finding_sources.add_many(f.finding_id, "Log_Events", rows)
    manager.compute_risk(cid)
    return manager, cid


def _patch_local_ollama(monkeypatch, stub):
    import app.core.ollama_client as oc
    monkeypatch.setattr(oc, "OllamaClient", lambda *a, **k: stub)


def test_generate_ai_explanation_writes_a_row_from_real_computed_data(
        chain_case, monkeypatch):
    m, cid = chain_case
    stub = StubOllama(text="One service-creation step is recorded, in January. "
                           "It is single-source, from the event log.")
    _patch_local_ollama(monkeypatch, stub)

    insight = m.generate_ai_explanation(cid, SCOPE_ATTACK_CHAIN)
    assert insight.scope == "ATTACK_CHAIN"
    assert insight.model_version == "llama3.2:3b"
    assert insight.generated_text.startswith("One service-creation step")
    assert len(insight.input_data_hash) == 64

    # the prompt the model actually saw was the assembled payload -- and it
    # contained NO raw log-row content (only table names + counts)
    sent = stub.calls[0]["prompt"]
    assert "Service Control Manager 0" not in sent
    assert "T1543.003" in sent

    # a second generation is a new row, not an overwrite
    again = m.generate_ai_explanation(cid, SCOPE_ATTACK_CHAIN)
    assert again.insight_id != insight.insight_id
    assert len(m.list_ai_insights(cid, scope=SCOPE_ATTACK_CHAIN)) == 2

    updated = m.mark_ai_insight_reviewed(insight.insight_id, note="ok")
    assert updated.human_reviewed and updated.human_reviewer_note == "ok"


def test_case_summary_scope_end_to_end(chain_case, monkeypatch):
    m, cid = chain_case
    stub = StubOllama(text="Moderate risk, driven by a service creation and a "
                           "process-count discrepancy.")
    _patch_local_ollama(monkeypatch, stub)
    insight = m.generate_ai_explanation(cid, SCOPE_CASE_SUMMARY)
    assert insight.scope == "CASE_SUMMARY"
    payload_in_prompt = stub.calls[0]["prompt"]
    assert "MODERATE" in payload_in_prompt or "risk_score" in payload_in_prompt


def test_thin_input_still_generates_without_error(manager, monkeypatch):
    case = manager.create_case("thin", "", "inv")
    cid = case.case_id
    manager._findings.add(Finding(case_id=cid, category=FindingCategory.RAM,
                                  severity=FindingSeverity.INFO, title="x",
                                  source_reference="y"))
    stub = StubOllama(text="This case is quiet: one informational finding and no "
                           "risk score yet.")
    _patch_local_ollama(monkeypatch, stub)
    insight = manager.generate_ai_explanation(cid, SCOPE_CASE_SUMMARY)
    assert insight.generated_text


# ============================================================ 5. graceful degradation
def test_environment_report_when_ollama_is_not_installed(manager, monkeypatch):
    stub = StubOllama(available=False)
    _patch_local_ollama(monkeypatch, stub)
    env = manager.ai_explanation_environment()
    assert env["available"] is False
    assert "not detected" in env["reason"].lower()
    assert env["models"] == [] and env["model"] is None


def test_environment_report_when_ollama_runs_but_no_model_pulled(manager, monkeypatch):
    stub = StubOllama(available=True, models=())
    _patch_local_ollama(monkeypatch, stub)
    env = manager.ai_explanation_environment()
    assert env["available"] is False
    assert "no model" in env["reason"].lower()


def test_generate_raises_cleanly_when_ollama_unavailable(chain_case, monkeypatch):
    m, cid = chain_case
    _patch_local_ollama(monkeypatch, StubOllama(available=False))
    from app.core.case_manager import CaseManagerError
    with pytest.raises(CaseManagerError, match="not reachable"):
        m.generate_ai_explanation(cid, SCOPE_ATTACK_CHAIN)


def test_pick_model_prefers_small_then_falls_back():
    assert pick_model(["llama3.2:3b", "mistral:7b"]) == "llama3.2:3b"
    assert pick_model(["mistral:7b", "gemma2:2b"]) == "gemma2:2b"      # small first
    assert pick_model(["some-exotic-model:latest"]) == "some-exotic-model:latest"
    assert pick_model([]) is None
    assert pick_model(["a", "b"], configured="b") == "b"


# ============================================================ 6. real Ollama (opt-in)
@pytest.mark.integration
def test_real_ollama_end_to_end(chain_case):
    """Runs only with -m integration AND a real local Ollama with a model."""
    m, cid = chain_case
    client = OllamaClient()
    if not client.is_available() or not client.model_names():
        pytest.skip("no local Ollama with a pulled model")

    insight = m.generate_ai_explanation(cid, SCOPE_ATTACK_CHAIN)
    assert insight.generated_text and len(insight.generated_text) > 40
    lowered = insight.generated_text.lower()
    # the model must not have invented a causal chain or an attribution
    for banned in ("in order to", "the attacker wanted", "so that the attacker"):
        assert banned not in lowered
    assert insight.input_data_hash and not insight.human_reviewed
