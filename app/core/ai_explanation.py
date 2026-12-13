"""AI Case Explanation -- narrate *already-computed* structured case data into
readable prose with a local Ollama model.

What this is:
  * a narration layer over the Attack Chain, the Risk Score, and the MITRE
    mappings -- data that already exists and is already shown deterministically.

What this is NOT:
  * it does not read raw RAM / Disk / Log rows or the database
  * it does not make new determinations, attributions, or intent claims
  * its output is not a Finding and not evidence -- the UI labels it plainly
    and tracks whether a human has reviewed it.

Everything the model sees is assembled here, in :func:`build_case_summary_input`
/ :func:`build_attack_chain_input`, from typed objects. The exact structured
payload is embedded verbatim in the prompt and its SHA-256 is stored on the
``AI_Insights`` row, so any narrative can be checked against precisely the data
it was given.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from typing import Callable, List, Optional

from app.core.attack_chain import CHAIN_DISCLAIMER
from app.core.hashing import sha256_bytes
from app.core.risk_engine import DISCLAIMER as RISK_DISCLAIMER
from app.core.utils import utcnow_iso

# The published band thresholds (app/core/risk.py::_BANDS), as a plain string so
# the model can state the band in context without us importing a private tuple.
BANDS_HUMAN = "LOW 0-14 · MODERATE 15-39 · ELEVATED 40-74 · HIGH 75+"

__all__ = [
    "SCOPE_CASE_SUMMARY",
    "SCOPE_ATTACK_CHAIN",
    "ALL_SCOPES",
    "AI_EXPLANATION_DISCLAIMER",
    "AI_SYSTEM_PROMPT",
    "DEFAULT_MODEL",
    "MODEL_ENV",
    "PREFERRED_MODELS",
    "pick_model",
    "build_case_summary_input",
    "build_attack_chain_input",
    "render_prompt",
    "fit_payload",
    "MAX_PROMPT_CHARS",
    "NUM_CTX",
    "NUM_PREDICT",
    "input_data_hash",
    "AiGenerationResult",
    "AiExplanationService",
]

MODEL_ENV = "CORTEXDF_OLLAMA_MODEL"

# The narration task is light: restate structured data, no reasoning. On a
# RAM-constrained, likely GPU-less forensic workstation a 3B-class instruct
# model is the practical default -- fast enough to be usable, small enough to
# co-exist with the app. Larger models work but wait times climb. See the
# README "AI Case Explanation" section for the measured/expected trade-off.
DEFAULT_MODEL = "llama3.2:3b"

# When the configured model is not pulled, fall back to the first of these that
# is (small instruct models first), else the first model the server reports.
PREFERRED_MODELS = (
    "llama3.2:3b", "llama3.2", "llama3.2:1b",
    "qwen2.5:3b", "qwen2.5:1.5b",
    "phi3.5", "phi3:mini", "gemma2:2b", "gemma2",
    "mistral:7b", "llama3.1:8b", "llama3:8b",
)


def pick_model(available: list, *, configured: Optional[str] = None) -> Optional[str]:
    """Choose a model tag from what Ollama has pulled.

    Order: an explicitly configured tag (arg or ``$CORTEXDF_OLLAMA_MODEL``) if
    present -> :data:`DEFAULT_MODEL` if present -> the first of
    :data:`PREFERRED_MODELS` that is present -> the first available model.
    Returns ``None`` only when nothing is available.
    """
    import os

    avail = [a for a in available if a]
    if not avail:
        return None
    avail_set = set(avail)

    want = configured or os.environ.get(MODEL_ENV) or ""
    want = want.strip()
    for candidate in (want, DEFAULT_MODEL):
        if candidate and candidate in avail_set:
            return candidate
        # tolerate "llama3.2" matching "llama3.2:3b"
        if candidate:
            for a in avail:
                if a == candidate or a.split(":", 1)[0] == candidate.split(":", 1)[0]:
                    if candidate == want:   # only auto-widen for an explicit request
                        return a
    for pref in PREFERRED_MODELS:
        if pref in avail_set:
            return pref
        for a in avail:
            if a.split(":", 1)[0] == pref.split(":", 1)[0]:
                return a
    return avail[0]

SCOPE_CASE_SUMMARY = "CASE_SUMMARY"
SCOPE_ATTACK_CHAIN = "ATTACK_CHAIN"
ALL_SCOPES = (SCOPE_CASE_SUMMARY, SCOPE_ATTACK_CHAIN)

# Shown in the UI directly beneath every generated narrative, always visible.
AI_EXPLANATION_DISCLAIMER = (
    "This is an AI-generated summary of the structured findings above — it is "
    "not itself a Finding or evidence. Verify against the underlying data."
)

# The instruction prompt. Deliberately strict: the model's only job is to
# rephrase the given structured data. The "sequence, not causation" discipline
# established for the Attack Chain is repeated here verbatim so prose generation
# cannot quietly undo it.
AI_SYSTEM_PROMPT = (
    "You are a technical writer embedded in a digital-forensics tool. Your only "
    "task is to restate the structured data you are given as clear, plain prose "
    "for an investigator.\n"
    "\n"
    "Strict rules:\n"
    "1. Use ONLY the facts in the DATA block below. Do not add techniques, "
    "timestamps, counts, artifacts, or context that are not present there. If "
    "you are unsure whether something is in the data, leave it out.\n"
    "2. Never assert causation between steps or events. Say 'then', 'next', "
    "'at 14:35', 'six days later' — never 'led to', 'caused', 'in order to', "
    "'resulting in', 'so that'. The data records an OBSERVED CHRONOLOGICAL "
    "SEQUENCE, not a proven chain of cause and effect.\n"
    "3. Never make an attribution or intent claim ('the attacker wanted to…', "
    "'this was intended to…', 'the adversary then decided…'). The data does not "
    "support statements about who did this or why.\n"
    "4. Do not rate, score, or characterise severity beyond the band/label "
    "already given. Do not call anything 'malicious', 'benign', 'sophisticated' "
    "or 'advanced' unless that exact word is in the data.\n"
    "5. If the data is thin — zero or one step, few findings, no corroboration "
    "— say so plainly and keep it short. Do not pad with speculation to sound "
    "more substantial.\n"
    "6. Corroboration counts that include 'nearby matches' found by searching "
    "other evidence sources are circumstantial; describe them as time-proximate "
    "matches, not as part of the original detection.\n"
    "7. Output 1–3 short paragraphs of prose. No headings, no bullet lists, no "
    "preamble like 'Here is a summary'. Do not mention these rules.\n"
    "8. ATTRIBUTE EVERY POINT to the analysis that produced it, using the "
    "'source' / 'source_label' fields in the data: write 'RAM analysis "
    "found…', 'Disk analysis found…', 'Log analysis found…', 'Network analysis "
    "found…', 'Cross-source correlation found…'. Never present a finding without naming its source, "
    "and never imply one analyzer found something another did. If several "
    "analyzers contributed, say so rather than describing the case as if it "
    "came from one.\n"
)

# Finding category / source table -> the analyzer an investigator recognises.
# The narration must say WHICH analysis produced each point: a real case read
# as "all about disk" because a RAM finding (process-scan discrepancy) was
# described without its source.
SOURCE_LABELS = {
    "RAM": "RAM analysis",
    "DISK": "Disk analysis",
    "LOG": "Log analysis",
    "IOC": "Cross-source correlation",
    "TIMELINE": "Cross-source correlation",
    "INTEGRITY": "Evidence integrity check",
    "MITRE": "MITRE ATT&CK mapping",
    "RISK": "Risk scoring",
    "NETWORK": "Network analysis",
}
_TABLE_SOURCE = {
    "RAM_Processes": "RAM", "RAM_Network_Connections": "RAM", "RAM_Dlls": "RAM",
    "RAM_CommandLines": "RAM", "RAM_System_Info": "RAM",
    "Disk_MFT_Entries": "DISK", "Disk_Prefetch_Entries": "DISK",
    "Disk_Registry_Entries": "DISK", "Disk_Fs_Entries": "DISK",
    "Log_Events": "LOG",
    "Net_Connections": "NETWORK", "Net_Dns_Queries": "NETWORK",
    "Net_Http_Requests": "NETWORK", "Net_Tls_Handshakes": "NETWORK",
    "Net_Files": "NETWORK",
}
_MAX_ATTRIBUTED_FINDINGS = 12


def source_label(category: Optional[str]) -> str:
    """Analyzer name for a finding category. ``None`` -> a phrase the narration
    can use honestly rather than inventing a source."""
    if not category:
        return "the case as a whole (not one analysis)"
    return SOURCE_LABELS.get(category.upper(), category)


def _attributed_reason(component, finding_category_by_id: dict) -> str:
    """``"RAM analysis found: <reason> (+8 points)"`` -- one ready sentence, so
    the narration does not have to pair a component with its source itself."""
    label = source_label(_component_source(component, finding_category_by_id))
    return (f"{label} found: {component.reason} "
            f"(+{component.points} points)")


def _component_source(component, finding_category_by_id: dict) -> Optional[str]:
    """Which analyzer a risk component came from: its own source table, else
    the category of the Finding it was scored from, else the ATT&CK mapping it
    was scored from. ``None`` when it genuinely spans the case."""
    table = getattr(component, "source_table", None)
    if table in _TABLE_SOURCE:
        return _TABLE_SOURCE[table]
    fid = getattr(component, "finding_id", None)
    category = finding_category_by_id.get(fid)
    if category:
        return category
    if getattr(component, "mapping_id", None) is not None:
        return "MITRE"
    return None

_MAX_NEARBY_MATCHES = 12
_MAX_COMPONENTS = 40


# --------------------------------------------------------------------------- #
# structured-input assembly  (the ONLY data the model ever sees)
# --------------------------------------------------------------------------- #
def build_case_summary_input(
    case_id: str, *, risk_result, findings: list, mitre_mappings: list
) -> dict:
    """Assemble the CASE_SUMMARY payload from already-computed objects.

    ``risk_result``     -- app.core.risk.RiskResult (or None)
    ``findings``        -- active case Findings (Finding objects)
    ``mitre_mappings`` -- app.core.models.MitreMapping list
    """
    by_severity: dict = {}
    by_category: dict = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_category[f.category] = by_category.get(f.category, 0) + 1

    # Which analysis produced what, so the narration can attribute each point
    # instead of blending them. Counts only -- this payload deliberately carries
    # no finding titles or row content (see the AI-grounding tests).
    # keyed by LABEL, not category: IOC and TIMELINE findings are both
    # "Cross-source correlation" and must not appear as two sources
    per_source: dict = {}
    for f in findings:
        label = source_label(f.category)
        entry = per_source.setdefault(
            label, {"summary": "", "source": f.category, "source_label": label,
                    "finding_count": 0, "by_severity": {}})
        entry["finding_count"] += 1
        entry["by_severity"][f.severity] = entry["by_severity"].get(f.severity, 0) + 1
    severity_rank = {"CRITICAL": 0, "WARNING": 1, "INFO": 2}

    def _worst(entry: dict) -> int:
        return min((severity_rank.get(s, 3) for s in entry["by_severity"]), default=3)

    for entry in per_source.values():
        # a sentence to restate, so the counts cannot be mis-paired
        parts = ", ".join(f"{n} {sev}" for sev, n in
                          sorted(entry["by_severity"].items(),
                                 key=lambda kv: severity_rank.get(kv[0], 3)))
        # severities first, total last: with the total leading ("13 finding(s):
        # 3 CRITICAL...") a small model reliably read 13 as the CRITICAL count.
        entry["summary"] = (f"{entry['source_label']} produced {parts} "
                            f"({entry['finding_count']} finding(s) in total)")
    attributed = sorted(per_source.values(),
                        key=lambda e: (_worst(e), e["source_label"]))[:_MAX_ATTRIBUTED_FINDINGS]
    category_by_finding = {f.finding_id: f.category for f in findings}
    contributing = sorted({a["source_label"] for a in attributed})

    risk_block: Optional[dict] = None
    if risk_result is not None:
        risk_block = {
            "total": risk_result.total_score,
            "band": risk_result.band,
            "band_scale": BANDS_HUMAN,
            "computed_at": risk_result.computed_at,
            # "attributed" is the same three fields already written as one
            # sentence. A small model asked to JOIN source_label to reason
            # across fields sometimes credits one analyzer's component to
            # another; given the sentence, it restates it.
            "components": [
                {"attributed": _attributed_reason(c, category_by_finding),
                 "name": c.component_key, "points": c.points, "reason": c.reason,
                 "source": _component_source(c, category_by_finding),
                 "source_label": source_label(
                     _component_source(c, category_by_finding))}
                for c in list(risk_result.components)[:_MAX_COMPONENTS]
            ],
            "disclaimer": RISK_DISCLAIMER,
        }

    return {
        "scope": SCOPE_CASE_SUMMARY,
        "case_id": case_id,
        "risk_score": risk_block,
        "findings_summary": {
            "total": len(findings),
            "by_severity": {k: by_severity[k] for k in sorted(by_severity)},
            "by_category": {k: by_category[k] for k in sorted(by_category)},
            "by_source": {source_label(k): by_category[k] for k in sorted(by_category)},
        },
        "contributing_analyses": contributing,
        "findings_by_source": attributed,
        "mitre": {
            "technique_count": len({m.technique_id for m in mitre_mappings}),
            "techniques": sorted(
                ({"id": m.technique_id, "name": m.technique_name, "tactic": m.tactic}
                 for m in mitre_mappings),
                key=lambda d: d["id"],
            ),
        },
    }


def _nearby_matches(node) -> List[dict]:
    out: List[dict] = []
    for cm in list(getattr(node, "corroborating_evidence", []))[:_MAX_NEARBY_MATCHES]:
        out.append({
            "artifact_field": getattr(cm, "matched_field", None),
            "artifact_value": getattr(cm, "matched_value", None),
            "source_table": getattr(cm, "source_table", None),
            "observed_at": getattr(cm, "timestamp", None),
        })
    return out


def build_attack_chain_input(chain) -> dict:
    """Assemble the ATTACK_CHAIN payload from an app.core.attack_chain.AttackChain.

    Only technique / tactic / timestamp / gap / corroboration-tier / rationale
    and an artifact-level summary of any corroboration-search matches -- never a
    raw source row.
    """
    def step(node, position: int) -> dict:
        return {
            "position": position,
            "technique_id": node.technique_id,
            "technique_name": node.technique_name,
            "tactics": list(node.tactics),
            "observed_at": node.timestamp,
            "gap_from_previous": node.gap_from_previous,
            "corroboration": {
                "count": node.corroboration,
                "label": node.corroboration_label,
                "triggering_source_categories": list(node.categories),
                "added_by_nearby_search": list(node.corroboration_from_search_only),
            },
            "triggered_by": node.trigger,
            "triggering_source_row_count": len(node.contributing_rows),
            "rationale": node.rationale,
            "nearby_time_proximate_matches": _nearby_matches(node),
        }

    tb = chain.tier_breakdown
    dated = [step(n, i) for i, n in enumerate(chain.nodes, start=1)]
    undated = [step(n, 0) for n in chain.undated_nodes]

    return {
        "scope": SCOPE_ATTACK_CHAIN,
        "case_id": chain.case_id,
        "disclaimer": CHAIN_DISCLAIMER,
        "chain_summary": {
            "dated_step_count": len(chain.nodes),
            "undated_step_count": len(chain.undated_nodes),
            "tactics_in_order": list(chain.tactics),
            "total_span": chain.total_span_human,
            "corroboration_tiers": {
                "strongly_corroborated_3": tb.get(3, 0),
                "corroborated_2": tb.get(2, 0),
                "single_source": tb.get(1, 0),
                "no_dated_source": tb.get(0, 0),
            },
        },
        "steps": dated,
        "undated_steps": undated,
        "scored_but_unmapped_notes": [
            {"reason": n.reason, "points": n.points} for n in chain.notes
        ],
    }


# --------------------------------------------------------------------------- #
# prompt + hashing
# --------------------------------------------------------------------------- #
def _canonical_json(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)


def input_data_hash(payload: dict) -> str:
    """SHA-256 of exactly the structured payload fed to the model."""
    return sha256_bytes(_canonical_json(payload).encode("utf-8"))


_PROMPT_INTRO = {
    SCOPE_CASE_SUMMARY: (
        "Write a short 'what does this case look like at a glance' summary for an "
        "investigator, based only on the DATA block. Cover the risk band and the "
        "main things that drove the score, and the shape of the findings. If the "
        "case is quiet, say so."
    ),
    SCOPE_ATTACK_CHAIN: (
        "Write a readable walkthrough of the attack chain below, based only on "
        "the DATA block. Go step by step in the given order, note the time gaps "
        "and the corroboration level of each step, and mention any time-proximate "
        "matches as circumstantial. If there are zero or one steps, keep it to a "
        "sentence or two and do not speculate about a larger picture."
    ),
}


def render_prompt(payload: dict) -> str:
    """The user-message text: a fixed instruction + the verbatim DATA block."""
    scope = payload.get("scope", "")
    intro = _PROMPT_INTRO.get(scope, "Summarise the DATA block below as plain prose.")
    pretty = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, default=str)
    return f"{intro}\n\nDATA:\n```json\n{pretty}\n```\n"


# The model runs with an explicit 4,096-token context. The system prompt, the
# user prompt and the answer (up to NUM_PREDICT tokens) must all fit in it: a
# prompt that does not is cut by Ollama *silently*, from the front -- the
# instruction and the start of the data would simply vanish. Pretty-printed
# JSON measures ~3 characters per llama token, so the user prompt is held to
# MAX_PROMPT_CHARS (~2,700 tokens), leaving room for the ~500-token system
# prompt and the answer.
NUM_CTX = 4096
NUM_PREDICT = 700
MAX_PROMPT_CHARS = 8_000
OMITTED_KEY = "omitted_for_length"


def _list_slots(payload: dict):
    """``(path, list)`` for every list at the top level of ``payload`` or one
    dict below it -- the places a payload grows with the case."""
    for k, v in payload.items():
        if isinstance(v, list):
            yield k, v
        elif isinstance(v, dict):
            for k2, v2 in v.items():
                if isinstance(v2, list):
                    yield f"{k}.{k2}", v2


def fit_payload(payload: dict, max_chars: int = MAX_PROMPT_CHARS) -> dict:
    """``payload``, reduced until its rendered prompt is at most ``max_chars``.

    The largest list is halved (its first half kept -- steps are in order,
    findings worst-first) until the prompt fits, and what was left out is
    recorded in the payload itself under ``omitted_for_length`` so the model --
    and the stored input-data hash -- see exactly what was sent. A payload that
    already fits is returned unchanged.
    """
    if len(render_prompt(payload)) <= max_chars:
        return payload
    out = copy.deepcopy(payload)
    omitted: dict = {}
    while len(render_prompt(out)) > max_chars:
        slots = [(path, lst) for path, lst in _list_slots(out)
                 if path != OMITTED_KEY and len(lst) > 1]
        if not slots:
            raise ValueError(
                f"the AI input cannot be reduced below {max_chars:,} characters")
        path, lst = max(slots, key=lambda pl: len(json.dumps(pl[1], default=str)))
        keep = len(lst) // 2
        omitted[path] = omitted.get(path, 0) + (len(lst) - keep)
        del lst[keep:]
        out[OMITTED_KEY] = {p: f"{n} further item(s) not included (prompt length limit)"
                            for p, n in sorted(omitted.items())}
    return out


# --------------------------------------------------------------------------- #
# service
# --------------------------------------------------------------------------- #
@dataclass
class AiGenerationResult:
    scope: str
    text: str
    model_name: str        # e.g. "llama3.2"
    model_version: str     # the ollama tag, e.g. "llama3.2:3b"
    input_data_hash: str
    generated_at: str
    prompt: str = ""
    tokens_per_second: Optional[float] = None
    total_seconds: Optional[float] = None


class AiExplanationService:
    """Turns a structured payload into a stored-ready narrative via Ollama."""

    def __init__(self, client, model: str) -> None:
        self._client = client
        self._model = model

    @property
    def model(self) -> str:
        return self._model

    def generate(
        self,
        payload: dict,
        *,
        on_progress: Optional[Callable[[int, int, str], None]] = None,
        cancel=None,
    ) -> AiGenerationResult:
        scope = payload.get("scope") or ""
        if scope not in ALL_SCOPES:
            raise ValueError(f"unknown AI explanation scope: {scope!r}")

        payload = fit_payload(payload)
        prompt = render_prompt(payload)
        data_hash = input_data_hash(payload)

        produced: List[int] = [0]

        def _on_token(piece: str) -> None:
            produced[0] += 1
            if on_progress is not None:
                # generation length is unknown up front -- creep toward 95%
                approx = min(95, 5 + produced[0])
                on_progress(approx, 100,
                            f"Generating explanation… ({produced[0]} tokens)")

        if on_progress is not None:
            on_progress(2, 100, "Sending structured data to the local model…")

        result = self._client.generate(
            model=self._model,
            prompt=prompt,
            system=AI_SYSTEM_PROMPT,
            options={"temperature": 0.2, "num_predict": NUM_PREDICT,
                     "num_ctx": NUM_CTX},
            on_token=_on_token,
            cancel=cancel,
        )
        if on_progress is not None:
            on_progress(100, 100, "Done.")

        if not result.text:
            raise RuntimeError("the model returned an empty response")

        name = self._model.split(":", 1)[0]
        total_s = (result.total_duration_ns / 1e9) if result.total_duration_ns else None
        return AiGenerationResult(
            scope=scope,
            text=result.text,
            model_name=name,
            model_version=self._model,
            input_data_hash=data_hash,
            generated_at=utcnow_iso(),
            prompt=prompt,
            tokens_per_second=result.tokens_per_second,
            total_seconds=total_s,
        )
