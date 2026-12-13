"""Stage 7 -- rule-based, fully-explainable case Risk Score.

Per the project brief this is a **prioritisation aid, not a verdict**. Every
component carries a human-readable ``reason`` and a link back to the exact
Finding / IOC / MITRE mapping (and where possible the source row) that produced
it. Weights are additive.

The weights are, by nature, somewhat arbitrary. That is stated plainly and is
acceptable for an educational tool -- what matters is that they are transparent,
documented, and reproducible (same inputs -> same score).

    component                        pts   why this weight
    ------------------------------------------------------------------------
    SECURITY_TOOL_DISABLED            25    Someone turned off Defender's
                                            real-time protection. Rare on a
                                            healthy host; strong signal.
    CROSS_SOURCE_IOC (each, cap 40)   20    An indicator corroborated in two
                                            independent data sources is far
                                            more interesting than one seen
                                            once. Capped so a noisy case
                                            can't run away.
    BRUTE_FORCE                       15    A 4625 cluster meeting the T1110
                                            threshold. Credential-access
                                            attempt, but internet-facing hosts
                                            see this constantly -> mid weight.
    REGISTRY_PERSISTENCE (each,cap30) 10    Each Run/RunOnce autostart value.
                                            Legit software uses these too ->
                                            moderate, capped.
    PROCESS_HIDING_DISCREPANCY        8     psscan > pslist. Ambiguous
                                            (recently-exited processes are
                                            common) -> low-moderate.
    POWERSHELL_EXECUTION             8     PowerShell was run. Ubiquitous in
                                            admin work -> low-moderate.
    SCHEDULED_TASK                    8     A scheduled task was created.
    SERVICE_CREATION                 5     Services are installed on healthy
                                            systems all the time -> low. Not
                                            scaled by match count on purpose.
    MITRE_TECHNIQUE (each, cap 15)   3     A technique-level match is more
                                            specific than a raw Finding -> a
                                            small specificity bonus per
                                            distinct technique.
    NETWORK_PORT_SCAN                 10    Port-scan-shaped activity in a
                                            packet capture (failed attempts on
                                            >= 15 ports of one host within 5
                                            min). Reconnaissance, and scanners
                                            / internet background noise do it
                                            constantly -> below BRUTE_FORCE.
    NETWORK_BEACONING                 8     Regular-interval connections. As
                                            ambiguous as the psscan/pslist
                                            delta (NTP, update checks and C2
                                            all do it) -> the same weight.
    RECENT_PERSISTENCE_ACTIVITY      5     A persistence-tactic mapping whose
                                            triggering timestamp is *plausible*
                                            (see timeutil.is_plausible_timestamp
                                            -- far-future tool-bug timestamps
                                            are excluded) and within
                                            RECENCY_WINDOW of the newest
                                            plausible event in the case.

Bands (qualitative label only -- deliberately NOT "critical", which reads as a
verdict):  0-14 LOW  ·  15-39 MODERATE  ·  40-74 ELEVATED  ·  75+ HIGH
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, List, Mapping, Optional

from app.core.findings import FindingCategory
from app.core.ioc_extraction import IocType
from app.core.mitre import MitreMapping
from app.core.timeutil import canonical_utc, is_plausible_timestamp

__all__ = [
    "RiskComponent",
    "RiskResult",
    "score_case",
    "band_for",
    "BAND_ORDER",
    "band_rank",
    "WEIGHTS",
    "RECENCY_WINDOW",
]

WEIGHTS = {
    "SECURITY_TOOL_DISABLED": 25,
    "CROSS_SOURCE_IOC": 20,
    "BRUTE_FORCE": 15,
    "REGISTRY_PERSISTENCE": 10,
    "PROCESS_HIDING_DISCREPANCY": 8,
    "POWERSHELL_EXECUTION": 8,
    "SCHEDULED_TASK": 8,
    "SERVICE_CREATION": 5,
    "MITRE_TECHNIQUE": 3,
    "RECENT_PERSISTENCE_ACTIVITY": 5,
    "NETWORK_PORT_SCAN": 10,
    "NETWORK_BEACONING": 8,
}
_CAPS = {"CROSS_SOURCE_IOC": 40, "REGISTRY_PERSISTENCE": 30, "MITRE_TECHNIQUE": 15}

RECENCY_WINDOW = timedelta(days=30)

_BANDS = ((75, "HIGH"), (40, "ELEVATED"), (15, "MODERATE"), (0, "LOW"))

# Most serious first. The one place anything sorts or ranks by band.
BAND_ORDER = ("HIGH", "ELEVATED", "MODERATE", "LOW")


def band_rank(band):
    """Sort key for a band; an unscored case ranks after every scored one."""
    try:
        return BAND_ORDER.index(band)
    except ValueError:
        return len(BAND_ORDER)

# Stage 5 rule key -> (component_key, matcher note)
_RULE_COMPONENT = {
    "security_tool_disabled": "SECURITY_TOOL_DISABLED",
    "powershell_execution": "POWERSHELL_EXECUTION",
    "scheduled_task_created": "SCHEDULED_TASK",
    "service_created": "SERVICE_CREATION",
}

# Network Analyzer pattern Finding (details.pattern) -> component_key
_NETWORK_COMPONENT = {
    "port_scan": "NETWORK_PORT_SCAN",
    "beaconing": "NETWORK_BEACONING",
}

# MITRE tactics that count as "persistence" for the recency component
_PERSISTENCE_TACTICS = ("persistence",)


def band_for(total: int) -> str:
    for threshold, label in _BANDS:
        if total >= threshold:
            return label
    return "LOW"


@dataclass
class RiskComponent:
    component_key: str
    points: int
    reason: str
    finding_id: Optional[int] = None
    ioc_id: Optional[int] = None
    mapping_id: Optional[int] = None
    source_table: Optional[str] = None
    source_row_id: Optional[int] = None
    component_id: Optional[int] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "RiskComponent":
        return cls(
            component_id=row["component_id"], component_key=row["component_key"],
            points=row["points"], reason=row["reason"],
            finding_id=row["finding_id"] if "finding_id" in row.keys() else None,
            ioc_id=row["ioc_id"] if "ioc_id" in row.keys() else None,
            mapping_id=row["mapping_id"] if "mapping_id" in row.keys() else None,
            source_table=row["source_table"] if "source_table" in row.keys() else None,
            source_row_id=row["source_row_id"] if "source_row_id" in row.keys() else None,
        )


@dataclass
class RiskResult:
    case_id: str
    total_score: int = 0
    band: str = "LOW"
    components: List[RiskComponent] = field(default_factory=list)
    computed_at: Optional[str] = None
    score_id: Optional[int] = None
    # non-persisted context, useful for the summary Finding / UI
    activity_window: tuple = (None, None)   # (earliest, latest) plausible timestamps
    dropped_timestamps: int = 0             # far-future timestamps ignored


def _add(result: RiskResult, key: str, points: int, reason: str, **links) -> None:
    result.components.append(RiskComponent(
        component_key=key, points=points, reason=reason, **links
    ))


def score_case(
    case_id: str,
    *,
    findings: list,
    iocs: list,
    mappings: List[MitreMapping],
    correlation_finding_ids: Optional[set] = None,
    now: Optional[datetime] = None,
) -> RiskResult:
    """Compute the additive score. Pure: same inputs -> same result.

    ``findings``  -- active case Findings (all categories)
    ``iocs``      -- the case's IOC objects
    ``mappings``  -- MITRE mappings from ``mitre.map_findings`` (already persisted
                     so ``mapping_id`` is set)
    ``correlation_finding_ids`` -- ids of Stage-6 cross-source correlation Findings
    """
    now = now or datetime.now(timezone.utc)
    result = RiskResult(case_id=case_id)
    correlation_finding_ids = correlation_finding_ids or set()

    # -- activity window: newest PLAUSIBLE timestamp across findings + IOCs -----
    plausible_times: List[str] = []
    dropped = 0
    for ioc in iocs:
        for ts in (ioc.first_seen, ioc.last_seen):
            if ts is None:
                continue
            if is_plausible_timestamp(ts, now=now):
                plausible_times.append(canonical_utc(ts))
            else:
                dropped += 1
    result.dropped_timestamps = dropped
    if plausible_times:
        result.activity_window = (min(plausible_times), max(plausible_times))
    newest_plausible = result.activity_window[1]

    # -- rule-based Findings -- each signal TYPE scores its weight once -------
    # (a case with duplicate/multiple evidence items can raise the same rule
    # Finding twice; that is one signal, not two.)
    rule_hits: dict = {}
    for f in findings:
        if f.category == FindingCategory.LOG:
            comp = _RULE_COMPONENT.get((f.details or {}).get("rule"))
        elif f.category == FindingCategory.RAM and "psscan found" in (f.title or ""):
            comp = "PROCESS_HIDING_DISCREPANCY"
        elif f.category == FindingCategory.NETWORK:
            comp = _NETWORK_COMPONENT.get((f.details or {}).get("pattern"))
        else:
            comp = None
        if comp:
            rule_hits.setdefault(comp, []).append(f)

    for comp, fs in rule_hits.items():
        primary = fs[0]
        extra = f" (seen in {len(fs)} evidence items)" if len(fs) > 1 else ""
        if comp == "PROCESS_HIDING_DISCREPANCY":
            reason = (f"{primary.title}{extra}. Consistent with process-hiding "
                      f"behaviour; not attributed to a specific ATT&CK technique.")
        elif comp in ("NETWORK_PORT_SCAN", "NETWORK_BEACONING"):
            more = f" ({len(fs)} matching series/windows)" if len(fs) > 1 else ""
            reason = f"{primary.title}{more}. A measured traffic pattern, not a verdict."
        else:
            mc = (primary.details or {}).get("match_count", "?")
            reason = f"{primary.title} ({mc} event(s)){extra}."
        _add(result, comp, WEIGHTS[comp], reason, finding_id=primary.finding_id)

    # -- cross-source IOC correlations (Stage 6 Findings) --------------------
    corr = [f for f in findings
            if f.finding_id in correlation_finding_ids
            or (f.category == FindingCategory.IOC
                and (f.details or {}).get("source_tables"))]
    corr_points = 0
    for f in corr:
        pts = min(WEIGHTS["CROSS_SOURCE_IOC"],
                  _CAPS["CROSS_SOURCE_IOC"] - corr_points)
        if pts <= 0:
            break
        corr_points += pts
        _add(result, "CROSS_SOURCE_IOC", pts, f.title, finding_id=f.finding_id)

    # -- registry persistence IOCs -----------------------------------------
    reg_iocs = [i for i in iocs if i.ioc_type == IocType.REGISTRY_PERSISTENCE_VALUE]
    reg_points = 0
    for ioc in reg_iocs:
        pts = min(WEIGHTS["REGISTRY_PERSISTENCE"],
                  _CAPS["REGISTRY_PERSISTENCE"] - reg_points)
        if pts <= 0:
            break
        reg_points += pts
        _add(result, "REGISTRY_PERSISTENCE", pts,
             f"Autostart persistence value: '{ioc.value}'.", ioc_id=ioc.ioc_id)

    # -- brute-force mappings (already thresholded in mitre.py) -------------
    for m in mappings:
        if m.technique_id == "T1110":
            _add(result, "BRUTE_FORCE", WEIGHTS["BRUTE_FORCE"],
                 f"Failed-logon cluster met the T1110 threshold. {m.rationale}",
                 mapping_id=m.mapping_id)

    # -- MITRE technique specificity bonus (per distinct technique) --------
    distinct_techs = sorted({m.technique_id for m in mappings})
    tech_points = 0
    for tech_id in distinct_techs:
        pts = min(WEIGHTS["MITRE_TECHNIQUE"], _CAPS["MITRE_TECHNIQUE"] - tech_points)
        if pts <= 0:
            break
        tech_points += pts
        mp = next(m for m in mappings if m.technique_id == tech_id)
        _add(result, "MITRE_TECHNIQUE", pts,
             f"ATT&CK {tech_id} ({mp.technique_name}) matched.",
             mapping_id=mp.mapping_id)

    # -- recency: a persistence mapping tied to a plausible, recent time ---
    if newest_plausible:
        cutoff = _parse(newest_plausible) - RECENCY_WINDOW
        for m in mappings:
            if not any(t in m.tactic.lower() for t in _PERSISTENCE_TACTICS):
                continue
            ts = _mapping_time(m, iocs)
            if ts is None or not is_plausible_timestamp(ts, now=now):
                continue
            if _parse(canonical_utc(ts)) >= cutoff:
                _add(result, "RECENT_PERSISTENCE_ACTIVITY",
                     WEIGHTS["RECENT_PERSISTENCE_ACTIVITY"],
                     f"Persistence technique {m.technique_id} has a plausible "
                     f"timestamp ({canonical_utc(ts)}) within {RECENCY_WINDOW.days} "
                     f"days of the case's newest reliable event.",
                     mapping_id=m.mapping_id)
                break  # award once

    result.total_score = sum(c.points for c in result.components)
    result.band = band_for(result.total_score)
    return result


def _mapping_time(m: MitreMapping, iocs: list):
    if m.ioc_id is not None:
        for ioc in iocs:
            if ioc.ioc_id == m.ioc_id:
                return ioc.last_seen or ioc.first_seen
    return None


def _parse(canon: str) -> datetime:
    return datetime.strptime(canon, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
