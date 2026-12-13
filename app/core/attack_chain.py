"""Attack-chain reconstruction -- a read/aggregation layer over Stage 7.

Purely additive: this computes a chronological, corroboration-scored sequence
from data that already exists (``MITRE_Mappings`` + ``finding_sources`` /
``ioc_sources`` -> ``(source_table, source_row_id)`` -> a timestamp via
``Timeline_Events`` or a direct source-table read). Nothing is persisted, no
heuristics are added, and neither the MITRE mapping nor the Risk Score
computation is touched.

Framing rule enforced throughout: this shows an OBSERVED CHRONOLOGICAL SEQUENCE,
never proven causation. Language such as "then", "at 14:35" is fine; "led to" /
"caused" / "resulting in" is not. The disclaimer below is shown wherever the
chain is rendered.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

__all__ = [
    "CHAIN_DISCLAIMER",
    "CORROBORATION_LABELS",
    "category_for_source_table",
    "humanize_gap",
    "chain_summary_line",
    "ChainNode",
    "ChainNote",
    "AttackChain",
    "build_attack_chain",
]

CHAIN_DISCLAIMER = (
    "This chain shows the chronological sequence of confirmed technical signals "
    "in this case. It does not represent proven causation between steps. "
    "A step's corroboration count may include time-proximate matches found by "
    "searching other evidence sources for the same artifact — circumstantial, "
    "and a step further from certainty than the triggering evidence itself."
)

# A factual count of independent data sources that agree -- NOT a severity.
# Rendered with its own neutral encoding, never the WARNING/CRITICAL palette.
CORROBORATION_LABELS: Dict[int, str] = {
    0: "No dated source",
    1: "Single-source",
    2: "Corroborated (2 sources)",
    3: "Strongly corroborated (3 sources)",
    4: "Strongly corroborated (4 sources)",   # RAM + Disk + Log + Network
}

# broad category for the corroboration count
_CATEGORY_BY_PREFIX = (
    ("RAM_", "RAM"),
    ("Disk_", "DISK"),
    ("Net_", "NETWORK"),
)
_CATEGORY_EXACT = {"Log_Events": "LOG"}

_CANON_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")


def category_for_source_table(source_table: Optional[str]) -> Optional[str]:
    """'RAM_Processes' -> 'RAM', 'Disk_MFT_Entries' -> 'DISK', 'Log_Events' -> 'LOG',
    'Net_Connections' -> 'NETWORK'."""
    if not source_table:
        return None
    if source_table in _CATEGORY_EXACT:
        return _CATEGORY_EXACT[source_table]
    for prefix, cat in _CATEGORY_BY_PREFIX:
        if source_table.startswith(prefix):
            return cat
    return None


def _parse(canon: str) -> datetime:
    return datetime.strptime(canon, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def humanize_gap(earlier: str, later: str) -> str:
    """Human-readable elapsed time between two canonical-UTC timestamps.

    Always phrased as a plain interval ("6 days later"), never causal.
    """
    try:
        delta = _parse(later) - _parse(earlier)
    except (ValueError, TypeError):
        return ""
    secs = delta.total_seconds()
    if secs < 0:
        return "at the same time or earlier"
    if secs < 1:
        return "at the same moment"
    if secs < 90:
        return f"{int(round(secs))} second{'s' if int(round(secs)) != 1 else ''} later"
    mins = secs / 60
    if mins < 90:
        return f"{int(round(mins))} minute{'s' if int(round(mins)) != 1 else ''} later"
    hours = mins / 60
    if hours < 36:
        return f"{int(round(hours))} hour{'s' if int(round(hours)) != 1 else ''} later"
    days = hours / 24
    if days < 14:
        return f"{int(round(days))} day{'s' if int(round(days)) != 1 else ''} later"
    weeks = days / 7
    if weeks < 9:
        return f"{int(round(weeks))} week{'s' if int(round(weeks)) != 1 else ''} later"
    months = days / 30.437
    if months < 24:
        return f"{int(round(months))} month{'s' if int(round(months)) != 1 else ''} later"
    years = days / 365.25
    return f"{years:.1f} years later"


def _split_tactics(tactic: Optional[str]) -> List[str]:
    if not tactic:
        return []
    return [t.strip() for t in tactic.split(",") if t.strip()]


def rationale_timestamps(rationale: Optional[str]) -> List[str]:
    """Canonical-UTC timestamps embedded in a mapping rationale, in order.

    Used only for Brute Force (T1110) mappings, whose ``finding_id`` /
    ``ioc_id`` are both NULL but whose rationale carries the cluster window
    ``(<first> .. <last>)`` as strings produced by ``timeutil.canonical_utc``.
    """
    return _CANON_TS_RE.findall(rationale or "")


@dataclass
class ChainNote:
    """A signal that raised the Risk Score but is not in the chain (no ATT&CK
    technique). E.g. the psscan/pslist process-count discrepancy."""
    component_key: str
    points: int
    reason: str
    finding_id: Optional[int] = None
    ioc_id: Optional[int] = None


@dataclass
class ChainNode:
    mapping_id: Optional[int]
    technique_id: str
    technique_name: str
    tactics: List[str]
    rationale: str
    trigger: str                                   # "finding #30" / "IOC #5" / "4625 threshold cluster"
    timestamp: Optional[str]                        # canonical UTC; None => undated
    categories: List[str]                           # TRIGGER categories: sorted subset of {RAM, DISK, LOG}
    # the original detection -- (source_table, source_row_id, timestamp) from
    # finding_sources / ioc_sources. Renamed conceptually to "triggering
    # evidence"; the field name is kept for compatibility.
    contributing_rows: List[Tuple[str, int, Optional[str]]] = field(default_factory=list)
    # a SEPARATE category: rows found by the deterministic corroboration search
    # (exact artifact match within a fixed time window). Never merged with the
    # trigger. Each is a CorroboratingMatch.
    corroborating_evidence: List = field(default_factory=list)
    gap_from_previous: Optional[str] = None         # human string; set during assembly (dated nodes only)

    @property
    def triggering_evidence(self) -> List[Tuple[str, int, Optional[str]]]:
        return self.contributing_rows

    @property
    def corroborating_categories(self) -> List[str]:
        cats = set()
        for m in self.corroborating_evidence:
            c = category_for_source_table(m.source_table)
            if c:
                cats.add(c)
        return sorted(cats)

    @property
    def corroboration(self) -> int:
        """Distinct RAM / DISK / LOG categories across BOTH the trigger and the
        corroboration search -- the score genuinely rises only when independent
        evidence is found in a category the trigger did not already cover."""
        return len(set(self.categories) | set(self.corroborating_categories))

    @property
    def corroboration_from_search_only(self) -> List[str]:
        """Categories the search added that the trigger did not have."""
        return sorted(set(self.corroborating_categories) - set(self.categories))

    @property
    def corroboration_label(self) -> str:
        return CORROBORATION_LABELS.get(self.corroboration, CORROBORATION_LABELS[0])


@dataclass
class AttackChain:
    case_id: str
    nodes: List[ChainNode] = field(default_factory=list)          # dated, chronological
    undated_nodes: List[ChainNode] = field(default_factory=list)  # mapped but no resolvable time
    notes: List[ChainNote] = field(default_factory=list)          # scored-but-unmapped signals
    disclaimer: str = CHAIN_DISCLAIMER

    # -- Step D: chain summary -------------------------------------------------
    @property
    def has_any_mappings(self) -> bool:
        return bool(self.nodes or self.undated_nodes)

    @property
    def tactics(self) -> List[str]:
        seen: List[str] = []
        for n in self.nodes + self.undated_nodes:
            for t in n.tactics:
                if t not in seen:
                    seen.append(t)
        return seen

    @property
    def span(self) -> Optional[Tuple[str, str]]:
        dated = [n.timestamp for n in self.nodes if n.timestamp]
        if not dated:
            return None
        return (min(dated), max(dated))

    @property
    def total_span_human(self) -> Optional[str]:
        s = self.span
        if s is None:
            return None
        if s[0] == s[1]:
            return "single point in time"
        return humanize_gap(s[0], s[1]).replace(" later", "")

    @property
    def tier_breakdown(self) -> Dict[int, int]:
        out: Dict[int, int] = {0: 0, 1: 0, 2: 0, 3: 0}
        for n in self.nodes + self.undated_nodes:
            out[n.corroboration] = out.get(n.corroboration, 0) + 1
        return out


def chain_summary_line(chain: "AttackChain") -> str:
    """One sentence: step count, tactics covered, span, corroboration tiers.

    Shared verbatim by the Attack-chain view and the Overview triage dashboard
    so both describe an identical chain identically. Assumes the caller has
    already checked :attr:`AttackChain.has_any_mappings`.
    """
    tb = chain.tier_breakdown
    tiers = ", ".join(
        f"{tb[k]} {name}"
        for k, name in (
            (3, "strongly corroborated"), (2, "corroborated (2 sources)"),
            (1, "single-source"), (0, "with no dated source"),
        )
        if tb.get(k)
    )
    if chain.total_span_human == "single point in time":
        span_txt = "at a single point in time"
    elif chain.total_span_human:
        span_txt = f"over {chain.total_span_human}"
    else:
        span_txt = "with no dated steps"
    n_total = len(chain.nodes) + len(chain.undated_nodes)
    return (
        f"{n_total} mapped step{'s' if n_total != 1 else ''} across "
        f"{len(chain.tactics)} tactic{'s' if len(chain.tactics) != 1 else ''} "
        f"({', '.join(chain.tactics) or '—'}), {span_txt}.  "
        f"Corroboration tiers: {tiers or '—'}."
    )


# ---------------------------------------------------------------- builder
def build_attack_chain(
    case_id: str,
    *,
    mappings: Sequence,
    refs_by_mapping: Dict[int, List[Tuple[str, int]]],
    timestamps_by_ref: Dict[Tuple[str, int], Optional[str]],
    notes: Sequence[ChainNote] = (),
    corroborating_by_mapping: Optional[Dict[int, List]] = None,
) -> AttackChain:
    """Assemble the chain. Pure -- all DB access happens in the caller.

    ``mappings``            -- MitreMapping objects (persisted; have mapping_id).
    ``refs_by_mapping``     -- mapping_id -> [(source_table, source_row_id), ...]
                              (empty for a Brute Force cluster mapping).
    ``timestamps_by_ref``   -- (source_table, source_row_id) -> canonical UTC or None.
    ``notes``               -- scored-but-unmapped signals, shown alongside.
    ``corroborating_by_mapping`` -- mapping_id -> [CorroboratingMatch, ...] from
                              the deterministic corroboration search. A SEPARATE
                              evidence category; the caller runs the search.
    """
    corroborating_by_mapping = corroborating_by_mapping or {}
    nodes: List[ChainNode] = []

    for m in mappings:
        refs = refs_by_mapping.get(m.mapping_id, []) if m.mapping_id is not None else []
        contributing: List[Tuple[str, int, Optional[str]]] = []
        categories: set = set()
        times: List[str] = []

        for (st, sid) in refs:
            ts = timestamps_by_ref.get((st, sid))
            contributing.append((st, sid, ts))
            cat = category_for_source_table(st)
            if cat:
                categories.add(cat)
            if ts:
                times.append(ts)

        trigger = (
            f"finding #{m.finding_id}" if getattr(m, "finding_id", None)
            else f"IOC #{m.ioc_id}" if getattr(m, "ioc_id", None)
            else "4625 threshold cluster"
        )

        if not refs and not getattr(m, "finding_id", None) and not getattr(m, "ioc_id", None):
            # Brute Force (T1110): no join-table linkage. Recover the window from
            # the rationale (canonical-UTC strings written by mitre.map_findings).
            rts = rationale_timestamps(getattr(m, "rationale", ""))
            if rts:
                times.append(rts[0])
            categories.add("LOG")   # 4625 events are Log_Events

        node = ChainNode(
            mapping_id=m.mapping_id,
            technique_id=m.technique_id,
            technique_name=m.technique_name,
            tactics=_split_tactics(m.tactic),
            rationale=m.rationale or "",
            trigger=trigger,
            timestamp=min(times) if times else None,
            categories=sorted(categories),
            contributing_rows=contributing,
            corroborating_evidence=list(
                corroborating_by_mapping.get(m.mapping_id, [])
                if m.mapping_id is not None else []
            ),
        )
        nodes.append(node)

    dated = sorted((n for n in nodes if n.timestamp), key=lambda n: n.timestamp)
    undated = [n for n in nodes if not n.timestamp]

    for prev, cur in zip(dated, dated[1:]):
        cur.gap_from_previous = humanize_gap(prev.timestamp, cur.timestamp)

    return AttackChain(
        case_id=case_id,
        nodes=dated,
        undated_nodes=undated,
        notes=list(notes),
    )
