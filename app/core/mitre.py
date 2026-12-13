"""Stage 7 -- MITRE ATT&CK mapping.

A **small, explicitly limited** rule table: only the deterministic signals
CortexDF already produces (Stage 5 log rules + Stage 6 IOCs) mapped to
well-documented ATT&CK techniques. Every technique ID below was verified
against current attack.mitre.org -- a graduation project citing a wrong
technique ID is worse than not mapping at all.

Explicitly NOT mapped:
  * the psscan/pslist discrepancy -> no specific technique. It is *consistent
    with* defense-evasion / process-hiding behaviour, but asserting
    T1055 (Process Injection) or T1014 (Rootkit) from a process-count delta is
    speculative attribution. It contributes to the risk score as a plain
    signal and is surfaced as a text note, never as a technique claim.
  * regular-interval ("beaconing") network connections -> no technique, for
    the same reason. ATT&CK T1071 (Application Layer Protocol, Command and
    Control) describes C2 over an application protocol; its description says
    nothing about periodicity (checked on attack.mitre.org, T1071 v2.4) and
    periodicity alone does not identify a technique -- time sync, update checks
    and telemetry are periodic too. Scored as a plain signal + text note.

Mapped from the Network Analyzer: port-scan-shaped activity -> T1046 Network
Service Discovery, whose own description names port scans as the method
("Common methods to acquire this information include port, vulnerability,
and/or wordlist scans" -- attack.mitre.org T1046 v3.2, modified 12 May 2026).
The mapping describes the observed activity of the scanning host, not intent.

Brute Force (T1110) is a **threshold** decision, not 1:1 with a single failed
logon -- see ``BRUTE_FORCE_MIN_FAILURES`` / ``BRUTE_FORCE_WINDOW``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Dict, List, Mapping, Optional

from app.core.timeutil import canonical_utc

__all__ = [
    "MitreMapping",
    "MitreTechnique",
    "TECHNIQUES",
    "map_findings",
    "brute_force_windows",
    "BRUTE_FORCE_MIN_FAILURES",
    "BRUTE_FORCE_WINDOW",
    "PROCESS_DISCREPANCY_NOTE",
    "BEACONING_NOTE",
]


@dataclass(frozen=True)
class MitreTechnique:
    technique_id: str
    technique_name: str
    tactic: str          # comma-joined if several


# -- the verified technique catalogue (attack.mitre.org, v17-era) --------------
class T:
    POWERSHELL = MitreTechnique(
        "T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution")
    SCHEDULED_TASK = MitreTechnique(
        "T1053.005", "Scheduled Task/Job: Scheduled Task",
        "Execution, Persistence, Privilege Escalation")
    IMPAIR_DEFENSES = MitreTechnique(
        "T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion")
    WINDOWS_SERVICE = MitreTechnique(
        "T1543.003", "Create or Modify System Process: Windows Service",
        "Persistence, Privilege Escalation")
    RUN_KEYS = MitreTechnique(
        "T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "Persistence, Privilege Escalation")
    BRUTE_FORCE = MitreTechnique("T1110", "Brute Force", "Credential Access")
    NETWORK_SERVICE_DISCOVERY = MitreTechnique(
        "T1046", "Network Service Discovery", "Discovery")


TECHNIQUES = (T.POWERSHELL, T.SCHEDULED_TASK, T.IMPAIR_DEFENSES,
              T.WINDOWS_SERVICE, T.RUN_KEYS, T.BRUTE_FORCE,
              T.NETWORK_SERVICE_DISCOVERY)

# Stage 5 log-rule key  ->  (technique, rationale)
_RULE_TECHNIQUE: Dict[str, tuple] = {
    "powershell_execution": (
        T.POWERSHELL,
        "PowerShell script-block logging (EID 4104) or a Sysmon process-create "
        "for powershell.exe/pwsh.exe was recorded.",
    ),
    "scheduled_task_created": (
        T.SCHEDULED_TASK,
        "A scheduled task was created (Security EID 4698 or TaskScheduler/"
        "Operational EID 106).",
    ),
    "security_tool_disabled": (
        T.IMPAIR_DEFENSES,
        "Windows Defender real-time protection or malware/virus scanning was "
        "disabled (EID 5001/5010/5012).",
    ),
    "service_created": (
        T.WINDOWS_SERVICE,
        "A new Windows service was installed (System EID 7045 or Security "
        "EID 4697).",
    ),
}

# -- Brute Force threshold ----------------------------------------------------
# A single failed logon is noise. Map to T1110 only when a cluster of failures
# shares a source dimension within a short window. Values chosen to match
# common SOC detection thresholds (5 failures / 10 minutes) and to stay
# conservative -- scattered password typos across a day will not trigger.
BRUTE_FORCE_MIN_FAILURES = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=10)
_BRUTE_FORCE_KEYS = ("IpAddress", "WorkstationName", "TargetUserName")

BEACONING_NOTE = (
    "Regular-interval network connections were measured. Such timing is "
    "consistent with automated beaconing — including command-and-control — "
    "but also with time sync, update checks and telemetry, and ATT&CK has no "
    "technique defined by periodicity alone, so it is not mapped to one."
)

PROCESS_DISCREPANCY_NOTE = (
    "psscan recovered more processes than pslist. This is consistent with "
    "process-hiding / defense-evasion behavior but is not mapped to a specific "
    "ATT&CK technique (a process-count delta alone does not identify one)."
)


@dataclass
class MitreMapping:
    case_id: str
    technique_id: str
    technique_name: str
    tactic: str
    rationale: str
    finding_id: Optional[int] = None
    ioc_id: Optional[int] = None
    mapping_id: Optional[int] = None
    created_at: Optional[str] = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "MitreMapping":
        return cls(
            mapping_id=row["mapping_id"], case_id=row["case_id"],
            technique_id=row["technique_id"], technique_name=row["technique_name"],
            tactic=row["tactic"], rationale=row["rationale"],
            finding_id=row["finding_id"] if "finding_id" in row.keys() else None,
            ioc_id=row["ioc_id"] if "ioc_id" in row.keys() else None,
            created_at=row["created_at"] if "created_at" in row.keys() else None,
        )


def _rule_key(finding) -> Optional[str]:
    return (finding.details or {}).get("rule")


def brute_force_windows(failed_logon_events) -> List[dict]:
    """Return the clusters of 4625 events that meet the T1110 threshold.

    A cluster = >= BRUTE_FORCE_MIN_FAILURES events sharing one of
    IpAddress / WorkstationName / TargetUserName, all within BRUTE_FORCE_WINDOW
    of the cluster's first event. Deterministic sweep, no heuristics.
    """
    from collections import defaultdict

    by_key: Dict[tuple, list] = defaultdict(list)
    for e in failed_logon_events:
        d = e.details or {}
        ts = canonical_utc(e.timestamp)
        if ts is None:
            continue
        for field_name in _BRUTE_FORCE_KEYS:
            val = str(d.get(field_name) or "").strip()
            if val and val not in {"-", "N/A", "0.0.0.0", "::", "%%1", "-"}:
                by_key[(field_name, val)].append((ts, e))

    clusters: List[dict] = []
    seen_event_ids: set = set()
    for (field_name, val), items in by_key.items():
        items.sort(key=lambda x: x[0])
        i = 0
        n = len(items)
        while i < n:
            j = i
            window_end = _parse(items[i][0]) + BRUTE_FORCE_WINDOW
            while j < n and _parse(items[j][0]) <= window_end:
                j += 1
            group = items[i:j]
            if len(group) >= BRUTE_FORCE_MIN_FAILURES:
                ids = tuple(sorted(id(ev) for _, ev in group))
                if ids not in seen_event_ids:
                    seen_event_ids.add(ids)
                    clusters.append({
                        "dimension": field_name,
                        "value": val,
                        "count": len(group),
                        "first": group[0][0],
                        "last": group[-1][0],
                        "events": [ev for _, ev in group],
                    })
                i = j
            else:
                i += 1
    return clusters


def _parse(canon: str):
    from datetime import datetime, timezone
    return datetime.strptime(canon, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def map_findings(
    case_id: str,
    *,
    log_findings: list,
    registry_persistence_iocs: list,
    failed_logon_events: list,
    network_findings: list = (),
) -> List[MitreMapping]:
    """Produce the case's MITRE mappings from the deterministic inputs.

    ``log_findings``            -- LOG-category rule Findings (have details.rule)
    ``registry_persistence_iocs`` -- IOCs of type REGISTRY_PERSISTENCE_VALUE
    ``failed_logon_events``     -- Log_Events rows with EID 4625
    ``network_findings``        -- NETWORK-category Findings (details.pattern)
    """
    out: List[MitreMapping] = []

    for f in log_findings:
        key = _rule_key(f)
        if key in _RULE_TECHNIQUE:
            tech, rationale = _RULE_TECHNIQUE[key]
            out.append(MitreMapping(
                case_id=case_id, technique_id=tech.technique_id,
                technique_name=tech.technique_name, tactic=tech.tactic,
                rationale=f"{rationale} ({f.details.get('match_count', '?')} "
                          f"matching event(s), finding #{f.finding_id}).",
                finding_id=f.finding_id,
            ))

    for ioc in registry_persistence_iocs:
        out.append(MitreMapping(
            case_id=case_id, technique_id=T.RUN_KEYS.technique_id,
            technique_name=T.RUN_KEYS.technique_name, tactic=T.RUN_KEYS.tactic,
            rationale=f"A Run/RunOnce registry persistence value was extracted: "
                      f"'{ioc.value}' ({ioc.source_count} contributing row(s)).",
            ioc_id=ioc.ioc_id,
        ))

    clusters = brute_force_windows(failed_logon_events)
    for c in clusters:
        out.append(MitreMapping(
            case_id=case_id, technique_id=T.BRUTE_FORCE.technique_id,
            technique_name=T.BRUTE_FORCE.technique_name, tactic=T.BRUTE_FORCE.tactic,
            rationale=(
                f"{c['count']} failed logons (EID 4625) sharing "
                f"{c['dimension']}={c['value']!r} within "
                f"{int(BRUTE_FORCE_WINDOW.total_seconds() // 60)} minutes "
                f"({c['first']} .. {c['last']}). Mapped to the parent technique "
                f"only -- the sub-technique (guessing vs spraying vs stuffing) "
                f"cannot be determined from failure counts alone."
            ),
        ))

    for f in network_findings:
        d = f.details or {}
        if d.get("pattern") != "port_scan":
            continue
        tech = T.NETWORK_SERVICE_DISCOVERY
        out.append(MitreMapping(
            case_id=case_id, technique_id=tech.technique_id,
            technique_name=tech.technique_name, tactic=tech.tactic,
            rationale=(
                f"{d.get('src_ip')} made failed connection attempts to "
                f"{d.get('distinct_ports')} distinct ports of {d.get('dst_ip')} between "
                f"{d.get('window_start')} and {d.get('window_end')} (finding "
                f"#{f.finding_id}) -- port-scan-shaped activity, which T1046's "
                f"description names as a method. Describes what the scanning host "
                f"did, not why."
            ),
            finding_id=f.finding_id,
        ))

    return out
