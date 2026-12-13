"""Deterministic event-ID rule matching (Stage 5).

Per the project brief this is in-scope now (unlike RAM/Disk's deferred
heuristics) because it is *exact, documented* event-ID/channel matching, not
speculation. Every rule below was checked against current documentation
before being written (not recalled from memory alone) -- Windows logging
schemas vary by version and audit-policy configuration:

  * 4625 (Failed logon)              -- Security; standard, always audited
    https://www.huntress.com/cybersecurity-education/event-ids/event-id-4625
  * 7045 (Service installed)         -- System, Service Control Manager;
    logged by default (no special audit policy needed). 4697 (Security) is
    the richer equivalent but needs "Audit Security System Extension" /
    object-access auditing, which is off by default -- matched as a fallback.
  * 4104 (Script block logging)      -- Microsoft-Windows-PowerShell/Operational
    (+ Sysmon Event ID 1 / Process Create where Image is powershell.exe/pwsh.exe)
  * 106 (Scheduled Task Created)     -- Microsoft-Windows-TaskScheduler/Operational;
    logged when Task Scheduler operational logging is enabled. 4698 (Security)
    is richer (full task XML) but needs advanced audit policy, off by default.
    https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventid=4698
  * 5001 / 5010 / 5012 (Defender protection disabled) -- Microsoft-Windows-Windows
    Defender/Operational: "Real-time protection is disabled" / "Scanning for
    malware ... is disabled" / "Scanning for viruses is disabled".
    https://techcommunity.microsoft.com/blog/microsoftsentinelblog/the-power-of-data-collection-rules-detect-disabling-windows-defender-real-time-p/4236540

Not DB-configurable yet -- a plain list in code, extended here as later
stages need more rules.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List

from app.core.findings import FindingSeverity
from app.core.models import LogEvent

__all__ = ["LogRule", "RULES", "match_rules"]

_TASK_SCHED_CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"
_POWERSHELL_CHANNEL = "Microsoft-Windows-PowerShell/Operational"
_DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"


def _is_security(ev: LogEvent, eid: int) -> bool:
    return ev.source == "WINDOWS_EVENT" and ev.channel_or_log == "Security" and ev.windows_event_id == eid


def _is_channel_event(ev: LogEvent, channel: str, eid: int) -> bool:
    return ev.source == "WINDOWS_EVENT" and ev.channel_or_log == channel and ev.windows_event_id == eid


def _is_powershell_process_create(ev: LogEvent) -> bool:
    if ev.source != "SYSMON" or ev.windows_event_id != 1:
        return False
    image = str(ev.details.get("Image") or "").lower()
    return image.endswith("powershell.exe") or image.endswith("pwsh.exe")


@dataclass(frozen=True)
class LogRule:
    key: str
    title: str
    severity: str
    description: str
    matches: Callable[[LogEvent], bool]


RULES: List[LogRule] = [
    LogRule(
        key="failed_logon",
        title="Failed logon",
        severity=FindingSeverity.WARNING,
        description="Security Event ID 4625 -- an account failed to log on.",
        matches=lambda e: _is_security(e, 4625),
    ),
    LogRule(
        key="service_created",
        title="Service creation",
        severity=FindingSeverity.INFO,
        description="System Event ID 7045 (Service Control Manager) or "
                     "Security Event ID 4697 -- a new service was installed.",
        matches=lambda e: _is_channel_event(e, "System", 7045) or _is_security(e, 4697),
    ),
    LogRule(
        key="powershell_execution",
        title="PowerShell execution",
        severity=FindingSeverity.INFO,
        description="PowerShell/Operational Event ID 4104 (script block logged) "
                     "or a Sysmon process-create for powershell.exe / pwsh.exe.",
        matches=lambda e: _is_channel_event(e, _POWERSHELL_CHANNEL, 4104)
        or _is_powershell_process_create(e),
    ),
    LogRule(
        key="scheduled_task_created",
        title="Scheduled task creation",
        severity=FindingSeverity.INFO,
        description="Security Event ID 4698 or TaskScheduler/Operational "
                     "Event ID 106 -- a scheduled task was created.",
        matches=lambda e: _is_security(e, 4698) or _is_channel_event(e, _TASK_SCHED_CHANNEL, 106),
    ),
    LogRule(
        key="security_tool_disabled",
        title="Security tool disabled",
        severity=FindingSeverity.WARNING,
        description="Windows Defender/Operational 5001/5010/5012 -- real-time "
                     "protection or malware/virus scanning was disabled.",
        matches=lambda e: _is_channel_event(e, _DEFENDER_CHANNEL, 5001)
        or _is_channel_event(e, _DEFENDER_CHANNEL, 5010)
        or _is_channel_event(e, _DEFENDER_CHANNEL, 5012),
    ),
]


def match_rules(events: List[LogEvent]) -> Dict[str, List[LogEvent]]:
    """Return ``{rule_key: [matching events]}`` for every rule with >=1 hit."""
    hits: Dict[str, List[LogEvent]] = {}
    for ev in events:
        for rule in RULES:
            if rule.matches(ev):
                hits.setdefault(rule.key, []).append(ev)
    return hits
