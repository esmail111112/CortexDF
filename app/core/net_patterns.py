"""Deterministic traffic-pattern detection over recorded connections.

Two *measurements*, each a factual statement about timing or counts. Neither
is a maliciousness judgement and neither uses a probabilistic model or a
score: a series either meets every documented threshold or it does not -- the
same "count, don't judge" rule as the psscan/pslist comparison and the
brute-force threshold.

Regular-interval connections ("beaconing")
------------------------------------------
Connections from one originator to one destination (address + port +
protocol) whose start times are near-evenly spaced. Automated software of every
kind does this -- time sync, update checks, telemetry, monitoring -- and so do
command-and-control implants. The Finding says so.

  * :data:`BEACON_MIN_CONNECTIONS` = 20 -- RITA's published default minimum
    connection count for beacon analysis (``DefaultConnectionThresh: 20``).
    A regularity statement over fewer points is not worth making.
  * :data:`BEACON_MAX_INTERVAL_CV` = 0.10 -- the coefficient of variation
    (standard deviation / mean) of the gaps between connection starts. At most
    10 % spread relative to the interval itself. Scale-free on purpose: +-2 s
    is regular for a 60 s interval and irregular for a 3 s one. Implants that
    add more than ~10 % random jitter are NOT caught -- a stated limitation,
    not an oversight.
  * :data:`BEACON_MIN_MEAN_INTERVAL_S` = 1.0 -- bursts (a browser opening six
    parallel connections) have near-zero gaps and are not a "period".

Port-scan-shaped activity
-------------------------
One originator making *failed* connection attempts to many distinct ports of
one host within a short window. The thresholds are Zeek's documented
``scan.zeek`` defaults: ``port_scan_threshold = 15`` unique ports within
``port_scan_interval = 5 min``, counting failed attempts only (Zeek feeds it
from rejected / unanswered connection attempts). Counting only failures is
what keeps a client that legitimately uses a dozen open services on a server
from qualifying.

  * failed attempt = TCP ``S0`` (no reply) or ``REJ`` (reset), or a UDP flow
    that received no reply.

Maps to ATT&CK T1046 Network Service Discovery (whose description names port
scans) in ``app/core/mitre.py``. Regular-interval connections are NOT mapped:
T1071's description does not describe periodicity, and regularity alone does
not identify a technique (see the MITRE module).
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional, Tuple

__all__ = [
    "BEACON_MIN_CONNECTIONS",
    "BEACON_MAX_INTERVAL_CV",
    "BEACON_MIN_MEAN_INTERVAL_S",
    "PORT_SCAN_MIN_PORTS",
    "PORT_SCAN_WINDOW",
    "FAILED_TCP_STATES",
    "BeaconSeries",
    "PortScan",
    "detect_beacons",
    "detect_port_scans",
]

BEACON_MIN_CONNECTIONS = 20
BEACON_MAX_INTERVAL_CV = 0.10
BEACON_MIN_MEAN_INTERVAL_S = 1.0

PORT_SCAN_MIN_PORTS = 15
PORT_SCAN_WINDOW = timedelta(minutes=5)
FAILED_TCP_STATES = ("S0", "REJ")

_CANON = "%Y-%m-%dT%H:%M:%S.%fZ"


def _secs(ts: str) -> Optional[float]:
    try:
        return datetime.strptime(ts, _CANON).replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


@dataclass
class BeaconSeries:
    orig_ip: str
    resp_ip: str
    resp_port: Optional[int]
    protocol: str
    connection_ids: List[int]
    first: str
    last: str
    count: int
    mean_interval_s: float
    stdev_interval_s: float
    cv: float
    min_interval_s: float
    max_interval_s: float


@dataclass
class PortScan:
    orig_ip: str
    resp_ip: str
    window_start: str
    window_end: str
    distinct_ports: int
    failed_attempts: int
    ports_sample: List[int] = field(default_factory=list)
    connection_ids: List[int] = field(default_factory=list)
    protocols: List[str] = field(default_factory=list)


def detect_beacons(connections: Iterable[dict]) -> List[BeaconSeries]:
    """``connections``: dicts with id, orig_ip, resp_ip, resp_port, protocol,
    first_seen (canonical UTC). Returns every series meeting all thresholds,
    most connections first."""
    groups: Dict[Tuple, List[Tuple[float, str, int]]] = defaultdict(list)
    for c in connections:
        t = _secs(c.get("first_seen"))
        if t is None:
            continue
        key = (c["orig_ip"], c["resp_ip"], c.get("resp_port"), c["protocol"])
        groups[key].append((t, c["first_seen"], int(c["id"])))

    out: List[BeaconSeries] = []
    for (orig, resp, port, proto), items in groups.items():
        if len(items) < BEACON_MIN_CONNECTIONS:
            continue
        items.sort()
        gaps = [b[0] - a[0] for a, b in zip(items, items[1:])]
        mean = statistics.fmean(gaps)
        if mean < BEACON_MIN_MEAN_INTERVAL_S:
            continue
        stdev = statistics.pstdev(gaps)
        cv = stdev / mean
        if cv > BEACON_MAX_INTERVAL_CV:
            continue
        out.append(BeaconSeries(
            orig_ip=orig, resp_ip=resp, resp_port=port, protocol=proto,
            connection_ids=[i[2] for i in items], first=items[0][1], last=items[-1][1],
            count=len(items), mean_interval_s=mean, stdev_interval_s=stdev, cv=cv,
            min_interval_s=min(gaps), max_interval_s=max(gaps)))
    out.sort(key=lambda s: (-s.count, s.orig_ip, s.resp_ip, s.resp_port or 0))
    return out


def _is_failed(c: dict) -> bool:
    if c["protocol"] == "TCP":
        return c.get("state") in FAILED_TCP_STATES
    if c["protocol"] == "UDP":
        return not c.get("resp_packets")
    return False


def detect_port_scans(connections: Iterable[dict]) -> List[PortScan]:
    """Sliding-window sweep per (originator, target) over failed attempts.
    Each qualifying window is reported once; the sweep then continues after it
    (a scan that lasts 20 minutes is reported as successive windows)."""
    groups: Dict[Tuple[str, str], List[Tuple[float, dict]]] = defaultdict(list)
    for c in connections:
        if c.get("resp_port") is None or not _is_failed(c):
            continue
        t = _secs(c.get("first_seen"))
        if t is None:
            continue
        groups[(c["orig_ip"], c["resp_ip"])].append((t, c))

    window = PORT_SCAN_WINDOW.total_seconds()
    out: List[PortScan] = []
    for (orig, resp), items in groups.items():
        items.sort(key=lambda x: (x[0], x[1]["id"]))
        n = len(items)
        # two-pointer sweep, O(n): `counts` holds the ports of items[i:j]
        counts: Dict[int, int] = defaultdict(int)
        i = j = 0
        while i < n:
            while j < n and items[j][0] - items[i][0] <= window:
                counts[int(items[j][1]["resp_port"])] += 1
                j += 1
            if len(counts) >= PORT_SCAN_MIN_PORTS:
                chunk = [c for _t, c in items[i:j]]
                out.append(PortScan(
                    orig_ip=orig, resp_ip=resp,
                    window_start=chunk[0]["first_seen"], window_end=chunk[-1]["first_seen"],
                    distinct_ports=len(counts), failed_attempts=len(chunk),
                    ports_sample=sorted(counts)[:50],
                    connection_ids=[int(c["id"]) for c in chunk],
                    protocols=sorted({c["protocol"] for c in chunk})))
                counts.clear()
                i = j
            else:
                port = int(items[i][1]["resp_port"])
                counts[port] -= 1
                if counts[port] == 0:
                    del counts[port]
                i += 1
    out.sort(key=lambda s: (-s.distinct_ports, s.orig_ip, s.resp_ip, s.window_start))
    return out
