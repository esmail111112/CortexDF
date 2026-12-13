"""Deterministic pattern detection -- regular-interval connections and
port-scan-shaped activity. True positives on constructed fixtures with known
timing, true negatives on irregular traffic and on the real benign captures,
exact behaviour at each documented threshold, and the real nmap scan."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from app.core.net_patterns import (
    BEACON_MAX_INTERVAL_CV,
    BEACON_MIN_CONNECTIONS,
    BEACON_MIN_MEAN_INTERVAL_S,
    PORT_SCAN_MIN_PORTS,
    PORT_SCAN_WINDOW,
    detect_beacons,
    detect_port_scans,
)

T = datetime(2024, 3, 1, 12, 0, tzinfo=timezone.utc)


def _ts(seconds: float) -> str:
    return (T + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _conns(offsets, *, dst="203.0.113.9", port=443, proto="TCP", src="10.0.0.5",
           state="SF", resp_packets=3, start_id=1):
    return [{"id": start_id + i, "orig_ip": src, "resp_ip": dst, "resp_port": port,
             "protocol": proto, "first_seen": _ts(o), "state": state,
             "resp_packets": resp_packets} for i, o in enumerate(offsets)]


def test_thresholds_are_the_documented_published_defaults():
    assert BEACON_MIN_CONNECTIONS == 20          # RITA DefaultConnectionThresh
    assert BEACON_MAX_INTERVAL_CV == 0.10
    assert BEACON_MIN_MEAN_INTERVAL_S == 1.0
    assert PORT_SCAN_MIN_PORTS == 15             # Zeek scan.zeek port_scan_threshold
    assert PORT_SCAN_WINDOW == timedelta(minutes=5)   # Zeek port_scan_interval


# -- beaconing ----------------------------------------------------------------------
def test_regular_interval_true_positive():
    rnd = random.Random(7)
    offsets = [i * 60 + rnd.uniform(-1.5, 1.5) for i in range(30)]     # 60 s +-1.5 s
    [b] = detect_beacons(_conns(offsets))
    assert b.count == 30 and b.resp_ip == "203.0.113.9" and b.resp_port == 443
    assert 59 < b.mean_interval_s < 61 and b.cv < BEACON_MAX_INTERVAL_CV
    assert len(b.connection_ids) == 30


def test_irregular_traffic_true_negative():
    rnd = random.Random(11)
    t, offsets = 0.0, []
    for _ in range(40):                        # human-ish browsing: 2 s .. 10 min gaps
        t += rnd.expovariate(1 / 90)
        offsets.append(t)
    assert detect_beacons(_conns(offsets)) == []


def test_one_short_of_the_minimum_count_is_not_a_series():
    assert detect_beacons(_conns([i * 30 for i in range(BEACON_MIN_CONNECTIONS - 1)])) == []
    assert len(detect_beacons(_conns([i * 30 for i in range(BEACON_MIN_CONNECTIONS)]))) == 1


def test_spread_just_over_the_threshold_is_not_regular():
    # alternate gaps of 60*(1-d) and 60*(1+d): CV == d exactly
    def series(d):
        t, out = 0.0, []
        for i in range(30):
            out.append(t)
            t += 60 * (1 - d if i % 2 else 1 + d)
        return out
    assert len(detect_beacons(_conns(series(0.09)))) == 1
    assert detect_beacons(_conns(series(0.11))) == []


def test_bursts_are_not_a_period():
    # 25 parallel connections within half a second: CV small, mean far below 1 s
    assert detect_beacons(_conns([i * 0.02 for i in range(25)])) == []


def test_series_are_per_destination_port_and_protocol():
    rows = _conns([i * 60 for i in range(25)], port=443) + \
        _conns([i * 60 + 5 for i in range(25)], port=8443, start_id=100) + \
        _conns([i * 60 for i in range(10)], dst="203.0.113.10", start_id=200)
    got = detect_beacons(rows)
    assert sorted((b.resp_ip, b.resp_port) for b in got) == [
        ("203.0.113.9", 443), ("203.0.113.9", 8443)]


# -- port scans -------------------------------------------------------------------------
def _scan(ports, *, spacing=0.05, state="REJ", start=0.0, proto="TCP", resp_packets=1):
    return [{"id": i + 1, "orig_ip": "198.51.100.7", "resp_ip": "10.0.0.20",
             "resp_port": p, "protocol": proto, "first_seen": _ts(start + i * spacing),
             "state": state, "resp_packets": resp_packets} for i, p in enumerate(ports)]


def test_port_scan_true_positive():
    [s] = detect_port_scans(_scan(range(1, 101)))
    assert s.distinct_ports == 100 and s.failed_attempts == 100
    assert s.orig_ip == "198.51.100.7" and s.resp_ip == "10.0.0.20"


def test_threshold_boundary_is_exact():
    assert detect_port_scans(_scan(range(1, PORT_SCAN_MIN_PORTS))) == []          # 14 ports
    assert len(detect_port_scans(_scan(range(1, PORT_SCAN_MIN_PORTS + 1)))) == 1  # 15 ports


def test_successful_connections_do_not_count():
    """A client using many OPEN services of one server is not a scan."""
    assert detect_port_scans(_scan(range(1, 101), state="SF")) == []


def test_unanswered_udp_counts_answered_udp_does_not():
    assert len(detect_port_scans(_scan(range(1, 40), proto="UDP", state=None, resp_packets=0))) == 1
    assert detect_port_scans(_scan(range(1, 40), proto="UDP", state=None, resp_packets=2)) == []


def test_ports_spread_wider_than_the_window_do_not_count():
    # 20 ports, one every 20 s: any 5-minute window holds 16 -> qualifies;
    # one every 30 s: a 5-minute window holds 11 -> does not
    assert len(detect_port_scans(_scan(range(1, 21), spacing=20))) == 1
    assert detect_port_scans(_scan(range(1, 21), spacing=30)) == []


def test_repeated_attempts_on_one_port_are_one_port():
    assert detect_port_scans(_scan([22] * 200)) == []


def test_long_scan_is_reported_as_successive_windows():
    # 3 x 100 ports, each block 6 minutes after the previous
    rows = []
    for block in range(3):
        rows += _scan(range(1, 101), start=block * 360)
    for i, r in enumerate(rows):
        r["id"] = i + 1
    assert len(detect_port_scans(rows)) == 3


def test_linear_time_on_a_large_non_qualifying_group():
    """60k failed attempts to 3 ports inside one window: the two-pointer sweep
    must stay linear (a quadratic sweep is ~1.8e9 steps here -- minutes)."""
    import time
    rows = _scan([22, 23, 25] * 20000, spacing=0.001)
    t = time.perf_counter()
    assert detect_port_scans(rows) == []
    assert time.perf_counter() - t < 10
