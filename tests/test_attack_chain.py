"""Pure-logic tests for the attack-chain reconstruction (app/core/attack_chain.py).

No DB: the builder takes already-resolved refs + timestamps, so corroboration
scoring, chronological ordering, gap computation and the thin/empty states are
all exercised here in isolation.
"""

from __future__ import annotations

import pytest

from app.core.attack_chain import (
    CHAIN_DISCLAIMER,
    ChainNote,
    build_attack_chain,
    category_for_source_table,
    chain_summary_line,
    humanize_gap,
    rationale_timestamps,
)
from app.core.mitre import MitreMapping


def _m(mapping_id, technique_id, name, tactic, *, finding_id=None, ioc_id=None, rationale=""):
    return MitreMapping(
        case_id="CASE-2026-0001", technique_id=technique_id, technique_name=name,
        tactic=tactic, rationale=rationale, finding_id=finding_id, ioc_id=ioc_id,
        mapping_id=mapping_id,
    )


# ---------------------------------------------------------------- helpers
def test_category_for_source_table():
    assert category_for_source_table("RAM_Processes") == "RAM"
    assert category_for_source_table("RAM_Dlls") == "RAM"
    assert category_for_source_table("Disk_MFT_Entries") == "DISK"
    assert category_for_source_table("Disk_Registry_Entries") == "DISK"
    assert category_for_source_table("Log_Events") == "LOG"
    assert category_for_source_table("Timeline_Events") is None
    assert category_for_source_table(None) is None


@pytest.mark.parametrize("earlier,later,expected", [
    ("2026-01-01T00:00:00.000000Z", "2026-01-01T00:00:02.000000Z", "2 seconds later"),
    ("2026-01-01T00:00:00.000000Z", "2026-01-01T00:03:00.000000Z", "3 minutes later"),
    ("2026-01-01T00:00:00.000000Z", "2026-01-01T06:00:00.000000Z", "6 hours later"),
    ("2026-01-01T00:00:00.000000Z", "2026-01-07T00:00:00.000000Z", "6 days later"),
    ("2026-01-01T00:00:00.000000Z", "2026-01-22T00:00:00.000000Z", "3 weeks later"),
    ("2026-01-01T00:00:00.000000Z", "2026-04-01T00:00:00.000000Z", "3 months later"),
    ("2026-01-01T00:00:00.000000Z", "2029-01-01T00:00:00.000000Z", "3.0 years later"),
])
def test_humanize_gap(earlier, later, expected):
    assert humanize_gap(earlier, later) == expected


def test_humanize_gap_same_moment_and_reversed():
    t = "2026-01-01T00:00:00.000000Z"
    assert humanize_gap(t, t) == "at the same moment"
    assert "earlier" in humanize_gap("2026-01-02T00:00:00.000000Z", t)


def test_rationale_timestamps_extracts_bruteforce_window():
    rat = ("30 failed logons (EID 4625) sharing IpAddress='10.0.0.9' within 10 "
           "minutes (2026-02-01T09:00:00.000000Z .. 2026-02-01T09:07:30.000000Z). "
           "Mapped to the parent technique only.")
    got = rationale_timestamps(rat)
    assert got == ["2026-02-01T09:00:00.000000Z", "2026-02-01T09:07:30.000000Z"]
    assert rationale_timestamps("no timestamps here") == []


# ---------------------------------------------------------------- corroboration
def test_corroboration_single_source():
    m = _m(1, "T1543.003", "Windows Service", "Persistence", finding_id=30)
    chain = build_attack_chain(
        "CASE-2026-0001",
        mappings=[m],
        refs_by_mapping={1: [("Log_Events", 100), ("Log_Events", 101)]},
        timestamps_by_ref={
            ("Log_Events", 100): "2026-01-05T10:00:00.000000Z",
            ("Log_Events", 101): "2026-01-06T10:00:00.000000Z",
        },
    )
    assert len(chain.nodes) == 1
    node = chain.nodes[0]
    assert node.corroboration == 1
    assert node.corroboration_label == "Single-source"
    assert node.categories == ["LOG"]
    assert node.timestamp == "2026-01-05T10:00:00.000000Z"  # earliest contributing row


def test_corroboration_two_sources():
    m = _m(1, "T1547.001", "Run Keys", "Persistence", ioc_id=5)
    chain = build_attack_chain(
        "CASE-2026-0001",
        mappings=[m],
        refs_by_mapping={1: [("Disk_Registry_Entries", 7), ("Log_Events", 200)]},
        timestamps_by_ref={
            ("Disk_Registry_Entries", 7): "2026-01-10T00:00:00.000000Z",
            ("Log_Events", 200): "2026-01-11T00:00:00.000000Z",
        },
    )
    node = chain.nodes[0]
    assert node.corroboration == 2
    assert node.corroboration_label == "Corroborated (2 sources)"
    assert set(node.categories) == {"DISK", "LOG"}


def test_corroboration_three_sources():
    m = _m(1, "T1059.001", "PowerShell", "Execution", finding_id=9)
    chain = build_attack_chain(
        "CASE-2026-0001",
        mappings=[m],
        refs_by_mapping={1: [
            ("RAM_Processes", 1), ("Disk_Prefetch_Entries", 2), ("Log_Events", 3),
        ]},
        timestamps_by_ref={
            ("RAM_Processes", 1): "2026-01-01T12:00:00.000000Z",
            ("Disk_Prefetch_Entries", 2): "2026-01-01T12:01:00.000000Z",
            ("Log_Events", 3): "2026-01-01T12:02:00.000000Z",
        },
    )
    node = chain.nodes[0]
    assert node.corroboration == 3
    assert node.corroboration_label == "Strongly corroborated (3 sources)"
    assert set(node.categories) == {"RAM", "DISK", "LOG"}


# ---------------------------------------------------------------- ordering + gaps
def test_chronological_order_and_gaps_including_multi_day():
    m1 = _m(1, "T1110", "Brute Force", "Credential Access",
            rationale="cluster (2026-02-10T08:00:00.000000Z .. 2026-02-10T08:05:00.000000Z).")
    m2 = _m(2, "T1059.001", "PowerShell", "Execution", finding_id=9)
    m3 = _m(3, "T1543.003", "Windows Service", "Persistence", finding_id=30)
    chain = build_attack_chain(
        "CASE-2026-0001",
        mappings=[m3, m1, m2],  # deliberately out of order
        refs_by_mapping={
            1: [], 2: [("Log_Events", 5)], 3: [("Log_Events", 9)],
        },
        timestamps_by_ref={
            ("Log_Events", 5): "2026-02-10T08:10:00.000000Z",   # 10 min after brute force
            ("Log_Events", 9): "2026-02-16T08:10:00.000000Z",   # 6 days after powershell
        },
    )
    order = [n.technique_id for n in chain.nodes]
    assert order == ["T1110", "T1059.001", "T1543.003"]
    assert chain.nodes[0].gap_from_previous is None
    assert chain.nodes[1].gap_from_previous == "10 minutes later"
    assert chain.nodes[2].gap_from_previous == "6 days later"
    # brute-force node timestamp came from the rationale, category LOG
    assert chain.nodes[0].timestamp == "2026-02-10T08:00:00.000000Z"
    assert chain.nodes[0].categories == ["LOG"]
    assert chain.nodes[0].trigger == "4625 threshold cluster"


def test_chain_summary_span_and_tactics():
    m1 = _m(1, "T1059.001", "PowerShell", "Execution", finding_id=1)
    m2 = _m(2, "T1543.003", "Windows Service", "Persistence, Privilege Escalation", finding_id=2)
    chain = build_attack_chain(
        "CASE-2026-0001",
        mappings=[m1, m2],
        refs_by_mapping={1: [("Log_Events", 1)], 2: [("Log_Events", 2)]},
        timestamps_by_ref={
            ("Log_Events", 1): "2026-01-01T00:00:00.000000Z",
            ("Log_Events", 2): "2026-01-31T00:00:00.000000Z",
        },
    )
    assert chain.tactics == ["Execution", "Persistence", "Privilege Escalation"]
    assert chain.span == ("2026-01-01T00:00:00.000000Z", "2026-01-31T00:00:00.000000Z")
    assert chain.total_span_human == "4 weeks"   # 30 days, humanised
    assert chain.tier_breakdown[1] == 2

    # the shared one-liner used by both the Attack chain view and the Overview
    line = chain_summary_line(chain)
    assert line == (
        "2 mapped steps across 3 tactics "
        "(Execution, Persistence, Privilege Escalation), over 4 weeks.  "
        "Corroboration tiers: 2 single-source."
    )


def test_chain_summary_line_singular_and_undated():
    m = _m(1, "T1547.001", "Run Keys", "Persistence", ioc_id=5)
    chain = build_attack_chain(
        "CASE-2026-0001", mappings=[m],
        refs_by_mapping={1: [("Disk_Registry_Entries", 7)]},
        timestamps_by_ref={("Disk_Registry_Entries", 7): None},
    )
    line = chain_summary_line(chain)
    assert line.startswith("1 mapped step across 1 tactic (Persistence)")
    assert "with no dated steps" in line


# ---------------------------------------------------------------- MFT fallback
def test_mft_sourced_node_uses_supplied_timestamp():
    """A mapping whose evidence traces to Disk_MFT_Entries (never in
    Timeline_Events) still gets a timestamp -- the caller resolves it from the
    MFT row directly and passes it in; the builder just uses it."""
    m = _m(1, "T1547.001", "Run Keys", "Persistence", ioc_id=5)
    chain = build_attack_chain(
        "CASE-2026-0001",
        mappings=[m],
        refs_by_mapping={1: [("Disk_MFT_Entries", 4242)]},
        timestamps_by_ref={("Disk_MFT_Entries", 4242): "2026-03-03T03:03:03.000000Z"},
    )
    node = chain.nodes[0]
    assert node.timestamp == "2026-03-03T03:03:03.000000Z"
    assert node.categories == ["DISK"]
    assert node.contributing_rows == [("Disk_MFT_Entries", 4242, "2026-03-03T03:03:03.000000Z")]


def test_node_with_no_resolvable_timestamp_is_undated_not_dropped():
    m = _m(1, "T1547.001", "Run Keys", "Persistence", ioc_id=5)
    chain = build_attack_chain(
        "CASE-2026-0001",
        mappings=[m],
        refs_by_mapping={1: [("Disk_Registry_Entries", 7)]},
        timestamps_by_ref={("Disk_Registry_Entries", 7): None},  # null key_last_write
    )
    assert chain.nodes == []
    assert len(chain.undated_nodes) == 1
    assert chain.undated_nodes[0].technique_id == "T1547.001"
    assert chain.undated_nodes[0].corroboration == 1  # category still counts


# ---------------------------------------------------------------- thin / empty
def test_zero_node_chain():
    chain = build_attack_chain(
        "CASE-2026-0002", mappings=[], refs_by_mapping={}, timestamps_by_ref={},
    )
    assert chain.has_any_mappings is False
    assert chain.nodes == [] and chain.undated_nodes == []
    assert chain.tactics == [] and chain.span is None
    assert chain.total_span_human is None
    assert chain.disclaimer == CHAIN_DISCLAIMER


def test_zero_node_chain_still_carries_notes():
    note = ChainNote(component_key="PROCESS_HIDING_DISCREPANCY", points=8,
                     reason="psscan found 51 more process(es) than pslist.", finding_id=7)
    chain = build_attack_chain(
        "CASE-2026-0002", mappings=[], refs_by_mapping={}, timestamps_by_ref={},
        notes=[note],
    )
    assert chain.has_any_mappings is False
    assert len(chain.notes) == 1
    assert chain.notes[0].component_key == "PROCESS_HIDING_DISCREPANCY"


def test_one_node_chain_renders_fully():
    m = _m(1, "T1543.003", "Windows Service", "Persistence, Privilege Escalation",
           finding_id=30)
    chain = build_attack_chain(
        "CASE-2026-0001",
        mappings=[m],
        refs_by_mapping={1: [("Log_Events", 100)]},
        timestamps_by_ref={("Log_Events", 100): "2025-12-24T17:27:28.076794Z"},
    )
    assert chain.has_any_mappings is True
    assert len(chain.nodes) == 1
    node = chain.nodes[0]
    assert node.gap_from_previous is None          # nothing before it
    assert node.corroboration == 1
    assert chain.total_span_human == "single point in time"
    assert chain.tier_breakdown == {0: 0, 1: 1, 2: 0, 3: 0}
