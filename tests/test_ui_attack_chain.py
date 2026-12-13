"""Headless UI checks for the "Attack chain" sub-view of the Risk & MITRE tab."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication, QLabel  # noqa: E402

from app.core.attack_chain import CHAIN_DISCLAIMER  # noqa: E402
from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.attack_chain_view import AttackChainView, _CorroborationBadge, _StepCard  # noqa: E402
from app.ui.risk_panel import RiskPanel  # noqa: E402

LOG_TAG = "CortexDF/LogAnalyzer"

# language that would imply causation rather than sequence -- must never appear
_CAUSAL_PHRASES = ("led to", "leads to", "caused", "causes", "resulting in",
                   "results in", "because of this", "which led", "consequently")


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def _all_text(widget) -> str:
    return " ".join(
        lbl.text() for lbl in widget.findChildren(QLabel) if lbl.text()
    ).lower()


def _settle(qapp, view):
    """The chain build (with the corroboration search) runs on a QThread."""
    for _ in range(50):
        w = getattr(view, "_worker", None)
        if w is None:
            break
        w.wait(2000)
        qapp.processEvents()
    qapp.processEvents()


@pytest.fixture()
def one_node_case(manager, seed_source_rows):
    case = manager.create_case("ui-chain-one", "", "inv")
    cid = case.case_id
    eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7045, summary="service installed",
             timestamp="2025-12-24T17:27:28.076794Z")])
    rid = manager.db.query_one(
        "SELECT id FROM Log_Events WHERE evidence_id = ?", (eid,))["id"]
    f = manager._findings.add(Finding(
        case_id=cid, evidence_id=eid, category=FindingCategory.LOG,
        severity=FindingSeverity.INFO, title="Service creation: 1 matching event(s)",
        details={"rule": "service_created", "match_count": 1}, source_reference=LOG_TAG))
    manager._finding_sources.add_many(f.finding_id, "Log_Events", [rid])
    # a psscan/pslist discrepancy -> a note, not a node
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.RAM, severity=FindingSeverity.WARNING,
        title="psscan found 10 more process(es) than pslist", details={},
        source_reference="CortexDF/RamAnalyzer"))
    manager.compute_risk(cid)
    return manager, cid


def test_zero_node_state_is_informative_not_broken(qapp, manager):
    case = manager.create_case("ui-chain-zero", "", "inv")
    view = AttackChainView(manager, case.case_id)
    _settle(qapp, view)
    txt = _all_text(view)
    assert "no mitre-mapped signals found in this case yet" in txt
    assert CHAIN_DISCLAIMER.lower() in txt          # disclaimer still shown
    for phrase in _CAUSAL_PHRASES:
        assert phrase not in txt


def test_one_node_renders_a_step_card_with_badge_and_disclaimer(qapp, one_node_case):
    m, cid = one_node_case
    view = AttackChainView(m, cid)
    _settle(qapp, view)

    cards = view.findChildren(_StepCard)
    assert len(cards) == 1
    badges = view.findChildren(_CorroborationBadge)
    assert len(badges) == 1
    assert "1/3 sources" in badges[0].text()

    txt = _all_text(view)
    assert CHAIN_DISCLAIMER.lower() in txt
    assert "t1543.003" in txt
    assert "single point in time" in txt
    # the psscan/pslist note is present, outside the chain
    assert "process(es) than pslist" in txt
    for phrase in _CAUSAL_PHRASES:
        assert phrase not in txt


def test_corroboration_badge_uses_neutral_not_severity_colour(qapp):
    badge = _CorroborationBadge(2, "Corroborated (2 sources)")
    p = theme.palette()
    style = badge.styleSheet()
    assert p.tag_fg in style and p.tag_bg in style
    # must NOT borrow the Finding severity palette
    assert theme.severity_color("WARNING") not in style
    assert theme.severity_color("CRITICAL") not in style


def test_attack_chain_tab_present_on_risk_panel(qapp, one_node_case):
    m, cid = one_node_case
    panel = RiskPanel(m, cid)
    # tabText() returns the RAW text, in which "&&" is how a literal ampersand
    # is spelled -- a single "&" would be a keyboard mnemonic and would render
    # as "MITRE ATTCK" with an underlined C, which is what it used to do.
    raw = [panel._tabs.tabText(i) for i in range(panel._tabs.count())]
    assert "MITRE ATT&&CK" in raw, raw
    shown = [name.replace("&&", "&") for name in raw]
    assert shown == ["Score breakdown", "MITRE ATT&CK", "Attack chain",
                     "AI Explanation"]
    # switching case propagates
    _settle(qapp, panel._chain_view)
    panel.set_case(None)
    assert panel._chain_view._case_id is None


@pytest.fixture()
def rich_ui_case(manager, seed_source_rows):
    case = manager.create_case("ui-chain-rich", "", "inv")
    cid = case.case_id
    eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="Security",
             windows_event_id=4104, summary="ps", timestamp="2026-03-01T08:00:00.000000Z"),
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7045, summary="svc", timestamp="2026-03-20T08:00:00.000000Z"),
    ])
    rows = [r["id"] for r in manager.db.query_all(
        "SELECT id FROM Log_Events WHERE evidence_id = ? ORDER BY id", (eid,))]
    for rule, title, rid in (
        ("powershell_execution", "PowerShell execution: 1 matching event(s)", rows[0]),
        ("service_created", "Service creation: 1 matching event(s)", rows[1]),
    ):
        f = manager._findings.add(Finding(
            case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
            title=title, details={"rule": rule, "match_count": 1}, source_reference=LOG_TAG))
        manager._finding_sources.add_many(f.finding_id, "Log_Events", [rid])
    manager.compute_risk(cid)
    return manager, cid


def test_rich_chain_shows_ordered_cards_and_gap_chip(qapp, rich_ui_case):
    m, cid = rich_ui_case
    view = AttackChainView(m, cid)
    _settle(qapp, view)
    cards = view.findChildren(_StepCard)
    assert len(cards) == 2
    txt = _all_text(view)
    assert "19 days later" in txt or "3 weeks later" in txt   # the gap chip
    assert "2 mapped steps across" in txt
    for phrase in _CAUSAL_PHRASES:
        assert phrase not in txt


@pytest.fixture()
def corroborated_case(manager):
    """A T1059.001 node whose corroboration search finds RAM + Disk evidence."""
    from app.core.analysis import AnalysisRun, AnalyzerType
    from app.core.models import AcquisitionInput, DiskPrefetchEntry, LogEvent, RamProcess

    case = manager.create_case("ui-corrob", "", "inv")
    cid = case.case_id
    ev = {}
    for kind, atype in (("Logs", AnalyzerType.LOG), ("RAM", AnalyzerType.RAM),
                        ("Disk", AnalyzerType.DISK)):
        p = manager.data_root.parent / f"c_{kind}.bin"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(kind.encode() * 40)
        e = manager.import_evidence(cid, p, kind, AcquisitionInput())
        r = manager._runs.start(AnalysisRun(
            case_id=cid, evidence_id=e.evidence_id, analyzer_type=atype,
            tool_name="t", started_at="2026-01-01T00:00:00.000000Z"))
        ev[kind] = (e.evidence_id, r.run_id)
    T = "2026-05-01T12:00:00.000000Z"
    T_IN = "2026-05-01T12:05:00.000000Z"
    with manager.db.transaction():
        manager._logs.add_events([LogEvent(
            evidence_id=ev["Logs"][0], run_id=ev["Logs"][1], source="SYSMON",
            channel_or_log="Microsoft-Windows-Sysmon/Operational", windows_event_id=1,
            summary="pc", timestamp=T,
            details={"Image": r"C:\Windows\System32\powershell.exe"})])
        manager._ram.add_processes([RamProcess(
            evidence_id=ev["RAM"][0], run_id=ev["RAM"][1], pid=1, ppid=0,
            process_name="powershell.exe", source_plugin="windows.pslist",
            create_time=T_IN)])
        manager._disk.add_prefetch_entries([DiskPrefetchEntry(
            evidence_id=ev["Disk"][0], run_id=ev["Disk"][1],
            source_file="POWERSHELL.EXE-A.pf", executable_name="POWERSHELL.EXE",
            run_count=1, last_run_time=T_IN)])
    lid = manager.db.query_one("SELECT id FROM Log_Events LIMIT 1")["id"]
    f = manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
        title="PowerShell execution: 1 matching event(s)",
        details={"rule": "powershell_execution", "match_count": 1}, source_reference=LOG_TAG))
    manager._finding_sources.add_many(f.finding_id, "Log_Events", [lid])
    manager.compute_risk(cid)
    return manager, cid


def test_triggering_and_corroborating_evidence_render_in_distinct_sections(qapp, corroborated_case):
    m, cid = corroborated_case
    view = AttackChainView(m, cid)
    _settle(qapp, view)
    card = view.findChildren(_StepCard)[0]
    card._toggle.setChecked(True)                 # expand the evidence area

    labels = [lbl.text() for lbl in card.findChildren(QLabel) if lbl.text()]
    joined = " || ".join(labels)

    # two clearly separate, labelled sub-sections
    assert any("Triggering evidence" in t for t in labels)
    assert any("Additional evidence found nearby" in t and "±10 minutes" in t
               for t in labels)
    # the mandatory one-line explanation near the corroborating section
    assert any("not part of the original detection" in t for t in labels)

    # never merged: the trigger section names Log_Events, the corroborating
    # section names RAM/Disk -- in DIFFERENT labels
    trig_lbl = next(t for t in labels if "Triggering evidence" in t)
    # find the label that lists the trigger rows (mono block after the header)
    idx = labels.index(trig_lbl)
    trig_block = labels[idx + 1]
    assert "Log_Events" in trig_block
    corr_block = next(t for t in labels
                      if "RAM_Processes" in t or "Disk_Prefetch_Entries" in t)
    assert "searched for" in corr_block
    assert trig_block != corr_block

    # badge shows the search contribution and score reached 3
    badge = card.findChildren(_CorroborationBadge)[0]
    assert "3/3 sources" in badge.text()
    assert "by search" in badge.text()

    for phrase in _CAUSAL_PHRASES:
        assert phrase not in joined.lower()


def test_step_card_full_detail_dialog_reuses_drill_through(qapp, one_node_case, monkeypatch):
    m, cid = one_node_case
    view = AttackChainView(m, cid)
    _settle(qapp, view)
    card = view.findChildren(_StepCard)[0]

    captured = {}

    class _FakeDialog:
        def __init__(self, manager, title, body, parent=None):
            captured["title"], captured["body"] = title, body

        def exec(self):
            return 0

    import app.ui.risk_panel as rp
    monkeypatch.setattr(rp, "_EvidenceDialog", _FakeDialog)
    card._open_full_detail()

    assert "T1543.003" in captured["title"]
    assert "Corroboration:" in captured["body"]
    assert "TRIGGERING EVIDENCE" in captured["body"]
    for phrase in _CAUSAL_PHRASES:
        assert phrase not in captured["body"].lower()
