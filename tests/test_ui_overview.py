"""Headless UI checks for the triage-first Overview dashboard (Stage: additive).

Covers the happy path plus the states that must look intentional rather than
broken: not-yet-analysed, stale derived data, and a thin case. Also asserts the
existing case metadata / chain-of-custody content is still present, and that the
Risk Score banner is the *same* component the Risk & MITRE tab uses.
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication, QLabel  # noqa: E402

from app.core.correlator import TOOL_TAG as CORRELATOR_TAG  # noqa: E402
from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.core.ioc_extraction import IOC, IocType  # noqa: E402
from app.core.risk_engine import DISCLAIMER  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.finding_card import FindingCard  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402
from app.ui.overview_panel import OverviewPanel  # noqa: E402
from app.ui.risk_banner import RiskScoreBanner  # noqa: E402

LOG_TAG = "CortexDF/LogAnalyzer"


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def _all_text(widget) -> str:
    return " ".join(
        lbl.text() for lbl in widget.findChildren(QLabel) if lbl.text()
    ).lower()


def _settle(qapp, panel) -> None:
    """The attack-chain summary is built on a QThread (corroboration search)."""
    for _ in range(50):
        workers = list(getattr(panel, "_chain_workers", []))
        if not workers:
            break
        for w in workers:
            w.wait(2000)
        qapp.processEvents()
    qapp.processEvents()


# ----------------------------------------------------------------- fixtures
@pytest.fixture()
def thin_case(manager, seed_source_rows):
    """Risk computed, exactly one MITRE-mapped step, a couple of findings, no
    corroborated IOCs -- the shape of the real CASE-2026-0001."""
    case = manager.create_case("thin", "", "inv")
    cid = case.case_id
    eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7045, summary="service installed",
             timestamp="2026-03-20T08:00:00.000000Z")])
    rid = manager.db.query_one(
        "SELECT id FROM Log_Events WHERE evidence_id = ?", (eid,))["id"]
    f = manager._findings.add(Finding(
        case_id=cid, evidence_id=eid, category=FindingCategory.LOG,
        severity=FindingSeverity.INFO, title="Service creation: 1 matching event(s)",
        details={"rule": "service_created", "match_count": 1}, source_reference=LOG_TAG))
    manager._finding_sources.add_many(f.finding_id, "Log_Events", [rid])
    # correlation exists but nothing is cross-source-corroborated (like CASE-2026-0001)
    manager._iocs.add(IOC(case_id=cid, ioc_type=IocType.FILE_PATH, value=r"C:\svc.exe",
                          source_count=1, built_at="2026-03-20T09:00:00.000000Z"))
    manager.compute_risk(cid)
    return manager, cid


@pytest.fixture()
def full_case(manager, seed_source_rows):
    """Findings at several severities, a cross-source-corroborated IOC, and a
    two-step ATT&CK chain."""
    case = manager.create_case("full", "", "inv")
    cid = case.case_id
    eid = seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="Security",
             windows_event_id=4104, summary="ps",
             timestamp="2026-03-01T08:00:00.000000Z"),
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7045, summary="svc",
             timestamp="2026-03-20T08:00:00.000000Z"),
    ])
    rows = [r["id"] for r in manager.db.query_all(
        "SELECT id FROM Log_Events WHERE evidence_id = ? ORDER BY id", (eid,))]
    for rule, title, rid in (
        ("powershell_execution", "PowerShell execution: 1 matching event(s)", rows[0]),
        ("service_created", "Service creation: 1 matching event(s)", rows[1]),
    ):
        f = manager._findings.add(Finding(
            case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
            title=title, details={"rule": rule, "match_count": 1},
            source_reference=LOG_TAG))
        manager._finding_sources.add_many(f.finding_id, "Log_Events", [rid])

    # a CRITICAL and a WARNING finding for the "top findings" section
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.INTEGRITY, severity=FindingSeverity.CRITICAL,
        title="Verification failed: hash mismatch on mem.raw",
        summary="Integrity cannot be confirmed.", source_reference="CortexDF/IntegrityValidator"))
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.RAM, severity=FindingSeverity.WARNING,
        title="psscan found 4 more process(es) than pslist", details={},
        source_reference="CortexDF/RamAnalyzer"))

    # a cross-source-corroborated IOC (has a Stage-6 correlation Finding)
    manager._iocs.add(IOC(case_id=cid, ioc_type=IocType.IP_ADDRESS, value="9.9.9.9",
                          source_count=2, built_at="2026-03-02T00:00:00.000000Z"))
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.IOC, severity=FindingSeverity.WARNING,
        title="IOC corroborated across sources: 9.9.9.9",
        summary="Appears in RAM network + Windows logs.",
        details={"ioc_type": IocType.IP_ADDRESS, "value": "9.9.9.9",
                 "source_tables": ["RAM_Network_Connections", "Log_Events"]},
        source_reference=CORRELATOR_TAG))

    manager.compute_risk(cid)
    return manager, cid


# ----------------------------------------------------------------- tests
def test_not_analyzed_state_is_inviting_not_blank(qapp, manager):
    case = manager.create_case("fresh", "", "inv")
    panel = OverviewPanel(manager)
    panel.set_case(case.case_id)

    assert panel._not_analyzed.isVisibleTo(panel)
    assert not panel._dashboard.isVisibleTo(panel)
    txt = _all_text(panel._not_analyzed)
    assert "no triage summary yet" in txt
    assert "risk" in txt and "run" in txt          # tells them what to do
    # no findings/IOC/chain sections shown, and nothing crashed
    assert panel.findChildren(FindingCard) == []


def test_full_case_renders_every_section(qapp, full_case):
    m, cid = full_case
    panel = OverviewPanel(m)
    panel.set_case(cid)
    _settle(qapp, panel)

    assert panel._dashboard.isVisibleTo(panel)
    assert not panel._not_analyzed.isVisibleTo(panel)

    # risk banner populated with the real score + disclaimer
    result = m.risk_score(cid)
    assert panel._banner.score_num.text() == str(result.total_score)
    assert DISCLAIMER in panel._banner.disclaimer.text()

    # top findings: CRITICAL card first, capped
    cards = panel.findChildren(FindingCard)
    assert cards, "expected finding cards"
    assert cards[0]._finding.severity == FindingSeverity.CRITICAL

    # corroborated IOC summary
    txt = _all_text(panel)
    assert "9.9.9.9" in txt
    assert "corroborated across multiple evidence sources" in txt

    # attack-chain one-liner (shared phrasing with the Attack chain view)
    assert "2 mapped steps across" in txt


def test_view_all_findings_expands_in_place(qapp, manager, seed_source_rows):
    case = manager.create_case("many", "", "inv")
    cid = case.case_id
    for i in range(8):
        manager._findings.add(Finding(
            case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.WARNING,
            title=f"finding {i}", source_reference=LOG_TAG))
    manager._iocs.add(IOC(case_id=cid, ioc_type=IocType.IP_ADDRESS, value="1.1.1.1",
                          source_count=1, built_at="2026-03-02T00:00:00.000000Z"))
    manager.compute_risk(cid)

    panel = OverviewPanel(manager)
    panel.set_case(cid)
    _settle(qapp, panel)
    assert len(panel.findChildren(FindingCard)) == 5
    assert panel._findings_toggle.isVisibleTo(panel)

    panel._toggle_findings()
    assert len(panel.findChildren(FindingCard)) >= 8


def test_staleness_banner_shows_before_the_numbers(qapp, full_case):
    m, cid = full_case
    panel = OverviewPanel(m)
    panel.set_case(cid)
    _settle(qapp, panel)
    assert not panel._stale.isVisibleTo(panel)          # fresh right after compute

    # a later analysis run makes the derived data stale
    m.db.execute(
        "UPDATE Analysis_Runs SET finished_at = '2099-01-01T00:00:00.000000Z' "
        "WHERE run_id = (SELECT MIN(run_id) FROM Analysis_Runs)"
    )
    panel.refresh()
    _settle(qapp, panel)
    assert panel._stale.isVisibleTo(panel)
    assert "stale" in panel._stale.text().lower()
    # the dashboard is still shown (banner is a warning above it, not a blocker)
    assert panel._dashboard.isVisibleTo(panel)


def test_thin_case_looks_intentional(qapp, thin_case):
    m, cid = thin_case
    panel = OverviewPanel(m)
    panel.set_case(cid)
    _settle(qapp, panel)
    txt = _all_text(panel)

    # one mapped step, phrased cleanly
    assert "1 mapped step across" in txt
    # no corroborated IOCs -> an explaining line, not an empty box
    assert "no ioc appears across more than one evidence source" in txt
    # findings section names the (small) count rather than going blank
    assert "finding" in txt
    assert panel._dashboard.isVisibleTo(panel)


def test_case_metadata_and_custody_still_present(qapp, manager, full_case):
    m, cid = full_case
    window = MainWindow(m)
    # select the case
    window._dashboard._on_card_clicked(cid)

    detail = window._detail
    assert detail._id.text() == cid
    assert detail._investigator.text() == "inv"
    assert detail._created.text()
    assert detail._evidence_count.text() not in ("", "—")
    assert "custody" in detail._integrity.text().lower()
    assert detail._events.rowCount() > 0            # the custody log is still there
    # and the dashboard is on the same tab
    assert detail._overview.isVisibleTo(detail)
    window.close()


def test_risk_banner_is_the_shared_component(qapp, full_case):
    """The Overview must reuse the Risk & MITRE banner, not a second copy."""
    from app.ui.risk_panel import RiskPanel

    m, cid = full_case
    overview = OverviewPanel(m)
    overview.set_case(cid)
    risk = RiskPanel(m, cid)

    assert isinstance(overview._banner, RiskScoreBanner)
    assert isinstance(risk._banner, RiskScoreBanner)
    assert overview._banner.disclaimer.text() == risk._banner.disclaimer.text()
