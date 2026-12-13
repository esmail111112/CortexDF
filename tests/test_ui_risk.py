"""Headless UI checks for the Stage 7 case-level "Risk & MITRE" panel."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.correlator import TOOL_TAG as CORRELATOR_TAG  # noqa: E402
from app.core.findings import Finding, FindingCategory, FindingSeverity  # noqa: E402
from app.core.ioc_extraction import IOC, IocType  # noqa: E402
from app.core.risk_engine import DISCLAIMER  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.finding_card import FindingCard  # noqa: E402
from app.ui.risk_panel import RiskPanel  # noqa: E402
from app.ui.workers import RiskWorker  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture()
def scored_case(manager):
    case = manager.create_case("UI risk", "", "inv")
    cid = case.case_id
    add = manager._findings.add
    add(Finding(case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.WARNING,
                title="security_tool_disabled: 1 matching event(s)",
                details={"rule": "security_tool_disabled", "match_count": 1},
                source_reference="CortexDF/LogAnalyzer"))
    add(Finding(case_id=cid, category=FindingCategory.IOC, severity=FindingSeverity.WARNING,
                title="IOC corroborated across sources: 9.9.9.9",
                details={"source_tables": ["RAM_Network_Connections", "Log_Events"]},
                source_reference=CORRELATOR_TAG))
    manager._iocs.add(IOC(case_id=cid, ioc_type=IocType.REGISTRY_PERSISTENCE_VALUE,
                          value=r"C:\evil.exe", source_count=1,
                          built_at="2026-09-02T00:00:00.000000Z",
                          last_seen="2026-08-24T10:00:00.000000Z"))
    return manager, cid


def test_panel_before_compute_shows_placeholder_and_disclaimer(qapp, manager):
    case = manager.create_case("empty risk", "", "inv")
    panel = RiskPanel(manager, case.case_id)
    assert panel._compute_btn.text() == "Compute Risk Score"
    assert panel._score_num.text() == "—"
    # the disclaimer is present and unmissable even before a score exists
    assert DISCLAIMER in panel._disclaimer.text()
    assert panel._disclaimer.isVisibleTo(panel)


def test_panel_populates_after_compute(qapp, scored_case):
    m, cid = scored_case
    m.compute_risk(cid)
    panel = RiskPanel(m, cid)

    assert panel._compute_btn.text() == "Recompute Risk Score"
    result = m.risk_score(cid)
    assert panel._score_num.text() == str(result.total_score)
    assert panel._band_lbl.text() == result.band

    # breakdown table: one row per component
    assert panel._components.table.rowCount() == len(m.risk_components(cid))
    # MITRE table: one row per mapping
    assert panel._mitre.table.rowCount() == len(m.mitre_mappings(cid))
    assert panel._mitre.table.item(0, 0).text().startswith("T")

    # summary findings surface in the shared FindingsSection
    cards = panel._findings_section.findChildren(FindingCard)
    cats = {c._finding.category for c in cards}
    assert FindingCategory.RISK in cats and FindingCategory.MITRE in cats


def test_disclaimer_shown_next_to_the_number(qapp, scored_case):
    m, cid = scored_case
    m.compute_risk(cid)
    panel = RiskPanel(m, cid)
    # banner holds both the number and the disclaimer
    assert panel._score_num.parent() is panel._banner
    assert panel._disclaimer.parent() is panel._banner
    assert DISCLAIMER in panel._disclaimer.text()


def test_component_drill_through_opens_evidence(qapp, scored_case):
    m, cid = scored_case
    m.compute_risk(cid)
    panel = RiskPanel(m, cid)
    # find the SECURITY_TOOL_DISABLED row
    for r in range(panel._components.table.rowCount()):
        if panel._components.table.item(r, 1).text() == "SECURITY_TOOL_DISABLED":
            panel._components.table.selectRow(r)
            break
    comp = next(c for c in m.risk_components(cid)
                if c.component_key == "SECURITY_TOOL_DISABLED")
    body = panel._component_body(comp)
    assert "SECURITY_TOOL_DISABLED" in body and "+25" in body
    assert f"Finding #{comp.finding_id}" in body


def test_risk_worker_runs_synchronously(qapp, scored_case):
    m, cid = scored_case
    captured = {}
    w = RiskWorker(m, cid)
    w.succeeded.connect(lambda s: captured.setdefault("s", s))
    w.failed.connect(lambda e: captured.setdefault("err", e))
    w.progress.connect(lambda *a: captured.setdefault("progressed", True))
    w.run()
    assert "err" not in captured
    assert captured["s"].total_score > 0
    assert captured.get("progressed") is True
