"""Headless UI checks for the Stage 2 additions (offscreen Qt platform)."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.integrity_validator import VerificationPhase  # noqa: E402
from app.core.models import AcquisitionInput  # noqa: E402
from app.ui.evidence_panel import EvidencePanel  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402
from app.ui.workers import ImportWorker, VerifyWorker  # noqa: E402

ACQ = AcquisitionInput(acquisition_tool="dd", tool_version="8.32")


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


def test_evidence_panel_lists_imported_evidence(qapp, manager, case, make_file):
    src = make_file(20_000, name="mem.raw")
    manager.import_evidence(case.case_id, src, "RAM", ACQ)

    panel = EvidencePanel(manager)
    panel.set_case(case.case_id)

    assert panel._table.rowCount() == 1
    assert panel._table.item(0, 1).text() == "mem.raw"
    # column 2 is the analysis badge (added with "Analyze All"); 6 is verification
    assert panel._table.item(0, 2).text() == "Not analyzed"
    assert "OK" in panel._table.item(0, 6).text()


def test_import_worker_runs_and_emits_evidence(qapp, manager, case, make_file):
    src = make_file(30_000, name="disk.img")
    results = {}
    worker = ImportWorker(manager, case.case_id, src, "Disk", ACQ)
    worker.succeeded.connect(lambda ev: results.setdefault("ev", ev))
    worker.failed.connect(lambda m: results.setdefault("err", m))
    worker.progress.connect(lambda *a: results.setdefault("progressed", True))

    worker.run()  # synchronous

    assert "err" not in results
    assert results["ev"].file_name == "disk.img"
    assert results.get("progressed") is True


def test_import_worker_asks_before_importing_a_duplicate(qapp, manager, case, make_file):
    src = make_file(20_000, name="dup.raw")
    manager.import_evidence(case.case_id, src, "RAM", ACQ)

    seen = {}
    worker = ImportWorker(manager, case.case_id, src, "RAM", ACQ)
    worker.duplicate_found.connect(
        lambda info: (seen.setdefault("info", info),
                      worker.provide_duplicate_decision(True))
    )
    worker.succeeded.connect(lambda ev: seen.setdefault("ev", ev))
    worker.failed.connect(lambda m: seen.setdefault("err", m))
    worker.run()

    assert "err" not in seen
    assert seen["info"].evidence_id is not None
    assert seen["ev"].file_name == "dup (2).raw"


def test_import_worker_emits_cancelled_not_failed_on_decline(qapp, manager, case, make_file):
    src = make_file(20_000, name="dup.raw")
    manager.import_evidence(case.case_id, src, "RAM", ACQ)

    seen = {}
    worker = ImportWorker(manager, case.case_id, src, "RAM", ACQ)
    worker.duplicate_found.connect(lambda info: worker.provide_duplicate_decision(False))
    worker.succeeded.connect(lambda ev: seen.setdefault("ev", ev))
    worker.failed.connect(lambda m: seen.setdefault("err", m))
    worker.cancelled.connect(lambda: seen.setdefault("cancelled", True))
    worker.run()

    assert seen.get("cancelled") is True
    assert "err" not in seen and "ev" not in seen
    assert len(manager.list_evidence(case.case_id)) == 1


def test_verify_worker_reports_failure_on_tamper(qapp, manager, case, make_file):
    src = make_file(20_000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    # tamper
    import os as _os
    import stat as _stat
    from pathlib import Path

    stored = Path(ev.stored_path)
    _os.chmod(stored, _stat.S_IWUSR | _stat.S_IRUSR)
    stored.write_bytes(b"x" * 20_000)

    captured = {}
    worker = VerifyWorker(manager, ev.evidence_id, VerificationPhase.PRE_ANALYSIS)
    worker.finished_result.connect(lambda r: captured.setdefault("r", r))
    worker.run()

    assert captured["r"].passed is False
    assert captured["r"].expected_sha256 == ev.sha256


def test_evidence_detail_dialog_shows_finding_card(qapp, manager, case, make_file):
    from app.ui.evidence_detail_dialog import EvidenceDetailDialog
    from app.ui.finding_card import FindingCard

    src = make_file(15_000, name="mem.raw")
    ev = manager.import_evidence(case.case_id, src, "RAM", ACQ)

    dialog = EvidenceDetailDialog(manager, ev.evidence_id)
    cards = dialog.findChildren(FindingCard)
    assert len(cards) == 1
    assert cards[0]._finding.category == "INTEGRITY"
    assert cards[0]._finding.severity == "INFO"
    dialog.close()


def test_finding_card_expands_details(qapp, manager):
    from app.core.findings import Finding, FindingCategory, FindingSeverity
    from app.ui.finding_card import FindingCard

    card = FindingCard(
        Finding(
            case_id="CASE-2026-0001",
            category=FindingCategory.INTEGRITY,
            severity=FindingSeverity.CRITICAL,
            title="Verification failed: hash mismatch on mem.raw",
            summary="Integrity cannot be confirmed.",
            details={"expected_sha256": "aa", "actual_sha256": "bb"},
        ),
        start_expanded=True,
    )
    assert card._details.isVisibleTo(card)
    card._toggle.setChecked(False)
    assert not card._details.isVisibleTo(card)


def test_main_window_still_opens_with_tabs(qapp, manager):
    manager.create_case("Alpha", "", "inv")
    window = MainWindow(manager)
    window._dashboard._on_card_clicked(window._dashboard.visible_case_ids()[0])

    # tabText() returns the RAW text: "&&" is how a literal ampersand is
    # spelled, because a single "&" is a keyboard mnemonic and used to render
    # this tab as "Risk_MITRE" with an underlined M.
    tab_names = [window._detail._tabs.tabText(i).replace("&&", "&")
                 for i in range(window._detail._tabs.count())]
    assert tab_names == ["Overview", "Evidence", "Timeline", "IOCs",
                         "Risk & MITRE", "Report"]
    window.close()
