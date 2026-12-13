"""Per-evidence analysis status, "Analyze All Evidence", and the
incomplete-picture notice on the case-level views.

Reproduced first (tests/../scratchpad repro): in a case with a RAM and a Disk
item where only the RAM one was ever analysed, correlation ran over BOTH items
and the Disk one contributed nothing -- because it had no results, not because
correlation was wrong. Nothing in the Evidence list or the case-level views
said so; that is what these tests cover.
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.models import AcquisitionInput  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.evidence_panel import EvidencePanel  # noqa: E402
from app.ui.incomplete_notice import IncompleteAnalysisNotice  # noqa: E402
from app.ui.ioc_panel import IocPanel  # noqa: E402
from app.ui.risk_panel import RiskPanel  # noqa: E402
from app.ui.timeline_panel import TimelinePanel  # noqa: E402
from app.ui.workers import AnalyzeAllWorker  # noqa: E402
from tests._synth_ext import build_ext4  # noqa: E402
from tests.conftest import FakeVolatilityRunner  # noqa: E402

_COL_ANALYSIS = 2


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture()
def two_item_case(manager, tmp_path):
    """A RAM item and a Disk item; neither analysed yet."""
    case = manager.create_case("multi evidence", "", "inv")
    mem = tmp_path / "memory.raw"
    mem.write_bytes(os.urandom(4096))
    ram = manager.import_evidence(case.case_id, mem, "RAM", AcquisitionInput())
    img = tmp_path / "linux.img"
    img.write_bytes(build_ext4(hello_name="dropper.sh"))
    disk = manager.import_evidence(case.case_id, img, "Disk", AcquisitionInput())
    manager._ram_analyzer.runner = FakeVolatilityRunner()
    return manager, case.case_id, ram, disk


# -- status API ------------------------------------------------------------

def test_status_tracks_each_evidence_item_separately(two_item_case):
    m, cid, ram, disk = two_item_case
    assert m.evidence_analysis_status(ram.evidence_id) == "NOT_ANALYZED"
    assert m.evidence_analysis_status(disk.evidence_id) == "NOT_ANALYZED"
    st = m.case_analysis_status(cid)
    assert (st["total"], st["analyzed"], st["pending"], st["complete"]) == (2, 0, 2, False)

    m.run_ram_analysis(ram.evidence_id)
    assert m.evidence_analysis_status(ram.evidence_id) == "ANALYZED"
    assert m.evidence_analysis_status(disk.evidence_id) == "NOT_ANALYZED"
    st = m.case_analysis_status(cid)
    assert (st["analyzed"], st["pending"], st["complete"]) == (1, 1, False)

    m.run_disk_analysis(disk.evidence_id)
    st = m.case_analysis_status(cid)
    assert (st["analyzed"], st["pending"], st["complete"]) == (2, 0, True)


def test_failed_analysis_reads_as_failed_not_as_never_started(manager, tmp_path):
    case = manager.create_case("failure", "", "inv")
    img = tmp_path / "usb.img"          # FAT32: recognised, nothing analysable
    boot = bytearray(512)
    boot[0] = 0xEB
    boot[0x52:0x5A] = b"FAT32   "
    boot[510:512] = b"\x55\xaa"
    img.write_bytes(bytes(boot) + b"\x00" * 65536)
    ev = manager.import_evidence(case.case_id, img, "Disk", AcquisitionInput())
    assert manager.evidence_analysis_status(ev.evidence_id) == "NOT_ANALYZED"
    manager.run_disk_analysis(ev.evidence_id)      # runs, produces no rows
    assert manager.evidence_analysis_status(ev.evidence_id) == "FAILED"
    assert manager.case_analysis_status(case.case_id)["failed"] == 1


def test_notice_text_appears_and_clears(two_item_case):
    m, cid, ram, disk = two_item_case
    assert "2 of 2 evidence items" in m.unanalyzed_notice(cid)
    m.run_ram_analysis(ram.evidence_id)
    assert "1 of 2 evidence items" in m.unanalyzed_notice(cid)
    m.run_disk_analysis(disk.evidence_id)
    assert m.unanalyzed_notice(cid) is None


# -- Analyze All -----------------------------------------------------------

def test_analyze_all_processes_only_the_unanalyzed_ones(two_item_case):
    m, cid, ram, disk = two_item_case
    m.run_ram_analysis(ram.evidence_id)             # one already done

    seen = []
    results = m.analyze_all_evidence(cid, progress=lambda d, t, msg: seen.append(msg))
    by_id = {r["evidence_id"]: r for r in results}
    assert by_id[ram.evidence_id]["status"] == "skipped"
    assert by_id[ram.evidence_id]["detail"] == "already analysed"
    assert by_id[disk.evidence_id]["status"] == "done"
    assert m.case_analysis_status(cid)["complete"] is True
    assert seen and any("Disk" in s for s in seen)

    # and the second item's data now reaches the case-level views
    m.build_correlation(cid)
    assert any(i.value == "/dropper.sh" for i in m.list_iocs(cid))


def test_analyze_all_keeps_going_when_one_item_fails(two_item_case, monkeypatch):
    m, cid, ram, disk = two_item_case

    def boom(evidence_id, **kw):
        raise RuntimeError("analyzer exploded")

    monkeypatch.setattr(m, "run_ram_analysis", boom)
    results = m.analyze_all_evidence(cid)
    by_id = {r["evidence_id"]: r for r in results}
    assert by_id[ram.evidence_id]["status"] == "failed"
    assert "analyzer exploded" in by_id[ram.evidence_id]["detail"]
    assert by_id[disk.evidence_id]["status"] == "done"      # not aborted


def test_analyze_all_worker_runs_synchronously(qapp, two_item_case):
    m, cid, _ram, _disk = two_item_case
    got = {}
    worker = AnalyzeAllWorker(m, cid)
    worker.succeeded.connect(lambda r: got.setdefault("results", r))
    worker.failed.connect(lambda e: got.setdefault("error", e))
    worker.run()
    assert "error" not in got
    assert {r["status"] for r in got["results"]} == {"done"}


# -- UI --------------------------------------------------------------------

def test_evidence_list_shows_a_badge_per_item(qapp, two_item_case):
    m, cid, ram, _disk = two_item_case
    panel = EvidencePanel(m)
    panel.set_case(cid)
    badges = {panel._table.item(r, 1).text(): panel._table.item(r, _COL_ANALYSIS).text()
              for r in range(panel._table.rowCount())}
    assert badges == {"memory.raw": "Not analyzed", "linux.img": "Not analyzed"}
    assert panel.pending_count() == 2
    assert "(2)" in panel._analyze_all_btn.text() and panel._analyze_all_btn.isEnabled()

    m.run_ram_analysis(ram.evidence_id)
    panel.refresh()
    badges = {panel._table.item(r, 1).text(): panel._table.item(r, _COL_ANALYSIS).text()
              for r in range(panel._table.rowCount())}
    assert badges["memory.raw"] == "Analyzed"
    assert badges["linux.img"] == "Not analyzed"
    assert panel.pending_count() == 1


def test_evidence_list_can_filter_to_unanalyzed(qapp, two_item_case):
    m, cid, ram, _disk = two_item_case
    m.run_ram_analysis(ram.evidence_id)
    panel = EvidencePanel(m)
    panel.set_case(cid)
    combo = panel._filter._combos["analysis"]
    combo.setCurrentIndex(combo.findData("NOT_ANALYZED"))
    assert panel._table.rowCount() == 1
    assert panel._table.item(0, 1).text() == "linux.img"


def test_analyze_all_button_disables_once_everything_is_analysed(qapp, two_item_case):
    m, cid, _ram, _disk = two_item_case
    m.analyze_all_evidence(cid)
    panel = EvidencePanel(m)
    panel.set_case(cid)
    assert panel.pending_count() == 0
    assert not panel._analyze_all_btn.isEnabled()


@pytest.mark.parametrize("panel_cls", [TimelinePanel, IocPanel, RiskPanel])
def test_case_level_views_warn_while_evidence_is_unanalysed(qapp, two_item_case, panel_cls):
    m, cid, ram, disk = two_item_case
    m.run_ram_analysis(ram.evidence_id)
    m.build_correlation(cid)

    panel = panel_cls(m, cid)
    notice = panel.findChild(IncompleteAnalysisNotice)
    assert notice.isVisible() or notice.label.text()          # shown (offscreen)
    assert "1 of 2 evidence items" in notice.label.text()
    assert "don't include them" in notice.label.text()

    # dismissed for this view...
    notice._on_dismiss()
    assert notice.is_dismissed
    panel.set_case(cid)
    assert not notice.isVisible()

    # ...but the moment the number changes, it is a different statement again
    m.run_disk_analysis(disk.evidence_id)
    panel.set_case(cid)
    assert notice.label.text() == "" or not notice.isVisible()
    assert m.unanalyzed_notice(cid) is None
