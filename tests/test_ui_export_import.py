"""Headless UI checks for the Stage 8 Part B export / import dialog flows."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import (  # noqa: E402
    QApplication,
    QFileDialog,
    QInputDialog,
    QLineEdit,
    QMessageBox,
    QWidget,
)

from app.core.case_manager import CaseManager  # noqa: E402
from app.db.connection import Database  # noqa: E402
from app.db.migrations import migrate  # noqa: E402
from app.ui import export_import as ei  # noqa: E402

PW = "hunter2hunter2"


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


@pytest.fixture()
def seeded_case(manager, seed_source_rows):
    case = manager.create_case("UI E/I", "", "inv")
    cid = case.case_id
    seed_source_rows(cid, "RAM", network=[
        dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
             remote_addr="8.8.8.8", remote_port=53, state="ESTABLISHED",
             source_plugin="windows.netstat", created_time="2026-08-24T10:00:00.000000Z")])
    manager.build_correlation(cid)
    manager.compute_risk(cid)
    return manager, cid


@pytest.fixture()
def dest(tmp_path):
    root = tmp_path / "dest"
    root.mkdir()
    db = Database(root / "cortexdf.db")
    migrate(db)
    yield CaseManager(db, root, actor="dest")
    db.close()


def _patch_dialogs(monkeypatch, *, save=None, open_=None, passphrases=None,
                   questions="yes", export_mode="full"):
    it = iter(passphrases or [])
    yes = QMessageBox.StandardButton.Yes
    no = QMessageBox.StandardButton.No
    monkeypatch.setattr(QFileDialog, "getSaveFileName",
                        staticmethod(lambda *a, **k: (save or "", "")))
    monkeypatch.setattr(QFileDialog, "getOpenFileName",
                        staticmethod(lambda *a, **k: (open_ or "", "")))
    monkeypatch.setattr(QInputDialog, "getText",
                        staticmethod(lambda *a, **k: (next(it, ""), True)))
    # export-mode picker: index 0 = metadata, 1 = full evidence
    _mode = 1 if export_mode == "full" else 0
    monkeypatch.setattr(QInputDialog, "getItem",
                        staticmethod(lambda *a, **k: (a[3][_mode], True)))
    monkeypatch.setattr(QMessageBox, "question",
                        staticmethod(lambda *a, **k: yes if questions == "yes" else no))
    monkeypatch.setattr(QMessageBox, "warning",
                        staticmethod(lambda *a, **k: yes if questions == "yes" else no))
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: None))
    monkeypatch.setattr(QMessageBox, "critical", staticmethod(lambda *a, **k: None))


def _finish(qapp, w, attr):
    worker = getattr(w, attr, None)
    if worker is not None:
        worker.wait()
    qapp.processEvents()   # deliver the queued succeeded/failed signal


def test_export_then_import_via_ui(qapp, seeded_case, dest, tmp_path, monkeypatch):
    src, cid = seeded_case
    bundle_path = str(tmp_path / f"{cid}.cortexdf")
    w = QWidget()

    _patch_dialogs(monkeypatch, save=bundle_path, passphrases=[PW, PW])
    ei.run_export_dialog(w, src, cid)
    _finish(qapp, w, "_export_worker")
    assert Path(bundle_path).exists()

    # import into the fresh destination
    imported = {}
    _patch_dialogs(monkeypatch, open_=bundle_path, passphrases=[PW])
    ei.run_import_dialog(w, dest, on_imported=lambda c: imported.setdefault("c", c))
    _finish(qapp, w, "_import_worker")

    assert imported.get("c") == cid
    assert dest.get_case(cid) is not None
    assert dest.risk_score(cid).total_score == src.risk_score(cid).total_score
    ok, _ = dest.verify_custody_chain()
    assert ok


def test_ui_import_rejects_tampered_bundle(qapp, seeded_case, dest, tmp_path, monkeypatch):
    src, cid = seeded_case
    bp = tmp_path / "x.cortexdf"
    w = QWidget()
    _patch_dialogs(monkeypatch, save=str(bp), passphrases=[PW, PW])
    ei.run_export_dialog(w, src, cid)
    _finish(qapp, w, "_export_worker")

    raw = bytearray(bp.read_bytes()); raw[-5] ^= 0xFF; bp.write_bytes(raw)

    crit = {"n": 0}
    monkeypatch.setattr(QFileDialog, "getOpenFileName",
                        staticmethod(lambda *a, **k: (str(bp), "")))
    monkeypatch.setattr(QMessageBox, "critical",
                        staticmethod(lambda *a, **k: crit.__setitem__("n", crit["n"] + 1)))
    monkeypatch.setattr(QInputDialog, "getText",
                        staticmethod(lambda *a, **k: (PW, True)))
    ei.run_import_dialog(w, dest)
    assert crit["n"] >= 1                       # rejected
    assert dest.list_cases(include_archived=True) == []


def test_ui_export_button_present_on_report_panel(qapp, seeded_case):
    from app.ui.report_panel import ReportPanel
    src, cid = seeded_case
    panel = ReportPanel(src, cid)
    assert panel._export_btn.isEnabled()
    assert "cortexdf" in panel._export_btn.text().lower()


def test_ui_import_button_present_on_main_window(qapp, manager):
    from app.ui.main_window import MainWindow
    manager.create_case("x", "", "i")
    win = MainWindow(manager)
    assert win._import_btn.text() == "New Case from .cortexdf"
    win.close()


def test_metadata_import_degrades_analysis_panel_gracefully(qapp, seeded_case, dest, tmp_path, monkeypatch):
    src, cid = seeded_case
    bp = str(tmp_path / f"{cid}.cortexdf")
    w = QWidget()
    _patch_dialogs(monkeypatch, save=bp, passphrases=[PW, PW], export_mode="metadata")
    ei.run_export_dialog(w, src, cid)
    _finish(qapp, w, "_export_worker")

    _patch_dialogs(monkeypatch, open_=bp, passphrases=[PW])
    ei.run_import_dialog(w, dest)
    _finish(qapp, w, "_import_worker")

    ev = dest.list_evidence(cid, include_archived=True)[0]
    assert dest.evidence_file_available(ev.evidence_id) is False

    from app.ui.ram_analysis_panel import RamAnalysisPanel
    panel = RamAnalysisPanel(dest, ev.evidence_id)
    assert not panel._run_btn.isEnabled()
    assert "not available on this machine" in panel._status.text()
