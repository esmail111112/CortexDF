"""Disk panel for a Linux (ext4) image: the Files tab carries the listing and
the Windows-only tabs ($MFT / Prefetch / Registry) are hidden."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.models import AcquisitionInput  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.disk_analysis_panel import DiskAnalysisPanel  # noqa: E402
from tests._synth_ext import build_ext4  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def test_ext_image_shows_files_tab_and_hides_windows_tabs(qapp, manager, tmp_path):

    img = tmp_path / "linux.img"
    img.write_bytes(build_ext4())
    case = manager.create_case("ui ext", "", "inv")
    ev = manager.import_evidence(case.case_id, img, "Disk", AcquisitionInput())
    manager.run_disk_analysis(ev.evidence_id)

    panel = DiskAnalysisPanel(manager, ev.evidence_id)
    tabs = panel._tabs
    visible = {tabs.tabText(i): tabs.isTabVisible(i) for i in range(tabs.count())}
    assert visible == {"MFT entries": False, "Prefetch": False, "Registry": False,
                       "Files (ext)": True, "Runs / audit": True}
    cells, total = panel._fs_pager("", {}, 0, 200)
    assert total == 5
    assert [c[2] for c in cells] == ["/big.bin", "/etc", "/etc/passwd", "/hello.txt", "/link"]
    cells, total = panel._fs_pager("", {"type": "symlink"}, 0, 200)
    assert total == 1 and cells[0][12] == "/etc/passwd"
    panel.deleteLater()
