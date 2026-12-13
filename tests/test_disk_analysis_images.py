"""Disk analysis of whole images through the real pipeline (CaseManager ->
import -> PRE_ANALYSIS gate -> DiskAnalyzer with ImageArtifacts): ext4 file
listing, split E01 sets (import, custody, integrity), and the one-clear-finding
behaviour for images that cannot be analysed."""

from __future__ import annotations

import os
import stat

import pytest

from app.core.case_manager import EvidenceNotReadyError
from app.core.evidence_importer import EvidenceImportError
from app.core.events import CustodyEventType
from app.core.findings import FindingCategory, FindingSeverity
from app.core.models import AcquisitionInput
from tests._synth_ewf import write_ewf
from tests._synth_ext import build_ext4

FAT32_BOOT = bytearray(512)
FAT32_BOOT[0] = 0xEB
FAT32_BOOT[11:14] = b"\x00\x02\x08"
FAT32_BOOT[0x52:0x5A] = b"FAT32   "
FAT32_BOOT[510:512] = b"\x55\xaa"


def _import(manager, path):
    case = manager.create_case("disk images", "", "inv")
    return manager.import_evidence(case.case_id, path, "Disk",
                                   AcquisitionInput(acquisition_tool="test"))


def _active_disk(manager, ev, severity=None):
    return [f for f in manager.evidence_findings(ev.evidence_id, include_superseded=False)
            if f.category == FindingCategory.DISK
            and (severity is None or f.severity == severity)]


def _runs(manager, ev):
    return {r.plugin_or_module: r.status for r in manager.analysis_runs(ev.evidence_id, "DISK")}


def test_ext4_image_is_listed_and_windows_modules_do_not_run(manager, tmp_path):
    img = tmp_path / "linux.img"
    img.write_bytes(build_ext4())
    ev = _import(manager, img)
    s = manager.run_disk_analysis(ev.evidence_id)

    assert [(o.module, o.status, o.row_count) for o in s.outcomes] == [("filesystem", "COMPLETED", 5)]
    assert _runs(manager, ev) == {"volume": "COMPLETED", "filesystem": "COMPLETED"}
    assert manager.disk_fs_count(ev.evidence_id) == 5
    assert manager.disk_fs_count(ev.evidence_id, file_type="dir") == 1
    assert manager.disk_mft_count(ev.evidence_id) == 0
    (link,) = manager.disk_fs_page(ev.evidence_id, file_type="symlink")
    assert link.link_target == "/etc/passwd"
    assert [e.full_path for e in manager.disk_fs_page(ev.evidence_id, text="passwd")] == ["/etc/passwd"]
    assert manager.has_disk_analysis(ev.evidence_id)

    assert not _active_disk(manager, ev, FindingSeverity.WARNING)
    titles = [f.title for f in _active_disk(manager, ev)]
    assert any("ext4" in t and t.startswith("Disk image:") for t in titles)
    assert any("listed 5 files and directories (ext4)" in t for t in titles)
    assert s.layout["scheme"] == "none"


def test_split_e01_is_imported_as_one_evidence_item_and_analysed(manager, tmp_path):
    e01 = write_ewf(tmp_path / "src", "linux", build_ext4(), segments=3, sectors_per_chunk=8)
    ev = _import(manager, e01)

    segs = manager.evidence_segments(ev.evidence_id)
    assert [(s.segment_number, s.file_name) for s in segs] == [(2, "linux.E02"), (3, "linux.E03")]
    for s in segs:
        assert os.path.isfile(s.stored_path)
        assert not os.stat(s.stored_path).st_mode & stat.S_IWUSR   # read-only like the original
        assert os.path.dirname(s.stored_path) == os.path.dirname(ev.stored_path)
    imported = [e for e in manager.evidence_custody_events(ev.evidence_id)
                if e.event_type == CustodyEventType.EVIDENCE_IMPORTED]
    assert "split EWF image, 3 segments" in imported[0].result
    assert segs[0].sha256 in imported[0].result

    s = manager.run_disk_analysis(ev.evidence_id)
    assert [(o.module, o.row_count) for o in s.outcomes] == [("filesystem", 5)]
    assert s.layout["container"] == "ewf"
    assert s.layout["ewf_segments"] == ["linux.E01", "linux.E02", "linux.E03"]
    verified = [e for e in manager.evidence_custody_events(ev.evidence_id)
                if e.event_type == CustodyEventType.EVIDENCE_VERIFIED]
    assert "further EWF segments verified=2" in verified[-1].result


def test_incomplete_e01_set_is_refused_at_import(manager, tmp_path):
    e01 = write_ewf(tmp_path / "src", "linux", build_ext4(), segments=2, sectors_per_chunk=8)
    (tmp_path / "src" / "linux.E02").unlink()
    case = manager.create_case("incomplete", "", "inv")
    with pytest.raises(EvidenceImportError, match=r"linux\.E02"):
        manager.import_evidence(case.case_id, e01, "Disk", AcquisitionInput())
    assert manager.list_evidence(case.case_id) == []
    assert not any((manager.data_root / case.case_id / "evidence" / "original").glob("*"))


def test_tampered_segment_blocks_analysis(manager, tmp_path):
    e01 = write_ewf(tmp_path / "src", "linux", build_ext4(), segments=2, sectors_per_chunk=8)
    ev = _import(manager, e01)
    (seg,) = manager.evidence_segments(ev.evidence_id)
    os.chmod(seg.stored_path, stat.S_IWUSR | stat.S_IRUSR)
    with open(seg.stored_path, "r+b") as fh:
        fh.seek(200)
        fh.write(b"\x00TAMPERED\x00")

    with pytest.raises(EvidenceNotReadyError):
        manager.run_disk_analysis(ev.evidence_id)
    crit = [f for f in manager.evidence_findings(ev.evidence_id)
            if f.category == FindingCategory.INTEGRITY and f.severity == FindingSeverity.CRITICAL]
    assert crit and crit[-1].title == "Verification failed: EWF segment linux.E02 hash mismatch"
    assert manager.analysis_runs(ev.evidence_id, "DISK") == []


def test_missing_segment_after_import_blocks_analysis(manager, tmp_path):
    e01 = write_ewf(tmp_path / "src", "linux", build_ext4(), segments=2, sectors_per_chunk=8)
    ev = _import(manager, e01)
    (seg,) = manager.evidence_segments(ev.evidence_id)
    os.replace(seg.stored_path, tmp_path / "moved_away.E02")
    with pytest.raises(EvidenceNotReadyError):
        manager.run_disk_analysis(ev.evidence_id)
    crit = [f for f in manager.evidence_findings(ev.evidence_id)
            if f.category == FindingCategory.INTEGRITY and f.severity == FindingSeverity.CRITICAL]
    assert crit[-1].title == "Verification failed: EWF segment linux.E02 missing"


def test_fat32_image_gives_one_clear_warning_and_no_module_runs(manager, tmp_path):
    img = tmp_path / "usb.img"
    img.write_bytes(bytes(FAT32_BOOT) + b"\x00" * (1 << 20))
    ev = _import(manager, img)
    s = manager.run_disk_analysis(ev.evidence_id)

    assert s.outcomes == []
    assert s.problem.startswith("This image contains the whole image")
    assert _runs(manager, ev) == {"volume": "COMPLETED"}
    (warn,) = _active_disk(manager, ev, FindingSeverity.WARNING)
    assert warn.title == "Disk analysis: unsupported filesystem (FAT32)"
    assert "FAT32 filesystem" in warn.summary
    assert "supports NTFS" in warn.summary and "ext2/3/4" in warn.summary
    assert "What to do:" in warn.summary

    manager.run_disk_analysis(ev.evidence_id)            # re-run: still exactly one
    assert len(_active_disk(manager, ev, FindingSeverity.WARNING)) == 1


def test_unrecognised_image_gives_one_clear_warning(manager, tmp_path):
    img = tmp_path / "blank.img"
    img.write_bytes(b"\x00" * (1 << 20))
    ev = _import(manager, img)
    s = manager.run_disk_analysis(ev.evidence_id)
    assert s.outcomes == []
    (warn,) = _active_disk(manager, ev, FindingSeverity.WARNING)
    assert warn.title == "Disk analysis: no partition table or known filesystem found"
    assert "What to do:" in warn.summary


def test_bitlocker_volume_is_named_with_the_fix(manager, tmp_path):
    img = tmp_path / "bl.img"
    img.write_bytes(b"\xeb\x58\x90-FVE-FS-" + b"\x00" * (1 << 20))
    ev = _import(manager, img)
    manager.run_disk_analysis(ev.evidence_id)
    (warn,) = _active_disk(manager, ev, FindingSeverity.WARNING)
    assert "BitLocker" in warn.title and "manage-bde" in warn.summary


def test_unreadable_container_is_one_failed_step_with_the_fix(manager, tmp_path):
    img = tmp_path / "vm.vmdk"
    img.write_bytes(b"KDMV" + b"\x00" * 8192)
    ev = _import(manager, img)
    s = manager.run_disk_analysis(ev.evidence_id)
    assert s.outcomes == [] and "qemu-img" in s.problem
    assert _runs(manager, ev) == {"volume": "FAILED"}
    (warn,) = _active_disk(manager, ev, FindingSeverity.WARNING)
    assert warn.title == "Disk analysis: the disk image could not be opened"
    assert "qemu-img convert" in warn.summary


def test_completion_message_explains_nothing_ran(manager, tmp_path):
    from app.ui.disk_analysis_panel import DiskAnalysisPanel

    img = tmp_path / "usb.img"
    img.write_bytes(bytes(FAT32_BOOT) + b"\x00" * 65536)
    ev = _import(manager, img)
    msg = DiskAnalysisPanel._completion_message(manager.run_disk_analysis(ev.evidence_id))
    assert msg.startswith("No analysis module could run") and "FAT32" in msg
