"""End-to-end Disk Analysis against REAL disk images (the acceptance tests).

Deselected by default (marked ``integration``). Each test runs only when its
environment variable names an image; the image is imported through the normal
copy + hash pipeline (allow space and time for its size), then analysed through
``CaseManager.run_disk_analysis`` exactly as the app does.

    # any raw/dd/img or E01 disk image -- must produce results or ONE clear
    # explanation, never a raw dump repeated per module
    set CORTEXDF_TEST_DISK_IMAGE=D:\\images\\disk.raw

    # a Windows NTFS disk image: $MFT + Prefetch + Registry must all complete.
    # Reference: the public NPS "nps-2008-jean" image (Windows XP, split E01,
    # https://digitalcorpora.s3.amazonaws.com/corpora/drives/nps-2008-m57-jean/
    # nps-2008-jean.E01 and .E02 -- both files in the same folder)
    set CORTEXDF_TEST_WINDOWS_IMAGE=D:\\images\\nps-2008-jean.E01

    # a Linux ext2/3/4 disk image: the file listing must complete
    set CORTEXDF_TEST_EXT_IMAGE=D:\\images\\linux.img

    python -m pytest -m integration tests/test_disk_integration.py -s

Known-good results for nps-2008-jean (E01 + E02, CortexDF 1.0.2+):
    layout   EWF (2 segments), 10.0 GiB, MBR, NTFS partition #0 at 32,256
    mft      32,834 entries        prefetch 126 (all version 17)
    registry 121 values (4 Run keys) from SOFTWARE + 3 user NTUSER.DAT hives
If CORTEXDF_TEST_WINDOWS_IMAGE is that image, those exact counts are asserted.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from app.core.findings import FindingCategory, FindingSeverity
from app.core.models import AcquisitionInput

pytestmark = pytest.mark.integration

_ANY = os.environ.get("CORTEXDF_TEST_DISK_IMAGE")
_WIN = os.environ.get("CORTEXDF_TEST_WINDOWS_IMAGE")
_EXT = os.environ.get("CORTEXDF_TEST_EXT_IMAGE")
_JEAN_SHA256_E01 = "df3a995c7a594e0b"   # prefix; identifies the reference image


def _analyse(manager, image):
    assert Path(image).is_file(), f"image not found: {image}"
    case = manager.create_case("Disk integration", "real image", "integration")
    ev = manager.import_evidence(case.case_id, image, "Disk",
                                 AcquisitionInput(acquisition_tool="external",
                                                  source_description="integration test"))
    summary = manager.run_disk_analysis(
        ev.evidence_id, progress=lambda d, t, m: print(f"[{d}/{t}] {m}"))
    print(f"\nlayout: {summary.layout and summary.layout['summary']}")
    for o in summary.outcomes:
        print(f"  {o.module:10} {o.status:10} rows={o.row_count}  {o.error_message or ''}")
    for f in summary.findings:
        print(f"  [{f.severity}] {f.title}")
    return ev, summary


def _warnings(manager, ev):
    return [f for f in manager.evidence_findings(ev.evidence_id, include_superseded=False)
            if f.category == FindingCategory.DISK and f.severity == FindingSeverity.WARNING]


@pytest.mark.skipif(not _ANY, reason="set CORTEXDF_TEST_DISK_IMAGE to run")
def test_any_real_image_gives_results_or_one_clear_reason(manager):
    ev, summary = _analyse(manager, _ANY)
    if summary.any_succeeded:
        assert manager.has_disk_analysis(ev.evidence_id)
    else:
        assert summary.problem, "nothing ran, and no reason was given"
        warns = _warnings(manager, ev)
        assert warns, "nothing ran, and no finding explains why"
        assert len({w.summary for w in warns}) == len(warns), "the same error repeated"
        assert all("What to do" in w.summary or "import" in w.summary.lower() for w in warns)


@pytest.mark.skipif(not _WIN, reason="set CORTEXDF_TEST_WINDOWS_IMAGE to run")
def test_real_windows_image_mft_prefetch_registry(manager):
    ev, summary = _analyse(manager, _WIN)
    by = {o.module: o for o in summary.outcomes}
    assert set(by) == {"mft", "prefetch", "registry"}
    for module in ("mft", "prefetch", "registry"):
        assert by[module].status == "COMPLETED", (module, by[module].error_message)
        assert by[module].row_count > 0, module
    assert manager.disk_mft_count(ev.evidence_id) == by["mft"].row_count
    assert len(manager.disk_prefetch_entries(ev.evidence_id)) == by["prefetch"].row_count
    assert len(manager.disk_registry_entries(ev.evidence_id)) == by["registry"].row_count
    assert manager.verify_custody_chain()[0] is True

    if ev.sha256.startswith(_JEAN_SHA256_E01):          # the reference image
        assert [s.file_name for s in manager.evidence_segments(ev.evidence_id)] == \
            ["nps-2008-jean.E02"]
        assert summary.layout["ewf_segments"] == ["nps-2008-jean.E01", "nps-2008-jean.E02"]
        assert (by["mft"].row_count, by["prefetch"].row_count,
                by["registry"].row_count) == (32834, 126, 121)
        assert by["prefetch"].extra["parse_errors"] == []
        pf = {p.executable_name: p for p in manager.disk_prefetch_entries(ev.evidence_id)}
        assert pf["CMD.EXE"].run_count == 11
        assert pf["CMD.EXE"].last_run_time == "2008-07-19T03:13:13.687500Z"
        hives = {r.hive_name for r in manager.disk_registry_entries(ev.evidence_id)}
        assert {"SOFTWARE", "Jean/NTUSER.DAT"} <= hives
        assert not _warnings(manager, ev)


@pytest.mark.skipif(not (_WIN and _WIN.lower().endswith(".e01")),
                    reason="set CORTEXDF_TEST_WINDOWS_IMAGE to an .E01 to run")
def test_real_e01_media_md5_matches_the_hash_stored_by_the_acquisition_tool():
    """Ground truth for the E01 reader: read every media byte and compare."""
    from app.core.disk_image import ewf_segment_set, ewf_stored_hashes, open_image

    stored = ewf_stored_hashes(ewf_segment_set(_WIN))
    assert "md5" in stored, "this image carries no stored media hash"
    md5 = hashlib.md5()
    with open_image(_WIN) as st:
        size = st.size
        read = 0
        while chunk := st.read(8 << 20):
            md5.update(chunk)
            read += len(chunk)
    assert read == size
    assert md5.hexdigest() == stored["md5"]


@pytest.mark.skipif(not _WIN, reason="set CORTEXDF_TEST_WINDOWS_IMAGE to run")
def test_real_image_survives_bundle_round_trip(manager, tmp_path):
    """Full-evidence .cortexdf export -> import into a fresh database -> Disk
    Analysis on the re-imported evidence gives the same results. For a split
    E01 this proves every segment travelled and re-verified."""
    from app.core.case_manager import CaseManager
    from app.db.connection import Database
    from app.db.migrations import migrate

    ev, summary = _analyse(manager, _WIN)

    def counts(m, eid):
        return (m.disk_mft_count(eid), len(m.disk_prefetch_entries(eid)),
                len(m.disk_registry_entries(eid)))

    before = counts(manager, ev.evidence_id)
    bundle_path = tmp_path / "round_trip.cortexdf"
    keys = tmp_path / "keys"
    keys.mkdir()
    exp = manager.export_case(ev.case_id, bundle_path, "integration", key_dir=keys)
    segs = manager.evidence_segments(ev.evidence_id)
    assert exp.evidence_bundled == 1 + len(segs) and exp.evidence_missing == []

    root = tmp_path / "dest"
    root.mkdir()
    db = Database(root / "cortexdf.db")
    migrate(db)
    dest = CaseManager(db, root, actor="dest")
    try:
        imp = dest.import_case(bundle_path, "integration")
        assert imp.segments_reverified == len(segs)
        (dev,) = dest.list_evidence(imp.new_case_id)
        assert dev.sha256 == ev.sha256
        assert [s.sha256 for s in dest.evidence_segments(dev.evidence_id)] == [s.sha256 for s in segs]
        again = dest.run_disk_analysis(dev.evidence_id)
        assert [o.status for o in again.outcomes] == [o.status for o in summary.outcomes]
        assert counts(dest, dev.evidence_id) == before
    finally:
        db.close()


@pytest.mark.skipif(not _EXT, reason="set CORTEXDF_TEST_EXT_IMAGE to run")
def test_real_ext_image_file_listing(manager):
    ev, summary = _analyse(manager, _EXT)
    assert [o.module for o in summary.outcomes] == ["filesystem"]
    (fs,) = summary.outcomes
    assert fs.status == "COMPLETED", fs.error_message
    assert fs.row_count == manager.disk_fs_count(ev.evidence_id) > 0
    rows = manager.disk_fs_page(ev.evidence_id, limit=50)
    assert all(r.full_path.startswith("/") and r.inode for r in rows)
    assert any(r.modified for r in rows)
    assert manager.disk_mft_count(ev.evidence_id) == 0
    for w in _warnings(manager, ev):          # only an incomplete-listing warning is acceptable
        assert "incomplete" in w.title
