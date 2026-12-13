""".cortexdf export/import of multi-segment (split E01) evidence, plus
backward compatibility with a GENUINE bundle written by CortexDF 1.0.2.

The acceptance check is not a hash comparison alone: the re-imported evidence
is put through Disk Analysis (verification gate included) and must give the
same results as the original."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from app.core.case_import import BundleSchemaError, _free_stem
from app.core.case_manager import CaseManager, EvidenceNotReadyError
from app.core.findings import FindingCategory, FindingSeverity
from app.core.models import AcquisitionInput
from app.db.connection import Database
from app.db.migrations import migrate
from tests._synth_ewf import write_ewf
from tests._synth_ext import build_ext4

PW = "segment round trip"
LEGACY = Path(__file__).parent / "fixtures" / "bundles" / "cortexdf-1.0.2-full.cortexdf"
LEGACY_PW = "cortexdf-1.0.2-regression-fixture"
LEGACY_SHA = "b4aedf8573cb24dc6bcceb6fea7cb9d99cd48cf0b3478ffd4ec214dca879eb40"


@pytest.fixture()
def keydir(tmp_path):
    d = tmp_path / "keys"
    d.mkdir()
    return d


@pytest.fixture()
def dest_manager(tmp_path):
    root = tmp_path / "dest"
    root.mkdir()
    db = Database(root / "cortexdf.db")
    migrate(db)
    mgr = CaseManager(db, root, actor="dest-investigator")
    yield mgr
    db.close()


@pytest.fixture()
def e01_case(manager, tmp_path):
    """A case holding a 3-segment E01 (ext4 inside), already analysed."""
    e01 = write_ewf(tmp_path / "src", "linux", build_ext4(), segments=3, sectors_per_chunk=8)
    case = manager.create_case("split E01", "", "inv")
    ev = manager.import_evidence(case.case_id, e01, "Disk", AcquisitionInput(acquisition_tool="FTK"))
    manager.run_disk_analysis(ev.evidence_id)
    return manager, case.case_id, ev


def _only_evidence(mgr, cid):
    (ev,) = mgr.list_evidence(cid, include_archived=True)
    return ev


def test_every_segment_is_bundled_restored_and_analysable(e01_case, dest_manager, keydir, tmp_path):
    src, cid, ev = e01_case
    src_segs = src.evidence_segments(ev.evidence_id)
    bundle_path = tmp_path / "split.cortexdf"
    summ = src.export_case(cid, bundle_path, PW, key_dir=keydir)
    assert summ.evidence_bundled == 3                      # E01 + E02 + E03
    assert summ.manifest["evidence_segment_count"] == 2
    assert summ.evidence_missing == []

    imp = dest_manager.import_case(bundle_path, PW)
    assert (imp.evidence_reverified, imp.segments_reverified) == (1, 2)

    dev = _only_evidence(dest_manager, imp.new_case_id)
    dsegs = dest_manager.evidence_segments(dev.evidence_id)
    assert dev.file_name == "linux.E01" and dev.sha256 == ev.sha256
    assert [(s.segment_number, s.file_name, s.sha256, s.size_bytes) for s in dsegs] == \
        [(s.segment_number, s.file_name, s.sha256, s.size_bytes) for s in src_segs]
    for s in dsegs:
        assert Path(s.stored_path).parent == Path(dev.stored_path).parent
        assert not os.stat(s.stored_path).st_mode & stat.S_IWUSR

    # acceptance: the imported evidence passes the gate and analyses identically
    before = src.disk_fs_count(ev.evidence_id)
    summary = dest_manager.run_disk_analysis(dev.evidence_id)
    assert [(o.module, o.status) for o in summary.outcomes] == [("filesystem", "COMPLETED")]
    assert dest_manager.disk_fs_count(dev.evidence_id) == before == 5
    assert summary.layout["ewf_segments"] == ["linux.E01", "linux.E02", "linux.E03"]
    verified = [e for e in dest_manager.evidence_custody_events(dev.evidence_id)
                if e.event_type == "EVIDENCE_VERIFIED"]
    assert "further EWF segments verified=2" in verified[-1].result


def test_segment_missing_at_export_is_carried_as_a_visible_gap(e01_case, dest_manager, keydir, tmp_path):
    src, cid, ev = e01_case
    seg3 = src.evidence_segments(ev.evidence_id)[-1]
    os.replace(seg3.stored_path, tmp_path / "gone.E03")
    summ = src.export_case(cid, tmp_path / "gap.cortexdf", PW, key_dir=keydir)
    assert summ.evidence_missing == ["linux.E03"]

    imp = dest_manager.import_case(tmp_path / "gap.cortexdf", PW)
    assert imp.segments_reverified == 1 and "linux.E03" in imp.evidence_skipped_missing
    dev = _only_evidence(dest_manager, imp.new_case_id)
    last = dest_manager.evidence_segments(dev.evidence_id)[-1]
    assert last.stored_path.startswith("(not bundled: file missing at export)")
    with pytest.raises(EvidenceNotReadyError):                # never analysed incomplete
        dest_manager.run_disk_analysis(dev.evidence_id)
    crit = [f for f in dest_manager.evidence_findings(dev.evidence_id)
            if f.category == FindingCategory.INTEGRITY and f.severity == FindingSeverity.CRITICAL]
    assert crit[-1].title == "Verification failed: EWF segment linux.E03 missing"


def test_metadata_only_bundle_keeps_segment_records(e01_case, dest_manager, keydir, tmp_path):
    src, cid, ev = e01_case
    summ = src.export_case(cid, tmp_path / "meta.cortexdf", PW, key_dir=keydir,
                           include_evidence=False)
    assert summ.evidence_bundled == 0
    imp = dest_manager.import_case(tmp_path / "meta.cortexdf", PW)
    dev = _only_evidence(dest_manager, imp.new_case_id)
    segs = dest_manager.evidence_segments(dev.evidence_id)
    assert [s.file_name for s in segs] == ["linux.E02", "linux.E03"]
    assert all(s.stored_path.startswith("(not bundled: metadata-only export)") for s in segs)
    assert imp.evidence_skipped_missing == ["linux.E01"]   # segments are not double-reported
    assert dest_manager.disk_fs_count(dev.evidence_id) == 5  # analysis rows travelled


def test_restored_set_keeps_one_stem_on_a_name_clash(tmp_path):
    (tmp_path / "linux.E02").write_bytes(b"x")
    assert _free_stem(tmp_path, "linux.E01", ["linux.E02", "linux.E03"]) == "linux (2)"
    assert _free_stem(tmp_path, "other.E01", ["other.E02"]) == "other"


def test_genuine_cortexdf_1_0_2_bundle_still_imports(dest_manager):
    """Written by the 1.0.2 exporter (schema up to migration 016)."""
    manifest = dest_manager.verify_bundle(LEGACY)
    assert manifest["schema_migrations"][-1] == "016_ram_system_info"
    imp = dest_manager.import_case(LEGACY, LEGACY_PW)
    assert imp.evidence_reverified == 1 and imp.segments_reverified == 0
    ev = _only_evidence(dest_manager, imp.new_case_id)
    assert ev.sha256 == LEGACY_SHA
    assert dest_manager.evidence_segments(ev.evidence_id) == []
    assert dest_manager.verify_evidence(ev.evidence_id).passed
    titles = [f.title for f in dest_manager.case_findings(imp.new_case_id)]
    assert "legacy finding carried by a 1.0.2 bundle" in titles
    assert imp.custody_subsequence_self_consistent is True


def test_bundle_from_a_newer_schema_is_refused_with_the_reason(e01_case, dest_manager, keydir, tmp_path):
    src, cid, _ev = e01_case
    src.export_case(cid, tmp_path / "new.cortexdf", PW, key_dir=keydir)
    dest_manager.db.execute(
        "DELETE FROM schema_migrations WHERE version = '018_evidence_segments'")
    with pytest.raises(BundleSchemaError, match="newer CortexDF schema"):
        dest_manager.import_case(tmp_path / "new.cortexdf", PW)
