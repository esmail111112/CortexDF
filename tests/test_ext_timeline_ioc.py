"""The ext2/3/4 file listing in the case-level Timeline and IOC correlation.

Timeline: ext timestamps are served by the same ON-DEMAND filesystem view as
the NTFS $MFT (never materialised into Timeline_Events -- a Linux root fs is
100k-500k entries x 4 timestamps). IOCs: the MFT's extension-limited FILE_PATH
rule, applied to regular files of the listing (plus Unix script suffixes)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.core.case_manager import CaseManager
from app.core.ioc_extraction import IocType, extract_file_paths_from_fs
from app.core.models import AcquisitionInput, DiskFsEntry
from app.core.timeutil import canonical_utc
from app.db.connection import Database
from app.db.migrations import migrate
from tests import _synth_ext as S


def _fs(path, ftype="file", created=None, modified=None, rid=7):
    return DiskFsEntry(evidence_id=1, run_id=1, id=rid, full_path=path,
                       file_name=path.rsplit("/", 1)[-1], file_type=ftype,
                       created=created, modified=modified)


def _utc(ts):
    return canonical_utc(datetime.fromtimestamp(ts, tz=timezone.utc))


def _ext_case(manager, tmp_path, name):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / "linux.img"
    img.write_bytes(S.build_ext4(hello_name=name))
    case = manager.create_case("linux host", "", "inv")
    ev = manager.import_evidence(case.case_id, img, "Disk", AcquisitionInput())
    manager.run_disk_analysis(ev.evidence_id)
    return case.case_id, ev


# -- the IOC rule -----------------------------------------------------------

def test_fs_file_path_rule_is_extension_limited_and_files_only():
    hits = extract_file_paths_from_fs([
        _fs("/tmp/dropper.sh", created="2024-03-01T00:00:00.000000Z"),
        _fs("/usr/lib/libx.so"), _fs("/opt/tool.exe"),
        _fs("/home/u/notes.txt"), _fs("/usr/bin/ls"),          # no exec suffix
        _fs("/etc/init.d", "dir"), _fs("/x/run.sh", "symlink"),  # not regular files
    ])
    assert sorted(h.value for h in hits) == ["/opt/tool.exe", "/tmp/dropper.sh", "/usr/lib/libx.so"]
    assert {h.ioc_type for h in hits} == {IocType.FILE_PATH}
    assert {h.source_table for h in hits} == {"Disk_Fs_Entries"}
    assert next(h for h in hits if h.value == "/tmp/dropper.sh").seen_at == \
        "2024-03-01T00:00:00.000000Z"


# -- timeline ---------------------------------------------------------------

def test_ext_listing_is_served_by_the_on_demand_filesystem_timeline(manager, tmp_path):
    cid, _ev = _ext_case(manager, tmp_path, "hello.txt")
    # 5 entries; every synthetic inode has created / modified / accessed / changed
    assert manager.mft_timeline_count(cid) == 20
    assert manager.mft_timeline_count(cid, event_type="FILE_CREATED") == 5
    rows = manager.mft_timeline_page(cid, text="passwd", limit=50)
    assert len(rows) == 4 and {r.source_table for r in rows} == {"Disk_Fs_Entries"}
    by_type = {r.event_type: r for r in rows}
    assert by_type["FILE_RECORD_CHANGED"].summary == "File inode changed: /etc/passwd"
    assert by_type["FILE_MODIFIED"].timestamp == _utc(S.MTIME)
    assert by_type["FILE_CREATED"].timestamp == _utc(S.CRTIME)
    assert by_type["FILE_ACCESSED"].details["entry_number"] == 15     # the inode
    # directories are flagged like MFT directories
    (etc,) = [r for r in manager.mft_timeline_page(cid, text="/etc", limit=50)
              if r.event_type == "FILE_CREATED" and r.details["full_path"] == "/etc"]
    assert etc.summary.endswith("[dir]")

    # building correlation does NOT materialise the listing
    manager.build_correlation(cid)
    assert manager.timeline_count(cid) == 0
    assert manager.mft_timeline_count(cid) == 20


# -- IOCs + everything that resolves an IOC's source row ---------------------

def test_executable_on_ext_becomes_a_resolvable_file_path_ioc(manager, tmp_path):
    cid, _ev = _ext_case(manager, tmp_path, "dropper.sh")
    manager.build_correlation(cid)
    (ioc,) = manager.list_iocs(cid, ioc_type="FILE_PATH")
    assert ioc.value == "/dropper.sh"
    assert ioc.first_seen == _utc(S.CRTIME)
    (src,) = manager.ioc_source_rows(ioc.ioc_id)
    assert src["source_table"] == "Disk_Fs_Entries"
    assert src["row"]["full_path"] == "/dropper.sh" and src["row"]["file_type"] == "file"

    res = manager.pivot_search(cid, "/dropper.sh", "FILE_PATH")
    assert res.group("IOCs") and res.group("IOCs").matches[0].matched_value == "/dropper.sh"
    disk = res.group("Disk")
    assert disk and {m.source_table for m in disk.matches} == {"Disk_Fs_Entries"}
    assert "inode 13" in disk.matches[0].summary
    # a plain path scan (no IOC) finds the row too
    res2 = manager.pivot_search(cid, "/etc/passwd", "FULL_PATH")
    assert [m.source_table for m in res2.group("Disk").matches] == ["Disk_Fs_Entries"]


def test_plain_files_on_ext_do_not_become_iocs(manager, tmp_path):
    cid, _ev = _ext_case(manager, tmp_path, "hello.txt")
    manager.build_correlation(cid)
    assert manager.list_iocs(cid, ioc_type="FILE_PATH") == []


def test_ext_ioc_source_links_are_remapped_on_bundle_import(manager, tmp_path):
    cid, _ev = _ext_case(manager, tmp_path, "dropper.sh")
    manager.build_correlation(cid)
    keys = tmp_path / "keys"
    keys.mkdir()
    manager.export_case(cid, tmp_path / "ext.cortexdf", "pw", key_dir=keys)

    root = tmp_path / "dest"
    root.mkdir()
    db = Database(root / "cortexdf.db")
    migrate(db)
    dest = CaseManager(db, root, actor="dest")
    try:
        # occupy low row ids so a non-remapped link would point at the wrong row
        other_cid, _ = _ext_case(dest, tmp_path / "other", "zzz.txt")
        imp = dest.import_case(tmp_path / "ext.cortexdf", "pw", new_case_id=dest.next_case_id_for_import())
        (ioc,) = dest.list_iocs(imp.new_case_id, ioc_type="FILE_PATH")
        (src,) = dest.ioc_source_rows(ioc.ioc_id)
        assert src["row"]["full_path"] == "/dropper.sh"
        assert src["row"]["evidence_id"] != dest.list_evidence(other_cid)[0].evidence_id
    finally:
        db.close()
