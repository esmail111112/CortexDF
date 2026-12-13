"""Stage 8 Part B -- .cortexdf export / import round-trip + failure modes."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from app.core.bundle import BundleDecryptError, BundleVerificationError
from app.core.case_manager import CaseManager
from app.core.case_import import BundleSchemaError, CaseIdCollisionError
from app.core.models import AcquisitionInput
from app.db.connection import Database
from app.db.migrations import migrate

ACQ = AcquisitionInput(acquisition_tool="dd", tool_version="8.32")
PW = "correct horse battery staple"


@pytest.fixture()
def keydir(tmp_path):
    d = tmp_path / "keys"
    d.mkdir()
    return d


@pytest.fixture()
def dest_manager(tmp_path):
    """A second, independent CortexDF database to import into."""
    root = tmp_path / "dest"
    root.mkdir()
    db = Database(root / "cortexdf.db")
    migrate(db)
    mgr = CaseManager(db, root, actor="dest-investigator")
    yield mgr
    db.close()


@pytest.fixture()
def full_case(manager, seed_source_rows, make_file):
    case = manager.create_case("Exportable", "the description", "Investigator One")
    cid = case.case_id
    seed_source_rows(
        cid, "RAM",
        processes=[dict(id=None, pid=1000, ppid=4, process_name="evil.exe",
                        source_plugin="windows.pslist",
                        create_time="2026-08-24T10:00:00.000000Z",
                        exit_time="2026-08-24T10:05:00.000000Z")],
        network=[dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
                      remote_addr="203.0.113.9", remote_port=443, state="ESTABLISHED",
                      source_plugin="windows.netstat",
                      created_time="2026-08-24T10:01:00.000000Z")],
        dlls=[dict(id=None, pid=1000, process_name="evil.exe", dll_name="ntdll.dll",
                   dll_path=r"C:\WINDOWS\ntdll.dll", source_plugin="windows.dlllist",
                   load_time="2026-08-24T10:00:01.000000Z")],
    )
    seed_source_rows(
        cid, "Logs",
        log_events=[
            dict(id=None, source="NETWORK", channel_or_log="pfirewall",
                 summary="ALLOW 192.168.1.9 -> 203.0.113.9:443",
                 details={"dst_ip": "203.0.113.9"},
                 timestamp="2026-08-24T10:01:05.000000Z"),
            dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
                 windows_event_id=7045, summary="Service Control Manager 7045",
                 timestamp="2026-08-24T10:02:00.000000Z"),
        ],
    )
    from app.core.findings import Finding, FindingCategory, FindingSeverity
    manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
        title="service_created: 1 matching event(s)",
        details={"rule": "service_created", "match_count": 1, "log_event_ids": []},
        source_reference="CortexDF/LogAnalyzer"))

    # an evidence item with a past VERIFICATION_FAILED in its history
    # (the real incident: the stored file went missing, then was restored -- the
    # file now hashes fine, but the failed-verification event is on record).
    ev = manager.import_evidence(cid, make_file(4096, name="restored.raw"), "RAM", ACQ)
    p = Path(ev.stored_path)
    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    original = p.read_bytes()
    p.write_bytes(b"x" * 4096)
    manager.verify_evidence(ev.evidence_id)          # -> VERIFICATION_FAILED
    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    p.write_bytes(original)                          # restore
    from app.core.fileops import set_readonly
    set_readonly(p)
    manager.verify_evidence(ev.evidence_id)          # -> passes again

    manager.build_correlation(cid)
    manager.compute_risk(cid)
    manager.generate_report(cid)
    return manager, cid


# ---------------------------------------------------------------- round trip
def test_round_trip_into_fresh_database(full_case, dest_manager, keydir, tmp_path):
    src, cid = full_case
    bundle_path = tmp_path / f"{cid}.cortexdf"
    summ = src.export_case(cid, bundle_path, PW, key_dir=keydir)
    assert bundle_path.exists()
    assert summ.custody_all_self_consistent is True
    assert summ.evidence_missing == []
    assert summ.evidence_bundled == 3  # 1 RAM seed + 1 Log seed + restored.raw

    # export appended EXPORT_BOUNDARY + CASE_EXPORTED to the SOURCE chain
    src_types = [e.event_type for e in src.custody_events(cid)]
    assert "EXPORT_BOUNDARY" in src_types
    assert "CASE_EXPORTED" in src_types
    assert src_types.index("EXPORT_BOUNDARY") < src_types.index("CASE_EXPORTED")
    assert summ.export_boundary_event_id is not None
    assert summ.content_hash and summ.content_hash == summ.manifest["payload_sha256"]

    imp = dest_manager.import_case(bundle_path, PW)
    assert imp.new_case_id == cid  # dest is empty -> keeps the id
    assert imp.original_case_id == cid
    assert imp.custody_subsequence_self_consistent is True
    assert imp.custody_events_imported >= 4  # import/verify/analysis + EXPORT_BOUNDARY

    # -- case + findings + IOCs + risk match --------------------
    assert dest_manager.get_case(cid).title == "Exportable"
    src_ftitles = sorted(f.title for f in src.case_findings(cid))
    dst_ftitles = sorted(f.title for f in dest_manager.case_findings(cid))
    assert src_ftitles == dst_ftitles

    src_iocs = sorted((i.ioc_type, i.value) for i in src.list_iocs(cid))
    dst_iocs = sorted((i.ioc_type, i.value) for i in dest_manager.list_iocs(cid))
    assert src_iocs == dst_iocs

    assert src.risk_score(cid).total_score == dest_manager.risk_score(cid).total_score
    assert src.risk_score(cid).band == dest_manager.risk_score(cid).band
    src_mitre = sorted(m.technique_id for m in src.mitre_mappings(cid))
    assert src_mitre == sorted(m.technique_id for m in dest_manager.mitre_mappings(cid))

    # -- evidence hashes match ---------------------------------
    src_ev = {e.file_name: e.sha256 for e in src.list_evidence(cid, include_archived=True)}
    dst_ev = {e.file_name: e.sha256 for e in dest_manager.list_evidence(cid, include_archived=True)}
    assert src_ev == dst_ev

    # -- custody: NOT re-anchored -----------------------------
    # the destination's own global chain is untouched apart from one marker
    ok, bad = dest_manager.verify_custody_chain()
    assert ok, f"dest custody chain broke at #{bad}"
    local_types = [e.event_type for e in dest_manager.custody_events(cid)]
    assert local_types == ["IMPORT_COMPLETED"]

    # the imported subsequence lives verbatim in its own table
    imported = dest_manager.imported_custody_events(cid)
    itypes = [e.event_type for e in imported]
    assert "VERIFICATION_FAILED" in itypes   # the past failure travelled with the case
    assert "EXPORT_BOUNDARY" in itypes       # and the export marker is the last one
    assert itypes[-1] == "EXPORT_BOUNDARY"
    assert all(e.self_consistent for e in imported)

    # original hashes preserved exactly (not recomputed against a new chain)
    imported_hashes = {e.event_hash for e in imported}
    for e in src.custody_events(cid):
        if e.event_type == "CASE_EXPORTED":
            continue  # written after extraction, stays on the source only
        assert e.event_hash in imported_hashes
        assert e.previous_event_hash in {
            x.previous_event_hash for x in imported}

    sub_ok, first_bad = dest_manager.verify_imported_custody_subsequence(cid)
    assert sub_ok and first_bad is None


def test_timeline_and_finding_sources_survive_remapping(full_case, dest_manager, keydir, tmp_path):
    src, cid = full_case
    bp = tmp_path / "b.cortexdf"
    src.export_case(cid, bp, PW, key_dir=keydir)
    dest_manager.import_case(bp, PW)

    # timeline event count matches
    assert src.timeline_count(cid) == dest_manager.timeline_count(cid)
    # a finding's linked source rows resolve to real rows in the destination
    corr = [f for f in dest_manager.case_findings(cid)
            if f.category == "LOG" and "matching event" in f.title]
    # service_created finding links Log_Events rows -- confirm they resolve
    for f in dest_manager.case_findings(cid):
        for entry in dest_manager.finding_source_rows(f.finding_id):
            assert entry["row"] is not None, entry


# ---------------------------------------------------------------- ID collision
def test_internal_id_collision_is_remapped(full_case, dest_manager, keydir, tmp_path):
    src, cid = full_case
    # give the destination some pre-existing rows so internal PKs (evidence_id=1,
    # finding_id=1, ...) are already taken
    other = dest_manager.create_case("pre-existing", "", "inv")
    from app.core.findings import Finding, FindingCategory, FindingSeverity
    for _ in range(5):
        dest_manager._findings.add(Finding(
            case_id=other.case_id, category=FindingCategory.RAM,
            severity=FindingSeverity.INFO, title="filler", source_reference="x"))

    bp = tmp_path / "c.cortexdf"
    src.export_case(cid, bp, PW, key_dir=keydir)
    new_id = dest_manager.next_case_id_for_import()
    imp = dest_manager.import_case(bp, PW, new_case_id=new_id)

    # nothing corrupted: both cases intact, distinct findings
    assert dest_manager.get_case(other.case_id) is not None
    assert dest_manager.get_case(new_id) is not None
    imported = dest_manager.case_findings(new_id)
    filler = dest_manager.case_findings(other.case_id)
    assert len(imported) >= 1 and all(f.title != "filler" for f in imported)
    assert all(f.title == "filler" for f in filler)
    ok, _ = dest_manager.verify_custody_chain()
    assert ok


def test_case_id_collision_is_rejected(full_case, dest_manager, keydir, tmp_path):
    src, cid = full_case
    bp = tmp_path / "d.cortexdf"
    src.export_case(cid, bp, PW, key_dir=keydir)
    dest_manager.import_case(bp, PW)                     # first import: fine

    with pytest.raises(CaseIdCollisionError):
        dest_manager.import_case(bp, PW)                 # same id again -> reject

    # but "import as new case id" works
    new_id = dest_manager.next_case_id_for_import()
    imp = dest_manager.import_case(bp, PW, new_case_id=new_id)
    assert imp.new_case_id == new_id
    assert dest_manager.get_case(new_id) is not None


# ---------------------------------------------------------------- tamper / passphrase
def test_tampered_bundle_is_refused_before_any_write(full_case, dest_manager, keydir, tmp_path):
    src, cid = full_case
    bp = tmp_path / "e.cortexdf"
    src.export_case(cid, bp, PW, key_dir=keydir)

    raw = bytearray(bp.read_bytes())
    raw[-1] ^= 0xFF                    # flip a byte in the ciphertext
    bp.write_bytes(raw)

    with pytest.raises(BundleVerificationError):
        dest_manager.import_case(bp, PW)
    assert dest_manager.list_cases(include_archived=True) == []   # nothing written


def test_wrong_passphrase_is_clean_rejection(full_case, dest_manager, keydir, tmp_path):
    src, cid = full_case
    bp = tmp_path / "f.cortexdf"
    src.export_case(cid, bp, PW, key_dir=keydir)

    with pytest.raises(BundleDecryptError):
        dest_manager.import_case(bp, "wrong passphrase")
    assert dest_manager.list_cases(include_archived=True) == []


def test_verify_only_needs_no_passphrase(full_case, dest_manager, keydir, tmp_path):
    src, cid = full_case
    bp = tmp_path / "g.cortexdf"
    src.export_case(cid, bp, PW, key_dir=keydir)
    manifest = dest_manager.verify_bundle(bp)           # no passphrase
    assert manifest["case_id"] == cid
    assert manifest["signer_fingerprint"]


# ---------------------------------------------------------------- export modes
def test_metadata_mode_omits_evidence_bytes_but_imports(full_case, dest_manager, keydir, tmp_path):
    src, cid = full_case
    bp = tmp_path / "meta.cortexdf"
    summ = src.export_case(cid, bp, PW, include_evidence=False, key_dir=keydir)
    assert summ.include_evidence is False
    assert summ.evidence_bundled == 0
    assert summ.derived_files_bundled == 0
    assert summ.manifest["export_mode"] == "metadata-only"

    imp = dest_manager.import_case(bp, PW)
    # every evidence row still lands, just with a placeholder path, no re-verify
    assert imp.evidence_reverified == 0
    assert len(imp.evidence_skipped_missing) == 3
    ev = dest_manager.list_evidence(cid, include_archived=True)
    assert len(ev) == 3
    assert all("not bundled" in e.stored_path for e in ev)
    # findings / IOCs / risk / timeline still fully imported
    assert imp.findings >= 1
    assert dest_manager.timeline_count(cid) == src.timeline_count(cid)
    # custody subsequence still travels + verifies
    sub_ok, _ = dest_manager.verify_imported_custody_subsequence(cid)
    assert sub_ok


def test_full_mode_bundles_and_reimports_derived_outputs(full_case, dest_manager, keydir, tmp_path):
    src, cid = full_case
    derived = src.data_root / cid / "evidence" / "derived" / "volatility" / "1"
    derived.mkdir(parents=True, exist_ok=True)
    (derived / "windows.pslist.json").write_text('[{"pid": 1000}]')
    (derived / "windows.netstat.json").write_text('[]')

    bp = tmp_path / "full.cortexdf"
    summ = src.export_case(cid, bp, PW, include_evidence=True, key_dir=keydir)
    assert summ.derived_files_bundled == 2

    imp = dest_manager.import_case(bp, PW)
    assert imp.derived_files_imported == 2
    got = dest_manager.data_root / cid / "evidence" / "derived" / "volatility" / "1" / "windows.pslist.json"
    assert got.is_file()
    assert '"pid": 1000' in got.read_text()


def test_size_estimate_reflects_mode(full_case, keydir, tmp_path):
    src, cid = full_case
    meta = src.estimate_export_size(cid, include_evidence=False)
    full = src.estimate_export_size(cid, include_evidence=True)
    assert full.total_bytes > meta.total_bytes
    assert full.evidence_files == 3
    assert meta.human().endswith(("B", "KB", "MB", "GB", "TB"))


def test_chain_note_copies_are_identical():
    from app.core.case_export import CUSTODY_CHAIN_NOTE
    from app.core.case_import import _CHAIN_NOTE
    assert CUSTODY_CHAIN_NOTE == _CHAIN_NOTE


# ---------------------------------------------------------------- interrupted import
def test_interrupted_import_rolls_back_completely(full_case, dest_manager, keydir, tmp_path, monkeypatch):
    src, cid = full_case
    bp = tmp_path / "h.cortexdf"
    src.export_case(cid, bp, PW, key_dir=keydir)

    # blow up after evidence files are copied, mid-transaction
    import app.core.case_import as ci
    real_insert = ci._insert
    calls = {"n": 0}

    def boom(conn, table, row):
        calls["n"] += 1
        if table == "IOCs":
            raise RuntimeError("simulated failure mid-import")
        return real_insert(conn, table, row)

    monkeypatch.setattr(ci, "_insert", boom)

    with pytest.raises(RuntimeError, match="simulated failure"):
        dest_manager.import_case(bp, PW)

    # full rollback: no case, no evidence files left behind
    assert dest_manager.list_cases(include_archived=True) == []
    ev_dir = tmp_path / "dest" / cid / "evidence" / "original"
    leftover = list(ev_dir.glob("*")) if ev_dir.exists() else []
    assert leftover == [], f"orphaned evidence files: {leftover}"
    ok, _ = dest_manager.verify_custody_chain()
    assert ok
