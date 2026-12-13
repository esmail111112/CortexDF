"""Stage 8 Part B -- import a ``.cortexdf`` bundle into the local database.

Every primary key in the bundle will (almost certainly) collide with the
destination database's existing rows, so the import **remaps every PK** and
rewrites all foreign-key references consistently, in FK-dependency order, inside
one :class:`~app.core.unit_of_work.UnitOfWork` (DB transaction + filesystem
compensations). Any failure part-way through rolls everything back -- no
orphaned partial import.

Custody chain: the bundle's custody events are stored **verbatim** in the
``Imported_Custody_Events`` table with their **original** ``event_hash`` /
``previous_event_hash`` preserved exactly -- nothing is recomputed or
re-anchored into this installation's global ``Chain_Of_Custody``. That global
chain would be impossible to keep replay-valid with foreign events spliced in
(their ``previous_event_hash`` points at the origin database's other cases),
and re-anchoring would destroy the one thing worth verifying: that the imported
subsequence is internally self-consistent. On import each event's hash is
re-derived from its own fields + its stored ``previous_event_hash`` and the
result recorded per row. The only event written to the local global chain is a
single ``IMPORT_COMPLETED`` marker.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional
from uuid import uuid4

from app.core import bundle
from app.core.events import CustodyEventType
from app.core.fileops import safe_unlink, set_readonly
from app.core.ids import format_case_id, is_valid_case_id
from app.core.models import CaseStatus
from app.core.unit_of_work import UnitOfWork
from app.db.connection import Database
from app.db.repositories.base import safe_ident, safe_table

# Kept identical to app.core.case_export.CUSTODY_CHAIN_NOTE; duplicated as a
# plain literal here to avoid a module-level import cycle
# (case_manager -> case_export -> case_import).
_CHAIN_NOTE = (
    "this bundle's custody chain is internally verified; it does not prove the "
    "integrity of the originating installation's other cases."
)

__all__ = [
    "CaseImporter", "ImportPreview", "ImportSummary",
    "CaseIdCollisionError", "BundleSchemaError",
]

ProgressHook = Callable[[int, int, str], None]

# tables copied in FK order; PK column that must be remapped
_IMPORT_PLAN = [
    ("Evidence_Artifacts", "evidence_id"),
    ("Evidence_Segments", "segment_id"),
    ("Acquisition_Metadata", "acquisition_id"),
    ("Analysis_Runs", "run_id"),
    ("RAM_Processes", "id"),
    ("RAM_Network_Connections", "id"),
    ("RAM_Dlls", "id"),
    ("RAM_CommandLines", "id"),
    ("Disk_MFT_Entries", "id"),
    ("Disk_Prefetch_Entries", "id"),
    ("Disk_Registry_Entries", "id"),
    ("Disk_Fs_Entries", "id"),
    ("Log_Events", "id"),
    ("Net_Capture_Info", "id"),
    ("Net_Connections", "id"),
    ("Net_Dns_Queries", "id"),
    ("Net_Http_Requests", "id"),
    ("Net_Tls_Handshakes", "id"),
    ("Net_Files", "id"),
    ("Findings", "finding_id"),
    ("finding_sources", "finding_source_id"),
    ("IOCs", "ioc_id"),
    ("ioc_sources", "ioc_source_id"),
    ("Timeline_Events", "timeline_event_id"),
    ("MITRE_Mappings", "mapping_id"),
    ("Risk_Scores", "score_id"),
    ("Risk_Score_Components", "component_id"),
    ("Reports", "report_id"),
]
# analysis tables whose id is referenced by (source_table, source_row_id)
_SOURCE_TABLES = {
    "RAM_Processes", "RAM_Network_Connections", "RAM_Dlls", "RAM_CommandLines",
    "Disk_MFT_Entries", "Disk_Prefetch_Entries", "Disk_Registry_Entries",
    "Disk_Fs_Entries", "Log_Events",
    "Net_Connections", "Net_Dns_Queries", "Net_Http_Requests",
    "Net_Tls_Handshakes", "Net_Files",
}


class CaseIdCollisionError(RuntimeError):
    def __init__(self, case_id: str) -> None:
        super().__init__(
            f"a case with id {case_id!r} already exists locally. Re-run the import "
            f"with a new case id, or delete/rename the existing case first."
        )
        self.case_id = case_id


class BundleSchemaError(RuntimeError):
    pass


@dataclass
class ImportPreview:
    case_id: str
    signer_fingerprint: str
    tool_version: str
    created_at: str
    export_mode: str
    include_evidence: bool
    evidence_count: int
    evidence_missing: List[str]
    derived_file_count: int
    report_count: int
    custody_event_count: int
    custody_all_self_consistent: bool
    custody_entry_point_hash: str
    custody_chain_note: str
    collides_locally: bool


@dataclass
class ImportSummary:
    original_case_id: str
    new_case_id: str
    evidence_imported: int
    evidence_reverified: int
    evidence_skipped_missing: List[str]
    derived_files_imported: int
    reports_imported: int
    custody_events_imported: int
    custody_subsequence_self_consistent: bool
    custody_first_inconsistent_event_id: Optional[int]
    findings: int
    iocs: int
    risk_scores: int
    segments_reverified: int = 0     # further EWF segment files restored + verified


class _Remap:
    def __init__(self) -> None:
        self.maps: Dict[str, Dict[int, int]] = {}

    def add(self, table: str, old: int, new: int) -> None:
        self.maps.setdefault(table, {})[old] = new

    def get(self, table: str, old) -> Optional[int]:
        if old is None:
            return None
        return self.maps.get(table, {}).get(old, old)

    def source(self, source_table: Optional[str], source_row_id):
        if source_table in _SOURCE_TABLES and source_row_id is not None:
            return self.maps.get(source_table, {}).get(source_row_id, source_row_id)
        return source_row_id


class CaseImporter:
    def __init__(self, db: Database, data_root: Path | str, *, actor: str) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        # lazy import: avoids a module-level cycle via app.core.utils
        from app.db.repositories.imported_custody_repository import (
            ImportedCustodyRepository,
        )
        self._imported_custody = ImportedCustodyRepository(db)

    # -- inspect (no writes) ----------------------------------
    def verify(self, bundle_path: Path | str) -> dict:
        """Signature + content-hash only. No passphrase, no decryption."""
        return bundle.verify_bundle(bundle_path)

    def inspect(self, bundle_path: Path | str, passphrase: str) -> ImportPreview:
        # peek_bundle verifies the signature + payload hash and decrypts only the
        # first chunk to confirm the passphrase -- no evidence file is
        # materialised just to show a preview.
        m = bundle.peek_bundle(bundle_path, passphrase)
        local = self.db.connection.execute(
            "SELECT 1 FROM Cases_Metadata WHERE case_id = ?", (m["case_id"],)
        ).fetchone() is not None
        return ImportPreview(
            case_id=m["case_id"], signer_fingerprint=m["signer_fingerprint"],
            tool_version=m.get("tool_version", "?"), created_at=m.get("created_at", "?"),
            export_mode=m.get("export_mode", "?"),
            include_evidence=m.get("include_evidence", True),
            evidence_count=m.get("evidence_count", 0),
            evidence_missing=m.get("evidence_missing", []),
            derived_file_count=m.get("derived_file_count", 0),
            report_count=m.get("report_count", 0),
            custody_event_count=m.get("custody_event_count", 0),
            custody_all_self_consistent=m.get("custody_all_self_consistent", True),
            custody_entry_point_hash=m.get("custody_entry_point_hash", ""),
            custody_chain_note=m.get("custody_chain_note", _CHAIN_NOTE),
            collides_locally=local,
        )

    # -- import ---------------------------------------------
    def import_bundle(
        self, bundle_path: Path | str, passphrase: str, *,
        new_case_id: Optional[str] = None, progress: Optional[ProgressHook] = None,
    ) -> ImportSummary:
        if progress:
            progress(0, 6, "Verifying signature…")
        bundle.verify_bundle(bundle_path)            # raises before any work

        # Stream the bundle into a scratch dir on the SAME filesystem as the case
        # tree, so evidence files can later be moved into place with an atomic
        # rename (no second copy). Nothing is ever fully read into memory --
        # extract_bundle authenticates and hashes chunk-by-chunk.
        staging = self.data_root / f".import-staging-{os.getpid()}-{uuid4().hex[:8]}"
        try:
            # holds briefly-decrypted evidence -- create it private (0o700 is a
            # real restriction on POSIX; on Windows it inherits data_root's ACL,
            # same as every other file in the case tree).
            staging.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(staging, 0o700)
            except OSError:  # pragma: no cover - platform dependent
                pass
            if progress:
                progress(1, 6, "Decrypting…")
            extracted = bundle.extract_bundle(bundle_path, passphrase, staging)
            manifest = extracted.manifest
            staged = extracted.files

            # target case id -- origin_case comes from the bundle manifest and
            # new_case_id from the caller; both become a filesystem path
            # component (data_root/<case>/...), so validate them FIRST, before
            # any other work, and reject anything but a well-formed
            # CASE-YYYY-NNNN id.
            origin_case = manifest["case_id"]
            if not is_valid_case_id(origin_case):
                raise bundle.BundleVerificationError(
                    f"bundle declares a malformed case id: {origin_case!r}")
            if new_case_id is not None and not is_valid_case_id(new_case_id):
                raise ValueError(f"malformed target case id: {new_case_id!r}")

            # schema compatibility: a bundle from an OLDER CortexDF (its
            # migrations a subset of ours) imports -- migrations are forward-only
            # and additive, so every table/column it carries exists here, and a
            # table it predates simply contributes no rows. A bundle from a NEWER
            # CortexDF may carry tables/columns this installation lacks: refused.
            dest_versions = sorted(
                r[0] for r in self.db.connection.execute(
                    "SELECT version FROM schema_migrations")
            )
            bundle_versions = sorted(manifest.get("schema_migrations", []))
            unknown = sorted(set(bundle_versions) - set(dest_versions))
            if unknown:
                raise BundleSchemaError(
                    "bundle was created with a newer CortexDF schema than this "
                    f"installation (migrations unknown here: {unknown}). Update "
                    "CortexDF, then import the bundle again."
                )

            target_case = new_case_id or origin_case
            if self._case_exists(target_case):
                if new_case_id:
                    raise CaseIdCollisionError(target_case)
                raise CaseIdCollisionError(origin_case)

            # the bundled per-case DB is opened in place (read-only) -- not copied
            src = sqlite3.connect(
                f"file:{staged['case-data.db'].as_posix()}?mode=ro", uri=True)
            src.row_factory = sqlite3.Row

            if progress:
                progress(2, 6, "Re-verifying evidence hashes…")
            ev_meta = json.loads(staged["evidence-manifest.json"].read_bytes())
            self._preverify_evidence(ev_meta, manifest, staged)

            audit_bytes = staged["audit-log.jsonl"].read_bytes()
            try:
                summary = self._do_import(
                    src, staged, ev_meta, manifest, audit_bytes,
                    origin_case, target_case, progress)
            finally:
                src.close()
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return summary

    # -- internals ----------------------------------------
    def _case_exists(self, case_id: str) -> bool:
        return self.db.connection.execute(
            "SELECT 1 FROM Cases_Metadata WHERE case_id = ?", (case_id,)
        ).fetchone() is not None

    def next_case_id(self) -> str:
        """A fresh unused case id, for the 'import as new case' path."""
        from datetime import datetime, timezone
        year = datetime.now(timezone.utc).year
        row = self.db.connection.execute(
            "SELECT last_seq FROM Case_Sequence WHERE year = ?", (year,)
        ).fetchone()
        seq = (row[0] if row else 0) + 1
        while self._case_exists(format_case_id(year, seq)):
            seq += 1
        return format_case_id(year, seq)

    def _preverify_evidence(self, ev_meta, manifest, staged) -> None:
        """Cross-check the evidence manifest against what actually arrived.

        ``extract_bundle`` has already streamed each inner file and verified its
        SHA-256 against ``manifest['payload_files']`` (the hash of the exact
        bytes the exporter bundled) -- a truncated or tampered evidence file
        never reaches this point. Here we confirm the two manifests agree:
        every declared, non-missing evidence file is present, and its expected
        hash matches the payload hash.

        For a file that already mismatched its recorded hash at export time
        (``status == 'hash_mismatch_at_export'`` -- a real forensic state), the
        expected hash is the *export-time actual* hash; the row still imports
        carrying its ORIGINAL sha256 so the discrepancy stays visible.
        """
        payload_sha = {pf["name"]: pf["sha256"]
                       for pf in manifest.get("payload_files", [])}
        # a split E01's further segments are checked one by one, like the primary
        entries = [f for e in ev_meta for f in [e, *e.get("segments", [])]]
        for e in entries:
            status = e.get("status")
            if status in ("missing_on_disk", "metadata_only"):
                continue
            key = f"evidence/{e['bundle_name']}"
            if key not in staged:
                raise bundle.BundleVerificationError(
                    f"evidence file {e['bundle_name']} declared but not in bundle")
            expected = (e.get("sha256_actual")
                        if status == "hash_mismatch_at_export" else e["sha256"])
            if payload_sha.get(key) != expected:
                raise bundle.BundleVerificationError(
                    f"evidence file {e['file_name']} SHA-256 mismatch in transit "
                    f"(expected {expected}, bundle carried {payload_sha.get(key)})")

    def _do_import(self, src, staged, ev_meta, manifest, audit_bytes,
                   origin_case, target_case, progress) -> ImportSummary:
        remap = _Remap()
        ev_dir = self.data_root / target_case / "evidence" / "original"
        derived_dir = self.data_root / target_case / "evidence" / "derived"
        rep_dir = self.data_root / target_case / "reports"

        ev_missing: List[str] = []
        ev_reverified = 0
        seg_reverified = 0
        derived_imported = 0
        reports_imported = 0
        custody_imported = 0

        with UnitOfWork(self.db) as uow:
            c = self.db.connection

            # 1. case
            case_row = dict(src.execute("SELECT * FROM Cases_Metadata").fetchone())
            case_row["case_id"] = target_case
            # A bundle written before migration 021 carries the old lowercase
            # status vocabulary ('open'/'closed'/'archived'); map it onto the
            # workflow statuses so an older .cortexdf still imports. Archiving
            # is no longer a status -- a legacy 'archived' case keeps its
            # archived_at (copied with the row) and lands as CLOSED.
            case_row["status"] = _LEGACY_STATUS.get(
                str(case_row.get("status") or "").upper(), CaseStatus.OPEN)
            _insert(c, "Cases_Metadata", case_row)

            # 2. evidence + files
            ev_dir.mkdir(parents=True, exist_ok=True)
            meta_by_id = {e["evidence_id"]: e for e in ev_meta}
            # a bundle from before migration 018 has no Evidence_Segments table
            has_segments = src.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'Evidence_Segments'").fetchone() is not None
            for r in src.execute("SELECT * FROM Evidence_Artifacts ORDER BY evidence_id"):
                row = dict(r)
                old_id = row.pop("evidence_id")
                row["case_id"] = target_case
                meta = meta_by_id.get(old_id, {})
                st = meta.get("status")
                seg_rows = ([dict(s) for s in src.execute(
                    "SELECT * FROM Evidence_Segments WHERE evidence_id = ? "
                    "ORDER BY segment_number", (old_id,))] if has_segments else [])
                seg_meta = {s["segment_number"]: s for s in meta.get("segments", [])}
                # segment 1 and its further segments must keep one common stem
                # (x.E01, x.E02, ...) or the set is no longer discoverable
                stem = _free_stem(ev_dir, Path(row["file_name"]).name,
                                  [s["file_name"] for s in seg_rows])
                if st in ("missing_on_disk", "metadata_only"):
                    ev_missing.append(row["file_name"])
                    tag = ("metadata-only export" if st == "metadata_only"
                           else "file missing at export")
                    row["stored_path"] = f"(not bundled: {tag}) {row['file_name']}"
                    new_id = _insert(c, "Evidence_Artifacts", row)
                else:
                    dest_path = ev_dir / (stem + Path(row["file_name"]).suffix)
                    # atomic rename from the staging dir -- no second copy of a
                    # multi-GB image; the bytes were already authenticated +
                    # hashed chunk-by-chunk during extraction.
                    _move_into_place(staged[f"evidence/{meta['bundle_name']}"], dest_path)
                    set_readonly(dest_path)
                    uow.add_compensation(lambda p=dest_path: safe_unlink(p),
                                         f"remove imported evidence {dest_path.name}")
                    row["stored_path"] = str(dest_path)
                    row["file_name"] = dest_path.name
                    new_id = _insert(c, "Evidence_Artifacts", row)
                    ev_reverified += 1
                remap.add("Evidence_Artifacts", old_id, new_id)

                # 2a. further segments of a split E01 -- each restored beside the
                #     primary under the common stem, read-only, its row kept with
                #     the ORIGINAL sha256 so the Integrity Validator re-checks it
                #     before any analysis, exactly as on the exporting machine.
                for seg in seg_rows:
                    seg.pop("segment_id")
                    seg["evidence_id"] = new_id
                    smeta = seg_meta.get(seg["segment_number"], {})
                    sst = smeta.get("status")
                    if sst in ("bundled", "hash_mismatch_at_export") and \
                            f"evidence/{smeta['bundle_name']}" in staged:
                        seg_path = ev_dir / (stem + Path(seg["file_name"]).suffix)
                        _move_into_place(staged[f"evidence/{smeta['bundle_name']}"], seg_path)
                        set_readonly(seg_path)
                        uow.add_compensation(lambda p=seg_path: safe_unlink(p),
                                             f"remove imported segment {seg_path.name}")
                        seg["stored_path"] = str(seg_path)
                        seg["file_name"] = seg_path.name
                        seg_reverified += 1
                    else:
                        tag = ("metadata-only export" if sst == "metadata_only"
                               else "file missing at export")
                        seg["stored_path"] = f"(not bundled: {tag}) {seg['file_name']}"
                        if sst != "metadata_only":
                            ev_missing.append(seg["file_name"])
                    _insert(c, "Evidence_Segments", seg)

            # 2b. derived analysis outputs (full-evidence bundles only). They are
            #     filed by evidence id (<analyzer>/<evidence_id>/...): re-key them
            #     to the id the evidence received HERE, or they would sit under
            #     whatever local evidence happens to own the origin's number.
            derived_prefix = "evidence/derived/"
            derived_keys = [k for k in staged if k.startswith(derived_prefix)]
            derived_local: Dict[str, Path] = {}   # origin-relative path -> local file
            if derived_keys:
                for k in derived_keys:
                    rel = k[len(derived_prefix):]
                    parts = rel.split("/")
                    if len(parts) >= 2 and parts[1].isdigit():
                        new_eid = remap.maps.get("Evidence_Artifacts", {}).get(int(parts[1]))
                        if new_eid is not None:
                            parts[1] = str(new_eid)
                    dest_path = derived_dir / "/".join(parts)
                    derived_local[rel] = dest_path
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    _move_into_place(staged[k], dest_path)
                    set_readonly(dest_path)
                    uow.add_compensation(lambda p=dest_path: safe_unlink(p),
                                         f"remove imported derived file {rel}")
                    derived_imported += 1
                uow.add_compensation(
                    lambda: _prune_empty_dirs(derived_dir),
                    "prune empty derived dirs",
                )

            if progress:
                progress(3, 6, "Copying analysis rows…")

            # 3. acquisition
            for r in src.execute("SELECT * FROM Acquisition_Metadata"):
                row = dict(r); old = row.pop("acquisition_id")
                row["evidence_id"] = remap.get("Evidence_Artifacts", row["evidence_id"])
                remap.add("Acquisition_Metadata", old, _insert(c, "Acquisition_Metadata", row))

            # 4. analysis runs
            for r in src.execute("SELECT * FROM Analysis_Runs ORDER BY run_id"):
                row = dict(r); old = row.pop("run_id")
                row["case_id"] = target_case
                row["evidence_id"] = remap.get("Evidence_Artifacts", row["evidence_id"])
                # the origin's output_path names a file on the ORIGIN machine;
                # when that file travelled in the bundle, point at the local copy
                row["output_path"] = _local_output_path(row.get("output_path"), derived_local)
                remap.add("Analysis_Runs", old, _insert(c, "Analysis_Runs", row))

            # 5. per-evidence analysis result tables
            for table in ("RAM_Processes", "RAM_Network_Connections", "RAM_Dlls",
                          "RAM_CommandLines", "Disk_MFT_Entries", "Disk_Prefetch_Entries",
                          "Disk_Registry_Entries", "Disk_Fs_Entries", "Log_Events",
                          "Net_Capture_Info", "Net_Connections", "Net_Dns_Queries",
                          "Net_Http_Requests", "Net_Tls_Handshakes", "Net_Files"):
                # a bundle written before a table existed simply has no rows for it
                if src.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' "
                               "AND name = ?", (table,)).fetchone() is None:
                    continue
                for r in src.execute(f"SELECT * FROM {table} ORDER BY id"):
                    row = dict(r); old = row.pop("id")
                    row["evidence_id"] = remap.get("Evidence_Artifacts", row["evidence_id"])
                    row["run_id"] = remap.get("Analysis_Runs", row["run_id"])
                    if table == "Net_Files":
                        # a reconstructed object that travelled in the bundle
                        # now lives in this installation's derived folder
                        row["stored_path"] = _local_output_path(
                            row.get("stored_path"), derived_local)
                    remap.add(table, old, _insert(c, table, row))

            if progress:
                progress(4, 6, "Copying findings / IOCs / risk…")

            # 6. findings (superseded_by_id in a 2nd pass -- self-FK)
            supersede_pending = {}
            for r in src.execute("SELECT * FROM Findings ORDER BY finding_id"):
                row = dict(r); old = row.pop("finding_id")
                row["case_id"] = target_case
                row["evidence_id"] = remap.get("Evidence_Artifacts", row["evidence_id"])
                sup = row.pop("superseded_by_id")
                new = _insert(c, "Findings", {**row, "superseded_by_id": None})
                remap.add("Findings", old, new)
                if sup is not None:
                    supersede_pending[new] = sup
            for new_fid, old_sup in supersede_pending.items():
                c.execute("UPDATE Findings SET superseded_by_id = ? WHERE finding_id = ?",
                          (remap.get("Findings", old_sup), new_fid))

            # 7. finding_sources
            for r in src.execute("SELECT * FROM finding_sources"):
                row = dict(r); row.pop("finding_source_id")
                row["finding_id"] = remap.get("Findings", row["finding_id"])
                row["source_row_id"] = remap.source(row["source_table"], row["source_row_id"])
                _insert(c, "finding_sources", row)

            # 8. IOCs + ioc_sources
            for r in src.execute("SELECT * FROM IOCs ORDER BY ioc_id"):
                row = dict(r); old = row.pop("ioc_id")
                row["case_id"] = target_case
                remap.add("IOCs", old, _insert(c, "IOCs", row))
            for r in src.execute("SELECT * FROM ioc_sources"):
                row = dict(r); row.pop("ioc_source_id")
                row["ioc_id"] = remap.get("IOCs", row["ioc_id"])
                row["source_row_id"] = remap.source(row["source_table"], row["source_row_id"])
                _insert(c, "ioc_sources", row)

            # 9. timeline
            for r in src.execute("SELECT * FROM Timeline_Events ORDER BY timeline_event_id"):
                row = dict(r); row.pop("timeline_event_id")
                row["case_id"] = target_case
                row["evidence_id"] = remap.get("Evidence_Artifacts", row["evidence_id"])
                row["source_row_id"] = remap.source(row["source_table"], row["source_row_id"])
                _insert(c, "Timeline_Events", row)

            # 10. MITRE
            for r in src.execute("SELECT * FROM MITRE_Mappings ORDER BY mapping_id"):
                row = dict(r); old = row.pop("mapping_id")
                row["case_id"] = target_case
                row["finding_id"] = remap.get("Findings", row["finding_id"])
                row["ioc_id"] = remap.get("IOCs", row["ioc_id"])
                remap.add("MITRE_Mappings", old, _insert(c, "MITRE_Mappings", row))

            # 11. risk
            for r in src.execute("SELECT * FROM Risk_Scores ORDER BY score_id"):
                row = dict(r); old = row.pop("score_id")
                row["case_id"] = target_case
                remap.add("Risk_Scores", old, _insert(c, "Risk_Scores", row))
            for r in src.execute("SELECT * FROM Risk_Score_Components"):
                row = dict(r); row.pop("component_id")
                row["score_id"] = remap.get("Risk_Scores", row["score_id"])
                row["finding_id"] = remap.get("Findings", row["finding_id"])
                row["ioc_id"] = remap.get("IOCs", row["ioc_id"])
                row["mapping_id"] = remap.get("MITRE_Mappings", row["mapping_id"])
                row["source_row_id"] = remap.source(row["source_table"], row["source_row_id"])
                _insert(c, "Risk_Score_Components", row)

            # 12. reports
            rep_dir.mkdir(parents=True, exist_ok=True)
            for r in src.execute("SELECT * FROM Reports ORDER BY report_id"):
                row = dict(r); row.pop("report_id")
                row["case_id"] = target_case
                name = Path(row["file_path"]).name
                if f"reports/{name}" in staged:
                    dest_path = _unique(rep_dir / name)
                    _move_into_place(staged[f"reports/{name}"], dest_path)
                    uow.add_compensation(lambda p=dest_path: safe_unlink(p),
                                         f"remove imported report {dest_path.name}")
                    row["file_path"] = str(dest_path)
                    reports_imported += 1
                _insert(c, "Reports", row)

            if progress:
                progress(5, 6, "Storing custody subsequence…")

            # 13. custody -- store the subsequence VERBATIM (original hashes),
            # never re-anchored into this installation's global chain.
            bundle_import_id = manifest["payload_sha256"]
            events = [
                json.loads(line)
                for line in audit_bytes.decode("utf-8").splitlines()
                if line.strip()
            ]
            custody_imported = self._imported_custody.add_many(
                target_case, bundle_import_id, events
            )
            subseq_ok, first_bad = self._imported_custody.verify_subsequence(target_case)

            # 14. IMPORT_COMPLETED -- the ONLY event added to the local global chain
            uow.custody.append(
                actor=self.actor, event_type=CustodyEventType.IMPORT_COMPLETED,
                case_id=target_case,
                result=(
                    f"imported from bundle (origin case {origin_case}"
                    + (f", re-id'd to {target_case}" if target_case != origin_case else "")
                    + f"); signer {manifest['signer_fingerprint']}; "
                    f"{custody_imported} custody event(s) stored verbatim in "
                    f"Imported_Custody_Events (import id {bundle_import_id[:16]}…); "
                    f"subsequence self-consistent={subseq_ok}"
                    + ("" if subseq_ok else f" (first failing origin event #{first_bad})")
                    + f". NOTE: {_CHAIN_NOTE}"
                ),
                tool_used="CortexDF/CaseImporter",
            )

        counts = {
            "findings": src.execute("SELECT COUNT(*) FROM Findings").fetchone()[0],
            "iocs": src.execute("SELECT COUNT(*) FROM IOCs").fetchone()[0],
            "risk": src.execute("SELECT COUNT(*) FROM Risk_Scores").fetchone()[0],
        }
        if progress:
            progress(6, 6, "Done.")
        return ImportSummary(
            original_case_id=origin_case, new_case_id=target_case,
            evidence_imported=ev_reverified + len(ev_missing),
            evidence_reverified=ev_reverified, evidence_skipped_missing=ev_missing,
            derived_files_imported=derived_imported,
            reports_imported=reports_imported,
            custody_events_imported=custody_imported,
            custody_subsequence_self_consistent=subseq_ok,
            custody_first_inconsistent_event_id=first_bad,
            findings=counts["findings"], iocs=counts["iocs"], risk_scores=counts["risk"],
            segments_reverified=seg_reverified,
        )


def _move_into_place(src: Path, dst: Path) -> None:
    """Move a staged file to its final path.

    ``os.replace`` is an atomic rename when both paths are on the same
    filesystem (the staging dir is created under ``data_root`` precisely so this
    holds) -- the multi-GB evidence file is not copied a second time. The
    cross-device fallback streams in 1 MiB blocks so memory stays bounded even
    then.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.replace(src, dst)
        return
    except OSError:
        pass
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        shutil.copyfileobj(fin, fout, length=1024 * 1024)
    safe_unlink(src)


def _prune_empty_dirs(root: Path) -> None:
    """Best-effort removal of directories left empty after a rolled-back import."""
    if not root.exists():
        return
    for dirpath, dirs, files in os.walk(root, topdown=False):
        p = Path(dirpath)
        if not dirs and not files:
            try:
                p.rmdir()
            except OSError:
                pass


_LEGACY_STATUS = {
    "OPEN": CaseStatus.OPEN,
    "IN_PROGRESS": CaseStatus.IN_PROGRESS,
    "PAUSED": CaseStatus.PAUSED,
    "CLOSED": CaseStatus.CLOSED,
    "ARCHIVED": CaseStatus.CLOSED,     # pre-021: archiving was a status value
}


def _insert(conn, table: str, row: dict) -> int:
    # `table` is always a literal at the call sites, and `cols` come from the
    # bundled DB's own schema (which is signature-verified before we get here) --
    # but validate both anyway so a crafted bundle can never inject SQL syntax
    # through a table or column name.
    safe_table(table)
    cols = list(row.keys())
    for col in cols:
        safe_ident(col)
    ph = ", ".join("?" for _ in cols)
    cur = conn.execute(
        f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({ph})",
        tuple(row[c] for c in cols),
    )
    return cur.lastrowid


def _local_output_path(origin_path: Optional[str], derived_local: Dict[str, Path]) -> Optional[str]:
    """Map an origin ``.../evidence/derived/<rel>`` path to the imported copy.

    Left unchanged when the output was not in the bundle (a metadata-only
    export): it then still records where the origin kept it.
    """
    if not origin_path:
        return origin_path
    norm = origin_path.replace("\\", "/")
    marker = "/evidence/derived/"
    at = norm.find(marker)
    if at < 0:
        return origin_path
    local = derived_local.get(norm[at + len(marker):])
    return str(local) if local is not None else origin_path


def _free_stem(directory: Path, name: str, segment_names: List[str]) -> str:
    """A stem under which ``name`` and every segment suffix are all unused.

    ``x.E01`` + ``x.E02`` stay ``x.*`` if free, else become ``x (2).*`` together
    -- never ``x (2).E01`` beside ``x.E02``.
    """
    stem = Path(name).stem
    suffixes = [Path(name).suffix] + [Path(s).suffix for s in segment_names]
    candidate, n = stem, 2
    while any((directory / f"{candidate}{s}").exists() for s in suffixes):
        candidate = f"{stem} ({n})"
        n += 1
    return candidate


def _unique(path: Path) -> Path:
    if not path.exists():
        return path
    stem, suf = path.stem, path.suffix
    n = 2
    while (path.parent / f"{stem} ({n}){suf}").exists():
        n += 1
    return path.parent / f"{stem} ({n}){suf}"
