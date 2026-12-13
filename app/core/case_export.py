"""Stage 8 Part B -- export one case to a ``.cortexdf`` bundle.

The core problem (documented, not papered over)
-----------------------------------------------
CortexDF uses **one shared database for every case** and the
``Chain_Of_Custody`` hash chain is **global** -- each event's
``previous_event_hash`` points at whatever event was inserted before it,
regardless of case. Exporting one case therefore means:

1. **Per-case row extraction.** We build a fresh, fully-migrated SQLite file
   (``case-data.db``) and copy only this case's rows into it -- original primary
   keys preserved, import remaps them. A filtered SQLite file (not a JSON dump
   of 20+ tables with nested JSON columns) is chosen because it is
   schema-validated at build time and directly reusable on import.

2. **The custody-chain limitation.** The bundle carries this case's custody
   subsequence with **every event's original ``event_hash`` /
   ``previous_event_hash`` preserved exactly as stored** -- nothing is
   recomputed or re-anchored. Before extraction we append **one** new event to
   the source database, ``EXPORT_BOUNDARY``, which records the export timestamp,
   the export mode, and states plainly that this subsequence chains from a
   global cross-case sequence that is not fully included here. The paired
   ``CASE_EXPORTED`` event (written to the source DB after the bundle exists)
   records the bundle's content hash.

   What can be verified from the bundle -- on the exporting machine and again
   after import -- is that **this case's own event subsequence is internally
   self-consistent**: each event's ``event_hash`` correctly derives from its
   fields plus its ``previous_event_hash``, checked in order. This is not a
   full-database replay.

   Stated wherever chain verification is surfaced: *"this bundle's custody chain
   is internally verified; it does not prove the integrity of the originating
   installation's other cases."*
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from app import TOOL_VERSION
from app.core import bundle, signing
from app.core.events import CustodyEventType
from app.core.hashing import compute_event_hash, sha256_file
from app.core.utils import utcnow_iso
from app.db.connection import Database
from app.db.repositories.base import safe_ident, safe_table

__all__ = ["CaseExporter", "ExportSummary", "SizeEstimate"]

ProgressHook = Callable[[int, int, str], None]

CUSTODY_CHAIN_NOTE = (
    "this bundle's custody chain is internally verified; it does not prove the "
    "integrity of the originating installation's other cases."
)

# (table, where-clause referencing :case / :ev / :find / :ioc / :score)
# copied in FK-dependency order.
_EXPORT_PLAN = [
    ("Cases_Metadata",          "case_id = :case"),
    ("Evidence_Artifacts",      "case_id = :case"),
    ("Evidence_Segments",       "evidence_id IN (:ev)"),
    ("Acquisition_Metadata",    "evidence_id IN (:ev)"),
    ("Analysis_Runs",           "case_id = :case"),
    ("RAM_Processes",           "evidence_id IN (:ev)"),
    ("RAM_Network_Connections", "evidence_id IN (:ev)"),
    ("RAM_Dlls",                "evidence_id IN (:ev)"),
    ("RAM_CommandLines",        "evidence_id IN (:ev)"),
    ("Disk_MFT_Entries",        "evidence_id IN (:ev)"),
    ("Disk_Prefetch_Entries",   "evidence_id IN (:ev)"),
    ("Disk_Registry_Entries",   "evidence_id IN (:ev)"),
    ("Disk_Fs_Entries",         "evidence_id IN (:ev)"),
    ("Log_Events",              "evidence_id IN (:ev)"),
    ("Net_Capture_Info",        "evidence_id IN (:ev)"),
    ("Net_Connections",         "evidence_id IN (:ev)"),
    ("Net_Dns_Queries",         "evidence_id IN (:ev)"),
    ("Net_Http_Requests",       "evidence_id IN (:ev)"),
    ("Net_Tls_Handshakes",      "evidence_id IN (:ev)"),
    ("Net_Files",               "evidence_id IN (:ev)"),
    ("Findings",                "case_id = :case"),
    ("finding_sources",         "finding_id IN (:find)"),
    ("IOCs",                    "case_id = :case"),
    ("ioc_sources",             "ioc_id IN (:ioc)"),
    ("Timeline_Events",         "case_id = :case"),
    ("MITRE_Mappings",          "case_id = :case"),
    ("Risk_Scores",             "case_id = :case"),
    ("Risk_Score_Components",   "score_id IN (:score)"),
    ("Reports",                 "case_id = :case"),
    ("Chain_Of_Custody",        "case_id = :case OR evidence_id IN (:ev)"),
]


@dataclass
class SizeEstimate:
    """A pre-export estimate, shown to the investigator before they commit."""
    include_evidence: bool
    evidence_bytes: int = 0          # sum of Evidence_Artifacts.size_bytes (full mode)
    evidence_missing_bytes: int = 0  # size of records whose file is not on disk
    derived_bytes: int = 0           # evidence/derived/** analysis outputs (full mode)
    report_bytes: int = 0
    metadata_bytes: int = 0          # rough allowance for case-data.db
    evidence_files: int = 0
    derived_files: int = 0

    @property
    def total_bytes(self) -> int:
        base = self.metadata_bytes + self.report_bytes
        if self.include_evidence:
            base += self.evidence_bytes + self.derived_bytes
        return base

    def human(self) -> str:
        return _human_size(self.total_bytes)


@dataclass
class ExportSummary:
    case_id: str
    out_path: str
    include_evidence: bool = True
    evidence_bundled: int = 0
    evidence_missing: List[str] = field(default_factory=list)
    derived_files_bundled: int = 0
    reports_bundled: int = 0
    custody_events: int = 0
    custody_all_self_consistent: bool = True
    custody_entry_point_hash: str = ""
    export_boundary_event_id: Optional[int] = None
    content_hash: str = ""
    signer_fingerprint: str = ""
    manifest: dict = field(default_factory=dict)


class CaseExporter:
    def __init__(self, db: Database, data_root: Path | str, *, actor: str,
                 key_dir: Optional[Path] = None) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self.key_dir = Path(key_dir) if key_dir else None
        from app.db.repositories import ChainOfCustodyRepository
        self._custody = ChainOfCustodyRepository(db)

    # -- size estimate (no side effects) -----------------------
    def estimate_size(self, case_id: str, *, include_evidence: bool = True) -> SizeEstimate:
        c = self.db.connection
        est = SizeEstimate(include_evidence=include_evidence)
        for eid, stored, size in c.execute(
            "SELECT evidence_id, stored_path, size_bytes FROM Evidence_Artifacts "
            "WHERE case_id = ?", (case_id,)
        ):
            size = size or 0
            if stored and Path(stored).is_file():
                est.evidence_bytes += size
                est.evidence_files += 1
            else:
                est.evidence_missing_bytes += size
        # further segment files of split E01 evidence are bundled too
        for stored, size in c.execute(
            "SELECT s.stored_path, s.size_bytes FROM Evidence_Segments s "
            "JOIN Evidence_Artifacts e ON e.evidence_id = s.evidence_id "
            "WHERE e.case_id = ?", (case_id,)
        ):
            if stored and Path(stored).is_file():
                est.evidence_bytes += size or 0
                est.evidence_files += 1
            else:
                est.evidence_missing_bytes += size or 0
        est.derived_bytes, est.derived_files = self._derived_totals(case_id)
        for (fp,) in c.execute("SELECT file_path FROM Reports WHERE case_id = ?", (case_id,)):
            p = Path(fp)
            if p.is_file():
                est.report_bytes += p.stat().st_size
        # case-data.db is a filtered copy of ~20 tables; a small fixed allowance
        # plus a little per analysis row is close enough for a pre-flight number.
        by_case = ("Timeline_Events", "IOCs", "Findings")
        by_evidence = ("RAM_Processes", "RAM_Dlls", "Disk_MFT_Entries", "Log_Events")
        rows = 0
        for tbl in by_case:
            rows += c.execute(
                f"SELECT COUNT(*) FROM {tbl} WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
        for tbl in by_evidence:
            rows += c.execute(
                f"SELECT COUNT(*) FROM {tbl} WHERE evidence_id IN "
                f"(SELECT evidence_id FROM Evidence_Artifacts WHERE case_id = ?)",
                (case_id,),
            ).fetchone()[0]
        est.metadata_bytes = 200_000 + rows * 400
        return est

    def _derived_totals(self, case_id: str) -> tuple[int, int]:
        root = self.data_root / case_id / "evidence" / "derived"
        total = count = 0
        if root.is_dir():
            for dirpath, _dirs, names in os.walk(root):
                for n in names:
                    fp = Path(dirpath) / n
                    try:
                        total += fp.stat().st_size
                        count += 1
                    except OSError:
                        pass
        return total, count

    # -- entry point --------------------------------------------
    def export(
        self, case_id: str, out_path: Path | str, passphrase: str, *,
        include_evidence: bool = True,
        progress: Optional[ProgressHook] = None,
    ) -> ExportSummary:
        """Export ``case_id`` to a ``.cortexdf`` bundle.

        ``include_evidence`` -- when True (default, "full evidence" mode) the
        actual evidence files **and** every ``evidence/derived/**`` analysis
        output (Volatility JSONs, parsed disk/log artifacts) are copied into the
        bundle and re-verified on import. Full mode reads each file into memory,
        so for multi-GB RAM/disk images use ``include_evidence=False``
        ("metadata + findings + report" mode): the bundle then carries the
        evidence *records* (with their SHA-256) plus all findings / IOCs /
        timeline / risk / reports, but no raw bytes.
        """
        self._include_evidence = include_evidence
        c = self.db.connection
        if c.execute("SELECT 1 FROM Cases_Metadata WHERE case_id = ?", (case_id,)).fetchone() is None:
            raise ValueError(f"no such case: {case_id!r}")

        # -- STEP 1: append the EXPORT_BOUNDARY marker to the SOURCE database,
        # BEFORE extraction, so it becomes the last event of the exported
        # subsequence. Its hashes are then preserved verbatim in the bundle like
        # every other event.
        mode = "full-evidence" if include_evidence else "metadata-only"
        boundary_ts = utcnow_iso()
        boundary = self._custody.append(
            actor=self.actor, event_type=CustodyEventType.EXPORT_BOUNDARY,
            case_id=case_id, timestamp=boundary_ts,
            result=(
                f"Export boundary ({mode}) at {boundary_ts}. This case's custody "
                f"subsequence up to and including this event is being written to a "
                f".cortexdf bundle. Those events chain from CortexDF's global "
                f"cross-case custody sequence, which is NOT fully included in the "
                f"export; only this case's own subsequence self-consistency can be "
                f"verified from the bundle. The bundle content hash is recorded in "
                f"the CASE_EXPORTED event that follows this one."
            ),
            tool_used="CortexDF/CaseExporter",
        )

        if progress:
            progress(0, 5, "Collecting this case's rows...")
        ev_ids = [r[0] for r in c.execute(
            "SELECT evidence_id FROM Evidence_Artifacts WHERE case_id = ?", (case_id,))]
        find_ids = [r[0] for r in c.execute(
            "SELECT finding_id FROM Findings WHERE case_id = ?", (case_id,))]
        ioc_ids = [r[0] for r in c.execute(
            "SELECT ioc_id FROM IOCs WHERE case_id = ?", (case_id,))]
        score_ids = [r[0] for r in c.execute(
            "SELECT score_id FROM Risk_Scores WHERE case_id = ?", (case_id,))]

        case_db_bytes = self._build_case_db(case_id, ev_ids, find_ids, ioc_ids, score_ids)

        if progress:
            progress(1, 5, "Copying evidence files...")
        ev_files, ev_manifest, missing = self._collect_evidence(case_id, progress)
        derived_files = self._collect_derived(case_id) if include_evidence else {}

        if progress:
            progress(2, 5, "Copying reports...")
        report_files = self._collect_reports(case_id)

        if progress:
            progress(3, 5, "Building audit log...")
        audit_bytes, entry_hash, all_ok, n_events = self._build_audit_log(case_id, ev_ids)

        # values are bytes (small synthesized content) or a Path (streamed
        # chunk-by-chunk by write_bundle -- an evidence image is never read whole)
        inner: Dict[str, object] = {
            "case-data.db": case_db_bytes,
            "evidence-manifest.json": json.dumps(ev_manifest, indent=2).encode("utf-8"),
            "audit-log.jsonl": audit_bytes,
        }
        for name, src in ev_files.items():
            inner[f"evidence/{name}"] = src
        for name, src in derived_files.items():
            inner[f"evidence/derived/{name}"] = src
        for name, src in report_files.items():
            inner[f"reports/{name}"] = src

        if progress:
            progress(4, 5, "Encrypting + signing...")
        key = signing.ensure_keypair(self.key_dir)
        schema_versions = sorted(
            r[0] for r in c.execute("SELECT version FROM schema_migrations")
        )
        manifest = bundle.write_bundle(
            out_path, inner,
            case_id=case_id, tool_version=TOOL_VERSION,
            schema_migrations=schema_versions,
            passphrase=passphrase, signing_key=key,
            extra={
                "export_mode": mode,
                "include_evidence": include_evidence,
                "evidence_count": len(ev_files),
                "evidence_segment_count": sum(len(e.get("segments", [])) for e in ev_manifest),
                "evidence_missing": missing,
                "derived_file_count": len(derived_files),
                "report_count": len(report_files),
                "custody_event_count": n_events,
                "custody_entry_point_hash": entry_hash,
                "custody_all_self_consistent": all_ok,
                "custody_export_boundary_ts": boundary_ts,
                "custody_chain_note": CUSTODY_CHAIN_NOTE,
            },
        )
        content_hash = manifest["payload_sha256"]

        # -- paired CASE_EXPORTED: now the content hash is known. Stays in the
        # source DB only (it is appended after extraction, so it is not in the
        # bundle).
        self._custody.append(
            actor=self.actor, event_type=CustodyEventType.CASE_EXPORTED,
            case_id=case_id,
            result=(
                f"exported to {Path(out_path).name} ({mode}); "
                f"bundle content hash sha256:{content_hash}; "
                f"signer {manifest['signer_fingerprint']}; "
                f"{len(ev_files)} evidence file(s), {len(derived_files)} derived file(s), "
                f"{n_events} custody event(s); boundary event #{boundary.event_id}"
            ),
            tool_used="CortexDF/CaseExporter",
        )
        if progress:
            progress(5, 5, "Done.")
        return ExportSummary(
            case_id=case_id, out_path=str(out_path), include_evidence=include_evidence,
            evidence_bundled=len(ev_files), evidence_missing=missing,
            derived_files_bundled=len(derived_files),
            reports_bundled=len(report_files), custody_events=n_events,
            custody_all_self_consistent=all_ok, custody_entry_point_hash=entry_hash,
            export_boundary_event_id=boundary.event_id, content_hash=content_hash,
            signer_fingerprint=manifest["signer_fingerprint"], manifest=manifest,
        )

    # -- filtered per-case SQLite -----------------------------
    def _build_case_db(self, case_id, ev_ids, find_ids, ioc_ids, score_ids) -> bytes:
        from app.db.migrations import migrate  # lazy: avoids an import cycle

        tmp_dir = Path(tempfile.mkdtemp(prefix="cortexdf_export_"))
        try:
            tmp = tmp_dir / "case-data.db"
            dest = Database(str(tmp))
            try:
                migrate(dest)
                dc = dest.connection
                sc = self.db.connection
                dc.execute("PRAGMA foreign_keys = OFF")
                try:
                    dc.execute("BEGIN")
                    for table, where in _EXPORT_PLAN:
                        safe_table(table)   # literal, but keep the guard uniform
                        clause, params = _expand(
                            where, case_id, ev_ids, find_ids, ioc_ids, score_ids)
                        cols = [r[1] for r in sc.execute(f"PRAGMA table_info({table})")]
                        for col in cols:
                            safe_ident(col)
                        rows = sc.execute(
                            f"SELECT {', '.join(cols)} FROM {table} WHERE {clause}", params
                        ).fetchall()
                        if not rows:
                            continue
                        ph = ", ".join("?" for _ in cols)
                        dc.executemany(
                            f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({ph})",
                            [tuple(r) for r in rows],
                        )
                    dc.execute("COMMIT")
                except BaseException:
                    dc.execute("ROLLBACK")
                    raise
                finally:
                    dc.execute("PRAGMA foreign_keys = ON")
            finally:
                dest.close()
            return tmp.read_bytes()
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)   # no leaked temp dir

    # -- evidence + reports --------------------------------
    def _collect_evidence(self, case_id, progress):
        """Locate this case's evidence files. Returns ``{bundle_name: Path}`` for
        the files to stream into the bundle (never read into memory here), plus
        the per-file manifest and the list of names missing on disk.

        An evidence item can be several files: a split E01 is segment 1 (the
        ``Evidence_Artifacts`` row) plus segments 2..N (``Evidence_Segments``).
        Every segment is re-hashed and bundled exactly like the primary file and
        listed under its evidence entry's ``segments`` -- a bundle that carried
        only segment 1 would import an image that can never be analysed."""
        c = self.db.connection
        rows = c.execute(
            "SELECT evidence_id, file_name, stored_path, sha256, size_bytes, archived_at "
            "FROM Evidence_Artifacts WHERE case_id = ? ORDER BY evidence_id", (case_id,)
        ).fetchall()
        segments: Dict[int, list] = {}
        for seg in c.execute(
            "SELECT s.evidence_id, s.segment_number, s.file_name, s.stored_path, "
            "s.sha256, s.size_bytes FROM Evidence_Segments s "
            "JOIN Evidence_Artifacts e ON e.evidence_id = s.evidence_id "
            "WHERE e.case_id = ? ORDER BY s.evidence_id, s.segment_number", (case_id,)
        ):
            segments.setdefault(seg[0], []).append(seg[1:])
        include = getattr(self, "_include_evidence", True)
        files: Dict[str, Path] = {}
        manifest = []
        missing = []

        def check(entry: dict, path: Path, expected: str, label: str) -> None:
            """Set ``entry['status']`` the same way for a primary file or a segment."""
            if not path.is_file():
                entry["status"] = "missing_on_disk"
                missing.append(label)
            elif not include:
                entry["status"] = "metadata_only"      # file exists, not bundled
            else:
                if progress:
                    progress(1, 5, f"Hashing evidence ({label})...")
                actual = sha256_file(path)              # streamed -- never buffers the file
                if actual != expected:
                    entry["status"] = "hash_mismatch_at_export"
                    entry["sha256_actual"] = actual
                else:
                    entry["status"] = "bundled"
                files[entry["bundle_name"]] = path

        for r in rows:
            eid, fname, stored, sha, size, archived = r
            entry = {"evidence_id": eid, "file_name": fname,
                     "bundle_name": f"{eid}__{Path(fname).name}",
                     "sha256": sha, "size_bytes": size,
                     "archived": bool(archived)}
            check(entry, Path(stored), sha, fname)
            seg_entries = []
            for number, sname, sstored, ssha, ssize in segments.get(eid, []):
                seg = {"segment_number": number, "file_name": sname,
                       "bundle_name": f"{eid}__seg{number:03d}__{Path(sname).name}",
                       "sha256": ssha, "size_bytes": ssize}
                check(seg, Path(sstored), ssha, sname)
                seg_entries.append(seg)
            if seg_entries:
                entry["segments"] = seg_entries
            manifest.append(entry)
        return files, manifest, missing

    def _collect_derived(self, case_id) -> Dict[str, Path]:
        """Every file under ``data/<case>/evidence/derived/`` -- the analysis
        outputs (Volatility plugin JSON, parsed disk/log artifacts). Keyed by
        path relative to that folder; values are Paths, streamed by write_bundle."""
        root = self.data_root / case_id / "evidence" / "derived"
        out: Dict[str, Path] = {}
        if not root.is_dir():
            return out
        for dirpath, _dirs, names in os.walk(root):
            for n in names:
                fp = Path(dirpath) / n
                rel = fp.relative_to(root).as_posix()
                out[rel] = fp
        return out

    def _collect_reports(self, case_id) -> Dict[str, Path]:
        c = self.db.connection
        out: Dict[str, Path] = {}
        for (fp,) in c.execute("SELECT file_path FROM Reports WHERE case_id = ?", (case_id,)):
            p = Path(fp)
            if p.is_file():
                out[p.name] = p
        return out

    # -- audit log (custody subsequence + self-consistency) ---
    def _build_audit_log(self, case_id, ev_ids):
        c = self.db.connection
        ph = ",".join("?" for _ in ev_ids) or "NULL"
        rows = c.execute(
            f"SELECT event_id, case_id, evidence_id, actor, timestamp, event_type, "
            f"result, tool_used, previous_event_hash, event_hash "
            f"FROM Chain_Of_Custody "
            f"WHERE case_id = ? OR evidence_id IN ({ph}) ORDER BY event_id ASC",
            (case_id, *ev_ids),
        ).fetchall()
        lines = []
        all_ok = True
        for r in rows:
            (eid, cid, evid, actor, ts, etype, result, tool, prev, ehash) = r
            recomputed = compute_event_hash(
                previous_event_hash=prev, case_id=cid, evidence_id=evid,
                actor=actor, timestamp=ts, event_type=etype,
                result=result, tool_used=tool,
            )
            ok = (recomputed == ehash)
            all_ok = all_ok and ok
            lines.append(json.dumps({
                "event_id": eid, "case_id": cid, "evidence_id": evid,
                "actor": actor, "timestamp": ts, "event_type": etype,
                "result": result, "tool_used": tool,
                "previous_event_hash": prev, "event_hash": ehash,
                "recomputed_event_hash": recomputed,
                "self_consistent": ok,
            }, sort_keys=True))
        entry_hash = rows[0][8] if rows else ""  # previous_event_hash of first event
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), \
            entry_hash, all_ok, len(rows)


def _human_size(n: int) -> str:
    step = 1024.0
    val = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < step or unit == "TB":
            return f"{val:.0f} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= step
    return f"{val:.1f} TB"


def _expand(where: str, case_id, ev_ids, find_ids, ioc_ids, score_ids):
    """Turn a plan WHERE (with :case / :ev / :find / :ioc / :score tokens) into a
    concrete SQL clause + ordered param list. Tokens appear left-to-right in the
    plan, so params are collected in that order."""
    out = where
    params: list = []
    id_sets = {":ev": ev_ids, ":find": find_ids, ":ioc": ioc_ids, ":score": score_ids}

    # :case first (it is always the leftmost token when present)
    if ":case" in out:
        out = out.replace(":case", "?")
        params.append(case_id)

    for token, ids in id_sets.items():
        if token not in out:
            continue
        if ids:
            out = out.replace(token, ",".join("?" for _ in ids))
            params.extend(ids)
        else:
            out = out.replace(token, "NULL")
    return out, params
