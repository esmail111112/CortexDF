"""Disk Analyzer -- NTFS $MFT + Prefetch + Registry, and ext2/3/4 file listing.

Matches the project brief: no imaging, no carving, no BitLocker, no full
content extraction. For a disk image the run is, under **one**
``analysis_guard(evidence_id)`` (held by ``CaseManager.run_disk_analysis``):

    volume      -> layout.json   (container, partition table, filesystem of
                                  every volume; decides which modules apply)
    mft         -> Disk_MFT_Entries      + mft.json        } first NTFS volume
    prefetch    -> Disk_Prefetch_Entries + prefetch.json   }
    registry    -> Disk_Registry_Entries + registry.json   } (+ extracted hives/)
    filesystem  -> Disk_Fs_Entries       + files.json      every ext2/3/4 volume

Every step gets its own ``Analysis_Runs`` row and fails independently. A
module that fails produces ONE ``DISK`` / ``WARNING`` Finding that says what
went wrong and what to do about it. An image CortexDF cannot analyse at all
(unsupported filesystem, encrypted volume, unreadable container, incomplete E01
set) produces one Finding naming the cause -- modules that cannot apply are not
run, so the investigator never sees the same underlying error three times.
Completed modules produce one ``DISK`` / ``INFO`` summary Finding each.

A :class:`~app.core.disk_artifacts.LooseArtifacts` provider (a carved $MFT /
Prefetch / hive folder, and the tests' seam) has no image layout: it runs the
three NTFS modules directly, as before.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from importlib import metadata as _md
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from app.core.analysis import AnalysisRun, AnalyzerType
from app.core.disk_artifacts import ImageArtifacts, LooseArtifacts
from app.core.disk_image import (
    ENCRYPTED_FS,
    FS_NAMES,
    DiskImageError,
    ImageLayout,
)
from app.core.events import CustodyEventType
from app.core.ext_listing import ExtLister
from app.core.fileops import writable_output_dir
from app.core.findings import Finding, FindingCategory, FindingSeverity
from app.core.mft_parser import MftParser
from app.core.models import DiskPrefetchEntry, DiskRegistryEntry, Evidence
from app.core.prefetch_parser import PrefetchParser
from app.core.registry_parser import RegistryParser
from app.core.utils import utcnow_iso
from app.db.connection import Database
from app.db.repositories import (
    AnalysisRunsRepository,
    ChainOfCustodyRepository,
    DiskRepository,
    EvidenceRepository,
    FindingsRepository,
)

__all__ = [
    "DiskAnalyzer", "DiskAnalysisSummary", "ModuleOutcome", "DISK_MODULES",
    "FS_MODULE", "explain_unsupported",
]

TOOL_TAG = "CortexDF/DiskAnalyzer"
DISK_MODULES = ("mft", "prefetch", "registry")   # the NTFS / Windows modules
FS_MODULE = "filesystem"                          # ext2/3/4 file listing
_PARSE_ERRORS_SHOWN = 8


def _lib_version(name: str) -> str:
    try:
        return _md.version(name)
    except Exception:
        return "?"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def explain_unsupported(layout: ImageLayout) -> Tuple[str, str]:
    """(title, summary incl. "What to do") for an image with nothing analysable."""
    supported = ("CortexDF's disk analysis supports NTFS (Windows $MFT, Prefetch and "
                 "Registry) and ext2/3/4 (file listing with timestamps)")
    if layout.scheme == "unrecognised":
        return (
            "Disk analysis: no partition table or known filesystem found",
            f"{layout.describe()}. CortexDF looked for an MBR, GPT, APM or BSD "
            "partition table and for NTFS, FAT, exFAT, ext2/3/4, XFS, Btrfs, HFS+, "
            "APFS, ReFS, ISO 9660, BitLocker, LUKS and LVM signatures, and found "
            "none. The file may not be a disk image (memory images belong under RAM "
            "evidence), may be wiped or encrypted as a whole disk, or may be "
            "damaged.\n\nWhat to do: look at the first sectors with a hex viewer "
            "or The Sleuth Kit (`mmls`, `fsstat`). If it is a virtual-disk "
            "container, convert it to raw (`qemu-img convert -O raw`) and import "
            "the raw image.",
        )
    recognised = [v for v in layout.volumes if v.fs_type]
    if not recognised:
        where = "; ".join(
            f"#{v.index} at offset {v.offset:,}"
            + (f" (type {v.part_type})" if v.part_type else "") for v in layout.volumes
        ) or "no entries"
        return (
            f"Disk analysis: no recognisable filesystem in the {layout.scheme} partitions",
            f"The {layout.scheme} partition table lists "
            f"{_plural(len(layout.volumes), 'partition')} ({where}), but none starts "
            f"with a filesystem signature CortexDF recognises. {supported}.\n\n"
            "What to do: check the partitions with `mmls` / `fsstat`. If a partition "
            "is encrypted with a product CortexDF does not detect (e.g. VeraCrypt), "
            "decrypt it first. If the image was captured from a single partition "
            "rather than the whole disk, its offsets will not match the table -- "
            "re-acquire the whole disk.",
        )

    names = sorted({v.fs_name for v in recognised})
    plain = [v for v in recognised if v.fs_type not in ENCRYPTED_FS | {"lvm2", "swap"}]
    hints = []
    if plain:
        fs = sorted({v.fs_name for v in plain})
        hints.append(
            f"analyse the {' / '.join(fs)} volume with a tool that reads it (The "
            "Sleuth Kit `fls -r -m /`, Autopsy, or mount the raw image read-only)")
    if any(v.fs_type in ENCRYPTED_FS for v in recognised):
        hints.append(
            "decrypt the encrypted volume (BitLocker: `manage-bde -unlock` on a "
            "mounted copy, or `dislocker`; LUKS: `cryptsetup open`), image the "
            "decrypted volume as raw and import that image")
    if any(v.fs_type == "lvm2" for v in recognised):
        hints.append(
            "extract the logical volume(s) from the LVM physical volume "
            "(`losetup` + `vgchange -ay`, then `dd` the logical volume) and import "
            "each logical volume as a raw image")
    if any(v.fs_type == "swap" for v in recognised):
        hints.append("a swap area holds no files; string-search it separately if needed")
    what = "This image contains " + "; ".join(v.label() for v in recognised)
    return (
        f"Disk analysis: unsupported filesystem ({', '.join(names)})",
        f"{what}. {supported} only, so no filesystem results were produced.\n\n"
        "What to do: " + "; ".join(hints) + ". The evidence item stays in the case "
        "with its integrity record either way.",
    )


@dataclass
class ModuleOutcome:
    module: str
    status: str = "FAILED"        # COMPLETED | FAILED
    run_id: Optional[int] = None
    row_count: int = 0
    output_path: Optional[str] = None
    command: str = ""
    error_message: Optional[str] = None
    extra: dict = field(default_factory=dict)


@dataclass
class DiskAnalysisSummary:
    evidence_id: int
    case_id: str
    outcomes: List[ModuleOutcome] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    output_dir: str = ""
    layout: Optional[dict] = None          # ImageLayout.to_dict(), images only
    problem: Optional[str] = None           # why nothing (more) could be analysed
    notes: List[str] = field(default_factory=list)

    @property
    def completed(self) -> List[ModuleOutcome]:
        return [o for o in self.outcomes if o.status == "COMPLETED"]

    @property
    def failed(self) -> List[ModuleOutcome]:
        return [o for o in self.outcomes if o.status == "FAILED"]

    @property
    def any_succeeded(self) -> bool:
        return bool(self.completed)


# progress(done, total, message)
ProgressHook = Callable[[int, int, str], None]


class DiskAnalyzer:
    def __init__(
        self,
        db: Database,
        data_root: Path | str,
        *,
        actor: str,
        artifacts_factory: Callable[[str], object] = ImageArtifacts,
        modules: tuple = DISK_MODULES,
    ) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self.artifacts_factory = artifacts_factory
        self.modules = tuple(modules)
        self._evidence = EvidenceRepository(db)
        self._runs = AnalysisRunsRepository(db)
        self._disk = DiskRepository(db)
        self._findings = FindingsRepository(db)
        self._custody = ChainOfCustodyRepository(db)
        self._created: List[Finding] = []

    def output_dir(self, case_id: str, evidence_id: int) -> Path:
        return self.data_root / case_id / "evidence" / "derived" / "disk" / str(evidence_id)


    # -- entry point --------------------------------------
    def analyze(
        self,
        evidence: Evidence,
        image_path: str,
        *,
        actor: Optional[str] = None,
        progress: Optional[ProgressHook] = None,
    ) -> DiskAnalysisSummary:
        actor = actor or self.actor
        case_id = evidence.case_id
        evidence_id = evidence.evidence_id
        out_dir = writable_output_dir(self.output_dir(case_id, evidence_id))
        self._created = []

        summary = DiskAnalysisSummary(
            evidence_id=evidence_id, case_id=case_id, output_dir=str(out_dir)
        )

        prior_finding_ids = [
            f.finding_id
            for f in self._findings.list_for_evidence(evidence_id, include_superseded=False)
            if f.category == FindingCategory.DISK
        ]
        self._disk.delete_for_evidence(evidence_id)

        artifacts = self.artifacts_factory(image_path)

        self._custody.append(
            actor=actor, event_type=CustodyEventType.ANALYSIS_STARTED,
            case_id=case_id, evidence_id=evidence_id,
            result=f"Disk analysis: {', '.join(self.modules)}",
            tool_used=TOOL_TAG,
        )

        modules: List[str] = list(self.modules)
        if hasattr(artifacts, "layout"):
            if progress:
                progress(0, 1, "Locating volumes…")
            modules = self._locate(evidence, artifacts, out_dir, summary)

        total = len(modules)
        runners = {
            "mft": self._run_mft,
            "prefetch": self._run_prefetch,
            "registry": self._run_registry,
            FS_MODULE: self._run_filesystem,
        }
        for i, module in enumerate(modules):
            if progress:
                progress(i, total, f"Running {module} module…")
            summary.outcomes.append(runners[module](evidence, artifacts, out_dir, actor))
        if progress:
            progress(total, total, "Summarising…")

        summary.notes = list(getattr(artifacts, "notes", []))
        self._summary_findings(evidence, summary)
        summary.findings = list(self._created)

        if prior_finding_ids and summary.findings:
            anchor = summary.findings[0].finding_id
            for old_id in prior_finding_ids:
                if old_id is not None and old_id != anchor:
                    self._findings.supersede(old_id, anchor)

        result = (
            f"{len(summary.completed)}/{total} modules ok; "
            f"failed: {', '.join(o.module for o in summary.failed) or 'none'}"
        )
        if summary.problem:
            result += f"; not analysable: {summary.problem[:300]}"
        self._custody.append(
            actor=actor, event_type=CustodyEventType.ANALYSIS_COMPLETED,
            case_id=case_id, evidence_id=evidence_id,
            result=result, tool_used=TOOL_TAG,
        )
        return summary

    # -- run bookkeeping ---------------------------------
    def _start_run(self, evidence: Evidence, module: str, command: str) -> AnalysisRun:
        return self._runs.start(
            AnalysisRun(
                case_id=evidence.case_id, evidence_id=evidence.evidence_id,
                analyzer_type=AnalyzerType.DISK, tool_name="cortexdf-disk",
                tool_version=None, plugin_or_module=module,
                command_executed=command, started_at=utcnow_iso(),
            )
        )

    def _add(self, finding: Finding) -> Finding:
        stored = self._findings.add(finding)
        self._created.append(stored)
        return stored

    def _finding(self, evidence, severity, title, summary, details) -> Finding:
        return self._add(Finding(
            case_id=evidence.case_id, evidence_id=evidence.evidence_id,
            category=FindingCategory.DISK, severity=severity,
            title=title, summary=summary, details=details, source_reference=TOOL_TAG,
        ))

    def _info(self, evidence, title, summary, details) -> Finding:
        return self._finding(evidence, FindingSeverity.INFO, title, summary, details)

    def _fail(self, evidence, outcome: ModuleOutcome, message: str, *,
              action: Optional[str] = None, title: Optional[str] = None) -> ModuleOutcome:
        """Mark the run FAILED and record ONE finding saying what and what to do."""
        outcome.status = "FAILED"
        outcome.error_message = message
        if outcome.run_id is not None:
            self._runs.mark_failed(outcome.run_id, message)
        body = message + (f"\n\nWhat to do: {action}" if action else "")
        details = {"module": outcome.module, "error": message[:1500]}
        if action:
            details["action"] = action
        self._finding(
            evidence, FindingSeverity.WARNING,
            title or f"Disk analysis: {outcome.module} module failed to run",
            body, details,
        )
        return outcome

    @staticmethod
    def _write_json(path: Path, rows) -> None:
        path.write_text(json.dumps(rows, indent=1, default=str), encoding="utf-8")

    # -- volume location ----------------------------------
    def _locate(self, evidence, artifacts, out_dir: Path,
                summary: DiskAnalysisSummary) -> List[str]:
        """Record the image layout and decide which modules apply to it."""
        outcome = ModuleOutcome(
            module="volume",
            command="CortexDF disk_image :: container, partition table, filesystem signatures",
        )
        outcome.run_id = self._start_run(evidence, "volume", outcome.command).run_id
        try:
            layout = artifacts.layout()
        except DiskImageError as exc:
            summary.problem = str(exc)
            self._fail(evidence, outcome, str(exc),
                       title="Disk analysis: the disk image could not be opened")
            return []
        except Exception as exc:
            summary.problem = f"{type(exc).__name__}: {exc}"
            self._fail(
                evidence, outcome, f"The image could not be read: {summary.problem}",
                title="Disk analysis: the disk image could not be opened",
                action="The file is probably damaged. Check it against the hash in the "
                       "acquisition log, and re-acquire or re-copy it if they differ.",
            )
            return []

        summary.layout = layout.to_dict()
        json_path = out_dir / "layout.json"
        self._write_json(json_path, summary.layout)
        self._runs.mark_completed(outcome.run_id, str(json_path))

        if layout.scheme == "standalone-mft":
            self._info(
                evidence, "Disk analysis: the evidence is a standalone $MFT",
                "The evidence file is an NTFS $MFT on its own, not a disk image. Its "
                "file records are parsed; Prefetch and Registry need the files of a "
                "whole NTFS volume, so those modules do not apply.\n\nWhat to do: "
                "import the full disk image to get Prefetch and Registry results.",
                {"layout": summary.layout},
            )
            return ["mft"] if "mft" in self.modules else []

        modules: List[str] = []
        if layout.ntfs:
            modules += [m for m in self.modules if m in DISK_MODULES]
        if layout.ext:
            modules.append(FS_MODULE)

        self._info(
            evidence, f"Disk image: {layout.describe()}",
            "Layout found before analysis: container, partition table and the "
            "filesystem of every volume. " + (
                "Analysed: " + ", ".join(
                    [f"NTFS partition #{layout.ntfs[0].index} ($MFT, Prefetch, Registry)"]
                    if layout.ntfs else []
                ) + ("; " if layout.ntfs and layout.ext else "") + ", ".join(
                    f"{v.fs_name} partition #{v.index} (file listing)" for v in layout.ext
                ) + "." if modules else "Nothing in it can be analysed -- see the warning."
            ),
            {"layout": summary.layout},
        )

        encrypted = layout.with_fs(ENCRYPTED_FS)
        if encrypted and modules:
            self._finding(
                evidence, FindingSeverity.WARNING,
                f"Disk analysis: {_plural(len(encrypted), 'encrypted volume')} not analysed",
                "; ".join(v.label() for v in encrypted) + ". Their contents cannot "
                "be read without the recovery key or passphrase.\n\nWhat to do: "
                "decrypt the volume (BitLocker: `manage-bde -unlock` on a mounted copy, "
                "or `dislocker`; LUKS: `cryptsetup open`), image the decrypted volume "
                "as raw and import it as separate evidence.",
                {"volumes": [v.index for v in encrypted]},
            )

        if not modules:
            title, text = explain_unsupported(layout)
            summary.problem = text.split("\n\n")[0]
            self._finding(evidence, FindingSeverity.WARNING, title, text,
                          {"layout": summary.layout})
        return modules

    # -- MFT module -------------------------------------
    def _run_mft(self, evidence, artifacts, out_dir: Path, actor: str) -> ModuleOutcome:
        lib = f"dissect.ntfs {_lib_version('dissect.ntfs')}"
        outcome = ModuleOutcome(module="mft", command=f"{lib} :: $MFT parse")
        run = self._start_run(evidence, "mft", outcome.command)
        outcome.run_id = run.run_id

        parser = MftParser()
        try:
            with artifacts.mft_source() as source:
                if source is None:
                    return self._fail(evidence, outcome,
                                      "no NTFS volume / $MFT available in the evidence",
                                      action="Import a disk image or a carved $MFT file.")
                outcome.extra["other_ntfs_partitions"] = source.other_ntfs_partitions
                outcome.extra["partition_index"] = source.partition_index
                if source.kind == "stream":
                    entries = parser.parse_mft_stream(
                        source.stream, evidence_id=evidence.evidence_id,
                        run_id=run.run_id, partition_index=source.partition_index,
                    )
                else:
                    entries, _raw = parser.parse_volume(
                        source.ntfs,
                        evidence_id=evidence.evidence_id, run_id=run.run_id,
                        partition_index=source.partition_index,
                    )
        except Exception as exc:
            return self._fail(
                evidence, outcome, f"{type(exc).__name__}: {exc}",
                action="The $MFT could not be parsed. If the evidence is a split E01, "
                       "check that every segment was imported; otherwise the volume "
                       "may be damaged -- confirm with The Sleuth Kit (`fsstat`, "
                       "`fls`) before relying on the other results.",
            )

        with self.db.transaction():
            outcome.row_count = self._disk.add_mft_entries(entries)

        json_path = out_dir / "mft.json"
        self._write_json(json_path, [asdict(e) for e in entries])
        outcome.output_path = str(json_path)
        outcome.status = "COMPLETED"
        self._runs.mark_completed(run.run_id, str(json_path))
        return outcome

    # -- shared: why a Windows-artifact module found nothing ---
    @staticmethod
    def _ntfs_partition(artifacts) -> Optional[int]:
        try:
            layout = artifacts.layout()
        except Exception:
            return None
        return layout.ntfs[0].index if layout.ntfs else None

    def _parse_error_warning(self, evidence, what: str, errors: List[str], seen: int,
                             action: str) -> None:
        shown = errors[:_PARSE_ERRORS_SHOWN]
        more = len(errors) - len(shown)
        self._finding(
            evidence, FindingSeverity.WARNING,
            f"Disk analysis: {len(errors)} of {seen} {what} could not be used",
            "\n".join(f"• {e}" for e in shown)
            + (f"\n• … and {more} more (see details)" if more > 0 else "")
            + f"\n\nThe other {what} were analysed normally.\n\nWhat to do: {action}",
            {"errors": errors[:500], "error_count": len(errors), "files_seen": seen},
        )

    # -- Prefetch module -------------------------------
    def _run_prefetch(self, evidence, artifacts, out_dir: Path, actor: str) -> ModuleOutcome:
        outcome = ModuleOutcome(
            module="prefetch", command="CortexDF SCCA parser :: Windows\\Prefetch\\*.pf"
        )
        run = self._start_run(evidence, "prefetch", outcome.command)
        outcome.run_id = run.run_id

        parser = PrefetchParser()
        parsed_rows: List[DiskPrefetchEntry] = []
        raw_dump = []
        errors: List[str] = []
        seen = 0
        try:
            for name, data in artifacts.iter_prefetch():
                seen += 1
                try:
                    pf = parser.parse_bytes(data, source_file=name)
                except Exception as exc:
                    errors.append(f"{name}: {exc}")
                    continue
                parsed_rows.append(DiskPrefetchEntry(
                    evidence_id=evidence.evidence_id, run_id=run.run_id,
                    source_file=name, executable_name=pf.executable_name,
                    prefetch_hash=pf.prefetch_hash, run_count=pf.run_count,
                    last_run_times=pf.last_run_times, last_run_time=pf.last_run_time,
                    volumes=pf.volumes, referenced_files=pf.referenced_files,
                    referenced_count=len(pf.referenced_files),
                ))
                raw_dump.append({
                    "source_file": name, "version": pf.version,
                    "executable_name": pf.executable_name, "run_count": pf.run_count,
                    "last_run_times": pf.last_run_times, "volumes": pf.volumes,
                    "referenced_files": pf.referenced_files,
                })
        except Exception as exc:
            return self._fail(
                evidence, outcome, f"could not read the Prefetch directory: "
                                   f"{type(exc).__name__}: {exc}",
                action="The NTFS volume could not be walked; see the $MFT module "
                       "result. A damaged or incomplete image is the usual cause.",
            )
        unreadable = list(getattr(artifacts, "unreadable", {}).get("prefetch", []))
        errors += unreadable
        seen += len(unreadable)

        if seen == 0:
            part = self._ntfs_partition(artifacts)
            if part is None:
                return self._fail(
                    evidence, outcome,
                    "no Prefetch directory found (Windows\\Prefetch absent, or evidence "
                    "is a standalone $MFT with no filesystem to walk)",
                    action="Import the full disk image rather than a standalone $MFT.",
                )
            absent = "Windows\\Prefetch" in getattr(artifacts, "missing_dirs", set())
            return self._fail(
                evidence, outcome,
                (f"no Prefetch directory: the analysed NTFS volume (partition #{part}) "
                 "has no Windows\\Prefetch folder") if absent else
                (f"no Prefetch files: Windows\\Prefetch on the analysed NTFS volume "
                 f"(partition #{part}) contains no .pf files"),
                action="Nothing, if this is not the volume Windows runs from (Prefetch "
                       "exists only on the system volume) or Prefetch was disabled "
                       "(the default on Windows Server and some SSD installs). On a "
                       "workstation's system volume an empty Prefetch folder can mean "
                       "it was deliberately cleared -- look for deleted .pf entries in "
                       "the $MFT results.",
            )
        if not parsed_rows:
            return self._fail(
                evidence, outcome,
                f"none of the {seen} Prefetch files could be parsed; first error: {errors[0]}",
                action="If they all report the same unsupported version, this Windows "
                       "version's Prefetch format is not handled yet -- the $MFT "
                       "results still show the .pf files and their timestamps. "
                       "Otherwise the files are damaged in the image.",
            )
        if errors:
            self._parse_error_warning(
                evidence, "Prefetch files", errors, seen,
                "the unparsed files are listed above; their names and timestamps are "
                "still in the $MFT results. Damaged or zero-filled .pf files are "
                "common on real systems and are not by themselves suspicious.",
            )

        with self.db.transaction():
            outcome.row_count = self._disk.add_prefetch_entries(parsed_rows)

        json_path = out_dir / "prefetch.json"
        self._write_json(json_path, raw_dump)
        outcome.output_path = str(json_path)
        outcome.extra["files_seen"] = seen
        outcome.extra["parse_errors"] = errors
        outcome.status = "COMPLETED"
        self._runs.mark_completed(run.run_id, str(json_path))
        return outcome

    # -- Registry module ------------------------------
    def _run_registry(self, evidence, artifacts, out_dir: Path, actor: str) -> ModuleOutcome:
        lib = f"regipy {_lib_version('regipy')}"
        outcome = ModuleOutcome(
            module="registry",
            command=f"{lib} :: run_key, recentdocs, userassist",
        )
        run = self._start_run(evidence, "registry", outcome.command)
        outcome.run_id = run.run_id

        parser = RegistryParser()
        hive_dir = out_dir / "hives"
        all_rows: List[DiskRegistryEntry] = []
        raw_dump = []
        errors: List[str] = []
        seen = parsed = 0
        try:
            for label, hive_path in artifacts.iter_hives(hive_dir):
                seen += 1
                try:
                    rows = parser.parse_hive(
                        hive_path, evidence_id=evidence.evidence_id,
                        run_id=run.run_id, hive_label=label,
                    )
                except Exception as exc:
                    errors.append(f"{label}: {exc}")
                    continue
                parsed += 1
                for r in rows:
                    r.hive_path = str(hive_path)
                all_rows.extend(rows)
                raw_dump.extend({
                    "hive": label, "artifact": r.artifact, "key_path": r.key_path,
                    "value_name": r.value_name, "value_data": r.value_data,
                    "key_last_write": r.key_last_write,
                } for r in rows)
        except Exception as exc:
            return self._fail(
                evidence, outcome, f"could not enumerate hives: {type(exc).__name__}: {exc}",
                action="The NTFS volume could not be walked; see the $MFT module "
                       "result. A damaged or incomplete image is the usual cause.",
            )
        unreadable = list(getattr(artifacts, "unreadable", {}).get("registry", []))
        errors += unreadable
        seen += len(unreadable)

        if seen == 0:
            part = self._ntfs_partition(artifacts)
            if part is None:
                return self._fail(
                    evidence, outcome,
                    "no registry hives found (Windows\\System32\\config and user "
                    "profiles absent, or evidence is a standalone $MFT)",
                    action="Import the full disk image rather than a standalone $MFT.",
                )
            return self._fail(
                evidence, outcome,
                f"no registry hives found on the analysed NTFS volume (partition "
                f"#{part}): no SYSTEM/SOFTWARE/SAM in Windows\\System32\\config and "
                "no NTUSER.DAT under Users\\ or Documents and Settings\\",
                action="Nothing, if this is a data volume rather than the one Windows "
                       "runs from. If other NTFS partitions exist (see the image "
                       "layout finding), the system volume may be one of those.",
            )
        if not parsed:
            return self._fail(
                evidence, outcome,
                f"none of the {seen} registry hives could be parsed; first error: {errors[0]}",
                action="The hive files are damaged or were not flushed at acquisition "
                       "(a live system). Check the transaction logs (.LOG1/.LOG2) with a "
                       "dedicated registry tool.",
            )
        if errors:
            self._parse_error_warning(
                evidence, "registry hives", errors, seen,
                "the other hives' results are complete. A hive that fails to parse "
                "is usually damaged or was captured while in use.",
            )

        with self.db.transaction():
            outcome.row_count = self._disk.add_registry_entries(all_rows)

        json_path = out_dir / "registry.json"
        self._write_json(json_path, raw_dump)
        outcome.output_path = str(json_path)
        outcome.extra["hives_seen"] = seen
        outcome.extra["parse_errors"] = errors
        outcome.status = "COMPLETED"
        self._runs.mark_completed(run.run_id, str(json_path))
        return outcome

    # -- ext2/3/4 file listing ---------------------------
    def _run_filesystem(self, evidence, artifacts, out_dir: Path, actor: str) -> ModuleOutcome:
        lib = f"dissect.extfs {_lib_version('dissect.extfs')}"
        outcome = ModuleOutcome(
            module=FS_MODULE,
            command=f"{lib} :: directory-tree walk (live entries, metadata only)",
        )
        run = self._start_run(evidence, FS_MODULE, outcome.command)
        outcome.run_id = run.run_id

        lister = ExtLister()
        rows, volumes, errors, truncated = [], [], [], False
        try:
            with artifacts.ext_volumes() as found:
                for volume, extfs, open_error in found:
                    if extfs is None:
                        errors.append(f"partition #{volume.index} ({volume.fs_name}) could "
                                      f"not be opened: {open_error}")
                        continue
                    listing = lister.list_volume(
                        extfs, evidence_id=evidence.evidence_id, run_id=run.run_id,
                        partition_index=volume.index, fs_type=volume.fs_type,
                    )
                    rows += listing.entries
                    errors += listing.errors
                    truncated |= listing.truncated
                    volumes.append(dict(
                        listing.info, partition_index=volume.index,
                        is_partition=volume.is_partition, entries=len(listing.entries),
                        files=sum(1 for e in listing.entries if e.file_type == "file"),
                        directories=sum(1 for e in listing.entries if e.file_type == "dir"),
                        errors=len(listing.errors), truncated=listing.truncated,
                    ))
        except DiskImageError as exc:
            return self._fail(evidence, outcome, str(exc))
        except Exception as exc:
            return self._fail(
                evidence, outcome, f"{type(exc).__name__}: {exc}",
                action="The ext filesystem could not be walked. Check it with "
                       "`fsstat` / `fls` (The Sleuth Kit) or `e2fsck -n` on a copy; a "
                       "damaged superblock or group descriptor table is the usual cause.",
            )
        if not volumes:
            return self._fail(
                evidence, outcome, "no ext volume could be opened: " + "; ".join(errors),
                action="The superblock or group descriptors are damaged. Check the "
                       "volume with `fsstat` or `e2fsck -n` on a copy; a backup "
                       "superblock may still be usable by those tools.",
            )

        with self.db.transaction():
            outcome.row_count = self._disk.add_fs_entries(rows)

        json_path = out_dir / "files.json"
        self._write_json(json_path, {"volumes": volumes,
                                     "entries": [asdict(e) for e in rows]})
        outcome.output_path = str(json_path)
        outcome.extra.update(volumes=volumes, errors=errors[:500],
                             error_count=len(errors), truncated=truncated)
        outcome.status = "COMPLETED"
        self._runs.mark_completed(run.run_id, str(json_path))
        return outcome

    # -- findings -------------------------------------
    def _summary_findings(self, evidence, summary: DiskAnalysisSummary) -> None:
        by_mod = {o.module: o for o in summary.outcomes}

        mft = by_mod.get("mft")
        if mft and mft.status == "COMPLETED":
            deleted = self._disk_deleted_count(evidence.evidence_id)
            self._info(
                evidence,
                f"Disk analysis: found {mft.row_count:,} MFT entries "
                f"({deleted:,} marked deleted)",
                "NTFS $MFT parsed.",
                {"mft_entries": mft.row_count, "deleted": deleted,
                 "partition_index": mft.extra.get("partition_index", 0)},
            )
            other = mft.extra.get("other_ntfs_partitions", 0)
            if other:
                self._finding(
                    evidence, FindingSeverity.WARNING,
                    f"{other} other NTFS partition(s) were not analysed",
                    "The image contains more than one NTFS volume. Only the "
                    f"first (partition index {mft.extra.get('partition_index', 0)}) "
                    "was analysed this run.",
                    {"analysed_partition": mft.extra.get("partition_index", 0),
                     "skipped_partitions": other},
                )

        pf = by_mod.get("prefetch")
        if pf and pf.status == "COMPLETED":
            recent = self._most_recent_prefetch(evidence.evidence_id)
            tail = f" (most recent: {recent})" if recent else ""
            self._info(
                evidence,
                f"Disk analysis: found {pf.row_count} Prefetch entries{tail}",
                "Windows Prefetch parsed.",
                {"prefetch_entries": pf.row_count,
                 "files_seen": pf.extra.get("files_seen"),
                 "parse_errors": pf.extra.get("parse_errors", [])},
            )

        reg = by_mod.get("registry")
        if reg and reg.status == "COMPLETED":
            run_keys = self._registry_artifact_count(evidence.evidence_id, "run_key")
            self._info(
                evidence,
                f"Disk analysis: found {run_keys} Run-key persistence entries "
                f"({reg.row_count} registry values total)",
                "High-value registry keys parsed (Run/RunOnce, RecentDocs, UserAssist).",
                {"registry_values": reg.row_count, "run_key_entries": run_keys,
                 "hives_seen": reg.extra.get("hives_seen"),
                 "parse_errors": reg.extra.get("parse_errors", [])},
            )

        fs = by_mod.get(FS_MODULE)
        if fs and fs.status == "COMPLETED":
            vols = fs.extra.get("volumes", [])
            kinds = ", ".join(sorted({FS_NAMES.get(v["filesystem"], str(v["filesystem"]))
                                      for v in vols}))
            lines = []
            for v in vols:
                where = f"partition #{v['partition_index']}" if v["is_partition"] else "the image"
                bits = [f"{v['files']:,} files and {v['directories']:,} directories"]
                if v.get("volume_name"):
                    bits.append(f"label '{v['volume_name']}'")
                if v.get("last_mounted_on"):
                    bits.append(f"last mounted on {v['last_mounted_on']}")
                if v.get("last_mounted"):
                    bits.append(f"last mount {v['last_mounted']}")
                if v.get("created"):
                    bits.append(f"created {v['created']}")
                lines.append(f"{FS_NAMES.get(v['filesystem'], v['filesystem'])} on {where}: "
                             + ", ".join(bits) + ".")
            self._info(
                evidence,
                f"Disk analysis: listed {fs.row_count:,} files and directories "
                f"({kinds})",
                "\n".join(lines) + "\n\nLive directory tree with inode, type, size, "
                "permissions, owner and modified/accessed/changed/created times. "
                "Deleted files are not recovered. This is a Linux filesystem, so the "
                "Windows modules ($MFT, Prefetch, Registry) do not apply and were not "
                "run. The listing is shown in the Files tab; it is not yet fed into "
                "the case timeline or IOC correlation.",
                {"entries": fs.row_count, "volumes": vols},
            )
            errs = fs.extra.get("errors", [])
            if errs or fs.extra.get("truncated"):
                shown = errs[:_PARSE_ERRORS_SHOWN]
                self._finding(
                    evidence, FindingSeverity.WARNING,
                    f"Disk analysis: the file listing is incomplete "
                    f"({fs.extra.get('error_count', len(errs))} unreadable entries"
                    + (", entry cap reached" if fs.extra.get("truncated") else "") + ")",
                    "\n".join(f"• {e}" for e in shown)
                    + "\n\nEverything else was listed.\n\nWhat to do: inspect the "
                    "named directories/inodes with `fls` / `istat` (The Sleuth Kit); "
                    "unreadable entries usually mean on-disk damage in those "
                    "directories.",
                    {"errors": errs, "error_count": fs.extra.get("error_count"),
                     "truncated": fs.extra.get("truncated")},
                )

        if summary.notes and summary.completed:
            self._info(
                evidence, "Disk analysis: fallbacks were used to read the NTFS volume",
                "\n".join(f"• {n}" for n in summary.notes),
                {"notes": summary.notes},
            )

    # -- small read helpers --------------------------
    def _disk_deleted_count(self, evidence_id: int) -> int:
        row = self._disk._one(
            "SELECT COUNT(*) FROM Disk_MFT_Entries WHERE evidence_id = ? AND is_deleted = 1",
            (evidence_id,),
        )
        return int(row[0]) if row else 0

    def _most_recent_prefetch(self, evidence_id: int) -> Optional[str]:
        row = self._disk._one(
            "SELECT executable_name, last_run_time FROM Disk_Prefetch_Entries "
            "WHERE evidence_id = ? AND last_run_time IS NOT NULL "
            "ORDER BY last_run_time DESC LIMIT 1",
            (evidence_id,),
        )
        if not row:
            return None
        return f"{row[0]} at {row[1]}"

    def _registry_artifact_count(self, evidence_id: int, artifact: str) -> int:
        row = self._disk._one(
            "SELECT COUNT(*) FROM Disk_Registry_Entries WHERE evidence_id = ? AND artifact = ?",
            (evidence_id, artifact),
        )
        return int(row[0]) if row else 0
