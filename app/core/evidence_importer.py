"""Evidence Importer -- bring an external file under CortexDF custody.

One import is one unit of work (see :class:`UnitOfWork`):

    1. copy source -> data/<case_id>/evidence/original/<name>.<rand>.part  (streamed)
    2. independently re-hash the copy and compare (detects a bad write)
    3. duplicate check -- an Evidence_Artifacts row with the same SHA-256 anywhere?
       -> raise EvidenceDuplicateError, or (if a confirmation callback is given)
          ask the investigator; a "no" rolls the whole thing back cleanly
    4. atomically promote .part -> final name (disambiguated if a confirmed
       duplicate collides on name)
    5. mark the stored original read-only
    6. INSERT Evidence_Artifacts  (only now -- size + sha256 are known)
    7. INSERT Acquisition_Metadata
    8. append EVIDENCE_IMPORTED chain-of-custody event (with a "confirmed
       duplicate of #N" note when applicable)
    -- commit --
    9. post-import verification (writes its own EVIDENCE_VERIFIED event)

If any of 1-8 fails (or a duplicate is declined), the DB transaction rolls back
and the compensations delete any partial/'.part'/final copy: the case is left
exactly as it was. The source file is opened read-only and never moved.

Directory sources (Stage 5: a Logs evidence item is often several files): a
directory ``source_path`` is zipped into a private temp file first, and that
zip goes through the exact same pipeline -- one hashed, read-only original.
"""

from __future__ import annotations

import os
import tempfile
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from app.core.disk_image import DiskImageError, ewf_segment_set, identify_container
from app.core.events import CustodyEventType
from app.core.fileops import copy_and_hash, safe_component, safe_unlink, set_readonly
from app.core.hashing import ProgressCallback, sha256_file
from app.core.integrity_validator import IntegrityValidator, VerificationPhase
from app.core.models import (
    EVIDENCE_TYPES,
    Acquisition,
    AcquisitionInput,
    Evidence,
    EvidenceSegment,
)
from app.core.unit_of_work import UnitOfWork
from app.core.utils import utcnow_iso
from app.db.connection import Database
from app.db.repositories import CaseRepository, EvidenceRepository

__all__ = [
    "EvidenceImporter",
    "EvidenceImportError",
    "EvidenceIntegrityError",
    "EvidenceDuplicateError",
    "EvidenceImportCancelled",
    "DuplicateEvidenceInfo",
]

TOOL_TAG = "CortexDF/EvidenceImporter"
_ORIGINAL_SUBDIR = ("evidence", "original")


def _zip_directory(directory: Path) -> Path:
    """Zip a directory's files (read-only) into a new private temp file."""
    fd, tmp_name = tempfile.mkstemp(suffix=".zip", prefix=f"{directory.name}_")
    os.close(fd)
    tmp_path = Path(tmp_name)
    with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(directory.rglob("*")):
            if f.is_file():
                zf.write(f, arcname=str(f.relative_to(directory)))
    return tmp_path


@dataclass
class DuplicateEvidenceInfo:
    """Passed to the ``on_duplicate`` callback so the UI can build its prompt."""

    sha256: str
    evidence_id: int
    case_id: str
    file_name: str
    imported_at: str
    same_case: bool

    def message(self) -> str:
        where = "this case" if self.same_case else f"case {self.case_id}"
        return (
            f"This file's SHA-256 matches evidence #{self.evidence_id} "
            f"({self.file_name}) already imported in {where} on "
            f"{self.imported_at}.\n\nImport it again as a separate record?"
        )


class EvidenceImportError(Exception):
    """Import could not proceed (bad input, name clash, missing case, ...)."""


class EvidenceIntegrityError(EvidenceImportError):
    """The copied file's hash did not match what was just written."""


class EvidenceDuplicateError(EvidenceImportError):
    """A file with this hash is already on record and no confirmation was given."""

    def __init__(self, info: DuplicateEvidenceInfo) -> None:
        super().__init__(
            f"duplicate of evidence #{info.evidence_id} ({info.case_id}, "
            f"sha256 {info.sha256[:12]}…) -- import not confirmed"
        )
        self.info = info


class EvidenceImportCancelled(EvidenceImportError):
    """The investigator declined to import a confirmed-duplicate file."""


class EvidenceImporter:
    def __init__(self, db: Database, data_root: Path | str, *, actor: str) -> None:
        self.db = db
        self.data_root = Path(data_root)
        self.actor = actor
        self._cases = CaseRepository(db)
        self._evidence = EvidenceRepository(db)

    def original_dir(self, case_id: str) -> Path:
        return self.data_root.joinpath(case_id, *_ORIGINAL_SUBDIR)

    def import_file(
        self,
        case_id: str,
        source_path: Path | str,
        evidence_type: str,
        acquisition: Optional[AcquisitionInput] = None,
        *,
        actor: Optional[str] = None,
        progress: Optional[ProgressCallback] = None,
        on_duplicate: Optional[Callable[[DuplicateEvidenceInfo], bool]] = None,
    ) -> Evidence:
        """Import one file (or directory).

        ``on_duplicate`` is called if an existing evidence row has the same
        SHA-256; return ``True`` to import anyway (as a new record), ``False``
        to abort. When it is ``None``, any duplicate raises
        :class:`EvidenceDuplicateError` (no silent duplicate).

        The callback runs while a DB transaction is open -- it MUST NOT touch
        the database (a UI dialog reading only :class:`DuplicateEvidenceInfo`
        is fine).
        """
        actor = actor or self.actor
        acquisition = acquisition or AcquisitionInput()
        src = Path(source_path)

        # -- validation (no side effects) ---------------------------
        if evidence_type not in EVIDENCE_TYPES:
            raise EvidenceImportError(f"unknown evidence type: {evidence_type!r}")
        if not src.is_file() and not src.is_dir():
            raise EvidenceImportError(f"source not found: {src}")
        if self._cases.get(case_id) is None:
            raise EvidenceImportError(f"no such case: {case_id!r}")

        # A split E01 (.E01 + .E02 + ...) is one evidence item. The whole set is
        # checked up front -- a missing or truncated segment refuses the import
        # with a message naming the file, rather than storing an image that can
        # never be analysed.
        ewf_paths: list = []
        if evidence_type == "Disk" and src.is_file():
            try:
                if identify_container(src) == "ewf":
                    ewf_paths = [s.path for s in ewf_segment_set(src)]
            except DiskImageError as exc:
                raise EvidenceImportError(str(exc)) from exc

        is_dir_source = src.is_dir()
        temp_zip: Optional[Path] = None
        try:
            if is_dir_source:
                temp_zip = _zip_directory(src)
                effective_src = temp_zip
                file_name = f"{src.name}.zip"
            else:
                effective_src = src
                file_name = src.name

            # file_name comes from Path.name (already a basename), but force it
            # to a single safe component so nothing downstream -- the .part
            # staging path, the final name, the disambiguated name -- can ever
            # leave the case's evidence/original/ directory.
            try:
                file_name = safe_component(file_name)
            except ValueError as exc:
                raise EvidenceImportError(str(exc)) from exc

            original_dir = self.original_dir(case_id)
            original_dir.mkdir(parents=True, exist_ok=True)

            # Stage to a unique name -- the final name isn't known until after
            # the duplicate check (a confirmed duplicate that clashes on name
            # gets disambiguated).
            part = original_dir / f"{file_name}.{uuid.uuid4().hex[:8]}.part"

            imported_at = utcnow_iso()
            source_abs = str(src.resolve())
            evidence: Optional[Evidence] = None

            with UnitOfWork(self.db) as uow:
                # 1. streamed copy to the staging file
                uow.add_compensation(lambda: safe_unlink(part), "remove .part")
                size, copy_digest = copy_and_hash(effective_src, part, progress=progress)

                # 2. independent re-hash of what landed on disk
                stored_digest = sha256_file(part, progress=progress, phase="verifying copy")
                if stored_digest != copy_digest:
                    raise EvidenceIntegrityError(
                        "copied file failed verification "
                        f"(stream={copy_digest}, on-disk={stored_digest})"
                    )

                # 3. duplicate detection (before anything is committed)
                confirmed_dup: Optional[DuplicateEvidenceInfo] = None
                existing = self._evidence.find_by_sha256(stored_digest)
                if existing is not None:
                    info = DuplicateEvidenceInfo(
                        sha256=stored_digest,
                        evidence_id=existing.evidence_id,
                        case_id=existing.case_id,
                        file_name=existing.file_name,
                        imported_at=existing.imported_at,
                        same_case=(existing.case_id == case_id),
                    )
                    if on_duplicate is None:
                        raise EvidenceDuplicateError(info)
                    if not on_duplicate(info):
                        raise EvidenceImportCancelled(
                            f"import of {file_name!r} cancelled -- "
                            f"declined duplicate of evidence #{info.evidence_id}"
                        )
                    confirmed_dup = info

                # 4. choose the final name and promote
                dest = original_dir / file_name
                if dest.exists() or self._evidence.exists_with_name(case_id, file_name):
                    if confirmed_dup is None:
                        raise EvidenceImportError(
                            f"evidence named {file_name!r} already exists in this case"
                        )
                    dest = self._disambiguate(original_dir, case_id, file_name)
                    file_name = dest.name
                part.replace(dest)
                uow.add_compensation(lambda: safe_unlink(dest), "remove copied original")

                # 5. lock the original down
                set_readonly(dest)

                # 5b. further EWF segments: copied beside segment 1 under the same
                #     stem (so the set stays discoverable), each hashed twice like
                #     the original, read-only, and rolled back with everything else.
                stored_segments = []
                for number, seg_src in enumerate(ewf_paths[1:], start=2):
                    seg_name = safe_component(dest.stem + seg_src.suffix)
                    seg_dest = original_dir / seg_name
                    if seg_dest.exists():
                        raise EvidenceImportError(
                            f"cannot store EWF segment {seg_name}: a file with that "
                            "name already exists in this case's evidence folder"
                        )
                    seg_part = original_dir / f"{seg_name}.{uuid.uuid4().hex[:8]}.part"
                    uow.add_compensation(lambda p=seg_part: safe_unlink(p),
                                         f"remove {seg_name} .part")
                    seg_size, seg_digest = copy_and_hash(
                        seg_src, seg_part, progress=progress,
                        phase=f"copying segment {number}")
                    if sha256_file(seg_part, progress=progress,
                                   phase=f"verifying segment {number}") != seg_digest:
                        raise EvidenceIntegrityError(
                            f"copied EWF segment {seg_name} failed verification")
                    seg_part.replace(seg_dest)
                    uow.add_compensation(lambda p=seg_dest: safe_unlink(p),
                                         f"remove copied segment {seg_name}")
                    set_readonly(seg_dest)
                    stored_segments.append((number, seg_src, seg_dest, seg_size, seg_digest))

                # 6. evidence row -- size + sha256 proven, so insert (never update)
                evidence = uow.evidence.add(
                    Evidence(
                        case_id=case_id,
                        file_name=file_name,
                        evidence_type=evidence_type,
                        source_path=source_abs,
                        stored_path=str(dest.resolve()),
                        size_bytes=size,
                        sha256=stored_digest,
                        imported_at=imported_at,
                    )
                )

                for number, seg_src, seg_dest, seg_size, seg_digest in stored_segments:
                    uow.evidence.add_segment(EvidenceSegment(
                        evidence_id=evidence.evidence_id, segment_number=number,
                        file_name=seg_dest.name, source_path=str(seg_src.resolve()),
                        stored_path=str(seg_dest.resolve()), size_bytes=seg_size,
                        sha256=seg_digest, imported_at=imported_at,
                    ))

                # 7. acquisition metadata
                uow.acquisitions.add(
                    Acquisition(
                        evidence_id=evidence.evidence_id,
                        acquisition_tool=acquisition.acquisition_tool or None,
                        tool_version=acquisition.tool_version or None,
                        acquisition_time=acquisition.acquisition_time or None,
                        source_description=acquisition.source_description or None,
                    )
                )

                # 8. custody event
                note = ""
                if is_dir_source:
                    note += f" (zipped from {src.name}/)"
                if stored_segments:
                    note += (
                        f" (split EWF image, {len(stored_segments) + 1} segments; "
                        "further segments stored alongside: "
                        + ", ".join(f"{d.name} {s} bytes sha256={h}"
                                    for _n, _src, d, s, h in stored_segments)
                        + ")"
                    )
                if confirmed_dup is not None:
                    note += (
                        f" (confirmed duplicate of evidence #{confirmed_dup.evidence_id}"
                        f" in {confirmed_dup.case_id}, imported {confirmed_dup.imported_at})"
                    )
                uow.custody.append(
                    actor=actor,
                    event_type=CustodyEventType.EVIDENCE_IMPORTED,
                    case_id=case_id,
                    evidence_id=evidence.evidence_id,
                    result=f"imported {file_name} ({size} bytes) as {evidence_type}{note}",
                    tool_used=TOOL_TAG,
                )
        finally:
            if temp_zip is not None:
                safe_unlink(temp_zip)

        # -- committed. 9. post-import self-check -------------------
        validator = IntegrityValidator(self.db, self.data_root, actor=actor)
        validator.verify_evidence(
            evidence.evidence_id,
            phase=VerificationPhase.POST_IMPORT,
            progress=progress,
        )

        return self._evidence.get(evidence.evidence_id)

    def _disambiguate(self, directory: Path, case_id: str, file_name: str) -> Path:
        stem, suffix = os.path.splitext(file_name)
        n = 2
        while True:
            candidate = directory / f"{stem} ({n}){suffix}"
            if not candidate.exists() and not self._evidence.exists_with_name(
                case_id, candidate.name
            ):
                return candidate
            n += 1
