"""Stage 8 Part B UI -- export a case to / import a case from a ``.cortexdf`` bundle.

Kept in one module: two QThread workers and the dialog flows that drive them.
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QInputDialog,
    QLineEdit,
    QMessageBox,
    QWidget,
)

from app.core.case_export import _human_size as _hs
from app.core.case_manager import (
    BundleDecryptError,
    BundleError,
    BundleVerificationError,
    CaseManager,
)
from app.ui import notify
from app.ui.analysis_run import run_job
from app.ui.notify import Completion

_MIN_PASSPHRASE = 8


class ExportWorker(QThread):
    progress = Signal(int, int, str)
    succeeded = Signal(object)     # ExportSummary
    failed = Signal(str)

    def __init__(self, manager: CaseManager, case_id: str, out_path: str,
                 passphrase: str, *, include_evidence: bool = True, parent=None) -> None:
        super().__init__(parent)
        self._m, self._cid, self._out, self._pw = manager, case_id, out_path, passphrase
        self._include_evidence = include_evidence

    def run(self) -> None:
        try:
            self.succeeded.emit(self._m.export_case(
                self._cid, self._out, self._pw,
                include_evidence=self._include_evidence,
                progress=lambda d, t, m: self.progress.emit(d, t, m)))
        except Exception as exc:
            self.failed.emit(str(exc))


class BundleImportWorker(QThread):
    progress = Signal(int, int, str)
    succeeded = Signal(object)     # ImportSummary
    failed = Signal(str)

    def __init__(self, manager: CaseManager, bundle_path: str, passphrase: str,
                 new_case_id: Optional[str] = None, parent=None) -> None:
        super().__init__(parent)
        self._m, self._bp, self._pw, self._new = manager, bundle_path, passphrase, new_case_id

    def run(self) -> None:
        try:
            self.succeeded.emit(self._m.import_case(
                self._bp, self._pw, new_case_id=self._new,
                progress=lambda d, t, m: self.progress.emit(d, t, m)))
        except Exception as exc:
            self.failed.emit(str(exc))


def _ask_passphrase(parent: QWidget, title: str, *, confirm: bool) -> Optional[str]:
    pw, ok = QInputDialog.getText(
        parent, title,
        "Passphrase (min 8 chars). It is NOT stored — you must supply it again "
        "to import this bundle:", QLineEdit.EchoMode.Password)
    if not ok:
        return None
    if len(pw) < _MIN_PASSPHRASE:
        QMessageBox.warning(parent, title, "Passphrase too short (min 8 characters).")
        return None
    if confirm:
        again, ok2 = QInputDialog.getText(parent, title, "Confirm passphrase:",
                                          QLineEdit.EchoMode.Password)
        if not ok2:
            return None
        if again != pw:
            QMessageBox.warning(parent, title, "Passphrases do not match.")
            return None
    return pw


# ------------------------------------------------------------------ export
def run_export_dialog(parent: QWidget, manager: CaseManager, case_id: str) -> None:
    stale = manager.correlation_is_stale(case_id) or manager.risk_is_stale(case_id)
    if stale:
        if QMessageBox.question(
            parent, "Derived data is stale",
            "This case's timeline / IOCs / risk score were built before a later "
            "analysis run. Export anyway (the bundle carries whatever is current)?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return

    # -- mode choice ------------------------------------------------
    modes = [
        "Metadata + findings + report (small; no evidence bytes)",
        "Full evidence (adds evidence originals + analysis outputs)",
    ]
    choice, ok = QInputDialog.getItem(
        parent, "Export mode", "What should the bundle contain?", modes, 0, False)
    if not ok:
        return
    include_evidence = choice == modes[1]

    est = manager.estimate_export_size(case_id, include_evidence=include_evidence)
    detail = (
        f"Estimated bundle size: ~{est.human()}\n\n"
        f"  metadata / findings / timeline / IOCs / risk: ~{_hs(est.metadata_bytes)}\n"
        f"  reports: ~{_hs(est.report_bytes)}\n"
    )
    if include_evidence:
        detail += (f"  evidence files ({est.evidence_files}): ~{_hs(est.evidence_bytes)}\n"
                   f"  analysis outputs ({est.derived_files}): ~{_hs(est.derived_bytes)}\n")
        if est.evidence_missing_bytes:
            detail += (f"  (evidence records with no file on disk: "
                       f"~{_hs(est.evidence_missing_bytes)} not included)\n")
    if QMessageBox.question(
        parent, "Confirm export size", detail + "\nProceed?",
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.Yes,
    ) != QMessageBox.StandardButton.Yes:
        return

    # -- host-path disclosure ------------------------------------
    if QMessageBox.warning(
        parent, "Local paths in bundle",
        "This bundle will include local file paths from this machine (e.g. tool "
        "locations, folder structure), which may reveal information about the "
        "examiner's system.\n\nContinue?",
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No,
    ) != QMessageBox.StandardButton.Yes:
        return

    out, _ = QFileDialog.getSaveFileName(
        parent, "Export case bundle", f"{case_id}.cortexdf",
        "CortexDF bundle (*.cortexdf)")
    if not out:
        return
    if not out.endswith(".cortexdf"):
        out += ".cortexdf"

    pw = _ask_passphrase(parent, "Export bundle", confirm=True)
    if pw is None:
        return

    fp = manager.signing_key_fingerprint()
    worker = ExportWorker(manager, case_id, out, pw,
                          include_evidence=include_evidence, parent=parent)
    parent._export_worker = worker  # keep a reference (tests wait() on this)

    def _completion(summary) -> Completion:
        miss = ("\n\nEvidence files not on disk (metadata only): "
                + ", ".join(summary.evidence_missing)) if summary.evidence_missing else ""
        mode = "full evidence" if summary.include_evidence else "metadata only"
        return Completion(
            f"Case {case_id} exported to:\n{summary.out_path}\n\n"
            f"Mode: {mode}.\n"
            f"Signed by this installation (fingerprint {fp}).\n"
            f"{summary.evidence_bundled} evidence file(s), "
            f"{summary.derived_files_bundled} analysis output file(s), "
            f"{summary.custody_events} custody event(s) "
            f"(self-consistent: {summary.custody_all_self_consistent}).\n\n"
            "This bundle's custody chain is internally verified; it does not "
            "prove the integrity of the originating installation's other cases."
            + miss,
            # evidence the investigator asked to bundle is missing -> must be seen
            ok=not (summary.include_evidence and summary.evidence_missing),
        )

    run_job(
        parent, worker,
        title="Export case",
        on_cleanup=lambda: setattr(parent, "_export_worker", None),
        on_success=lambda _s: None,
        completion_title="Export complete",
        completion_message=_completion,
        error_title="Export failed",
    )


# ------------------------------------------------------------------ import
def run_import_dialog(parent: QWidget, manager: CaseManager, on_imported=None) -> None:
    """Drive the import flow. ``on_imported(case_id)`` fires on success."""
    path, _ = QFileDialog.getOpenFileName(
        parent, "Import case bundle", "", "CortexDF bundle (*.cortexdf)")
    if not path:
        return None

    # verify signature BEFORE asking for a passphrase or touching data
    try:
        manager.verify_bundle(path)
    except BundleVerificationError as exc:
        QMessageBox.critical(parent, "Bundle rejected",
                             f"Signature / integrity check failed:\n{exc}")
        return
    except BundleError as exc:
        QMessageBox.critical(parent, "Bundle rejected", str(exc))
        return

    pw = _ask_passphrase(parent, "Import bundle", confirm=False)
    if pw is None:
        return

    try:
        preview = manager.inspect_bundle(path, pw)
    except BundleDecryptError:
        QMessageBox.critical(parent, "Import failed",
                             "Could not decrypt — wrong passphrase, or the bundle is corrupt.")
        return
    except BundleError as exc:
        QMessageBox.critical(parent, "Import failed", str(exc))
        return

    new_case_id: Optional[str] = None
    if preview.collides_locally:
        proposed = manager.next_case_id_for_import()
        ans = QMessageBox.question(
            parent, "Case already exists",
            f"A case with id {preview.case_id} already exists locally.\n\n"
            f"Import it as a new case ({proposed}) instead?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if ans != QMessageBox.StandardButton.Yes:
            return
        new_case_id = proposed

    worker = BundleImportWorker(manager, path, pw, new_case_id, parent)
    parent._import_worker = worker

    def _on_success(summary):
        if on_imported:
            on_imported(summary.new_case_id)

    def _completion(summary) -> Completion:
        reid = (f"\n(original id {summary.original_case_id}, imported as "
                f"{summary.new_case_id})") if summary.new_case_id != summary.original_case_id else ""
        miss = ("\nEvidence not in bundle: " + ", ".join(summary.evidence_skipped_missing)
                ) if summary.evidence_skipped_missing else ""
        subseq = ("self-consistent" if summary.custody_subsequence_self_consistent
                  else f"NOT self-consistent (first failure at origin event "
                       f"#{summary.custody_first_inconsistent_event_id})")
        return Completion(
            f"Imported case {summary.new_case_id}{reid}\n\n"
            f"Evidence: {summary.evidence_reverified} re-verified"
            + (f" (+{summary.segments_reverified} further E01 segment file(s))"
               if summary.segments_reverified else "")
            + f", {len(summary.evidence_skipped_missing)} not in bundle{miss}\n"
            f"Analysis output files: {summary.derived_files_imported}\n"
            f"Findings: {summary.findings} · IOCs: {summary.iocs} · "
            f"Risk scores: {summary.risk_scores}\n\n"
            f"Custody: {summary.custody_events_imported} event(s) stored verbatim "
            f"with their original hashes ({subseq}).\n"
            "This bundle's custody chain is internally verified; it does not "
            "prove the integrity of the originating installation's other cases.",
            ok=(summary.custody_subsequence_self_consistent
                and not summary.evidence_skipped_missing),
        )

    def _on_error(err):
        notify.failure(parent, "Import failed",
                       f"{err}\n\nNothing was written — the local database is unchanged.")

    run_job(
        parent, worker,
        title="Import case",
        on_cleanup=lambda: setattr(parent, "_import_worker", None),
        on_success=_on_success,
        completion_title="Import complete",
        completion_message=_completion,
        on_error=_on_error,
    )
