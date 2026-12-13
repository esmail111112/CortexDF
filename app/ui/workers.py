"""Background workers so large copy+hash/analysis operations never block the UI.

Each worker is a ``QThread`` that calls straight into ``CaseManager`` (the DB
layer is thread-safe) and reports back via queued signals. ``run()`` is a plain
method, so tests can call it synchronously without spinning a real thread.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QThread, Signal

from app.core.case_manager import CaseManager
from app.core.evidence_importer import DuplicateEvidenceInfo, EvidenceImportCancelled
from app.core.integrity_validator import VerificationPhase
from app.core.models import AcquisitionInput
from app.core.ollama_client import CancelToken, GenerationCancelled

__all__ = ["widget_is_alive"]      # extended implicitly by the worker classes


def widget_is_alive(widget) -> bool:
    """Whether ``widget``'s underlying C++ object still exists.

    A worker outlives the panel that started it whenever the panel is torn down
    mid-flight -- switching case quickly, closing a dialog, or (the way this was
    found) switching the colour theme, which rebuilds the whole window while an
    attack-chain build is still running. The Python wrapper survives that, so a
    queued callback sails past ``if self._case_id`` and then dies on the first
    Qt call with ``Internal C++ object already deleted``.

    Connecting bound methods rather than lambdas lets Qt disconnect most of
    these automatically; this covers the rest.
    """
    try:
        from shiboken6 import isValid
    except Exception:       # pragma: no cover - shiboken ships with PySide6
        return True
    try:
        return bool(isValid(widget))
    except Exception:       # pragma: no cover - defensive
        return False


class ImportWorker(QThread):
    progress = Signal(int, int, str)   # done_bytes, total_bytes, phase
    succeeded = Signal(object)         # app.core.models.Evidence
    failed = Signal(str)
    cancelled = Signal()               # investigator declined a duplicate import
    duplicate_found = Signal(object)   # DuplicateEvidenceInfo -- answer via provide_duplicate_decision()

    def __init__(
        self,
        manager: CaseManager,
        case_id: str,
        source_path: Path | str,
        evidence_type: str,
        acquisition: AcquisitionInput,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._source = source_path
        self._type = evidence_type
        self._acq = acquisition
        self._dup_event = threading.Event()
        self._dup_decision = False

    # -- called from the UI thread in response to duplicate_found -----
    def provide_duplicate_decision(self, import_anyway: bool) -> None:
        self._dup_decision = bool(import_anyway)
        self._dup_event.set()

    def _on_duplicate(self, info: DuplicateEvidenceInfo) -> bool:
        # Runs on this worker thread while a DB transaction is open. Hand the
        # question to the UI thread and block here until it answers. The UI
        # slot must only read `info`, never touch the DB.
        self._dup_event.clear()
        self.duplicate_found.emit(info)
        self._dup_event.wait()
        return self._dup_decision

    def run(self) -> None:  # noqa: D401 - QThread entry point
        try:
            evidence = self._manager.import_evidence(
                self._case_id,
                self._source,
                self._type,
                self._acq,
                progress=lambda d, t, p: self.progress.emit(d, t, p),
                on_duplicate=self._on_duplicate,
            )
            self.succeeded.emit(evidence)
        except EvidenceImportCancelled:
            self.cancelled.emit()
        except Exception as exc:  # surfaced in the UI as a dialog
            self.failed.emit(str(exc))


class VerifyWorker(QThread):
    progress = Signal(int, int, str)
    finished_result = Signal(object)   # app.core.integrity_validator.VerificationResult
    failed = Signal(str)

    def __init__(
        self,
        manager: CaseManager,
        evidence_id: int,
        phase: VerificationPhase = VerificationPhase.PRE_ANALYSIS,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id
        self._phase = phase

    def run(self) -> None:
        try:
            result = self._manager.verify_evidence(
                self._evidence_id,
                self._phase,
                progress=lambda d, t, p: self.progress.emit(d, t, p),
            )
            self.finished_result.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class RamAnalysisWorker(QThread):
    progress = Signal(int, int, str)   # plugins_done, plugins_total, message
    succeeded = Signal(object)         # app.core.ram_analyzer.RamAnalysisSummary
    failed = Signal(str)

    def __init__(self, manager: CaseManager, evidence_id: int, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id

    def run(self) -> None:
        try:
            summary = self._manager.run_ram_analysis(
                self._evidence_id,
                progress=lambda d, t, m: self.progress.emit(d, t, m),
            )
            self.succeeded.emit(summary)
        except Exception as exc:
            self.failed.emit(str(exc))


class DiskAnalysisWorker(QThread):
    progress = Signal(int, int, str)   # modules_done, modules_total, message
    succeeded = Signal(object)         # app.core.disk_analyzer.DiskAnalysisSummary
    failed = Signal(str)

    def __init__(self, manager: CaseManager, evidence_id: int, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id

    def run(self) -> None:
        try:
            summary = self._manager.run_disk_analysis(
                self._evidence_id,
                progress=lambda d, t, m: self.progress.emit(d, t, m),
            )
            self.succeeded.emit(summary)
        except Exception as exc:
            self.failed.emit(str(exc))


class LogAnalysisWorker(QThread):
    progress = Signal(int, int, str)   # modules_done, modules_total, message
    succeeded = Signal(object)         # app.core.log_analyzer.LogAnalysisSummary
    failed = Signal(str)

    def __init__(self, manager: CaseManager, evidence_id: int, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id

    def run(self) -> None:
        try:
            summary = self._manager.run_log_analysis(
                self._evidence_id,
                progress=lambda d, t, m: self.progress.emit(d, t, m),
            )
            self.succeeded.emit(summary)
        except Exception as exc:
            self.failed.emit(str(exc))


class NetworkAnalysisWorker(QThread):
    # progress is reported in thousandths (done, 1000, message): a byte count of
    # a multi-GB capture would overflow the 32-bit int a Qt signal carries
    progress = Signal(int, int, str)
    succeeded = Signal(object)         # app.core.network_analyzer.NetworkAnalysisSummary
    failed = Signal(str)

    def __init__(self, manager: CaseManager, evidence_id: int, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._evidence_id = evidence_id

    def run(self) -> None:
        try:
            summary = self._manager.run_network_analysis(
                self._evidence_id,
                progress=lambda d, t, m: self.progress.emit(d, t, m),
            )
            self.succeeded.emit(summary)
        except Exception as exc:
            self.failed.emit(str(exc))


class CorrelationWorker(QThread):
    progress = Signal(int, int, str)   # evidence_done, evidence_total, message
    succeeded = Signal(object)         # app.core.correlator.CorrelationSummary
    failed = Signal(str)

    def __init__(self, manager: CaseManager, case_id: str, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id

    def run(self) -> None:
        try:
            summary = self._manager.build_correlation(
                self._case_id,
                progress=lambda d, t, m: self.progress.emit(d, t, m),
            )
            self.succeeded.emit(summary)
        except Exception as exc:
            self.failed.emit(str(exc))


class AnalyzeAllWorker(QThread):
    """Run every not-yet-analysed evidence item's analyzer, one after another."""

    progress = Signal(int, int, str)   # evidence_done, evidence_total, message
    succeeded = Signal(object)         # list[dict] -- one entry per evidence item
    failed = Signal(str)

    def __init__(self, manager: CaseManager, case_id: str, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id

    def run(self) -> None:
        try:
            results = self._manager.analyze_all_evidence(
                self._case_id,
                progress=lambda d, t, m: self.progress.emit(d, t, m),
            )
            self.succeeded.emit(results)
        except Exception as exc:
            self.failed.emit(str(exc))


class RiskWorker(QThread):
    progress = Signal(int, int, str)   # step_done, step_total, message
    succeeded = Signal(object)         # app.core.risk_engine.RiskComputeSummary
    failed = Signal(str)

    def __init__(self, manager: CaseManager, case_id: str, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id

    def run(self) -> None:
        try:
            summary = self._manager.compute_risk(
                self._case_id,
                progress=lambda d, t, m: self.progress.emit(d, t, m),
            )
            self.succeeded.emit(summary)
        except Exception as exc:
            self.failed.emit(str(exc))


class ReportWorker(QThread):
    progress = Signal(int, int, str)   # step_done, step_total, message
    succeeded = Signal(object)         # app.db.repositories.ReportRow
    failed = Signal(str)

    def __init__(self, manager: CaseManager, case_id: str, fmt: str = "HTML",
                 parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._fmt = fmt

    def run(self) -> None:
        try:
            row = self._manager.generate_report(
                self._case_id, fmt=self._fmt,
                progress=lambda d, t, m: self.progress.emit(d, t, m),
            )
            self.succeeded.emit(row)
        except Exception as exc:
            self.failed.emit(str(exc))


class AttackChainWorker(QThread):
    """Builds the attack chain (incl. the corroboration search) off the UI thread."""
    succeeded = Signal(object)         # app.core.attack_chain.AttackChain
    failed = Signal(str)

    def __init__(self, manager: CaseManager, case_id: str, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id

    def run(self) -> None:
        try:
            self.succeeded.emit(self._manager.attack_chain(self._case_id))
        except Exception as exc:
            self.failed.emit(str(exc))


class AiExplanationWorker(QThread):
    """Runs one local-Ollama narration of already-computed structured data.

    Local LLM generation is slow -- often 20-90s on a CPU-only machine -- so
    this always runs off the UI thread with a progress signal driven by the
    token stream. It is cancellable (:meth:`cancel`, from the progress
    dialog's Cancel button or from app exit via ``thread_registry.cancel_all``):
    the HTTP socket is shut down at once, so neither the investigator nor the
    exit path waits for the model to finish.
    """
    progress = Signal(int, int, str)   # approx_pct, 100, message
    succeeded = Signal(object)         # app.db.repositories.AiInsight
    failed = Signal(str)

    def __init__(self, manager: CaseManager, case_id: str, scope: str,
                 model: Optional[str] = None, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._scope = scope
        self._model = model
        self._cancel = CancelToken()
        self.was_cancelled = False

    def cancel(self) -> None:
        """Thread-safe; returns at once."""
        self._cancel.cancel()

    def run(self) -> None:
        try:
            insight = self._manager.generate_ai_explanation(
                self._case_id, self._scope, model=self._model,
                progress=lambda d, t, m: self.progress.emit(d, t, m),
                cancel=self._cancel,
            )
            self.succeeded.emit(insight)
        except GenerationCancelled:
            self.was_cancelled = True
            self.failed.emit("AI generation was cancelled.")
        except Exception as exc:
            self.failed.emit(str(exc))


class PivotWorker(QThread):
    """Runs a read-only cross-case value search off the UI thread."""
    succeeded = Signal(object)         # app.core.pivot_search.PivotResult
    failed = Signal(str)

    def __init__(self, manager: CaseManager, case_id: str, value: str,
                 value_type: Optional[str] = None, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id
        self._value = value
        self._value_type = value_type

    def run(self) -> None:
        try:
            self.succeeded.emit(self._manager.pivot_search(
                self._case_id, self._value, self._value_type))
        except Exception as exc:
            self.failed.emit(str(exc))
