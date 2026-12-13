"""Unit-of-work for operations that touch both the database and the filesystem.

The DB side is a real transaction (via :meth:`Database.transaction`): all rows
commit together or not at all. The filesystem side cannot be transactional, so
callers register *compensations* -- undo actions (delete a copied file, restore
permissions) that run, in reverse order, if the block fails or the commit
raises.

Usage::

    with UnitOfWork(db) as uow:
        uow.add_compensation(lambda: safe_unlink(dest), "remove copy")
        ... copy file ...
        uow.evidence.add(...)
        uow.acquisitions.add(...)
        uow.custody.append(...)
    # commit happened here; on any exception everything above is undone
"""

from __future__ import annotations

from typing import Callable, List, Tuple

from app.db.connection import Database
from app.db.repositories import (
    AcquisitionRepository,
    CaseRepository,
    ChainOfCustodyRepository,
    EvidenceRepository,
)

__all__ = ["UnitOfWork"]

Compensation = Tuple[Callable[[], None], str]


class UnitOfWork:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.cases = CaseRepository(db)
        self.evidence = EvidenceRepository(db)
        self.acquisitions = AcquisitionRepository(db)
        self.custody = ChainOfCustodyRepository(db)
        self._compensations: List[Compensation] = []
        self._txn = None

    # -- filesystem rollback registration --------------------------
    def add_compensation(self, action: Callable[[], None], label: str = "") -> None:
        """Register an undo action, executed if the unit of work fails."""
        self._compensations.append((action, label))

    def _run_compensations(self) -> None:
        while self._compensations:
            action, _label = self._compensations.pop()  # LIFO
            try:
                action()
            except Exception:
                # Rollback is best-effort; never mask the original failure.
                pass

    # -- context management --------------------------------------
    def __enter__(self) -> "UnitOfWork":
        self._txn = self.db.transaction()
        self._txn.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        try:
            # Commits on success, rolls the DB back on exception.
            self._txn.__exit__(exc_type, exc, tb)
        except BaseException:
            # Commit itself failed -> DB is rolled back; undo filesystem too.
            self._run_compensations()
            raise
        if exc_type is not None:
            self._run_compensations()
        else:
            self._compensations.clear()
        return False  # never suppress
