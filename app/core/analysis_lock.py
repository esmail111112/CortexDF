"""In-process guard preventing concurrent analysis runs on the same target.

Scope: **per evidence item** for RAM / Disk / Log / Network analysis (a Volatility run is
bound to one image and writes its own ``derived/<evidence_id>/`` folder and
``Analysis_Runs`` rows), so two *different* evidence items may be analysed in
parallel; two runs on the *same* image at once must never happen.

Stage 6 normalization is **per case** (it reads every evidence item's results
and rebuilds one shared ``Timeline_Events`` / ``IOCs`` set), so it locks on a
string key -- ``"case:<case_id>"``. The registry therefore keys on any hashable
value; ints read as "evidence #N" in messages, everything else as-is.

This is a single-process desktop guard (a ``threading`` lock registry). It is
not a cross-process lock; the app is single-process by design (see README).
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Dict, Hashable, Iterator

__all__ = ["AnalysisBusyError", "try_acquire", "release", "is_locked", "analysis_guard"]

_registry_lock = threading.Lock()
_held: Dict[Hashable, str] = {}  # lock key -> short label of the holder


def _describe(key: Hashable) -> str:
    return f"evidence #{key}" if isinstance(key, int) else str(key)


class AnalysisBusyError(RuntimeError):
    def __init__(self, key: Hashable, holder: str) -> None:
        super().__init__(
            f"an analysis run is already in progress for {_describe(key)}"
            + (f" ({holder})" if holder else "")
        )
        self.key = key
        self.evidence_id = key  # back-compat: callers/tests read .evidence_id
        self.holder = holder


def try_acquire(key: Hashable, *, label: str = "") -> bool:
    with _registry_lock:
        if key in _held:
            return False
        _held[key] = label
        return True


def release(key: Hashable) -> None:
    with _registry_lock:
        _held.pop(key, None)


def is_locked(key: Hashable) -> bool:
    with _registry_lock:
        return key in _held


@contextmanager
def analysis_guard(key: Hashable, *, label: str = "") -> Iterator[None]:
    """Hold the lock for ``key`` for the duration of a block.

    Raises :class:`AnalysisBusyError` immediately if another run holds it.
    """
    if not try_acquire(key, label=label):
        with _registry_lock:
            holder = _held.get(key, "")
        raise AnalysisBusyError(key, holder)
    try:
        yield
    finally:
        release(key)
