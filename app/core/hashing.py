"""SHA-256 helpers: file/bytes digests and chain-of-custody event hashing.

Kept deliberately small and side-effect free so it can be reused by the
evidence importer and the integrity validator without change.

Files are always read in fixed-size chunks -- the whole file is never loaded
into memory, so multi-GB RAM/disk images hash with a bounded footprint.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Callable, Optional, Union

__all__ = [
    "GENESIS_HASH",
    "DEFAULT_CHUNK_SIZE",
    "sha256_bytes",
    "sha256_file",
    "compute_event_hash",
    "ProgressCallback",
]

# The "previous_event_hash" of the very first chain-of-custody row.
GENESIS_HASH = "0" * 64

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB

# progress(done_bytes, total_bytes, phase_label)
ProgressCallback = Callable[[int, int, str], None]


def sha256_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(
    path: Union[str, Path],
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress: Optional[ProgressCallback] = None,
    phase: str = "hashing",
) -> str:
    """Return the hex SHA-256 digest of a file, read in streaming chunks."""
    total = os.path.getsize(path)
    digest = hashlib.sha256()
    done = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
            done += len(chunk)
            if progress is not None:
                # Never report past 100% even if the file grew mid-read; the
                # digest still covers every byte actually read.
                progress(min(done, total) if total else done, total, phase)
    return digest.hexdigest()


def _canonical(value: Optional[object]) -> str:
    """Normalise a field to a stable string for hashing (``None`` -> "")."""
    return "" if value is None else str(value)


def compute_event_hash(
    *,
    previous_event_hash: str,
    case_id: Optional[str],
    evidence_id: Optional[int],
    actor: str,
    timestamp: str,
    event_type: str,
    result: Optional[str],
    tool_used: Optional[str],
) -> str:
    """Compute the tamper-evident hash for one Chain_Of_Custody row.

    The hash covers the previous row's hash plus every semantically meaningful
    field of this row. ``event_id`` is intentionally excluded because it is
    assigned by the database only after the hash is computed; row order is
    already pinned by chaining ``previous_event_hash``.
    """
    parts = [
        _canonical(previous_event_hash),
        _canonical(case_id),
        _canonical(evidence_id),
        _canonical(actor),
        _canonical(timestamp),
        _canonical(event_type),
        _canonical(result),
        _canonical(tool_used),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
