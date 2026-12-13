"""Filesystem primitives for evidence handling.

All designed around one rule: **a stored original is never opened for writing
after import.** The only writes here happen during the initial copy; after that
the file is marked read-only and this module offers no way to modify it (the
``_make_writable`` helper exists solely so failed-import cleanup can delete a
file it just created).
"""

from __future__ import annotations

import hashlib
import os
import stat
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple, Union

from app.core.hashing import DEFAULT_CHUNK_SIZE, ProgressCallback

__all__ = [
    "copy_and_hash",
    "set_readonly",
    "is_readonly",
    "safe_unlink",
    "safe_component",
    "safe_extract_zip",
    "UnsafeArchiveError",
    "writable_output_dir",
]

PathLike = Union[str, Path]

_READ_ONLY = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH  # 0o444


class UnsafeArchiveError(Exception):
    """An archive member's name would write outside the extraction directory."""


def writable_output_dir(out_dir: PathLike) -> Path:
    """Where an analyzer run may write its derived output (JSON, extracted files).

    Outputs that arrived in a ``.cortexdf`` import are stored read-only -- they
    are the origin installation's analysis record, and a re-run must neither
    overwrite them nor crash on them. If ``out_dir`` holds any read-only file,
    the run gets a fresh ``rerun-<UTC time>`` folder beside them instead; the
    run's ``Analysis_Runs`` rows then point there. Shared by the RAM, Disk and
    Log analyzers (one implementation).
    """
    from datetime import datetime, timezone

    out = Path(out_dir)
    if out.is_dir() and any(
        p.is_file() and not os.access(p, os.W_OK) for p in out.rglob("*")
    ):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        out = out / f"rerun-{stamp}"
    out.mkdir(parents=True, exist_ok=True)
    return out


def safe_component(name: str) -> str:
    """Return ``name`` iff it is already a single safe path component.

    Rejects (does not silently transform) anything that carries directory
    structure -- both separators, a drive/ADS ``:``, a NUL byte -- or is
    ``.`` / ``..`` / empty. Use before joining a name that came from *data*
    (an archive member, an ``$MFT`` entry, a user-supplied filename) onto a
    trusted directory: a rejected name means the caller stops, it does not get
    a quietly-rewritten path.
    """
    s = str(name)
    if s in ("", ".", ".."):
        raise ValueError(f"unsafe path component: {name!r}")
    if any(ch in s for ch in ("/", "\\", "\x00", ":")):
        raise ValueError(f"unsafe path component: {name!r}")
    return s


def safe_extract_zip(zip_path: PathLike, dest_dir: PathLike) -> List[Path]:
    """Extract a zip, refusing any member whose name escapes ``dest_dir``.

    Python's own ``ZipFile.extractall`` has sanitised ``..`` / absolute members
    since 3.6.2, so this is defence-in-depth and a single explicit place the
    guarantee is stated and tested. Directory members and anything with a
    traversal component raise :class:`UnsafeArchiveError` -- the extraction is
    abandoned before any file is written.
    """
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    written: List[Path] = []
    with zipfile.ZipFile(zip_path) as zf:
        members = zf.infolist()
        for m in members:
            nm = m.filename.replace("\\", "/")
            if nm.endswith("/"):
                continue  # directory entry -- created lazily below
            parts = [p for p in nm.split("/") if p not in ("", ".")]
            if any(p == ".." for p in parts) or nm.startswith("/") or ":" in nm.split("/")[0]:
                raise UnsafeArchiveError(f"zip member escapes extraction dir: {m.filename!r}")
            target = (dest / Path(*parts)).resolve()
            if dest_resolved != target and dest_resolved not in target.parents:
                raise UnsafeArchiveError(f"zip member escapes extraction dir: {m.filename!r}")
        for m in members:
            if m.filename.endswith("/"):
                continue
            parts = [p for p in m.filename.replace("\\", "/").split("/") if p not in ("", ".")]
            target = dest / Path(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(m) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
            written.append(target)
    return written


def copy_and_hash(
    src: PathLike,
    dst: PathLike,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress: Optional[ProgressCallback] = None,
    phase: str = "copying",
) -> Tuple[int, str]:
    """Stream ``src`` to ``dst`` in chunks, returning ``(bytes_written, sha256)``.

    The source is opened read-only; neither file is ever fully buffered. The
    destination is flushed and fsync'd before returning so a later independent
    re-hash reflects what actually hit disk.
    """
    src = os.fspath(src)
    dst = os.fspath(dst)
    total = os.path.getsize(src)
    digest = hashlib.sha256()
    written = 0

    with open(src, "rb") as fin, open(dst, "wb") as fout:
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            fout.write(chunk)
            digest.update(chunk)
            written += len(chunk)
            if progress is not None:
                # Clamp the reported figure so a source that grew during the
                # copy can't drive a >100% progress bar (the returned byte
                # count and digest are still the real values).
                progress(min(written, total) if total else written, total, phase)
        fout.flush()
        os.fsync(fout.fileno())

    return written, digest.hexdigest()


def set_readonly(path: PathLike) -> None:
    """Remove all write bits (0o444). On Windows this sets the read-only attr."""
    os.chmod(path, _READ_ONLY)


def is_readonly(path: PathLike) -> bool:
    return not bool(os.stat(path).st_mode & stat.S_IWUSR)


def _make_writable(path: PathLike) -> None:
    os.chmod(path, stat.S_IWUSR | stat.S_IRUSR)


def safe_unlink(path: PathLike) -> None:
    """Best-effort delete used by failed-import rollback.

    Clears the read-only bit first (Windows refuses to unlink read-only files)
    and swallows errors -- rollback must not raise.
    """
    p = Path(path)
    try:
        if not p.exists():
            return
        try:
            _make_writable(p)
        except OSError:
            pass
        p.unlink()
    except OSError:
        pass
