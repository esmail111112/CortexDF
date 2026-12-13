"""Where the log sub-modules find their raw material.

Log evidence is already just files: the verified evidence path is one file
(`.evtx`, a firewall log, or -- when the investigator imported a folder of
several logs, see ``EvidenceImporter``'s directory-source support -- a `.zip`
of them) or a directory. One provider covers all three; no "image" concept
needed, unlike Disk. Kept as its own module so a different provider is easy to
inject in tests, and to extend later (other bundle formats).
"""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

from app.core.fileops import safe_extract_zip

__all__ = ["LogArtifacts"]

_FIREWALL_NAME_HINTS = ("pfirewall", "firewall")


def _looks_like_firewall_log(path: Path) -> bool:
    if path.suffix.lower() != ".log":
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for _ in range(20):
                line = fh.readline()
                if not line:
                    break
                if line.startswith("#Fields:"):
                    return True
    except OSError:
        return False
    return any(h in path.name.lower() for h in _FIREWALL_NAME_HINTS)


@dataclass
class LogArtifacts:
    path: Path
    _extract_dir: Optional[str] = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self.path = Path(self.path)

    def cleanup(self) -> None:
        """Remove the temp dir a ``.zip`` evidence file was expanded into.

        Called from a ``finally`` in the analyzer; also runs on GC as a
        backstop so a crashed run never leaves extracted logs behind.
        """
        if self._extract_dir:
            shutil.rmtree(self._extract_dir, ignore_errors=True)
            self._extract_dir = None

    def __del__(self) -> None:  # pragma: no cover - GC-timing dependent
        try:
            self.cleanup()
        except Exception:
            pass

    def iter_evtx(self) -> Iterator[Tuple[str, Path]]:
        for p in self._candidates():
            if p.suffix.lower() == ".evtx":
                yield p.name, p

    def iter_firewall_logs(self) -> Iterator[Tuple[str, Path]]:
        for p in self._candidates():
            if _looks_like_firewall_log(p):
                yield p.name, p

    def _candidates(self) -> List[Path]:
        root = self._resolve_root()
        if root.is_dir():
            return sorted(p for p in root.iterdir() if p.is_file())
        if root.is_file():
            return [root]
        return []

    def _resolve_root(self) -> Path:
        """A single evidence file may itself be a `.zip` bundle; extract once."""
        if self.path.is_file() and self.path.suffix.lower() == ".zip":
            if self._extract_dir is None:
                self._extract_dir = tempfile.mkdtemp(prefix="cortexdf_logs_")
                # evidence is untrusted: a crafted zip could name a member
                # ../../x. safe_extract_zip refuses any member outside the dir.
                safe_extract_zip(self.path, self._extract_dir)
            return Path(self._extract_dir)
        return self.path
