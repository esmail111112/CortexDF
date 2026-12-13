"""Thin wrapper around the Volatility 3 command-line tool.

We shell out to the ``vol`` CLI with ``--renderer json`` rather than driving the
framework's Python API: the CLI's JSON output is a far more stable integration
surface and lets tests run against recorded fixtures with no ``vol`` binary.

Read-only guarantee: ``vol`` is invoked with ``-f <image>`` only. Volatility
opens the image through a read-only FileLayer; CortexDF passes no option that
writes near the evidence (no ``-o`` into the evidence tree, no ``--save-config``
there). The working directory is set to the derived-output folder.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import sysconfig
import time

from app.core import proc
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Sequence

__all__ = [
    "VolatilityRunner",
    "VolatilityError",
    "VolatilityNotAvailable",
    "RunResult",
    "find_vol_binary",
    "volatility_environment",
]

ENV_VOL_BINARY = "CORTEXDF_VOL"
ENV_TEST_IMAGE = "CORTEXDF_TEST_MEMORY_IMAGE"
DEFAULT_TIMEOUT_SECONDS = 1800  # 30 min per plugin; netscan/psscan on big images are slow


class VolatilityError(RuntimeError):
    """A plugin run failed (non-zero exit, timeout, or unparseable output)."""


class VolatilityNotAvailable(VolatilityError):
    """The ``vol`` binary could not be located / is not runnable."""


def _candidate_binaries() -> List[Path]:
    names = ["vol", "vol.exe", "vol3", "vol3.exe", "volatility3", "volatility3.exe"]
    seen: List[Path] = []

    override = os.environ.get(ENV_VOL_BINARY)
    if override:
        seen.append(Path(override))

    for name in names:
        found = shutil.which(name)
        if found:
            seen.append(Path(found))

    script_dirs = []
    for key in ("scripts", "purelib"):
        try:
            script_dirs.append(Path(sysconfig.get_path(key)))
        except (KeyError, OSError):
            pass
    try:
        script_dirs.append(Path(sysconfig.get_path("scripts", os.name + "_user")))
    except (KeyError, OSError):
        pass
    script_dirs.append(Path(sys.executable).parent)
    script_dirs.append(Path(sys.executable).parent / "Scripts")

    for d in script_dirs:
        for name in names:
            seen.append(d / name)

    # de-dup, keep order
    out: List[Path] = []
    for p in seen:
        if p not in out:
            out.append(p)
    return out


def find_vol_binary() -> Optional[str]:
    """Locate a runnable ``vol`` executable, or ``None``."""
    for candidate in _candidate_binaries():
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _tool_version() -> Optional[str]:
    try:
        from volatility3.framework import constants  # type: ignore

        return str(constants.PACKAGE_VERSION)
    except Exception:
        return None


def volatility_environment() -> dict:
    """Structured environment report for the Stage 0 check / UI banner.

    RAM analysis shells out to the external ``vol`` CLI; it never imports the
    ``volatility3`` Python package (see :meth:`VolatilityRunner.run_plugin`).
    The package is therefore **not** bundled into the packaged ``.exe`` -- so
    when frozen, ``ready`` depends on the ``vol`` binary alone. From source the
    same environment usually has both, and requiring the import too catches a
    half-installed dev setup early.
    """
    from app.paths import is_frozen

    binary = find_vol_binary()
    importable = False
    symbols_dir = None
    try:
        import volatility3  # type: ignore

        importable = True
        symbols_dir = str(Path(volatility3.__file__).parent / "symbols")
    except Exception:
        pass

    return {
        "vol_binary": binary,
        "vol_runnable": bool(binary),
        "volatility3_importable": importable,
        "tool_name": "volatility3",
        "tool_version": _tool_version(),
        "symbols_dir": symbols_dir,
        "ready": bool(binary) and (importable or is_frozen()),
    }


@dataclass
class RunResult:
    plugin: str
    command: List[str]
    returncode: int
    output_path: Optional[str]
    stderr: str
    duration_seconds: float
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and self.output_path is not None


# progress(plugin_name, phase) -- phase is "starting" | "finished"
ProgressHook = Callable[[str, str], None]


class VolatilityRunner:
    def __init__(
        self,
        *,
        binary: Optional[str] = None,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
        offline: bool = False,
        extra_symbol_dirs: Sequence[str] = (),
    ) -> None:
        self._binary = binary or find_vol_binary()
        self.timeout_seconds = timeout_seconds
        self.offline = offline
        self.extra_symbol_dirs = tuple(extra_symbol_dirs)
        self.tool_name = "volatility3"
        self.tool_version = _tool_version()

    @property
    def available(self) -> bool:
        return self._binary is not None

    def require(self) -> str:
        if self._binary is None:
            raise VolatilityNotAvailable(
                "Could not find the 'vol' executable. Install volatility3 "
                f"(`pip install volatility3`) or set ${ENV_VOL_BINARY} to its path."
            )
        return self._binary

    def build_command(self, plugin: str, image_path: str) -> List[str]:
        cmd = [self.require(), "-q", "-r", "json", "-f", str(image_path)]
        if self.offline:
            cmd.append("--offline")
        for d in self.extra_symbol_dirs:
            cmd += ["-s", d]
        cmd.append(plugin)
        return cmd

    def run_plugin(
        self,
        plugin: str,
        image_path: str,
        output_path: str | Path,
        *,
        progress: Optional[ProgressHook] = None,
    ) -> RunResult:
        """Run one plugin, streaming stdout JSON straight to ``output_path``."""
        command = self.build_command(plugin, image_path)
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        if progress:
            progress(plugin, "starting")

        started = time.monotonic()
        timed_out = False
        stderr_text = ""
        returncode = -1

        try:
            with open(output_path, "wb") as out_fh:
                # proc.run -> never flashes a console window (see app/core/proc.py)
                completed = proc.run(
                    command,
                    stdout=out_fh,
                    stderr=subprocess.PIPE,
                    timeout=self.timeout_seconds,
                    cwd=str(output_path.parent),
                    check=False,
                )
            returncode = completed.returncode
            stderr_text = completed.stderr.decode("utf-8", "replace") if completed.stderr else ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stderr_text = (
                (exc.stderr.decode("utf-8", "replace") if exc.stderr else "")
                + f"\n[timed out after {self.timeout_seconds}s]"
            )
        finally:
            duration = time.monotonic() - started

        if progress:
            progress(plugin, "finished")

        return RunResult(
            plugin=plugin,
            command=command,
            returncode=returncode,
            output_path=str(output_path) if (returncode == 0 and not timed_out) else None,
            stderr=stderr_text.strip(),
            duration_seconds=round(duration, 2),
            timed_out=timed_out,
        )
