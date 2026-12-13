"""One place to launch a child process so it never flashes a console window.

CortexDF only shells out for one thing (the Volatility 3 ``vol`` CLI), but
every external command must be *silent background work* from the investigator's
point of view -- consistent with every other analyzer. On Windows a
console-subsystem child (``vol.exe`` is a pip ``console_scripts`` wrapper)
either pops a new console window when the GUI has none, or floods the parent's
terminal when it has one. ``CREATE_NO_WINDOW`` + a hidden ``STARTUPINFO``
suppresses both.

Use :func:`run` in place of ``subprocess.run``; it forwards every keyword
argument through, only injecting the no-window flags on Windows.
"""

from __future__ import annotations

import subprocess
import sys
from typing import Any

__all__ = ["run", "no_window_kwargs", "IS_WINDOWS"]

IS_WINDOWS = sys.platform == "win32"

# subprocess.CREATE_NO_WINDOW is Windows-only (Python 3.7+). Look it up
# defensively so this module still imports on other platforms.
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def no_window_kwargs() -> dict[str, Any]:
    """The kwargs to add to a ``subprocess`` call so no console window appears.

    Empty on non-Windows. On Windows: ``creationflags=CREATE_NO_WINDOW`` plus a
    ``STARTUPINFO`` with ``STARTF_USESHOWWINDOW`` / ``SW_HIDE`` (belt and
    braces -- either alone is enough, together they cover odd launcher setups).
    """
    if not IS_WINDOWS:
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    return {"creationflags": _CREATE_NO_WINDOW, "startupinfo": startupinfo}


def run(cmd, **kwargs):
    """``subprocess.run(cmd, ...)`` that never shows a console window.

    Callers may pass their own ``creationflags`` -- the no-window bit is OR-ed
    in, not overwritten. A caller-supplied ``startupinfo`` is left untouched.
    """
    extra = no_window_kwargs()
    if extra:
        kwargs["creationflags"] = kwargs.get("creationflags", 0) | extra["creationflags"]
        kwargs.setdefault("startupinfo", extra["startupinfo"])
    return subprocess.run(cmd, **kwargs)
