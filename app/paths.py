"""Where the *real* case store lives, and a guard against touching it by accident.

Top-level (not under ``app.core`` / ``app.db``) so both the DB layer and the
core layer can import it with no risk of a circular import.

The production data directory depends on how CortexDF is running:

  * **from source** (``python app/main.py``) -- ``<project_root>/data``, exactly
    as it always has been. The dev workflow is unchanged.
  * **frozen** (a PyInstaller ``.exe``) -- ``%LOCALAPPDATA%\\CortexDF\\data``.
    The ``.exe`` may sit in a read-only location (``Program Files``) or, in
    one-file mode, unpack to a volatile temp directory that changes every
    launch, so case data must live in a stable per-user writable place instead.

Only ``app/main.py`` (the actual application) should ever operate on that tree.

The Layer-2 shell-command guard (``.claude/hooks/guard_production_data.py``) is
a **development-time** safeguard for this repo and is not part of the packaged
app. The code-level guard below (:func:`guard_data_path`) applies in both modes
to whatever :data:`PRODUCTION_DATA_ROOT` resolves to.

Everything else -- the test suite, throwaway scratch scripts, experiments --
MUST use an isolated temporary directory. To make "code accidentally writes to
real case data" structurally hard rather than merely a convention,
:class:`~app.db.connection.Database` and
:class:`~app.core.case_manager.CaseManager` call :func:`guard_data_path` on
construction: pointing either at the production ``data/`` tree raises unless
the caller explicitly opts in (``allow_production_data=True`` or the
``CORTEXDF_ALLOW_PRODUCTION_DATA`` environment variable).

History: a real ~15 GB evidence file was lost when a development cleanup
command (``rm -rf data/CASE-*``) ran against the real tree. The test suite was
already isolated (everything via pytest ``tmp_path``); this guard closes the
"future code / script does it instead" gap.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Union

__all__ = [
    "PROJECT_ROOT",
    "PRODUCTION_DATA_ROOT",
    "PRODUCTION_OVERRIDE_ENV",
    "PORTABLE_MARKER",
    "IS_FROZEN",
    "IS_PORTABLE",
    "is_frozen",
    "is_portable",
    "executable_dir",
    "default_data_root",
    "resource_path",
    "is_production_data_path",
    "guard_data_path",
    "ProductionDataError",
]

# app/paths.py  ->  parents[1] == the project root (DF/). Meaningful only when
# running from source; a frozen build has no project tree.
_SOURCE_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = _SOURCE_ROOT

PRODUCTION_OVERRIDE_ENV = "CORTEXDF_ALLOW_PRODUCTION_DATA"

#: A file of this name beside the .exe makes the build keep its case store in
#: its own folder instead of %LOCALAPPDATA%. See :func:`is_portable`.
PORTABLE_MARKER = "cortexdf-portable.txt"

PathLike = Union[str, Path]


def is_frozen() -> bool:
    """True when running inside a PyInstaller bundle (one-file or one-dir)."""
    return bool(getattr(sys, "frozen", False)) and hasattr(sys, "_MEIPASS")


def executable_dir() -> Path:
    """The folder the ``.exe`` itself sits in.

    In one-file mode ``sys.executable`` is the ``.exe``, while ``sys._MEIPASS``
    is the temporary unpack directory that changes every launch -- so this is
    deliberately *not* ``resource_path``.
    """
    return Path(sys.executable).resolve().parent


def is_portable() -> bool:
    """Whether this build keeps its case store beside the ``.exe``.

    True when a file named :data:`PORTABLE_MARKER` sits next to the executable.
    That is how the presentation copy is shipped: the demo build carries its own
    empty ``data/`` folder and cannot see -- or be confused with -- the case
    store the development machine already has in ``%LOCALAPPDATA%``. Copy the
    folder to a USB stick and it takes its cases with it.

    Only meaningful for a frozen build; running from source always uses the
    project's own ``data/``.
    """
    if not is_frozen():
        return False
    try:
        return (executable_dir() / PORTABLE_MARKER).is_file()
    except OSError:         # pragma: no cover - unreadable exe directory
        return False


def default_data_root() -> Path:
    """The real case-store location for the current run mode.

    Frozen + portable -> ``<folder holding the .exe>/data``.
    Frozen            -> ``%LOCALAPPDATA%\\CortexDF\\data`` (per-user, stable).
    Source            -> ``<project_root>/data`` (unchanged dev behaviour).
    """
    if is_frozen():
        if is_portable():
            return executable_dir() / "data"
        base = (os.environ.get("LOCALAPPDATA")
                or os.environ.get("APPDATA")
                or str(Path.home()))
        return Path(base) / "CortexDF" / "data"
    return _SOURCE_ROOT / "data"


def resource_path(*parts: str) -> Path:
    """Locate a bundled **read-only** resource (SQL migrations, the report
    template, the app icon) whether frozen or running from source.

    Frozen: relative to ``sys._MEIPASS``. Source: relative to the project root.
    """
    base = Path(getattr(sys, "_MEIPASS", _SOURCE_ROOT)) if is_frozen() else _SOURCE_ROOT
    return base.joinpath(*parts)


IS_FROZEN = is_frozen()
IS_PORTABLE = is_portable()
PRODUCTION_DATA_ROOT = default_data_root()


class ProductionDataError(RuntimeError):
    """Raised when non-app code tries to operate on the real ``data/`` tree."""


def is_production_data_path(path: PathLike) -> bool:
    """True if ``path`` is, or lives inside, :data:`PRODUCTION_DATA_ROOT`
    (``<project_root>/data`` from source, ``%LOCALAPPDATA%\\CortexDF\\data``
    when frozen)."""
    text = str(path)
    if not text or text == ":memory:":
        return False
    try:
        resolved = Path(path).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    prod = PRODUCTION_DATA_ROOT.resolve()
    return resolved == prod or prod in resolved.parents


def _override_active() -> bool:
    return os.environ.get(PRODUCTION_OVERRIDE_ENV, "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def guard_data_path(
    path: PathLike, *, allow_production_data: bool = False, what: str = "path"
) -> None:
    """Raise :class:`ProductionDataError` if ``path`` is the real ``data/`` tree
    and neither an explicit flag nor the override env var permits it.
    """
    if allow_production_data or _override_active():
        return
    if is_production_data_path(path):
        raise ProductionDataError(
            f"refusing to use the production data directory ({what}={path!r}).\n"
            f"This resolves inside {PRODUCTION_DATA_ROOT} -- the folder holding "
            f"real cases and evidence.\n"
            f"Tests and scratch code must use an isolated temp directory "
            f"(pytest's tmp_path). If this really is the application starting "
            f"up, pass allow_production_data=True (only app/main.py does) or set "
            f"{PRODUCTION_OVERRIDE_ENV}=1."
        )
