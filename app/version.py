"""The one place CortexDF's version number is written down.

Why this module exists
----------------------
Twice now, a report of "the feature isn't there" turned out to be an outdated
``.exe`` rather than a missing feature, and answering it meant digging through
file properties and unpacking the bundle to count migrations. A third time it
was the opposite -- a current build pointed at a **stale case store** whose
schema stopped at migration 015.

So the application now states, in the window title and the status bar, exactly
which build is running and how much schema it carries. Two numbers answer both
questions at a glance:

* ``__version__``            -- which release this is;
* :func:`migration_count`    -- how many ``.sql`` migrations this build bundles,
  which is the fastest proxy for "how new is the code".

and when the store the app just opened has *fewer* migrations applied than the
build carries, :func:`build_label` says so, because that mismatch is the other
half of the same confusion.

Keep ``__version__`` and ``packaging/version_info.txt`` in step -- the Windows
version resource is a separate file PyInstaller stamps into the ``.exe``, and
``tests/test_version_indicator.py`` fails if the two ever drift apart.
"""

from __future__ import annotations

from typing import Optional

__all__ = [
    "__version__",
    "VERSION_TUPLE",
    "migration_count",
    "build_label",
    "window_title",
]

__version__ = "1.0.9"

#: ``(major, minor, patch, build)`` -- the shape the Windows version resource wants.
VERSION_TUPLE = (1, 0, 9, 0)

APP_NAME = "CortexDF"
APP_TAGLINE = "Digital Forensics Platform"


def migration_count() -> int:
    """How many migration ``.sql`` files this build carries.

    Imported lazily so ``app.version`` stays dependency-free and importable from
    packaging scripts that have no database stack available.
    """
    from app.db.migrations import discover_migrations

    return len(discover_migrations())


def build_label(applied: Optional[int] = None) -> str:
    """Short, always-visible identification of the running build.

    ``applied`` is the number of migrations actually applied to the store that
    was opened. When it is lower than what this build bundles the label says so
    -- a current build on a stale store looks identical to an old build until
    someone points it out.
    """
    bundled = migration_count()
    label = f"v{__version__} · {bundled} migrations"
    if applied is not None and applied != bundled:
        label += f" (store at {applied})"
    return label


def window_title(applied: Optional[int] = None) -> str:
    """The main window's title bar: product, tagline, and the build label."""
    return f"{APP_NAME} — {APP_TAGLINE}  ·  {build_label(applied)}"
