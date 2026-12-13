"""Where the investigator's Dark/Light choice (and, since 1.0.9, whether a
sound plays when a long operation finishes) is remembered.

This is an **application preference**, not case data. It says nothing about any
investigation, it is not evidence, and it must never end up in the case
database or anywhere under the data root -- a case bundle exported from one
machine and opened on another must not carry the first investigator's colour
scheme, and the chain-of-custody record must not gain a row because somebody
turned the lights on.

So it lives in ``QSettings``, which on Windows is the per-user registry key
``HKCU\\Software\\CortexDF\\CortexDF``. Nothing here touches
``app.paths.PRODUCTION_DATA_ROOT``; ``tests/test_theme_toggle.py`` asserts that.

Reading is deliberately forgiving: an unreadable, missing or nonsense value
gives the default theme rather than an error, because a colour preference is
never a reason for the application not to start.
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QSettings

from app.ui import theme

__all__ = [
    "ORGANISATION",
    "APPLICATION",
    "THEME_KEY",
    "SOUND_KEY",
    "settings",
    "load_theme",
    "save_theme",
    "load_sound_on_completion",
    "save_sound_on_completion",
]

ORGANISATION = "CortexDF"
APPLICATION = "CortexDF"
THEME_KEY = "ui/theme"
SOUND_KEY = "ui/sound_on_completion"


def settings() -> QSettings:
    """The app's settings store.

    Organisation and application are passed explicitly rather than relying on
    ``QApplication.setOrganizationName``, so this works in a headless test with
    no ``QApplication`` at all.
    """
    return QSettings(QSettings.Format.NativeFormat, QSettings.Scope.UserScope,
                     ORGANISATION, APPLICATION)


def _known(name: Optional[str]) -> Optional[str]:
    valid = {key for key, _ in theme.available_themes()}
    return name if name in valid else None


def load_theme(default: str = theme.DEFAULT_THEME) -> str:
    """The saved theme name, or ``default`` if there is no usable one."""
    try:
        stored = settings().value(THEME_KEY)
    except Exception:       # pragma: no cover - a broken registry must not stop startup
        return default
    if isinstance(stored, str):
        return _known(stored.strip().lower()) or default
    return default


def save_theme(name: str) -> bool:
    """Persist the chosen theme. Returns whether it was actually stored.

    An unknown name is refused rather than written, so a typo cannot leave the
    application unable to start in the theme it saved.
    """
    if _known(name) is None:
        return False
    try:
        store = settings()
        store.setValue(THEME_KEY, name)
        store.sync()
    except Exception:       # pragma: no cover - environment dependent
        return False
    return True


def load_sound_on_completion(default: bool = True) -> bool:
    """Whether a finished import / analysis / report plays a sound. On unless
    the investigator switched it off; an unreadable value means the default."""
    try:
        stored = settings().value(SOUND_KEY)
    except Exception:       # pragma: no cover - a broken registry must not stop startup
        return default
    if isinstance(stored, bool):
        return stored
    if isinstance(stored, str):
        low = stored.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
    return default


def save_sound_on_completion(enabled: bool) -> bool:
    try:
        store = settings()
        store.setValue(SOUND_KEY, bool(enabled))
        store.sync()
    except Exception:       # pragma: no cover - environment dependent
        return False
    return True
