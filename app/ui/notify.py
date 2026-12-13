"""How the app tells the investigator that a long operation has finished.

Two different kinds of news, deliberately treated differently:

* **Success** is announced *without* stopping the investigator: a small toast in
  the corner of the window it concerns, which fades out after a few seconds (it
  stays while the pointer is over it; *Details* shows the full text), plus the
  same summary as a status-bar message on the main window. Before 1.0.9 every
  finished import / analysis / report ended in a modal "finished" box carrying
  the progress window's title, so it looked as if the progress window itself
  refused to close until X was clicked.
* **Failure, and partial failure**, still stop and wait: a modal message box
  that stays until acknowledged. An auto-dismissed failure could let an
  investigator believe an analysis had succeeded, so "2/3 modules, 1 failed" is
  treated as needing acknowledgement too (:class:`Completion` with ``ok=False``).

Both can play a short completion sound, distinct for success and failure
(:func:`play_completion_sound`), when the "Play sound on completion" preference
is on (``app.ui.theme_prefs``). The sound is the Windows system sound for the
matching message type, played asynchronously through the standard library's
``winsound`` -- no Qt Multimedia module (not bundled) and no sound file. It is
never played when ``CORTEXDF_NO_SOUND=1`` (set for the whole test suite).

Every notice is also appended to :data:`history` (the last 50), which is what
the tests and the packaged build's self-test read back.
"""

from __future__ import annotations

import os
import sys
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, Optional, Union

from PySide6.QtCore import (
    QEasingCurve,
    QPoint,
    QPropertyAnimation,
    Qt,
    QTimer,
)
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.ui import theme

__all__ = [
    "Completion",
    "Notice",
    "SUCCESS",
    "ATTENTION",
    "FAILURE",
    "NO_SOUND_ENV",
    "TOAST_MS",
    "history",
    "as_completion",
    "completed",
    "success",
    "attention",
    "failure",
    "play_completion_sound",
    "set_sound_player",
    "Toast",
]

SUCCESS = "success"
ATTENTION = "attention"      # finished, but not everything worked
FAILURE = "failure"

NO_SOUND_ENV = "CORTEXDF_NO_SOUND"
TOAST_MS = 6000              # how long a success toast stays before fading
_FADE_MS = 700
_TOAST_MAX_LINES = 6


@dataclass
class Completion:
    """What a finished job reports. ``ok=False``: finished, but partly failed
    or with a caveat the investigator must see -- shown until acknowledged."""

    text: str
    ok: bool = True


@dataclass
class Notice:
    kind: str
    title: str
    text: str
    at: float


history: Deque[Notice] = deque(maxlen=50)


def as_completion(value: Union[str, Completion, None], result=None) -> Optional[Completion]:
    """Normalise what a ``completion_message`` callback returned.

    A plain string is judged from the result: a summary that lists failed
    modules (``.failed`` non-empty), or ran none at all (``.outcomes`` empty),
    is a partial failure."""
    if value is None:
        return None
    if isinstance(value, Completion):
        return value
    text = str(value)
    ok = True
    failed = getattr(result, "failed", None)
    if failed:
        ok = False
    outcomes = getattr(result, "outcomes", None)
    if outcomes is not None and len(outcomes) == 0:
        ok = False
    return Completion(text, ok)


# ---------------------------------------------------------------- sound
def _default_player(kind: str) -> None:
    if sys.platform == "win32":
        import winsound

        # the user's own system sounds: "Asterisk" for information, "Critical
        # Stop" for an error -- short, familiar, and distinct from each other
        flag = (winsound.MB_ICONASTERISK if kind == SUCCESS
                else winsound.MB_ICONHAND)
        winsound.MessageBeep(flag)          # asynchronous, never blocks the UI
    else:                                   # pragma: no cover - not Windows
        QApplication.beep()


_player: Callable[[str], None] = _default_player


def set_sound_player(player: Optional[Callable[[str], None]]) -> None:
    """Replace how a completion sound is played (tests); ``None`` restores it."""
    global _player
    _player = player or _default_player


def _sound_wanted() -> bool:
    if os.environ.get(NO_SOUND_ENV) == "1":
        return False
    from app.ui import theme_prefs

    return theme_prefs.load_sound_on_completion()


def play_completion_sound(kind: str) -> bool:
    """Play the success or failure sound if the preference allows. Returns
    whether a sound was requested. Never raises."""
    if not _sound_wanted():
        return False
    try:
        _player(SUCCESS if kind == SUCCESS else FAILURE)
    except Exception:       # pragma: no cover - a sound must never break a job
        return False
    return True


# ---------------------------------------------------------------- toast
class Toast(QFrame):
    """A small, non-modal notice pinned to the bottom-right of a window. It
    fades out after ``duration_ms`` unless the pointer rests on it; a click on
    its close button dismisses it at once."""

    def __init__(self, host: QWidget, title: str, text: str, *,
                 duration_ms: int = TOAST_MS) -> None:
        super().__init__(host)
        self.setObjectName("cortexdfToast")
        # no Python reference to the host: toast -> host would form a cycle, and
        # the cyclic collector would then free a Python-owned window at an
        # arbitrary moment -- possibly in the middle of Qt event dispatch
        self._full_text = text
        p = theme.palette()
        self.setStyleSheet(
            f"QFrame#cortexdfToast {{ background: {p.bg_raised}; "
            f"border: 1px solid {p.border}; border-left: 4px solid "
            f"{theme.severity_color('INFO')}; border-radius: 6px; }}"
            f"QLabel {{ background: transparent; border: none; }}")

        lines = text.splitlines()
        shown = "\n".join(lines[:_TOAST_MAX_LINES])
        if len(lines) > _TOAST_MAX_LINES:
            shown += "\n…"
        self.title_label = QLabel(f"✓  {title}")
        font = self.title_label.font()
        font.setBold(True)
        self.title_label.setFont(font)
        self.text_label = QLabel(shown)
        self.text_label.setWordWrap(True)
        self.text_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        close = QPushButton("×")
        close.setFlat(True)
        close.setFixedWidth(24)
        close.setToolTip("Dismiss")
        close.clicked.connect(self.dismiss)
        head = QHBoxLayout()
        head.addWidget(self.title_label, stretch=1)
        head.addWidget(close)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 8, 8, 10)
        layout.addLayout(head)
        layout.addWidget(self.text_label)
        if len(lines) > _TOAST_MAX_LINES:
            more = QPushButton("Details…")
            more.setFlat(True)
            more.clicked.connect(self._details)
            layout.addWidget(more, alignment=Qt.AlignmentFlag.AlignLeft)

        self.setFixedWidth(min(460, max(300, host.width() // 3)))
        self.adjustSize()

        # no QObject parent: setGraphicsEffect() takes ownership, and a parent
        # as well would delete the effect twice when the window closes
        self._opacity = QGraphicsOpacityEffect()
        self._opacity.setOpacity(1.0)
        self.setGraphicsEffect(self._opacity)
        self._fade = QPropertyAnimation(self._opacity, b"opacity", self)
        self._fade.setDuration(_FADE_MS)
        self._fade.setStartValue(1.0)
        self._fade.setEndValue(0.0)
        self._fade.setEasingCurve(QEasingCurve.Type.InQuad)
        self._fade.finished.connect(self.dismiss)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(duration_ms)
        self._timer.timeout.connect(self._start_fade)

        # placed once, when shown. (No event filter on the host to follow its
        # resizes: a Python eventFilter can be called while the host window is
        # being destroyed -- e.g. a dialog closed while its toast still shows.)
        self._place()
        self.raise_()
        self.show()
        self._timer.start()

    def _place(self) -> None:
        margin = 16
        host = self.parentWidget()
        x = max(0, host.width() - self.width() - margin)
        y = max(0, host.height() - self.height() - margin)
        # stack above any toast already showing
        for other in host.findChildren(Toast):
            if other is not self and other.isVisible() and other.y() <= y + self.height():
                y = max(0, min(y, other.y() - self.height() - 8))
        self.move(QPoint(x, y))

    def enterEvent(self, event) -> None:          # hold while being read
        self._timer.stop()
        self._fade.stop()
        self._opacity.setOpacity(1.0)
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._timer.start()
        super().leaveEvent(event)

    def _start_fade(self) -> None:
        self._fade.start()

    def _details(self) -> None:
        box = QMessageBox(QMessageBox.Icon.Information,
                          self.title_label.text().lstrip("✓ ").strip(),
                          self._full_text, QMessageBox.StandardButton.Ok,
                          self.parentWidget())
        box.setModal(False)
        box.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        box.show()

    def dismiss(self) -> None:
        self._timer.stop()
        self.hide()
        self.deleteLater()


# ---------------------------------------------------------------- announce
def _record(kind: str, title: str, text: str) -> None:
    history.append(Notice(kind, title, text, time.time()))


def _main_window() -> Optional[QMainWindow]:
    app = QApplication.instance()
    if app is None:
        return None
    for w in app.topLevelWidgets():
        if isinstance(w, QMainWindow) and w.isVisible():
            return w
    return None


def _host_for(parent: Optional[QWidget]) -> Optional[QWidget]:
    if parent is None:
        return _main_window()
    try:
        host = parent.window()
    except RuntimeError:                          # pragma: no cover - C++ gone
        return _main_window()
    return host


def success(parent: Optional[QWidget], title: str, text: str) -> Optional[Toast]:
    """A job finished and everything worked: toast + status bar + sound.
    Returns immediately; nothing waits for the investigator."""
    _record(SUCCESS, title, text)
    first = next((ln for ln in text.splitlines() if ln.strip()), "")
    main = _main_window()
    if main is not None:
        main.statusBar().showMessage(f"{title}: {first}", 15000)
    play_completion_sound(SUCCESS)
    host = _host_for(parent)
    if host is None:
        return None
    return Toast(host, title, text)


def attention(parent: Optional[QWidget], title: str, text: str) -> None:
    """A job finished but not everything worked (or there is a caveat): a
    warning box that stays until acknowledged."""
    _record(ATTENTION, title, text)
    play_completion_sound(ATTENTION)
    QMessageBox.warning(parent, title, text)


def failure(parent: Optional[QWidget], title: str, text: str) -> None:
    """A job failed: an error box that stays until acknowledged."""
    _record(FAILURE, title, text)
    play_completion_sound(FAILURE)
    QMessageBox.critical(parent, title, text)


def completed(parent: Optional[QWidget], title: str, outcome: Completion) -> None:
    """Announce a finished job by its outcome: success is transient,
    anything less stays until acknowledged."""
    if outcome.ok:
        success(parent, title, outcome.text)
    else:
        attention(parent, f"{title} — needs your attention", outcome.text)
