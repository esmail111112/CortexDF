"""Main application window: the triage dashboard left, case detail right.

The left pane is :class:`~app.ui.case_dashboard.CaseDashboard` -- one card
per case, ordered by risk. Case-level actions (workflow status, archive)
hang off a card's right-click menu; this window only routes them to the
CaseManager.
"""

from __future__ import annotations

from typing import List

from PySide6.QtCore import QEvent
from PySide6.QtGui import QAction, QActionGroup
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager, CaseManagerError
from app.core.models import Case, CaseStatus
from app.ui import theme
from app.ui.case_dashboard import CaseDashboard
from app.ui.case_detail_view import CaseDetailView
from app.ui.export_import import run_import_dialog
from app.ui.new_case_dialog import NewCaseDialog
from app.ui import theme_prefs
from app.version import build_label, window_title


def drain_deferred_deletes() -> None:
    """Destroy everything waiting on ``deleteLater()`` right now.

    ``QCoreApplication.sendPostedEvents(None, 0)`` means "every event type"
    but deliberately **excludes** ``DeferredDelete`` -- Qt holds those until
    control returns to the event loop that posted them. Naming the type is the
    only way to collect them synchronously, and it has to happen here: every
    widget still alive is re-polished by the next ``apply_theme``, so a tree
    that is merely detached rather than destroyed makes each theme switch
    slower than the one before it.
    """
    app = QApplication.instance()
    if app is not None:
        app.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def applied_migration_count(manager: CaseManager) -> int | None:
    """How many migrations the opened store actually has, or ``None``.

    Never fatal: the build indicator is a diagnostic aid, and a store that
    cannot answer this question must not stop the window from being drawn.
    """
    try:
        from app.db.migrations import applied_versions

        return len(applied_versions(manager.db))
    except Exception:       # pragma: no cover - diagnostic aid only
        return None


class MainWindow(QMainWindow):
    def __init__(self, manager: CaseManager) -> None:
        super().__init__()
        self._manager = manager
        self._cases: List[Case] = []
        # Which build is this? Answered in the title bar and again in the status
        # bar, so "the feature isn't there" can be checked in one glance instead
        # of by unpacking the .exe -- twice that turned out to be a stale build,
        # and once a current build on a store stuck at an older migration.
        self._applied_migrations = applied_migration_count(manager)
        self.setWindowTitle(window_title(self._applied_migrations))
        self.resize(1120, 720)
        self._splitter = None
        self._build_menu()
        self._build_ui()

    # ------------------------------------------------------------------
    # Everything below the title lives in _build_ui() rather than in __init__
    # so that switching theme can simply build it again. Widgets that bake a
    # palette colour into their own stylesheet -- cards, finding cards, badges,
    # banners -- cannot be re-coloured by swapping the application stylesheet
    # alone, and there are 80 such calls across app/ui. Asking each of them to
    # re-derive its colours would be 80 chances to miss one; reconstructing the
    # tree against the new palette cannot miss any.
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        manager = self._manager
        # On a rebuild, the outgoing tree has to actually be destroyed, not just
        # replaced. Qt keeps the old central widget and status bar alive as
        # children until their deleteLater runs, and `apply_theme` re-polishes
        # every LIVE widget -- so a leaked tree makes the next switch slower
        # than the last. Measured before this teardown: 628 widgets after the
        # first build, 1,298 after one switch, 1,967 after two.
        previous = [w for w in (self.centralWidget(),
                                self.findChild(QStatusBar)) if w is not None]

        # -- left: case list ---------------------------------------
        self._new_btn = QPushButton("New Case")
        self._new_btn.setDefault(True)
        self._new_btn.clicked.connect(self._on_new_case)
        self._import_btn = QPushButton("New Case from .cortexdf")
        self._import_btn.clicked.connect(self._on_import_bundle)
        self._refresh_btn = QPushButton("Refresh")
        self._refresh_btn.clicked.connect(self._reload_cases)
        self._archive_btn = QPushButton("Archive case")
        self._archive_btn.clicked.connect(self._on_archive_toggle)
        self._archive_btn.setEnabled(False)

        btn_row = QHBoxLayout()
        btn_row.addWidget(self._new_btn)
        btn_row.addWidget(self._import_btn)
        btn_row.addWidget(self._refresh_btn)
        btn_row.addWidget(self._archive_btn)

        self._dashboard = CaseDashboard(manager)
        self._dashboard.case_selected.connect(self._on_case_selected)
        self._dashboard.case_activated.connect(self._on_case_selected)
        self._dashboard.context_menu_requested.connect(self._on_case_context_menu)

        heading = QLabel("Triage — cases by risk")
        heading.setProperty("role", "h1")

        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setSpacing(theme.SPACING.S)
        left_layout.addWidget(heading)
        left_layout.addLayout(btn_row)
        left_layout.addWidget(self._dashboard, stretch=1)

        # -- right: detail ---------------------------------------
        self._detail = CaseDetailView(manager)

        splitter = QSplitter()
        splitter.addWidget(left)
        splitter.addWidget(self._detail)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([440, 680])
        self._splitter = splitter

        # Storage disclosure. A windowed exe has no visible stdout, so a store
        # that fell back to plaintext must say so here, not only in a print().
        self._storage_banner = QLabel()
        self._storage_banner.setWordWrap(True)
        self._storage_banner.setObjectName("StorageWarning")
        p = theme.palette()
        self._storage_banner.setStyleSheet(
            f"color: {p.text_primary}; background: {p.warning_bg}; "
            f"border: 1px solid {theme.severity_color('WARNING')}; "
            f"border-left: 4px solid {theme.severity_color('WARNING')}; "
            f"border-radius: {theme.RADIUS.md}px; padding: 9px 12px; "
            f"font-weight: {theme.WEIGHT.semibold};"
        )
        self._storage_banner.setVisible(False)

        # Startup repaired something in the case store. Silently fixing an
        # investigator's data and saying nothing is not acceptable in a
        # forensic tool, so it is stated on screen, not only on stdout.
        self._recovery_banner = QLabel()
        self._recovery_banner.setWordWrap(True)
        self._recovery_banner.setObjectName("StoreRecovery")
        self._recovery_banner.setStyleSheet(
            f"color: {p.text_primary}; background: {p.info_bg}; "
            f"border: 1px solid {p.info}; border-left: 4px solid {p.info}; "
            f"border-radius: {theme.RADIUS.md}px; padding: 9px 12px;"
        )
        self._recovery_banner.setVisible(False)

        central = QWidget()
        central_layout = QVBoxLayout(central)
        central_layout.setContentsMargins(0, 0, 0, 0)
        central_layout.setSpacing(theme.SPACING.S)
        central_layout.addWidget(self._storage_banner)
        central_layout.addWidget(self._recovery_banner)
        central_layout.addWidget(splitter, stretch=1)
        self.setCentralWidget(central)
        self._update_storage_banner()
        self._update_recovery_banner()

        self.setStatusBar(QStatusBar())
        self._build_label = QLabel(build_label(self._applied_migrations))
        self._build_label.setProperty("role", "muted")
        self._build_label.setToolTip(
            "The running build, and how many schema migrations it carries. "
            "A number in brackets means the open case store has fewer applied "
            "than this build ships."
        )
        self.statusBar().addPermanentWidget(self._build_label)

        # Register the one Pivot Search handler for the whole app: every
        # ResultsTable (and every ResultsTable inside a pivot dialog) then
        # offers "Investigate this value" with no per-panel wiring.
        from app.ui.results_table import set_pivot_handler
        set_pivot_handler(self._open_pivot)

        self._reload_cases()

        for widget in previous:
            widget.setParent(None)
            widget.deleteLater()
        drain_deferred_deletes()

    # -- appearance ---------------------------------------------------
    def _build_menu(self) -> None:
        """The one menu bar: View -> Theme.

        A menu bar rather than a toolbar icon: the window top edge already
        carries the triage heading and four case actions, a lone paint-roller
        icon would need a tooltip to explain itself, and "where do I change the
        appearance" is a question desktop users answer by opening the menus.
        """
        view_menu = self.menuBar().addMenu("&View")
        theme_menu = view_menu.addMenu("&Theme")
        self._theme_actions = {}
        group = QActionGroup(self)
        group.setExclusive(True)
        active = theme.palette().name
        for key, label in theme.available_themes():
            action = QAction(label, self)
            action.setCheckable(True)
            action.setChecked(key == active)
            action.setToolTip(f"Use the {label.lower()} colour scheme. "
                              "Remembered for next time.")
            action.triggered.connect(
                lambda _checked=False, name=key: self.set_theme(name))
            group.addAction(action)
            theme_menu.addAction(action)
            self._theme_actions[key] = action

        # a short system sound when an import / analysis / report finishes --
        # distinct for success and failure (app/ui/notify.py). On by default.
        view_menu.addSeparator()
        self._sound_action = QAction("Play sound on &completion", self)
        self._sound_action.setCheckable(True)
        self._sound_action.setChecked(theme_prefs.load_sound_on_completion())
        self._sound_action.setToolTip(
            "A short sound when a long operation finishes: one for success, "
            "another for failure. Remembered for next time.")
        self._sound_action.toggled.connect(self.set_sound_on_completion)
        view_menu.addAction(self._sound_action)

    def set_sound_on_completion(self, enabled: bool) -> None:
        theme_prefs.save_sound_on_completion(bool(enabled))
        if self._sound_action.isChecked() != bool(enabled):
            self._sound_action.setChecked(bool(enabled))
        self.statusBar().showMessage(
            "Completion sound on" if enabled else "Completion sound off", 3000)

    def current_theme(self) -> str:
        return theme.palette().name

    def set_theme(self, name: str, *, persist: bool = True) -> bool:
        """Switch the colour scheme now, and remember it. ``True`` if applied.

        Live -- there is nothing to restart. The palette is applied to the
        QApplication and the window contents are rebuilt against it; the
        selected case, the open detail tab, the archived toggle, the splitter
        position and the window geometry all survive the switch.

        ``persist=False`` switches without writing the preference, for callers
        that are only exercising the switch (the packaged build's self-test).
        A diagnostic must not silently change what the investigator chose.
        """
        if name not in {key for key, _ in theme.available_themes()}:
            return False
        app = QApplication.instance()
        if app is None:                 # pragma: no cover - needs a QApplication
            return False

        selected = self._dashboard.selected_case_id()
        show_archived = self._dashboard.show_archived
        sort_choice = self._dashboard.sort_choice()
        sizes = self._splitter.sizes() if self._splitter is not None else None

        theme.apply_theme(app, name)
        if persist:
            theme_prefs.save_theme(name)
        self._build_ui()

        if show_archived:
            self._dashboard.set_show_archived(True)
        self._dashboard.set_sort(sort_choice)
        if sizes and self._splitter is not None and \
                len(sizes) == self._splitter.count():
            self._splitter.setSizes(sizes)
        if selected is not None:
            self._reload_cases(select_case_id=selected)
        for key, action in getattr(self, "_theme_actions", {}).items():
            action.setChecked(key == name)
        self.statusBar().showMessage(
            f"{dict(theme.available_themes())[name]} theme applied", 4000)
        return True

    # -- storage disclosure ------------------------------------------
    def _update_storage_banner(self) -> None:
        st = getattr(self._manager, "store_status", None)
        if st is None or not st.production or st.encrypted:
            self._storage_banner.setVisible(False)
            return
        self._storage_banner.setText(
            "⚠  This case database is NOT encrypted at rest — "
            f"{st.note}. Case data on this computer is stored as a plain file; "
            "protect the machine with full-disk encryption (BitLocker)."
        )
        self._storage_banner.setToolTip(st.db_path)
        self._storage_banner.setVisible(True)

    def storage_warning_visible(self) -> bool:
        return not self._storage_banner.isHidden()

    def _update_recovery_banner(self) -> None:
        st = getattr(self._manager, "store_status", None)
        note = getattr(st, "recovery_note", None) if st is not None else None
        if not note:
            self._recovery_banner.setVisible(False)
            return
        self._recovery_banner.setText(f"ℹ  Case store repaired on startup — {note}")
        self._recovery_banner.setVisible(True)

    def recovery_notice_visible(self) -> bool:
        return not self._recovery_banner.isHidden()

    def build_indicator_text(self) -> str:
        """The build string shown in the status bar (also in the title)."""
        return self._build_label.text()

    # -- Pivot Search ------------------------------------------------
    def _open_pivot(self, value: str) -> None:
        case = self._selected_case()
        if case is None:
            self.statusBar().showMessage(
                "Select a case before using Investigate / Pivot Search.", 4000)
            return
        from app.ui.pivot_dialog import PivotDialog
        dlg = PivotDialog(self._manager, case.case_id, value, parent=self)
        self._pivot_dialogs = getattr(self, "_pivot_dialogs", [])
        self._pivot_dialogs.append(dlg)          # keep refs; chains stack
        dlg.finished.connect(lambda _=0, d=dlg: self._pivot_dialogs.remove(d)
                             if d in self._pivot_dialogs else None)
        dlg.show()

    # -- actions -------------------------------------------------
    def _on_new_case(self) -> None:
        details = NewCaseDialog.get_case_details(
            self, default_investigator=self._manager.actor
        )
        if details is None:
            return
        try:
            case = self._manager.create_case(**details)
        except CaseManagerError as exc:
            QMessageBox.critical(self, "Could not create case", str(exc))
            return
        self._reload_cases(select_case_id=case.case_id)
        self.statusBar().showMessage(f"Created {case.case_id}", 5000)

    def _on_import_bundle(self) -> None:
        def _done(case_id: str) -> None:
            self._reload_cases(select_case_id=case_id)
            self.statusBar().showMessage(f"Imported {case_id}", 6000)
        run_import_dialog(self, self._manager, on_imported=_done)

    def _reload_cases(self, *, select_case_id: str | None = None) -> None:
        self._dashboard.reload(select_case_id=select_case_id)
        self._cases = [s.case for s in self._dashboard.summaries]
        active = sum(1 for c in self._cases if not c.is_archived)
        self.statusBar().showMessage(f"{active} active case(s)")
        if self._dashboard.selected_case_id() is None:
            self._detail.clear()
            self._sync_archive_btn(None)
        else:
            self._on_case_selected(self._dashboard.selected_case_id())

    def _on_case_selected(self, case_id: str) -> None:
        try:
            case = self._manager.open_case(case_id)
        except CaseManagerError as exc:
            QMessageBox.critical(self, "Could not open case", str(exc))
            return
        self._detail.set_case(case)
        self._sync_archive_btn(case)
        self.statusBar().showMessage(f"Opened {case_id}", 3000)

    # -- right-click actions on a card -------------------------------
    def _on_case_context_menu(self, case_id: str, global_pos) -> None:
        case = next((c for c in self._cases if c.case_id == case_id), None)
        if case is None:
            return
        menu = QMenu(self)
        menu.addAction(QAction("Open case", menu,
                               triggered=lambda: self._on_case_selected(case_id)))

        status_menu = menu.addMenu("Set status")
        for status in CaseStatus.ALL:
            action = QAction(CaseStatus.label(status), status_menu, checkable=True)
            action.setChecked(case.status == status)
            action.setEnabled(case.status != status)
            action.triggered.connect(
                lambda _checked=False, s=status: self._set_status(case_id, s))
            status_menu.addAction(action)

        menu.addSeparator()
        if case.is_archived:
            menu.addAction(QAction("Unarchive case", menu,
                                   triggered=lambda: self._archive(case_id, False)))
        else:
            menu.addAction(QAction("Archive case", menu,
                                   triggered=lambda: self._archive(case_id, True)))
            close_archive = QAction("Close && Archive", menu)
            close_archive.setToolTip(
                "Mark the case CLOSED and archive it. Both are reversible and "
                "nothing is deleted.")
            close_archive.triggered.connect(lambda: self._close_and_archive(case_id))
            menu.addAction(close_archive)
        menu.exec(global_pos)

    def _set_status(self, case_id: str, status: str) -> None:
        try:
            self._manager.set_case_status(case_id, status)
        except CaseManagerError as exc:
            QMessageBox.warning(self, "Could not change status", str(exc))
            return
        self._reload_cases(select_case_id=case_id)
        self.statusBar().showMessage(
            f"{case_id} is now {CaseStatus.label(status)}", 4000)

    def _close_and_archive(self, case_id: str) -> None:
        confirm = QMessageBox.question(
            self,
            "Close & archive case",
            f"Close and archive {case_id}?\n\n"
            "The case is marked CLOSED and hidden from the default list. "
            "Nothing is deleted and both steps can be undone; a "
            "chain-of-custody event is recorded for each.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        try:
            self._manager.close_and_archive(case_id)
        except CaseManagerError as exc:
            QMessageBox.warning(self, "Could not close the case", str(exc))
            return
        keep = case_id if self._dashboard.show_archived else None
        self._reload_cases(select_case_id=keep)
        self.statusBar().showMessage(f"Closed and archived {case_id}", 5000)

    def _archive(self, case_id: str, archive: bool) -> None:
        if archive:
            confirm = QMessageBox.question(
                self,
                "Archive case",
                f"Archive {case_id}?\n\n"
                "It will be hidden from the case list by default. Nothing is "
                "deleted; you can unarchive it at any time (a chain-of-custody "
                "event is recorded either way).",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
            self._manager.archive_case(case_id)
            self.statusBar().showMessage(f"Archived {case_id}", 4000)
        else:
            self._manager.unarchive_case(case_id)
            self.statusBar().showMessage(f"Unarchived {case_id}", 4000)
        keep = case_id if self._dashboard.show_archived else None
        self._reload_cases(select_case_id=keep)

    # -- archive (toolbar button; the card menu does the same) -------
    def _selected_case(self) -> Case | None:
        case_id = self._dashboard.selected_case_id()
        if case_id is None:
            return None
        return next((c for c in self._cases if c.case_id == case_id), None)

    def _sync_archive_btn(self, case: Case | None) -> None:
        self._archive_btn.setEnabled(case is not None)
        self._archive_btn.setText(
            "Unarchive case" if (case and case.is_archived) else "Archive case"
        )

    def _on_archive_toggle(self) -> None:
        case = self._selected_case()
        if case is not None:
            self._archive(case.case_id, not case.is_archived)
