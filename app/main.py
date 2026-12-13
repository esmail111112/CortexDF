"""CortexDF entry point.

Run from source:   python app/main.py
Packaged:          CortexDF.exe   (built with PyInstaller -- see DISTRIBUTION.md)

From source the case store is ``<project_root>/data``. In the packaged .exe it
is ``%LOCALAPPDATA%\\CortexDF\\data`` (a stable per-user writable location) --
see ``app/paths.py``.
"""

from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path

# Allow `python app/main.py` to work without installing the package. In a
# frozen build the bundled importer already resolves `app.*`, so skip this.
if not getattr(sys, "frozen", False):
    _PROJECT_ROOT = Path(__file__).resolve().parent.parent
    if str(_PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(_PROJECT_ROOT))

from app.core.case_manager import CaseManager  # noqa: E402
from app.db.connection import Database  # noqa: E402
from app.db.migrations import migrate  # noqa: E402
from app.paths import PRODUCTION_DATA_ROOT, resource_path  # noqa: E402

# The real case store for the current run mode (source vs frozen .exe).
DATA_ROOT = PRODUCTION_DATA_ROOT
DB_PATH = DATA_ROOT / "cortexdf.db"

APP_ICON = "cortexdf.ico"


def resolve_encryption(
    data_root: Path | str | None = None,
) -> tuple[str | None, str]:
    """``(key_hex_or_None, human_note)`` for the store in ``data_root``.

    Encryption needs two things present: the SQLCipher driver and an OS
    credential store to hold the key (there is no app password to derive one
    from -- see ``app/core/db_key``). If either is missing the application still
    starts, on a **plaintext** database, and discloses it -- on stdout AND as a
    warning banner in the main window, because a windowed exe has no visible
    stdout. It never silently downgrades an already-encrypted database: that
    file will not open without its key, and startup stops with a clear error.

    The key is looked up per data folder (``db_key.account_for``), so the source
    tree and the packaged exe each hold their own key.
    """
    from app.core import db_key
    from app.db.connection import sqlcipher_available, sqlcipher_version

    if not sqlcipher_available():
        return None, ("SQLCipher is not installed — the database is NOT "
                      "encrypted at rest (pip install sqlcipher3-wheels)")
    try:
        if not db_key.keystore_available():
            return None, ("no OS credential store available to hold the key — "
                          "the database is NOT encrypted at rest")
        db_path = (Path(data_root) / "cortexdf.db") if data_root is not None else None
        key = db_key.get_or_create_key(data_root, db_path=db_path)
    except db_key.KeyStoreUnavailable as exc:
        return None, f"database key unavailable ({exc}) — database NOT encrypted"
    return key, (f"encrypted at rest (SQLCipher {sqlcipher_version()}; key held "
                 f"in {db_key.keyring_backend_name()})")


def open_case_store(
    root: Path | str,
    *,
    production: bool,
    encryption_key: str | None = None,
) -> tuple[Database, CaseManager]:
    """Open (encrypting first if needed), migrate, and wrap the store at ``root``.

    ``production=True`` means "this is the real case store": open it encrypted,
    converting a pre-encryption plaintext database on the first such launch, and
    pass ``allow_production_data=True`` past the path guard. ``production=False``
    is the plaintext, fully-guarded mode every test and scratch script uses.
    ``encryption_key`` supplies a key directly (SELFTEST uses a throwaway one so
    it exercises SQLCipher without filing anything in Credential Manager).

    The root is always explicit here. :func:`bootstrap` is the only thing that
    resolves it to the real :data:`DATA_ROOT`, which is why the standing rule is
    "no test ever calls ``bootstrap()`` with no argument" -- see
    ``tests/test_production_data_guard.py``.

    The resulting :class:`app.core.db_key.StoreStatus` is attached to the
    manager as ``store_status`` so the UI can show it.
    """
    from app.core.db_key import StoreStatus

    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    db_path = root / "cortexdf.db"

    key: str | None = encryption_key
    note = "encrypted with a supplied key" if key else "plaintext (not the real store)"
    recovery_note: str | None = None
    resolved_own_key = production and encryption_key is None
    if resolved_own_key:
        key, note = resolve_encryption(root)
        print(f"[cortexdf] database: {note}")

    if production:
        # BEFORE anything opens the file. A ``-wal`` left behind by a different
        # database makes this one unopenable -- including by the checkpoint that
        # is the very first step of the encryption conversion below -- and the
        # failure surfaces as "file is not a database", with no window and no
        # dashboard. Checked by experiment and never destructively; see
        # ``quarantine_orphan_sidecars``.
        from app.db.encryption import quarantine_orphan_sidecars

        check = quarantine_orphan_sidecars(db_path, allow_production_data=True)
        if check.quarantined:
            recovery_note = check.message
            print(f"[cortexdf] store repaired: {check.message}")

    if resolved_own_key and key is not None:
        # First launch after encryption landed: an existing plaintext store
        # is converted in place, backed up and verified first.
        from app.db.encryption import encrypt_database

        result = encrypt_database(
            db_path, key, allow_production_data=True,
            progress=lambda m: print(f"[cortexdf]   {m}"),
        )
        if result.converted:
            print(f"[cortexdf] one-time encryption complete: {result.message}")

    db = Database(db_path, encryption_key=key, allow_production_data=production)
    applied = migrate(db)
    if applied:
        print(f"[cortexdf] applied migrations: {', '.join(applied)}")

    try:
        actor = getpass.getuser()
    except Exception:  # pragma: no cover - environment dependent
        actor = "investigator"

    manager = CaseManager(db, root, actor=actor, allow_production_data=production)
    manager.store_status = StoreStatus(
        production=production, encrypted=db.is_encrypted, note=note,
        db_path=str(db_path), recovery_note=recovery_note,
    )
    return db, manager


def _startup_failure_message(exc: BaseException, db_path: Path) -> str:
    """What the investigator sees when the case store cannot be opened."""
    from app.db.encryption import file_state

    detail = f"{type(exc).__name__}: {exc}"
    try:
        state = file_state(db_path)
    except OSError:
        state = "unknown"
    if state == "encrypted":
        return (
            f"The case database at\n{db_path}\nis encrypted, and it could not be "
            "opened with a key available to this Windows account.\n\n"
            "Nothing has been changed or overwritten. This happens when the "
            "database belongs to a different Windows user or computer, when its "
            "key was removed from Windows Credential Manager, or when the "
            "encryption components are missing from this build.\n\n"
            f"Details: {detail}"
        )
    return f"CortexDF could not open its case database at\n{db_path}\n\nDetails: {detail}"


def bootstrap(data_root: Path | str | None = None) -> tuple[Database, CaseManager]:
    """Open the database, apply migrations, and build the CaseManager.

    With no argument this is *the* real application starting up: it operates on
    :data:`DATA_ROOT` (project ``data/`` from source, ``%LOCALAPPDATA%`` when
    frozen) in production mode. Any other caller (a test, a scratch script) MUST
    pass an isolated ``data_root`` (e.g. pytest's ``tmp_path``) -- the guard then
    applies normally and this bootstrap will never touch real case data.
    """
    is_production = data_root is None
    root = DATA_ROOT if is_production else Path(data_root)
    return open_case_store(root, production=is_production)


def _app_icon():
    """The window / taskbar icon, bundled beside the .exe (or at the repo root
    when running from source). Returns a QIcon (empty if the file is missing --
    never fatal)."""
    from PySide6.QtGui import QIcon

    path = resource_path(APP_ICON)
    return QIcon(str(path)) if path.is_file() else QIcon()


def _selftest_notifications(manager, evidence_id: int, work: Path) -> None:
    """Drive the real Network panel's run through ``run_job``, then a forced
    failure, then the sound preference -- and print what happened."""
    import time as _time

    from PySide6.QtCore import QSettings, QTimer
    from PySide6.QtWidgets import QApplication, QMessageBox, QProgressDialog

    from app.ui import notify, theme_prefs
    from app.ui.analysis_run import run_job
    from app.ui.main_window import MainWindow
    from app.ui.network_analysis_panel import NetworkAnalysisPanel

    qapp = QApplication.instance()
    # never touch the investigator's own preferences, never make a noise
    ini = work / "selftest-prefs.ini"
    theme_prefs.settings = lambda: QSettings(str(ini), QSettings.Format.IniFormat)
    played: list = []
    notify.set_sound_player(played.append)
    os.environ.pop(notify.NO_SOUND_ENV, None)

    def pump(seconds: float) -> None:
        end = _time.time() + seconds
        while _time.time() < end:
            qapp.processEvents()
            _time.sleep(0.02)

    def visible(kind):
        return [w for w in qapp.topLevelWidgets() if isinstance(w, kind) and w.isVisible()]

    # 1. success: a real analysis of a real capture, through the real panel
    boxes: list = []
    real_info = QMessageBox.information
    QMessageBox.information = staticmethod(lambda *a, **k: boxes.append(a[1:3]))
    try:
        panel = NetworkAnalysisPanel(manager, evidence_id)
        panel.resize(1100, 700)
        panel.show()
        before = len(notify.history)
        panel._run()
        end = _time.time() + 120
        while panel._worker is not None and panel._worker.worker is not None \
                and _time.time() < end:
            pump(0.1)
        pump(0.5)
        progress_left = [d for d in visible(QProgressDialog)]
        toasts = [t for t in panel.findChildren(notify.Toast) if t.isVisible()]
        latest = list(notify.history)[before:]
        ok = (not progress_left and not boxes and toasts
              and latest and latest[-1].kind == notify.SUCCESS)
        print(f"[cortexdf]   notify success: progress dialogs visible={len(progress_left)} "
              f"modal boxes={len(boxes)} toast={'shown' if toasts else 'NONE'} "
              f"notice={latest[-1].title if latest else None!r}: "
              f"{(latest[-1].text.splitlines() or [''])[0] if latest else ''!r}")
        if not ok:
            raise RuntimeError("the finished analysis was not announced as expected")
        pump(notify.TOAST_MS / 1000.0 + 1.5)
        faded = not [t for t in panel.findChildren(notify.Toast) if t.isVisible()]
        print(f"[cortexdf]   notify toast faded on its own: {faded}")
        panel.close()
    finally:
        QMessageBox.information = real_info

    # 2. failure: must stay on screen until acknowledged
    from PySide6.QtCore import QObject, Signal

    class _Failing(QObject):
        progress = Signal(int, int, str)
        succeeded = Signal(object)
        failed = Signal(str)

        def start(self):
            self.progress.emit(1, 2, "working")
            self.failed.emit("forced failure (self-test)")

    seen: dict = {}

    def look(tag):
        box = next(iter(visible(QMessageBox)), None)
        seen[tag] = box is not None
        if tag == "late" and box is not None:
            seen["text"] = box.text()
            box.accept()

    QTimer.singleShot(300, lambda: look("early"))
    QTimer.singleShot(2500, lambda: look("late"))
    t0 = _time.time()
    run_job(None, _Failing(), title="Self-test", on_success=lambda _r: None,
            error_title="Self-test failure")
    waited = _time.time() - t0
    print(f"[cortexdf]   notify failure: box visible at 0.3 s={seen.get('early')} "
          f"still visible at 2.5 s={seen.get('late')} returned after {waited:.1f} s "
          f"text={seen.get('text')!r}")
    if not (seen.get("early") and seen.get("late") and waited >= 2.4):
        raise RuntimeError("a failure was not kept on screen until acknowledged")

    # 3. the sound: distinct per outcome, and the View-menu toggle persists
    window = MainWindow(manager)
    action = window._sound_action
    default_on = action.isChecked()
    action.setChecked(False)
    stored_off = theme_prefs.load_sound_on_completion() is False
    notify.success(None, "t", "x")
    silent_when_off = played == [notify.SUCCESS, notify.FAILURE]
    action.setChecked(True)
    window.close()
    print(f"[cortexdf]   sound: played={played} default_on={default_on} "
          f"toggle_persisted={stored_off} silent_when_off={silent_when_off}")
    if not (played[:2] == [notify.SUCCESS, notify.FAILURE] and default_on
            and stored_off and silent_when_off):
        raise RuntimeError("the completion sound / its toggle did not behave")
    notify.set_sound_player(None)


def _selftest() -> int:
    """Headless end-to-end check of the *packaged* build: migrations, a new
    case, an evidence import + hash, and the data-root location. Invoked with
    ``CORTEXDF_SELFTEST=1`` -- used to verify the .exe actually works without
    driving the GUI. Prints PASS/FAIL and returns 0/1.
    """
    import tempfile
    from app.core.models import AcquisitionInput

    # isolated data root -- exercises the bundled code without polluting the
    # user's real %LOCALAPPDATA% case store. (The real frozen data-root location
    # is separately confirmed by CORTEXDF_SMOKE_EXIT.) The packaging script
    # points CORTEXDF_SELFTEST_WORKDIR into its antivirus-excluded build folder:
    # the network checks write reconstructed objects there.
    workdir = os.environ.get("CORTEXDF_SELFTEST_WORKDIR") or None
    if workdir:
        Path(workdir).mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="cortexdf_selftest_", dir=workdir))
    # Encrypted exactly like the real store, but with a throwaway key: this
    # exercises the bundled SQLCipher without filing an entry in Credential
    # Manager for a folder that is deleted a moment later.
    from app.core import db_key as _dbk
    from app.db.connection import sqlcipher_available as _sc_ok

    st_key = _dbk.new_key() if _sc_ok() else None
    db, manager = open_case_store(work / "data", production=False,
                                  encryption_key=st_key)
    try:
        case = manager.create_case("packaging self-test", "", "selftest")
        src = work / "sample.raw"
        src.write_bytes(b"CORTEXDF-selftest" * 4096)
        ev = manager.import_evidence(case.case_id, src, "RAM", AcquisitionInput())
        ok, _bad = manager.verify_custody_chain()
        report = manager.generate_report(case.case_id)

        # Opt-in: Disk Analysis of a REAL image inside the packaged build.
        # CORTEXDF_SELFTEST_DISK_IMAGE=<raw/dd/img or .E01> -> imported into
        # this throwaway store (a split E01 brings its segments) and analysed
        # through the normal verify-gated path; the result is printed. Any
        # exception fails the selftest.
        disk_image = os.environ.get("CORTEXDF_SELFTEST_DISK_IMAGE")
        if disk_image:
            dev = manager.import_evidence(case.case_id, disk_image, "Disk",
                                          AcquisitionInput(acquisition_tool="selftest"))
            ds = manager.run_disk_analysis(dev.evidence_id)
            e = dev.evidence_id
            print(f"[cortexdf]   disk analysis: image={Path(disk_image).name}  "
                  f"segments={1 + len(manager.evidence_segments(e))}  "
                  f"layout={(ds.layout or {}).get('summary')}")
            print("[cortexdf]   disk modules: " + ("  ".join(
                f"{o.module}={o.status}/{o.row_count}" for o in ds.outcomes) or "none"))
            print(f"[cortexdf]   disk rows: mft={manager.disk_mft_count(e)} "
                  f"prefetch={len(manager.disk_prefetch_entries(e))} "
                  f"registry={len(manager.disk_registry_entries(e))} "
                  f"fs={manager.disk_fs_count(e)}")
            for f in ds.findings:
                sev = getattr(f.severity, "value", f.severity)
                if sev != "INFO":
                    print(f"[cortexdf]   disk finding: [{sev}] {f.title}")

        # Opt-in: RAM Analysis of a REAL memory image inside the packaged
        # build. CORTEXDF_SELFTEST_RAM_IMAGE=<raw/dd/mem> -> imported into this
        # throwaway store and analysed through the normal verify-gated path,
        # including windows.info (the strip that was empty for every case
        # analysed before v1.0.4 simply because the plugin did not exist yet).
        ram_evidence = None
        ram_image = os.environ.get("CORTEXDF_SELFTEST_RAM_IMAGE")
        if ram_image:
            rev = manager.import_evidence(
                case.case_id, ram_image, "RAM",
                AcquisitionInput(acquisition_tool="selftest"))
            ram_evidence = rev.evidence_id
            rs = manager.run_ram_analysis(ram_evidence)
            runs = manager.analysis_runs(ram_evidence, "RAM")
            print(f"[cortexdf]   ram analysis: image={Path(ram_image).name}  "
                  + "  ".join(f"{r.plugin_or_module.split('.')[-1]}={r.status}"
                              for r in runs))
            sysinfo = manager.ram_system_info(ram_evidence)
            print(f"[cortexdf]   windows.info: "
                  + (f"{sysinfo.os_summary} · {sysinfo.processor_count} CPUs · "
                     f"{len(sysinfo.raw_variables or {})} variables"
                     if sysinfo else "NO ROW"))

        # Opt-in: Network Analysis of a REAL packet capture inside the packaged
        # build. CORTEXDF_SELFTEST_PCAP=<pcap/pcapng> -> imported into this
        # throwaway store as Network evidence and analysed through the normal
        # verify-gated path, which proves dpkt was actually bundled.
        net_evidence = None
        pcap = os.environ.get("CORTEXDF_SELFTEST_PCAP")
        if pcap:
            nev = manager.import_evidence(
                case.case_id, pcap, "Network",
                AcquisitionInput(acquisition_tool="selftest"))
            net_evidence = nev.evidence_id
            ns = manager.run_network_analysis(net_evidence)
            env = manager.network_environment()
            print(f"[cortexdf]   network analysis: capture={Path(pcap).name}  "
                  f"dpkt={env['dpkt_version']}  packets_decoded={ns.packets_decoded}")
            print("[cortexdf]   network modules: " + "  ".join(
                f"{o.module}={o.status}/{o.row_count}" for o in ns.outcomes))
            c = manager.network_counts(net_evidence)
            print(f"[cortexdf]   network rows: connections={c['connections']} "
                  f"dns={c['dns']} http={c['http']} tls={c['tls']} "
                  f"files={c['files']} reconstructed={c['files_reconstructed']} "
                  f"beacons={len(ns.beacons)} port_scans={len(ns.port_scans)}")
            for f in ns.findings:
                sev = getattr(f.severity, "value", f.severity)
                if sev != "INFO":
                    print(f"[cortexdf]   network finding: [{sev}] {f.title}")

        # Opt-in (1.0.8): more real captures, for the protocol view and the
        # header-sort check. CORTEXDF_SELFTEST_EXTRA_PCAPS=<path>[;<path>...]
        extra_net: list = []
        for extra in filter(None, os.environ.get(
                "CORTEXDF_SELFTEST_EXTRA_PCAPS", "").split(os.pathsep)):
            xev = manager.import_evidence(
                case.case_id, extra, "Network",
                AcquisitionInput(acquisition_tool="selftest"))
            manager.run_network_analysis(xev.evidence_id)
            extra_net.append(xev.evidence_id)
            print(f"[cortexdf]   protocols {Path(extra).name}: " + "  ".join(
                f"{r['app_protocol']}={r['connections']}"
                f"(observed {r['observed']}, port-guess {r['port_inferred']}, "
                f"{r['packets']} pkts, {r['bytes']} B)"
                for r in manager.network_protocol_summary(xev.evidence_id)))

        # Opt-in: drive the v1.0.4 UI headlessly inside the frozen build.
        if os.environ.get("CORTEXDF_SELFTEST_UI") == "1":
            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
            from PySide6.QtWidgets import QApplication

            from app.core.models import CaseStatus
            from app.ui import theme
            from app.ui.case_dashboard import CaseDashboard
            from app.ui.ioc_panel import IocPanel
            from app.ui.timeline_panel import TimelinePanel

            qapp = QApplication.instance() or QApplication([])
            # CORTEXDF_SELFTEST_THEME=dark|light drives the whole UI block in
            # one palette, so the packaging script can prove BOTH themes work
            # inside the frozen .exe rather than only the one it happens to
            # start in. The light palette shipped unreachable for four releases.
            theme_name = os.environ.get("CORTEXDF_SELFTEST_THEME", "dark")
            active = theme.apply_theme(qapp, theme_name)

            manager.build_correlation(case.case_id)
            manager.compute_risk(case.case_id)

            # Paint one real screen in this palette and say what came out, so a
            # half-finished theme cannot pass unnoticed.
            from PySide6.QtCore import Qt as _Qt

            from app.ui.main_window import MainWindow as _MainWindow

            probe = _MainWindow(manager)
            probe.resize(1200, 800)
            probe.setAttribute(_Qt.WidgetAttribute.WA_DontShowOnScreen, True)
            probe.show()
            qapp.processEvents()
            shot = probe.grab()
            print(f"[cortexdf]   theme check: {active.name} applied · "
                  f"window {shot.width()}x{shot.height()} painted · "
                  f"accent={active.accent} bg={active.bg_base} · "
                  f"build indicator={probe.build_indicator_text()!r} · "
                  f"switch_back={probe.set_theme('dark' if active.name != 'dark' else 'light', persist=False)}")
            probe.close()
            probe.deleteLater()
            theme.apply_theme(qapp, theme_name)

            dash = CaseDashboard(manager)
            card = dash.card_for(case.case_id)
            print(f"[cortexdf]   dashboard: {len(dash.visible_case_ids())} card(s), "
                  f"order={dash.visible_case_ids()}, "
                  f"status={card._status_badge.text()!r}, "
                  f"band={card.summary.risk_band or 'not assessed'}, "
                  f"evidence={card.summary.evidence_count}")
            manager.set_case_status(case.case_id, CaseStatus.IN_PROGRESS)
            dash.reload()
            print("[cortexdf]   status change -> card now "
                  f"{dash.card_for(case.case_id)._status_badge.text()!r}")

            iocs = IocPanel(manager, case.case_id)
            breakdown = manager.ioc_demotion_breakdown(case.case_id)
            print(f"[cortexdf]   iocs: {manager.ioc_count(case.case_id):,} extracted, "
                  f"{manager.ioc_group_count(case.case_id, include_common=False):,} "
                  f"rows shown by default, demoted={breakdown}")
            # the demoted rows are hidden by default, so read the reason tags
            # with the toggle on -- that is where they are meant to be visible
            iocs._show_common.setChecked(True)
            table = iocs._table.table
            offset = iocs._table.col_offset
            tags, grouped = {}, 0
            for r in range(table.rowCount()):
                tag = table.item(r, 0).text()
                if tag:
                    tags[tag] = tags.get(tag, 0) + 1
                if "+" in table.item(r, offset).text():
                    grouped += 1
            print(f"[cortexdf]   ioc rows with the toggle on: {table.rowCount()}, "
                  f"{grouped} grouped (DLL name + File path)")
            for tag, n in sorted(tags.items(), key=lambda kv: -kv[1])[:4]:
                print(f"[cortexdf]     reason tag: {tag!r} x{n}")
            if not tags:
                print("[cortexdf]     reason tag: none on this page")

            tl = TimelinePanel(manager, case.case_id)
            print("[cortexdf]   timeline default view="
                  f"{tl._table.filter.choice('view')!r} "
                  f"rows={tl._table._total:,} of {manager.timeline_count(case.case_id):,}")

            if ram_evidence is not None:
                from app.ui.ram_analysis_panel import RamAnalysisPanel
                rp = RamAnalysisPanel(manager, ram_evidence)
                print("[cortexdf]   ram info strip: "
                      f"visible={not rp._info_strip.isHidden()} "
                      f"text={rp._info_strip.text()[:70]!r}")

            if net_evidence is not None:
                from app.ui.network_analysis_panel import NetworkAnalysisPanel
                np_ = NetworkAnalysisPanel(manager, net_evidence)
                print("[cortexdf]   network panel: "
                      f"connections={np_._connections.table.rowCount()} "
                      f"dns={np_._dns.table.rowCount()} "
                      f"http={np_._http.table.rowCount()} "
                      f"tls={np_._tls.table.rowCount()} "
                      f"files={np_._files.table.rowCount()} "
                      f"runs={np_._runs.table.rowCount()}")
                print("[cortexdf]   network iocs: "
                      f"DOMAIN={manager.ioc_count(case.case_id, ioc_type='DOMAIN')} "
                      f"IP_ADDRESS={manager.ioc_count(case.case_id, ioc_type='IP_ADDRESS')}")
                print("[cortexdf]   protocols tab: " + ", ".join(
                    np_._protocols.table.item(r, 0).text()
                    for r in range(np_._protocols.table.rowCount())))

            if extra_net:
                # header sorting inside the frozen build: through the real
                # header -> pager -> CaseManager -> SQL chain, on the capture
                # with the most DNS queries
                from app.ui.network_analysis_panel import NetworkAnalysisPanel
                target = max(extra_net, key=lambda e: manager.net_dns_count(e))
                sp = NetworkAnalysisPanel(manager, target)

                def _col(tbl, c):
                    return [tbl.table.item(r, c).text() for r in range(tbl.table.rowCount())]

                def _click(tbl, c):
                    tbl.table.horizontalHeader().sectionClicked.emit(c)
                    qapp.processEvents()

                q = 3
                _click(sp._dns, q)
                up = _col(sp._dns, q)
                _click(sp._dns, q)
                down = _col(sp._dns, q)
                dns_ok = (len(up) > 1 and up == sorted(up, key=str.casefold)
                          and down == sorted(down, key=str.casefold, reverse=True))
                hdr = sp._dns.table.horizontalHeader()
                indicator = (hdr.sortIndicatorSection(), hdr.sortIndicatorOrder().name)
                clicks = 0
                for tbl in (sp._connections, sp._dns, sp._http, sp._tls, sp._files):
                    for c in range(tbl.table.columnCount()):
                        _click(tbl, c)
                        clicks += 1
                tl2 = TimelinePanel(manager, case.case_id)
                tl2._table.filter.set_choice("view", "net")
                tl2._table.reload()
                _click(tl2._table, 0)
                _click(tl2._table, 0)
                times = _col(tl2._table, 0)
                tl_ok = times == sorted(times, reverse=True)
                print(f"[cortexdf]   header sort: dns query asc+desc="
                      f"{'OK' if dns_ok else 'WRONG'} ({len(up)} rows) "
                      f"indicator={indicator} timeline desc={'OK' if tl_ok else 'WRONG'} "
                      f"headers clicked={clicks}")
                if not (dns_ok and tl_ok):
                    raise RuntimeError("header sorting is wrong inside the frozen build")

        # Opt-in (1.0.9): HTML + PDF report inside the packaged build.
        # CORTEXDF_SELFTEST_PDF=1; CORTEXDF_SELFTEST_PDF_COPY=<path> keeps a
        # copy of the PDF (the self-test store is deleted afterwards).
        if os.environ.get("CORTEXDF_SELFTEST_PDF") == "1":
            import shutil as _sh

            html_row = manager.generate_report(case.case_id, fmt="HTML")
            pdf_row = manager.generate_report(case.case_id, fmt="PDF")
            pdf_path = Path(pdf_row.file_path)
            head = pdf_path.read_bytes()[:8]
            pdf_event = [e for e in manager.custody_events(case.case_id)
                         if e.event_type == "REPORT_GENERATED"][-1]
            print(f"[cortexdf]   report html: v{html_row.report_id} "
                  f"{Path(html_row.file_path).stat().st_size:,} bytes")
            print(f"[cortexdf]   report pdf: v{pdf_row.report_id} format={pdf_row.format} "
                  f"{pdf_path.stat().st_size:,} bytes header={head[:5]!r} "
                  f"custody={pdf_event.result!r}")
            keep = os.environ.get("CORTEXDF_SELFTEST_PDF_COPY")
            if keep:
                _sh.copy2(pdf_path, keep)
                _sh.copy2(pdf_path.with_suffix(".html"), Path(keep).with_suffix(".html"))
            if pdf_row.format != "PDF" or head[:5] != b"%PDF-":
                raise RuntimeError("the PDF report was not produced inside the frozen build")

        # Opt-in (1.0.9): how finished jobs are announced, inside the frozen
        # build. CORTEXDF_SELFTEST_NOTIFY=1 (needs CORTEXDF_SELFTEST_UI=1 and a
        # capture in CORTEXDF_SELFTEST_PCAP).
        if (os.environ.get("CORTEXDF_SELFTEST_NOTIFY") == "1"
                and os.environ.get("CORTEXDF_SELFTEST_UI") == "1" and net_evidence):
            _selftest_notifications(manager, net_evidence, work)

        # the two optional externals must degrade, not crash, when absent
        vol = manager.volatility_environment()
        ai = manager.ai_explanation_environment()

        # Opt-in (1.0.8): a real AI narration through the bundled client, then
        # a second one cancelled mid-way. CORTEXDF_SELFTEST_AI=1
        if os.environ.get("CORTEXDF_SELFTEST_AI") == "1":
            if ai["available"]:
                import threading
                import time as _time

                from app.core.ai_explanation import SCOPE_CASE_SUMMARY
                from app.core.ollama_client import CancelToken, GenerationCancelled

                t0 = _time.perf_counter()
                ins = manager.generate_ai_explanation(case.case_id, SCOPE_CASE_SUMMARY,
                                                      model=ai.get("model"))
                print(f"[cortexdf]   ai generation: model={ins.model_version} "
                      f"chars={len(ins.generated_text)} "
                      f"seconds={_time.perf_counter() - t0:.1f} "
                      f"input_sha256={ins.input_data_hash[:12]}")
                token = CancelToken()
                threading.Timer(2.0, token.cancel).start()
                t1 = _time.perf_counter()
                try:
                    manager.generate_ai_explanation(case.case_id, SCOPE_CASE_SUMMARY,
                                                    model=ai.get("model"), cancel=token)
                    outcome = "finished before the cancel fired"
                except GenerationCancelled:
                    outcome = f"cancelled, returned {_time.perf_counter() - t1 - 2.0:.2f}s after Cancel"
                print(f"[cortexdf]   ai cancel: {outcome}")
            else:
                print(f"[cortexdf]   ai generation: not run -- degraded cleanly "
                      f"({ai['reason'][:80]!r})")

        print(f"[cortexdf] SELFTEST PASS  ·  frozen={getattr(sys, 'frozen', False)}  "
              f"·  real_data_root={DATA_ROOT}  ·  case={case.case_id}  "
              f"·  evidence#{ev.evidence_id} sha={ev.sha256[:12]}…  "
              f"·  custody_ok={ok}  ·  report={Path(report.file_path).name}")
        from app.core import db_key

        from app.db.encryption import file_state as _fs

        st_state = _fs(work / "data" / "cortexdf.db")
        print(f"[cortexdf]   selftest store: {st_state}  "
              f"(sqlcipher key {'used' if st_key else 'NOT available'})")
        # keystore round trip in a throwaway entry, removed again
        kr = _dbk._keyring()
        if _dbk.keystore_available() and kr is not None:
            import uuid as _uuid
            acct = f"selftest-{_uuid.uuid4().hex[:8]}"
            probe = _dbk.new_key()
            kr.set_password("CortexDF-selftest", acct, probe)
            ok_rt = kr.get_password("CortexDF-selftest", acct) == probe
            kr.delete_password("CortexDF-selftest", acct)
            print(f"[cortexdf]   credential store round-trip: {'OK' if ok_rt else 'FAILED'}")
        else:
            print("[cortexdf]   credential store round-trip: NOT AVAILABLE")
        ks = db_key.status(DATA_ROOT)
        print(f"[cortexdf]   db encryption: sqlcipher={ks['sqlcipher_version'] or 'ABSENT'}  "
              f"keystore={ks['keyring_backend'] or 'ABSENT'}  "
              f"key_present={ks['key_present']}")
        print(f"[cortexdf]   volatility: bundled=False  vol_binary={vol['vol_binary']!r}  "
              f"ready={vol['ready']}")
        print(f"[cortexdf]   ollama: bundled=False  available={ai['available']}  "
              f"({ai['reason'][:60]!r})")
        return 0
    except Exception as exc:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print(f"[cortexdf] SELFTEST FAIL: {exc}")
        return 1
    finally:
        # the UI opt-in above builds real panels, which start real workers
        _shutdown(db)
        import shutil
        shutil.rmtree(work, ignore_errors=True)


def _shutdown(db) -> None:
    """The ordered way out of the GUI, used by every exit path.

    1. **Join every background worker.** A ``QThread`` destroyed while its
       thread still runs is fatal to Qt -- it aborts the process, which on
       Windows is a fast-fail (``0xC0000409``) with no traceback and nothing in
       the Event Viewer. Opening a real case starts three attack-chain builds
       that take seconds on a large timeline, so closing the window promptly
       used to crash CortexDF on the way out, every time.
    2. **Then close the store.** A worker that outlives ``db.close()`` simply
       re-opens the database on its next query (``Database.connect`` is lazy),
       so closing first does not actually leave the store closed.

    Only then does Qt / Python teardown begin, with no thread left running.
    """
    try:
        from app.ui import thread_registry

        # an AI narration only waits on the local model: stop it rather than
        # hold the exit for up to a minute while Ollama finishes
        thread_registry.cancel_all()
        still = thread_registry.join_all()
        if still:       # pragma: no cover - only reachable with a timeout
            print(f"[cortexdf] background work still running at exit: {still}")
    except Exception as exc:    # pragma: no cover - never block the exit
        print(f"[cortexdf] could not join background work: {exc}")
    db.close()


def main() -> int:
    if os.environ.get("CORTEXDF_SELFTEST") == "1":
        return _selftest()

    # Imported here so `bootstrap()` stays importable in headless contexts.
    from PySide6.QtWidgets import QApplication, QMessageBox

    from app.ui.main_window import MainWindow
    from app.ui.theme import apply_theme

    app = QApplication(sys.argv)
    app.setApplicationName("CortexDF")
    app.setApplicationDisplayName("CortexDF")
    app.setOrganizationName("CortexDF")
    app.setWindowIcon(_app_icon())          # app-wide: window title bar + taskbar

    # The investigator's Dark/Light choice, remembered in QSettings (a per-user
    # application preference -- never case data, never the case database). It is
    # applied before the window exists so the first frame is already correct:
    # painting dark and then flipping to light would be visible on every launch.
    from app.ui import theme_prefs

    apply_theme(app, theme_prefs.load_theme())

    # Open the store only once a QApplication exists, so a store that cannot be
    # opened (encrypted, key unavailable) produces a readable dialog instead of
    # a traceback nobody sees in a windowed exe. Nothing is written on failure.
    try:
        db, manager = bootstrap()
    except Exception as exc:
        message = _startup_failure_message(exc, DB_PATH)
        print(f"[cortexdf] STARTUP BLOCKED: {message}")
        if os.environ.get("CORTEXDF_SMOKE_EXIT") != "1":
            # This dialog is the whole user interface in this branch -- there is
            # no main window behind it -- and it blocks until dismissed. If it
            # ends up behind another window the application is indistinguishable
            # from one that has hung, which is exactly how this failure was
            # first reported. Keep it on top and focused.
            from PySide6.QtCore import Qt

            box = QMessageBox(
                QMessageBox.Icon.Critical,
                "CortexDF cannot open its case database", message)
            box.setWindowIcon(_app_icon())
            box.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
            box.show()
            box.raise_()
            box.activateWindow()
            box.exec()
        return 2

    window = MainWindow(manager)
    window.setWindowIcon(_app_icon())       # belt & braces for the top-level window
    window.show()

    # Smoke mode: launch, paint one frame, exit 0. Used to verify a packaged
    # build starts (and to measure startup time) without a human closing it.
    if os.environ.get("CORTEXDF_SMOKE_EXIT") == "1":
        app.processEvents()
        from app.db.encryption import file_state as _fs

        st = getattr(manager, "store_status", None)
        print(f"[cortexdf] store · file={_fs(DB_PATH)} · encrypted={db.is_encrypted} · "
              f"plaintext-warning-banner="
              f"{'SHOWN' if window.storage_warning_visible() else 'hidden'} · "
              f"{st.note if st else ''}")
        # What the store actually holds, so "this build opens on an empty case
        # store" is a checkable claim rather than a promise. The demo package is
        # verified with exactly this line.
        from app.paths import IS_PORTABLE

        cases = manager.list_cases(include_archived=True)
        evidence = sum(len(manager.list_evidence(c.case_id, include_archived=True))
                       for c in cases)
        from app.db.migrations import applied_versions

        print(f"[cortexdf] store contents · cases={len(cases)} · "
              f"evidence={evidence} · migrations={len(applied_versions(db))} · "
              f"theme={theme_prefs.load_theme()} · portable={IS_PORTABLE}")
        _shutdown(db)
        icon = app.windowIcon()
        sizes = sorted((s.width(), s.height()) for s in icon.availableSizes())
        print(f"[cortexdf] smoke OK · frozen={getattr(sys, 'frozen', False)} · "
              f"data root: {DATA_ROOT} · window-icon layers: {sizes or 'NONE'}")
        return 0

    try:
        return app.exec()
    finally:
        _shutdown(db)


if __name__ == "__main__":
    raise SystemExit(main())
