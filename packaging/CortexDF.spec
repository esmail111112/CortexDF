# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for CortexDF.

Build a single-file .exe (default):
    pyinstaller packaging/CortexDF.spec --noconfirm

Build a one-dir bundle instead:
    CORTEXDF_ONEFILE=0 pyinstaller packaging/CortexDF.spec --noconfirm

What is deliberately NOT bundled
--------------------------------
* volatility3  -- RAM analysis shells out to the external `vol` CLI
  (app/core/volatility_runner.py); the package is never imported by the app.
  End users install Volatility 3 separately. See DISTRIBUTION.md.
* weasyprint   -- no longer used: PDF reports are laid out by Qt itself
  (app/core/report_pdf.py). Excluded so a stray install never gets bundled.
* QtWebEngine  -- never: printToPdf would start a Chromium subprocess.
* Ollama       -- external tool for the optional AI Explanation tab; the UI
  degrades cleanly when it is not running.
"""

import os
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent          # packaging/ -> project root
ONEFILE = os.environ.get("CORTEXDF_ONEFILE", "1").lower() in ("1", "true", "yes")
CONSOLE = os.environ.get("CORTEXDF_CONSOLE", "0").lower() in ("1", "true", "yes")

datas = [
    # read-only resources the app loads via app.paths.resource_path()
    (str(ROOT / "app" / "db" / "migrations"), "app/db/migrations"),
    (str(ROOT / "app" / "report_templates"), "app/report_templates"),
    (str(ROOT / "cortexdf.ico"), "."),
]

excludes = [
    "volatility3",            # not imported -- app shells out to `vol`
    "weasyprint",             # not used (PDF is laid out by Qt)
    "pytest", "_pytest", "pluggy", "psutil",   # test-only deps
    # numpy is only reached through dead/optional branches in dissect.cstruct /
    # regipy -- verified no runtime path in CortexDF imports it. ~27 MB saved.
    "numpy",
    "tkinter", "PyQt5", "PyQt6",
    # Qt modules CortexDF never touches (QtCore/QtGui/QtWidgets only)
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebEngineQuick", "PySide6.QtWebChannel",
    "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtQuick3D",
    "PySide6.QtQuickWidgets", "PySide6.QtQuickControls2",
    "PySide6.QtMultimedia", "PySide6.QtMultimediaWidgets",
    "PySide6.Qt3DCore", "PySide6.Qt3DRender", "PySide6.QtCharts",
    "PySide6.QtDataVisualization", "PySide6.QtGraphs",
    "PySide6.QtPdf", "PySide6.QtPdfWidgets", "PySide6.QtSql",
    "PySide6.QtBluetooth", "PySide6.QtNfc", "PySide6.QtPositioning",
    "PySide6.QtSensors", "PySide6.QtSerialPort", "PySide6.QtDesigner",
]

a = Analysis(
    [str(ROOT / "app" / "main.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    # At-rest DB encryption. Both are reached through lazy, inside-a-function
    # imports (app/db/connection.py::_sqlcipher, app/core/db_key.py::_keyring),
    # and `keyring` picks its backend by scanning `keyring.backends` at runtime
    # -- neither survives modulegraph's static analysis on its own, so name them.
    # Without these the packaged app still runs, on a PLAINTEXT database.
    hiddenimports=[
        "sqlcipher3",
        "sqlcipher3.dbapi2",
        "keyring",
        "keyring.backends",
        "keyring.backends.Windows",
        "keyring.backends.fail",
        "keyring.backends.chainer",
        # Disk analysis (1.0.3): E01 reader, ext2/3/4, partition schemes. All
        # imported lazily inside functions (app/core/disk_image.py,
        # disk_artifacts.py); modulegraph does follow those, but they are named
        # explicitly so a refactor can never silently drop E01/ext support from
        # the .exe -- the frozen verification checks each is really packed.
        "dissect.evidence.ewf",
        "dissect.evidence.ewf.ewf",
        "dissect.extfs",
        "dissect.extfs.extfs",
        "dissect.volume.disk.disk",
        "dissect.volume.disk.schemes.gpt",
        "dissect.volume.disk.schemes.mbr",
        # Network analysis (packet captures): dpkt is imported lazily inside
        # app/core/net_decode.py / net_dns.py -- named explicitly for the same
        # reason as the disk readers above.
        "dpkt",
        "dpkt.dns",
        "dpkt.ip",
        "dpkt.ip6",
        "dpkt.tcp",
        "dpkt.udp",
        "dpkt.icmp",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

_exe_common = dict(
    name="CortexDF",
    icon=str(ROOT / "cortexdf.ico"),
    version=str(ROOT / "packaging" / "version_info.txt"),
    console=CONSOLE,
    disable_windowed_traceback=False,
    upx=False,
    bootloader_ignore_signals=False,
    strip=False,
)

if ONEFILE:
    exe = EXE(
        pyz, a.scripts, a.binaries, a.datas, [],
        exclude_binaries=False,
        runtime_tmpdir=None,
        **_exe_common,
    )
else:
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, **_exe_common)
    coll = COLLECT(
        exe, a.binaries, a.datas,
        strip=False, upx=False, name="CortexDF",
    )
