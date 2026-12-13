"""Build and verify the clean, presentation-ready copy of CortexDF.

    python packaging/make_demo_build.py [--skip-pyinstaller] [--onefile] [--out DIR]

What this produces
------------------
``dist/CortexDF-Demo-Ready/`` -- the verified app folder:

    CortexDF.exe
    _internal/                <- Python + Qt + every library (one-dir build)
    cortexdf-portable.txt     <- the marker that makes the store local
    data/                     <- empty, created on first launch
    README-DEMO.txt
    DISTRIBUTION.md

and, from it, the deliverable ``dist/CortexDF-Demo-Ready-v<version>.zip``:

    CortexDF-Demo-Ready-v<version>/
        README.txt
        Run the App/          <- the app folder above (without README-DEMO.txt)
        Source Code/          <- `git archive HEAD` of this repository

One-dir, not one-file (1.0.8)
-----------------------------
A one-file ``.exe`` unpacks ~100 native libraries into ``%TEMP%\\_MEI*`` on
every launch and runs them from there. On the development machine Kaspersky
flagged that behaviour twice (2026-09-22 and 2026-09-24) and its rollback
quarantined exactly those unpacked files (``_uuid.pyd``, ``Qt6Pdf.dll``),
taking the Windows session down with it. A one-dir build loads every library
from its own folder -- nothing is written to ``%TEMP%``, and a folder the
antivirus trusts covers all of the app's code. ``--onefile`` still builds the
old form.

Antivirus safety of this script
-------------------------------
Every frozen run happens inside ``dist/`` (``dist/_verify`` for the throwaway
copies) -- on the development machine that is a Kaspersky-excluded folder;
nothing is copied to ``%TEMP%`` any more (the 2026-09-22 detections were on
such copies). After each stage the Kaspersky event log is read, and any new
detection fails the build.

The marker file is the whole point. Without it a frozen CortexDF stores cases in
``%LOCALAPPDATA%\\CortexDF\\data``, which on the development machine already
holds real cases and many gigabytes of evidence -- exactly what must not appear
on a projector. With it, the build keeps its case store in its own folder, so
the demo copy is *structurally* separate from the development copy rather than
separate by convention. Copy the folder to a USB stick and it takes its (empty)
store with it.

What this verifies, and refuses to package without
--------------------------------------------------
1. the frozen build starts and its store reports **zero cases, zero evidence**,
   with every migration applied;
2. the full path works end to end on a *fresh* store -- create a case, import
   evidence, hash and verify it, run an analysis, generate a report -- run
   against a throwaway copy so the shipped store stays empty;
3. both themes apply inside the frozen build;
4. a real packet capture (a public Wireshark sample from the tests) is imported
   as Network evidence and analysed, with the same counts as the source tree;
5. the store is still empty afterwards.

Every check prints PASS/FAIL; any failure exits non-zero and no zip is written.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.paths import PORTABLE_MARKER  # noqa: E402
from app.version import __version__, migration_count  # noqa: E402

DEFAULT_NAME = "CortexDF-Demo-Ready"
# scratch copies of the frozen app are made here -- inside dist/, never %TEMP%
VERIFY_DIR = ROOT / "dist" / "_verify"
ONEDIR_NAME = "CortexDF"          # COLLECT name in CortexDF.spec

MARKER_TEXT = f"""\
CortexDF portable mode
======================

While this file sits next to CortexDF.exe, the application keeps its case
database and all imported evidence in the "data" folder beside the .exe,
instead of in %LOCALAPPDATA%\\CortexDF\\data.

That is what makes this copy self-contained: it has its own empty case store
and cannot see, change or be confused with any cases on the machine it is run
from. Copy this whole folder to a USB stick and it takes its cases with it.

Delete this file and the application goes back to the normal per-user location.

CortexDF v{__version__}
"""

README_TEXT = f"""\
CortexDF v{__version__} — presentation copy
==========================================

This is the CLEAN copy, prepared for a live demonstration. It starts with an
empty case store: no cases, no evidence, no analysis results.

It is deliberately NOT the development copy. Because of the
"{PORTABLE_MARKER}" file in this folder, everything it records stays in the
"data" folder right here -- it will not read or change any CortexDF case data
already on this computer.

To run it
---------
Double-click CortexDF.exe. Keep it together with the "_internal" folder next to
it -- that folder is the rest of the program. The first launch creates and
migrates an empty database in "data".

If your antivirus stops it (the .exe is not code-signed), add this folder as a
trusted / excluded application in the antivirus and start it again. See
"Antivirus" in DISTRIBUTION.md.

A five-minute tour
------------------
1. "New Case"                      -> fill in a title and your name.
2. "Import Evidence"               -> pick a memory image, disk image or a
                                      folder of logs. It is copied, hashed
                                      (SHA-256) and verified before anything
                                      reads it.
3. Run the analysis for that kind of evidence.
4. Timeline / IOCs / Risk & MITRE   -> the correlated view across everything.
5. Report                          -> the case report, as HTML or PDF.

View -> Theme switches between Dark and Light at any time; the choice is
remembered for next launch.

The bottom-right of the window always shows which build is running
(v{__version__}, {migration_count()} migrations) -- worth a glance if anything
ever looks older than you expect.

Two optional extras are NOT bundled, by design:
  * RAM analysis needs Volatility 3 installed separately;
  * the AI Case Explanation needs Ollama running locally.
Both degrade cleanly: the rest of the application works without them.

See DISTRIBUTION.md for the full end-user notes.
"""


def say(message: str) -> None:
    """Print without dying on a console that cannot encode a character."""
    try:
        print(message, flush=True)
    except UnicodeEncodeError:          # pragma: no cover - console dependent
        encoding = sys.stdout.encoding or "ascii"
        print(message.encode(encoding, "replace").decode(encoding), flush=True)


def run_frozen(exe: Path, env_extra: dict, timeout: int = 900) -> subprocess.CompletedProcess:
    exe = Path(exe).resolve()
    if ROOT / "dist" not in exe.parents:
        raise SystemExit(f"FAIL: refusing to run {exe} -- frozen builds run only "
                         f"inside {ROOT / 'dist'} (the antivirus-excluded folder)")
    env = dict(os.environ)
    env.setdefault("CORTEXDF_SELFTEST_WORKDIR", str(VERIFY_DIR))
    env.setdefault("CORTEXDF_NO_SOUND", "1")          # verification is silent
    env.update(env_extra)
    return subprocess.run([str(exe)], capture_output=True, text=True,
                          timeout=timeout, env=env,
                          encoding="utf-8", errors="replace")


def _built(onefile: bool) -> Path:
    """dist/CortexDF.exe (one-file) or the dist/CortexDF/ folder (one-dir)."""
    return ROOT / "dist" / ("CortexDF.exe" if onefile else ONEDIR_NAME)


def _size(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def build_exe(onefile: bool) -> Path:
    kind = "one-file .exe" if onefile else "one-dir app folder"
    say(f"\n=== 1. building the {kind} ====================================")
    spec = ROOT / "packaging" / "CortexDF.spec"
    started = time.perf_counter()
    env = dict(os.environ, CORTEXDF_ONEFILE="1" if onefile else "0")
    result = subprocess.run(
        [sys.executable, "-m", "PyInstaller", str(spec), "--noconfirm",
         "--distpath", str(ROOT / "dist"), "--workpath", str(ROOT / "build")],
        cwd=str(ROOT), capture_output=True, text=True, env=env,
        encoding="utf-8", errors="replace")
    if result.returncode != 0:
        say(result.stdout[-4000:])
        say(result.stderr[-4000:])
        raise SystemExit("FAIL: PyInstaller build failed")
    built = _built(onefile)
    exe = built if onefile else built / "CortexDF.exe"
    if not exe.is_file():
        raise SystemExit(f"FAIL: expected {exe} to exist after the build")
    say(f"PASS  built {built.name}  {_size(built):,} bytes  "
        f"in {time.perf_counter() - started:.0f}s")
    return built


def assemble(built: Path, out_dir: Path) -> Path:
    say("\n=== 2. assembling the package ==================================")
    if out_dir.exists():
        shutil.rmtree(out_dir)
    if built.is_dir():                      # one-dir: CortexDF.exe + _internal/
        shutil.copytree(built, out_dir)
    else:
        out_dir.mkdir(parents=True)
        shutil.copy2(built, out_dir / "CortexDF.exe")
    (out_dir / PORTABLE_MARKER).write_text(MARKER_TEXT, encoding="utf-8")
    (out_dir / "README-DEMO.txt").write_text(README_TEXT, encoding="utf-8")
    shutil.copy2(ROOT / "DISTRIBUTION.md", out_dir / "DISTRIBUTION.md")
    (out_dir / "data").mkdir()
    say(f"PASS  {out_dir}")
    for item in sorted(out_dir.iterdir()):
        size = (f"{item.stat().st_size:,} bytes" if item.is_file()
                else f"(folder, {_size(item):,} bytes)")
        say(f"        {item.name:<26} {size}")
    return out_dir


def _scratch(prefix: str):
    VERIFY_DIR.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=VERIFY_DIR)


# -- antivirus watch -------------------------------------------------------
_KES_QUERY = r"""
$since = [datetime]::Parse('{since}')
try {{ Get-WinEvent -FilterHashtable @{{LogName='Kaspersky Endpoint Security';
        StartTime=$since}} -ErrorAction Stop | ForEach-Object {{
    $d = ([xml]$_.ToXml()).Event.EventData.Data -join ' '
    "$($_.TimeCreated.ToString('HH:mm:ss')) id=$($_.Id) $d" }} }}
catch {{ if ($_.Exception.Message -match 'No events') {{ 'NONE' }}
         elseif ($_.Exception.Message -match 'no event log') {{ 'NOLOG' }}
         else {{ 'ERROR ' + $_.Exception.Message }} }}
"""


def antivirus_events_since(since: str) -> list:
    """New Kaspersky detections since ``since`` (ISO local time). ``[]`` when
    there are none or no Kaspersky log exists on this machine."""
    if os.name != "nt":
        return []
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _KES_QUERY.format(since=since)],
        capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if not lines or lines[0] in ("NONE", "NOLOG"):
        return []
    return lines


def check_antivirus(since: str, stage: str) -> None:
    hits = antivirus_events_since(since)
    if hits:
        for h in hits:
            say("        " + h[:300])
        raise SystemExit(f"FAIL: the antivirus logged {len(hits)} detection(s) during "
                         f"'{stage}' -- stop, do not ship this build")
    say(f"PASS  antivirus: no detections during {stage}")


def _parse_store_line(stdout: str) -> dict:
    """Pull ``key=value`` pairs out of the build's store-contents line.

    Matched by regex rather than by splitting on the "·" separator: a windowed
    .exe writes its stdout in the console codepage, so any non-ASCII separator
    arrives as a replacement character.
    """
    import re

    for line in stdout.splitlines():
        if "store contents" in line:
            return dict(re.findall(r"([A-Za-z_]+)=(\S+)", line))
    return {}


def verify_empty(out_dir: Path, *, label: str) -> dict:
    exe = out_dir / "CortexDF.exe"
    result = run_frozen(exe, {"CORTEXDF_SMOKE_EXIT": "1"})
    if result.returncode != 0:
        say(result.stdout)
        say(result.stderr)
        raise SystemExit(f"FAIL: the packaged build exited {result.returncode}")
    fields = _parse_store_line(result.stdout)
    if not fields:
        say(result.stdout)
        raise SystemExit("FAIL: the build printed no store-contents line")

    say(f"        {label}: {fields}")
    problems = []
    if fields.get("cases") != "0":
        problems.append(f"cases={fields.get('cases')} (expected 0)")
    if fields.get("evidence") != "0":
        problems.append(f"evidence={fields.get('evidence')} (expected 0)")
    if fields.get("migrations") != str(migration_count()):
        problems.append(f"migrations={fields.get('migrations')} "
                        f"(expected {migration_count()})")
    if fields.get("portable") != "True":
        problems.append("portable=False -- the marker file is not taking effect, "
                        "so this build would use the machine's own case store")
    if problems:
        raise SystemExit("FAIL: " + "; ".join(problems))

    db = out_dir / "data" / "cortexdf.db"
    if not db.is_file():
        raise SystemExit("FAIL: the launch created no database in the package")
    say(f"PASS  zero cases, zero evidence, {fields['migrations']} migrations, "
        f"portable store at {db.parent}")
    return fields


def verify_end_to_end(out_dir: Path) -> None:
    """Drive create -> import -> hash/verify -> analyse -> report in the .exe.

    Against a COPY of the package, so the store that actually ships stays empty.
    """
    say("\n=== 4. full path on a fresh store (create/import/analyse) ======")
    with _scratch("cortexdf_demo_e2e_") as work:
        scratch = Path(work) / "package"
        shutil.copytree(out_dir, scratch)
        result = run_frozen(scratch / "CortexDF.exe", {"CORTEXDF_SELFTEST": "1"})
        if "SELFTEST PASS" not in result.stdout:
            say(result.stdout[-4000:])
            say(result.stderr[-2000:])
            raise SystemExit("FAIL: the packaged build failed its own self-test")
        for line in result.stdout.splitlines():
            if line.startswith("[cortexdf]"):
                say("        " + line[len("[cortexdf] "):])
    say("PASS  case created, evidence imported + hashed + custody-verified, "
        "analysis run, report generated")


def verify_both_themes(out_dir: Path) -> None:
    say("\n=== 5. both themes inside the frozen build =====================")
    with _scratch("cortexdf_demo_theme_") as work:
        scratch = Path(work) / "package"
        shutil.copytree(out_dir, scratch)
        for name in ("dark", "light"):
            result = run_frozen(scratch / "CortexDF.exe", {
                "CORTEXDF_SELFTEST": "1",
                "CORTEXDF_SELFTEST_UI": "1",
                "CORTEXDF_SELFTEST_THEME": name,
            })
            if "SELFTEST PASS" not in result.stdout:
                say(result.stdout[-3000:])
                raise SystemExit(f"FAIL: the {name} theme failed inside the .exe")
            line = next((l for l in result.stdout.splitlines()
                         if "theme check" in l), "")
            say(f"PASS  {name:<5} {line.split('theme check:')[-1].strip()}")


# A real, public Wireshark sample capture committed with the tests, and the
# counts the source tree produces for it -- the frozen build must agree.
NETWORK_SAMPLE = ROOT / "tests" / "fixtures" / "network" / "http.cap"
NETWORK_EXPECTED = ("connections=3 dns=1 http=2 tls=0 files=2 reconstructed=2 "
                    "beacons=0 port_scans=0")


def verify_network(out_dir: Path) -> None:
    say("\n=== 5b. network analysis of a real capture inside the .exe ======")
    if not NETWORK_SAMPLE.is_file():
        raise SystemExit(f"FAIL: {NETWORK_SAMPLE} is missing")
    with _scratch("cortexdf_demo_net_") as work:
        scratch = Path(work) / "package"
        shutil.copytree(out_dir, scratch)
        result = run_frozen(scratch / "CortexDF.exe", {
            "CORTEXDF_SELFTEST": "1",
            "CORTEXDF_SELFTEST_UI": "1",
            "CORTEXDF_SELFTEST_PCAP": str(NETWORK_SAMPLE),
        })
        rows = next((l for l in result.stdout.splitlines()
                     if "network rows:" in l), "")
        if "SELFTEST PASS" not in result.stdout or NETWORK_EXPECTED not in rows:
            say(result.stdout[-4000:])
            say(result.stderr[-2000:])
            raise SystemExit("FAIL: network analysis inside the .exe did not "
                             f"reproduce the source-tree counts ({NETWORK_EXPECTED})")
        for line in result.stdout.splitlines():
            if line.startswith("[cortexdf]   network"):
                say("        " + line[len("[cortexdf] "):])
    say(f"PASS  {NETWORK_SAMPLE.name}: {NETWORK_EXPECTED}")


# 1.0.8: real captures for the protocol view (TLS) and the header-sort check
# (the most DNS queries), and the counts the source tree gives for them
PROTOCOL_SAMPLES = [ROOT / "tests" / "fixtures" / "network" / n
                    for n in ("pcapng-example.pcapng", "dns.cap")]
PROTOCOL_EXPECTED = ("HTTPS=2(observed 2, port-guess 0, 453 pkts, 335532 B)",
                     "DNS=9(observed 9, port-guess 0, 38 pkts, 3174 B)")


def verify_protocols_and_sorting(out_dir: Path) -> None:
    say("\n=== 5c. protocol view + header sorting inside the .exe =========")
    with _scratch("cortexdf_demo_proto_") as work:
        scratch = Path(work) / "package"
        shutil.copytree(out_dir, scratch)
        result = run_frozen(scratch / "CortexDF.exe", {
            "CORTEXDF_SELFTEST": "1",
            "CORTEXDF_SELFTEST_UI": "1",
            "CORTEXDF_SELFTEST_EXTRA_PCAPS": os.pathsep.join(map(str, PROTOCOL_SAMPLES)),
        })
        out = result.stdout
        missing = [e for e in PROTOCOL_EXPECTED if e not in out]
        if "SELFTEST PASS" not in out or missing or "header sort:" not in out:
            say(out[-4000:])
            say(result.stderr[-2000:])
            raise SystemExit(f"FAIL: protocol view / sorting inside the .exe ({missing})")
        for line in out.splitlines():
            if "protocols " in line or "header sort:" in line:
                say("        " + line[len("[cortexdf] "):].strip())
    say("PASS  protocol summary matches the source tree; header clicks sort on the server")


KEPT_PDF = VERIFY_DIR / "frozen-selftest-report.pdf"


def verify_notifications_and_pdf(out_dir: Path) -> None:
    say("\n=== 5e. completion notices, sound toggle, HTML + PDF report ===")
    with _scratch("cortexdf_demo_notify_") as work:
        scratch = Path(work) / "package"
        shutil.copytree(out_dir, scratch)
        KEPT_PDF.unlink(missing_ok=True)
        result = run_frozen(scratch / "CortexDF.exe", {
            "CORTEXDF_SELFTEST": "1", "CORTEXDF_SELFTEST_UI": "1",
            "CORTEXDF_SELFTEST_NOTIFY": "1", "CORTEXDF_SELFTEST_PDF": "1",
            "CORTEXDF_SELFTEST_PDF_COPY": str(KEPT_PDF),
            "CORTEXDF_SELFTEST_PCAP": str(NETWORK_SAMPLE),
        })
        out = result.stdout
        need = ("notify success:", "notify failure:", "sound:", "report pdf:")
        if ("SELFTEST PASS" not in out or not all(n in out for n in need)
                or not KEPT_PDF.is_file()):
            say(out[-4000:])
            say(result.stderr[-2000:])
            raise SystemExit("FAIL: notices / sound toggle / PDF report inside the .exe")
        for line in out.splitlines():
            if any(n in line for n in need + ("report html:", "toast faded")):
                say("        " + line[len("[cortexdf] "):].strip())
    say(f"PASS  auto-closing success, failure kept until acknowledged, sound toggle, "
        f"PDF kept at {KEPT_PDF}")


def verify_ai(out_dir: Path) -> None:
    say("\n=== 5d. AI explanation end to end inside the .exe ==============")
    with _scratch("cortexdf_demo_ai_") as work:
        scratch = Path(work) / "package"
        shutil.copytree(out_dir, scratch)
        result = run_frozen(scratch / "CortexDF.exe", {
            "CORTEXDF_SELFTEST": "1", "CORTEXDF_SELFTEST_AI": "1"})
        lines = [l for l in result.stdout.splitlines() if "  ai " in l or "ollama:" in l]
        if "SELFTEST PASS" not in result.stdout:
            say(result.stdout[-4000:])
            raise SystemExit("FAIL: the AI explanation path failed inside the .exe")
        for line in lines:
            say("        " + line[len("[cortexdf] "):].strip())
    say("PASS  AI explanation: generated (or degraded cleanly when Ollama is absent)")


TOP_README = f"""\
CortexDF v{__version__}
{'=' * (10 + len(__version__))}

CortexDF is a single-user desktop tool for digital-forensics case work. It
imports evidence (memory images, disk images, Windows logs, network packet
captures), hashes and verifies it, runs the matching analyzers, and
correlates the results into one timeline, an IOC list, a MITRE ATT&CK / risk
view and a written report. It runs locally on your own machine; nothing is
uploaded anywhere.

This is the Demo-Ready build -- it starts with zero cases and zero evidence, and
it is fully self-contained. Portable mode is switched on (the
"cortexdf-portable.txt" file next to the .exe), so everything it records stays
in a "data" folder beside the .exe. It will not read or change a normal CortexDF
installation if you already have one on this computer.

BEFORE YOU RUN IT -- antivirus
    CortexDF.exe is NOT code-signed. Behaviour-based antivirus (Kaspersky was
    tested) can flag an unsigned forensic tool that reads and rebuilds suspicious
    files, stop it, and -- while undoing what it did -- disrupt the whole Windows
    session. So, on a machine with such an antivirus:

      1. Extract this zip to the folder you will run it from (not a temporary
         or "Downloads" preview location).
      2. In the antivirus, add that folder -- the "Run the App" folder -- as a
         trusted application / scan exclusion. (Kaspersky: Settings > Threats
         and Exclusions > Manage exclusions, and Specify trusted applications.)
      3. Only then start "Run the App\\CortexDF.exe".

    If the app is closed by the antivirus anyway: do not restart it again and
    again. Check the antivirus report / quarantine, restore anything it
    quarantined from this folder, add the exclusion, and restart Windows before
    the next attempt. Full notes: "Run the App\\DISTRIBUTION.md" > Antivirus.

Just want to run it?
    Open "Run the App\\CortexDF.exe" (after the antivirus step above). Keep the
    "_internal" folder next to it: it is the rest of the program. The first
    launch creates an empty database; that takes a few seconds.

    See "Run the App\\DISTRIBUTION.md" for what is needed for full
    functionality: Volatility 3 for RAM analysis, and Ollama for the optional
    AI case-explanation feature. Both are separate, optional installs -- without
    them everything else still works, and the app says so rather than failing.

Want to see or build the code?
    Everything is in "Source Code\\". See its README.md for developer setup
    (Python 3.11+, pip install -r requirements.txt, python app/main.py) and for
    how to run the test suite.

Graduation project prototype. Single-user local tool. Version {__version__}.
"""


def zip_it(out_dir: Path) -> Path:
    """The deliverable: README.txt + "Run the App" + "Source Code" (the
    committed HEAD, via ``git archive``), zipped."""
    say("\n=== 6. the deliverable package =================================")
    name = f"{DEFAULT_NAME}-v{__version__}"
    stage = ROOT / "dist" / name
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    (stage / "README.txt").write_text(TOP_README, encoding="utf-8")
    run_dir = stage / "Run the App"
    shutil.copytree(out_dir, run_dir, ignore=shutil.ignore_patterns("README-DEMO.txt"))
    # The verification launches created (and encrypted) a store in data/ with a
    # key filed in THIS machine's credential store -- useless anywhere else.
    # Ship the folder empty: the first launch on the target creates its own.
    shutil.rmtree(run_dir / "data")
    (run_dir / "data").mkdir()
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                           cwd=str(ROOT), capture_output=True, text=True).stdout.strip()
    if dirty:
        say(dirty)
        raise SystemExit("FAIL: commit first -- 'Source Code' is taken from HEAD")
    src_zip = VERIFY_DIR / "source.zip"
    VERIFY_DIR.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "archive", "--format=zip", "-o", str(src_zip), "HEAD"],
                   cwd=str(ROOT), check=True)
    with zipfile.ZipFile(src_zip) as zf:
        zf.extractall(stage / "Source Code")
    src_zip.unlink()
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=str(ROOT),
                          capture_output=True, text=True).stdout.strip()

    archive = ROOT / "dist" / f"{name}.zip"
    if archive.exists():
        archive.unlink()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(stage.rglob("*")):
            zf.write(path, Path(name) / path.relative_to(stage))
    files = sum(1 for p in stage.rglob("*") if p.is_file())
    say(f"PASS  {archive}  {archive.stat().st_size:,} bytes  ({files} files, "
        f"source = commit {head})")
    return archive


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-pyinstaller", action="store_true",
                        help="reuse the last build in dist/ instead of rebuilding")
    parser.add_argument("--onefile", action="store_true",
                        help="build the single-file .exe (unpacks to %%TEMP%% at launch)")
    parser.add_argument("--out", default=str(ROOT / "dist" / DEFAULT_NAME))
    args = parser.parse_args()

    say(f"CortexDF demo build · v{__version__} · "
        f"{migration_count()} migrations · "
        f"{'one-file' if args.onefile else 'one-dir'}")
    started = time.strftime("%Y-%m-%dT%H:%M:%S")

    built = _built(args.onefile) if args.skip_pyinstaller else build_exe(args.onefile)
    if args.skip_pyinstaller:
        if not built.exists():
            raise SystemExit(f"FAIL: {built} does not exist; drop --skip-pyinstaller")
        say(f"\n=== 1. reusing {built.name}  {_size(built):,} bytes ===")

    out_dir = assemble(built, Path(args.out))

    say("\n=== 3. the shipped store is empty ==============================")
    verify_empty(out_dir, label="on first launch")
    check_antivirus(started, "first launch")
    verify_end_to_end(out_dir)
    verify_both_themes(out_dir)
    verify_network(out_dir)
    check_antivirus(started, "the end-to-end, theme and network checks")
    verify_protocols_and_sorting(out_dir)
    verify_notifications_and_pdf(out_dir)
    verify_ai(out_dir)
    check_antivirus(started, "the protocol, sorting, notification, PDF and AI checks")

    say("\n=== 7. still empty after every check ===========================")
    verify_empty(out_dir, label="after verification")
    check_antivirus(started, "the whole verification")

    archive = zip_it(out_dir)
    say(f"\nALL CHECKS PASSED · {archive.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
