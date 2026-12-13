# CortexDF — for end users

This is the note for someone who was **handed CortexDF** (a teammate, the
supervisor). If you are setting up the project from source instead, see
`README.md` → "Requirements & setup".

> **Before the first run on a machine with antivirus, read [Antivirus](#antivirus)
> below.** CortexDF is not code-signed, and Kaspersky has been seen to stop it.

CortexDF is a **single-user desktop tool for digital-forensics case work** — a
local application, not a server. Nothing is uploaded anywhere.

---

## What's new in 1.0.9

- **Finished work no longer waits for a click.** When an import, an analysis,
  a timeline build, a risk score, a report, an export / import or an AI
  explanation finishes successfully, the progress window closes by itself and a
  short summary appears in the corner of the window (and in the status bar) —
  e.g. "Disk analysis finished: Completed 3/3 modules" — then fades after a few
  seconds. Hover over it to keep it; *Details…* shows a long summary in full.
- **Problems still wait for you.** A failure, *or a job that only partly
  worked* (for example "2/3 modules, 1 failed", Analyze All with a failed item,
  a report built from out-of-date results), still opens a message that stays
  until you click OK — so a failure can never pass unnoticed.
- **Optional completion sound.** A short system sound when a long job
  finishes — one for success, a different one for a failure. *View → Play sound
  on completion* switches it off; the choice is remembered. It is on by default.
- **PDF reports.** *Report → Export as PDF* writes an A4 PDF next to the HTML
  report: page numbers, the case ID and generation time on every page, tables
  that continue cleanly across pages, and the risk-score disclaimer word for
  word. Like HTML reports, PDFs are versioned (never overwritten) and recorded
  in the chain of custody. Nothing extra to install.
- **A clearer report.** A summary at the top (risk band, evidence, key
  findings, IOCs, chain of custody), small icons for each section and severity,
  and wording checked throughout. Severity is shown by an icon shape *and* a
  word, so a black-and-white print keeps every distinction; no emoji.
- **Accurate description.** CortexDF is described as a *digital forensics*
  platform. It analyses evidence; it does not perform incident response
  (containment, isolation, remediation), so "DFIR" was dropped from its own
  description.

## What's new in 1.0.8

- **Fixed: analysing a capture that carried malware got CortexDF killed — and,
  once, the whole Windows session with it.** Network Analysis rebuilds files
  sent over plain HTTP. In a ransomware capture that file *is* the ransomware,
  and 1.0.7 wrote it to the case folder unchanged; the antivirus then treated
  CortexDF as the program that had dropped ransomware, closed it, and while
  undoing its actions logged the user out. Rebuilt files are now stored
  **neutralised** (encoded, `.cdfneut`, with their SHA-256 checked on every
  read), never as the raw bytes. The Files tab shows the original's SHA-256 as
  before; **Export original…** writes the real bytes to a place you choose,
  after a warning, and records it in the chain of custody.
- **Protocols: HTTPS and friends are now visible.** Every connection shows the
  application protocol that ran over it — HTTPS, TLS, HTTP, DNS when the
  protocol was actually seen in the traffic, or a *port guess* (SSH on 22, RDP
  on 3389, SMB on 445, …) clearly marked as such. A new **Protocols** tab
  counts connections, packets and bytes per protocol, observed and guessed
  separately; click a row to list those connections. Connections can be
  filtered by protocol.
- **Clicking a column header sorts again** — in every large table (Network,
  IOCs, Timeline, Log events, RAM DLLs, `$MFT`, Linux file listing). The whole
  result is sorted, not just the page on screen; click again to reverse.
  Deep pages of large tables also load faster.
- **AI explanations can be cancelled** (Cancel in the progress window), stop
  after 10 minutes at the most, and never hold up closing the app. Very large
  cases are trimmed to fit the model and the explanation says what was left
  out.
- **The app is now a folder, not a single .exe** — see [Antivirus](#antivirus)
  for why. Run `CortexDF.exe` inside it and keep the `_internal` folder next to it.

## What's new in 1.0.7

- **Fixed: CortexDF crashed as it closed.** Opening a case starts background
  work (building the attack chain, which searches for corroborating evidence).
  On a real case that takes several seconds, and closing the window before it
  finished ended the program with a Windows crash instead of a normal exit.
  Nothing you had recorded was lost -- the crash happened after the database was
  closed, and the next launch opened your cases normally -- but Windows reported
  the program as having failed. CortexDF now finishes that background
  work first, then closes the database, then exits. The window still disappears
  the moment you close it; the program may take a few seconds more to
  disappear from Task Manager while it finishes.

## What's new in 1.0.6

A feature release: **packet captures are a fourth kind of evidence.** RAM, Disk
and Log analysis are unchanged.

- **Network Analysis for `.pcap` / `.pcapng` captures** (gzip-compressed ones
  too). Import a capture as **Network** evidence and run Network Analysis. It
  lists every connection (who talked to whom, on which port, how much, and how
  the connection ended), every DNS query and its answers, every unencrypted HTTP
  request, and the server name a TLS client asked for (SNI). Nothing is
  decrypted: for HTTPS you see *which site*, never *what was sent*.
- **Files sent over plain HTTP are rebuilt.** When a capture contains a complete
  HTTP download, the file is reassembled, fingerprinted (SHA-256) and stored
  beside the case with an `.extracted` suffix, so it cannot be double-clicked by
  accident. **Files → Open files folder** shows them. A download that is cut off
  in the capture is listed as incomplete rather than saved half-finished.
- **Two measurements that are flagged, not judged.** Connections repeating at a
  near-constant interval (at least 20 of them, spread within 10 %) are reported
  as *possible beaconing*; one source failing to connect to at least 15 ports of
  one host within 5 minutes is reported as a *port scan* and mapped to MITRE
  ATT&CK T1046 (Network Service Discovery). Software updaters and monitoring
  agents also connect on a timer — the finding says what was measured and leaves
  the conclusion to you. Beaconing is deliberately not mapped to a MITRE
  technique: none describes periodic connections on their own.
- **Everything else knows about it.** Domain names become a new IOC type,
  **Domain**, and addresses from the capture join the IP IOCs; DNS, HTTP and TLS
  events appear in the Timeline (connections have their own on-demand
  *Network connections* view, like `$MFT`); Corroboration links e.g. a host name
  in a command line to the DNS lookup and HTTP request for it; the risk score,
  Pivot Search, the case report and Export / Import all include the capture.
- **Upgrading.** The first launch adds the network tables to your database and
  lets existing evidence records accept the new type. Nothing you have already
  recorded changes, and cases without a capture score, report and export exactly
  as before.
- **What it does not do (yet):** decrypt TLS, parse HTTP/2 or QUIC, read Wi-Fi
  (802.11) captures, or reassemble fragmented IPv6. It decodes about 7,000
  packets a second — a 350,000-packet capture takes under a minute.

## What's new in 1.0.5

A stability and presentation release. If you have 1.0.4, the two fixes below are
the reason to replace it.

- **Fixed: the application could fail to start, showing no window.** If the
  `cortexdf.db-wal` file beside your database ever came from a *different*
  database — which happens when a database file is restored or copied on its
  own and its companion `-wal` is left behind — CortexDF would not start at all.
  It reported only `file is not a database` in a dialog and never drew its
  window. Worse, each attempt to open it in that state could corrupt the
  database a little further. CortexDF now detects that mismatch **before**
  anything opens the file, moves the stray companion files aside (renaming, never
  deleting, so nothing is lost), opens normally, and tells you on screen that it
  did so.
- **Fixed: opening a case could freeze the window for minutes.** The Timeline's
  *Key events* view ran a query whose cost grew with the timeline length
  multiplied by the number of IOCs. On a real case (35,782 timeline rows, 15,300
  IOCs) that was **four minutes of a frozen window** to show 79 rows. It now
  returns exactly the same rows in about a tenth of a second.
- **Light theme.** **View → Theme** switches between Dark and Light. The change
  applies immediately — nothing to restart — and is remembered for next time.
  Severity, case-status and risk-band colours keep the same meanings in both.
- **The build is now stated on screen.** The title bar and the bottom-right
  corner both show the running version and how much database schema it carries,
  e.g. `v1.0.5 · 22 migrations`. If the store it opened is older than the build,
  the label says so. Three separate "that feature isn't there" reports have come
  down to an out-of-date copy or an out-of-date case store; now you can see it
  at a glance instead of checking file properties.
- **A readable interface.** A pass over every screen: text that was too faint to
  read against the dark background has been corrected (every colour now meets
  the WCAG AA contrast standard, in both themes), table rows and tabs highlight
  under the cursor, keyboard focus is visible, and controls show that they have
  been pressed. Filter boxes that had shrunk to a few pixels on the Timeline and
  the case list are usable again. `Risk & MITRE` and `MITRE ATT&CK` display
  their ampersands properly instead of as `Risk_MITRE` and `MITRE ATTCK`.

## What's new in 1.0.4

Replace any older `CortexDF.exe` (1.0.0 – 1.0.3) with this one — none of them
have the features below. Your existing cases open as before; the first launch
adds four columns and a status field to the database, and changes nothing you
have already recorded.

- **A triage dashboard instead of a case list.** The first screen now shows one
  card per case: its risk band and score, the most severe finding in one line,
  how many evidence items it holds and when it was last analysed. Cases are
  ordered worst-first, so the one worth opening is at the top. A case that has
  not been risk-scored says **"Not yet assessed"** and sorts after the scored
  ones — it never shows a band it has not earned. Filter by status or risk band,
  switch the order to most-recently-active, and right-click a card for its
  actions.
- **Case status.** A case is **Open**, **In progress**, **Paused** or **Closed**,
  set from a card's right-click menu. This is your workflow stage and is
  separate from archiving, so any combination is allowed. **Close & Archive**
  does both at once for a case you are finished with. Both are reversible,
  neither deletes anything, and each writes a chain-of-custody event.
- **A far quieter IOC list.** A single memory image can yield thousands of
  "IOCs" that are really just Windows loading itself. Three mechanisms now keep
  the ordinary ones out of the default view: artifacts on a **known system file**
  list, artifacts **common in this case** (measured against the processes in
  your own evidence), and artifacts in an **ordinary install location**
  (`Windows\`, `Program Files\`). On the test case this took the list from
  5,100 entries to 298. A module's name and its file path are also shown as one
  row instead of two.
  **Nothing is deleted or judged.** These say how ordinary something is and
  where it lives — never that it is safe. Malicious files do hide in standard
  directories. Every hidden row comes back with one toggle, labelled with the
  reason it was hidden.
- **Timeline opens on what matters.** The Timeline now starts on **Key events** —
  only the rows something was actually concluded from (a finding, a corroborated
  IOC, an attack-chain step). On the test case that is 79 rows instead of
  35,782. *All events* is one selection away and nothing is removed.
- **You can see which evidence has been analysed.** The evidence list has an
  **Analysis** column (*Not analyzed* / *Analyzed* / *Analysis failed*), and an
  **Analyze All Evidence** button runs the right analyzer over everything that
  has not been done. The Timeline, IOC and Risk views tell you when results do
  not yet include every item.
- **The AI summary says where each point came from.** When the optional AI
  Explanation is enabled, its narration now attributes each point to the
  analysis that produced it — "RAM analysis found…", "Log analysis found…" —
  instead of blending them into one voice.
- **System information from memory images — for real this time.** The strip
  showing the image's Windows version, build, CPU count and capture time was
  added in 1.0.2, but it only fills in for analyses run *after* that version.
  If it is blank on an older case, **re-run RAM Analysis** on that evidence and
  it will appear.

## In 1.0.3

Replace any older `CortexDF.exe` (1.0.0 – 1.0.2) with this one. Your existing
cases open as before.

- **E01 disk images.** Disk Analysis now reads EnCase / FTK Imager **E01**
  images directly — including images split into several files (`.E01`,
  `.E02`, …). Import the `.E01` with all its segment files in the same folder:
  CortexDF copies and fingerprints (SHA-256) **every** segment, and re-checks all
  of them before each analysis. An incomplete set is refused at import with the
  name of the missing file. (No more converting to raw first.)
- **Linux disks (ext2 / ext3 / ext4).** A Linux disk image now gets a file
  listing — every file and folder with its size, permissions, owner and
  modified / accessed / changed / created times — in a new **Files** tab, and in
  the Timeline's *Filesystem* view. Executable and script files become file-path
  IOCs, just like on Windows disks.
- **Windows XP through 11.** Prefetch from Windows XP / Server 2003 is now read,
  user registry hives under `Documents and Settings` are found, and damaged
  NTFS volumes are read from their `$MFT` where the usual route fails.
- **Plain answers when an image can't be analysed.** Instead of the same error
  repeated per module, you get **one** finding that says what the image
  contains and what to do — e.g. *"This image contains a FAT32 filesystem …"*,
  a BitLocker- or LUKS-encrypted volume, a VMDK/VHDX that needs converting (with
  the command), or a split E01 that is missing a segment.
- **Export / Import carries whole E01 images.** A full-evidence `.cortexdf`
  bundle now includes every segment of a split E01, and the imported case
  analyses exactly like the original. Bundles made by 1.0.0 – 1.0.2 still import.
- **Resizable IOC and Timeline views.** The IOC tab no longer forces the window
  to stay wide; very long IOC values (encoded command lines, deep paths) no
  longer stretch the table or the findings cards off-screen — hover a cell to
  read the full value.

## In 1.0.2

- **Your case database is now encrypted automatically.** See
  [Encryption of your case data](#encryption-of-your-case-data) — there is
  nothing to set up.
- **Triage-first Overview.** Opening a case now shows what matters first: the
  Risk Score, the most severe findings, evidence corroborated across sources,
  and a one-line attack-chain summary — each linking to its detailed view.
- **Process Tree.** RAM Analysis has a new *Process tree* tab showing parent →
  child process relationships, with processes that were seen only by memory
  scanning (not in the active list) clearly marked.
- **System information from memory images.** RAM Analysis now reads the
  image's Windows version, build, architecture, CPU count and the time the image
  was taken, shown in a strip at the top of the panel.
- **Faster large views.** The IOC list, loaded-DLL list, log events and `$MFT`
  entries now load a page at a time, so cases with tens of thousands of rows
  open quickly and stay responsive.

## Running it

Double-click `CortexDF.exe`. There is nothing to install for the core app —
Python and every library are in the `_internal` folder beside it; keep the two
together (move or copy the whole folder, never the `.exe` alone). On a machine
with antivirus, do the [Antivirus](#antivirus) step first.

The first launch creates its data folder and an empty case list. From there:
**New Case → Import Evidence → run the analyzers → Risk & MITRE → Report.**

## Where your data is stored

| | Location |
|---|---|
| Cases, evidence copies, the working database | `%LOCALAPPDATA%\CortexDF\data\` |
| (that usually expands to) | `C:\Users\<you>\AppData\Local\CortexDF\data\` |

The `.exe` itself is stateless — you can keep it anywhere (Desktop, a USB
stick, `Program Files`) and it always uses the per-user folder above. To move
cases to another machine, use the app's **Export / Import** feature
(`.cortexdf` bundles).

To reset CortexDF completely, close it and delete `%LOCALAPPDATA%\CortexDF\`.

### Portable mode (new in 1.0.5)

If a file named **`cortexdf-portable.txt`** sits next to `CortexDF.exe`, the
application keeps its database and evidence in a `data` folder **beside the
.exe** instead of the per-user location above. That copy is then entirely
self-contained: it cannot see, change or be confused with cases already on the
machine, and the whole folder can be moved to a USB stick as one unit.

This is how the **presentation copy** (`CortexDF-Demo-Ready`) ships — it is a
deliberately empty case store, separate from your working one. Delete the marker
file and that copy goes back to using the normal per-user folder.

Note that a portable folder must be somewhere writable — it will not work from a
read-only location such as `Program Files` or a locked-down network share.

## Antivirus

**`CortexDF.exe` is not code-signed.** Behaviour-based antivirus judges an
unsigned program by what it does, and a forensic tool does suspicious-looking
things on purpose: it reads memory images and event logs, parses malware
traffic, and rebuilds the files it finds.

What was seen on the development machine (Kaspersky Total Security 21.2):

| When | What happened |
|---|---|
| 2026-09-22 | The single-file `.exe` of 1.0.6 was flagged while it ran from a temporary folder; Kaspersky's rollback quarantined files the `.exe` had unpacked and the Windows session crashed. |
| 2026-09-24 | 1.0.7, run from a folder that was **not** excluded, analysed a ransomware capture: the rebuilt ransomware was written to disk, Kaspersky stopped CortexDF two seconds later, deleted `CortexDF.exe`, and its rollback made Windows unable to load system DLLs — the user was logged out and had to power-cycle. |
| 2026-09-24 | Test: the single-file 1.0.8 `.exe`, run **inside an excluded folder**, was still flagged within seconds — it unpacks ~850 files (140 MB) to `%TEMP%` on every launch and runs its code from there, outside the exclusion. The folder build, same code, same test, same folder: no detection, nothing written to `%TEMP%`. |

What 1.0.8 changes: rebuilt files are never written as live executables any
more, and the app ships as a **folder** so all of its code runs from where you
put it — which an exclusion can cover. What it cannot change: the program is
still unsigned.

**On a machine with Kaspersky or a similar antivirus:**

1. Extract the package to the folder you will run it from — not a temporary
   folder and not the zip viewer's preview.
2. Add the **`Run the App`** folder to the antivirus as a trusted application
   and a scan exclusion. In Kaspersky: *Settings → Threats and Exclusions →
   Manage exclusions* (add the folder) and *Specify trusted applications* (add
   `CortexDF.exe` from that folder).
3. Start `CortexDF.exe`.

Case data is written to that same folder's `data` subfolder (portable copy),
so the one exclusion covers the program and the cases.

**If the antivirus stops CortexDF anyway:**

- Do not start it again and again — each start repeats what was flagged.
- Open the antivirus report: note what was detected and which file. Restore
  anything it quarantined from the `Run the App` folder (it is CortexDF's own
  program files), then add the exclusion above.
- If Windows misbehaves afterwards (missing taskbar, error pop-ups naming
  system DLLs, being logged out), restart Windows before doing anything else.
- The case database is not damaged by the app being killed; the next start
  reopens it normally.

CortexDF never changes antivirus or other security settings itself.

## Encryption of your case data

**It just works — there is nothing for you to configure.** The case database
is encrypted at rest (SQLCipher, AES-256) from the moment CortexDF first
starts. The key is created automatically and kept safe by Windows itself, in
your account's Credential Manager: no password to choose, nothing to remember,
no extra step. Someone who takes the disk, or copies the `data\` folder, cannot
read your cases.

**Coming from 1.0.0 or 1.0.1?** On its first launch, this version converts your
existing (unencrypted) case database in place. It checks the result against
the original before switching over, and leaves a backup of the old file beside
it, named `cortexdf.db.plaintext-backup-<date>`. That backup is **not**
encrypted — once you have confirmed your cases open normally, delete it.
Coming from 1.0.2, there is nothing to convert: the database is already
encrypted and simply gains the new Disk tables on first launch.

**Good to know:** the database belongs to *your* Windows account on *this*
computer — after a Windows profile reset, or on another machine or user
account, it cannot be opened, so export a `.cortexdf` bundle of anything you
need to keep portable.

The **evidence files** stored beside the database (disk and memory images, log
files) are not encrypted — they are often many gigabytes and the analyzers read
them directly. Protect the machine with full-disk encryption (BitLocker), as
you would any forensic workstation.

If CortexDF ever cannot encrypt a *new* database (for example if Windows
Credential Manager is unavailable), it still starts, but shows a clear warning
banner across the top of the window saying the database is **not** encrypted —
it never does so silently. If it finds an encrypted database it cannot open,
it stops with an explanation and changes nothing.

## Two features need a separate, optional install

Everything except these works out of the box. If a tool below is missing, that
one feature is disabled with a short in-app note — **nothing crashes**.

### RAM analysis → needs **Volatility 3**

CortexDF runs the external `vol` command for memory-image analysis; it is not
bundled (it would roughly triple the download and pulls large scientific
libraries). Install it once, in your own Python:

```
pip install volatility3
```

Then either make sure `vol` (Windows: `vol.exe`, usually in
`...\PythonXX\Scripts\`) is on your `PATH`, **or** set an environment variable:

```
setx CORTEXDF_VOL "C:\path\to\vol.exe"
```

On the first real run against an image, Volatility downloads the matching
Windows symbol table (one-time, needs internet). Until Volatility is available,
the **RAM Analysis** tab shows *"Volatility 3 is not available — install it …"*
and the Run button is disabled. Disk analysis, log analysis, timeline, IOCs,
risk scoring, reporting and export/import all work without it.

### AI Case Explanation → needs **Ollama** (fully optional)

The "AI Explanation" tab turns the already-computed Risk Score / Attack Chain
into a readable paragraph using a **local** language model. It is off by default
and never required.

1. Install Ollama from <https://ollama.com>.
2. Pull a small model: `ollama pull llama3.2:3b` (~2 GB).

CortexDF only ever contacts `http://localhost:11434` — a non-loopback endpoint
is refused in code. If Ollama isn't running, the tab loads with the button
disabled and a one-line setup hint; the deterministic Risk / MITRE / Attack
Chain views are unaffected.

---

## What it will and won't do

Reports are produced as self-contained HTML or as PDF (A4), from the same content.


- **Will:** disk analysis of raw / dd / img **and E01** images (split sets
  included) — NTFS `$MFT` / Prefetch / a fixed Registry key set for Windows
  disks, a file listing with timestamps for Linux ext2/3/4 disks — Windows
  Event Log / Sysmon / firewall-log analysis, RAM analysis via Volatility 3
  (processes and process tree, network, DLLs, command lines, system
  information), packet-capture analysis of `.pcap` / `.pcapng` (connections,
  DNS, unencrypted HTTP with file rebuilding, TLS server names, beaconing and
  port-scan measurements), cross-source timeline + IOCs, deterministic MITRE ATT&CK
  mapping + a rule-based risk score, an HTML case report, and signed encrypted
  `.cortexdf` export/import bundles.
- **Won't:** read the *contents* of other filesystems (FAT/exFAT, XFS, Btrfs,
  HFS+/APFS, ReFS — they are detected and named, with what to use instead),
  decrypt BitLocker/LUKS volumes, or open EWF2 (`.Ex01`) and virtual-disk files
  (VMDK, VHDX, QCOW2, VDI — convert to raw first; the message gives the
  command); decrypt captured TLS traffic, or parse HTTP/2, QUIC or Wi-Fi
  (802.11) captures; anything multi-user / networked.

---

## Build provenance

CortexDF 1.0.8 is built from this repository with PyInstaller
(`packaging/CortexDF.spec`) as a one-folder app:

```
pip install -r requirements.txt
pip install pyinstaller
set CORTEXDF_ONEFILE=0
pyinstaller packaging/CortexDF.spec --noconfirm
```

The **presentation copy** is produced and verified in one step:

```
python packaging/make_demo_build.py
```

which builds the app folder, assembles `CortexDF-Demo-Ready/` with the portable
marker and an empty `data/`, then refuses to write the zip unless the packaged
build reports zero cases and zero evidence, completes a full
create-case → import → hash → verify → analyse → report cycle on a throwaway
copy of itself, applies both themes, analyses real packet captures (public
Wireshark samples shipped with the tests) with the same results as the source
tree, shows the same per-protocol counts, sorts correctly when column headers
are clicked, and generates (and cancels) an AI explanation when Ollama is
running. Every frozen run happens inside `dist/`; the antivirus event log is
read after each stage and any detection fails the build.

The result is a single **`CortexDF.exe`** of about 60 MB. It
self-extracts to `%TEMP%` on each launch, so the first window takes a few
seconds to appear. A folder build (`CORTEXDF_ONEFILE=0 pyinstaller
packaging/CortexDF.spec`) starts faster at the cost of shipping a folder instead
of one file.

Bundled: the app, its Python runtime and libraries, including `sqlcipher3` (the
SQLCipher engine) and `keyring` (Credential Manager access) — both named in the
spec's `hiddenimports`, because they are reached through lazy imports that
PyInstaller's static analysis does not follow on its own — and the pure-Python
disk readers `dissect.evidence` (E01), `dissect.extfs` (ext2/3/4),
`dissect.ntfs` and `dissect.volume` (partition tables), the first two also
named in `hiddenimports` so they can never silently drop out of the `.exe`;
and `dpkt`, the pure-Python packet decoder behind Network Analysis, likewise
named in `hiddenimports`.

Not bundled (by design, keeps the download small): `volatility3` (+ its
scientific stack), `numpy`. See the two "optional install"
sections above.
