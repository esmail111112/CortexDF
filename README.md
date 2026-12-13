# CortexDF

A desktop digital forensics platform: it acquires, verifies and analyses evidence and
reports on it. It does not perform incident response (no containment, isolation or
remediation actions).

> **Status: complete.** All 8 core stages are built, plus the follow-on
> features, a full security audit, and a packaged single-file Windows `.exe`.
> 1,304 tests pass (9 real-environment `integration` tests deselected by default),
> against a plaintext **and** an encrypted database.
>
> **The 8 stages**
> 1. **Foundation** — DB schema + forward-only migration runner, `CaseManager`,
>    PySide6 shell, global hash-chained chain-of-custody.
> 2. **Evidence Importer + Integrity Validator** — transactional import
>    (copy → hash → rows → custody), read-only originals, on-demand SHA-256
>    re-verification, non-blocking UI.
> 3. **RAM Analyzer (Volatility 3)** — verify-gated, per-plugin subprocess runs
>    recorded in `Analysis_Runs`, JSON parsed into normalised `RAM_*` tables.
> 4. **Disk Analyzer** (limited scope) — raw/dd and E01 images (split
>    `.E01`+`.E02`… sets included); NTFS `$MFT` + Prefetch (XP → Win11) + a fixed
>    Registry key set; ext2/3/4 file listing. Every other filesystem, container
>    or encrypted volume is detected and named, with what to do. No imaging /
>    carving / BitLocker decryption.
> 5. **Log Analyzer** — Windows Event Log + Sysmon (EVTX) + Windows Firewall log
>    into one `Log_Events` table; deterministic event-ID rule matching, each
>    Finding linked to its source rows.
>    **+ Network Analyzer** (the fourth evidence type, added after the eight
>    stages) — PCAP / PCAPNG: connections, DNS, unencrypted HTTP, TLS server
>    names, HTTP object reconstruction, deterministic beaconing / port-scan
>    measurements; wired into IOCs, Timeline, Corroboration, Attack Chain, Risk,
>    Pivot, Report and export / import. See "Network Analyzer".
> 6. **Normalization + IOC Extraction + Timeline** — cross-source
>    `Timeline_Events` projection, 6 deterministic IOC types (`DOMAIN` from
>    packet captures), one
>    cross-source-corroboration Finding.
> 7. **MITRE ATT&CK Mapping + Risk Scoring** — deterministic signal → technique
>    mapping (IDs verified against attack.mitre.org), an explainable rule-based
>    risk score shown only with its disclaimer.
> 8. **Reporting + Export/Import** — versioned HTML case report; signed,
>    AES-256-GCM-encrypted, streaming `.cortexdf` bundles (metadata or
>    full-evidence) that round-trip into a fresh database.
>
> **Follow-on features** (all additive, same discipline)
> - **Attack Chain** — chronological, corroboration-scored view of the mapped
>   ATT&CK techniques ("sequence, not causation").
> - **Corroborating-evidence search** — deterministic time-windowed lookup of a
>   step's artifact in the other analyzers' tables.
> - **Pivot Search** — right-click any value → every place it appears across the
>   case.
> - **AI Case Explanation** (optional) — narrates the already-computed Risk
>   Score / Attack Chain into prose with a **local** Ollama model; degrades
>   cleanly when Ollama is absent.
> - **Security audit** — SQL-injection, subprocess, path-traversal, secrets and
>   dependency review; see "Security considerations".
> - **Packaging** — `CortexDF.exe` via PyInstaller; see
>   [`DISTRIBUTION.md`](DISTRIBUTION.md) (in the distribution zip it is in
>   `Run the App/`).
> - **At-rest encryption** — the live case database is SQLCipher (AES-256); the
>   key is generated per installation and held in the OS credential store, so it
>   is bound to the Windows account rather than to an app password (that is a
>   deferred phase). See "Security considerations".
>
> **Deliberately out of scope** (documented, not hidden): EWF2 (`.Ex01`) and
> virtual-disk containers (VMDK/VHDX/…, refused with a conversion command),
> parsing of filesystems other than NTFS and ext2/3/4 (detected and named),
> `FILE_HASH` IOCs, decryption of captured TLS,
> HTTP/2 / QUIC parsing, `$FILE_NAME` MFT
> timestamps, an application login / password, encryption of the evidence files
> themselves, anything multi-user or networked. See
> "Project limitations & deferred work".

---

## Core principles (carried through every stage)

- **Original evidence is never modified.** On import the file is copied into
  `data/<case_id>/evidence/original/` and immediately set read-only (`0o444` /
  Windows read-only attribute). Nothing in the import or verify code path ever
  opens it for writing again.
- **Everything is hashed with SHA-256.** Each evidence file is hashed while
  copied, independently re-hashed from disk to confirm the copy, hashed again as
  a post-import self-check, and can be re-verified on demand at any time. Files
  are always read in 1 MiB chunks — a multi-GB image never loads into memory.
- **Every action is auditable.** `Chain_Of_Custody` is an append-only,
  hash-chained log. Case create/open, evidence import, and every verification
  (pass *or* fail) write an event.

---

## Requirements & setup

> **Just want to run the packaged `.exe`?** See **[`DISTRIBUTION.md`](DISTRIBUTION.md)** (in the distribution zip: `Run the App/DISTRIBUTION.md`)
> — no Python setup needed. The rest of this section is for running / developing
> from source.

### 1. Python

**Python 3.11 or newer** (developed and tested on 3.14, Windows 11). No OS-specific
build steps — every dependency ships a pure-Python or prebuilt wheel.

### 2. Python packages

```bash
python -m pip install -r requirements.txt
```

`requirements.txt` pins everything the app and the test suite import:
`PySide6` (GUI), `cryptography` (bundle encryption + signing), `Jinja2` (HTML
report), `volatility3`, `dissect.ntfs` / `dissect.volume` / `dissect.eventlog` /
`dissect.util` (disk + log parsing), `regipy` (registry), `pytest` (tests).
Transitive deps (`dissect.cstruct`, `markupsafe`, `cffi`, …) come in
automatically.

### 3. External tools (only for the features that use them)

| Tool | Needed for | If absent |
|---|---|---|
| **Volatility 3** (`vol` CLI) | RAM Analysis (Stage 3) | installed by `pip install -r requirements.txt`; the `vol` entry point must be on `PATH` **or** set `CORTEXDF_VOL=/path/to/vol`. On first real run Volatility fetches the matching Windows symbol table for the image's build (one-time, needs internet). Without Volatility the RAM Analysis panel shows "Volatility 3 not available" and every other feature still works. |
| **Ollama** + a small local model | the optional AI Case Explanation tab | *not required*. Install from <https://ollama.com>, then `ollama pull llama3.2:3b`. Absent → the "AI Explanation" tab loads but its button is disabled with a one-line setup note; nothing else changes. The app only ever talks to a loopback address (see "AI Case Explanation"). |

### 4. Nothing else is assumed

A teammate cloning this fresh needs only steps 1–2 to launch the app and run the
suite (824 tests; the 8 `integration` tests deselect by default, and one
memory-measurement test self-skips without the optional `psutil`). There is no
config file to create, no environment variable to set, no database to seed —
first launch does all of it.

## Running the app

```bash
python app/main.py
```

First launch creates `data/`, applies all 16 migrations to a fresh
`data/cortexdf.db`, and opens the main window with an empty case list.

1. **New Case** → title / investigator / description. Folder tree is created
   under `data/<case_id>/`.
2. Select a case → **Overview** tab: a triage-first dashboard — Risk Score
   banner, highest-severity findings, cross-source-corroborated IOCs and a
   one-line attack-chain summary, each linking to its detailed view. The case
   metadata, live chain-of-custody integrity check and custody event log sit
   below it as reference. Before correlation + risk have been run it shows an
   inviting "no triage summary yet" state instead.
3. **Evidence** tab → **Import Evidence**: pick a file (or a folder), choose the
   type (RAM / Disk / Logs), fill acquisition metadata. Copy + hash run on a
   background thread with a progress dialog; the window stays responsive. If the
   file's SHA-256 matches evidence already on record, you're asked to confirm
   before a second copy is made.
4. Select an evidence row → **Open Details**: full metadata, acquisition info,
   and **Verify now** (re-hashes the stored original). A mismatch pops a red
   modal alert *and* writes a `VERIFICATION_FAILED` custody event — the file
   itself is left untouched.
5. For **RAM** evidence, Open Details → **RAM Analysis** tab → **Run RAM
   Analysis**. Volatility 3 runs on a background thread (per-plugin progress);
   results land in filterable Processes / Network / DLLs / Command-lines tables
   plus a **Runs / audit** tab showing the exact command executed per plugin.
6. For **Disk** evidence → **Disk Analysis** tab → **Run Disk Analysis**: MFT /
   Prefetch / Registry, same pattern.
7. For **Logs** evidence → **Log Analysis** tab → **Run Log Analysis**:
   Windows Events / Sysmon / Firewall log, same pattern. A `Logs` item made of
   several files (e.g. `System.evtx` + a Sysmon export + `pfirewall.log`) can
   be imported as a **folder** — **Import Evidence → Browse folder...** zips it
   into one hashed original.
8. For **Network** evidence (a `.pcap` / `.pcapng`, optionally gzip'd, or a
   folder of them) → **Network Analysis** tab → **Run Network Analysis**:
   connections, DNS, HTTP, TLS server names, reconstructed HTTP objects and
   traffic-pattern Findings, same pattern.

## Running the tests

```bash
python -m pytest
```

1,304 tests (9 `integration` tests deselected by default). UI tests run headless
via Qt's `offscreen` platform and skip if PySide6 cannot start.

The suite also runs end-to-end against **encrypted** databases:

```bash
CORTEXDF_TEST_ENCRYPT_DB=1 python -m pytest
```

Every test then gets its own throwaway random SQLCipher key (the installation's
real key in Credential Manager is never read), which is how "the whole stack
works on an encrypted store" is verified rather than assumed.

Every test operates on an isolated temp directory (pytest's `tmp_path`); no test
ever touches the real `data/` tree. This is enforced structurally, not just by
convention -- see "Production-data guard" below.

### Analysis end-to-end against real images / logs

Non-integration tests use recorded / format-valid fixtures and need no `vol`
binary, real image, or real logs. To exercise the real pipelines:

```bash
pip install -r requirements.txt

# Stage 3 -- RAM
export CORTEXDF_TEST_MEMORY_IMAGE=/path/to/memory.raw   # any image Volatility 3 accepts
export CORTEXDF_VOL=/path/to/vol                        # optional, if `vol` is not on PATH

# Stage 4 -- Disk (raw / dd / img / E01; a split E01 needs all segments together)
export CORTEXDF_TEST_DISK_IMAGE=/path/to/any_disk_image        # results or ONE clear reason
export CORTEXDF_TEST_WINDOWS_IMAGE=/path/to/nps-2008-jean.E01  # $MFT+Prefetch+Registry must complete
export CORTEXDF_TEST_EXT_IMAGE=/path/to/linux.img              # ext2/3/4 file listing must complete

# Stage 5 -- Log (a folder of exported .evtx / pfirewall.log; see below)
export CORTEXDF_TEST_LOG_DIR=/path/to/logs_bundle

# Network -- any pcap / pcapng (the committed Wireshark samples already run in
# the unit suite; this is for a larger or malicious-traffic capture)
export CORTEXDF_TEST_PCAP=/path/to/capture.pcapng

python -m pytest -m integration -s
```

RAM: a small public CTF / DFIR Windows memory image (Volatility "Memory
Samples" wiki, Ali Hadi / MemLabs). First run downloads the matching Windows
symbol table (needs network, or pre-place the ISF under
`volatility3/symbols/windows/`).

Disk: a small NTFS image. `test_disk_integration.py` documents making one
locally with `New-VHD` (elevated PowerShell).

Log: export local Windows Event Logs with `wevtutil` (no admin needed for
`System`/`Application`; `Security` needs admin) into a scratch folder:

```bash
wevtutil epl System System_export.evtx
wevtutil epl Application Application_export.evtx
mkdir logs_bundle && mv *_export.evtx logs_bundle/
export CORTEXDF_TEST_LOG_DIR=$(pwd)/logs_bundle
```

**Privacy:** exported real logs contain this machine's hostname/usernames/SIDs
— point at a scratch copy, never commit it. This was validated during
development: 41,679 real events parsed with zero errors, and the rule engine
correctly flagged a genuine "security tool disabled" pair.

All images/logs are imported through the normal copy(+zip)+hash pipeline —
allow space and time for their size.

---

## Project layout

```
DF/
├── app/
│   ├── core/                      # domain logic, no Qt / no raw SQL
│   │   ├── case_manager.py        # CaseManager: facade the UI talks to
│   │   ├── evidence_importer.py   # EvidenceImporter: one import = one unit of work
│   │   ├── integrity_validator.py # IntegrityValidator: re-hash + compare, 3 phases
│   │   ├── findings.py            # Finding model + category/severity enums
│   │   ├── unit_of_work.py        # UnitOfWork: DB txn + filesystem compensations
│   │   ├── fileops.py             # chunked copy+hash, read-only enforcement
│   │   ├── hashing.py             # SHA-256 helpers + custody-event hashing
│   │   ├── events.py              # CustodyEventType constants
│   │   ├── analysis.py            # AnalysisRun dataclass + AnalyzerType / RunStatus
│   │   ├── analysis_lock.py       # per-evidence in-process run lock
│   │   ├── timeutil.py            # canonical_utc() -- one timestamp format, all sources
│   │   ├── volatility_runner.py   # locate + shell out to the `vol` CLI
│   │   ├── volatility_parser.py   # Volatility JSON -> normalised RAM_* rows
│   │   ├── ram_analyzer.py        # orchestrates plugin runs + Findings
│   │   ├── disk_image.py          # open raw image RO, locate NTFS volume(s)
│   │   ├── disk_artifacts.py      # ImageArtifacts / LooseArtifacts providers
│   │   ├── mft_parser.py          # $MFT -> DiskMftEntry (dissect.ntfs)
│   │   ├── prefetch_parser.py     # in-tree SCCA parser (v23/26/30 + MAM)
│   │   ├── registry_parser.py     # target keys -> DiskRegistryEntry (regipy)
│   │   ├── disk_analyzer.py       # orchestrates mft/prefetch/registry + Findings
│   │   ├── evtx_reader.py         # thin dissect.eventlog wrapper (EVTX -> dict)
│   │   ├── log_parsers.py         # WindowsEventsParser / SysmonParser / FirewallLogParser
│   │   ├── log_rules.py           # deterministic event-ID rule matching
│   │   ├── log_artifacts.py       # LogArtifacts: file / folder / zip -> evtx + firewall logs
│   │   ├── log_analyzer.py        # orchestrates windows_events/sysmon/network + Findings
│   │   ├── models.py              # Case, Evidence, ..., Ram* / Disk* / LogEvent rows
│   │   ├── ids.py                 # CASE-YYYY-NNNN formatting / parsing
│   │   ├── db_key.py              # DB encryption key in the OS credential store
│   │   ├── process_tree.py        # RAM_Processes -> parent/child tree (display only)
│   │   └── utils.py               # canonical UTC timestamp helper
│   ├── db/                        # the ONLY layer that touches SQLite
│   │   ├── connection.py          # Database: driver choice (sqlite3 / SQLCipher),
│   │   │                          #  thread-safe connection + transaction()
│   │   ├── encryption.py          # one-time plaintext -> SQLCipher conversion
│   │   ├── migrations.py          # forward-only migration runner
│   │   ├── migrations/            # 001..016 (initial, evidence-integrity, findings,
│   │   │   │                      #  analysis-runs, ram/disk/log-analysis, archive,
│   │   │   │                      #  finding-sources, timeline, iocs, mitre+risk,
│   │   │   │                      #  reports, imported-custody)
│   │   │   └── 0NN_*.sql
│   │   └── repositories/          # repository pattern -- one class per table/area
│   ├── ui/                        # PySide6 -- imports CaseManager only
│   │   ├── theme.py               # central palette / typography / QSS (dark default)
│   │   ├── filter_bar.py          # reusable text + dropdown filter widget
│   │   ├── results_table.py       # shared FilterBar + table (RAM + Disk + Log)
│   │   ├── finding_card.py        # reusable Finding card widget (all stages)
│   │   ├── risk_banner.py         # shared Risk Score banner (Risk & MITRE tab + Overview)
│   │   ├── overview_panel.py      # triage-first Overview dashboard (read/aggregation only)
│   │   ├── main_window.py         # case list (filter + severity marker) + detail
│   │   ├── case_detail_view.py    # case tabs: Overview / Evidence / Timeline / IOCs / Risk & MITRE / Report
│   │   ├── evidence_panel.py      # evidence list + filter + import
│   │   ├── evidence_detail_dialog.py    # Overview + RAM/Disk/Log Analysis tabs
│   │   ├── ram_analysis_panel.py  # run + browse RAM results (+ windows.info strip)
│   │   ├── process_tree_view.py   # Process Tree sub-tab (QTreeWidget + FilterBar)
│   │   ├── disk_analysis_panel.py # run + browse Disk results
│   │   ├── log_analysis_panel.py  # run + browse Log results (rule findings prioritised)
│   │   ├── import_evidence_dialog.py    # file OR folder (zipped) source
│   │   ├── new_case_dialog.py
│   │   └── workers.py             # QThread import / verify / RAM / Disk / Log workers
│   └── main.py
├── tests/
├── data/                          # runtime case folders + DB (gitignored except .gitkeep)
├── conftest.py                    # sys.path + shared fixtures
├── pytest.ini
├── requirements.txt
└── .gitignore
```

### Per-case folder layout (`data/<case_id>/`)

| Folder                | Purpose                                             |
|-----------------------|-----------------------------------------------------|
| `evidence/original/`  | Read-only originals CortexDF owns (written once, at import) |
| `evidence/verified/`  | Hash-verified working copies (Stage 4+)             |
| `evidence/derived/`   | Analyzer-derived artifacts — `derived/volatility/<id>/<plugin>.json`, `derived/disk/<id>/{mft,prefetch,registry}.json` + `hives/`, `derived/logs/<id>/{windows_events,sysmon,network}.json` |
| `analysis/`           | Analyzer outputs                                    |
| `reports/`            | Generated reports (Stage 8)                         |
| `audit/`              | Exported chain-of-custody / audit material          |

---

## Architecture rules (enforced by convention + tests)

- **The UI never touches SQL.** `app/ui/*` imports `CaseManager` (and a few
  core value types) — never `app/db/`. `CaseManager` is the single facade.
- **Repositories are the only place SQL is written.** All access goes through
  `Database`'s locked helpers, so repositories are safe to call from the
  background import/verify thread.
- **SQLite ↔ SQLCipher is confined to `app/db/connection.py`.** That design paid
  off: encryption landed as driver selection plus one `PRAGMA key` inside
  `connect()`, and nothing above the module moved. Passing an `encryption_key`
  selects the SQLCipher driver; omitting it keeps the stdlib one.
- **Schema changes are numbered migration files.** Drop
  `app/db/migrations/00X_<name>.sql` in the folder; the runner applies pending
  files in order and records them in `schema_migrations`. No Python change.
- **Analyzers never touch evidence directly.** Every analyzer receives its
  input path from `CaseManager.open_evidence_for_analysis()`, which verifies
  first and raises on mismatch. No analyzer function takes a raw path argument.

---

## Database schema

Migrations `001`–`007`.

| Table                  | Purpose                                                        |
|------------------------|---------------------------------------------------------------|
| `Cases_Metadata`       | one row per case                                              |
| `Evidence_Artifacts`   | one row per imported evidence file (see below)                |
| `Acquisition_Metadata` | how a piece of evidence was acquired (tool, version, time, source) |
| `Chain_Of_Custody`     | append-only hash-chained audit log (legal / audit trail)      |
| `Findings`             | append-only investigator-facing results (see below)           |
| `Analysis_Runs`        | one row per analyzer execution (RAM plugin / Disk or Log sub-module) — tool, version, **literal command / operation**, status, timings, output path, error |
| `RAM_Processes` / `RAM_Network_Connections` / `RAM_Dlls` / `RAM_CommandLines` | normalised Volatility output; `source_plugin` distinguishes pslist/psscan (kept, never de-duped) and netscan/netstat |
| `Disk_MFT_Entries`     | normalised `$MFT` — entry/seq number, name, best-effort path, is_directory, **is_deleted**, size, MACB (from `$STANDARD_INFORMATION`), parent, partition index |
| `Disk_Prefetch_Entries`| one row per `.pf` — executable, run count, last-run times (JSON array, up to 8), volumes, referenced files |
| `Disk_Registry_Entries`| one row per matched value — hive, `artifact` (`run_key`/`recentdocs`/`userassist`), key path, value name/data, key last-write |
| `Log_Events`           | one row per Windows Event / Sysmon event / firewall log line — `source` (`WINDOWS_EVENT`/`SYSMON`/`NETWORK`), `channel_or_log`, `windows_event_id` (nullable; **not** the row PK — that's `id`), canonical `timestamp`, `details` JSON |
| `Case_Sequence`        | internal: persistent per-year counter for case IDs            |
| `schema_migrations`    | internal: which migrations have been applied                  |

### `Evidence_Artifacts` (after migration 002)

| Column         | Notes                                                            |
|----------------|-----------------------------------------------------------------|
| `evidence_id`  | surrogate PK                                                    |
| `case_id`      | FK → `Cases_Metadata`                                           |
| `file_name`    | original basename                                               |
| `evidence_type`| `RAM` / `Disk` / `Logs` (CHECK-constrained; user-selected)      |
| `source_path`  | **NOT NULL** — absolute path the file was imported *from* (audit) |
| `stored_path`  | **NOT NULL** — path to the read-only original under `evidence/original/`. **This is the path analyzers get from Stage 3 on.** |
| `size_bytes`   | **NOT NULL** — resolved from the copy                          |
| `sha256`       | **NOT NULL** — digest of the stored original                   |
| `imported_at`  | ISO-8601 UTC                                                    |

The row is **inserted only after** the copy + hash succeed — never
inserted-then-updated — so a row can't exist without valid integrity data.

### Chain-of-custody hash chaining

Each row stores `previous_event_hash` (the prior row's `event_hash`, globally
ordered by `event_id`; the first row chains from an all-zero genesis hash) and
its own `event_hash` = SHA-256 over the previous hash plus this row's canonical
fields. `verify_chain()` recomputes the whole chain → `(True, None)` or
`(False, <first_broken_event_id>)`. Tampering with any historical row breaks
verification for that row and every row after it.

**Event types** (`app/core/events.py::CustodyEventType`): `CASE_CREATED`,
`CASE_OPENED`, `CASE_ARCHIVED`, `CASE_UNARCHIVED`, `EVIDENCE_IMPORTED`,
`EVIDENCE_VERIFIED`, `VERIFICATION_FAILED`, `EVIDENCE_ARCHIVED`,
`EVIDENCE_UNARCHIVED`, `ANALYSIS_STARTED`, `ANALYSIS_COMPLETED`,
`ANALYSIS_FAILED`, `NORMALIZATION_STARTED`, `NORMALIZATION_COMPLETED`,
`RISK_SCORING_STARTED`, `RISK_SCORING_COMPLETED`, `REPORT_GENERATED`,
`EXPORT_BOUNDARY`, `CASE_EXPORTED`, `IMPORT_COMPLETED`.

---

## RAM Analyzer (Stage 3, Volatility 3)

### The analysis gate — `CaseManager.open_evidence_for_analysis(evidence_id)`

**The one door every analyzer uses.** It runs `verify_evidence(..., PRE_ANALYSIS)`
and returns `stored_path` *only* if the hash still matches; on mismatch it
raises `EvidenceNotReadyError` and never returns a path. No analyzer accepts a
raw path argument — `RamAnalyzer.analyze()` is handed the already-verified path
by `CaseManager.run_ram_analysis()`, which is the sole caller. This is the
enforcement point for "never analyze unverified evidence"; Stage 4/5 analyzers
go through the same door.

### Concurrency lock — `app/core/analysis_lock.py`

Scope: **per evidence item** (not per case). Two *different* evidence items may
be analysed in parallel — separate output folders, separate rows. What must not
happen is two runs on the *same* image (duplicate rows, racing file writes), so
`run_ram_analysis` holds `analysis_guard(evidence_id)` for the whole run and the
UI disables **Run** while `is_analysis_running(evidence_id)` is true. Single
process only (a `threading` registry) — matches the app's design.

### Runner — `volatility_runner.py`

Shells out to the `vol` CLI with `-q -r json -f <image> <plugin>` (not the
Python API — the JSON CLI is a stabler integration surface and lets tests use
recorded fixtures). The binary is located via `$CORTEXDF_VOL`, then `PATH`, then
the interpreter's user/system `Scripts` dirs. **Read-only guarantee:** the image
is passed only via `-f` (Volatility opens it through a read-only FileLayer); no
option writes near the evidence; the subprocess `cwd` is the derived-output
folder. stdout JSON is streamed straight to a file (never fully buffered).

### Plugins run this stage

`windows.info`, `windows.pslist`, `windows.psscan`, `windows.netscan`,
`windows.netstat`, `windows.dlllist`, `windows.cmdline`.
(`windows.handles` deferred.)

`windows.info` runs **first** — it is cheap (~3 s, no full scan) and its output
frames how everything else is read. It is the one plugin that is *not*
row-per-record: it emits a flat list of `{"Variable", "Value"}` pairs (all
values are strings, booleans and numbers included), so it is stored as a single
wide `RAM_System_Info` row per run rather than a normalised table, and surfaced
as an info strip at the top of the RAM Analysis panel —
*"Windows 11 (build 26100), x64 · 12 CPUs · image taken 2026-08-29T08:52:04Z"*.
Note that Windows 10 and 11 both report `NtMajorVersion == 10`; only the build
number (from the `Major/Minor` field, e.g. `"15.26100"`) separates them.
`netstat` is run **alongside** `netscan` because on modern Windows
(24H2 / build 26100) `netscan`'s pool scanning returns nothing while `netstat`
works — same JSON schema, rows tagged by `source_plugin`.

### Per-plugin flow

`Analysis_Runs` row (`RUNNING`, with the literal command) → subprocess with
timeout → save raw JSON to `derived/volatility/<evidence_id>/<plugin>.json` →
`VolatilityParser` → insert normalised rows (one transaction per plugin) →
`COMPLETED` + INFO Finding. On non-zero exit / timeout / unparseable output:
`FAILED` + `error_message` + a `RAM`/`WARNING` Finding. **A failing plugin never
aborts the others.**

### Findings this stage (summary only — no heuristics)

- one `RAM`/`INFO` per area: `"found 320 / 405 processes"`,
  `"found 94 network connections"`, `"found 13413 loaded DLLs"`, `"found 320
  process command lines"`
- one `RAM`/`WARNING` **only** if `psscan` count > `pslist` count:
  `"psscan found N more process(es) than pslist"` — a well-known,
  non-speculative signal (recently-exited *or* hidden processes). Nothing
  beyond this one check; suspicious-activity detection is Stage 6/7.

Re-running an evidence item deletes its normalised `RAM_*` rows and supersedes
the previous run's Findings (append-only — old rows point at the new summary).
`Analysis_Runs` history is kept.

### Real Volatility JSON — field names (differed from the brief's assumptions)

Parser written against **recorded real output** (Volatility 3 2.28.0, Win11
26100) in `tests/fixtures/volatility/`:

| Area | Real keys |
|---|---|
| pslist / psscan | `PID`, `PPID`, `ImageFileName`, `CreateTime`, `ExitTime`, `Offset(V)`, `Threads`, `SessionId`, `Wow64` |
| netscan / netstat | `PID`, `Owner`, `Proto`, `LocalAddr`, `LocalPort`, `ForeignAddr`, `ForeignPort`, `State`, `Created`, `Offset` |
| dlllist | `PID`, `Process`, `Base`, `Size`, `Name`, `Path`, `LoadTime`, `LoadCount` |
| cmdline | `PID`, `Process`, `Args` |

Normalisation notes: every record has an ignored `__children` (TreeGrid nesting);
times are `+00:00`-offset ISO, normalised to canonical `…Z`; the `1970-01-01`
"no timestamp" sentinel → `null`; `cmdline.Args` may be `null`, a real command
line, or a Volatility error string (`"Required memory … is inaccessible
(swapped)"`) — error strings are **kept** (they're informative).

---

## Disk Analyzer (Stage 4 — limited scope)

The project brief's scope: NTFS `$MFT`, Prefetch, Registry (a small set of
persistence-relevant keys), plus a file listing for Linux ext2/3/4 volumes.
**No** disk imaging, file carving, BitLocker decryption, or content
extraction. `CaseManager.run_disk_analysis(evidence_id)` goes through the same
`open_evidence_for_analysis` gate and holds **one** `analysis_guard(evidence_id)`
across every step.

### Libraries (all pure-Python — no native builds)

| Step | Library | Notes |
|---|---|---|
| image | `dissect.evidence` 3.13 (E01), `dissect.volume` 3.18 (partition tables) | raw/dd/img read directly; EWF1 incl. split sets; MBR (extended/logical), GPT (512 / 4K sectors), APM, BSD |
| `mft` | `dissect.ntfs` 3.16 | parses a full image *or* a standalone carved `$MFT` |
| `prefetch` | **in-tree** `app/core/prefetch_parser.py` | SCCA v17 (XP/2003) / 23 / 26 / 30 + MAM decompress via `ntdll`; v17 cross-checked against `windowsprefetch` on 126 real XP files |
| `registry` | `regipy` 6.3.0 | needs a file path → hives are extracted from the image first |
| `filesystem` | `dissect.extfs` 3.15 | ext2/3/4: live directory tree, inode / type / size / mode / owner / 4 timestamps |

### Opening the image — `disk_image.py`

- **Container.** Raw is read directly (a *fixed* VHD too). **E01** goes through
  `dissect.evidence` with a small clamp over its stream (upstream over-reads the
  last sector run). A split set is checked **before** anything is read: every
  segment's own header number, its `next`/`done` section chain and the chunk
  total against the volume section — a missing, truncated, mis-named or
  out-of-order segment is refused with the file name to look for. EWF2, VMDK,
  VHDX, dynamic VHD, QCOW2, VDI, AFF and ZIP/GZIP/7z are recognised and refused
  with the conversion command. Verified on the real NPS `nps-2008-jean` image:
  the MD5 of all 10 GiB read through CortexDF equals the MD5 the acquisition
  tool stored in the image.
- **Layout.** A filesystem at offset 0 (a volume image) is checked first;
  otherwise the partition table, retried with 4096-byte sectors for 4K-native
  GPT. **Every** volume gets a signature check — NTFS, FAT12/16/32, exFAT, ReFS,
  ext2/3/4, XFS, Btrfs, HFS+/HFSX, APFS, ISO 9660, BitLocker, LUKS, LVM2, swap —
  and the result is saved as `derived/disk/<id>/layout.json` and shown as the
  first Finding ("Disk image: EWF/E01 image (2 segments), 10.0 GiB …").
- **Split E01 evidence.** Importing `x.E01` also copies `x.E02`, `x.E03`, … into
  `evidence/original/` beside it — each copied, re-hashed, read-only, recorded
  in `Evidence_Segments` (migration 018) and named in the import custody event.
  The Integrity Validator re-verifies **every** segment before each analysis; a
  missing or altered segment fails verification (CRITICAL) and blocks analysis
  exactly like a tampered single file. An incomplete set is refused at import.

### Where artifacts come from — `disk_artifacts.py`

One interface, two providers, so the analyzer code is identical either way:

- **`ImageArtifacts`** — open the image read-only, take its layout, walk the
  first NTFS volume for `$MFT`, `Windows\Prefetch\*.pf`,
  `Windows\System32\config\{SYSTEM,SOFTWARE,SAM}` and `NTUSER.DAT` under
  `Users\*` **and** `Documents and Settings\*` (XP/2003), matching path
  components case-insensitively (XP writes `WINDOWS\system32`). If
  `dissect.ntfs` cannot load `$Secure`/`$UsnJrnl` on a damaged volume, the volume
  is re-opened from its `$MFT` alone; if a directory index cannot be read, its
  files are found from `$MFT` parent references instead. Each fallback, and
  each file that could not be read, is reported in a Finding. For ext2/3/4 it
  opens every ext volume with `dissect.extfs`.
- **`LooseArtifacts`** — a standalone `$MFT` and/or folders of `.pf` / hive
  files. A real examiner workflow, and what the tests use.

### Per-sub-module flow

`Analysis_Runs` row (`RUNNING`, `plugin_or_module` = `mft`/`prefetch`/`registry`,
`command_executed` = `"<library> <version> :: <operation>"`) → parse → insert
normalised rows (one transaction per module) → save parsed JSON to
`derived/disk/<evidence_id>/{mft,prefetch,registry}.json` (registry also
extracts hives to `derived/disk/<id>/hives/`) → `COMPLETED` + `DISK`/`INFO`
Finding. A module that fails (corrupt `$MFT`, no `Windows\Prefetch`, no hives,
every file unparseable) → `FAILED` + `error_message` + **one** `DISK`/`WARNING`
Finding whose text says what went wrong and ends with **"What to do: …"**.
Partial parse failures (some `.pf` / hives unreadable) are a separate WARNING
listing them; the rest is still stored. **A failing sub-module never aborts
the others.**

Before any module, a `volume` step (its own `Analysis_Runs` row) decides what
applies: NTFS → `mft`/`prefetch`/`registry`; ext2/3/4 → `filesystem`; both →
both. An image with nothing analysable (FAT32, BitLocker, LVM, no partition
table, an unreadable container, an incomplete E01) runs **no** module and gets
**one** WARNING naming the cause — e.g. *"Disk analysis: unsupported filesystem
(FAT32)" — "This image contains … a FAT32 filesystem … CortexDF's disk analysis
supports NTFS … and ext2/3/4 … only … What to do: …"* — instead of the same
error repeated per module. A re-run supersedes the previous run's findings,
failures included.

### Multi-partition

MVP analyses the **first** NTFS volume found. If the image has more NTFS
volumes, a `DISK`/`WARNING` Finding says how many were skipped (they are not
silently ignored).

### Findings this stage (summary only)

- `DISK`/`INFO`: `"found 45,231 MFT entries (312 marked deleted)"`,
  `"found 87 Prefetch entries (most recent: CHROME.EXE at …)"`,
  `"found 12 Run-key persistence entries (34 registry values total)"`
- `DISK`/`WARNING`: a failed sub-module, or other NTFS partitions skipped.

"This Prefetch has no matching MFT file", "this Run key points to a suspicious
path" etc. are **Stage 6/7**, not here.

### Timestamps — `app/core/timeutil.py`

`canonical_utc()` normalises every analyzer time (Windows `FILETIME`, unix
epoch, `datetime`, ISO string with `Z`/offset/naive) to the one
`YYYY-MM-DDTHH:MM:SS.ffffffZ` format used across RAM/Disk. Sentinels
(`≤ 1601`, `≤ 1970`, `0`, `N/A`) → `None` — a missing timestamp is never
fabricated. **Stage 5's Log analyzer must use this same helper** so Stage 6
timeline correlation can compare across sources without re-parsing.

### Test data — synthesized, format-valid

No real Windows disk image was available in this environment (no admin to read
`C:\Windows\Prefetch` or `reg save`; only Linux VM images). `tests/_synth_disk.py`
builds fixtures the *real* parsers accept:

- **`$MFT`** — hand-built FILE records (SI + FN + `$DATA`, valid fixup) →
  `dissect.ntfs`
- **Prefetch** — uncompressed SCCA v30 → the in-tree parser
- **Registry** — genuine `regf` hives via **`offreg.dll`** (`ORCreateHive` /
  `ORSaveHive`, no admin) → `regipy`

Later additions: `tests/_synth_ext.py` (a format-valid ext4 volume),
`tests/_synth_ewf.py` (EWF1 segment sets with `next`/`done` chains and a stored
MD5), and **reality-derived fixtures** in `tests/fixtures/disk/` from the public
NPS `nps-2008-jean` image: its real MBR + NTFS boot sector, and real XP (v17)
Prefetch files with expected values cross-checked against `windowsprefetch`.

**Real-image validation: done.** `tests/test_disk_integration.py`
(`@pytest.mark.integration`, image paths from `CORTEXDF_TEST_DISK_IMAGE` /
`_WINDOWS_IMAGE` / `_EXT_IMAGE`) runs the full app pipeline on real images. On
`nps-2008-jean` (Windows XP, 10 GiB, split E01): 32,834 `$MFT` entries, 126
Prefetch entries, 121 registry values (4 Run keys) from SOFTWARE and three
users' `NTUSER.DAT`, and the media MD5 through the E01 reader equals the one
stored in the image. On a real bare ext4 image: the file listing, and no
Windows-module noise.

---

## Log Analyzer (Stage 5)

Windows Event Log + Sysmon (both EVTX) + the Windows Firewall log. Same shape
as Disk: three sub-modules (`windows_events`, `sysmon`, `network`) run under
**one** `analysis_guard`, each with its own `Analysis_Runs` row, independent
failure, all writing into **one** `Log_Events` table (Stage 6 queries one
place instead of three).

### Library — `dissect.eventlog`, not `python-evtx`

`python-evtx` installs cleanly but **raised `KeyError` on BinXML variant types
present in real modern EVTX** (a Windows 11 `System.evtx`). `dissect.eventlog`
parsed 6,000 real records with zero errors and returns a flat dict per record
(`<System>` envelope + `<EventData>` already merged) — exactly the shape
Sysmon's rich structured fields need. `app/core/evtx_reader.py` is the only
place that library is touched; parsers work on the dict it yields.

### Log evidence can be several files — folder → zip

Unlike RAM/Disk (one image), Logs evidence is naturally several files
(`System.evtx`, a Sysmon export, `pfirewall.log`). Rather than change the
Stage 2 importer's "one hashed original" invariant, **`EvidenceImporter` now
accepts a directory as `source_path`**: it zips the directory (read-only, into
a private temp file) and runs the zip through the *exact same* copy→hash→
read-only pipeline as any other file. One hash, one read-only original, same
as always — `file_name` becomes `<dirname>.zip`, `source_path` (audit) is the
original directory. `LogArtifacts` transparently extracts a `.zip`
`stored_path` before looking for `.evtx`/firewall-log files. The Import
Evidence dialog gained a **Browse folder...** button alongside **Browse
file...**. This is additive — Stage 2/3/4's single-file import path and tests
are unchanged (verified: all still pass).

### Windows Firewall log — `pfirewall.log` only

The W3C extended format (`#Fields:` header, whitespace-separated columns).
Other network-log formats (pfSense, generic syslog exports) are **out of
scope**. `#Time Format:` may be `UTC` or `Local`; `Local` is genuinely
ambiguous (whose local time — the examiner's or the source machine's?), so it
is passed to `canonical_utc(naive_tz=<analysis host's current UTC offset>)`
and the header value is kept in `details.time_format_header` rather than
silently assumed to be UTC.

### Rule matching — deterministic, in scope this stage

Unlike RAM/Disk (heuristics deferred), exact event-ID/channel matching is
in-scope per the brief. Every rule was checked against **current**
documentation before being written (schemas vary by Windows version / audit
policy) — sources in `app/core/log_rules.py`'s docstring:

| Rule | Match | Severity |
|---|---|---|
| Failed logon | Security 4625 | WARNING |
| Service creation | System 7045 (Service Control Manager; logged by default) or Security 4697 (needs advanced audit policy, off by default) | INFO |
| PowerShell execution | PowerShell/Operational 4104, or Sysmon Event ID 1 with `Image` ending `powershell.exe`/`pwsh.exe` | INFO |
| Scheduled task creation | Security 4698, or TaskScheduler/Operational 106 | INFO |
| Security tool disabled | Defender/Operational 5001 / 5010 / 5012 | WARNING |

7045 and 4104 were confirmed against **real exported logs** from this machine
during development (never committed — see Privacy above); 4625/4698/106/
5001-5012 against current public documentation (linked in the source). Each
rule Finding's `details` carries `log_event_ids` (+ a capped preview of
`{log_event_id, windows_event_id, timestamp, summary}`) so the investigator
jumps straight from the Finding to the source rows — see below.

### Finding → source-event linking (the pattern Stage 4 flagged as missing)

Every rule Finding stores the exact `Log_Events.id` values it matched.
`CaseManager.get_log_events(ids)` resolves them back to full rows; the UI
highlights matched rows in the events table. **This should be retrofitted onto
RAM/Disk** — see the flag list below; it wasn't done here first because Log's
rule matching is what actually produces "this finding came from these specific
rows" naturally, whereas RAM/Disk's Stage 3/4 findings are pure counts.

### Findings this stage

One `LOG`/`INFO` per completed module (`"parsed 41,679 Windows Events"`) plus
one Finding per rule that matched ≥1 time (title = `"<Rule>: N matching
event(s)"`, severity per the table above). No cross-source correlation, no
MITRE mapping — Stage 6/7.

### Real-log validation

Non-integration tests are 100% synthetic-fixture based (real EVTX binaries are
infeasible to hand-build, unlike `$MFT`/registry hives in Stage 4). The
`@pytest.mark.integration` test **was run** during development against real
local exports (`wevtutil epl`) — see "Running the tests" above: **41,679 real
Windows Events parsed with zero errors**, and the rule engine correctly
flagged a genuine pair of Defender "real-time protection disabled" events on
this machine. Sysmon (not installed here) and the firewall log (logging off by
default) correctly degraded to clean `WARNING`s rather than crashing.

> **On the event counts.** The figure varies with which channels you export —
> `41,679` was a `System`+`Application` export; a later re-run against a
> `System`-only export parsed `33,496`, also with zero errors. Both are valid
> real-data runs; the number is a property of the log set fed in, not an
> inconsistency.

---

## Network Analyzer (packet captures — the fourth evidence type)

The "Network Logs" evidence source of the original brief, built to the same
contract as the RAM / Disk / Log analyzers and integrated into every case-level
feature. Evidence type **`Network`** (migration 023 widened
`Evidence_Artifacts.evidence_type`); analyzer type / Finding category
**`NETWORK`**. Nothing about the RAM, Disk or Log analyzers changed.

### Step 0 — library choice and real ground truth

| Candidate | Result on this machine |
|---|---|
| **dpkt 1.9.8** | pure-Python wheel, no dependencies, installs cleanly. **Chosen.** |
| scapy 2.7.0 | pure-Python wheel, installs cleanly; ~4 s import. Identical packet / DNS / HTTP / SNI results, but **~16× slower** (5.7k vs 92k packets/s measured on the same 100k-packet capture). Used only as the independent cross-check. |
| pyshark | not used — it drives the external `tshark` binary, the same class of native dependency avoided for pyewf / pytsk3. |

One dpkt defect was found and worked around rather than accepted: its pcapng
reader applies the **first** interface's link type and timestamp resolution to
every packet. Wireshark's own `pcapng-example.pcapng` (Ethernet + Linux cooked)
comes out 453/631 packets mis-decoded. The file framing is therefore in-tree
(`app/core/pcap_reader.py`, per-interface table, reset per section) and was
verified frame-for-frame (count, bytes, timestamp to 1 µs) against scapy's
independent reader on all 25 real captures (7,860 frames, 25/25 identical).
dpkt does everything above the link layer.

**Real captures:** 25 public pcap / pcapng captures from the Wireshark
project's sample-captures page (two further downloads turned out to be
Microsoft Network Monitor files -- not pcap, out of scope) (HTTP, gzip / chunked HTTP, DNS, TLS incl. STARTTLS,
multi-interface pcapng, real nmap scans incl. `nmap -f` fragments, Teardrop
overlapping fragments, the `zlip` DNS-compression-loop exploit). 15 of them are
committed as fixtures (`tests/fixtures/network/`, SHA-256 in `PROVENANCE.txt`
and asserted by a test). Each was reviewed for personal data first, the five
that embed their own TLS key log decrypted to see what a reader could recover;
`smtp.pcap` was withdrawn because it holds a third party's real SMTP login and
mail (the review is recorded in `PROVENANCE.txt`). **A live-malware capture (e.g. malware-traffic-analysis.net)
was deliberately not downloaded**: its reconstructed objects are live malware
that this tool would write to disk. `tests/test_network_real_capture.py`
(`CORTEXDF_TEST_PCAP=…`, `-m integration`) runs the whole pipeline on one if
an investigator supplies it.

### Modules (one `Analysis_Runs` row each, independent failure)

The capture is read **once**; each packet goes to every packet module in turn,
each call guarded so an unexpected error disables that module only (a
`NETWORK`/`WARNING` Finding names it; the others complete). Memory is bounded
by concurrently open connections and the per-stream cap, not by capture size;
rows are written in short batches so the database is never locked for the
length of a read. Progress is reported in thousandths (a byte count of a
multi-GB capture would overflow a Qt signal's 32-bit int).

| Module | Table | What |
|---|---|---|
| `connections` | `Net_Connections` (+ `Net_Capture_Info` per file) | Zeek-style connections: 5-tuple (src = originator), first/last seen, packets + IP bytes each way, TCP state (`S0 REJ S1 SF RSTO RSTR OTH`, Zeek meanings), `direction_inferred` when no handshake was captured. Timeouts are Zeek's documented defaults (TCP 5 min, UDP / ICMP 1 min, close delay 5 s). IPv4 fragments reassembled; overlaps counted (first arrival wins). |
| `dns` | `Net_Dns_Queries` | One row per transaction: question, type, response code, answers (typed), `resolved_ips` (A/AAAA only). Port 53 UDP + whole messages over TCP. |
| `http` | `Net_Http_Requests` | Unencrypted HTTP/1.x on **any** port (recognised by the request line): method, Host, URI, User-Agent, status, body sizes and completeness. |
| `tls` | `Net_Tls_Handshakes` | ClientHello / ServerHello only: SNI, ALPN, offered and negotiated version, cipher. **Nothing decrypted.** Implicit TLS and STARTTLS (after a line break, an XML element, or PostgreSQL's SSLRequest). |
| `files` | `Net_Files` | HTTP request / response bodies. Rebuilt to `evidence/derived/network/<id>/files/` **only if every byte is in the capture**; gzip/deflate decoded (bounded); **stored neutralised** (`.cdfneut`, see below — never the raw bytes); `INCOMPLETE` (with the reason) / `NOT_SAVED` (hashed, e.g. an antivirus refused the write) otherwise. |
| `patterns` | Findings | Regular-interval connections and port-scan-shaped activity (below). |

### Reconstructed objects are stored neutralised (1.0.8, `app/core/carved_store.py`)

Found the hard way: an investigator analysed a ransomware capture
(`ransom_traffic.pcapng`) with 1.0.7. The analyzer rebuilt the downloaded
`safecrypt.exe` and wrote it to the case folder **verbatim** (the `.extracted`
suffix only stops a double-click); two seconds later Kaspersky flagged
CortexDF.exe as the process that had dropped it, killed it, and its rollback
later took the whole Windows session down (event evidence in the 1.0.8 commit
message). So a stored object is now a fixed header — magic `CDFNEUT1`, the
**original's** SHA-256 and length — followed by the original XOR-ed with a
64-byte keystream derived from that hash. No byte pattern of the original
survives on disk (a test checks an `MZ` header and the DOS-stub text are
absent), `read_original()` re-verifies the SHA-256 and refuses a damaged
object, and `Net_Files.sha256` stays the hash of the original — the value to
compare with threat intel. The original bytes come back only through **Files →
Export original…** (`CaseManager.export_network_object`), which warns, verifies
and records an `OBJECT_EXPORTED` chain-of-custody event. Objects stored raw by
1.0.7 and earlier still read and export.

### Application protocol per connection (1.0.8, migration 024)

`Net_Connections.app_protocol` says what ran over a connection and
`app_protocol_basis` says **why** — kept apart because they weigh differently
as evidence:

| Basis | Rule (first that applies) |
|---|---|
| `OBSERVED` | a TLS ClientHello was parsed on the flow → **HTTPS** if the server port is 443 or the ALPN offers HTTP (`h2`, `http/1.1`, …), else **TLS**; an HTTP request was parsed → **HTTP**; a DNS message was parsed → **DNS** |
| `PORT` | only a well-known port matched (`app/core/well_known_ports.py`, responder port first) — shown as “(port guess)” everywhere |
| `NONE` | neither; the protocol is left empty |

Classified in SQL from the rows already stored, after every run
(`NetworkRepository.classify_app_protocols`, idempotent); connections stored
by 1.0.7 are classified the first time they are shown. The Network panel's
**Protocols** tab lists, per protocol: connections, how many observed vs
port-guessed, packets, bytes, first/last seen; clicking a row filters
**Connections** to it. Connections has an *App protocol* column and *App
protocol* / *Basis* filters. On the committed captures: `pcapng-example.pcapng`
→ HTTPS 2 (observed 2; 453 packets, 335,532 bytes) + 1 unidentified;
`http2-16-ssl.pcapng` → HTTPS 2 (1 observed, 1 port guess);
`nmap_ACK_scan_on_port_80_2.pcap` → HTTP 2, **both port guesses** (a scan never
carries a request); `imap-ssl.pcapng` → TLS 1 observed (STARTTLS) + IMAP 1 port
guess; `dns.cap` → DNS 9 observed.

### Deterministic patterns — measurements, not verdicts

| Constant | Value | Source |
|---|---|---|
| `BEACON_MIN_CONNECTIONS` | 20 | RITA's published `DefaultConnectionThresh` |
| `BEACON_MAX_INTERVAL_CV` | 0.10 | std-dev of the gaps ≤ 10 % of their mean (scale-free) |
| `BEACON_MIN_MEAN_INTERVAL_S` | 1.0 s | excludes bursts of parallel connections |
| `PORT_SCAN_MIN_PORTS` | 15 | Zeek `scan.zeek` `port_scan_threshold` |
| `PORT_SCAN_WINDOW` | 5 min | Zeek `port_scan_interval` |

Port scans count **failed** attempts only (TCP `S0`/`REJ`, unanswered UDP), as
Zeek does — a client using many open services is not a scan. Each detection is
a `NETWORK`/`WARNING` Finding linked to its connection rows; the wording says
what automated software also produces the pattern.
**Honest limits:** no real beacon traffic exists in any available capture, so
the beacon thresholds are validated on constructed fixtures (true positive,
irregular true negative, exact boundaries) and on the real captures as true
negatives only. Beacons with more than ~10 % jitter, beacons inside one
long-lived connection, and slow / distributed scans are not detected.

### Integration

- **IOCs** — new `DOMAIN` type (DNS query names, TLS SNI, HTTP Host; case-folded,
  root dot dropped; reverse-lookup `.arpa` names and IP literals excluded).
  `IP_ADDRESS` also from both ends of every connection. Network IOCs keep their
  true `source_count` but link at most 200 earliest rows per table
  (`MAX_NETWORK_IOC_LINKS`). **Independence rule:** the `Net_*` tables count
  as ONE source for cross-source corroboration (a domain in a capture's DNS and
  TLS rows is one observation), in Python and in the two SQL counts.
- **Timeline** — DNS queries, HTTP requests and TLS handshakes are materialised
  (streamed in 5,000-row chunks). **Connection starts are not** — their count is
  set by whoever sends packets (the real nmap capture: 2,004 packets → 2,000
  connections in 34 s); they are served on demand by the Timeline's "Network
  connections" view, the $MFT decision.
- **Corroboration Search** — for T1059.001 / T1543.003 / T1547.001 / T1053.005:
  a host or IP written into the triggering command, seen as a DNS name / HTTP
  Host / SNI / connection destination; the persistence binary's name as an HTTP
  request file name or reconstructed object; PowerShell's own web User-Agent.
  Exact match, ±10 min, same as every other rule.
- **MITRE** — port-scan-shaped activity → **T1046 Network Service Discovery**
  (Discovery; its description names port scans — verified on attack.mitre.org,
  v3.2). Regular-interval connections are **not mapped** (T1071's description
  does not describe periodicity) — scored and shown as a note, like the
  psscan/pslist delta.
- **Risk Score** — `NETWORK_PORT_SCAN` 10, `NETWORK_BEACONING` 8, once per
  signal type.
- **Pivot Search** — new "Network" category over connections, DNS (incl. an
  exact match inside the resolved-address list), HTTP, TLS and reconstructed
  files.
- **Report** — a "Network analysis" section per capture (only for a case that
  has one; every other report is unchanged); one limitation updated (IOC types)
  and four added (what is decoded, reconstruction, pattern thresholds, the
  on-demand connection timeline).
- **Export / import** — the six tables travel in `.cortexdf` bundles;
  reconstructed files travel with the derived folder and are re-pointed.

### UI

"Network Analysis" tab on the evidence detail dialog: capture summary strip,
Findings zone (pattern Findings sort first), paged filterable Connections /
DNS / HTTP / TLS / Files tables (the neutral "known service" tag on
connections; a "Pattern-flagged only" filter), Runs / audit, and an "Open files
folder" button (the folder, never a file).

### Validation (real data, exact numbers)

- **Independent cross-check vs scapy** on the real captures: all 4 reconstructed
  HTTP objects byte-identical (SHA-256 + size, incl. gzip and chunked+gzip), all
  7 TLS handshakes identical (SNI / ALPN / offered versions), DNS question sets
  identical on 5 captures, capture framing identical on 18 captures.
- **Real nmap scan** (`nmap_standard_scan`): 2,004 packets → 2,000 connections →
  one port-scan-shaped window, 1,000 distinct ports, 2,000 failed attempts →
  T1046 + `NETWORK_PORT_SCAN`. **Eight real benign captures: zero pattern
  detections** (true negatives). `nmap -f` fragments reassembled (2 datagrams);
  Teardrop overlap counted (1); the `zlip` DNS exploit rejected as malformed.
- **The three real cases are unaffected.** On two copies of the encrypted
  production store (original only read; SHA-256 unchanged before and after):
  every pre-existing table byte-identical after migration 023 (Evidence_Artifacts
  9 rows, id counter 9 preserved), `integrity_check` ok, `foreign_key_check`
  empty, custody chain intact; correlation + risk rebuilt with the original code
  and with the new code give identical results for all three cases (timeline
  35,782 / 34,639 / 34,639, 5,100 IOCs each, risk 16 MODERATE, T1543.003, 79 key
  events). The real store is at migration 016: the next launch will apply 017–023.
- **Scale** (350,320-packet / 80.6 MB constructed capture: 15,000 HTTP downloads,
  a 60,000-probe scan, 40,000 DNS exchanges): analysis 50 s (~7,000 packets/s,
  pure Python), **peak RSS 112 MB**, 115,040 connections, 15,000 objects stored as
  4 files (content dedupe); correlation 16 s (55,000 timeline events, 20,007
  IOCs); deep page of the connections view 27 ms; pivot 1.5 s.

---

## Normalization + IOC Extraction + Timeline (Stage 6)

The integration stage: RAM, Disk and Log rows become cross-referenceable. Runs
**per case** (`CaseManager.build_correlation(case_id)` → `app/core/correlator.py`),
not per evidence — it reads every evidence item's Stage 3-5 results (archived
included) and rebuilds one shared timeline + IOC set. Case-level audit trail is
a `NORMALIZATION_STARTED` / `NORMALIZATION_COMPLETED` chain-of-custody pair plus
summary Findings; it does **not** use `Analysis_Runs` (that table is
per-evidence). Re-run is idempotent: derived rows are deleted and re-projected,
prior Stage-6 Findings superseded.

### `finding_sources` (migration 009) — generic Finding → source rows

`finding_sources(finding_id, source_table, source_row_id, added_at)`. Generalises
Stage 5's `details.log_event_ids` (which is **kept in parallel** — the Signal-A
row-priority UI reads it directly). The Log Analyzer writes both going forward; a
one-time SQL backfill (`json_each` over `details.$.log_event_ids`) covered
Findings already in the DB. Stage 7 risk scoring queries this to go from "why the
score" back to "which rows".

### `Timeline_Events` (migration 010) — the unified chronological view

One row per point-in-time event, projected from a source row by a
`TimelineProjector` (`app/core/timeline.py`). `timestamp` is canonical UTC
(string order = chronological) so cross-source comparison needs no re-parsing.
Materialised per case, **paginated** on read (`TimelineRepository.page/count`,
`TimelineFilters`) — it is the largest table in the system (35 k+ rows on the
real case). Projector decisions:

| Source | Projected as | Notes |
|---|---|---|
| `RAM_Processes` | `PROCESS_CREATED` @ `create_time`, `PROCESS_EXITED` @ `exit_time` | one event per *row* (pslist and psscan rows not merged — psscan-only rows are the interesting ones); matching `RAM_CommandLines` folded into the created event's `details`, no separate row |
| `RAM_Network_Connections` | `NETWORK_CONNECTION` per row | `created_time` is reliably populated (netstat); rows with no time skip the timeline but still feed IOCs |
| `RAM_Dlls` | **nothing** | ~15 k low-signal rows whose `load_time` ≈ host process create time — IOC extraction only |
| `Disk_MFT_Entries` | **nothing materialised** | 100 k–1 M rows × 4 MACB stamps. Exposed on demand instead: `CaseManager.mft_timeline_*` projects straight from `Disk_MFT_Entries` (4-way `UNION ALL` over the MACB columns) with pagination. All MFT data stays queryable — nothing hidden. UI: the Timeline tab's "Filesystem ($MFT, on demand)" view. |
| `Disk_Prefetch_Entries` | `PROGRAM_EXECUTED` per recorded run-time (≤8/entry) | |
| `Disk_Registry_Entries` | `REGISTRY_KEY_MODIFIED` @ `key_last_write` | |
| `Log_Events` | `LOG_EVENT` 1:1 | |

### `IOCs` + `ioc_sources` (migration 011)

`app/core/ioc_extraction.py`. Only types backed by real data:
`IP_ADDRESS` (RAM network + NETWORK log rows), `FILE_PATH`
(`RAM_Dlls.dll_path` all; `Disk_MFT_Entries.full_path` limited to executable /
script extensions — a deterministic volume-reduction rule, not detection),
`COMMAND_LINE`, `DLL_NAME`, `REGISTRY_PERSISTENCE_VALUE` (Run/RunOnce keys).
`DOMAIN` (from packet-capture DNS / TLS / HTTP -- see "Network Analyzer") and
`IP_ADDRESS` from capture connections were added with the Network Analyzer.
**No `FILE_HASH`** (reconstructed HTTP objects are hashed in the Network results,
but hashes are not IOCs) — a natural future extension. Deduped by `(case_id, ioc_type, value)`
with `first_seen`/`last_seen`/`source_count` rolled up; `ioc_sources` links every
contributing row (same shape as `finding_sources`).

### The one correlation Finding (deterministic)

When an IOC's contributing rows span **more than one source table type**, a
`Finding(category=IOC, severity=WARNING)` — e.g. *"IOC corroborated across
sources: 203.0.113.5 seen in RAM network connections and Windows Firewall log"*.
A factual cross-source count, not a maliciousness judgement (that's Stage 7); it
fits the "deterministic signals only, no heuristics" rule for these stages.
Linked via `finding_sources` to the contributing rows. Plus the two summary
Findings (`Normalization: built N…`, `IOC extraction: found N…`).

### UI — case-level (new "Timeline" and "IOCs" tabs on `CaseDetailView`)

- **Timeline** (`app/ui/timeline_panel.py`): a "Build / Rebuild" button, the
  correlation `FindingsSection` beside a **paginated** `ResultsTable` (`pager=`
  callback → SQL `LIMIT/OFFSET`; Prev/Next; filter by view / event type / source
  / evidence / free text). Deep-page reads are O(page) (0.003 s at offset 20 k on
  the real case).
- **IOCs** (`app/ui/ioc_panel.py`): filterable IOC list with double-click
  drill-through to the raw contributing source rows (via `ioc_sources`).
- `ResultsTable` gained an optional `pager` mode (additive — non-paged callers
  unchanged); `FilterBar` gained `choices()`.

### Real-data validation

`build_correlation` on the real recovered case: **35,782 timeline events** from
35,282 source rows and **5,100 unique IOCs** (56,124 source links) in **~2 s**;
0 cross-source correlations (that RAM + Windows-event-log dataset has no
overlap — the correlation Finding is covered by `tests/test_correlator.py` with
a synthetic cross-source scenario). 40 new Stage-6 tests.

---

## MITRE ATT&CK Mapping + Risk Scoring (Stage 7)

The first stage with **investigative judgement logic** — after six stages of
deferring it. Both are rule-based, fully explainable, case-level, rebuilt on
demand (`CaseManager.compute_risk(case_id)` → `app/core/risk_engine.py`), and
audited by a `RISK_SCORING_STARTED` / `RISK_SCORING_COMPLETED` custody pair (no
`Analysis_Runs` row — not evidence-specific). Recompute supersedes prior Stage-7
Findings and rebuilds `MITRE_Mappings` / `Risk_Scores` for the case.

### MITRE mapping (`MITRE_Mappings`, migration 012) — `app/core/mitre.py`

A **small, explicitly limited** table. Every technique ID was verified against
current attack.mitre.org (v17-era pages, "Last Modified: May 2026") — not
recalled:

| Deterministic signal | Technique | Tactic(s) |
|---|---|---|
| `powershell_execution` rule Finding | **T1059.001** Command and Scripting Interpreter: PowerShell | Execution |
| `scheduled_task_created` rule Finding | **T1053.005** Scheduled Task/Job: Scheduled Task | Execution, Persistence, Priv. Esc. |
| `security_tool_disabled` rule Finding | **T1562.001** Impair Defenses: Disable or Modify Tools | Defense Evasion |
| `service_created` rule Finding | **T1543.003** Create or Modify System Process: Windows Service | Persistence, Priv. Esc. |
| `REGISTRY_PERSISTENCE_VALUE` IOC (Run/RunOnce) | **T1547.001** Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence, Priv. Esc. |
| Failed-logon **threshold** (see below) | **T1110** Brute Force *(parent — sub-technique not determinable from counts)* | Credential Access |

**Not mapped:** the psscan/pslist discrepancy → no specific technique (a
process-count delta does not identify T1055/T1014 — that would be speculative
attribution). It contributes to the risk score and is surfaced as a plain text
note only.

**Brute Force is a threshold, not 1:1 with a single 4625.** `mitre.py`:
`BRUTE_FORCE_MIN_FAILURES = 5` within `BRUTE_FORCE_WINDOW = 10 minutes`, all
sharing one of `IpAddress` / `WorkstationName` / `TargetUserName`. Deterministic
sliding-window sweep. Chosen to match common SOC thresholds and stay
conservative (scattered password typos across a day won't trigger).

### Risk scoring (`Risk_Scores` + `Risk_Score_Components`, migration 012) — `app/core/risk.py`

Additive point model, **framed everywhere as a prioritisation aid, not a
verdict** (the disclaimer string lives in `risk_engine.DISCLAIMER` and is shown
next to the number in the UI, in the `QMessageBox`, and in the summary Finding).
Every component carries a human `reason` and a link to the Finding / IOC / MITRE
mapping (+ `source_table` / `source_row_id` where available). Weights are in a
documented table in `risk.py` — arbitrary by nature, and stated as such:

| component | pts | notes |
|---|---|---|
| `SECURITY_TOOL_DISABLED` | 25 | Defender turned off — rare, strong signal |
| `CROSS_SOURCE_IOC` | 20 ea, cap 40 | Stage-6 correlation Finding |
| `BRUTE_FORCE` | 15 | 4625 cluster meeting the T1110 threshold |
| `REGISTRY_PERSISTENCE` | 10 ea, cap 30 | per Run/RunOnce IOC |
| `PROCESS_HIDING_DISCREPANCY` | 8 | psscan > pslist (ambiguous) |
| `POWERSHELL_EXECUTION` / `SCHEDULED_TASK` | 8 | rule Finding present |
| `SERVICE_CREATION` | 5 | rule Finding present — not scaled by count |
| `MITRE_TECHNIQUE` | 3 ea, cap 15 | per distinct technique — specificity bonus |
| `RECENT_PERSISTENCE_ACTIVITY` | 5 | a persistence mapping with a *plausible* timestamp within 30 d of the newest plausible case event |

Rule-derived components (the log rules + `PROCESS_HIDING_DISCREPANCY`) score
their weight **once per signal type** — a case with a duplicate evidence import
raises the same rule Finding twice but that is one signal.

Bands (qualitative label only, deliberately **not** "critical"): `0–14 LOW ·
15–39 MODERATE · 40–74 ELEVATED · 75+ HIGH`.

### Timestamp sanity-bound (the Stage-6 data-quality issue)

`canonical_utc` floors at 1970 but not the far-future garbage in real
`RAM_Dlls.load_time` (2164–2937). New `timeutil.is_plausible_timestamp(value,
*, now, future_margin=2 days)` / `plausible_or_none`. The risk engine's activity
window and its `RECENT_PERSISTENCE_ACTIVITY` component use only plausible
timestamps; `summary.dropped_timestamps` counts the ignored ones (85 on the real
case).

### UI — the case-level "Risk & MITRE" tab (`app/ui/risk_panel.py`)

Compute/Recompute button (case lock `"risk:<id>"`), a **prominent score banner**
(big number + band colour + the disclaimer in a bordered box right beside it,
always visible), the shared `FindingsSection` for the RISK/MITRE summary
Findings, and a two-tab `ResultsTable` split — "Score breakdown" (points /
component / reason / links, double-click → evidence) and "MITRE ATT&CK"
(technique / name / tactic / rationale / trigger, double-click → evidence).

### Real-data validation

`compute_risk` on the real case: **score 16 (MODERATE)** in 0.13 s — components
`PROCESS_HIDING_DISCREPANCY +8` (deduped across the two RAM imports),
`SERVICE_CREATION +5`, `MITRE_TECHNIQUE +3`; **1 ATT&CK mapping** (T1543.003 from
the 79 service-creation events); **85 implausible timestamps ignored**; recompute
deterministic (16 == 16). An honest, non-alarmist result for a case with a
service install and a process-count discrepancy. 34 new Stage-7 tests.

### Attack-chain reconstruction — the "Attack chain" sub-tab (`app/core/attack_chain.py`, `app/ui/attack_chain_view.py`)

A **pure read/aggregation layer** over what Stage 7 already produced — no new
table, no new heuristic, no change to how `MITRE_Mappings` or `Risk_Scores` are
computed. Computed on demand by `CaseManager.attack_chain(case_id)`, so it is
exactly as fresh as the Risk Score.

- **Nodes.** One per `MITRE_Mappings` row. Its trigger `finding_id` / `ioc_id`
  resolves through `finding_sources` / `ioc_sources` to `(source_table,
  source_row_id)` pairs; each pair's timestamp comes from `Timeline_Events`, or
  — for rows never materialised there (`Disk_MFT_Entries`), or a row whose time
  failed to parse, or a Run key with no `key_last_write` — from a direct
  source-table read. A node's time is the **earliest** among its contributing
  rows. Brute-Force (T1110) mappings carry no `finding_id`/`ioc_id`; their
  cluster window is recovered from the rationale text (canonical-UTC strings).
- **Corroboration score** (Step B). Distinct broad source categories backing the
  node — `RAM` / `DISK` / `LOG` — counted 1–3 and labelled *Single-source* /
  *Corroborated (2 sources)* / *Strongly corroborated (3 sources)*. A factual
  count of independent agreement, **rendered with its own neutral badge (filled
  dots), never a severity colour.**
- **Order + gap** (Step C). Nodes sorted by earliest time; each shows the plain
  interval from the previous one (*"6 days later"*) so a large gap is visible.
- **Summary** (Step D). Distinct tactics, total span, and how many nodes fall in
  each corroboration tier.
- **Framing rule, enforced in every string:** chronological sequence, never
  causation ("then", "N days later" — never "led to" / "resulting in"). A
  persistent disclaimer sits at the top, same treatment as the Risk Score's.
- **Scored-but-unmapped signals** (e.g. the psscan/pslist discrepancy, a
  cross-source IOC correlation) appear in a small separate notes list beside the
  chain, not as nodes.
- **Thin/empty states are deliberate:** a one-node chain still shows its badge
  and framing; a zero-node case shows *"No MITRE-mapped signals found in this
  case yet."*, not a blank panel.

Every MITRE mapping in the current pipeline is triggered by a **single-source**
finding or IOC, so the *trigger's own* source diversity is always 1. The
corroboration search below is what can raise it.

**Real-data:** `CASE-2026-0001` renders as **one step** — T1543.003 (Persistence,
Privilege Escalation), earliest signal `2025-12-24T17:27:28Z`, *Single-source*,
79 triggering log rows — plus one note (`PROCESS_HIDING_DISCREPANCY`, +8, maps
to no technique). `CASE-2026-0002` renders the clean zero-node state. 34 tests.

### Corroborating-evidence search (`app/core/corroboration.py`, `app/db/repositories/corroboration_repository.py`)

An **additive, clearly-separated** second evidence category. It does **not**
change how `MITRE_Mappings` are created (Stage 7 rules untouched) or what counts
as a node's *triggering* evidence (`finding_sources` / `ioc_sources` stays the
source of truth). It adds: for a node, take the identifying artifact from each
triggering row and **deterministically search the other analyzers' tables for
that exact value within `CORROBORATION_SEARCH_WINDOW = ±10 minutes**` of the
triggering event. Exact-match only (values normalized through the same
`pivot_search.normalize_pivot_value`); no fuzzy / probabilistic matching, no
"how similar" scoring. Read-only.

**Step-0 audit — which of the 6 techniques get a rule:**

| Technique | Search key | Rule |
|---|---|---|
| **T1059.001** PowerShell | `powershell.exe` / `pwsh.exe` (the rule's own identifier); Sysmon EID 1 `details.Image` | ✅ — RAM_Processes / RAM_CommandLines / Disk_Prefetch / Disk_MFT / Sysmon `Image` |
| **T1543.003** Service creation | EID 7045 `details.ImagePath` → exe/`.sys` basename + full path | ✅ |
| **T1547.001** Registry persistence | the IOC `value` (Run-key target path) | ✅ |
| **T1053.005** Scheduled Task | `<Command>` parsed from EID 4698 `TaskContent` XML | ⚠️ conditional — EID 106 has no action path → honest no-op |
| **T1562.001** Defender disabled | none — 5001/5010/5012 carry no process/image/actor artifact | ❌ no rule |
| **T1110** Brute Force | none — a 4625 burst is fundamentally log-only | ❌ no rule |

A technique with no rule keeps its existing single-source behaviour exactly.

- **`ChainNode.corroborating_evidence`** is a **separate list** from
  `contributing_rows` (the trigger). The **corroboration score** is the union of
  RAM/DISK/LOG categories across *both* — it rises only when the search finds
  independent evidence in a category the trigger did not already cover.
- **Every corroborating match must be time-bounded.** Tables with a real
  timestamp column are gated in SQL; `RAM_CommandLines` (no independent time) is
  gated by its owning process's `create_time`. A row that can't be placed in the
  window is not "time-proximate" and does not corroborate.
- **Bounded:** a rollup Finding can name dozens of triggering rows (the real
  service-creation Finding covers 79 installs over 8 months); the earliest
  `MAX_TRIGGER_ROWS_SEARCHED = 30` by time are searched.
- **UI:** the expanded card shows two labelled sub-sections — *"Triggering
  evidence — the rows the detection is based on"* and *"Additional evidence found
  nearby (±10 minutes)"* with the line *"Found by searching other evidence
  sources for a matching artifact within the time window — not part of the
  original detection."* Never merged. The `CHAIN_DISCLAIMER` gained a sentence
  reinforcing that search matches are circumstantial. The chain build (now
  including this search) runs on a background `QThread`.
- **Real-data outcome on `CASE-2026-0001`:** the T1543.003 node's search runs
  over the earliest 30 service-creation events and finds **0 in-window matches**
  — the RAM snapshot (Aug 2026) is 45+ days from every service install — so the
  score **stays 1**. That is the correct, honest result: a July service install
  and an August memory image are not time-proximate corroboration. Score rising
  1→2/3 is covered by synthetic tests (`test_corroboration_search.py`).
- 22 new tests; `attack_chain` on the real case ≈ 1.0 s (background thread).

---

## Pivot Search — cross-reference any value across the case (`app/core/pivot_search.py`, `app/db/repositories/pivot_repository.py`, `app/ui/pivot_dialog.py`)

Right-click any value shown anywhere in the app → **"Investigate … across this
case"** → one grouped view of every other place that *exact* value appears: RAM /
Disk / Log source rows, IOCs, Findings, Timeline events, MITRE mappings, Risk-Score
components. **Strictly read-only**, **no schema change**, no fuzzy matching.

### One normalization function

`normalize_pivot_value(value, kind=None)` is the single comparison key used by
**every** match on both tiers: strips whitespace + one layer of surrounding
quotes; for path/name/text kinds case-folds (Windows values are
case-insensitive) and, for paths, folds `/`→`\`, collapses repeats, drops a
trailing separator; addresses are only trimmed (an IPv6 zone id survives).
Minimum searchable length **3** (`MIN_PIVOT_LENGTH`) — a deterministic guard, not
a judgement call; the `details`-JSON substring probe needs 4.

Step-0 audit turned up that **`IOCs.value` is not stored normalized** — 285
`FILE_PATH` and 136 `DLL_NAME` case-variant collisions live as separate rows —
so Tier 1 matches IOCs by *normalized* value (a ~5k-row scan, a few ms) and
unions the `ioc_sources` of *all* variants, not by a naïve `value = ?`.

### Two tiers, one result structure

- **Tier 1 (IOC fast path):** normalized value → matching `IOCs` rows → their
  pre-computed, indexed `ioc_sources` (batched, capped per table).
- **Tier 2 (scoped field scans):** an explicit, documented **searchable-fields
  list** per source table (`SEARCHABLE_FIELDS`) — process/DLL/file names, paths,
  command lines, addresses, registry key/value, log user/host/provider; numeric
  ids, offsets, ports, hashes and enum columns are deliberately excluded. Each
  is an exact `LOWER(TRIM(col)) = ?` scan bounded by `LIMIT 51`; the
  `Log_Events.details` JSON blob gets a bounded `instr()` **exact-substring**
  (not pattern, not fuzzy) probe; `Disk_MFT_Entries` path search rides the
  existing `idx_disk_mft_name` (match basename via index, filter `full_path` in
  Python) so it stays fast at 1M rows.

Both tiers produce the same `PivotMatch` — the UI never knows which answered.
Every match is labelled with **which field matched** ("matched as `process name`
in `RAM_Dlls`") and, if it came via the IOC path, "via IOC #N". Derived
categories (Findings / Timeline / MITRE / Risk) are **structural joins** off the
matched primary rows — no title/summary text matching.

### Capping

50 rows shown per category; a category that hit a field cap is flagged
**"50+ … refine with a more specific value"** rather than silently truncated. The
reported count is exact for structurally-joined categories and shown as `50+`
for capped scans (it does not invent a precise remainder).

### UI — one shared mechanism

The context-menu action lives on the shared `ResultsTable` base widget plus a
module-level handler that `MainWindow` registers once → it appears on **every**
table in the app (Processes, Network, DLLs, CmdLines, MFT, Prefetch, Registry,
Log Events, Timeline, IOCs, Risk breakdown, MITRE) with zero per-panel wiring.
The risk / attack-chain drill-through `_EvidenceDialog` gets "Investigate
selection" on its text — so **attack chain → notice something → pivot** is one
flow. Results open in a non-modal `PivotDialog` whose own tables carry the same
menu, so **chained pivoting** just works; each dialog is independent.
`PivotWorker` runs the search on a background `QThread`.

### Real-data validation & performance

On `CASE-2026-0001` (33k `Log_Events`, 30k `RAM_Dlls`, 35k `Timeline_Events`, 5k
`IOCs`): pivot on **`AnyDesk.exe`** (a remote-access tool) → **~410 ms**, surfaces
the RAM command lines, the `DLL_NAME` IOC, the `Log_Events` rows that name it in
`details`, and the timeline events. `advapi32.dll` / a full DLL path correctly
match all case-variants. Worst case (a value matching nothing → every field
scans to the end) is **~55 ms on 33k log rows** in isolation, **~325 ms** across
the whole real DB. The MFT path search stays flat at 20k synthetic rows (indexed
basename lookup). All on a background thread — the UI never blocks. 51 new tests.

**Flags / coverage left out (deliberate):**
- `Log_Events.summary` (a formatted sentence) is not searched — exact match on it
  is meaningless; the structured columns + the `details` substring probe cover
  the real pivot cases.
- A category derived from a **capped** scan (e.g. Timeline off 50 capped Log
  rows) can undercount — the parent category shows `50+` to signal "refine".
- The `details` substring probe is the one bounded full-scan on a large table
  (~60 ms worst case on `Log_Events`); acceptable on a background thread, and it
  is exact-substring, never a pattern.

---

## AI Case Explanation — optional local-Ollama narration (`app/core/ai_explanation.py`, `app/core/ollama_client.py`, `app/db/repositories/ai_insights_repository.py`, `app/ui/ai_explanation_panel.py`)

The original architecture named an "AI Explanation" module and an `AI_Insights`
table; they were not built across the eight core stages. This adds them as a
**strictly optional aid**. It **narrates already-computed structured data**
(Attack Chain, Risk Score, MITRE mappings) into readable prose with a **local
Ollama model**. It does not analyse raw evidence, makes no new determination,
and is labelled everywhere as an AI-generated summary — never a Finding, never
evidence.

### Data never leaves the machine (hard rail)

`OllamaClient` refuses at construction to talk to anything but a **loopback
address**. `endpoint_is_local()` resolves the configured host and requires every
resolved address to be a loopback IP; a non-local endpoint raises
`NonLocalEndpointError` unless the operator sets the deliberate, clearly-named
`CORTEXDF_ALLOW_REMOTE_OLLAMA=1`. There is no cloud/hosted fallback. The client
is stdlib `urllib` only — no new dependency — and a fast `socket` pre-check
keeps the "is Ollama there?" probe to well under a second even when the port is
refused. Tested: `tests/test_ai_explanation.py` asserts `10.0.0.5`,
`ollama.example.com`, `192.168.1.20`, `169.254.1.1` and an HTTPS cloud host are
all rejected by default and accepted only with the explicit override.

### Grounding (enforced in the prompt)

The model sees **only** a structured payload assembled in
`build_case_summary_input` / `build_attack_chain_input` from typed objects:

- **Case summary** — the Risk total + band + the full component breakdown *with
  reasons*, the findings counts by severity and category, and the mapped ATT&CK
  techniques. No finding titles, no `details` JSON, no rows.
- **Attack-chain narrative** — per step: technique, tactic, timestamp,
  gap-from-previous, corroboration count/label, the one-line `MITRE_Mappings`
  rationale, and the *count* of triggering source rows (never their content).
  Any corroboration-search matches are summarised at artifact level
  (field + value + table + time), which is what makes corroboration
  narratable — never the raw row.

`render_prompt` emits a fixed instruction plus the payload **verbatim** as a
`json` block, and `AI_Insights.input_data_hash` is the SHA-256 of exactly that
payload, so any narrative can be checked against precisely the data it was
given. `AI_SYSTEM_PROMPT` repeats the Attack Chain's *"sequence, not causation"*
discipline verbatim and forbids the model from inventing facts, asserting
causation between steps, making attribution/intent claims, or padding a thin
case with speculation.

### Bounded generation (1.0.8)

A narration runs on a background `QThread` (`AiExplanationWorker`, started
through `thread_registry` like every worker) and is bounded four ways:

- **Cancellable** — the progress dialog has a Cancel button, and app exit
  calls `thread_registry.cancel_all()` before joining workers. A `CancelToken`
  closes the HTTP socket at the OS level, which wakes a read blocked on the
  model (prompt evaluation took 23 s in a real run) — `shutdown()` alone does
  not on Windows. Tested against a local fake Ollama: < 1 s.
- **Total deadline** (`generate_deadline`, 600 s) as well as the per-read
  timeout (120 s) — a stream that keeps trickling tokens never hit the old
  per-read-only limit.
- **Response cap** — `num_predict` 700 tokens, backstopped by 20,000 characters.
- **Prompt fits the context** — the model runs with an explicit
  `num_ctx` 4096; `fit_payload()` halves the largest list in the payload until
  the prompt is ≤ 8,000 characters and records what it left out
  (`omitted_for_length`) in the payload itself, so the stored input hash covers
  exactly what was sent. Before, an over-long prompt was cut by Ollama silently,
  from the front.

### `AI_Insights` table (migration 015)

`insight_id`, `case_id`, `scope` (`CASE_SUMMARY` / `ATTACK_CHAIN`), `model_name`,
`model_version` (the Ollama tag, e.g. `llama3.2:3b`), `generated_at`,
`input_data_hash`, `generated_text`, `human_reviewed` (default 0),
`human_reviewed_at`, `human_reviewer_note`. **Append-only** like the rest of
CortexDF — a regeneration writes a new row; the only mutable columns are the
three human-review fields, so an unreviewed narrative is always visibly
distinct from a reviewed one.

### UI

A fourth tab on "Risk & MITRE", **alongside** the deterministic Score
breakdown / MITRE / Attack-chain views, never replacing them (tab 0 stays the
default). A scope selector + "Generate AI Explanation" button run an
`AiExplanationWorker` `QThread` behind the shared `run_job` progress dialog
(the token stream drives the bar; the label warns that local generation can
take ~20–90 s). The result renders in a bordered **"AI-Generated Explanation"**
panel with the model + version + generation timestamp + input-data hash right
beneath the header, a persistent *"This is an AI-generated summary … not itself
a Finding or evidence. Verify against the underlying data."* note, a
**"Mark as reviewed"** control that records who/when, and a "Previous:"
dropdown of prior generations. If Ollama is not detected the tab still loads,
the button is disabled, and a one-line setup note explains how to install it —
**every other part of the app is unaffected** (regression-tested).

### Model choice — expected, not measured here

Ollama is **not installed on the development machine**, so this feature was
built and tested entirely against a stubbed client and could not be
latency-profiled here. The default is **`llama3.2:3b`** (≈2 GB), overridable
with `CORTEXDF_OLLAMA_MODEL`; `pick_model()` falls back through a small-first
preference list (`llama3.2:1b`, `qwen2.5:3b`, `phi3.5`, `gemma2:2b`, …) to
whatever the server actually has. The reasoning: a forensic workstation is
typically RAM-constrained and GPU-less, and this is a **narration** task (restate
structured data), not a reasoning task — a 3B-class instruct model on CPU
generates a ~200-word paragraph in roughly 20–40 s, which is usable behind a
progress dialog; an 8B model works but pushes CPU waits toward 1–2 minutes and
competes with the app for memory. A real end-to-end check lives in
`tests/test_ai_explanation.py::test_real_ollama_end_to_end`
(`@pytest.mark.integration`, skipped unless a local Ollama with a pulled model
is present).

### Out of scope

No chat interface, no open-ended Q&A, no model analysis of raw evidence, no
automatic model download, no cloud fallback.

---

## Report Generator (Stage 8, Part A)

One versioned HTML report per case, from a Jinja2 template
(`app/report_templates/case_report.html.j2`), written to
`data/<case_id>/reports/` and logged in `Reports` (migration 013). Reports are
**never overwritten** — each `CaseManager.generate_report(case_id, fmt=…)` call
writes a new timestamped file and a new row, and appends a `REPORT_GENERATED`
custody event. `app/core/report.py` (`ReportGenerator`) only reads — it takes
the `CaseManager` and reuses every existing read facade.

**PDF (1.0.9, `app/core/report_pdf.py`):** the same template renders a PDF
variant (`mode="pdf"`) that Qt's own rich-text engine lays out and `QPdfWriter`
writes — no new native dependency. WeasyPrint (deferred until 1.0.9) needed
native Pango/cairo/GTK libraries; QtWebEngine's `printToPdf` was ruled out
because it starts a Chromium subprocess and adds 100+ MB — exactly the kind of
behaviour the endpoint antivirus reacted to. Qt's engine supports a subset of
HTML/CSS (tables, colours, fonts, cell borders, images, page breaks; no flex,
grid or CSS variables), so the template uses only that subset. The PDF is A4
with fixed margins, embedded fonts (vector text), a running header (report
title + case ID, case title) and footer (generation time, "Page n of N") on
every page. Qt paginates tables line by line, so a row could start at the foot
of one page and end on the next; `render_pdf` lays the document out, splits any
table in the HTML before the first straddling row (re-opening it on the next
page with the same `<thead>`), and repeats until no row straddles — a page
boundary always falls between rows. The icons are the report's SVG icons
rasterised at 300 dpi (the bundled `qsvg` image plugin). On the offscreen Qt
platform (tests, headless self-test) Qt has no fonts at all, so Segoe UI /
Consolas are registered from `%WINDIR%\Fonts`. A PDF generation writes
`<base>.pdf` and its `<base>.html` twin; the `Reports` row and the
`REPORT_GENERATED` custody event name the PDF and its page count. A PDF that
cannot be produced is an error shown to the investigator, never a silent
fallback to HTML.

**Report look (1.0.9):** a summary block at the top (case, risk score and band,
evidence items, key findings by severity, IOCs, timeline events, chain of
custody), then numbered sections, each with a small line icon; colours are the
app's own light-theme palette (`app/core/report_style.py`, pinned to
`app/ui/theme.py` by a test). Severity is always an icon *shape* — octagon
(critical), triangle (warning), circle (info) — **plus** its text label, so a
grayscale print loses nothing. No emoji anywhere (a report may be read by
management, counsel or a court, and emoji glyphs depend on the reader's fonts).
The HTML stays one self-contained file with the icons inlined as SVG.

**Report sections** (per the brief): case summary + custody-chain state; evidence
with full verification history — **a past `VERIFICATION_FAILED` is shown, not
hidden** (the real incident on `CASE-2026-0001` appears in its report); "what was
run" = `Analysis_Runs` (per-evidence) unioned with the `NORMALIZATION_*` /
`RISK_SCORING_*` custody events (which have no `Analysis_Runs` row); findings
grouped by severity then category; IOCs split into **cross-source-corroborated**
(has a Stage-6 correlation Finding) vs single-source (a high `source_count` alone
is *not* "cross-source" — it's often one DLL in 500 processes); a **bounded**
timeline excerpt (every finding-linked event + a capped chronological sample,
with the full count and a "not reproduced here" note — the real timeline is
35 k rows); MITRE mappings framed as "from the deterministic signals present,
not comprehensive coverage", with the unmapped psscan/pslist signal as a note;
the Risk Score with `risk_engine.DISCLAIMER` **verbatim** in a bordered box right
beside the number; a **real** limitations list (EWF2/virtual-disk containers,
filesystems other than NTFS/ext, single-partition NTFS,
fixed registry key set, no FILE_HASH IOCs, Volatility symbol dependency,
…); and a snapshot-provenance section recording `risk_computed_at` /
`correlation_built_at` and whether `risk_is_stale` / `correlation_is_stale` was
true at generation — **a stale report says so** in a red banner at the top and
in the `Reports.was_stale` column.

**UI:** the case-level "Report" tab (`app/ui/report_panel.py`) — **Generate HTML
Report** and **Export as PDF** side by side, the staleness warning before
generation, a `ResultsTable` of prior versions (never removed), and an Open
action (`QDesktopServices` → default browser / PDF viewer).

### Real-data validation

`generate_report` on the real case after a full Stage 6+7 run: **~0.3 s**,
~150 KB HTML, contains the disclaimer verbatim, the past `VERIFICATION_FAILED`
events, the MODERATE score + T1543.003 mapping, and the bounded 35 k-event
timeline excerpt. Making the data stale (a later `Analysis_Runs.finished_at`)
correctly flips `was_stale` and injects the top-of-report warning. Volume test
(8 k synthetic timeline rows) generates in < 1 s with a bounded HTML. 16 new
Stage-8A tests.

---

## Export / Import — `.cortexdf` bundles (Stage 8, Part B)

`cryptography` 50.x installs from a prebuilt wheel (no native build) — AES-256-GCM,
scrypt KDF, Ed25519 all functional.

### The core problem, and how it's answered

CortexDF uses **one shared database for every case**, and `Chain_Of_Custody` is
**one global hash chain** across all of them. So exporting a single case is not
"copy the DB":

1. **Per-case row extraction → a filtered SQLite file.** `app/core/case_export.py`
   builds a fresh, fully-migrated `case-data.db` and copies only this case's rows
   from ~21 tables (in FK order, original PKs kept). A schema-valid SQLite file
   beats a JSON dump of 20+ tables with nested-JSON columns — it is validated at
   build time and directly reusable on import.
2. **The custody-chain limitation (stated, not hidden).** This case's events were
   chained against *other* cases' events, so a single-case bundle **cannot**
   replay-verify the global chain — and it must not pretend to. The export
   **preserves every custody event's original `event_hash` / `previous_event_hash`
   exactly as stored** (nothing recomputed, nothing re-anchored). Before
   extraction it appends **one** new event to the source database,
   `EXPORT_BOUNDARY`, recording the export timestamp, the mode, and — in its
   `result` text — that this subsequence chains from a global sequence not fully
   included here; the paired `CASE_EXPORTED` event (source-only, written once the
   bundle exists) records the bundle content hash. `audit-log.jsonl` carries the
   subsequence verbatim plus a per-event `self_consistent` check (re-derive
   `event_hash` from the event's own fields + its stored `previous_event_hash`,
   `hashing.compute_event_hash`).

   Verification — on the exporting machine and again after import — is exactly
   this: **each event's `event_hash` correctly derives from its fields + its
   `previous_event_hash`, checked in order.** Not a full-database replay. The
   phrasing used in every place this surfaces (export dialog, import dialog,
   report, Overview custody table): *"this bundle's custody chain is internally
   verified; it does not prove the integrity of the originating installation's
   other cases."*
3. **ID remapping on import.** Every PK (`evidence_id`, `finding_id`, the RAM/Disk
   `id`s, …) is reassigned by the destination's autoincrement and every FK
   rewritten via an id-map, including the `(source_table, source_row_id)`
   references in `finding_sources` / `ioc_sources` / `Timeline_Events` /
   `Risk_Score_Components`, and the `Findings.superseded_by_id` self-reference (a
   second pass). Tested with an actual pre-populated destination, not just an
   empty one.
4. **Custody stays separate on import.** The imported subsequence is written
   **verbatim** into `Imported_Custody_Events` (migration 014) — original hashes
   preserved, each row flagged `self_consistent`. The destination's global
   `Chain_Of_Custody` gets exactly **one** new `IMPORT_COMPLETED` marker and
   nothing else, so `verify_custody_chain()` (the global replay) is unaffected.
   Splicing foreign events into that chain is impossible (their
   `previous_event_hash` points at the origin DB's other cases) and re-anchoring
   them would destroy the one property worth checking. `CaseManager` exposes
   `imported_custody_events(case_id)` and
   `verify_imported_custody_subsequence(case_id)` → `(ok, first_failing_origin_event_id)`.

### The bundle — a single `.cortexdf` file (not a renamed ZIP)

`app/core/bundle.py`, **format version 2 (streaming / chunked)**:
`MAGIC "CORTEXDF"` · 1-byte version · **PAYLOAD** (a sequence of frames, one per
64 MiB chunk: `uint32 length ‖ AES-256-GCM ciphertext`; inner files appear in
manifest order) · **plaintext manifest JSON** · 64-byte **Ed25519 signature**
over `magic‖version‖manifest‖payload_sha256` · 4-byte `MANIFEST_LEN` **trailer**
(so a reader seeks from EOF to the manifest without scanning the payload). Inner
files: `case-data.db`, `evidence-manifest.json`, `audit-log.jsonl`,
`evidence/*` + `evidence/derived/*` (full mode), `reports/*`.

**Everything streams — peak memory is one chunk (~64 MiB × 2), not the file
size.** Each chunk is encrypted independently; the 96-bit GCM nonce is
`nonce_prefix(4 random bytes, bundle-wide) ‖ chunk_counter(8-byte big-endian,
global, monotonic from 0)`, so **no nonce is ever reused under the bundle key**.
Each chunk also carries `name ‖ chunk_index` as GCM associated data, binding it
to its position. `payload_sha256` (over the whole framed region) plus the
signature catch any tamper or truncation in `verify_bundle` before decryption;
per-chunk tags then catch it again during extraction, before any plaintext is
written. Key = scrypt(passphrase, salt, n=2¹⁵); the passphrase is prompted at
export and **never stored**. On import the bundle is streamed into a staging dir
on the same filesystem as the case tree and each evidence file is moved into
place with an atomic rename — the multi-GB image is written once, never copied a
second time. Format-version-1 bundles (the old "read whole file → tar in memory
→ encrypt whole tar" container) are still *readable* so old metadata bundles keep
importing; they are never written any more.

**Two modes:** `include_evidence=True` ("full evidence") bundles the actual
evidence files **and** every analysis output under
`data/<case>/evidence/derived/**` (Volatility JSON, parsed disk/log artifacts),
re-verifying each evidence SHA-256 on import; `include_evidence=False`
("metadata + findings + report") carries the evidence *records with hashes* but
not the raw images. The export dialog shows an **estimated bundle size** for the
chosen mode (`CaseManager.estimate_export_size` → `SizeEstimate`, summing
`Evidence_Artifacts.size_bytes` + derived files + reports) before anything is
written, and a **host-path disclosure** ("This bundle will include local file
paths from this machine … Continue?") because `command_executed` / `output_path`
are kept verbatim for the audit trail.

**Metadata-mode graceful degradation:** an evidence row imported without its file
gets a `"(not bundled: …)"` placeholder path;
`CaseManager.evidence_file_available()` returns False for it, and the RAM / Disk /
Log analysis panels disable **Run** and show "not available on this machine"
rather than erroring. Findings, IOCs, timeline and risk imported from the bundle
still display normally.

**Signing** (`app/core/signing.py`): an Ed25519 keypair generated on first use
and stored **outside the case tree** (`~/.cortexdf/signing_key.pem`, `0o600` +
a restricted ACL on Windows). The signature proves *this installation* produced
the bundle and it's unaltered since — **not** third-party-verifiable (no CA, no
published key); a recipient can match the embedded fingerprint to one they
already trust. Stated plainly.

> If you hand this installation (this whole machine, or a full user-profile
> copy) to someone else, delete `~/.cortexdf/` first — that folder is *your*
> signing identity. They will generate their own keypair on first run, and
> anything they export is then signed as them, not you.

### Import flow (`app/core/case_import.py`)

Verify signature + payload hash → prompt passphrase → decrypt (`InvalidTag` →
`BundleDecryptError`) → check schema-version match → re-verify **every** bundled
evidence SHA-256 → **then** a `UnitOfWork` (DB txn + filesystem compensations)
does the remapped insert, copies derived files read-only, stores the custody
subsequence verbatim in `Imported_Custody_Events`, and writes one
`IMPORT_COMPLETED` marker; any failure rolls back the DB **and** deletes every
copied file. Case-ID collision → `CaseIdCollisionError` (or import as a fresh
`CASE-YYYY-NNNN`, which cascades the new id through every FK). The source keeps
its `EXPORT_BOUNDARY` + `CASE_EXPORTED` events from export time.

### UI

Export: "Export case (.cortexdf)" on the Report tab → mode choice → size estimate
confirm → host-path disclosure → save-location + passphrase (confirmed) →
progress. Import: "New Case from .cortexdf" beside "New Case" on the main window →
file picker → signature check → passphrase → collision prompt → progress → import
summary (evidence re-verified, custody subsequence self-consistency, fresh vs
re-ID). The Overview custody table lists imported events labelled "(imported)"
with their original hashes, above the disclosure statement.

### Real-data validation

Real `CASE-2026-0001`, metadata mode (first build): **export 3.4 s → 78 MB
bundle**, **import 4.3 s** into a fresh database. All of it matches the source —
42 findings, 5 100 IOCs, 35 782 timeline events, risk score 16 (MODERATE),
T1543.003 — evidence SHA-256s preserved. A tampered bundle and a wrong passphrase
are both rejected with nothing written. 17 Stage-8B tests
(`test_export_import.py`, `test_ui_export_import.py`); **416 total**.

---

## Findings — the unified investigator-facing result

`app/core/findings.py`. A **Finding** is any single human-readable result the
system surfaces: a verification outcome, a suspicious process, an IOC match, a
MITRE technique, a risk reason. Every analysis stage (3–7) produces Findings in
this one shape, so the UI renders them the same way everywhere (`FindingCard`)
and the Stage 8 report generator reads one source.

| Field              | Notes                                                          |
|--------------------|---------------------------------------------------------------|
| `finding_id`       | surrogate PK                                                  |
| `case_id`          | FK → `Cases_Metadata`                                         |
| `evidence_id`      | FK → `Evidence_Artifacts`, **nullable** (not all findings tie to one evidence item) |
| `category`         | `INTEGRITY` / `RAM` / `DISK` / `LOG` / `IOC` / `TIMELINE` / `MITRE` / `RISK` (open set — stages append) |
| `severity`         | `INFO` / `WARNING` / `CRITICAL` — just enough to prioritise visually; **not** the Stage 7 risk score |
| `title`            | short human sentence — the UI headline (not a code/enum)      |
| `summary`          | 1–2 sentences of plain-language context                       |
| `details`          | JSON object — the raw technical backing (expected/actual hash, PID/cmdline, IOC value+source, …); expands on demand |
| `source_reference` | analyzer / tool+version that produced it (auditability)       |
| `created_at`       | ISO-8601 UTC                                                  |
| `superseded_by_id` | FK → `Findings`, nullable — the **only** permitted mutation; re-analysis writes a new row and points the old one here. Content is never edited. |

**Findings vs. Chain_Of_Custody.** Different purposes, both written on a
verification failure: `Chain_Of_Custody` is the tamper-evident legal/audit
trail; `Findings` is the "what did we discover" surface the investigator reads
and the report pulls from. `IntegrityValidator.verify_evidence` writes both in
one transaction:

| Outcome | Finding                                                            |
|---------|-------------------------------------------------------------------|
| pass    | `INTEGRITY` / `INFO` — "Evidence verified: hash matches"           |
| fail    | `INTEGRITY` / `CRITICAL` — "Verification failed: hash mismatch on &lt;file&gt;" with expected/actual hash in `details` |

`VerificationResult.finding` carries the persisted Finding back to the caller.
The evidence detail view renders the latest integrity Finding as a `FindingCard`
(headline + summary, expandable details; CRITICAL is red and auto-expanded).

---

## Visual design standard (`app/ui/theme.py`)

Applied globally to the `QApplication` in `main.py` — no widget hardcodes a
colour. Every screen inherits it automatically.

- **Dark theme by default**, contrast checked against WCAG AA for body text.
  A `light` palette is already defined in `theme.py` (not yet wired to any UI)
  so a switch is additive, not a rewrite.
- **Severity palette is defined once** and shared with the `Finding` model:
  `theme.severity_style(severity)` → `{color, bg, icon, label}` for
  `INFO` / `WARNING` / `CRITICAL`. Used identically in the case list, evidence
  list, custody log, and every `FindingCard`. Never redefined in a widget.
- **Colour is never the only signal** — severity is always shown as
  `icon + LABEL + colour` (e.g. `✖ CRITICAL …`).
- **Typography split:** `theme.mono_font()` for technical values (hashes,
  paths, PIDs, timestamps, IDs); the UI sans-serif for narrative text. It is
  visually obvious which text is "data to verify" vs "explanation to read".
- **Expandable, not walls of detail:** `FindingCard` shows headline + severity;
  the `details` payload is behind a Details toggle (auto-open for CRITICAL).
- **`FilterBar`** (`app/ui/filter_bar.py`) — reusable text box + dropdown
  filters (`add_choice_filter`) plus checkbox toggles (`add_toggle`, read via
  `toggle(key)`), with a `matches(haystacks, choices)` helper. Wired into the
  case list (id/title/investigator + status + "Show archived") and evidence
  list (name/hash/type + type + integrity + "Show archived"). Stage 3+ result
  lists plug into the same widget.
- **Honest progress:** every long op runs on a `QThread` worker with a real
  progress dialog (import, verify, RAM/disk/log analysis).
- **`FindingsSection`** (`app/ui/findings_section.py`) — the RAM / Disk / Log
  analysis dialogs each show findings in their own bordered, titled zone (left
  of a splitter, results tabs on the right), header showing count + highest
  severity, scrollable, worst-severity-first. One shared widget, not three
  banners. Cards are still `FindingCard`.
- **`ResultsTable` priority ordering** (`app/ui/results_table.py`) — a table may
  take a `tag` callback returning a `RowTag`. Tagged rows get a marker in a
  leading column and float to the top of the *default* order: Finding-linked
  rows (`TAG_FINDING`, reuses `severity_style`) first, then "known service port"
  rows (`TAG_PORT`, the neutral `theme.neutral_tag_style()` blue-grey — never a
  warning colour, never risk language), then everything else in its original
  order. Clicking a column header still re-sorts manually; the filter always
  works on top. Applied to RAM Network Connections (port tags) and Log Events
  (Finding tags + port tags for firewall rows).
- **`app/core/well_known_ports.py`** — static IANA port→service reference data
  (`known_service(port)`). Public reference, *not* a "suspicious ports" list;
  risk judgement is Stage 7's job.
- **Analysis dialog** (`EvidenceDetailDialog`) is resizable / maximizable with a
  size grip and remembers its size + position for the rest of the app run
  (not across restarts).
- Scope: no animations, no custom-painted widgets, no theme-switcher UI yet.

### Archive (non-destructive), migration 008

`Cases_Metadata.archived_at` and `Evidence_Artifacts.archived_at` (both nullable;
`NULL` = active). `CaseManager.archive_case` / `unarchive_case` /
`archive_evidence` / `unarchive_evidence` set/clear that one column and append a
`CASE_ARCHIVED` / `CASE_UNARCHIVED` / `EVIDENCE_ARCHIVED` / `EVIDENCE_UNARCHIVED`
chain-of-custody event. **Nothing is deleted — no row, no file** — and a
redundant transition raises rather than writing a duplicate event. Archived
items drop out of `list_cases()` / `list_evidence()` by default
(`include_archived=True` to see them); in the UI they are hidden behind the
"Show archived" toggle and rendered dimmed with an `[ARCHIVED]` badge when
shown. There is deliberately no hard-delete path.

---

## The import unit of work

`EvidenceImporter.import_file` runs one import as an atomic operation
(`app/core/unit_of_work.py`):

1. stream-copy source → `evidence/original/<name>.<rand>.part` (chunked, hashed)
2. **independently re-hash the on-disk copy** and compare — detects a bad write
3. **duplicate check** — is there an `Evidence_Artifacts` row with this SHA-256
   (see below)?
4. atomically rename `.part` → final name (disambiguated for a confirmed dup)
5. set the stored original read-only
6. `INSERT Evidence_Artifacts` (size + sha256 now known)
7. `INSERT Acquisition_Metadata`
8. append `EVIDENCE_IMPORTED` custody event (with a "confirmed duplicate of #N"
   note when applicable)
   — **commit** —
9. post-import verification (writes its own `EVIDENCE_VERIFIED` event)

If any of 1–8 fails (disk error, hash mismatch, DB error, **or a duplicate is
declined**), the DB transaction rolls back and registered *compensations*
delete any partial / `.part` / final copy. The case is left byte-for-byte as it
was; the source file is never touched. `tests/test_import_rollback.py` and
`tests/test_import_duplicate.py` inject a failure / a declined duplicate and
assert zero residue.

A directory `source_path` is zipped to one hashed original first (Stage 5); the
Import Evidence dialog has separate **Browse file...** / **Browse folder...**
buttons.

### Duplicate evidence detection

Re-importing a file already on record no longer silently makes a second copy.
Inside the unit of work, after the copy's SHA-256 is known,
`EvidenceRepository.find_by_sha256` looks for a matching row **across all
cases** (a hash match in *any* investigation is worth surfacing — design
decision). If found:

- no `on_duplicate` callback (CLI / tests / default) → `EvidenceDuplicateError`
  carrying a `DuplicateEvidenceInfo` (nothing committed).
- a callback (the UI passes one) → it gets the `DuplicateEvidenceInfo` and
  returns a bool. **The callback runs while the transaction is open, so it must
  not touch the DB** — the UI shows a `QMessageBox.question` built purely from
  the info object.
  - **decline** → `EvidenceImportCancelled`, full rollback, `ImportWorker`
    emits `cancelled` (not `failed`, so no scary error dialog).
  - **confirm** → import proceeds as a *new* record (a second physical copy is
    fine — forensic clarity over disk space); the name is disambiguated
    (`mem.raw` → `mem (2).raw`) and the `EVIDENCE_IMPORTED` custody event
    records `confirmed duplicate of evidence #N in <case>, imported <date>`.

A *different* file that merely shares a name is still hard-rejected as before
(not a hash match → not a duplicate).

### Production-data guard

`app/paths.py` defines `PRODUCTION_DATA_ROOT` (`<project_root>/data`) and
`guard_data_path()`. Both `Database.__init__` and `CaseManager.__init__` call it
on construction: pointing either at the real `data/` tree raises
`ProductionDataError` unless the caller opts in with `allow_production_data=True`
(only `app/main.py` does, and only when started with no `data_root` argument) or
sets `CORTEXDF_ALLOW_PRODUCTION_DATA=1`. So a test or scratch script that forgets
`tmp_path` fails loudly instead of mutating real case data.

A second layer lives in `.claude/hooks/guard_production_data.py`, registered as a
`PreToolUse` hook in `.claude/settings.json`: it denies any shell command that
both looks destructive (`rm`, `Remove-Item`, `dd`, truncating redirect into the
tree, `git clean`, ...) and names the `data/` tree (`data/`, `CASE-YYYY-NNNN`,
`cortexdf.db`, ...). Ordinary commands that merely mention `data/` (or use
`2>/dev/null`, or write into an unrelated `…/AppData/…` path) are untouched.
Tests: `tests/test_data_guard_hook.py`. This layer is Claude-Code-specific — a
teammate working without it simply doesn't get the shell guard; the code-level
Layer 1 above is the one that actually protects real data. New
`.claude/settings.json` needs the CLI restarted (or `/hooks` opened once) to
load.

Both exist because a real ~15 GB evidence file was once lost when a development
cleanup command (`rm -rf data/cortexdf.db* data/CASE-*`) was run against the
project's own directory. The unit tests were already isolated; these guards
close the "future code or a stray shell command does it instead" gap.

### "Original is never opened for writing" — how it's tested

`tests/test_evidence_importer.py::test_stored_original_is_read_only` and
`tests/test_fileops.py::test_set_readonly_blocks_writes` assert the OS actually
refuses `open(path, "ab")` / `open(path, "r+b")` after import. This was chosen
over static code review because it verifies the real enforced filesystem state
(and is what a later analysis stage will actually hit), not just current source.

---

## Design decisions

### Stage 1

1. `event_hash` column added to `Chain_Of_Custody` (brief listed only
   `previous_event_hash`; you need both to chain and verify efficiently).
2. Case IDs from a persistent `Case_Sequence` counter, not `MAX(seq)+1` — an ID
   is never reused even after a delete. Restarts at `0001` each UTC year.
3. Single central DB (`data/cortexdf.db`), matching the `Cases_Metadata`
   registry table.
4. Hash chain is global (by `event_id`), not per-case.
5. Timestamps: ISO-8601 UTC, `Z` suffix, microsecond precision.
6. `Case` status ∈ `open` / `closed` / `archived`.
7. UI actor = OS username (`getpass.getuser()`); real auth is later.

### Stage 2 (resolving the Stage 1 flags)

8. **Transaction model.** `Database` now runs in SQLite autocommit mode with an
   explicit `transaction()` context manager (`BEGIN` / `COMMIT` / `ROLLBACK`),
   guarded by a re-entrant lock. `UnitOfWork` layers filesystem compensations
   on top. `CaseManager.create_case` is now wrapped too (Stage 1's other open
   flag).
9. **`NOT NULL` on `size_bytes` / `sha256`** — done via table rebuild in
   migration 002 (SQLite can't `ALTER` a column to add `NOT NULL`). The
   migration runner disables FKs and wraps each file in one transaction.
10. **`original_path` split into `source_path` + `stored_path`** — the brief
    wants the *import-from* path recorded for audit, while analyzers need the
    path to the managed read-only copy. Two columns, two clear meanings.
11. **Duplicate handling.** *Name* collision with different content → hard
    reject. *SHA-256* match against any existing evidence (any case) → confirm
    dialog; on confirm, a second record + copy is made with a disambiguated
    name and a custody note. Silent duplication never happens. (See "Duplicate
    evidence detection" above.)
12. **Thread safety.** One shared connection with `check_same_thread=False` +
    `RLock`, WAL mode, `busy_timeout=5000`. Simple and correct for a
    single-process desktop app with one background worker.
13. **Integrity Validator has 3 phases** (`POST_IMPORT`, `PRE_ANALYSIS`,
    `PRE_EXPORT`). All three work today and log custody events; only
    `POST_IMPORT` (automatic) and on-demand verify are wired into the UI.
    `PRE_EXPORT` is a functioning stub — export doesn't exist yet.

### Finding model

14. **`details` is a JSON `TEXT` column**, not a set of typed columns — every
    category needs a different shape and SQLite has no native JSON type worth
    modelling around. Queried by `category` / `severity` / `case_id` /
    `evidence_id` (all real columns); `details` is display/report payload only.
15. **`superseded_by_id` is the one allowed mutation.** Re-analysis (Stage 3+)
    writes a fresh Finding and calls `repo.supersede(old, new)`; the old row's
    content is never touched. `list_for_*(include_superseded=False)` gives the
    current view.
16. **No Findings dashboard yet** — deferred until Stage 3+ actually generates a
    meaningful list. Model + table + repository + `FindingCard` + Stage 2
    retrofit only.

### Visual design

17. **`theme.py` owns all colour**; `apply_theme(app, "dark")` in `main.py`.
    Widgets read tokens (`theme.palette()`, `theme.severity_style()`,
    `theme.mono_font()`) — a grep for hex colours in `app/ui/` outside
    `theme.py` should come back almost empty (a couple of one-off font-size /
    font-weight rules remain inline).
18. **Case-list severity marker** does one `highest_severity_for_case` query per
    visible case on reload. Fine at current scale; if the case list grows large,
    batch it into a single `GROUP BY` query.
19. **Headless font rendering** — under Qt's `offscreen` platform (CI/tests)
    the severity glyphs and text render as tofu because no system font is
    loaded. This is a test-environment artifact only; real desktop runs use
    Segoe UI / system fonts which cover them.

### Stage 3 (RAM analyzer)

20. **Shell out to `vol`, don't embed the framework.** The `--renderer json`
    CLI is a far more stable integration surface than Volatility's Python API,
    and it lets the parser tests run against recorded fixtures with no binary.
21. **`Analysis_Runs` is generic**, not RAM-specific — `analyzer_type` widens to
    `DISK` / `LOG` in Stages 4–5. Every run (success *or* failure) is a row, and
    `command_executed` stores the literal argv for audit.
22. **pslist and psscan rows are both kept** (`source_plugin` distinguishes) and
    never de-duped — psscan seeing a process pslist missed is the point.
23. **`netstat` run alongside `netscan`** — see the field-names section; on
    Win11 26100 `netscan` returns nothing. An empty result is `COMPLETED` with
    0 rows, not `FAILED`.
24. **Per-plugin timeout** (default 30 min) — `psscan` / `netscan` on a 15 GB
    image take 1–3 min each in practice. Configurable on `VolatilityRunner`.
25. **Analysis lock is per-evidence** (not per-case) — different images in one
    case can run concurrently; the same image cannot.
26. **Re-run replaces normalised rows and supersedes prior Findings** — append-
    only is preserved (old Findings point at the new summary; `Analysis_Runs`
    history is retained; raw JSON files are overwritten in place).
27. **`netscan` kept alongside `netstat`** — costs ~75 s and returns nothing on
    Win11 24H2+, but works on older images. Not yet gated on OS build.

### Stage 4 (Disk analyzer)

28. **Pure-Python libraries only** — `dissect.ntfs` / `dissect.volume` /
    `regipy`, plus an in-tree Prefetch parser. `pytsk3` and `pyewf` (native
    builds) deliberately avoided; E01 was first deferred with a clear error,
    then added with the pure-Python `dissect.evidence` (see 28a).
28a. **Real-image validation (closed).** The first real images exposed what the
    synthetic fixtures could not: a Linux ext4 image produced three copies of a
    raw "no NTFS volume" error; on a real Windows XP E01 the analyzer found
    nothing — E01 was refused, every `.pf` was SCCA v17 (unsupported), user hives
    live under `Documents and Settings`, and the directory walk read a
    non-existent `IndexEntry.name`, so every Prefetch/hive file was silently
    skipped. Fixed: E01 (split sets, integrity per segment), image layout +
    filesystem detection with one clear finding per cause, ext2/3/4 listing,
    v17 Prefetch (and the v23 last-run / run-count offsets, which had been the
    v17 ones), case-insensitive + XP-aware artifact paths, `$MFT`-based
    fallbacks. Acceptance on `nps-2008-jean`: 32,834 `$MFT` entries, 126
    Prefetch, 121 registry values — see `tests/test_disk_integration.py`.
29. **One artifact interface, two providers** (`disk_artifacts.py`):
    `ImageArtifacts` (walk a real image) and `LooseArtifacts` (standalone
    `$MFT` + folders of `.pf`/hives — a real examiner workflow, and the test
    seam). The analyzer is injected a provider, exactly like `RamAnalyzer` gets
    a `runner`.
30. **`$MFT` module accepts a standalone `$MFT`** as well as a full image; the
    Prefetch/Registry modules need a filesystem, so with a bare `$MFT` they
    degrade to a clean `WARNING` (not a crash).
31. **`command_executed` for library-based modules** stores
    `"<library> <version> :: <operation>"` (no shell). Same audit purpose as
    the RAM analyzer's literal argv.
32. **Multi-partition = analyse first NTFS + `WARNING`.** Deliberately not a
    full multi-volume sweep this stage.
33. **`canonical_utc` (`timeutil.py`) is the one timestamp normaliser.**
    Introduced in Stage 4 for `$MFT` MACB / Prefetch FILETIME / registry
    last-write; Stage 5 routes all Log times through it (EVTX
    `TimeCreated SystemTime` was already handled; the firewall log's `Local`
    time-format header added the `naive_tz=` parameter; a syslog `MMM DD
    HH:MM:SS` branch is in place for Stage 6).

### Stage 5 (Log analyzer)

34. **`dissect.eventlog`, not `python-evtx`** — the latter crashes on real
    modern EVTX (`KeyError` on a BinXML variant type). `evtx_reader.py` is the
    only module that imports the EVTX library.
35. **Directory evidence → zip.** Rather than teach the Stage 2 importer about
    multi-file evidence, a directory `source_path` is zipped into one hashed
    read-only original. Additive; single-file import is untouched.
36. **One `Log_Events` table** for all three sub-modules (Stage 6 queries one
    place). Row PK is `id`; the Windows Event ID is `windows_event_id`
    (nullable — network rows have none).
37. **Rule matching operates on normalised `LogEvent` objects**, not raw
    records — so a rule's predicate is identical whether the event came from
    EVTX or the firewall log, and rules are trivially unit-testable.
38. **Firewall log: `pfirewall.log` W3C only.** Other network-log formats
    explicitly out of scope. `#Time Format: Local` → `canonical_utc(naive_tz=…)`
    + kept the header value; not silently assumed UTC.
39. **Rule Findings link to source rows** (`details.log_event_ids`). First
    real instance of the Finding→source-event link.

---

> **The three "Flag before Stage N" sections below are the design analysis
> written _before_ each of Stages 6, 7 and 8 was built** — the shape mismatches,
> data-quality traps and API constraints that the next stage had to account
> for. Stages 6–8 are all complete and every constraint here was addressed;
> the sections are kept as a record of the design process. Where a flag was
> only partially resolved it is now also listed under "Project limitations".

## Flag before Stage 6 (Normalization + IOC Extraction + Timeline Builder)

- **The three normalised shapes differ — Normalization must reconcile them:**
  | | time column(s) | host/user | "what" | structured detail |
  |---|---|---|---|---|
  | `RAM_*` | none on processes except `create_time`/`exit_time`; net `created_time` | none | `process_name` / `remote_addr` / `dll_path` / `command_line` | flat columns |
  | `Disk_MFT_Entries` | `si_modified/accessed/created/entry_changed` (4) | none | `file_name` / `full_path` | flat columns |
  | `Disk_Prefetch_Entries` | `last_run_times` (JSON array, up to 8) | none | `executable_name` | JSON arrays |
  | `Disk_Registry_Entries` | `key_last_write` | none | `key_path` / `value_name` | flat |
  | `Log_Events` | `timestamp` (1) | `computer_or_host` / `user` | `summary` + `windows_event_id` | `details` JSON |
  Only `Log_Events` has a single canonical `timestamp` and a `details` JSON
  blob. A timeline builder wants `(timestamp, source, host, actor, action,
  target, evidence_id, back-ref)` — consider a **`Timeline_Events` view/table**
  that each `*_analyzer` (or a normalization pass) projects into, rather than
  UNION-ing five differently-shaped tables at query time. Multi-timestamp rows
  (MFT MACB, Prefetch run list) fan out to one timeline row per timestamp.
- **Retrofit Finding→source-event linking onto RAM/Disk.** Stage 5 does it
  properly (`details.log_event_ids` + `CaseManager.get_log_events`). Before
  Stage 6's IOC extraction starts pointing Findings at specific
  processes/connections/MFT entries, give `RAM_*`/`Disk_*` the same treatment —
  a nullable `finding_id` on the row, or a `finding_sources(finding_id,
  table, row_id)` join table (the join table generalises better across the
  five row types). **Recommended: do this as migration `008` before Stage 6.**
- **`details` JSON is the emerging cross-source pattern.** `Findings.details`,
  `Log_Events.details` are JSON; `RAM_*`/`Disk_*` are flat columns. Stage 6
  IOC extraction (IP/domain/hash/path) will scan free text — decide whether to
  add a `details` JSON to the RAM/Disk tables too, or extract IOCs from the
  raw `derived/**/*.json` the analyzers already save.
- **Real-image validation still pending for Stage 4.** Stage 5 *was* validated
  on real logs; Stage 3 on a real 15 GB memory image; Stage 4 only on
  synthetic fixtures — run `test_disk_integration.py` on a real NTFS image.
- **`$FILE_NAME` MFT timestamps not stored** (only SI). SI-vs-FN mismatch
  (timestomping) is a Stage 7 signal — add the FN columns when it's needed.
- **Large result sets.** `Log_Events` from a full Security.evtx is 100k+ rows;
  `windows.dlllist` was 13k; a real `$MFT` is 100k–1M. The shared
  `ResultsTable` loads all rows and filters in-memory — switch to a lazy
  `QAbstractTableModel` when one of these actually bites.
- **Rule set is code, not config.** `log_rules.RULES` is a plain list. If the
  project wants investigator-editable rules later, that's a schema + UI change,
  not a small tweak.
- **`verify_chain()` is still O(n)** over all custody events. Fine at current
  scale; revisit with per-case anchors when logs get large.
- **Global hash chain across cases** means one case's tamper flags the chain for
  later events in *other* cases too. Acceptable now; the audit stage may want
  per-case sub-chains.
- **Concurrency is single-process.** The `RLock` protects threads within one
  process, not multiple app instances against one DB file.
- ~~**SQLCipher still not exercised**~~ — done: the live database is SQLCipher
  (AES-256) with the key in the OS credential store. See "Security
  considerations → At-rest encryption of the case database".
- **`.part` promotion uses `Path.replace`** (atomic on same filesystem). If
  `data/` is ever a network mount with odd semantics, revisit.
- **Findings for analyzers.** Stage 3+ analyzers should produce `Finding`s via a
  repository call, set `source_reference` to `"<Analyzer>/<tool> <version>"`,
  and re-run should `supersede` the previous run's findings rather than delete.
  Decide per stage whether an analyzer writes findings inside its own
  unit-of-work transaction (recommended) so a half-finished analysis leaves no
  partial findings.
- **`Finding.severity` vs Stage 7 risk scoring.** Severity here is a 3-level
  visual prioritiser. When Stage 7 lands, decide whether risk score *derives*
  severity or is a separate `RISK`-category finding referencing others.
- **New screens inherit the theme for free** — build Stage 3 result widgets with
  `theme` tokens + `FindingCard` + `FilterBar`, don't restyle. If a new result
  type needs a colour that isn't severity (e.g. a category accent), add the
  token to `theme.py`, not the widget.

---

## Flag before Stage 7 (MITRE Mapping + Risk Scoring)

Stage 7 reads `Timeline_Events`, `IOCs` and `finding_sources`. Things it must
know about those shapes:

- **`Timeline_Events` is a derived cache, not a system of record.** It is
  rebuilt (deleted + re-projected) on every `build_correlation`. `timeline_event_id`
  is **not stable** across rebuilds — never store one as a long-lived reference;
  use `(source_table, source_row_id)`, which *is* stable. `Timeline_Events` is
  also **empty until the investigator builds it** — Stage 7 UI must handle
  "not built yet" (offer to build, or read the source tables directly).
- **MFT is not in `Timeline_Events`.** If Stage 7 wants filesystem events in a
  risk timeline it must call `CaseManager.mft_timeline_*` (on-demand projection)
  or read `Disk_MFT_Entries` directly. Same for `RAM_Dlls` (IOC-only, no
  timeline rows).
- **Timeline timestamps can be implausibly far in the future.** `canonical_utc`
  only rejects `<= 1970` sentinels; a few real `RAM_Dlls.load_time` values from
  Volatility are garbage (`2326-…`, `2329-…`) and pass through faithfully. IOC
  `last_seen` inherits this. Stage 7 scoring that weights recency should clamp
  or sanity-bound, not trust the max blindly.
- **`finding_sources` vs `details.log_event_ids`.** Both exist for Log rule
  Findings (deliberately). Stage 7 should query `finding_sources` (generic,
  covers correlation Findings too); `details.log_event_ids` is legacy kept only
  for the Signal-A UI. RAM/Disk analyzers still do **not** write `finding_sources`
  for their own summary Findings — only the Log Analyzer and the Correlator do.
  Wiring RAM/Disk row-level links (and then Signal-A row priority for those
  tables) is the natural next retrofit.
- **The correlation Finding is the only cross-source signal.** It fires purely on
  "IOC value appears in ≥2 source table types" — a count, deliberately not a
  verdict. Stage 7 is where a *judgement* layer (this IP is on a threat list,
  this parent/child is suspicious) belongs.
- **IOC types are a closed set** (6 since the Network Analyzer added
  `DOMAIN`). No `FILE_HASH` yet. If Stage 7 wants threat-intel enrichment it
  likely needs that source added first.
- **`IocPanel` loads all IOCs in memory** (5,100 on the real case — fine). The
  Timeline view is paginated; the IOC view is not yet. Revisit if a case ever
  has ~100k IOCs.
- **Stage 6 has no `Analysis_Runs` row.** Its run history is the
  `NORMALIZATION_STARTED/COMPLETED` custody events + summary Findings. If Stage 7
  wants a uniform "analysis runs" list it should union those in, or Stage 6
  should start writing a synthetic run row (deferred — the table is
  `evidence_id NOT NULL`).
- **`analysis_lock` now keys on `Hashable`**, not just `int`. Stage 6 uses
  `"case:<id>"`. `CaseManager.is_analysis_running(evidence_id)` still only checks
  the per-evidence key — a case-level normalization run does not make
  `is_analysis_running` true for its evidence (intentional: they don't conflict).

---

## Flag before Stage 8 (Report Generator + Export/Import)

> Part A (Report Generator) is **built** — the items below marked *(done in A)*
> were addressed there and are recorded for context. The rest apply to Part B
> (Export/Import), still to build.

Stage 8 pulls Findings, IOCs, Timeline, MITRE mappings and the Risk Score into
one document / bundle. How the pieces fit:

- **Everything derived is rebuilt-on-demand and superseded, never edited.**
  `Timeline_Events`, `IOCs`, `MITRE_Mappings`, `Risk_Scores` are all wiped +
  recomputed by their build/compute call. `Risk_Scores` keeps history (one row
  per `compute_risk`); `MITRE_Mappings` / `Timeline_Events` / `IOCs` keep only
  the latest. The report must snapshot "as of `computed_at` / `built_at`" and
  say so — re-running after the report changes the underlying rows.
- **Order of operations matters.** A complete report needs, per case:
  RAM/Disk/Log analysis → `build_correlation` (Stage 6) → `compute_risk`
  (Stage 7). `compute_risk` reads Stage-6 IOCs; if Stage 6 was never run there
  are no IOCs, no `REGISTRY_PERSISTENCE` / `CROSS_SOURCE_IOC` components, no
  `T1547.001` mapping. The report generator should detect and report staleness
  (`correlation_is_stale`, `risk_is_stale` already exist) rather than silently
  emitting a half-built picture.
- **The Risk Score must never appear without the disclaimer.** `risk_engine.DISCLAIMER`
  is the single source of that string (also on `CaseManager` via
  `RISK_DISCLAIMER`). Any report template that shows the number must show it.
- **Traceability chains are already in place** — the report can render "why":
  `Risk_Score_Components` → `finding_id` / `ioc_id` / `mapping_id` (+
  `source_table` / `source_row_id`); `MITRE_Mappings` → `finding_id` / `ioc_id`;
  `finding_sources` / `ioc_sources` → the raw rows;
  `CaseManager.finding_source_rows()` / `ioc_source_rows()` resolve them to
  dicts. `RiskResult.activity_window` and `dropped_timestamps` are **not**
  persisted on `Risk_Scores` — they live in the RISK summary Finding's `details`
  (`activity_window`, `implausible_timestamps_ignored`). Read them from there.
- **MITRE mapping is deliberately partial.** The report must say "techniques
  mapped from the deterministic signals present", not imply comprehensive
  coverage. The psscan/pslist discrepancy is a scored signal with **no**
  technique — render it as a note, not a gap.
- **Custody chain is the audit spine.** Every stage writes `*_STARTED` /
  `*_COMPLETED` (or `ANALYSIS_*`) events; `verify_custody_chain()` proves
  integrity. The report's provenance section should include the chain state and
  the per-stage event timestamps. The chain is **global across cases** — a
  report for one case still shows chain validity for the whole DB.
- **Archived cases/evidence still carry full data.** A report for an archived
  case works (nothing is filtered from computation). Decide whether the report
  UI offers archived cases in its picker.
- **Export/Import touches the integrity model.** *(done in B)* Evidence originals
  stay read-only, hash-verified, never opened for writing; the bundle preserves
  `sha256` and every custody event's original `event_hash` / `previous_event_hash`
  so an imported case's subsequence still verifies for self-consistency. Import
  goes through `CaseManager` + `UnitOfWork`, not raw file writes; the
  production-data guard still applies.
- **No `Analysis_Runs` row for Stage 6 or 7.** Their history is custody events +
  summary Findings. A "what has been run on this case" section must union
  `Analysis_Runs` (RAM/Disk/Log, per evidence) with the
  `NORMALIZATION_*` / `RISK_SCORING_*` custody events (case-level). *(done in A)*


### Part B flags — how each was answered

- **Global custody chain / single-case export.** The export **preserves original
  hashes exactly** and appends an `EXPORT_BOUNDARY` marker to the source; the
  import stores the subsequence **verbatim** in `Imported_Custody_Events`
  (migration 014) and adds only one `IMPORT_COMPLETED` marker to the destination's
  global chain. Verification is per-subsequence self-consistency, never a
  cross-case replay. Nothing is re-anchored. Surfaced everywhere as: "this
  bundle's custody chain is internally verified; it does not prove the integrity
  of the originating installation's other cases."
- **`Reports` file paths.** The bundle carries the report files under `reports/`;
  import copies them into `data/<new_case>/reports/` and rewrites `file_path`.
- **`Analysis_Runs.command_executed` / `output_path` host paths.** **Preserved
  verbatim** — for a forensic audit trail, "here is exactly what was run" is
  worth more than path privacy. Noted in the bundle manifest.
- **Large evidence.** Full-evidence mode **streams** (format v2): export and
  import both process every file in 64 MiB chunks, so peak memory is bounded by
  the chunk size, not the file size. Validated end-to-end on the real
  `CASE-2026-0001` (15.3 GB memory image → 14.4 GiB bundle): export 88 s at
  336 MB peak working set, import 127 s at 245 MB, evidence byte-for-byte
  identical, all derived data and the custody subsequence intact.
  `include_evidence=False` (metadata mode) still exists for when the raw bytes
  simply aren't wanted; it is unaffected by the streaming change. The export
  dialog shows a size estimate for the chosen mode before it starts.
- **Integrity model round-trip.** Import lands through a `UnitOfWork`, never opens
  an original for writing, re-verifies all evidence hashes *before* writing, and
  the production-data guard still applies.
- **Case-ID collision.** `CaseIdCollisionError`, or import as a fresh
  `CASE-YYYY-NNNN` from `Case_Sequence`; every FK follows the new id.
- **Archived state.** `archived_at` on both tables travels in the filtered DB.

---

## Shared run / progress / subprocess infrastructure (post-Stage-8 hardening)

Found by running RAM Analysis by hand: a stray `vol` console window flooding
with `OverflowError`, and the "Summarising…" progress dialog left on screen
underneath the "finished" box. Each analyzer panel had re-implemented the same
run→progress→complete dance, so the same latent bugs lived in six places.

- **`app/core/proc.py`** — `proc.run(cmd, **kwargs)` is the one way the codebase
  shells out. On Windows it OR-s `CREATE_NO_WINDOW` into `creationflags` and
  attaches a hidden `STARTUPINFO` (`STARTF_USESHOWWINDOW` / `SW_HIDE`), so a
  console-subsystem child like `vol.exe` never flashes a window; on other
  platforms it is a straight passthrough. Caller-supplied `creationflags` are
  preserved, not overwritten. `volatility_runner.py` (the only subprocess call
  site) routes through it.
- **`app/ui/analysis_run.py`** — `run_job(parent, worker, …) -> JobHandle`
  builds the modal `QProgressDialog`, drives it, and shows the completion /
  error box. Every progress `(done, total, msg)` goes through
  `progress_util.percent()` → a `[0, 100]` int, so a byte count for a 15 GB
  image can never reach `QProgressDialog.setValue()` (which raises
  `OverflowError` above `2**31-1`; a bare `Signal(int)` is worse — it silently
  wraps the value to a negative 32-bit int). The dialog is `close()`-d — not
  `reset()`-d, which with `autoClose=False` leaves it visible — **before** any
  message box. The six analyzer/case panels (`ram_/disk_/log_analysis_panel`,
  `report_panel`, `risk_panel`, `timeline_panel`) and the export/import dialog
  flows all call it; `attack_chain_view` / `pivot_dialog` use a plain status
  label and never needed a progress dialog.
- `prefetch_parser._decompress` now rejects an implausible MAM `decompressed_size`
  (> 64 MiB) instead of trying to allocate it.

### How a finished job is announced (1.0.9, `app/ui/notify.py`)

Every long operation (evidence import and verification, RAM / Disk / Log /
Network analysis, Analyze All, timeline build, risk score, report, export /
import, AI explanation) ends through one module:

- **success** → the progress dialog is hidden *and deleted* (before 1.0.9 a
  closed `QProgressDialog` was never deleted, and the modal "finished" box
  carried the progress window's title, so it looked as if the progress window
  would not close until X was clicked), then a non-modal toast in the corner of
  the window the job belongs to fades out after 6 s (it stays while hovered;
  *Details…* shows a long summary) and the same summary goes to the main
  window's status bar;
- **failure or partial failure** → a modal box that stays until acknowledged.
  A summary that lists failed modules (`.failed` non-empty), ran none, or is an
  explicit `Completion(ok=False)` (Analyze All with a failed item, a report
  built from stale data, an export missing requested evidence, an import whose
  custody subsequence is not self-consistent) counts as partial — an
  auto-dismissed failure could let an investigator believe an analysis had
  succeeded.

Nothing depended on the old modal box blocking: `on_success` / `on_cleanup`
already ran before it. The toast holds no Python reference to its host window:
that reference formed a cycle, and the cyclic garbage collector then freed a
Python-owned window in the middle of Qt event dispatch (an access violation the
tests caught).

**Completion sound.** Success and failure play different sounds — the Windows
"Asterisk" and "Critical Stop" system sounds, through the standard library's
`winsound.MessageBeep` (asynchronous). `QSoundEffect` was not used: it needs
Qt Multimedia, which the build excludes; `QApplication.beep()` would give one
sound for both outcomes. *View → Play sound on completion* (default on) is kept
in `QSettings` with the theme (`app/ui/theme_prefs.py`). The test suite is
silent: the root `conftest.py` sets `CORTEXDF_NO_SOUND=1`.

### Server-side sorting of paged tables (1.0.8)

A paged `ResultsTable` holds one 200-row page, so a client-side sort would only
reorder that page — which is why header sorting had been switched off when the
views became paged. Now every paged table (Network: connections, DNS, HTTP, TLS,
files; IOCs; Timeline — all four views; Log events; RAM DLLs; Disk `$MFT`; ext
listing) sorts on the server: a header click re-queries with `ORDER BY`, returns
to page 1, shows the Qt sort indicator, and keeps the order across Prev / Next
and filter edits; a second click reverses it.

The panel passes a **key** per column (`sort_keys=`), never the header text.
Each repository maps keys to SQL through its own allowlist
(`CONNECTION_SORTS`, `DNS_SORTS`, `MFT_SORTS`, … — `app/db/repositories/`),
built by `base.order_by()`: plain names go through `safe_ident()`, the few
computed orders (e.g. packets = `src_packets + dst_packets`) are `Expr`
constants only repository code constructs, and an unknown key raises
`ValueError`. A unique id tiebreak in the same direction makes paging
deterministic. `tests/test_server_sort.py` checks order across page boundaries,
filter + sort, rejection of header texts / injection strings, that every key
every panel offers exists in its repository's allowlist, and that each one
executes on its view.

Paged reads sort `(id, key)` only and fetch the page's full rows afterwards
(`Repository._page_rows`). Measured on a copy of the real development case store
(33,496 Windows events): the last page sorted by summary went from 1,141 ms to
104 ms, with no new index. Every sort on real data (log events, RAM DLLs, IOC
groups, timeline) is ≤ 156 ms, so **no index was added**. No real disk image is
available here: on 300,000 *generated* `$MFT` rows page 1 of any sort takes
~100–310 ms, but jumping to the last page by `full_path` takes ~4 s — measure
on a real `$MFT` before deciding on an index.

The exact volatility-internal `OverflowError` could not be reproduced from
fixtures (the RAM worker only ever emits `(0..6, 6, msg)`, and live Volatility
2.28.0 prints nothing abnormal on the real image) — it is almost certainly
Volatility's own stderr shown in its own console window, which `proc.run` now
suppresses. Routing progress through `percent()` removes the widget-overflow
bug class regardless of source. `tests/test_analysis_run.py` covers all three.

---

## Security considerations

A full audit of the codebase was run (SQL injection, subprocess injection, path
traversal, secrets handling, temp-file hygiene, information disclosure,
at-rest encryption, dependencies). Method and result for each area below;
regression tests for every fix are in `tests/test_security_audit.py`.

### Threat model

CortexDF is a **single-user desktop forensic tool**. The trust boundary is:
the investigator and their machine are trusted; **evidence and `.cortexdf`
bundles are untrusted input** (a memory image or log archive may come from a
compromised host; a bundle may be crafted). The case database is now
**encrypted at rest** (below); the evidence copies beside it are not.

### At-rest encryption of the case database

`data/cortexdf.db` is a **SQLCipher (AES-256) database**. The stdlib `sqlite3`
driver — and any other SQLite tool — cannot open it; the file has no
`SQLite format 3` header, only ciphertext.

**Where the key lives, and what that does and does not buy.** There is no
application login yet (that is Phase 2, pending discussion), so there is
nothing an investigator types that a key could be derived from. Instead a
random 256-bit key is generated once per installation and stored in the
**operating system's credential store** — on Windows that is Credential
Manager via `keyring`'s `WinVaultKeyring` backend, whose entries are
DPAPI-protected and readable only by the Windows account that created them.
The key is never written to a file, never stored in the database it protects,
and deliberately **not** kept in `~/.cortexdf/` beside the Ed25519 signing key
— a plain-file store is the thing this is meant to avoid.

So, stated plainly:

> **The database is encrypted at rest. The key is protected by the OS user
> account, not by an application password.**

That defends against an attacker who obtains the **file**: a stolen or
decommissioned disk, a backup, a copied `data/` folder, a cloud-synced
directory, a machine handed on without wiping. It does **not** defend against
an attacker who can already run code as this Windows user — they can ask
Credential Manager for the key exactly as the application does. Binding the key
to a secret the investigator knows is Phase 2's job.

**Degradation.** Encryption needs two things present: the SQLCipher driver
(`sqlcipher3-wheels`) and a usable OS credential store. If either is missing
the application still starts, on a plaintext database, and says so on stdout —
the same degrade-and-disclose rule applied to Volatility and Ollama. It never silently downgrades an *already* encrypted database; that file
simply will not open without its key.

**Migrating an existing installation.** On the first launch after this change a
pre-existing plaintext `cortexdf.db` is converted in place by
`app/db/encryption.py`, with the same discipline as every other data-touching
operation here: checkpoint the WAL, copy the file to a timestamped
`*.plaintext-backup-<ts>`, re-hash the copy, snapshot every table's row count
plus the last chain-of-custody `event_hash`, `sqlcipher_export()` into a
temporary file, re-open **with the key** and re-take the snapshot, and only
replace the original if counts, probe hash and `PRAGMA integrity_check` all
agree. Any failure leaves the original untouched and discards the temporary
file. The backup is left on disk and its path reported — nothing here deletes
it; archiving or removing it is a human decision.

*Validated on a copy of this machine's real 209.8 MB production database:
26 tables / 399,009 rows converted in 3.9 s, row counts and the custody probe
hash identical, `verify_custody_chain()` still `True`, all three cases'
findings / IOC / timeline / risk figures unchanged, and a wrong key rejected
with a clean `DatabaseError`.*

### Fixed

- **SQL identifier interpolation — allow-listed** (`app/db/repositories/base.py`).
  *Method:* grepped every `execute` / `_all` / `_one` call in `app/` for
  f-strings / `%` / `+` / `.format` building SQL (34 files, ~25 repository
  methods with any interpolation). **All values were already bound with `?`
  placeholders** — no value-level injection anywhere. Table/column **names**
  (which cannot be bound) were interpolated from Python variables in
  `pivot_repository`, `corroboration_repository`, `ram_/disk_repository`,
  `case_export`, `case_import`. Two of those — `PivotRepository.rows_by_ids`
  and `CorroborationRepository.rows_by_ids` — receive their table name from
  *stored data* (`ioc_sources.source_table`), not a literal, so a hostile row
  in that column would have been formatted straight into SQL. Not reachable
  without existing DB write access, but fixed: `safe_table()` (against a fixed
  `KNOWN_TABLES` set) and `safe_ident()` (bare-identifier regex) now guard
  every name before it touches a query string, in every repository and in
  `case_export` / `case_import`'s bulk-copy SQL.
- **Bundle import — case-id path traversal** (`app/core/case_import.py`).
  *Method:* manual review of every `data_root / <var>` join. The bundle
  manifest's `case_id` (and a caller-supplied `new_case_id`) became a path
  component `data_root/<case>/evidence/...`. A validly-signed bundle (signatures
  are trust-on-first-use, not CA-backed) declaring `case_id =
  "../../../Windows/Temp/x"` would have written evidence outside the data root.
  Fixed: both ids are validated with `is_valid_case_id()` (strict
  `CASE-YYYY-NNNN`) as the **first** step of import, before any file work.
- **Log `.zip` evidence — zip-slip hardening** (`app/core/log_artifacts.py`,
  `app/core/fileops.py::safe_extract_zip`). *Method:* manual review of every
  archive-extraction call. A Logs evidence item can be a `.zip`; it was
  expanded with `ZipFile.extractall()`. Python ≥ 3.6.2 already sanitises `..`
  and absolute members (verified empirically on 3.14 — a `../../x` member
  landed inside the target dir), so this was **not a live vulnerability on the
  supported runtime**, but the guarantee was implicit and untested. Replaced
  with `safe_extract_zip()`, which refuses any member resolving outside the
  destination and writes nothing on refusal.
- **Disk hive extraction / evidence import — filename sanitisation**
  (`app/core/disk_artifacts.py`, `app/core/evidence_importer.py`,
  `fileops.py::safe_component`). *Method:* manual review. `iter_hives` wrote
  `dest_dir / <name>` where `<name>` came from the (untrusted) image's `$MFT`
  directory entries; the evidence importer used `Path(src).name` (already a
  basename, but relied on implicitly). Both now go through `safe_component()`,
  which *rejects* (does not silently rewrite) any name carrying a separator,
  drive letter, NUL, or `.`/`..`.
- **Signing-key file permissions** (`app/core/signing.py`). *Method:* read the
  key-creation path. It did `write_bytes()` then `chmod(0o600)` — a
  write-then-restrict race, and on **Windows `os.chmod` only toggles the
  read-only bit**, so `0o600` was effectively a no-op and the key inherited
  `~/.cortexdf`'s ACL. Fixed: the key is now created with
  `os.open(..., O_CREAT|O_EXCL, 0o600)` (atomic, real on POSIX) and, on
  Windows, `icacls <path> /inheritance:r /grant:r <user>:F` restricts it to the
  current user (verified: the file's ACL afterwards is `user:(F)` only).
  Best-effort — any failure leaves the inherited ACL, which on a single-user
  desktop is still user + SYSTEM + Administrators.
- **Temp-directory leak** (`app/core/case_export.py`). *Method:* grepped
  `mkdtemp` / `mkstemp` / `TemporaryDirectory` and traced cleanup.
  `_build_case_db` created a `mkdtemp` dir, deleted the `.db` file inside, but
  never removed the directory — the source of the ~800 empty
  `cortexdf_export_*` dirs previously seen in `%TEMP%`. Now wrapped in
  `try/finally` with `shutil.rmtree`. The log-`.zip` extraction dir
  (`cortexdf_logs_*`) similarly had no cleanup; `LogArtifacts.cleanup()` is now
  called from a `finally` in the analyzer (plus a `__del__` backstop).
- **Import staging directory permissions** (`app/core/case_import.py`). The
  streaming-import staging dir holds briefly-decrypted evidence; it is now
  created `0o700` (real on POSIX; on Windows it inherits the data-root ACL,
  same as every other file in the case tree).

### Verified fine (no change needed)

- **Subprocess injection.** *Method:* grepped the whole repo for `subprocess`,
  `Popen`, `os.system`, `os.popen`, `shell=`. There is exactly **one**
  subprocess call site (`volatility_runner.py`, via the shared
  `app/core/proc.py`). `shell=True` appears **nowhere**; `os.system` /
  `os.popen` appear nowhere. Commands are always built as a **list**
  (`["vol", "-q", "-r", "json", "-f", <image path>, <plugin>]`), so an evidence
  path containing shell metacharacters (`$(...)`, `;`, `|`, spaces) is passed
  as one literal `argv` element and never reaches a shell. `plugin` names are a
  fixed in-code set. A regression test builds a command with a deliberately
  hostile path and asserts it survives unsplit as the value of `-f`.
- **Passphrase handling.** *Method:* grepped `passphrase` / `pw` / `password`
  through every module, and checked for a logging framework. **The project has
  no logging framework and writes no log files** (the only `print` is the
  migration list at startup), so the passphrase cannot be logged. It is never
  interpolated into an exception message (the decrypt-failure text is a fixed
  string), never `repr`'d, and the UI reads it with
  `QLineEdit.EchoMode.Password` and never echoes it back. Workers surface only
  `str(exc)` to the UI, never a traceback with locals.
- **Signing-key randomness.** `Ed25519PrivateKey.generate()` (OpenSSL CSPRNG
  via `cryptography`) is used directly; nothing seeds or substitutes it.
- **Bundle inner-path traversal.** `bundle._safe_relative()` (added with the
  streaming format) rejects absolute / drive / `..` / NUL inner names on both
  separators before extraction; re-confirmed and tightened during this audit.
- **`mkstemp` usage.** `_zip_directory` uses `tempfile.mkstemp` (creates
  `0o600`) and unlinks in a `finally`. `bundle.open_bundle`'s compat shim uses
  `TemporaryDirectory` (auto-cleaned, `0o700`).
- **AI Case Explanation network egress.** The one network call CortexDF makes
  (the optional local-Ollama narration) is fenced to a loopback address at the
  code level: `OllamaClient` raises `NonLocalEndpointError` at construction for
  any non-loopback host unless `CORTEXDF_ALLOW_REMOTE_OLLAMA=1` is set
  deliberately. The model receives only a hash-recorded structured payload, never
  raw evidence or the database. Same data-locality ethic as never uploading
  evidence. Tested in `tests/test_ai_explanation.py`.

### Documented limitation (accepted / out of scope)

- **Encryption is bound to the OS account, not to an app password.** The case
  database *is* encrypted at rest (see *At-rest encryption* above), but the key
  sits in Windows Credential Manager and is handed to any process running as
  this user. An attacker with a live session on the machine reads the case data
  as easily as the application does. The app-level login that would fix this is
  **Phase 2**, deferred pending supervisor discussion.
- **Evidence copies are still plaintext.** `data/<case>/evidence/original/` holds
  the read-only originals (multi-GB memory images, log archives) as ordinary
  files; only the database around them is encrypted. Encrypting those too would
  mean decrypting a 15 GB image on every analyzer run. The realistic protection
  layer for them remains **OS full-disk encryption (BitLocker / FileVault /
  LUKS)**, which is recommended regardless. The Ed25519 signing private key is
  likewise stored **unencrypted** (`NoEncryption()` PKCS8) in `~/.cortexdf/` —
  same threat model, same mitigation.
- **Bundle signatures are trust-on-first-use, not CA-backed.** A signature
  proves "this installation produced this bundle, unaltered since" — it does
  **not** chain to any external trust root. A recipient can compare the
  embedded public-key fingerprint to one they already trust. Because the
  verifying key is embedded in the bundle, a malicious party can produce a
  self-consistent signed bundle; hence the path-traversal hardening above
  treats a "verified" bundle's contents as still-untrusted for filesystem
  purposes.
- **Intentional host-path disclosure.** `Analysis_Runs.command_executed` /
  `output_path` store the full local `vol` command line (including the evidence
  image path, which contains the OS username) **verbatim**, and the export
  dialog warns *"This bundle will include local file paths from this machine…
  Continue?"* before every export. This is a deliberate audit-trail decision,
  not a finding. A handful of error messages (evidence source path, a corrupt
  signing-key path) also contain full paths; they are shown only to the local
  user who already sees those paths in every file dialog.
- **No secure memory wipe of the passphrase.** The passphrase is a Python
  `str`; CPython strings are immutable and garbage-collected at an unpredictable
  time, and the derived AES key is `bytes`, also not zeroised. A true
  secure-erase is not implementable in portable Python without a native
  extension, and is **not implemented** — do not assume the passphrase or key
  is gone from process memory immediately after use. The `BundleImportWorker` /
  `ExportWorker` QThread objects also retain `self._pw` for their (Qt-parented)
  lifetime.
- **`getpass.getuser()` as the custody actor.** The OS username is recorded as
  the `actor` on every chain-of-custody event and shown in the UI. This is
  intentional forensic attribution, not a disclosure.

### Dependency scan

*Method:* `pip-audit` (installed cleanly). `pip-audit -r requirements.txt` and
an audit of the exact installed versions of CortexDF's dependency tree:

- **All dependencies are clean.** `pip-audit -r requirements.txt` and an audit
  of the exact installed versions of the dependency tree both report **no known
  vulnerabilities** — `cryptography 50.0.1` (the security-critical one),
  `PySide6 6.11.2`, `Jinja2 3.1.6`, `volatility3 2.28.0`, `dissect.ntfs` /
  `dissect.volume` / `dissect.eventlog`, `regipy`, `pytest 9.1.1`, and their
  transitives.
- **`pytest` pin was raised to `>=9.0.3`** to close PYSEC-2026-1845 (predictable
  `/tmp/pytest-of-<user>` dir → local DoS / possible priv-esc on **UNIX**;
  test-infra only, not shipped, and the project runs on Windows — but the fix is
  free). The installed pytest was already 9.1.1; the full suite passes on it with
  `-W error::DeprecationWarning`, so the major-version bump introduced no
  fixture / plugin / deprecation breakage.
- `pillow` (transitive via `volatility3`, which declares it for image-rendering
  plugins CortexDF never invokes — it uses `vol -r json` for text plugins only)
  shows advisories in 12.2.0, fixed in 12.3.0. Recommend `pip install -U
  pillow`; not exercised by any CortexDF code path.
- The 51 advisories `pip-audit` reports for the *whole environment*
  (`gitpython`, `starlette`, `python-multipart`, and most of the `pillow` set)
  are in packages pulled by unrelated tooling (`streamlit`), **not** in
  CortexDF's dependency tree.

---

## Project limitations & deferred work (for the graduation report)

Everything below is a *known, deliberate* boundary — documented, not hidden.

### Deferred external dependencies (native-build / environment issues)

- **EWF2 (`.Ex01`) images — not supported.** E01 (EWF1, including split sets)
  is read with the pure-Python `dissect.evidence`; it has no EWF2 reader and
  `pyewf` is a native build. An `.Ex01` is refused with the `ewfexport`
  conversion command. The same applies to virtual-disk containers (VMDK, VHDX,
  dynamic VHD, QCOW2, VDI) and AFF — refused with `qemu-img` / `affconvert`.
- **`pytsk3` — not used.** The Sleuth Kit Python binding is a native build;
  Stage 4 uses the pure-Python `dissect.ntfs` / `dissect.volume` instead.
- **PDF reports — delivered in 1.0.9 with Qt, not a library.** `weasyprint`
  needed native Pango/cairo/GDK-PixBuf libs absent on the build machine, which
  is why PDF was deferred; 1.0.9 lays the report out with the Qt already in the
  app (see "Report Generator").
- **`python-evtx` — rejected** (not deferred): it raises `KeyError` on BinXML
  variant types in real modern EVTX. `dissect.eventlog` is used instead.

### Scope boundaries (by design)

- **Disk analysis is limited-scope:** NTFS `$MFT` + Prefetch + a fixed Registry
  key set (Run / RunOnce / RecentDocs / UserAssist), and a live-tree file
  listing for ext2/3/4. No file carving, no deleted-inode recovery on ext, no
  BitLocker/LUKS decryption, no full hive walk. FAT/exFAT/XFS/Btrfs/HFS+/APFS/
  ReFS are detected and named, not parsed. Multi-partition images: flagged,
  but only the first NTFS volume is parsed (every ext volume is listed).
- **The ext file listing is in the timeline on demand, not materialised.** Like
  the NTFS `$MFT`, its timestamps are served by the Timeline's "Filesystem"
  view (a Linux root filesystem is 100k-500k entries x 4 timestamps). It feeds
  `FILE_PATH` IOCs (executable / script extensions only) and Pivot Search; it
  is not used by the time-windowed corroboration search.
- **`$FILE_NAME` MFT timestamps are not stored** (only `$STANDARD_INFORMATION`).
  SI-vs-FN mismatch (timestomping) would be a Stage-7 signal — the columns can be
  added when needed.
- **IOC types are a closed set of 6** (`IP_ADDRESS`, `FILE_PATH`, `COMMAND_LINE`,
  `DLL_NAME`, `REGISTRY_PERSISTENCE_VALUE`, `DOMAIN`). `DOMAIN` exists only for a
  case with a packet capture. No `FILE_HASH` (reconstructed HTTP objects are
  hashed, but not extracted as IOCs).
- **Network analysis boundaries:** nothing is decrypted (TLS metadata only);
  HTTP/2, QUIC, 802.11 link layers and IPv6 fragment reassembly are out of
  scope; HTTP objects are rebuilt only when complete in the capture;
  beaconing needs ≥ 20 connections with ≤ 10 % interval spread (jittered or
  single-connection beacons are not detected); port scans are per-target
  (vertical) only. Throughput is ~7,000 packets/s (pure Python) on a
  connection-heavy capture.
- **MITRE mapping is intentionally partial** — only deterministic signals →
  well-documented techniques (six, all IDs verified against current
  attack.mitre.org). Ambiguous signals (psscan/pslist discrepancy) are reported
  as notes, never mapped. Not a comprehensive ATT&CK coverage claim.
- **The Risk Score is a rule-based prioritisation aid, not a verdict** — weights
  are transparent and deliberately approximate. The disclaimer
  (`risk_engine.DISCLAIMER`) appears anywhere the number is shown.
- **Log rule matching** is exact event-ID/channel matching for five documented
  patterns — not a general detection engine, and it depends on the source host
  having had the relevant audit policies enabled.
- **RAM analysis depends on Volatility 3** having / being able to fetch the right
  symbol table for the image's build.
- **The Timeline is a rebuilt cache** — `timeline_event_id` is not stable across
  rebuilds; `Disk_MFT_Entries` is projected on demand, never materialised;
  `RAM_Dlls` feeds IOCs only. Timestamps can be implausibly far-future (upstream
  Volatility bug) — `timeutil.is_plausible_timestamp` bounds any recency logic.

### Validation status

- **Stage 3 (RAM):** validated end-to-end on a **real 15 GB Windows 11 memory
  image** (781 process rows, 7 plugins, ~184 s).
- **Stage 4 (Disk):** validated on **two real images** — the public NPS
  `nps-2008-jean` (Windows XP, 10 GiB, split E01: 32,834 `$MFT` entries, 126
  Prefetch, 121 registry values; media MD5 through the E01 reader equals the
  one stored in the image) and a real bare ext4 image (file listing) — plus a
  `.cortexdf` export → import → re-analysis round trip of the Jean case with
  identical counts. Beyond those two images, coverage is the synthetic
  format-valid fixtures (hand-built `$MFT`, `offreg.dll` hives, SCCA builders,
  synthetic ext4 / EWF / GPT / MBR). Not yet validated on a real Windows 10/11
  NTFS image (v30 MAM-compressed Prefetch has only synthetic coverage).
- **Stage 5 (Log):** validated on **41,679 real Windows Event Log records**
  (0 parse errors; a genuine Defender-disabled pair flagged).
- **Stages 6–8:** validated against the **real case database** (35,782 timeline
  events, 5,100 IOCs, risk score, report). **Full-evidence** `.cortexdf`
  export→import round-tripped on the real `CASE-2026-0001` including its 15.3 GB
  memory image — 14.4 GiB bundle, export 88 s / 336 MB peak, import 127 s /
  245 MB peak, evidence byte-for-byte identical, 25/25 post-import checks
  (against an isolated copy of the production DB; the live DB was never written).
- **Re-running analysis on imported evidence** (1.0.3+): imported analysis
  outputs are read-only history, so a RAM / Disk / Log re-run writes into a
  new `rerun-<time>/` folder beside them (`fileops.writable_output_dir`, one
  implementation). Before this, a RAM or Log re-run crashed with
  `PermissionError` and left a run stuck RUNNING (evidence permanently "in
  progress"); a CaseManager safety net now closes any unfinished run as
  FAILED with an `ANALYSIS_FAILED` custody event if an analyzer dies for any
  reason. Imported outputs are re-filed under the evidence's new id and the
  imported runs' `output_path` points at the local copies.

### Cryptography / integrity caveats

- **The custody hash chain is global across all cases** in the one shared
  database — a tampered event anywhere invalidates every later event, including
  in other cases. Per-case sub-chains are not implemented.
- **A single-case `.cortexdf` bundle** proves its own events are individually
  self-consistent and unaltered since export; it **cannot** prove the origin
  database's other cases were untampered, nor that no event was omitted between
  the exported ones.
- **Bundle signatures are not third-party-verifiable** — no CA, no published key,
  no revocation. They prove "this installation produced this, unaltered since".
- **Database encryption is bound to the OS account, not an app password** — the
  live database *is* SQLCipher-encrypted at rest, but its key lives in Windows
  Credential Manager and is available to anything running as this user. An
  application login (Phase 2) is deferred. The evidence originals beside the
  database remain unencrypted. See "Security considerations → At-rest
  encryption of the case database".
- **Concurrency is single-process.** The `RLock` in `Database` protects threads
  within one process, not multiple app instances against one DB file.

### Optional AI Case Explanation (local Ollama)

- **Not latency-validated on the reference machine** — Ollama was not installed
  during development, so the module was built and tested entirely against a
  stubbed client. Grounding, endpoint safety, persistence and graceful
  degradation are fully covered; the actual prose quality and generation time
  need `tests/test_ai_explanation.py::test_real_ollama_end_to_end`
  (`@pytest.mark.integration`) run on a machine with Ollama. The model-choice
  reasoning (3B-class default) is documented as *expected, not measured*.
- **No live re-detection** — if Ollama is installed while the app is already
  running, the "AI Explanation" tab needs the app restarted to notice it.

### Smaller deferred items

- RAM/Disk analyzer *summary* findings still have no per-row `finding_sources`
  links (only the Log analyzer and the Stage-6 correlator write them). Wiring
  RAM/Disk row-level links would also let the Signal-A row-priority UI apply to
  those tables.
- `IocPanel` and the report's IOC section load all IOCs in memory (fine at
  5,100; the Timeline view is the one that's paginated).
- Stage 6 / 7 / 8 have **no `Analysis_Runs` row** — their run history is
  case-level custody events. A unified "what has run" view unions the two.
- `log_rules.RULES` is code, not investigator-editable configuration.

### Not yet under version control

The project is a working tree, not a git repository. `.gitignore` is prepared
(excludes `data/`, all evidence-image and `.cortexdf` extensions, keys, IDE
folders) so the first `git init` + `git add .` is safe — **but** a large
unrelated file (`ubuntu_backup.img`, a personal system backup that lives in the
project folder) and the 29 GB real `data/` tree must be moved or confirmed
before the folder is zipped or pushed anywhere. See the pre-share checklist.
