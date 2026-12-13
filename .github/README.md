# CortexDF

CortexDF is an **offline desktop digital forensics platform** for Windows. It imports evidence (memory images, disk
images, Windows event logs and network packet captures), hashes and verifies it, runs the matching analysers, and
brings the results together in one timeline, an IOC list, a MITRE ATT&CK and risk view, and a case report. It runs on
your own computer as a single-user application; nothing is uploaded anywhere.

It is a **graduation project** (prototype), version **1.0.9**.

## What it does

- **Evidence intake:** each item is copied into the case, hashed with SHA-256, kept read-only and re-verified on demand.
  Imports, verifications, analyses, reports and exports are recorded in a hash-chained chain of custody.
- **Memory (RAM):** analysis through Volatility 3: processes and process tree, network connections, DLLs, command
  lines and system information.
- **Disk:** raw / dd / img and E01 images (split sets included). For Windows disks: NTFS `$MFT`, Prefetch and a fixed
  set of Registry keys. For Linux ext2/3/4 disks: a file listing with timestamps.
- **Logs:** Windows Event Log, Sysmon and the Windows Firewall log, with deterministic event-ID rules; each Finding is
  linked to the events behind it.
- **Network:** `.pcap` / `.pcapng` captures: connections, DNS, unencrypted HTTP (files sent over HTTP are rebuilt and
  stored neutralised), TLS server names, and beaconing / port-scan measurements.
- **Correlation:** a cross-source timeline, IOCs, an attack-chain view, MITRE ATT&CK mapping and a rule-based risk score,
  always shown with its disclaimer (a prioritisation aid, not a determination).
- **Reports and transfer:** HTML and PDF case reports; signed, encrypted `.cortexdf` bundles for moving a case to
  another computer. The case database is encrypted at rest (SQLCipher).

## What it does not do

It does not perform incident response (no containment, isolation or remediation). It does not read other filesystems'
contents (FAT/exFAT, XFS, Btrfs, APFS, ReFS are detected and named), decrypt BitLocker/LUKS volumes, open EWF2
(`.Ex01`) or virtual-disk files (VMDK, VHDX, QCOW2, VDI), decrypt captured TLS traffic, or parse HTTP/2, QUIC or Wi-Fi
captures. It is single-user and not networked.

## Run the demo package (no Python needed)

1. Download `CortexDF-Demo-Ready-v1.0.9.zip` from this repository's **Releases** page.
2. **Antivirus first:** the program is not code-signed. Extract the zip to the folder you will run it from, and add
   its `Run the App` folder to your antivirus as a trusted application / scan exclusion (Kaspersky was tested; see
   `Run the App\DISTRIBUTION.md` → *Antivirus*).
3. Start `Run the App\CortexDF.exe`. Keep the `_internal` folder next to it.

The demo package starts with no cases and keeps everything in a `data` folder beside the program (portable mode), so it
does not touch any other CortexDF installation. A typical session: **New Case → Import Evidence → run the analysers →
Risk & MITRE → Report.**

**Requirements:** Windows, 64-bit (developed and tested on Windows 11). Two features need a separate, optional
install, and everything else works without them:

- **RAM analysis** needs Volatility 3 (`pip install volatility3`; see `DISTRIBUTION.md`).
- The **AI Case Explanation** tab needs Ollama with a small local model; it only talks to `localhost`.

## Verify the download

SHA-256 of `CortexDF-Demo-Ready-v1.0.9.zip`:

```
c305a226b6829dfabf5b1a0cd3fdeea68d2ba837010eb6e7cd0cacc3964dbcc8
```

Check it in PowerShell: `Get-FileHash .\CortexDF-Demo-Ready-v1.0.9.zip -Algorithm SHA256`

## Run from source

Python 3.11 or newer (developed and tested on Python 3.14, Windows 11).

```
python -m pip install -r requirements.txt
python app/main.py
```

Run from source, the app keeps its cases in a `data/` folder inside the project; that folder is never committed.
Tests: `python -m pytest`.

The source in this repository is the v1.0.9 code. Left out on purpose: the developer-machine safety hook under
`.claude/`, its unit test `tests/test_data_guard_hook.py`, and the empty `data/.gitkeep` placeholder.

## Documentation

- `README.md`: the full technical description (architecture, database schema, every analyser, security
  considerations, and *Project limitations & deferred work*).
- `DISTRIBUTION.md`: notes for someone running the packaged program (antivirus, data location, optional installs).

## Licence

No licence file is included yet.
