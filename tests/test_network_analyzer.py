"""NetworkAnalyzer orchestration through CaseManager -- the same contract as the
RAM / Disk / Log analyzers: the PRE_ANALYSIS gate, the per-evidence lock, one
Analysis_Runs row per sub-module, independent sub-module failure, re-run
supersede, custody events, and the reconstructed-file rules."""

from __future__ import annotations

import hashlib
import os
import shutil
import zipfile
from pathlib import Path

import pytest

from app.core import analysis_lock
from app.core.carved_store import HEADER_SIZE, read_original
from app.core.case_manager import CaseManagerError, EvidenceNotReadyError
from app.core.events import CustodyEventType
from app.core.findings import FindingCategory, FindingSeverity
from app.core.models import AcquisitionInput
from app.core.network_analyzer import EXTRACTED_SUFFIX, NETWORK_MODULES
from tests._synth_pcap import (
    T0, beacon_records, http_get, http_response, port_scan_records, tcp_session, write_pcap,
)

NET = Path(__file__).parent / "fixtures" / "network"


@pytest.fixture()
def net_case(manager):
    return manager.create_case("Network case", "", "Investigator")


def _import(manager, case, src: Path):
    return manager.import_evidence(case.case_id, src, "Network",
                                   AcquisitionInput(acquisition_tool="tcpdump"),
                                   on_duplicate=lambda _i: True)


def _findings(manager, ev, **kw):
    return [f for f in manager.evidence_findings(ev.evidence_id, include_superseded=False)
            if f.category == FindingCategory.NETWORK]


# -- happy path on a real capture ----------------------------------------------------
def test_real_http_capture_all_modules_complete(manager, net_case):
    ev = _import(manager, net_case, NET / "http.cap")
    s = manager.run_network_analysis(ev.evidence_id)
    assert {o.module for o in s.completed} == set(NETWORK_MODULES)
    assert s.failed == []
    counts = manager.network_counts(ev.evidence_id)
    assert counts == {"connections": 3, "dns": 1, "http": 2, "tls": 0, "files": 2,
                      "files_reconstructed": 2}
    runs = manager.analysis_runs(ev.evidence_id, "NETWORK")
    assert {r.plugin_or_module for r in runs} == set(NETWORK_MODULES)
    assert all(r.status == "COMPLETED" and r.command_executed and r.output_path for r in runs)
    assert all(Path(r.output_path).is_file() for r in runs)
    events = [e.event_type for e in manager.evidence_custody_events(ev.evidence_id)]
    assert CustodyEventType.ANALYSIS_STARTED in events
    assert CustodyEventType.ANALYSIS_COMPLETED in events
    assert manager.verify_custody_chain()[0] is True
    assert manager.evidence_analysis_status(ev.evidence_id) == manager.ANALYSIS_ANALYZED
    [info] = manager.network_capture_info(ev.evidence_id)
    assert info.frame_count == 43 and info.first_packet == "2004-05-13T10:17:07.311224Z"


def test_reconstructed_files_are_hashed_suffixed_and_match(manager, net_case):
    ev = _import(manager, net_case, NET / "http.cap")
    manager.run_network_analysis(ev.evidence_id)
    files = [f for f in manager.net_files_page(ev.evidence_id) if f.status == "RECONSTRUCTED"]
    assert sorted(f.file_name for f in files) == ["ads", "download.html"]
    for f in files:
        p = Path(f.stored_path)
        assert p.name.endswith(EXTRACTED_SUFFIX)       # never directly executable
        assert "derived" in p.parts and "network" in p.parts
        # stored neutralised: the original comes back only through the decoder
        assert hashlib.sha256(read_original(p)).hexdigest() == f.sha256
        assert hashlib.sha256(p.read_bytes()).hexdigest() != f.sha256
        assert p.stat().st_size == f.size_bytes + HEADER_SIZE


def test_every_real_fixture_analyses_without_a_failed_module(manager, net_case):
    for cap in sorted(NET.iterdir()):
        if cap.suffix not in (".pcap", ".pcapng", ".cap"):
            continue
        ev = _import(manager, net_case, cap)
        s = manager.run_network_analysis(ev.evidence_id)
        assert s.failed == [], (cap.name, [(o.module, o.error_message) for o in s.failed])


# -- gate / lock / type --------------------------------------------------------------
def test_wrong_type_and_lock_and_gate(manager, net_case, tmp_path):
    ev = _import(manager, net_case, NET / "dns.cap")
    other = manager.import_evidence(net_case.case_id, NET / "NTP_sync.pcap", "Logs",
                                    AcquisitionInput())
    with pytest.raises(CaseManagerError):
        manager.run_network_analysis(other.evidence_id)
    assert analysis_lock.try_acquire(ev.evidence_id, label="someone else")
    try:
        with pytest.raises(analysis_lock.AnalysisBusyError):
            manager.run_network_analysis(ev.evidence_id)
    finally:
        analysis_lock.release(ev.evidence_id)
    # tamper with the stored original -> PRE_ANALYSIS verification blocks the run
    stored = Path(ev.stored_path)
    os.chmod(stored, 0o644)
    stored.write_bytes(stored.read_bytes() + b"x")
    with pytest.raises(EvidenceNotReadyError):
        manager.run_network_analysis(ev.evidence_id)
    assert manager.network_counts(ev.evidence_id)["connections"] == 0


# -- failure isolation ---------------------------------------------------------------
def test_one_failing_module_never_aborts_the_others(manager, net_case, monkeypatch):
    from app.core import net_http

    def boom(self, p, flow, from_orig):
        raise RuntimeError("synthetic parser failure")
    monkeypatch.setattr(net_http.HttpCollector, "on_packet", boom)
    ev = _import(manager, net_case, NET / "http.cap")
    s = manager.run_network_analysis(ev.evidence_id)
    failed = {o.module: o.error_message for o in s.failed}
    assert set(failed) == {"http"} and "synthetic parser failure" in failed["http"]
    assert {o.module for o in s.completed} == set(NETWORK_MODULES) - {"http"}
    assert manager.network_counts(ev.evidence_id)["connections"] == 3
    warn = [f for f in _findings(manager, ev) if f.severity == FindingSeverity.WARNING]
    assert any("http module failed" in f.title for f in warn)
    run = next(r for r in manager.analysis_runs(ev.evidence_id, "NETWORK")
               if r.plugin_or_module == "http")
    assert run.status == "FAILED" and "synthetic" in run.error_message


def test_not_a_capture_fails_every_module_with_the_reason(manager, net_case, tmp_path):
    junk = tmp_path / "notes.pcap"
    junk.write_bytes(b"this is not a packet capture" * 10)
    ev = _import(manager, net_case, junk)
    s = manager.run_network_analysis(ev.evidence_id)
    assert s.completed == [] and len(s.failed) == len(NETWORK_MODULES)
    assert all("pcap" in (o.error_message or "") for o in s.failed if o.module != "patterns")
    assert manager.evidence_analysis_status(ev.evidence_id) == manager.ANALYSIS_FAILED


def test_write_refused_by_the_os_is_recorded_not_fatal(manager, net_case, monkeypatch):
    real_open = open

    def guarded(path, mode="r", *a, **kw):
        # what Windows Defender does to a reconstructed payload it flags
        if str(path).endswith(EXTRACTED_SUFFIX + ".part") and "w" in mode:
            raise PermissionError("Operation did not complete successfully because "
                                  "the file contains a virus")
        return real_open(path, mode, *a, **kw)
    ev = _import(manager, net_case, NET / "http_gzip.cap")
    monkeypatch.setattr("builtins.open", guarded)
    s = manager.run_network_analysis(ev.evidence_id)
    assert s.failed == []
    [f] = manager.net_files_page(ev.evidence_id)
    assert f.status == "NOT_SAVED" and f.sha256 and "antivirus" in f.status_reason
    assert f.stored_path is None


# -- re-run -----------------------------------------------------------------------------
def test_rerun_replaces_rows_and_supersedes_findings(manager, net_case):
    ev = _import(manager, net_case, NET / "http.cap")
    manager.run_network_analysis(ev.evidence_id)
    first = {f.finding_id for f in _findings(manager, ev)}
    manager.run_network_analysis(ev.evidence_id)
    assert manager.network_counts(ev.evidence_id)["http"] == 2            # not 4
    assert len(manager.network_capture_info(ev.evidence_id)) == 1
    active = {f.finding_id for f in _findings(manager, ev)}
    assert active and not (active & first)
    old = [manager.get_finding(i) for i in first]
    assert all(f.superseded_by_id is not None for f in old)
    assert len(manager.analysis_runs(ev.evidence_id, "NETWORK")) == 2 * len(NETWORK_MODULES)


# -- several captures in one evidence item -----------------------------------------------
def test_folder_of_captures_is_read_as_one_evidence_item(manager, net_case, tmp_path):
    folder = tmp_path / "captures"
    folder.mkdir()
    shutil.copy(NET / "dns.cap", folder / "a.cap")
    shutil.copy(NET / "http.cap", folder / "b.cap")
    (folder / "readme.txt").write_text("not a capture")
    ev = _import(manager, net_case, folder)          # the importer zips a folder
    assert ev.file_name == "captures.zip"
    manager.run_network_analysis(ev.evidence_id)
    infos = manager.network_capture_info(ev.evidence_id)
    assert [i.source_file for i in infos] == ["a.cap", "b.cap"]
    c = manager.network_counts(ev.evidence_id)
    assert c["dns"] == 19 + 1 and c["http"] == 2


# -- pattern findings -------------------------------------------------------------------
def test_pattern_findings_link_their_connections(manager, net_case, tmp_path):
    recs = beacon_records(count=24, interval=60.0,
                          jitter=[(i % 3 - 1) * 0.4 for i in range(24)])
    recs += port_scan_records(start=T0 + 30)
    recs.sort(key=lambda r: r.ts)
    ev = _import(manager, net_case, write_pcap(tmp_path / "mix.pcap", recs))
    s = manager.run_network_analysis(ev.evidence_id)
    assert len(s.beacons) == 1 and len(s.port_scans) == 1
    fs = {f.details.get("pattern"): f for f in _findings(manager, ev)
          if f.details.get("pattern")}
    b, p = fs["beaconing"], fs["port_scan"]
    assert b.severity == p.severity == FindingSeverity.WARNING
    assert b.details["connection_count"] == 24 and b.details["dst_port"] == 443
    assert "not a maliciousness judgement" in b.summary
    assert p.details["distinct_ports"] == 100
    linked = manager.finding_source_rows(b.finding_id)
    assert len(linked) == 24 and {r["source_table"] for r in linked} == {"Net_Connections"}
    flagged = manager.net_connections_count(ev.evidence_id, flagged=True)
    assert flagged == 24 + 100


def test_zip_member_listing_ignores_non_captures(tmp_path):
    from app.core.network_analyzer import NetworkArtifacts
    z = tmp_path / "e.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.write(NET / "dns.cap", "x/one.cap")
        zf.writestr("x/notes.txt", "hello")
    art = NetworkArtifacts(z)
    try:
        assert [n for n, _p in art.captures()] == ["x/one.cap"]
    finally:
        art.cleanup()


def test_http_download_reconstruction_end_to_end(manager, net_case, tmp_path):
    body = os.urandom(4096)
    recs = tcp_session("10.0.0.5", "198.51.100.20", 51000, 80, T0,
                       request=http_get("/p/tool.exe", "dl.example.org"),
                       response=http_response(body), segment=700)
    ev = _import(manager, net_case, write_pcap(tmp_path / "dl.pcap", recs))
    manager.run_network_analysis(ev.evidence_id)
    [f] = manager.net_files_page(ev.evidence_id)
    assert f.status == "RECONSTRUCTED" and f.file_name == "tool.exe"
    assert read_original(f.stored_path) == body
    assert body not in Path(f.stored_path).read_bytes()
    assert f.sha256 == hashlib.sha256(body).hexdigest()


# -- patterns on REAL captures ----------------------------------------------------------
def test_real_nmap_scan_is_detected_as_port_scan_shaped_activity(manager, net_case):
    ev = _import(manager, net_case, NET / "nmap_standard_scan.pcap")
    s = manager.run_network_analysis(ev.evidence_id)
    [scan] = s.port_scans
    assert (scan.orig_ip, scan.resp_ip) == ("192.168.100.103", "192.168.100.102")
    assert scan.distinct_ports == 1000          # `nmap 192.168.100.102`: the default 1,000 ports
    assert scan.failed_attempts == 2000         # every probe sent from two source ports, unanswered
    assert s.beacons == []


@pytest.mark.parametrize("name", ["http.cap", "dns.cap", "xmpp-ssl.pcapng", "NTP_sync.pcap",
                                  "pcapng-example.pcapng", "http_redirects.pcapng",
                                  "imap-ssl.pcapng", "teardrop.cap"])
def test_real_benign_captures_are_true_negatives(manager, net_case, name):
    ev = _import(manager, net_case, NET / name)
    s = manager.run_network_analysis(ev.evidence_id)
    assert s.port_scans == [] and s.beacons == []


def test_identical_objects_are_stored_once(manager, net_case, tmp_path):
    """The same content transferred repeatedly (a polled script) is one file on
    disk; every row that carried it points at that copy."""
    body = b"same payload " * 300
    recs = []
    for i in range(5):
        recs += tcp_session("10.0.0.5", "198.51.100.20", 51000 + i, 80, T0 + i,
                            request=http_get(f"/poll/{i}.js", "cdn.example.org"),
                            response=http_response(body))
    ev = _import(manager, net_case, write_pcap(tmp_path / "poll.pcap", recs))
    manager.run_network_analysis(ev.evidence_id)
    rows = manager.net_files_page(ev.evidence_id)
    assert len(rows) == 5 and {r.status for r in rows} == {"RECONSTRUCTED"}
    assert len({r.stored_path for r in rows}) == 1
    folder = Path(rows[0].stored_path).parent
    assert [p.name for p in folder.iterdir()] == [Path(rows[0].stored_path).name]
