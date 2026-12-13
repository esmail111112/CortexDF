"""Stage 8 Part A -- the case Report Generator."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from app.core.events import CustodyEventType
from app.core.models import AcquisitionInput
from app.core.report import LIMITATIONS
from app.core.risk_engine import DISCLAIMER

ACQ = AcquisitionInput(acquisition_tool="dd", tool_version="8.32")

# every section heading of a case without packet captures, in order
REPORT_HEADINGS = ("1. Case Summary", "2. Evidence and Integrity", "3. Analysis Performed",
                   "4. Findings", "5. Indicators of Compromise", "6. Timeline (Excerpt)",
                   "7. MITRE ATT&amp;CK Mapping", "8. Risk Score", "9. Limitations and Scope",
                   "10. Report Provenance")


@pytest.fixture()
def report_case(manager, seed_source_rows, make_file):
    """A case with the full pipeline run + one evidence item that failed
    verification once (like the real incident)."""
    case = manager.create_case("Report", "", "Investigator One")
    cid = case.case_id

    # a normal RAM evidence with a real analysis run + correlated signal
    seed_source_rows(
        cid, "RAM",
        processes=[dict(id=None, pid=1000, ppid=4, process_name="evil.exe",
                        source_plugin="windows.pslist",
                        create_time="2026-08-24T10:00:00.000000Z")],
        network=[dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
                      remote_addr="203.0.113.9", remote_port=443, state="ESTABLISHED",
                      source_plugin="windows.netstat",
                      created_time="2026-08-24T10:01:00.000000Z")],
    )
    seed_source_rows(
        cid, "Logs",
        log_events=[
            dict(id=None, source="NETWORK", channel_or_log="pfirewall",
                 summary="ALLOW 192.168.1.9 -> 203.0.113.9:443",
                 details={"dst_ip": "203.0.113.9"},
                 timestamp="2026-08-24T10:01:05.000000Z"),
            dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
                 windows_event_id=7045, summary="Service Control Manager 7045",
                 timestamp="2026-08-24T10:02:00.000000Z"),
        ],
    )
    manager._findings.add(_service_finding(manager, cid))

    # an evidence item that fails verification
    src = make_file(4096, name="tamper.raw")
    ev = manager.import_evidence(cid, src, "RAM", ACQ)
    stored = Path(ev.stored_path)
    os.chmod(stored, stat.S_IWUSR | stat.S_IRUSR)
    stored.write_bytes(b"x" * 4096)
    manager.verify_evidence(ev.evidence_id)  # -> VERIFICATION_FAILED

    manager.build_correlation(cid)
    manager.compute_risk(cid)
    return manager, cid


def _service_finding(manager, cid):
    from app.core.findings import Finding, FindingCategory, FindingSeverity
    return Finding(
        case_id=cid, category=FindingCategory.LOG, severity=FindingSeverity.INFO,
        title="service_created: 1 matching event(s)",
        details={"rule": "service_created", "match_count": 1, "log_event_ids": []},
        source_reference="CortexDF/LogAnalyzer",
    )


# ---------------------------------------------------------------- content
def test_report_generates_valid_html_with_all_sections(report_case):
    m, cid = report_case
    row = m.generate_report(cid)

    assert row.format == "HTML"
    path = Path(row.file_path)
    assert path.exists() and path.parent.name == "reports"
    assert path.parent.parent.name == cid

    html = path.read_text(encoding="utf-8")
    assert html.lstrip().startswith("<!DOCTYPE html>")
    for heading in REPORT_HEADINGS:
        assert heading in html, f"missing section: {heading}"


def test_disclaimer_is_verbatim(report_case):
    m, cid = report_case
    html = Path(m.generate_report(cid).file_path).read_text(encoding="utf-8")
    # exactly the string from risk_engine, not paraphrased
    assert DISCLAIMER in html


def test_past_verification_failure_is_shown_not_hidden(report_case):
    m, cid = report_case
    html = Path(m.generate_report(cid).file_path).read_text(encoding="utf-8")
    assert "Verification failed" in html
    assert "verification failure</b> in its history" in html
    assert "part of the record" in html


def test_limitations_are_the_real_ones(report_case):
    m, cid = report_case
    html = Path(m.generate_report(cid).file_path).read_text(encoding="utf-8")

    # every curated limitation is rendered (allow for &-escaping, split on quotes)
    for lim in LIMITATIONS:
        safe = lim.replace("&", "&amp;")
        for ch in "'\"<>":
            safe = safe.split(ch)[0]
        assert len(safe) > 15 and safe.strip() in html

    # they are the real, project-specific ones -- not generic boilerplate
    assert "E01 (EWF1, incl. split)" in html
    assert "DOMAIN and FILE_HASH" in html
    assert "prioritization aid" in html
    assert html.count("<li>") >= len(LIMITATIONS)


def test_mitre_framed_as_partial_and_notes_unmapped_signals(report_case):
    m, cid = report_case
    html = Path(m.generate_report(cid).file_path).read_text(encoding="utf-8")
    assert "not a claim of comprehensive ATT&amp;CK coverage" in html
    assert "T1543.003" in html  # service creation mapped


def test_timeline_not_embedded_in_full(report_case):
    m, cid = report_case
    html = Path(m.generate_report(cid).file_path).read_text(encoding="utf-8")
    assert "<b>not</b> reproduced in full here" in html


# ---------------------------------------------------------------- staleness
def test_report_reflects_staleness(report_case):
    m, cid = report_case
    # not stale right after compute
    fresh = m.generate_report(cid)
    assert fresh.was_stale is False
    assert "Warning: stale derived data" not in Path(fresh.file_path).read_text(encoding="utf-8")

    # make it stale: a later analysis run
    m.db.execute(
        "UPDATE Analysis_Runs SET finished_at = '2099-01-01T00:00:00.000000Z' "
        "WHERE run_id = (SELECT MIN(run_id) FROM Analysis_Runs)"
    )
    assert m.risk_is_stale(cid) or m.correlation_is_stale(cid)

    stale = m.generate_report(cid)
    assert stale.was_stale is True
    html = Path(stale.file_path).read_text(encoding="utf-8")
    assert "Warning: stale derived data" in html
    assert "stale" in html.lower()


# ---------------------------------------------------------------- versioning
def test_each_generation_is_a_new_version_never_overwritten(report_case):
    m, cid = report_case
    r1 = m.generate_report(cid)
    r2 = m.generate_report(cid)
    r3 = m.generate_report(cid)

    assert r1.report_id != r2.report_id != r3.report_id
    assert len({r.file_path for r in (r1, r2, r3)}) == 3
    for r in (r1, r2, r3):
        assert Path(r.file_path).exists()

    listed = m.list_reports(cid)
    assert [r.report_id for r in listed] == [r3.report_id, r2.report_id, r1.report_id]


def test_generation_writes_a_custody_event(report_case):
    m, cid = report_case
    row = m.generate_report(cid)
    events = [e for e in m.custody_events(cid)
              if e.event_type == CustodyEventType.REPORT_GENERATED]
    assert events
    assert f"v{row.report_id}" in events[-1].result
    ok, _ = m.verify_custody_chain()
    assert ok




# ---------------------------------------------------------------- volume
def test_report_handles_larger_volume(manager, seed_source_rows):
    import time as _t
    case = manager.create_case("Volume", "", "inv")
    cid = case.case_id
    base = 1_700_000_000
    seed_source_rows(cid, "Logs", log_events=[
        dict(id=None, source="WINDOWS_EVENT", channel_or_log="System",
             windows_event_id=7036, summary=f"evt {i}",
             timestamp=_t.strftime("%Y-%m-%dT%H:%M:%S.000000Z", _t.gmtime(base + i)))
        for i in range(8000)
    ])
    manager.build_correlation(cid)
    manager.compute_risk(cid)

    t0 = _t.perf_counter()
    row = manager.generate_report(cid)
    assert _t.perf_counter() - t0 < 15
    html = Path(row.file_path).read_text(encoding="utf-8")
    # timeline is bounded, not 8000 rows in the HTML
    assert html.count("<tr>") < 1500
    assert "8,000" in html or "8000" in html  # the total is reported
