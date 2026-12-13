"""End-to-end Log analysis against REAL local Windows Event Logs.

Deselected by default (marked ``integration``). ``Application.evtx`` and
``System.evtx`` are usually locked by the running Event Log service even
without Security's admin requirement, so export a copy first with
``wevtutil`` (no admin needed for these channels):

    wevtutil epl System System_export.evtx
    wevtutil epl Application Application_export.evtx
    # optional, needs admin:
    wevtutil epl Security Security_export.evtx

    mkdir logs_bundle && move *_export.evtx logs_bundle\\
    set CORTEXDF_TEST_LOG_DIR=%CD%\\logs_bundle
    python -m pytest -m integration tests/test_log_integration.py -s

Privacy: exported logs contain this machine's real hostname/usernames/SIDs.
Point ``CORTEXDF_TEST_LOG_DIR`` at a scratch copy -- never commit it.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.core.models import AcquisitionInput

pytestmark = pytest.mark.integration

_LOG_DIR = os.environ.get("CORTEXDF_TEST_LOG_DIR")


@pytest.mark.skipif(not _LOG_DIR, reason="set CORTEXDF_TEST_LOG_DIR to run")
def test_real_log_analysis_end_to_end(manager):
    log_dir = Path(_LOG_DIR)
    assert log_dir.is_dir(), f"not a directory: {log_dir}"
    assert list(log_dir.glob("*.evtx")), f"no .evtx files in {log_dir}"

    case = manager.create_case("Log integration", "real logs", "integration")
    evidence = manager.import_evidence(
        case.case_id, log_dir, "Logs",
        AcquisitionInput(acquisition_tool="wevtutil epl", source_description="integration test"),
    )

    summary = manager.run_log_analysis(
        evidence.evidence_id,
        progress=lambda d, t, m: print(f"[{d}/{t}] {m}"),
    )

    assert summary.any_succeeded, [o.error_message for o in summary.failed]
    assert manager.has_log_analysis(evidence.evidence_id)

    events = manager.log_events(evidence.evidence_id)
    assert events, "expected at least one parsed log event"
    assert any(e.timestamp for e in events)

    print("\nmodule outcomes:")
    for o in summary.outcomes:
        print(f"  {o.module:16} {o.status:10} rows={o.row_count}  {o.error_message or ''}")
    print("findings:")
    for f in summary.findings:
        print(f"  [{f.severity}] {f.title}")
