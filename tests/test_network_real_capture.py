"""End-to-end run on an investigator-supplied real capture (opt-in).

    CORTEXDF_TEST_PCAP=/path/to/capture.pcap(ng) python -m pytest -m integration \
        tests/test_network_real_capture.py -s

Deselected by default like the other real-evidence integration tests. The
committed Wireshark samples already run through the same pipeline in the unit
suite; this is for a larger or malicious-traffic capture (for example one from
malware-traffic-analysis.net) that is deliberately NOT committed -- reconstructed
objects from such a capture are live malware, and an antivirus may block their
write (recorded as NOT_SAVED, which this test tolerates).
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from app.core.models import AcquisitionInput

CAPTURE = os.environ.get("CORTEXDF_TEST_PCAP")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not CAPTURE, reason="set CORTEXDF_TEST_PCAP to a real capture"),
]


def test_real_capture_end_to_end(manager):
    case = manager.create_case("Real capture", "", "Investigator").case_id
    ev = manager.import_evidence(case, Path(CAPTURE), "Network", AcquisitionInput())
    t = time.perf_counter()
    s = manager.run_network_analysis(ev.evidence_id)
    took = time.perf_counter() - t
    assert s.failed == [], [(o.module, o.error_message) for o in s.failed]
    counts = manager.network_counts(ev.evidence_id)
    assert counts["connections"] > 0
    summary = manager.build_correlation(case)
    risk = manager.compute_risk(case)
    report = manager.generate_report(case)
    print(f"\n  analysed in {took:.1f}s: {counts}; beacons={len(s.beacons)} "
          f"scans={len(s.port_scans)}; timeline={summary.timeline_event_count} "
          f"iocs={summary.ioc_count}; risk={risk.total_score} {risk.band}; "
          f"report={report.file_path}")
    assert Path(report.file_path).is_file()
