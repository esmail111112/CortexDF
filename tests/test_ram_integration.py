"""End-to-end RAM analysis against a REAL memory image and a REAL `vol` binary.

Deselected by default (marked ``integration``). Run it with:

    # point at a Windows memory image (any raw/lime/dmp Volatility 3 accepts)
    export CORTEXDF_TEST_MEMORY_IMAGE=/path/to/memory.raw
    # optional, if `vol` is not on PATH:
    export CORTEXDF_VOL=/path/to/vol
    python -m pytest -m integration tests/test_ram_integration.py -s

A small public CTF / DFIR image works well (e.g. one of the images from the
Volatility "Memory Samples" wiki, or an Ali Hadi / MemLabs image). The image is
imported through the normal pipeline (copied + hashed), so allow disk space and
time proportional to its size.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.core.models import AcquisitionInput
from app.core.volatility_runner import volatility_environment

pytestmark = pytest.mark.integration

_IMAGE = os.environ.get("CORTEXDF_TEST_MEMORY_IMAGE")


@pytest.mark.skipif(not _IMAGE, reason="set CORTEXDF_TEST_MEMORY_IMAGE to run")
def test_real_ram_analysis_end_to_end(manager, tmp_path):
    env = volatility_environment()
    assert env["ready"], f"Volatility not ready: {env}"
    assert Path(_IMAGE).is_file(), f"image not found: {_IMAGE}"

    case = manager.create_case("Integration", "real image", "integration")
    evidence = manager.import_evidence(
        case.case_id, _IMAGE, "RAM",
        AcquisitionInput(acquisition_tool="external", source_description="integration test"),
    )

    summary = manager.run_ram_analysis(
        evidence.evidence_id,
        progress=lambda d, t, m: print(f"[{d}/{t}] {m}"),
    )

    assert summary.any_succeeded, [o.error_message for o in summary.failed]
    assert manager.has_ram_analysis(evidence.evidence_id)

    procs = manager.ram_processes(evidence.evidence_id)
    assert procs, "expected at least one process from pslist/psscan"
    assert any(p.process_name for p in procs)

    runs = manager.analysis_runs(evidence.evidence_id, "RAM")
    assert runs and all(r.command_executed for r in runs)
    print("\nplugin outcomes:")
    for o in summary.outcomes:
        print(f"  {o.plugin:20} {o.status:10} rows={o.row_count}")
    print("findings:")
    for f in summary.findings:
        print(f"  [{f.severity}] {f.title}")
