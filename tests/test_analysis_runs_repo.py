"""Analysis_Runs repository CRUD + lifecycle."""

from __future__ import annotations

from app.core.analysis import AnalysisRun, AnalyzerType, RunStatus
from app.core.models import AcquisitionInput
from app.db.repositories import AnalysisRunsRepository


def _evidence(manager, make_file):
    case = manager.create_case("Runs repo", "", "inv")
    src = make_file(1024, name="m.raw")
    return manager.import_evidence(case.case_id, src, "RAM", AcquisitionInput())


def test_start_creates_running_row(db, manager, make_file):
    ev = _evidence(manager, make_file)
    repo = AnalysisRunsRepository(db)

    run = repo.start(
        AnalysisRun(
            case_id=ev.case_id, evidence_id=ev.evidence_id,
            analyzer_type=AnalyzerType.RAM, tool_name="volatility3",
            tool_version="2.28.0", plugin_or_module="windows.pslist",
            command_executed="vol -q -r json -f x windows.pslist",
            started_at="2026-09-01T00:00:00.000000Z",
        )
    )
    assert run.run_id is not None
    fetched = repo.get(run.run_id)
    assert fetched.status == RunStatus.RUNNING
    assert fetched.finished_at is None
    assert fetched.command_executed.endswith("windows.pslist")
    assert repo.has_running(ev.evidence_id) is True


def test_mark_completed_and_failed(db, manager, make_file):
    ev = _evidence(manager, make_file)
    repo = AnalysisRunsRepository(db)
    base = dict(
        case_id=ev.case_id, evidence_id=ev.evidence_id,
        analyzer_type=AnalyzerType.RAM, tool_name="volatility3",
        started_at="2026-09-01T00:00:00.000000Z",
    )

    ok = repo.start(AnalysisRun(plugin_or_module="windows.pslist", **base))
    repo.mark_completed(ok.run_id, "/data/out/pslist.json")
    assert repo.get(ok.run_id).status == RunStatus.COMPLETED
    assert repo.get(ok.run_id).output_path.endswith("pslist.json")
    assert repo.get(ok.run_id).finished_at is not None

    bad = repo.start(AnalysisRun(plugin_or_module="windows.netscan", **base))
    repo.mark_failed(bad.run_id, "exit code 1; stderr: kaboom")
    assert repo.get(bad.run_id).status == RunStatus.FAILED
    assert "kaboom" in repo.get(bad.run_id).error_message
    assert repo.has_running(ev.evidence_id) is False


def test_list_for_evidence_and_case(db, manager, make_file):
    ev = _evidence(manager, make_file)
    repo = AnalysisRunsRepository(db)
    for plugin in ("windows.pslist", "windows.psscan"):
        repo.start(AnalysisRun(
            case_id=ev.case_id, evidence_id=ev.evidence_id,
            analyzer_type=AnalyzerType.RAM, tool_name="volatility3",
            plugin_or_module=plugin, started_at="2026-09-01T00:00:00.000000Z",
        ))
    assert len(repo.list_for_evidence(ev.evidence_id)) == 2
    assert len(repo.list_for_evidence(ev.evidence_id, analyzer_type="RAM")) == 2
    assert len(repo.list_for_evidence(ev.evidence_id, analyzer_type="DISK")) == 0
    assert len(repo.list_for_case(ev.case_id)) == 2
