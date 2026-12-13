"""``windows.info`` -- the 7th RAM plugin: parser, storage, Finding, isolation.

The parser is tested against ``tests/fixtures/volatility/info.json``, which is
the **real** output of Volatility 3 2.28.0 ``windows.info`` on this project's
Windows 11 (build 26100) reference image. Only the ``Symbols`` value was
rewritten, because it embeds the capturing machine's account name in a local
path; every Variable *name* -- which is what the parser keys on -- is verbatim.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from app.core.analysis import RunStatus
from app.core.findings import FindingCategory, FindingSeverity
from app.core.ram_analyzer import DEFAULT_PLUGINS, RamAnalyzer
from app.core.volatility_parser import INFO_PLUGIN, VolatilityParser, describe_os
from tests.conftest import FakeVolatilityRunner

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

FIXTURE = Path(__file__).parent / "fixtures" / "volatility" / "info.json"


def _analyzer(db, manager, runner) -> RamAnalyzer:
    return RamAnalyzer(db, manager.data_root, actor="tester", runner=runner)


def _parse_fixture():
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return VolatilityParser.parse(INFO_PLUGIN, data, evidence_id=1, run_id=2)[0]


# ------------------------------------------------------------------ parser
def test_fixture_is_the_variable_value_shape_windows_info_really_emits():
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert isinstance(data, list) and len(data) == 20
    assert all(set(rec) >= {"Variable", "Value"} for rec in data)
    # every Value arrives as a string -- booleans and numbers included
    assert all(isinstance(rec["Value"], str) for rec in data)
    names = {rec["Variable"] for rec in data}
    assert {"Kernel Base", "Is64Bit", "Major/Minor", "KeNumberProcessors",
            "SystemTime", "NtSystemRoot", "NtProductType", "NtMajorVersion",
            "NtMinorVersion", "MachineType", "Symbols"} <= names


def test_parses_the_real_captured_output():
    info = _parse_fixture()
    assert info.os_summary == "Windows 11 (build 26100), x64"
    assert info.nt_major_version == 10 and info.nt_minor_version == 0
    assert info.major_minor == "15.26100"
    assert info.build_number == 26100          # from Major/Minor, not NtMajorVersion
    assert info.is_64bit is True and info.is_pae is False
    assert info.processor_count == 12
    assert info.machine_type == 34404          # 0x8664 == AMD64
    assert info.nt_system_root == r"C:\WINDOWS"
    assert info.nt_product_type == "NtProductWinNt"
    assert info.kernel_base == "0xf807eee00000"
    assert info.dtb == "0x1ae000"
    assert info.layer_name == "0 WindowsIntel32e"
    # acquisition time, normalised to the project's canonical UTC form
    assert info.system_time == "2026-08-29T08:52:04.000000Z"
    # nothing captured is lost to the parser's opinion
    assert len(info.raw_variables) == 20
    assert info.raw_variables["PE TimeDateStamp"]


def test_fixture_carries_no_account_name():
    assert "AppData" not in FIXTURE.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "major,minor,build,expected",
    [
        (10, 0, 26100, "Windows 11 (build 26100)"),
        (10, 0, 22000, "Windows 11 (build 22000)"),
        (10, 0, 19045, "Windows 10 (build 19045)"),
        (6, 1, 7601, "Windows 7 / Server 2008 R2 (build 7601)"),
        (None, None, None, "Windows (version not recovered)"),
    ],
)
def test_describe_os_uses_the_build_to_separate_10_from_11(major, minor, build, expected):
    assert describe_os(major, minor, build) == expected


def test_describe_os_notes_architecture_and_server_sku():
    assert describe_os(10, 0, 26100, is_64bit=True) == "Windows 11 (build 26100), x64"
    assert describe_os(10, 0, 26100, is_64bit=False) == "Windows 11 (build 26100), x86"
    assert "[server]" in describe_os(10, 0, 20348, product_type="NtProductServer")


def test_empty_or_unusable_output_yields_no_row_rather_than_a_row_of_nulls():
    assert VolatilityParser.parse(INFO_PLUGIN, [], evidence_id=1, run_id=1) == []
    assert VolatilityParser.parse(INFO_PLUGIN, "nonsense", evidence_id=1, run_id=1) == []
    assert VolatilityParser.parse(
        INFO_PLUGIN, [{"nothing": "useful"}], evidence_id=1, run_id=1) == []


# ------------------------------------------------------------------ storage
def test_analysis_stores_one_row_and_a_finding(db, manager, ram_evidence):
    summary = _analyzer(db, manager, FakeVolatilityRunner()).analyze(
        ram_evidence, ram_evidence.stored_path)
    assert INFO_PLUGIN in {o.plugin for o in summary.completed}

    info = manager.ram_system_info(ram_evidence.evidence_id)
    assert info is not None
    assert info.os_summary == "Windows 11 (build 26100), x64"
    assert info.build_number == 26100
    assert db.query_one(
        "SELECT COUNT(*) FROM RAM_System_Info WHERE evidence_id = ?",
        (ram_evidence.evidence_id,))[0] == 1

    findings = [f for f in manager.evidence_findings(ram_evidence.evidence_id)
                if f.category == FindingCategory.RAM]
    info_findings = [f for f in findings if f.details.get("plugin") == INFO_PLUGIN]
    assert len(info_findings) == 1
    finding = info_findings[0]
    assert finding.severity == FindingSeverity.INFO
    assert "Windows 11 (build 26100), x64" in finding.title
    assert finding.details["build_number"] == 26100
    assert finding.details["system_time"] == "2026-08-29T08:52:04.000000Z"


def test_rerun_replaces_the_row_rather_than_accumulating(db, manager, ram_evidence):
    analyzer = _analyzer(db, manager, FakeVolatilityRunner())
    analyzer.analyze(ram_evidence, ram_evidence.stored_path)
    analyzer.analyze(ram_evidence, ram_evidence.stored_path)
    assert db.query_one(
        "SELECT COUNT(*) FROM RAM_System_Info WHERE evidence_id = ?",
        (ram_evidence.evidence_id,))[0] == 1


# ---------------------------------------------------- independent failure
def test_info_failing_does_not_affect_the_other_six(db, manager, ram_evidence):
    runner = FakeVolatilityRunner(fail={INFO_PLUGIN: "symbol table unavailable"})
    summary = _analyzer(db, manager, runner).analyze(
        ram_evidence, ram_evidence.stored_path)

    assert runner.calls == list(DEFAULT_PLUGINS)          # all still attempted
    assert [o.plugin for o in summary.failed] == [INFO_PLUGIN]
    assert {o.plugin for o in summary.completed} == set(DEFAULT_PLUGINS) - {INFO_PLUGIN}

    # the other six stored their rows as usual
    assert len(manager.ram_processes(ram_evidence.evidence_id)) == 27
    assert len(manager.ram_network(ram_evidence.evidence_id)) == 20
    assert len(manager.ram_dlls(ram_evidence.evidence_id)) == 30
    assert len(manager.ram_cmdlines(ram_evidence.evidence_id)) == 12
    assert manager.ram_system_info(ram_evidence.evidence_id) is None

    # a WARNING finding explains the gap, and the run is recorded as FAILED
    runs = {r.plugin_or_module: r for r in
            manager.analysis_runs(ram_evidence.evidence_id, "RAM")}
    assert runs[INFO_PLUGIN].status == RunStatus.FAILED
    warnings = [f for f in manager.evidence_findings(ram_evidence.evidence_id)
                if f.severity == FindingSeverity.WARNING
                and f.details.get("plugin") == INFO_PLUGIN]
    assert len(warnings) == 1
    assert manager.verify_custody_chain()[0] is True


def test_another_plugin_failing_does_not_affect_info(db, manager, ram_evidence):
    runner = FakeVolatilityRunner(fail={"windows.dlllist": "boom"})
    summary = _analyzer(db, manager, runner).analyze(
        ram_evidence, ram_evidence.stored_path)

    assert [o.plugin for o in summary.failed] == ["windows.dlllist"]
    info = manager.ram_system_info(ram_evidence.evidence_id)
    assert info is not None and info.build_number == 26100


def test_malformed_info_json_is_a_parse_failure_not_a_crash(db, manager, ram_evidence):
    runner = FakeVolatilityRunner(bad_json={INFO_PLUGIN})
    summary = _analyzer(db, manager, runner).analyze(
        ram_evidence, ram_evidence.stored_path)

    assert [o.plugin for o in summary.failed] == [INFO_PLUGIN]
    assert manager.ram_system_info(ram_evidence.evidence_id) is None
    assert len(manager.ram_processes(ram_evidence.evidence_id)) == 27


# ------------------------------------------------------------------ the strip
def test_panel_info_strip_shows_the_os_and_acquisition_time(manager, ram_evidence):
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from app.ui import theme
    from app.ui.ram_analysis_panel import RamAnalysisPanel

    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")

    manager._ram_analyzer = RamAnalyzer(
        manager.db, manager.data_root, actor="tester", runner=FakeVolatilityRunner())
    manager.run_ram_analysis(ram_evidence.evidence_id)

    panel = RamAnalysisPanel(manager, ram_evidence.evidence_id)
    assert panel._info_strip.isVisibleTo(panel)
    text = panel._info_strip.text()
    assert "Windows 11 (build 26100), x64" in text
    assert "12 CPUs" in text
    assert "2026-08-29T08:52:04.000000Z" in text
    # the full Variable/Value set is one hover away
    assert "Kernel Base" in panel._info_strip.toolTip()


def test_panel_info_strip_hidden_before_any_analysis(manager, ram_evidence):
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from app.ui.ram_analysis_panel import RamAnalysisPanel

    QApplication.instance() or QApplication([])
    panel = RamAnalysisPanel(manager, ram_evidence.evidence_id)
    assert not panel._info_strip.isVisibleTo(panel)
