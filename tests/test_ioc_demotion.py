"""Frequency-based demotion of ubiquitous Windows system artifacts.

A real case produced ~14,000 "IOCs", overwhelmingly system DLLs that load in
nearly every process (ntdll.dll at 70-84 contributing rows). They are flagged,
kept, and held out of the DEFAULT view -- the same volume-reduction precedent
as the paged $MFT / DLL lists. Not a maliciousness judgement: a copy of one of
those names OUTSIDE a Windows system directory is exactly what must stay
visible, and these tests pin that.
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.common_artifacts import COMMON_SYSTEM_DLLS, is_common_artifact  # noqa: E402
from app.core.ioc_extraction import IocType  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.ioc_panel import IocPanel  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


# -- classification --------------------------------------------------------

@pytest.mark.parametrize("value", ["ntdll.dll", "KERNEL32.DLL", "kernelbase.dll",
                                   "user32.dll", "msvcrt.dll", "combase.dll",
                                   "rpcrt4.dll", "sechost.dll", "ucrtbase.dll",
                                   "win32u.dll", "gdi32full.dll"])
def test_the_named_system_dlls_are_common(value):
    assert is_common_artifact(IocType.DLL_NAME, value)
    assert value.lower() in COMMON_SYSTEM_DLLS


@pytest.mark.parametrize("ioc_type,value,expected", [
    (IocType.FILE_PATH, r"C:\Windows\System32\ntdll.dll", True),
    (IocType.FILE_PATH, r"C:\WINDOWS\SysWOW64\kernel32.dll", True),
    (IocType.FILE_PATH, r"C:\Windows\WinSxS\x86_microsoft\combase.dll", True),
    (IocType.FILE_PATH, "ntdll.dll", True),                       # bare name
    # the case the demotion must NEVER hide: a system DLL name somewhere else
    (IocType.FILE_PATH, r"C:\Users\victim\AppData\Local\Temp\ntdll.dll", False),
    (IocType.FILE_PATH, r"D:\staging\kernel32.dll", False),
    (IocType.DLL_NAME, "totally-not-evil.dll", False),
    (IocType.COMMAND_LINE, "ntdll.dll", False),                   # other types never
    (IocType.IP_ADDRESS, "10.0.0.1", False),
    (IocType.REGISTRY_PERSISTENCE_VALUE, r"C:\Windows\System32\ntdll.dll", False),
])
def test_classification(ioc_type, value, expected):
    assert is_common_artifact(ioc_type, value) is expected


# -- end to end through correlation ---------------------------------------

@pytest.fixture()
def noisy_case(manager, seed_source_rows):
    """A case shaped like the real one: a few interesting values buried in
    system-DLL noise."""
    case = manager.create_case("noisy", "", "inv")
    cid = case.case_id
    dlls = []
    for pid in range(1, 21):                      # 20 processes ...
        for name in ("ntdll.dll", "kernel32.dll", "KERNELBASE.dll", "user32.dll"):
            dlls.append(dict(id=None, pid=pid, process_name=f"p{pid}.exe", dll_name=name,
                             dll_path=rf"C:\Windows\System32\{name}",
                             source_plugin="windows.dlllist",
                             load_time="2026-08-24T10:00:00.000000Z"))
    dlls.append(dict(id=None, pid=99, process_name="evil.exe", dll_name="beacon.dll",
                     dll_path=r"C:\Users\victim\AppData\Local\Temp\beacon.dll",
                     source_plugin="windows.dlllist",
                     load_time="2026-08-24T10:05:00.000000Z"))
    dlls.append(dict(id=None, pid=99, process_name="evil.exe", dll_name="ntdll.dll",
                     dll_path=r"C:\Users\victim\AppData\Local\Temp\ntdll.dll",
                     source_plugin="windows.dlllist",
                     load_time="2026-08-24T10:05:01.000000Z"))
    seed_source_rows(cid, "RAM", dlls=dlls, network=[
        dict(id=None, protocol="TCPv4", local_addr="10.0.0.5", local_port=1,
             remote_addr="203.0.113.9", remote_port=443, state="ESTABLISHED",
             source_plugin="windows.netstat",
             created_time="2026-08-24T10:01:00.000000Z")])
    summary = manager.build_correlation(cid)
    return manager, cid, summary


def test_correlation_flags_but_keeps_common_artifacts(noisy_case):
    m, cid, summary = noisy_case
    assert summary.ioc_common_count > 0
    assert summary.ioc_count == summary.ioc_meaningful_count + summary.ioc_common_count

    # nothing was dropped from the data ...
    assert len(m.list_iocs(cid)) == summary.ioc_count
    # ... and the meaningful set is what an investigator is shown by default
    default_view = m.list_iocs(cid, include_common=False)
    assert len(default_view) == summary.ioc_meaningful_count < summary.ioc_count
    values = {i.value for i in default_view}
    assert "beacon.dll" in values
    assert r"C:\Users\victim\AppData\Local\Temp\ntdll.dll" in values   # wrong place: kept
    assert "ntdll.dll" not in values
    assert r"C:\Windows\System32\ntdll.dll" not in values
    assert m.ioc_common_count(cid) == summary.ioc_common_count
    assert m.ioc_meaningful_count(cid) == summary.ioc_meaningful_count


def test_the_finding_reports_the_meaningful_count(noisy_case):
    m, cid, summary = noisy_case
    finding = next(f for f in m.case_findings(cid) if f.title.startswith("IOC extraction"))
    assert f"found {summary.ioc_meaningful_count:,} unique IOCs" in finding.title
    assert str(summary.ioc_count) not in finding.title            # not the raw number
    assert finding.details["ioc_count"] == summary.ioc_meaningful_count
    assert finding.details["common_system_artifacts_demoted"] == summary.ioc_common_count
    assert finding.details["ioc_count_including_common"] == summary.ioc_count
    # the wording keeps the distinction explicit and names all three mechanisms
    assert "none of them says an artifact is benign" in finding.summary
    assert "static reference list" in finding.summary
    assert "processes enumerated in this case" in finding.summary
    assert "standard Windows/Program Files directory" in finding.summary
    assert "malicious files" in finding.summary
    assert finding.details["demoted_by_static_list"] == summary.ioc_static_common_count
    assert finding.details["demoted_by_case_frequency"] == summary.ioc_case_common_count
    assert finding.details["demoted_by_standard_location"] == summary.ioc_location_count


def test_rare_iocs_are_untouched(noisy_case):
    m, cid, _s = noisy_case
    ips = m.list_iocs(cid, ioc_type=IocType.IP_ADDRESS)
    assert ips and all(not i.is_common for i in ips)
    assert len(m.list_iocs(cid, ioc_type=IocType.IP_ADDRESS, include_common=False)) == len(ips)


# -- the panel -------------------------------------------------------------

def test_ioc_panel_hides_common_artifacts_by_default_and_the_toggle_returns_them(
        qapp, noisy_case):
    m, cid, summary = noisy_case
    panel = IocPanel(m, cid)

    # rows are display GROUPS now (a module's DLL name + file path share one),
    # so the row count is the group count -- never more than the IOC count
    value_col = panel._table.col_offset + 1
    assert panel._table._total == m.ioc_group_count(cid, include_common=False)
    assert panel._table._total <= summary.ioc_meaningful_count
    shown = {panel._table.table.item(r, value_col).text()
             for r in range(panel._table.table.rowCount())}
    assert not any(v.startswith("ntdll.dll") for v in shown)
    assert any("beacon.dll" in v for v in shown)

    # the headline number is still the meaningful IOC count, and it says what
    # is hidden and why
    assert f"{summary.ioc_meaningful_count:,} unique IOCs" in panel._status.text()
    assert f"{summary.ioc_common_count:,} hidden" in panel._status.text()
    assert "known system files" in panel._status.text()

    toggle = panel._show_common
    assert toggle.text() == f"Show common system artifacts ({summary.ioc_common_count:,})"
    toggle.setChecked(True)
    assert panel._table._total == m.ioc_group_count(cid)
    shown_all = {panel._table.table.item(r, value_col).text()
                 for r in range(panel._table.table.rowCount())}
    assert any(v.startswith("ntdll.dll") for v in shown_all)
    # the reason is on the row, in its own column -- not glued onto the value
    tags = {panel._table.table.item(r, 0).text()
            for r in range(panel._table.table.rowCount())}
    assert any("Known system file" in t for t in tags)
    assert "" in tags, "rows that were not demoted carry no tag"
    assert not any("[common system artifact]" in v for v in shown_all)

    toggle.setChecked(False)
    assert panel._table._total == m.ioc_group_count(cid, include_common=False)
