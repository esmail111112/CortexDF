"""Location-based demotion: the third mechanism, held to a stricter bar.

The other two demote by REPETITION (a static reference list, and how many
processes in this case loaded something). This one demotes by WHERE a file
sits, which is one step closer to a judgement -- so most of this file is about
the guard rails rather than the matching:

  * the prefixes match the path formats that actually occur in real evidence
    (case is inconsistent, some paths are NT-prefixed or drive-less, some use
    8.3 short names);
  * a file outside those roots is never demoted by this mechanism, no matter
    what it is called;
  * the three mechanisms stay separately visible -- an investigator can always
    read which one hid a row;
  * and the UI says, in as many words, that a standard location is NOT a
    safety assessment, because malicious files live in these directories too.
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.common_artifacts import (  # noqa: E402
    LOCATION_NOTE,
    REASON_CASE,
    REASON_LOCATION,
    REASON_STATIC,
    STANDARD_INSTALL_PREFIXES,
    is_standard_location,
)
from app.core.ioc_extraction import IocType  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.ioc_panel import IocPanel  # noqa: E402

B = chr(92)
SYS32 = r"C:\Windows\System32"
PROGRAM_FILES = r"C:\Program Files\Acme Security"
APPDATA = r"C:\Users\v\AppData\Local\Temp"
AGENT = "acme-agent.dll"


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def _dll(pid, name, path):
    return dict(id=None, pid=pid, process_name=f"p{pid}.exe", dll_name=name,
                dll_path=path, source_plugin="windows.dlllist",
                load_time="2026-08-24T10:00:00.000000Z")


def _proc(pid):
    return dict(id=None, pid=pid, ppid=4, process_name=f"p{pid}.exe",
                source_plugin="windows.pslist",
                create_time="2026-08-24T09:00:00.000000Z")


# -- path matching, against formats seen in real evidence ------------------

@pytest.mark.parametrize("path", [
    r"C:\Windows\System32\ntdll.dll",
    r"C:\WINDOWS\SYSTEM32\DSPARSE.dll",          # real: all upper
    r"c:\windows\system32\svchost.exe",          # real: all lower
    r"C:\WINDOWS\SysWOW64\wow.dll",
    r"C:\Windows\WinSxS\amd64_x\comctl32.dll",
    r"C:\WINDOWS\SystemApps\Microsoft.Foo\x.dll",
    r"C:\Program Files\Proton\VPN\ProtonVPN.dll",
    r"C:\Program Files (x86)\Kaspersky Lab\avp.dll",
    r"C:\Program Files\WindowsApps\Some.App\y.dll",
    r"C:\PROGRA~2\Microsoft Office\word.exe",    # real: 8.3 short name
    r"D:\Windows\System32\other.dll",            # Windows on another drive
])
def test_standard_locations_are_recognised(path):
    assert is_standard_location(IocType.FILE_PATH, path) is True


def test_drive_less_and_prefixed_paths_are_recognised():
    """Real data carries drive-less, NT-namespace and Win32 extended-length
    forms. The extended-length one was missed until the mechanism was run
    against the real case, where it left 10 System32 / Windows UUS paths
    sitting in the default view."""
    assert is_standard_location(
        IocType.FILE_PATH, B + "SystemRoot" + B + "System32" + B + "smss.exe") is True
    # the NT object-namespace form
    assert is_standard_location(
        IocType.FILE_PATH,
        B + "??" + B + "C:" + B + "WINDOWS" + B + "system32" + B + "a.dll") is True
    # the Win32 extended-length form
    assert is_standard_location(
        IocType.FILE_PATH,
        B + B + "?" + B + "C:" + B + "Windows" + B + "System32" + B + "a.dll") is True
    assert is_standard_location(
        IocType.FILE_PATH,
        B + B + "?" + B + "C:" + B + "Windows" + B + "UUS" + B + "AMD64"
        + B + "wuapicore.dll") is True


def test_a_device_path_is_never_resolved_to_a_volume():
    """A GlobalRoot device path is left in the default view on purpose:
    mapping a device to a drive is guesswork from a memory image, and staying
    visible is the safe direction."""
    assert is_standard_location(
        IocType.FILE_PATH,
        B + B + "?" + B + "GlobalRoot" + B + "Device" + B + "HarddiskVolume3"
        + B + "Program Files (x86)" + B + "Vendor" + B + "x.dll") is False


@pytest.mark.parametrize("path", [
    r"C:\Users\v\AppData\Local\Temp\beacon.dll",
    r"C:\Users\v\Downloads\ntdll.dll",           # the name is not the location
    r"C:\ProgramData\Kaspersky Lab\cache.dll",   # a DATA dir, writable, excluded
    r"C:\Python314\DLLs\_bz2.pyd",
    r"D:\DFIR\MRCv120.exe",
    r"C:\Temp\x.dll",
    B + "??" + B + "GLOBALROOT" + B + "Device" + B + "x.dll",
])
def test_everything_else_is_not_a_standard_location(path):
    assert is_standard_location(IocType.FILE_PATH, path) is False


def test_only_path_types_are_judged_by_location():
    """A bare module name, a command line and an IP carry no location."""
    assert is_standard_location(IocType.DLL_NAME, "ntdll.dll") is False
    assert is_standard_location(IocType.COMMAND_LINE,
                                r"C:\Windows\System32\cmd.exe /c whoami") is False
    assert is_standard_location(IocType.IP_ADDRESS, "203.0.113.9") is False
    assert is_standard_location(IocType.REGISTRY_PERSISTENCE_VALUE,
                                r"C:\Windows\System32\evil.exe") is False


def test_the_prefix_set_is_documented_and_extensible():
    assert all(p.startswith(B) and p.endswith(B) for p in STANDARD_INSTALL_PREFIXES)
    assert any("windows" in p for p in STANDARD_INSTALL_PREFIXES)
    assert any("program files" in p for p in STANDARD_INSTALL_PREFIXES)
    # ProgramData is deliberately absent: it is a writable data directory
    assert not any("programdata" in p for p in STANDARD_INSTALL_PREFIXES)


# -- end to end -------------------------------------------------------------

@pytest.fixture()
def location_case(manager, seed_source_rows):
    """A vendor agent in Program Files, a system DLL in System32, and the same
    agent file name planted in AppData. Nothing reaches the 40% frequency
    threshold, so this fixture exercises LOCATION on its own."""
    cid = manager.create_case("locations", "", "inv").case_id
    dlls = [
        _dll(1, AGENT, f"{PROGRAM_FILES}\\{AGENT}"),
        _dll(2, "ntdll.dll", f"{SYS32}\\ntdll.dll"),
        _dll(3, "planted.dll", f"{APPDATA}\\planted.dll"),
    ]
    dlls += [_dll(pid, f"filler{pid}.dll", f"D:\\apps\\filler{pid}.dll")
             for pid in range(4, 14)]
    seed_source_rows(cid, "RAM", processes=[_proc(p) for p in range(1, 14)],
                     dlls=dlls)
    manager.build_correlation(cid)
    return manager, cid


def test_a_file_in_program_files_is_demoted_by_location_alone(location_case):
    m, cid = location_case
    ioc = m.ioc_by_value(cid, IocType.FILE_PATH, f"{PROGRAM_FILES}\\{AGENT}")
    assert ioc.is_standard_location is True
    assert not ioc.is_common and not ioc.is_case_common
    assert ioc.demotion_reasons == (REASON_LOCATION,)
    assert ioc.is_demoted
    shown = {i.value for i in m.list_iocs(cid, include_common=False)}
    assert f"{PROGRAM_FILES}\\{AGENT}" not in shown


def test_a_planted_file_outside_standard_locations_is_not_demoted(location_case):
    """The whole point of the guard rail: this must stay in the default view."""
    m, cid = location_case
    ioc = m.ioc_by_value(cid, IocType.FILE_PATH, f"{APPDATA}\\planted.dll")
    assert ioc.is_standard_location is False
    assert ioc.demotion_reasons == ()
    assert not ioc.is_demoted
    shown = {i.value for i in m.list_iocs(cid, include_common=False)}
    assert f"{APPDATA}\\planted.dll" in shown
    assert m.ioc_by_value(cid, IocType.DLL_NAME, "planted.dll").is_demoted is False


def test_a_module_name_follows_the_paths_it_was_loaded_from(location_case):
    """A bare name has no location; it is rolled up from its observed paths."""
    m, cid = location_case
    assert m.ioc_by_value(cid, IocType.DLL_NAME, AGENT).is_standard_location is True
    assert m.ioc_by_value(cid, IocType.DLL_NAME,
                          "planted.dll").is_standard_location is False


def test_a_name_seen_both_inside_and_outside_a_standard_root_stays_visible(
        manager, seed_source_rows):
    """Conservative on purpose: one copy somewhere unusual keeps the name up."""
    cid = manager.create_case("mixed", "", "inv").case_id
    # 10 module-enumerated processes so 2 of them stays under the 40%
    # frequency threshold: this test is about location, not repetition
    seed_source_rows(cid, "RAM", processes=[_proc(p) for p in range(1, 11)], dlls=[
        _dll(1, "shim.dll", f"{SYS32}\\shim.dll"),
        _dll(2, "shim.dll", f"{APPDATA}\\shim.dll"),
    ] + [_dll(pid, f"filler{pid}.dll", f"D:\\apps\\filler{pid}.dll")
         for pid in range(3, 11)])
    manager.build_correlation(cid)
    name = manager.ioc_by_value(cid, IocType.DLL_NAME, "shim.dll")
    assert name.is_standard_location is False
    assert not name.is_demoted
    # each path is still judged on its own
    assert manager.ioc_by_value(
        cid, IocType.FILE_PATH, f"{SYS32}\\shim.dll").is_standard_location is True
    assert manager.ioc_by_value(
        cid, IocType.FILE_PATH, f"{APPDATA}\\shim.dll").is_standard_location is False


def test_nothing_is_deleted_and_the_toggle_brings_it_back(location_case):
    m, cid = location_case
    assert m.ioc_count(cid, include_common=False) < m.ioc_count(cid)
    hidden = f"{PROGRAM_FILES}\\{AGENT}"
    assert hidden in {i.value for i in m.list_iocs(cid)}
    assert m.ioc_source_rows(m.ioc_by_value(cid, IocType.FILE_PATH, hidden).ioc_id)


def test_the_breakdown_counts_the_location_mechanism_separately(location_case):
    m, cid = location_case
    breakdown = m.ioc_demotion_breakdown(cid)
    assert breakdown["location"] >= 2          # the agent path + its name
    assert breakdown["static"] >= 1            # ntdll, from the reference list
    assert breakdown["total"] >= breakdown["location"]


# -- the three mechanisms stay distinguishable ------------------------------

def test_all_three_reasons_are_shown_separately_never_merged(
        qapp, manager, seed_source_rows):
    """ntdll in System32, loaded by every process: static + case-common +
    standard location. The tag has to name all three."""
    cid = manager.create_case("three reasons", "", "inv").case_id
    seed_source_rows(
        cid, "RAM", processes=[_proc(p) for p in range(1, 6)],
        dlls=[_dll(pid, "ntdll.dll", f"{SYS32}\\ntdll.dll") for pid in range(1, 6)]
        + [_dll(1, "planted.dll", f"{APPDATA}\\planted.dll")])
    manager.build_correlation(cid)

    ioc = manager.ioc_by_value(cid, IocType.FILE_PATH, f"{SYS32}\\ntdll.dll")
    assert ioc.demotion_reasons == (REASON_STATIC, REASON_CASE, REASON_LOCATION)

    panel = IocPanel(manager, cid)
    panel._show_common.setChecked(True)
    table = panel._table.table
    offset = panel._table.col_offset
    tags = {table.item(r, offset + 1).text(): table.item(r, 0)
            for r in range(table.rowCount())}
    tag = tags[f"{SYS32}\\ntdll.dll"]
    label = tag.text()
    for expected in ("Known system file", "Common in this case",
                     "Ordinary install location"):
        assert expected in label, f"{expected!r} missing from {label!r}"
    # three distinct reasons, not one blended label
    assert label.count("\u00b7") == 2

    # and the tooltip carries the non-negotiable wording, verbatim
    assert LOCATION_NOTE in tag.toolTip()
    assert "not a safety assessment" in tag.toolTip()
    assert "Malicious files can and do hide in these locations" in tag.toolTip()

    # the planted file is not demoted by anything and carries no tag
    assert tags[f"{APPDATA}\\planted.dll"].text() == ""


def test_the_toggle_explains_all_three_mechanisms(qapp, location_case):
    m, cid = location_case
    panel = IocPanel(m, cid)
    tip = panel._show_common.toolTip()
    for expected in ("Known system file", "Common in this case",
                     "Ordinary install location"):
        assert expected in tip
    assert "None of them is a safety" in tip
    assert "malicious files can and do hide in standard" in tip.lower()


def test_the_status_line_names_the_location_mechanism(qapp, location_case):
    m, cid = location_case
    panel = IocPanel(m, cid)
    assert "in a standard install location" in panel._status.text()


def test_volume_relative_mft_paths_are_recognised():
    r"""Disk-derived paths have no drive and no leading separator.

    A $MFT entry's full_path reads "WINDOWS\system32\cmd.exe" -- it is already
    rooted at the volume. Running the mechanism against the real Jean E01 image
    found all 12,168 of its FILE_PATH IOCs in this shape and none of them being
    seen, so a disk case got no location demotion at all.
    """
    assert is_standard_location(IocType.FILE_PATH, r"WINDOWS\system32\cmd.exe") is True
    assert is_standard_location(IocType.FILE_PATH, r"Program Files\Acme\x.dll") is True
    assert is_standard_location(IocType.FILE_PATH, "WINNT/system32/x.dll") is True
    # ... and the volume-relative user data on the same image is NOT demoted
    assert is_standard_location(
        IocType.FILE_PATH,
        r"Documents and Settings\Jean\My Documents\report.doc") is False
    assert is_standard_location(IocType.FILE_PATH, "AUTOEXEC.BAT") is False
    assert is_standard_location(IocType.FILE_PATH, r"Temp\dropper.exe") is False
