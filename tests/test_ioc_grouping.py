"""One display row for one file: a module's DLL_NAME and FILE_PATH IOCs.

Every loaded module produced two IOCs -- ``kernel32.dll`` and
``C:\\Windows\\System32\\kernel32.dll`` -- so the list showed the same file
twice and the count was inflated. The pair is now drawn as one row carrying
both type tags.

This is presentation only. Both IOCs still exist, both keep their own
``ioc_sources`` links, and both stay reachable (drill-through, Pivot Search),
which is what most of these tests pin down. Pairing is by PROVENANCE -- the two
extractors emit from the same ``RAM_Dlls`` row -- so a name that resolved to
several paths in the case is never collapsed into one file.
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.ioc_extraction import IocType  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.ioc_panel import IocPanel  # noqa: E402

# both roots are deliberately NON-standard: these tests are about display
# grouping, and a standard Windows / Program Files path would be demoted
# out of the default view by the location mechanism (test_ioc_location.py)
SYS32 = r"D:\Acme\runtime"
OFFICE = r"D:\Acme\vendor"
LOADED = "payload-loader.dll"
DUP = "shared-runtime.dll"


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


@pytest.fixture()
def grouped_case(manager, seed_source_rows):
    """One module loaded from a single path (groupable), one name loaded from
    two directories (must NOT group), one disk-only path, one IP."""
    cid = manager.create_case("ioc grouping", "", "inv").case_id
    # 10 module-enumerated processes: nothing here reaches the 40% "common in
    # this case" threshold, so these tests see grouping on its own
    seed_source_rows(
        cid, "RAM",
        processes=[_proc(p) for p in range(1, 11)],
        dlls=[
            _dll(1, LOADED, f"{SYS32}\\{LOADED}"),
            _dll(2, LOADED, f"{SYS32}\\{LOADED}"),
            _dll(2, DUP, f"{SYS32}\\{DUP}"),
            _dll(3, DUP, f"{OFFICE}\\{DUP}"),
        ] + [_dll(pid, f"filler{pid}.dll", f"{SYS32}\\filler{pid}.dll")
             for pid in range(4, 11)],
        network=[dict(id=None, protocol="TCPv4", local_addr="10.0.0.5",
                      local_port=1, remote_addr="203.0.113.9", remote_port=443,
                      state="ESTABLISHED", source_plugin="windows.netstat",
                      created_time="2026-08-24T10:01:00.000000Z")])
    seed_source_rows(cid, "Disk", mft=[
        dict(id=None, entry_number=40, file_name="dropper.exe",
             full_path=r"C:\Users\v\Downloads\dropper.exe", is_directory=False,
             is_deleted=False, si_created="2026-08-24T10:00:00.000000Z")])
    manager.build_correlation(cid)
    return manager, cid


def _group_for(m, cid, value, include_common=True):
    for group in m.ioc_page_groups(cid, limit=500, include_common=include_common):
        if group.value == value:
            return group
    return None


# -- the pairing rule ------------------------------------------------------

def test_a_modules_name_and_path_become_one_row(grouped_case):
    m, cid = grouped_case
    group = _group_for(m, cid, f"{SYS32}\\{LOADED}")
    assert group is not None
    assert group.types == [IocType.DLL_NAME, IocType.FILE_PATH]
    assert {member.value for member in group.members} == {LOADED, f"{SYS32}\\{LOADED}"}
    # the path is what the row shows: it carries the location
    assert group.value == f"{SYS32}\\{LOADED}"


def test_the_same_name_from_two_directories_is_not_grouped(grouped_case):
    """Collapsing these would claim one file where the case has two."""
    m, cid = grouped_case
    for value in (DUP, f"{SYS32}\\{DUP}", f"{OFFICE}\\{DUP}"):
        group = _group_for(m, cid, value)
        assert group is not None, value
        assert len(group.members) == 1, f"{value} should stand alone"
    assert m.ioc_by_value(cid, IocType.DLL_NAME, DUP).display_group is None


def test_a_value_with_only_one_type_is_unaffected(grouped_case):
    m, cid = grouped_case
    disk_only = _group_for(m, cid, r"C:\Users\v\Downloads\dropper.exe")
    assert disk_only is not None and disk_only.types == [IocType.FILE_PATH]
    assert len(disk_only.members) == 1
    ip = _group_for(m, cid, "203.0.113.9")
    assert ip is not None and ip.types == [IocType.IP_ADDRESS]
    assert len(ip.members) == 1


def test_grouping_reduces_the_row_count_but_not_the_data(grouped_case):
    m, cid = grouped_case
    iocs = m.ioc_count(cid)
    rows = m.ioc_group_count(cid)
    paired = [i for i in m.list_iocs(cid) if i.display_group]
    # every paired module contributes 2 IOCs and 1 row, so the list shortens by
    # exactly the number of pairs -- and by nothing else
    assert paired and len(paired) % 2 == 0
    assert rows == iocs - len(paired) // 2
    assert len(m.list_iocs(cid)) == iocs, "no IOC was removed"


# -- traceability ----------------------------------------------------------

def test_both_iocs_survive_and_stay_independently_reachable(grouped_case):
    m, cid = grouped_case
    name = m.ioc_by_value(cid, IocType.DLL_NAME, LOADED)
    path = m.ioc_by_value(cid, IocType.FILE_PATH, f"{SYS32}\\{LOADED}")
    assert name is not None and path is not None
    assert name.ioc_id != path.ioc_id
    assert name.display_group == path.display_group is not None
    # each keeps its own contributing rows
    assert m.ioc_source_rows(name.ioc_id) and m.ioc_source_rows(path.ioc_id)
    name_rows = {(e["source_table"], e["source_row_id"])
                 for e in m.ioc_source_rows(name.ioc_id)}
    path_rows = {(e["source_table"], e["source_row_id"])
                 for e in m.ioc_source_rows(path.ioc_id)}
    assert name_rows == path_rows


def test_contributing_rows_are_counted_once_not_twice(grouped_case):
    """Summing the members' source_count would double the real number: both
    IOCs were extracted from the same two RAM_Dlls rows."""
    m, cid = grouped_case
    group = _group_for(m, cid, f"{SYS32}\\{LOADED}")
    assert sum(member.source_count for member in group.members) == 4
    assert group.source_row_count == 2


# -- the panel -------------------------------------------------------------

def test_the_panel_shows_one_row_with_both_type_tags(qapp, grouped_case):
    m, cid = grouped_case
    panel = IocPanel(m, cid)
    table = panel._table.table
    offset = panel._table.col_offset
    rows = {table.item(r, offset + 1).text(): table.item(r, offset).text()
            for r in range(table.rowCount())}
    assert rows[f"{SYS32}\\{LOADED}"] == "DLL name + File path"
    assert LOADED not in rows, "the name is folded into the path's row"
    assert rows[f"{SYS32}\\{DUP}"] == "File path"      # ambiguous: not folded
    assert rows[DUP] == "DLL name"
    assert panel._table._total == m.ioc_group_count(cid, include_common=False)


def test_drilling_into_a_grouped_row_reaches_both_members_rows(qapp, grouped_case):
    m, cid = grouped_case
    panel = IocPanel(m, cid)
    table = panel._table.table
    offset = panel._table.col_offset
    for r in range(table.rowCount()):
        if table.item(r, offset + 1).text() == f"{SYS32}\\{LOADED}":
            table.selectRow(r)
            break
    else:
        pytest.fail("grouped row not displayed")

    selected = panel._selected_ioc()
    assert selected is not None and selected.ioc_type == IocType.FILE_PATH
    group = panel._selected_group()
    assert group is not None and len(group.members) == 2
    # deduped: both members cite the same RAM_Dlls rows
    seen = set()
    for member in group.members:
        for entry in m.ioc_source_rows(member.ioc_id):
            seen.add((entry["source_table"], entry["source_row_id"]))
    assert len(seen) == 2


def test_a_pair_is_never_split_across_pages(manager, seed_source_rows):
    """Grouping in the repository, not the panel: page-local grouping would
    leave halves of a pair stranded on different pages."""
    cid = manager.create_case("paging", "", "inv").case_id
    # names chosen so DLL_NAME and FILE_PATH sort far apart
    # one module per process: 1 of 10 each, so nothing is demoted and every
    # row the pager returns is a grouped pair
    dlls = [_dll(i % 10, f"zz{i:03d}.dll", f"{SYS32}\\aa{i:03d}.dll") for i in range(30)]
    seed_source_rows(cid, "RAM", processes=[_proc(p) for p in range(10)], dlls=dlls)
    manager.build_correlation(cid)

    total = manager.ioc_group_count(cid)
    collected = []
    for offset in range(0, total, 5):
        collected += manager.ioc_page_groups(cid, offset=offset, limit=5)
    assert len(collected) == total
    for group in collected:
        assert len(group.members) == 2, "every pair travels as one row"
    values = [group.value for group in collected]
    assert len(set(values)) == len(values), "no group appears on two pages"
