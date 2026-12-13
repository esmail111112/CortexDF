"""Case-relative frequency demotion + DLL name/path display grouping.

The static reference list (test_ioc_demotion.py) only knows the artifacts
someone thought to write down. This is the self-adjusting half: how ubiquitous
an artifact actually is IN THIS CASE, measured at correlation-build time.

Like the static list it is a FREQUENCY statement, never a maliciousness one --
so these tests pin the things that keep it honest: the population it is
measured against, that a path is measured by its own location rather than its
name, that nothing is deleted, and that the reason is always recoverable.
"""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from app.core.common_artifacts import (  # noqa: E402
    CASE_COMMON_RATIO_THRESHOLD,
    REASON_CASE,
    REASON_STATIC,
    case_common_phrase,
    frequency_key,
    is_case_common,
    module_process_frequency,
)
from app.core.ioc_extraction import IocType  # noqa: E402

SYS32 = r"C:\Windows\System32"
# a deliberately NON-standard install root: keeps these tests measuring the
# frequency mechanism alone, not the location one (test_ioc_location.py)
ELSEWHERE = r"D:\acme"
APPDATA = r"C:\Users\v\AppData"
AGENT = "acme-edr-hook.dll"          # deliberately NOT on the static list
RARE = "rare-tool.dll"


class _Row:
    """The fields module_process_frequency reads off a RAM_Dlls row."""

    def __init__(self, evidence_id, pid, dll_name, dll_path=None):
        self.evidence_id = evidence_id
        self.pid = pid
        self.dll_name = dll_name
        self.dll_path = dll_path


def _dll(pid, name, path=None):
    return dict(id=None, pid=pid, process_name=f"p{pid}.exe", dll_name=name,
                dll_path=path if path is not None else f"{ELSEWHERE}\\{name}",
                source_plugin="windows.dlllist",
                load_time="2026-08-24T10:00:00.000000Z")


def _proc(pid):
    return dict(id=None, pid=pid, ppid=4, process_name=f"p{pid}.exe",
                source_plugin="windows.pslist",
                create_time="2026-08-24T09:00:00.000000Z")


def _ioc(m, cid, ioc_type, value):
    return m.ioc_by_value(cid, ioc_type, value)


# -- the computation itself ------------------------------------------------

def test_the_denominator_is_the_module_enumerated_processes():
    """Not every listed process gets enumerated; dividing by the process list
    would measure plugin coverage instead of the artifact."""
    rows = [_Row(1, pid, AGENT) for pid in range(8)]
    rows += [_Row(1, 8, RARE), _Row(1, 9, RARE)]
    counts, total = module_process_frequency(rows)
    assert total == 10                      # 10 distinct pids carried modules
    assert counts[AGENT] == 8
    assert counts[RARE] == 2


def test_a_process_is_identified_per_evidence_item():
    """pid 4 in two memory images is two processes, not one."""
    counts, total = module_process_frequency([_Row(1, 4, AGENT), _Row(2, 4, AGENT)])
    assert total == 2 and counts[AGENT] == 2


def test_rows_without_a_pid_are_not_counted():
    counts, total = module_process_frequency([_Row(1, None, AGENT), _Row(1, 1, AGENT)])
    assert total == 1 and counts[AGENT] == 1


@pytest.mark.parametrize("seen,total,expected", [
    (4, 10, True),      # exactly at the threshold -> demoted (inclusive)
    (3, 10, False),     # just under
    (40, 100, True),
    (39, 100, False),
    (10, 10, True),
    (0, 10, False),
    (1, 0, False),      # no population -> never
    (None, None, False),
])
def test_the_threshold_is_inclusive_at_the_boundary(seen, total, expected):
    assert CASE_COMMON_RATIO_THRESHOLD == 0.40
    assert is_case_common(seen, total) is expected


def test_a_path_is_measured_by_its_own_location_not_its_name():
    """The demotion must never hide a planted copy just because a ubiquitous
    module shares its file name."""
    rows = [_Row(1, pid, "ntdll.dll", SYS32 + r"\ntdll.dll") for pid in range(10)]
    rows.append(_Row(1, 0, "ntdll.dll", r"C:\Users\v\Downloads\ntdll.dll"))
    counts, total = module_process_frequency(rows)
    real = counts[frequency_key(IocType.FILE_PATH, SYS32 + r"\ntdll.dll")]
    planted = counts[frequency_key(IocType.FILE_PATH, r"C:\Users\v\Downloads\ntdll.dll")]
    assert real == 10 and is_case_common(real, total)
    assert planted == 1 and not is_case_common(planted, total)


def test_the_reason_is_always_recoverable():
    from app.core.common_artifacts import REASON_LOCATION, demotion_reasons
    assert demotion_reasons(static=True) == (REASON_STATIC,)
    assert demotion_reasons(case_common=True) == (REASON_CASE,)
    assert demotion_reasons(standard_location=True) == (REASON_LOCATION,)
    # combinations stay separate, never merged into one ambiguous reason
    assert demotion_reasons(static=True, case_common=True,
                            standard_location=True) == (
        REASON_STATIC, REASON_CASE, REASON_LOCATION)
    assert demotion_reasons() == ()
    # the wording is a measurement, not a verdict
    assert case_common_phrase(412, 512) == \
        "Common in this case (appears in 412/512 processes)"


# -- end to end through the correlator -------------------------------------

@pytest.fixture()
def freq_case(manager, seed_source_rows):
    """10 module-enumerated processes: an agent DLL in 9 of them (8 from
    System32 + 1 planted copy in AppData), a rare tool in 1, ntdll in 1."""
    cid = manager.create_case("case frequency", "", "inv").case_id
    dlls = [_dll(pid, AGENT) for pid in range(8)]
    dlls += [_dll(8, RARE), _dll(9, "ntdll.dll", f"{SYS32}\\ntdll.dll")]
    dlls += [_dll(9, AGENT, f"{APPDATA}\\{AGENT}")]
    seed_source_rows(cid, "RAM", processes=[_proc(p) for p in range(10)], dlls=dlls)
    manager.build_correlation(cid)
    return manager, cid


def test_a_module_in_most_processes_is_demoted_with_its_measurement(freq_case):
    m, cid = freq_case
    agent = _ioc(m, cid, IocType.DLL_NAME, AGENT)
    assert agent.is_case_common is True
    assert agent.is_common is False          # the static list never heard of it
    assert agent.demotion_reasons == (REASON_CASE,)
    assert (agent.case_common_seen, agent.case_common_total) == (9, 10)
    assert agent.case_common_ratio == pytest.approx(0.9)


def test_a_rare_module_is_untouched(freq_case):
    m, cid = freq_case
    rare = _ioc(m, cid, IocType.DLL_NAME, RARE)
    assert not rare.is_case_common and not rare.is_common
    assert rare.demotion_reasons == ()
    assert rare.case_common_seen == 1 and rare.case_common_total == 10
    assert rare.value in {i.value for i in m.list_iocs(cid, include_common=False)}


def test_the_planted_copy_stays_in_the_default_view(freq_case):
    """The module NAME is demoted; the copy sitting in AppData is not."""
    m, cid = freq_case
    planted = _ioc(m, cid, IocType.FILE_PATH, f"{APPDATA}\\{AGENT}")
    assert planted is not None and not planted.is_demoted
    shown = {i.value for i in m.list_iocs(cid, include_common=False)}
    assert f"{APPDATA}\\{AGENT}" in shown
    # the copy loaded in 8 of 10 processes IS demoted, by frequency alone
    assert f"{ELSEWHERE}\\{AGENT}" not in shown


def test_both_mechanisms_are_reported_separately(freq_case):
    m, cid = freq_case
    ntdll = _ioc(m, cid, IocType.DLL_NAME, "ntdll.dll")
    assert ntdll.is_common and not ntdll.is_case_common   # 1 of 10 processes
    assert REASON_STATIC in ntdll.demotion_reasons
    breakdown = m.ioc_demotion_breakdown(cid)
    assert breakdown["static"] and breakdown["case"]
    assert breakdown["total"] >= max(breakdown["static"], breakdown["case"])


def test_nothing_is_deleted_by_either_mechanism(freq_case):
    m, cid = freq_case
    everything = m.list_iocs(cid)
    assert len(everything) > len(m.list_iocs(cid, include_common=False))
    for ioc in everything:
        assert m.ioc_source_rows(ioc.ioc_id), "every IOC keeps its contributing rows"


# -- per-case independence -------------------------------------------------

def test_demotion_is_measured_per_case(manager, seed_source_rows):
    """The same DLL: ubiquitous in one case, incidental in the other. It is
    demoted only where it is actually common."""
    common_cid = manager.create_case("common here", "", "inv").case_id
    seed_source_rows(common_cid, "RAM", processes=[_proc(p) for p in range(10)],
                     dlls=[_dll(pid, AGENT) for pid in range(10)])
    manager.build_correlation(common_cid)

    rare_cid = manager.create_case("rare here", "", "inv").case_id
    seed_source_rows(rare_cid, "RAM", processes=[_proc(p) for p in range(10)],
                     dlls=[_dll(0, AGENT)] + [_dll(pid, RARE) for pid in range(1, 10)])
    manager.build_correlation(rare_cid)

    here = _ioc(manager, common_cid, IocType.DLL_NAME, AGENT)
    there = _ioc(manager, rare_cid, IocType.DLL_NAME, AGENT)
    assert here.is_case_common
    assert (here.case_common_seen, here.case_common_total) == (10, 10)
    assert not there.is_case_common
    assert (there.case_common_seen, there.case_common_total) == (1, 10)
    assert there.value in {i.value for i in
                           manager.list_iocs(rare_cid, include_common=False)}


# -- recompute on rebuild --------------------------------------------------

def test_ratios_are_recomputed_when_the_case_is_rebuilt(manager, seed_source_rows):
    """A second memory image changes the population; the stored ratio has to
    follow, not linger from the previous build."""
    cid = manager.create_case("rebuild", "", "inv").case_id
    seed_source_rows(cid, "RAM", processes=[_proc(p) for p in range(4)],
                     dlls=[_dll(pid, AGENT) for pid in range(4)])
    manager.build_correlation(cid)
    first = _ioc(manager, cid, IocType.DLL_NAME, AGENT)
    assert (first.case_common_seen, first.case_common_total) == (4, 4)
    assert first.is_case_common

    # a second image where the agent is present in 1 of 16 processes
    seed_source_rows(cid, "RAM", processes=[_proc(p) for p in range(100, 116)],
                     dlls=[_dll(100, AGENT)] + [_dll(p, RARE) for p in range(101, 116)])
    manager.build_correlation(cid)

    after = _ioc(manager, cid, IocType.DLL_NAME, AGENT)
    assert (after.case_common_seen, after.case_common_total) == (5, 20)
    assert after.case_common_ratio == pytest.approx(0.25)
    assert not after.is_case_common, "no longer common once the case grew"
    assert after.value in {i.value for i in m_list(manager, cid)}


def m_list(manager, cid):
    return manager.list_iocs(cid, include_common=False)
