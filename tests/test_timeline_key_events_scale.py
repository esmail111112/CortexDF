"""Regression: the Timeline "key events" default view must not freeze the UI.

The incident
------------
Opening a case froze the application for minutes. The stack trace taken during
the freeze put the UI thread inside a single statement --
``TimelineRepository.count()`` reached from ``TimelinePanel.set_case`` -- and
the query was measured on the real case store (35,782 timeline rows, 15,300
IOCs, 112,248 ``ioc_sources`` rows) at **240 seconds** to return 79 rows.
``TimelinePanel`` issues that predicate twice per reload, so a case took the
better part of ten minutes to open while the window painted nothing. That is the
"the app hangs" half of the original report.

The cause was the *shape* of ``_KEY_EVENT_SQL``, not its meaning. Written as an
inner JOIN from ``ioc_sources`` to ``IOCs`` with ``i.case_id = ?``, SQLite drove
the subquery from ``IOCs``: for every timeline row it walked every IOC in the
case and ran a ``COUNT(DISTINCT)`` per IOC. Rephrased so ``ioc_sources`` leads
on its ``(source_table, source_row_id)`` index, the identical row set comes back
in 0.13 s.

Two tests, because either alone could be fooled:

* the **plan** test pins the precise invariant (which index drives which table)
  and fails the instant someone rewrites the predicate "more readably";
* the **scale** test does not care how the plan is worded, only that the thing
  finishes -- it would still fail if a different pathology appeared.
"""

from __future__ import annotations

import time

import pytest

from app.db.repositories.timeline_repository import (
    _KEY_EVENT_SQL,
    TimelineFilters,
)

# Sized so the pre-fix query is unmistakably slow (its cost is
# timeline_rows x iocs; at this size it measured in seconds) while the fixed one
# is milliseconds, and the whole test still runs in a couple of seconds.
TIMELINE_ROWS = 2000
IOC_COUNT = 5000
SOURCES_PER_IOC = 3

#: 20x headroom over the fixed query's measured cost at this size, and far
#: below what the pre-fix query needed. A ceiling, not a target.
MAX_SECONDS = 2.0


@pytest.fixture()
def busy_case(manager):
    """A case shaped like the real one: a big timeline over many IOCs."""
    case = manager.create_case("timeline scale", "", "inv")
    cid = case.case_id
    db = manager.db
    with db.transaction():
        for n in range(TIMELINE_ROWS):
            db.execute(
                "INSERT INTO Timeline_Events (case_id, source_table, source_row_id, "
                "timestamp, event_type, summary, details, built_at) "
                "VALUES (?, 'Log_Events', ?, ?, 'LOG', ?, '{}', "
                "'2026-09-01T00:00:00.000000Z')",
                (cid, n, f"2026-09-01T{n % 24:02d}:00:00.000000Z", f"event {n}"),
            )
        for n in range(IOC_COUNT):
            ioc_id, _ = db.execute(
                "INSERT INTO IOCs (case_id, ioc_type, value, source_count, built_at) "
                "VALUES (?, 'IP_ADDRESS', ?, ?, '2026-09-01T00:00:00.000000Z')",
                (cid, f"10.0.{n // 256}.{n % 256}", SOURCES_PER_IOC),
            )
            for s in range(SOURCES_PER_IOC):
                db.execute(
                    "INSERT INTO ioc_sources (ioc_id, source_table, source_row_id) "
                    "VALUES (?, 'Log_Events', ?)",
                    (ioc_id, (n * SOURCES_PER_IOC + s) % TIMELINE_ROWS),
                )
    return manager, cid


def test_key_events_count_completes_quickly(busy_case):
    m, cid = busy_case
    started = time.perf_counter()
    count = m.timeline_count(cid, filters=TimelineFilters(key_events_only=True))
    elapsed = time.perf_counter() - started
    assert isinstance(count, int)
    assert elapsed < MAX_SECONDS, (
        f"the key-events count took {elapsed:.1f}s over {TIMELINE_ROWS} timeline "
        f"rows and {IOC_COUNT} IOCs -- this is the query that froze the UI for "
        f"240 s on the real store")


def test_key_events_page_completes_quickly(busy_case):
    """The panel runs count AND page per reload; both carry the predicate."""
    m, cid = busy_case
    started = time.perf_counter()
    rows = m.timeline_page(
        cid, filters=TimelineFilters(key_events_only=True), offset=0, limit=200)
    elapsed = time.perf_counter() - started
    assert isinstance(rows, list)
    assert elapsed < MAX_SECONDS, (
        f"the key-events page took {elapsed:.1f}s")


def test_the_whole_timeline_panel_reload_is_not_a_freeze(busy_case):
    """End to end through the real panel -- what set_case actually does."""
    pytest.importorskip("PySide6")
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from app.ui import theme
    from app.ui.timeline_panel import TimelinePanel

    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")

    m, cid = busy_case
    panel = TimelinePanel(m, cid)
    try:
        started = time.perf_counter()
        panel.set_case(cid)
        elapsed = time.perf_counter() - started
        assert elapsed < MAX_SECONDS * 2, (
            f"TimelinePanel.set_case took {elapsed:.1f}s -- this call is made on "
            f"the UI thread while the window is blank")
    finally:
        panel.deleteLater()


def test_no_ioc_sources_lookup_is_driven_by_ioc_id(manager):
    """The exact invariant behind the fix, pinned so a rewrite cannot lose it.

    An ``ioc_sources`` lookup whose leading key is ``ioc_id`` means the IOC
    table is the driving table -- SQLite is walking every IOC in the case once
    per timeline row, which is the 240-second behaviour. The fixed predicate
    searches ``ioc_sources`` on ``(source_table, source_row_id)`` with no
    ``ioc_id`` term at all.

    Checked against the pre-fix SQL while writing it: this fails on it and
    passes on the current predicate.
    """
    case = manager.create_case("plan check", "", "inv")
    cid = case.case_id
    sql = ("SELECT COUNT(*) FROM Timeline_Events WHERE case_id = ? AND "
           + _KEY_EVENT_SQL)
    plan = manager.db.query_all("EXPLAIN QUERY PLAN " + sql, (cid, cid, cid, cid))
    lines = [str(tuple(row)[-1]) for row in plan]

    # the aliases this predicate gives ioc_sources in its two EXISTS clauses
    lookups = [ln for ln in lines
               if ("SEARCH s " in ln or "SEARCH ms " in ln or "SEARCH s2 " in ln)]
    assert lookups, "no ioc_sources access in the plan:\n" + "\n".join(lines)

    # s2 is the COUNT(DISTINCT) over one IOC's own rows; ioc_id there is correct
    # and intended. s and ms are the per-timeline-row lookups that must not be.
    per_row = [ln for ln in lookups if "SEARCH s2 " not in ln]
    offenders = [ln for ln in per_row if "ioc_id=?" in ln]
    assert not offenders, (
        "an ioc_sources lookup is driven by ioc_id, so the key-events predicate "
        "is scanning the case's IOCs once per timeline row:\n"
        + "\n".join(offenders) + "\n\nfull plan:\n" + "\n".join(lines))
    assert all("source_table=?" in ln and "source_row_id=?" in ln
               for ln in per_row), "\n".join(lines)


def test_key_events_still_selects_only_linked_rows(manager):
    """Speed is worthless if the default view changed. Meaning first."""
    from app.core.findings import Finding, FindingCategory, FindingSeverity

    case = manager.create_case("meaning", "", "inv")
    cid = case.case_id
    db = manager.db
    ids = []
    for n in range(5):
        row_id, _ = db.execute(
            "INSERT INTO Timeline_Events (case_id, source_table, source_row_id, "
            "timestamp, event_type, summary, details, built_at) "
            "VALUES (?, 'Log_Events', ?, ?, 'LOG', ?, '{}', "
            "'2026-09-01T00:00:00.000000Z')",
            (cid, n, f"2026-09-01T0{n}:00:00.000000Z", f"event {n}"),
        )
        ids.append(row_id)

    finding = manager._findings.add(Finding(
        case_id=cid, category=FindingCategory.INTEGRITY,
        severity=FindingSeverity.WARNING, title="cites row 2"))
    db.execute(
        "INSERT INTO finding_sources (finding_id, source_table, source_row_id, "
        "added_at) VALUES (?, 'Log_Events', 2, '2026-09-01T00:00:00.000000Z')",
        (finding.finding_id,))

    key_only = manager.timeline_page(
        cid, filters=TimelineFilters(key_events_only=True), limit=100)
    everything = manager.timeline_page(cid, limit=100)

    assert len(everything) == 5
    assert [e.source_row_id for e in key_only] == [2]
