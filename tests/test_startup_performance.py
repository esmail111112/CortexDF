"""The main window -- dashboard included -- must open promptly on a real-sized store.

Context
-------
An investigator reported "no dashboard, and the app hangs". The cause turned out
to be a store that could not be opened at all (see
``tests/test_orphaned_sidecars.py``), not a slow query -- but "the dashboard is
slow enough to look like a hang" is a real failure mode for a card grid backed
by per-case queries, and it is the one thing that was *not* measured before.

So this pins the property the batched read exists to provide:
:meth:`CaseRepository.dashboard_rows` costs a fixed number of queries, therefore
opening the window must stay fast as the case count grows, and the whole
``MainWindow`` must be on screen in a fraction of the time a person would call
"hanging".

Bounds are deliberately loose -- they are there to catch an order-of-magnitude
regression (a per-card query creeping back in), not to police milliseconds on a
shared CI box. Reference measurements on the development machine at the time of
writing, on the real 224 MB case store: ``dashboard_rows()`` 7.4 ms cold, ~1 ms
warm; a 150-case synthetic store builds the full window in well under a second.
"""

from __future__ import annotations

import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.core.risk import BAND_ORDER  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402

#: A store far larger than any single investigation this tool is built for.
REALISTIC_CASES = 150
FINDINGS_PER_CASE = 8

#: Ceilings, not targets. A human calls ~2 s "instant" and ~10 s "hung"; the
#: window is expected an order of magnitude inside the first.
MAX_WINDOW_SECONDS = 5.0
MAX_DASHBOARD_QUERY_SECONDS = 1.0


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    theme.apply_theme(app, "dark")
    yield app


def _seed_cases(manager, count: int, *, findings_per_case: int = 0) -> None:
    """Populate the store directly in SQL.

    Going through ``CaseManager.create_case`` would hash a chain-of-custody
    entry per case and measure the seeding rather than the window.
    """
    db = manager.db
    with db.transaction():
        for n in range(count):
            case_id = f"CASE-2026-{n:04d}"
            db.execute(
                "INSERT INTO Cases_Metadata (case_id, title, description, "
                "investigator_name, created_at, status) "
                "VALUES (?, ?, 'seeded', 'Investigator', ?, ?)",
                (case_id, f"Seeded investigation {n}",
                 f"2026-09-{(n % 28) + 1:02d}T10:00:00.000000Z",
                 "OPEN" if n % 3 else "IN_PROGRESS"),
            )
            db.execute(
                "INSERT INTO Risk_Scores (case_id, total_score, band, computed_at) "
                "VALUES (?, ?, ?, ?)",
                (case_id, n % 100, BAND_ORDER[n % len(BAND_ORDER)],
                 f"2026-09-{(n % 28) + 1:02d}T11:00:00.000000Z"),
            )
            for f in range(findings_per_case):
                db.execute(
                    "INSERT INTO Findings (case_id, category, severity, title, "
                    "summary, created_at) VALUES (?, 'INTEGRITY', ?, ?, '', ?)",
                    (case_id, ("INFO", "WARNING", "CRITICAL")[f % 3],
                     f"Seeded finding {f}",
                     f"2026-09-{(n % 28) + 1:02d}T12:00:00.000000Z"),
                )


def _time(fn):
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start


# ------------------------------------------------------------------ window
def test_main_window_opens_promptly_on_a_realistic_store(qapp, manager):
    """Launch-equivalent: build the whole window, dashboard cards and all."""
    _seed_cases(manager, REALISTIC_CASES, findings_per_case=FINDINGS_PER_CASE)

    window, elapsed = _time(lambda: MainWindow(manager))
    try:
        assert len(window._dashboard.visible_case_ids()) == REALISTIC_CASES
        assert elapsed < MAX_WINDOW_SECONDS, (
            f"MainWindow took {elapsed:.2f}s for {REALISTIC_CASES} cases "
            f"(ceiling {MAX_WINDOW_SECONDS}s)")
    finally:
        window.close()


def test_dashboard_query_stays_fast_on_a_realistic_store(manager):
    _seed_cases(manager, REALISTIC_CASES, findings_per_case=FINDINGS_PER_CASE)

    manager.case_dashboard()                      # warm the page cache
    summaries, elapsed = _time(manager.case_dashboard)
    assert len(summaries) == REALISTIC_CASES
    assert elapsed < MAX_DASHBOARD_QUERY_SECONDS, (
        f"case_dashboard() took {elapsed:.3f}s (ceiling "
        f"{MAX_DASHBOARD_QUERY_SECONDS}s)")


def _count_queries(db, fn):
    """``(result, statements executed)`` for one call, counted at the Database."""
    calls = {"n": 0}
    original_all, original_one = db.query_all, db.query_one

    def counted_all(sql, params=()):
        calls["n"] += 1
        return original_all(sql, params)

    def counted_one(sql, params=()):
        calls["n"] += 1
        return original_one(sql, params)

    db.query_all, db.query_one = counted_all, counted_one
    try:
        return fn(), calls["n"]
    finally:
        db.query_all, db.query_one = original_all, original_one


def test_dashboard_read_uses_a_fixed_number_of_queries(manager):
    """The batched read's actual promise, asserted as stated.

    Not "constant time" -- one ``CaseSummary`` per case has to be built either
    way, so the wall clock is linear in the number of cases and measured at
    0.36 ms for 20 and 3.43 ms for 200 on the development machine. The promise
    in ``CaseRepository.dashboard_rows`` is a fixed number of **queries**, which
    is what stops the cost per card from including a database round trip. A
    per-card query creeping back in shows up here immediately, and long before
    anyone could notice it by hand.
    """
    _seed_cases(manager, 20, findings_per_case=4)
    _, few = _count_queries(manager.db, manager.case_dashboard)

    _seed_cases_offset(manager, start=20, count=180, findings_per_case=4)
    summaries, many = _count_queries(manager.db, manager.case_dashboard)

    assert len(summaries) == 200
    assert few == many, (
        f"20 cases cost {few} queries but 200 cost {many} -- the dashboard is "
        f"querying per card again")
    assert many <= 8, f"the dashboard read grew to {many} queries"


def test_dashboard_read_stays_well_inside_human_perception(manager):
    """Whatever the shape of the curve, 200 cases must not feel like a wait."""
    _seed_cases(manager, 200, findings_per_case=4)
    manager.case_dashboard()                      # warm the page cache
    summaries, elapsed = _time(manager.case_dashboard)
    assert len(summaries) == 200
    assert elapsed < MAX_DASHBOARD_QUERY_SECONDS, (
        f"case_dashboard() took {elapsed * 1000:.1f} ms for 200 cases")


def _seed_cases_offset(manager, *, start: int, count: int,
                       findings_per_case: int) -> None:
    db = manager.db
    with db.transaction():
        for n in range(start, start + count):
            case_id = f"CASE-2026-{n:04d}"
            db.execute(
                "INSERT INTO Cases_Metadata (case_id, title, description, "
                "investigator_name, created_at, status) "
                "VALUES (?, ?, 'seeded', 'Investigator', "
                "'2026-09-01T10:00:00.000000Z', 'OPEN')",
                (case_id, f"Seeded investigation {n}"),
            )
            for f in range(findings_per_case):
                db.execute(
                    "INSERT INTO Findings (case_id, category, severity, title, "
                    "summary, created_at) VALUES (?, 'INTEGRITY', 'INFO', ?, "
                    "'', '2026-09-01T12:00:00.000000Z')",
                    (case_id, f"Seeded finding {f}"),
                )


# ------------------------------------------------------- empty-store launch
def test_empty_store_window_is_immediate_and_intentional(qapp, manager):
    """The state the demo build opens in: zero cases, and it must look deliberate."""
    window, elapsed = _time(lambda: MainWindow(manager))
    try:
        assert elapsed < MAX_WINDOW_SECONDS
        assert window._dashboard.visible_case_ids() == []
        # not a blank panel -- an explicit invitation. isHidden() rather than
        # isVisible(): the latter is False for every widget until the top-level
        # window is shown, which says nothing about how it was configured.
        assert not window._dashboard._empty.isHidden()
        assert "create one" in window._dashboard._empty.text().lower()
        assert window._new_btn.isEnabled()
    finally:
        window.close()
