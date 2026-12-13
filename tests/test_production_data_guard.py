"""The structural safeguard: non-app code cannot open the real data/ tree.

Regression guard for the incident where a dev cleanup command deleted a real
15 GB evidence file. The test suite itself is isolated (all via tmp_path); this
verifies the guard that stops *future* code / scratch scripts doing it.
"""

from __future__ import annotations

import pytest

from app.core.case_manager import CaseManager
from app.db.connection import Database
from app.db.migrations import migrate
from app.paths import (
    PRODUCTION_DATA_ROOT,
    PRODUCTION_OVERRIDE_ENV,
    ProductionDataError,
    is_production_data_path,
)


def test_is_production_data_path_detects_the_real_tree(tmp_path):
    assert is_production_data_path(PRODUCTION_DATA_ROOT) is True
    assert is_production_data_path(PRODUCTION_DATA_ROOT / "cortexdf.db") is True
    assert is_production_data_path(PRODUCTION_DATA_ROOT / "CASE-2026-0001" / "x") is True
    assert is_production_data_path(tmp_path / "data") is False
    assert is_production_data_path(":memory:") is False
    assert is_production_data_path("") is False


def test_database_refuses_the_real_data_dir():
    with pytest.raises(ProductionDataError):
        Database(PRODUCTION_DATA_ROOT / "cortexdf.db")


def test_case_manager_refuses_the_real_data_dir(tmp_path):
    db = Database(tmp_path / "c.db")
    migrate(db)
    with pytest.raises(ProductionDataError):
        CaseManager(db, PRODUCTION_DATA_ROOT, actor="tester")
    with pytest.raises(ProductionDataError):
        CaseManager(db, str(PRODUCTION_DATA_ROOT / "CASE-2026-0001"), actor="tester")
    db.close()


def test_explicit_flag_allows_the_real_dir(tmp_path):
    # the escape hatch app/main.py uses -- exercised here with a throwaway
    # sqlite file *inside* a fake "production" tree under tmp
    fake_prod = tmp_path / "data"
    fake_prod.mkdir()
    # a real production path still needs the flag; the flag lets it through
    db = Database(PRODUCTION_DATA_ROOT / "unused.db", allow_production_data=True)
    assert db.path.endswith("unused.db")
    # (no connect(); we never actually open a file in the real tree here)


def test_env_override_allows_the_real_dir(monkeypatch):
    monkeypatch.setenv(PRODUCTION_OVERRIDE_ENV, "1")
    db = Database(PRODUCTION_DATA_ROOT / "unused.db")  # no flag, but env set
    assert db.path.endswith("unused.db")


def test_bootstrap_with_tmp_root_does_not_touch_real_data(tmp_path):
    from app.main import bootstrap

    db, manager = bootstrap(tmp_path / "isolated")
    try:
        assert str(tmp_path) in str(manager.data_root)
        assert "final_project" not in str(manager.data_root).replace(str(tmp_path), "")
        case = manager.create_case("guarded", "", "inv")
        assert (tmp_path / "isolated" / case.case_id).is_dir()
    finally:
        db.close()


def test_no_test_or_fixture_uses_bootstrap_without_isolation():
    """No committed test may call bootstrap() with no argument (real data/)."""
    import pathlib
    import re

    tests_dir = pathlib.Path(__file__).parent
    pattern = re.compile(r"\bbootstrap\(\s*\)")
    offenders = [
        py.name
        for py in tests_dir.rglob("*.py")
        if py.name != pathlib.Path(__file__).name
        and pattern.search(py.read_text(encoding="utf-8", errors="replace"))
    ]
    assert offenders == [], f"bootstrap() with no isolated data_root in: {offenders}"
