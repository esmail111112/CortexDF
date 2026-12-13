"""Root conftest.

Placing this file at the repo root puts the project root on ``sys.path`` so
tests can ``import app...`` without an installed package, and defines shared
fixtures.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
# the test suite is silent: no completion sounds (app/ui/notify.py)
os.environ["CORTEXDF_NO_SOUND"] = "1"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core.case_manager import CaseManager  # noqa: E402
from app.db.connection import Database  # noqa: E402
from app.db.migrations import migrate  # noqa: E402

# Set CORTEXDF_TEST_ENCRYPT_DB=1 to run the entire suite against SQLCipher
# databases instead of plaintext ones. Every test gets its own throwaway random
# key -- the real installation's key in Credential Manager is never read here.
ENCRYPT_TESTS = os.environ.get("CORTEXDF_TEST_ENCRYPT_DB") == "1"


@pytest.fixture()
def data_root(tmp_path: Path) -> Path:
    root = tmp_path / "data"
    root.mkdir()
    return root


@pytest.fixture()
def db_key_for_tests() -> str | None:
    if not ENCRYPT_TESTS:
        return None
    from app.core.db_key import new_key

    return new_key()


@pytest.fixture()
def db(data_root: Path, db_key_for_tests) -> Database:
    database = Database(data_root / "cortexdf.db", encryption_key=db_key_for_tests)
    migrate(database)
    yield database
    database.close()


@pytest.fixture()
def manager(db: Database, data_root: Path) -> CaseManager:
    return CaseManager(db, data_root, actor="tester")


@pytest.fixture()
def make_file(tmp_path: Path):
    """Return a factory that writes a deterministic pseudo-random file."""
    counter = {"n": 0}

    def _make(size: int = 4096, name: str | None = None) -> Path:
        counter["n"] += 1
        name = name or f"evidence_{counter['n']}.bin"
        path = tmp_path / "sources" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        # Non-repeating content so a truncated/partial copy is detectable.
        block = bytes((i * 37 + counter["n"]) % 256 for i in range(4096))
        with open(path, "wb") as fh:
            written = 0
            while written < size:
                chunk = block[: min(len(block), size - written)]
                fh.write(chunk)
                written += len(chunk)
        return path

    return _make


@pytest.fixture()
def case(manager):
    return manager.create_case("Import test case", "", "Investigator One")
