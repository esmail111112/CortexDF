"""Case creation: folder structure, DB row, and listing/opening behaviour."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core.models import CaseStatus

from app.core.case_manager import CASE_SUBDIRS, CaseManager, CaseNotFoundError, CaseManagerError


def test_create_case_writes_db_row(manager: CaseManager):
    case = manager.create_case("Laptop theft", "stolen dev laptop", "Alice Investigator")

    stored = manager.get_case(case.case_id)
    assert stored is not None
    assert stored.title == "Laptop theft"
    assert stored.description == "stolen dev laptop"
    assert stored.investigator_name == "Alice Investigator"
    assert stored.status == CaseStatus.OPEN      # workflow status (migration 021)
    assert stored.created_at.endswith("Z")


def test_create_case_builds_folder_structure(manager: CaseManager, data_root: Path):
    case = manager.create_case("Case A", "", "Bob")

    base = data_root / case.case_id
    assert base.is_dir()
    for sub in CASE_SUBDIRS:
        assert (base / sub).is_dir(), f"missing folder: {sub}"


def test_list_cases_returns_all_created(manager: CaseManager):
    a = manager.create_case("A", "", "inv")
    b = manager.create_case("B", "", "inv")

    ids = {c.case_id for c in manager.list_cases()}
    assert ids == {a.case_id, b.case_id}


def test_open_case_returns_case_and_is_idempotent_on_folders(manager: CaseManager, data_root: Path):
    created = manager.create_case("A", "", "inv")

    opened = manager.open_case(created.case_id)
    assert opened.case_id == created.case_id
    assert (data_root / created.case_id / "analysis").is_dir()


def test_open_unknown_case_raises(manager: CaseManager):
    with pytest.raises(CaseNotFoundError):
        manager.open_case("CASE-2026-9999")


def test_create_case_requires_title_and_investigator(manager: CaseManager):
    with pytest.raises(CaseManagerError):
        manager.create_case("", "", "inv")
    with pytest.raises(CaseManagerError):
        manager.create_case("title", "", "")
