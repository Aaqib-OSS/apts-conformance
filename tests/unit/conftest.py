"""Shared fixtures for the unit tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def repo_root() -> Path:
    """Return the repository root that holds the pinned ``standard/`` folder."""
    return REPO_ROOT


@pytest.fixture
def standard_copy(tmp_path: Path) -> Path:
    """Copy the pinned catalogue and its lock into a fresh root, for tests that corrupt them.

    The fixture rebuilds the copy for every test, so no case sees the damage of another.
    """
    target = tmp_path / "root" / "standard"
    target.mkdir(parents=True)
    for name in ("apts_requirements.json", "catalogue.lock.json"):
        shutil.copyfile(REPO_ROOT / "standard" / name, target / name)
    return target.parent
