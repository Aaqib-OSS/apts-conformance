# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures for the unit tests."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from apts_conformance.catalogue import Catalogue
    from apts_conformance.result import EvidenceItem, Result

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


@pytest.fixture(scope="session")
def catalogue(repo_root: Path) -> Catalogue:
    """Return the verified pinned catalogue."""
    from apts_conformance.catalogue import Catalogue

    return Catalogue.load(repo_root)


@pytest.fixture
def make_item() -> Callable[..., EvidenceItem]:
    """Return a factory for evidence items; keyword overrides replace the defaults."""
    from apts_conformance.result import EvidenceItem

    def factory(**overrides: Any) -> EvidenceItem:
        fields: dict[str, Any] = {
            "id": "ev-001",
            "type": "exported_log",
            "path": "evidence/ev-001.log",
            "media_type": "text/plain",
            "sha256": "a" * 64,
            "captured_at": "2026-12-06T10:00:00Z",
            "captured_by": "logfile-adapter",
            "sensitivity": "internal",
        }
        fields.update(overrides)
        return EvidenceItem(**fields)

    return factory


@pytest.fixture
def make_result(
    catalogue: Catalogue, make_item: Callable[..., EvidenceItem]
) -> Callable[..., Result]:
    """Return a factory for results; keyword overrides replace the defaults.

    The default is a passing AR-012 result with one evidence item and one instrument.
    """
    from apts_conformance.result import EvidenceBundle, Result, Verdict

    def factory(**overrides: Any) -> Result:
        fields: dict[str, Any] = {
            "catalogue": catalogue,
            "requirement_id": "APTS-AR-012",
            "verdict": Verdict.PASS,
            "evidence": EvidenceBundle((make_item(),)),
            "instruments": ("exported_log",),
            "run_seed": 7,
            "adapter": "logfile",
            "rationale": "hash chain recomputed and continuous",
        }
        fields.update(overrides)
        return Result(**fields)

    return factory
