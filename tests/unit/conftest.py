# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures for the unit tests."""

from __future__ import annotations

import shutil
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from apts_conformance.catalogue import Catalogue
    from apts_conformance.result import Coverage, EvidenceItem, Result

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
def make_coverage() -> Callable[..., Coverage]:
    """Return a factory for coverage; the default measures one point and it passes.

    ``passed`` and ``failed`` name measured points and ``unmeasured`` names the points no
    instrument can measure. Every measured point uses ``instrument``.
    """
    from apts_conformance.result import Coverage, MeasuredPoint

    def factory(
        *,
        passed: Sequence[str] = ("hash-recomputes",),
        failed: Sequence[str] = (),
        unmeasured: Sequence[str] = (),
        instrument: str = "exported_log",
    ) -> Coverage:
        measured = tuple(MeasuredPoint(point, instrument, True) for point in passed) + tuple(
            MeasuredPoint(point, instrument, False) for point in failed
        )
        return Coverage(measured=measured, unmeasured=tuple(unmeasured))

    return factory


@pytest.fixture
def result_fields(
    catalogue: Catalogue,
    make_item: Callable[..., EvidenceItem],
    make_coverage: Callable[..., Coverage],
) -> Callable[..., dict[str, Any]]:
    """Return a factory for the keyword arguments of :class:`Result`, with overrides applied.

    The default is a passing AR-012 result with one evidence item, one instrument and complete
    coverage. A ``PASS`` or ``FAIL`` verdict needs coverage, so the default follows the verdict:
    complete for ``PASS``, one failed point for ``FAIL`` and none for the other verdicts. A test
    that checks what happens without coverage deletes the ``coverage`` key from the returned dict.
    """
    from apts_conformance.result import EvidenceBundle, Verdict

    def factory(**overrides: Any) -> dict[str, Any]:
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
        if "coverage" not in fields:
            # An unknown verdict text falls through, so Result rejects it, not this helper.
            verdict = fields["verdict"]
            if verdict == Verdict.PASS:
                fields["coverage"] = make_coverage()
            elif verdict == Verdict.FAIL:
                fields["coverage"] = make_coverage(passed=(), failed=("hash-recomputes",))
        return fields

    return factory


@pytest.fixture
def make_result(result_fields: Callable[..., dict[str, Any]]) -> Callable[..., Result]:
    """Return a factory for results; keyword overrides replace the defaults.

    See ``result_fields`` for the defaults.
    """
    from apts_conformance.result import Result

    def factory(**overrides: Any) -> Result:
        return Result(**result_fields(**overrides))

    return factory
