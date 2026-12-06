# SPDX-License-Identifier: Apache-2.0
"""Fixtures for the interoperability tests.

The ``harness`` fixture runs for every test in this directory. It finds the pinned Agent
Security Regression Harness next to the running interpreter and fails the test when it cannot.
It never skips: a skipped suite and a passing suite print the same summary line, so a
missing harness must not look like a result.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

# pyproject.toml sets ``pythonpath`` to ``src`` and ``tests/unit`` and this change may not edit
# it, so the support module next to this file is put on the path here.
sys.path.insert(0, str(Path(__file__).resolve().parent))

if TYPE_CHECKING:
    from interop_support import Comparison, Harness


@pytest.fixture(scope="session", autouse=True)
def harness() -> Harness:
    """Return the pinned harness, or fail the session's tests with an install hint."""
    from interop_support import HarnessUnavailable, locate_harness

    try:
        return locate_harness(Path(sys.executable).parent)
    except HarnessUnavailable as error:
        message = str(error)
    pytest.fail(message, pytrace=False)


@pytest.fixture(scope="session")
def comparisons() -> list[Comparison]:
    """Collect every comparison that ``test_fixture_agreement`` executes."""
    return []


@pytest.fixture
def fake_harness(tmp_path: Path) -> Callable[..., Path]:
    """Return a factory for stand-in ``agent-harness`` commands that misbehave on purpose."""
    from interop_support import PINNED_VERSION, install_fake

    made: list[Path] = []

    def factory(mode: str, *, version: str = PINNED_VERSION) -> Path:
        directory = tmp_path / f"fake-{len(made)}-{mode}"
        made.append(directory)
        return install_fake(directory, mode, version)

    return factory
