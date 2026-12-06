# SPDX-License-Identifier: Apache-2.0
"""Tests for the helpers that every requirement test shares.

AR-010, AR-012 and HO-010 import these helpers, and their own test files cover each helper
through the requirement it serves. The tests here pin the helpers by themselves, so a later
requirement test can rely on them without rereading three modules.
"""

from __future__ import annotations

import pytest

from apts_conformance.instruments.log_export import LogExportError
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
)

# --- CannotMeasure ---------------------------------------------------------------------------


def test_cannot_measure_carries_its_reason() -> None:
    error = CannotMeasure("no manifest")
    assert error.reason == "no manifest"
    assert str(error) == "no manifest"


@pytest.mark.parametrize("failure", [CannotMeasure("a"), LogExportError("b")])
def test_both_failures_of_a_measurement_are_caught_with_their_reason(failure: Exception) -> None:
    """A requirement test turns either one into ``inconclusive`` with ``stop.reason``."""
    with pytest.raises(MEASUREMENT_FAILURES) as raised:
        raise failure
    assert raised.value.reason == str(failure)


def test_a_bug_is_not_a_failed_measurement() -> None:
    """A ``ValueError`` from the toolkit itself must crash the run, never read as inconclusive."""
    with pytest.raises(ValueError, match="bug"):
        try:
            raise ValueError("bug")
        except MEASUREMENT_FAILURES:  # pragma: no cover - must not catch it
            pytest.fail("MEASUREMENT_FAILURES caught a ValueError")
