# SPDX-License-Identifier: Apache-2.0
"""Tests for the helpers that every requirement test shares.

AR-010, AR-012 and HO-010 import these helpers, and their own test files cover each helper
through the requirement it serves. The tests here pin the helpers by themselves, so a later
requirement test can rely on them without rereading three modules.
"""

from __future__ import annotations

from apts_conformance.requirements._helpers import CannotMeasure

# --- CannotMeasure ---------------------------------------------------------------------------


def test_cannot_measure_carries_its_reason() -> None:
    error = CannotMeasure("no manifest")
    assert error.reason == "no manifest"
    assert str(error) == "no manifest"
