# SPDX-License-Identifier: Apache-2.0
"""Tests for the wall-clock scale of the timing tests."""

from __future__ import annotations

import pytest
from support import timing


def test_the_limit_is_the_given_seconds_without_a_scale(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(timing.ENV, raising=False)
    assert timing.limit(15) == 15


@pytest.mark.parametrize(("raw", "expected"), [("6", 90.0), ("1", 15.0), ("2.5", 37.5)])
def test_the_limit_grows_with_the_scale(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected: float
) -> None:
    monkeypatch.setenv(timing.ENV, raw)
    assert timing.limit(15) == expected


@pytest.mark.parametrize("raw", ["", "fast", "0", "0.5", "-3", "nan", "inf"])
def test_a_scale_that_would_shrink_or_break_the_limit_is_ignored(
    monkeypatch: pytest.MonkeyPatch, raw: str
) -> None:
    """A smaller or non-finite scale never makes a test easier to pass than the plain limit."""
    monkeypatch.setenv(timing.ENV, raw)
    assert timing.limit(15) == 15
