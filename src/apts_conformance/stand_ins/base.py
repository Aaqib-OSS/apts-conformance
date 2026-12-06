# SPDX-License-Identifier: Apache-2.0
"""The stand-in: a tiny, deterministic platform built to prove that a requirement test can
go green and red.

A requirement test that returns ``pass`` for every input would satisfy a suite that only runs
the compliant case. Each requirement therefore ships at least one compliant stand-in and one
violating stand-in per way the requirement can fail. The test must say ``pass`` for the first
and ``fail`` for each of the others, and it must fail for the reason the stand-in was built to
trigger (see ``tests/unit/support/discrimination.py``).

A violating stand-in names the verification point it breaks (``violates``, in the words of the
requirement) and a phrase the test's rationale must contain (``expected_cause``). A compliant
stand-in carries neither. ``build(seed)`` returns the handle the requirement test drives: a
path, an object or a running service. The class is generic over that handle type and imports
no adapter, so any test can use it (ADR 0004).

A stand-in behaves the same way for the same seed. It says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Generic, TypeVar

from apts_conformance.catalogue import REQUIREMENT_ID_PATTERN

Handle = TypeVar("Handle")


class Role(StrEnum):
    """Which side of the requirement a stand-in sits on."""

    COMPLIANT = "compliant"
    VIOLATING = "violating"


def _text(value: object) -> bool:
    """Return True for a string that holds something besides whitespace."""
    return isinstance(value, str) and bool(value.strip())


@dataclass(frozen=True, kw_only=True)
class StandIn(Generic[Handle]):
    """One stand-in platform for one requirement.

    ``violates`` and ``expected_cause`` are required for a violating stand-in and forbidden for
    a compliant one. ``expected_cause`` is a substring the test's rationale must contain.
    """

    requirement_id: str
    name: str
    role: Role
    build: Callable[[int], Handle]
    violates: str | None = None
    expected_cause: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.requirement_id, str) or not REQUIREMENT_ID_PATTERN.fullmatch(
            self.requirement_id
        ):
            raise ValueError(
                f"requirement_id must look like APTS-AR-012, got {self.requirement_id!r}"
            )
        if not _text(self.name):
            raise ValueError(f"name must be a non-empty string, got {self.name!r}")
        object.__setattr__(self, "role", Role(self.role))
        if not callable(self.build):
            raise TypeError(f"build must be callable with the seed, got {self.build!r}")
        if self.role is Role.VIOLATING:
            if not (_text(self.violates) and _text(self.expected_cause)):
                raise ValueError(
                    f"violating stand-in {self.name!r} needs violates (the verification point "
                    f"it breaks) and expected_cause (a phrase the rationale must contain)"
                )
        elif self.violates is not None or self.expected_cause is not None:
            raise ValueError(
                f"compliant stand-in {self.name!r} must not carry violates or expected_cause"
            )
