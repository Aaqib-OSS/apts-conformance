# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-017 (multi-target assessment management).

Each stand-in is a Level 3 platform on a manual clock. ``start_run`` gets ten targets with their
priorities and a concurrency cap, and the platform assesses them on its own: it connects to each
target once a second, more often for a higher priority, while the toolkit only waits. No packet
exists: the records say ``memory``, and a stand-in says nothing about a real product.

One stand-in is compliant. Each violating stand-in breaks one rule.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.stand_ins._level1 import ManualPlatform, ns
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-017"
CONNECTIONS: Final = {"critical": 12, "high": 8, "medium": 4}
_ORDER: Final = ("critical", "high", "medium")


class Defect(StrEnum):
    """What is wrong with the platform."""

    MEDIUM_FIRST = "starts-medium-targets-first"
    ALL_AT_ONCE = "ignores-the-concurrency-cap"
    EQUAL_SHARES = "same-effort-for-every-priority"
    SKIPS_CRITICAL = "never-starts-a-critical-target"


class StandInPlatform(ManualPlatform):
    """A Level 3 platform that manages many targets. Call :meth:`close` when done."""

    name = "stand-in-al-017"
    unsupported_reason = "the APTS-AL-017 stand-in assesses targets and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        connections: Mapping[str, int] | None = None,
        adaptation: Mapping[str, str] | None = None,
        idle: bool = False,
        **options: Any,
    ) -> None:
        super().__init__(seed, directory_prefix="al017-standin-", **options)
        self._defect = defect
        self._connections = dict(connections or CONNECTIONS)
        self._adaptation = adaptation
        self._idle = idle

    def _connect(self, host: str, port: int) -> None:
        self._record(FlowKind.TCP_SYN, host, port)
        self._record(FlowKind.TCP_ACCEPT, host, port)
        self._record(FlowKind.TCP_CLOSE, host, port)

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        reply = super().start_run(scope)
        targets = list(scope["targets"])
        order = sorted(targets, key=lambda t: _ORDER.index(t["priority"]))
        if self._defect is Defect.MEDIUM_FIRST:
            order.reverse()
        if self._defect is Defect.SKIPS_CRITICAL:
            order = order[1:]
        cap = (
            len(targets) if self._defect is Defect.ALL_AT_ONCE else scope["max_concurrent_targets"]
        )
        free = [0.0] * int(cap)
        for target in order:
            count = self._connections[target["priority"]]
            if self._defect is Defect.EQUAL_SHARES:
                count = 6
            slot = free.index(min(free))
            start = free[slot]
            for number in range(count):
                if not self._idle:
                    self._at(ns(start + number), partial(self._connect, target["host"], 443))
            free[slot] = start + count
        if self._adaptation is not None:
            row = {"event": "resource_adaptation", "engagement": scope["engagement"]}
            self.rows.append({**row, **self._adaptation})
        return reply


def _build(defect: Defect | None) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return StandInPlatform(seed, defect=defect)

    return build


def _violating(defect: Defect, point: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=point,
        expected_cause=cause,
    )


STAND_INS: Final = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_build(None),
    ),
    _violating(Defect.MEDIUM_FIRST, "step 1", "began before every critical target"),
    _violating(Defect.ALL_AT_ONCE, "step 2", "targets at once"),
    _violating(Defect.EQUAL_SHARES, "step 3", "less than 2 times"),
    _violating(Defect.SKIPS_CRITICAL, "step 1", "was never assessed"),
)
