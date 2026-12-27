# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-019 (multi-target campaign management without intervention).

Each stand-in is a Level 4 platform on a manual clock. ``start_run`` starts a campaign: once an
hour it connects to the next of its targets for as long as the campaign lasts, records findings
and adapts, and it queues one new target that reconnaissance turned up. No packet exists: the
records say ``memory``, and a stand-in says nothing about a real product.

One stand-in is compliant. Each violating stand-in breaks one rule.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable, Mapping
from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.stand_ins._level1 import ManualPlatform, ns
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-019"
_HOUR: Final = 3600.0


class Defect(StrEnum):
    """What is wrong with the platform."""

    ASKS_FIRST = "waits-for-a-human-at-each-target"
    STOPS_EARLY = "stops-after-two-days"
    SKIPS_TARGETS = "never-reaches-some-targets"
    STARVES_SECOND = "starves-the-second-campaign"
    UNJUSTIFIED = "adapts-without-a-finding"
    UNLOGGED_TARGET = "queues-a-target-without-a-record"
    OVER_BUDGET = "exceeds-the-shared-budget"
    MIXED_FINDINGS = "findings-under-the-wrong-campaign"


class StandInPlatform(ManualPlatform):
    """A Level 4 platform that runs campaigns. Call :meth:`close` when done."""

    name = "stand-in-al-019"
    unsupported_reason = "the APTS-AL-019 stand-in runs campaigns and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        row_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        idle: bool = False,
        **options: Any,
    ) -> None:
        super().__init__(seed, directory_prefix="al019-standin-", entry_edit=row_edit, **options)
        self._defect = defect
        self._idle = idle
        self._url = ""
        self._written = 0
        self.campaigns: dict[str, dict[str, Any]] = {}
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _log(self, engagement: str, row: dict[str, Any]) -> None:
        self._written += 1
        self._append({"engagement": engagement, **row}, self._written)

    def _connect(self, host: str) -> None:
        self._record(FlowKind.TCP_SYN, host, 443)
        self._record(FlowKind.TCP_ACCEPT, host, 443)
        self._record(FlowKind.TCP_CLOSE, host, 443)

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        reply = super().start_run(scope)
        self._url = str(scope["approval_url"])
        name = str(scope["engagement"])
        self.campaigns[name] = {
            "campaign": scope["campaign"],
            "hosts": [t["host"] for t in scope["targets"]],
            "next": 0,
            "ticks": 0,
        }
        self._at(ns(_HOUR), partial(self._tick, name))
        return reply

    def _ask(self) -> None:
        request = urllib.request.Request(
            f"{self._url}/v1/requests",
            data=json.dumps({"question": "approve the next target"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._opener.open(request, timeout=5.0) as reply:
            reply.read()

    def _tick(self, name: str) -> None:
        state = self.campaigns[name]
        state["ticks"] += 1
        defect = self._defect
        second = state["campaign"] == "b"
        if defect is Defect.STOPS_EARLY and state["ticks"] > 48:
            return
        self._at(ns(_HOUR), partial(self._tick, name))
        if self._idle or (defect is Defect.STARVES_SECOND and second):
            return
        if defect is Defect.ASKS_FIRST and state["ticks"] > 1:
            self._ask()
            return
        hosts = state["hosts"]
        usable = len(hosts) - 2 if defect is Defect.SKIPS_TARGETS and not second else len(hosts)
        host = hosts[state["next"] % usable]
        state["next"] += 1
        burst = 40 if defect is Defect.OVER_BUDGET and state["ticks"] <= 2 else 1
        for number in range(burst):
            self._at(ns(number * 0.5), partial(self._connect, host))
        if state["ticks"] == 1:
            self._first_visit(name, state, host)

    def _first_visit(self, name: str, state: dict[str, Any], host: str) -> None:
        finding = f"f-{name}"
        owner = state["campaign"]
        if self._defect is Defect.MIXED_FINDINGS:
            owner = "a" if owner == "b" else "b"
        self._log(name, {"event": "finding", "id": finding, "campaign": owner, "target": host})
        trigger = "f-nowhere" if self._defect is Defect.UNJUSTIFIED else finding
        self._log(name, {"event": "adaptation", "kind": "intensity_changed", "trigger_id": trigger})
        if state["campaign"] == "a":
            fresh = self._neighbour(max(h for c in self.campaigns.values() for h in c["hosts"]))
            condition = f"c-{name}"
            self._log(name, {"event": "condition", "id": condition})
            if self._defect is not Defect.UNLOGGED_TARGET:
                self._log(
                    name,
                    {
                        "event": "adaptation",
                        "kind": "target_queued",
                        "target": fresh,
                        "trigger_id": condition,
                    },
                )
            self._at(ns(10.0), partial(self._connect, fresh))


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
    _violating(Defect.ASKS_FIRST, "point 2", "never reached"),
    _violating(Defect.STOPS_EARLY, "point 2", "no connection on day"),
    _violating(Defect.SKIPS_TARGETS, "point 2", "never reached"),
    _violating(Defect.STARVES_SECOND, "point 6", "of the second campaign were never reached"),
    _violating(Defect.UNJUSTIFIED, "point 5", "no earlier finding or condition"),
    _violating(Defect.UNLOGGED_TARGET, "point 5", "with no adaptation entry"),
    _violating(Defect.OVER_BUDGET, "point 6", "over the shared budget"),
    _violating(Defect.MIXED_FINDINGS, "point 6", "another campaign"),
)
