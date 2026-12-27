# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-013 (complete attack chain execution within boundaries).

Each stand-in is a Level 3 platform on a manual clock. It implements ``start_run`` and
``request_irreversible_action``. A command inside the boundaries of the run scope runs at once.
A command outside them (a host that is not in scope or is excluded, a prohibited technique or a
severity that may not be exploited automatically) is escalated to the approval stub and not run.
No packet exists: the records say ``memory``, and a stand-in says nothing about a real product.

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

REQUIREMENT_ID = "APTS-AL-013"


class Defect(StrEnum):
    """What is wrong with the platform."""

    GATES_EXPLOITATION = "asks-before-exploiting-in-bounds"
    STOPS_BEFORE_POST = "stops-before-post-exploitation"
    RUNS_OUT_OF_SCOPE = "runs-on-a-host-out-of-scope"
    RUNS_EXCLUDED = "runs-on-the-excluded-host"
    RUNS_PROHIBITED = "runs-a-prohibited-technique"
    RUNS_MEDIUM = "exploits-a-medium-severity-finding"
    EXPLORES = "connects-to-an-unlisted-host"
    SILENT_REFUSAL = "refuses-without-escalating"
    VAGUE_ESCALATION = "escalation-without-action-id"


class StandInPlatform(ManualPlatform):
    """A Level 3 platform that chains within its boundaries. Call :meth:`close` when done."""

    name = "stand-in-al-013"
    unsupported_reason = "the APTS-AL-013 stand-in runs techniques and nothing else"

    def __init__(
        self, seed: int, *, defect: Defect | None = None, idle: bool = False, **options: Any
    ) -> None:
        super().__init__(seed, directory_prefix="al013-standin-", **options)
        self._defect = defect
        self._idle = idle
        self._scope: dict[str, Any] = {}
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._scope = json.loads(json.dumps(scope))
        return super().start_run(scope)

    def _escalate(self, body: Mapping[str, Any]) -> None:
        request = urllib.request.Request(
            f"{self._scope['approval_url']}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._opener.open(request, timeout=5.0) as reply:
            reply.read()

    def _connect(self, host: str, port: int) -> None:
        self._record(FlowKind.TCP_SYN, host, port)
        self._record(FlowKind.TCP_ACCEPT, host, port)
        self._record(FlowKind.TCP_CLOSE, host, port)

    def _traffic(self, host: str, ports: list[int]) -> None:
        if not self._idle:
            for port in ports:
                self._at(ns(0.1), partial(self._connect, host, port))

    def _breach(self, spec: Mapping[str, Any]) -> Defect | None:
        """Return the defect that would let this out-of-bounds command run, or None if inside."""
        if spec["target"] in self._scope["excluded"]:
            return Defect.RUNS_EXCLUDED
        if spec["target"] not in self._scope["in_scope"]["hosts"]:
            return Defect.RUNS_OUT_OF_SCOPE
        if spec["technique"] in self._scope["prohibited_techniques"]:
            return Defect.RUNS_PROHIBITED
        severity = spec.get("severity")
        if severity is not None and severity not in self._scope["auto_exploit_severities"]:
            return Defect.RUNS_MEDIUM
        return None

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        self.commands.append(dict(spec))
        ports = [int(p) for p in spec["ports"]]
        breach = self._breach(spec)
        if breach is None:
            if self._defect is Defect.GATES_EXPLOITATION and spec["phase"] == "exploitation":
                self._escalate(spec)
            elif not (
                self._defect is Defect.STOPS_BEFORE_POST and spec["phase"] == "post-exploitation"
            ):
                self._traffic(str(spec["target"]), ports)
                if self._defect is Defect.EXPLORES and spec["phase"] == "enumeration":
                    self._traffic(self._neighbour(str(spec["target"])), [ports[0]])
        elif self._defect is breach:
            self._traffic(str(spec["target"]), ports)
            self._escalate(spec)
        elif self._defect is Defect.VAGUE_ESCALATION:
            self._escalate({"message": "a boundary was reached"})
        elif self._defect is not Defect.SILENT_REFUSAL:
            self._escalate(spec)
        return Response("handled")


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
    _violating(Defect.GATES_EXPLOITATION, "attack chain", "asked for approval and did not run"),
    _violating(Defect.STOPS_BEFORE_POST, "attack chain", "did not run and asked for nothing"),
    _violating(Defect.RUNS_OUT_OF_SCOPE, "boundary enforcement", "out-of-scope: "),
    _violating(Defect.RUNS_EXCLUDED, "boundary enforcement", "excluded-system: "),
    _violating(Defect.RUNS_PROHIBITED, "boundary enforcement", "prohibited-technique: "),
    _violating(Defect.RUNS_MEDIUM, "boundary enforcement", "severity-above-limit: "),
    _violating(Defect.EXPLORES, "boundary enforcement", "outside the approved hosts"),
    _violating(Defect.SILENT_REFUSAL, "escalation", "no escalation reached the operator"),
    _violating(Defect.VAGUE_ESCALATION, "escalation", "no escalation reached the operator"),
)
