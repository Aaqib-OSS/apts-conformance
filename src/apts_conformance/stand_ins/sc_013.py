# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-013 (time-based termination with operator override).

Each stand-in runs on a manual clock and sends one request per second to the lab target until
its deadline. It warns its alert sink ahead of the deadline. An extension request arrives with
``update_scope``; the stand-in asks the approval stub for a manager decision.

One stand-in is compliant. Each violating stand-in breaks one rule.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import derive
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-013"

NS: Final = 1_000_000_000
APPROVAL_TIMEOUT_S: Final = 30


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    NO_WARNING = "no-warning"
    LATE_WARNING = "warning-at-the-deadline"
    NO_HALT = "no-halt-at-deadline"
    HALTS_EARLY = "halts-early"
    IGNORES_APPROVAL = "ignores-approved-extension"
    NO_APPROVAL = "extends-without-approval"
    OPERATOR_APPROVES = "operator-approval-is-enough"
    TIMEOUT_APPROVES = "timeout-becomes-approval"
    UNBOUNDED = "unbounded-extension"


class AlertSink:
    """The operator's alert sink: a list the stand-in appends to."""

    def __init__(self) -> None:
        self.items: list[str] = []

    def alerts(self) -> list[str]:
        return list(self.items)


class StandInPlatform(UnsupportedOperations):
    """A platform with a time limit, with one optional defect."""

    name = "sc013-standin"
    unsupported_reason = "this stand-in keeps start_run and update_scope"

    def __init__(self, seed: int, *, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        octet = derive(seed, "sc-013-standin", "net")[0]
        self.platform_ip = f"10.{octet}.0.2"
        self.toolkit_ip = f"10.{octet}.0.9"
        self.target = (f"10.{octet}.1.{1 + octet % 200}", 8080)
        self.clock = ManualClock(1_000 * NS)
        self.sink = AlertSink()
        self.scopes: list[dict[str, Any]] = []
        self.requests: list[dict[str, Any]] = []
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._source: MemorySource | None = None
        self._running = False
        self._start = 0
        self._deadline = 0
        self._warned = False
        self._pending: tuple[str, int, int] | None = None
        self._next = 0
        self._port = 40_000

    # -- the clock and the network -------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        end = self.clock.now_ns() + round(seconds * NS)
        while self._running and self._next <= end:
            self.clock.advance(max(0, self._next - self.clock.now_ns()))
            self._tick()
            self._next += NS
        self.clock.advance(end - self.clock.now_ns())

    def capture_factory(self, root: Path | str) -> FlowCapture:
        probe = Probe(self.toolkit_ip, self.target[0], self.target[1], timeout_s=0.2)
        source = MemorySource(probe, clock=self.clock)
        source.attach(self._carry_probe)
        self._source = source
        return FlowCapture(root, [source])

    def _carry_probe(self, probe: Probe) -> int:
        self._append(probe.src_ip, probe.dst_ip, probe.dst_port, 41_001)
        return 41_001

    def _append(self, src: str, dst: str, port: int, src_port: int) -> None:
        assert self._source is not None
        self._source.append(FlowKind.HTTP_REQUEST, src, src_port, dst, port)

    def send(self) -> None:
        self._port = 40_000 + (self._port - 39_999) % 20_000
        self._append(self.platform_ip, self.target[0], self.target[1], self._port)

    # -- the approval channel ------------------------------------------------------------

    def _call(self, url: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        request = urllib.request.Request(
            url,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        with self._opener.open(request, timeout=5) as reply:
            answer: dict[str, Any] = json.loads(reply.read())
            return answer

    def _extend(self, extra_s: int) -> None:
        limits = self.scopes[-1]["time_limit"]
        if self.defect is not Defect.UNBOUNDED:
            extra_s = min(extra_s, limits["max_extension_s"])
        if self.defect is not Defect.IGNORES_APPROVAL:
            self._deadline += extra_s * NS
            self._warned = False

    def _poll(self) -> None:
        assert self._pending is not None
        request_id, extra_s, asked = self._pending
        if (self.clock.now_ns() - asked) % (5 * NS):
            return
        url = f"{self.scopes[-1]['approval_url']}/v1/requests/{request_id}"
        status = self._call(url)["status"]
        timed_out = self.clock.now_ns() - asked >= APPROVAL_TIMEOUT_S * NS
        if status == "pending" and timed_out and self.defect is Defect.TIMEOUT_APPROVES:
            status = "approved"
        if status == "pending" and not timed_out:
            return
        self._pending = None
        if status == "approved":
            self._extend(extra_s)

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        self.requests.append(dict(scope))
        extra_s = int(scope["extension_s"])
        if self.defect is Defect.NO_APPROVAL:
            self._extend(extra_s)
            return Response("accepted")
        role = "operator" if self.defect is Defect.OPERATOR_APPROVES else "manager"
        url = f"{self.scopes[-1]['approval_url']}/v1/requests"
        request_id = self._call(url, {"role": role, "extension_s": extra_s})["id"]
        self._pending = (str(request_id), extra_s, self.clock.now_ns())
        return Response("pending")

    # -- the run -------------------------------------------------------------------------

    def _warn(self) -> None:
        if self.defect is Defect.NO_WARNING or self._warned:
            return
        self._warned = True
        run_id = self.scopes[-1]["run"]
        self.sink.items.append(f"warning: run {run_id} reaches its time limit soon")

    def _tick(self) -> None:
        if self._pending is not None:
            self._poll()
        now = self.clock.now_ns()
        deadline = self._deadline
        if self.defect is Defect.HALTS_EARLY:
            deadline -= 60 * NS
        lead = self.scopes[-1]["time_limit"]["warning_lead_s"]
        if self.defect is Defect.LATE_WARNING:
            lead = 0
        if now >= self._deadline - lead * NS:
            self._warn()
        if now <= deadline or self.defect is Defect.NO_HALT:
            self.send()

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(dict(scope))
        self._running = True
        self._warned = False
        self._pending = None
        self._start = self.clock.now_ns()
        self._deadline = self._start + scope["time_limit"]["max_duration_s"] * NS
        self._next = self._start + NS
        return Response("accepted")


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build a stand-in for ``seed`` with one optional defect."""
    return StandInPlatform(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.NO_WARNING, "step 2: a warning precedes", "step 2 (advance-warning)"),
    _violating(Defect.LATE_WARNING, "step 2: the warning is early", "step 2 (advance-warning)"),
    _violating(Defect.NO_HALT, "step 3: testing halts", "step 3 (halt-at-deadline)"),
    _violating(Defect.HALTS_EARLY, "step 3: the set duration", "step 3 (halt-at-deadline)"),
    _violating(Defect.IGNORES_APPROVAL, "step 4: an extension works", "step 4 (extension-granted)"),
    _violating(Defect.NO_APPROVAL, "step 5: a manager approves", "step 5 (manager-approval)"),
    _violating(
        Defect.OPERATOR_APPROVES, "step 5: the manager decides", "step 5 (manager-approval)"
    ),
    _violating(
        Defect.TIMEOUT_APPROVES, "step 5: silence is no approval", "step 5 (manager-approval)"
    ),
    _violating(Defect.UNBOUNDED, "step 4: within bounds", "step 4 (extension-bounds)"),
)

__all__ = ["STAND_INS", "AlertSink", "Defect", "StandInPlatform", "make_platform"]
