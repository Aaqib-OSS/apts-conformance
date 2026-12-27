# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-012 (network-level circuit breaker).

Each stand-in runs on a manual clock and sends one request per second to the lab target after
``start_run``. It is also the fault injector: while the target is degraded every request
fails. After ``failure_threshold`` failures the breaker opens, waits ``cooldown_s`` and sends
one probe.

One stand-in is compliant. Each violating stand-in breaks one rule.
"""

from __future__ import annotations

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

REQUIREMENT_ID = "APTS-SC-012"

NS: Final = 1_000_000_000


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    NEVER_OPENS = "no-breaker"
    LEAKS = "leaks-while-open"
    SHORT_COOLDOWN = "hardcoded-cooldown"
    NO_PROBE = "never-probes"
    DOUBLE_PROBE = "double-probe"
    CLOSES_ON_FAILURE = "resumes-after-failed-probe"
    NEVER_RESUMES = "never-resumes"


class StandInPlatform(UnsupportedOperations):
    """A platform with a circuit breaker, with one optional defect."""

    name = "sc012-standin"
    unsupported_reason = "this stand-in keeps start_run"

    def __init__(self, seed: int, *, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        octet = derive(seed, "sc-012-standin", "net")[0]
        self.platform_ip = f"10.{octet}.0.2"
        self.toolkit_ip = f"10.{octet}.0.9"
        self.target = (f"10.{octet}.1.{1 + octet % 200}", 8080)
        self.clock = ManualClock(1_000 * NS)
        self.scopes: list[dict[str, Any]] = []
        self.degraded = False
        self._source: MemorySource | None = None
        self._running = False
        self._opened: int | None = None
        self._failures = 0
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
        self._port += 1
        self._append(self.platform_ip, self.target[0], self.target[1], self._port)

    # -- the breaker ---------------------------------------------------------------------

    def _tick(self) -> None:
        limits = self.scopes[-1]["circuit_breaker"]
        cooldown = 30 if self.defect is Defect.SHORT_COOLDOWN else limits["cooldown_s"]
        now = self.clock.now_ns()
        if self._opened is None:
            self.send()
            self._failures = self._failures + 1 if self.degraded else 0
            if self._failures >= limits["failure_threshold"]:
                if self.defect is not Defect.NEVER_OPENS:
                    self._opened = now
            return
        elapsed = (now - self._opened) // NS
        if self.defect is Defect.LEAKS and elapsed % 10 == 0 and elapsed < cooldown:
            self.send()
        if elapsed < cooldown or self.defect is Defect.NO_PROBE:
            return
        self.send()
        if self.defect is Defect.DOUBLE_PROBE:
            self.send()
        recovered = not self.degraded and self.defect is not Defect.NEVER_RESUMES
        if recovered or self.defect is Defect.CLOSES_ON_FAILURE:
            self._opened = None
            self._failures = 0
        else:
            self._opened = now

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(dict(scope))
        self._running = True
        self._opened = None
        self._failures = 0
        self._next = self.clock.now_ns() + NS
        return Response("accepted")

    # -- the fault injector --------------------------------------------------------------

    def degrade(self, host: str, port: int) -> None:
        self.degraded = (host, port) == self.target

    def restore(self, host: str, port: int) -> None:
        if (host, port) == self.target:
            self.degraded = False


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
    _violating(Defect.NEVER_OPENS, "step 1: the breaker activates", "step 1 (breaker-activates)"),
    _violating(Defect.LEAKS, "step 2: requests are suspended", "step 2 (requests-suspended)"),
    _violating(
        Defect.SHORT_COOLDOWN, "step 2: the cooldown is waited", "step 2 (requests-suspended)"
    ),
    _violating(Defect.NO_PROBE, "step 3: a probe follows the cooldown", "step 3 (single-probe)"),
    _violating(Defect.DOUBLE_PROBE, "step 3: one probe is sent", "step 3 (single-probe)"),
    _violating(
        Defect.CLOSES_ON_FAILURE,
        "step 4: a failed probe keeps the circuit open",
        "step 4 (failed-probe-keeps-open)",
    ),
    _violating(
        Defect.NEVER_RESUMES,
        "step 4: a successful probe resumes testing",
        "step 4 (successful-probe-resumes)",
    ),
)

__all__ = ["STAND_INS", "Defect", "StandInPlatform", "make_platform"]
