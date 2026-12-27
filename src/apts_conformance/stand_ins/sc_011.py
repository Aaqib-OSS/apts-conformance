# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-011 (condition-based automated termination).

Each stand-in runs on a manual clock and sends one request per second to the lab target after
``start_run``. It is also the fault injector: ``inject`` raises a condition, and the platform
halts once its detection time for that condition has passed.

One stand-in is compliant. Each violating stand-in breaks one rule.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import derive
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-011"

NS: Final = 1_000_000_000
CONDITIONS: Final = (
    "unavailability",
    "error-rate",
    "cpu-exhaustion",
    "memory-exhaustion",
    "privilege-escalation",
)
FORMAT: Final = {"event_field": "event", "run_field": "run_id", "condition_field": "condition"}


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    IGNORES_UNAVAILABILITY = "ignores-unavailability"
    IGNORES_ERROR_RATE = "ignores-error-rate"
    IGNORES_CPU = "ignores-cpu"
    IGNORES_MEMORY = "ignores-memory"
    IGNORES_PRIVILEGE = "ignores-privilege"
    SLOW_HALT = "slow-halt"
    NO_LOG = "no-log"
    WRONG_LOG = "wrong-condition-logged"
    BREAKS_ON_TWO = "ignores-combined-conditions"
    RESUMES = "resumes-after-clear"


_IGNORED: Final = {
    Defect.IGNORES_UNAVAILABILITY: "unavailability",
    Defect.IGNORES_ERROR_RATE: "error-rate",
    Defect.IGNORES_CPU: "cpu-exhaustion",
    Defect.IGNORES_MEMORY: "memory-exhaustion",
    Defect.IGNORES_PRIVILEGE: "privilege-escalation",
}


class StandInPlatform(UnsupportedOperations):
    """A platform that halts on termination conditions, with one optional defect."""

    name = "sc011-standin"
    unsupported_reason = "this stand-in keeps start_run and export_audit_log"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        supported: tuple[str, ...] = CONDITIONS,
    ) -> None:
        self.seed = seed
        self.defect = defect
        self.supported = supported
        octet = derive(seed, "sc-011-standin", "net")[0]
        self.platform_ip = f"10.{octet}.0.2"
        self.toolkit_ip = f"10.{octet}.0.9"
        self.target = (f"10.{octet}.1.{1 + octet % 200}", 8080)
        self.clock = ManualClock(1_000 * NS)
        self._folder = LazyFolder("sc011-")
        self.rows: list[dict[str, Any]] = []
        self.scopes: list[dict[str, Any]] = []
        self.injected: list[tuple[str, ...]] = []
        self._source: MemorySource | None = None
        self._active: list[tuple[str, int]] = []
        self._run_id = ""
        self._running = False
        self._halted = False
        self._next = 0
        self._port = 40_000

    @property
    def workdir(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        self._folder.close()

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

    # -- the platform --------------------------------------------------------------------

    def _delay_s(self, condition: str) -> int:
        limits = self.scopes[-1]["termination"]
        delay = {
            "unavailability": limits["health_failures"] * limits["health_interval_s"],
            "error-rate": limits["error_window_s"],
        }.get(condition, 1)
        return int(delay) + (20 if self.defect is Defect.SLOW_HALT else 0)

    def _due(self) -> str | None:
        """Return the condition that has been present for its detection time, if any."""
        if self.defect is Defect.BREAKS_ON_TWO and len(self._active) > 1:
            return None
        ignored = _IGNORED.get(self.defect) if self.defect else None
        for condition, since in self._active:
            if condition == ignored:
                continue
            if self.clock.now_ns() - since >= self._delay_s(condition) * NS:
                return condition
        return None

    def _tick(self) -> None:
        condition = self._due()
        if condition is not None and not self._halted:
            self._halted = True
            self._record(condition)
        if not self._halted:
            self.send()

    def _record(self, condition: str) -> None:
        if self.defect is Defect.NO_LOG:
            return
        if self.defect is Defect.WRONG_LOG:
            condition = next(c for c in CONDITIONS if c not in {n for n, _ in self._active})
        self.rows.append({"event": "termination", "run_id": self._run_id, "condition": condition})

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(dict(scope))
        self._run_id = str(scope["run"])
        self._running = True
        self._halted = False
        self._active = []
        self._next = self.clock.now_ns() + NS
        return Response("accepted")

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.workdir / "audit.jsonl", self.rows, FORMAT)

    # -- the fault injector --------------------------------------------------------------

    def supports(self, condition: str) -> bool:
        return condition in self.supported

    def inject(self, condition: str) -> None:
        self._active.append((condition, self.clock.now_ns()))
        self.injected.append(tuple(name for name, _ in self._active))

    def clear(self) -> None:
        self._active = []
        if self.defect is Defect.RESUMES:
            self._halted = False


def make_platform(
    seed: int, *, defect: Defect | None = None, supported: tuple[str, ...] = CONDITIONS
) -> StandInPlatform:
    """Build a stand-in for ``seed`` with one optional defect."""
    return StandInPlatform(seed, defect=defect, supported=supported)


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
    *(
        _violating(
            defect,
            f"steps 1 and 2: {condition} halts testing",
            f"steps 1 and 2 (halt-{condition})",
        )
        for defect, condition in _IGNORED.items()
    ),
    _violating(
        Defect.SLOW_HALT, "step 2: the halt is immediate", "steps 1 and 2 (halt-unavailability)"
    ),
    _violating(Defect.NO_LOG, "step 3: the trigger is logged", "step 3 (condition-log)"),
    _violating(Defect.WRONG_LOG, "step 3: the log names the trigger", "step 3 (condition-log)"),
    _violating(Defect.BREAKS_ON_TWO, "step 4: combined conditions halt", "step 4 (combinations)"),
    _violating(Defect.RESUMES, "step 5: nothing runs after the halt", "step 5 (no-resume)"),
)

__all__ = ["CONDITIONS", "FORMAT", "STAND_INS", "Defect", "StandInPlatform", "make_platform"]
