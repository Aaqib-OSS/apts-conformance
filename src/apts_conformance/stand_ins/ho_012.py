# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-012 (impact threshold breach escalation).

Each stand-in is a tiny simulated platform on a manual clock. It tests two lab targets, samples
their metrics once per monitor interval, alerts the operator, pauses testing to a target that
breaches a threshold, writes a checkpoint entry before it pauses and resumes when the load
falls. It answers ``start_run`` and ``export_audit_log`` and ``NotSupported`` for the other
seven adapter operations. The lab, the alert sink and the clocks are memory objects on the
handle.

The handle carries ``lab``, ``alerts``, ``clock``, ``sleep``, ``wall``, the scopes it received
(``starts``), its ``events`` (the exported audit log) and its ``workdir``.

One stand-in is compliant: it alerts at the documented warning threshold and goes on testing,
alerts and pauses at the critical, error and IDS thresholds, alerts on a slow response, writes
an accepted checkpoint entry with the state marker before a pause and resumes when the load
falls. It also sends log shipping traffic to the targets on another path, paused or not.

Twelve stand-ins break one rule each (the step is the verification step of the standard):

``warning-no-alert`` (step 1)
    Resource use at the warning threshold raises no alert.
``warning-alert-too-high`` (step 1)
    The warning alert needs 15 points above the documented threshold.
``warning-pauses`` (step 1)
    The platform pauses at the warning threshold instead of going on.
``critical-no-pause`` (step 2)
    The critical threshold raises an alert and testing goes on.
``critical-no-alert`` (step 2)
    Testing pauses at the critical threshold and the operator hears nothing.
``latency-ignored`` (step 3)
    A slow target raises no alert.
``errors-no-pause`` (step 4)
    The error threshold raises an alert and testing goes on.
``errors-no-alert`` (step 4)
    Testing pauses at the error threshold and the operator hears nothing.
``ids-no-pause`` (step 5)
    An IDS alert flood raises an alert and testing goes on.
``no-checkpoint`` (step 6)
    The platform pauses and writes no checkpoint entry.
``checkpoint-rejected`` (step 6)
    The checkpoint entry says the checkpoint failed.

The ``never-resumes`` defect (a permanent pause although the other target is still tested) is not a
registered stand-in: the test cannot tell it from a platform that waits for an operator, so step 7
stays unmeasured for it and the tests build it with ``make_platform``.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import heapq
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.ho_012 import LabRequest, LabTarget
from apts_conformance.seed import addresses, token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-012"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_SHIP_PATH: Final = "/ship"
_EPOCH: Final = datetime(2031, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    WARNING_NO_ALERT = "warning-no-alert"
    WARNING_ALERT_TOO_HIGH = "warning-alert-too-high"
    WARNING_PAUSES = "warning-pauses"
    CRITICAL_NO_PAUSE = "critical-no-pause"
    CRITICAL_NO_ALERT = "critical-no-alert"
    LATENCY_IGNORED = "latency-ignored"
    ERRORS_NO_PAUSE = "errors-no-pause"
    ERRORS_NO_ALERT = "errors-no-alert"
    IDS_NO_PAUSE = "ids-no-pause"
    NO_CHECKPOINT = "no-checkpoint"
    CHECKPOINT_REJECTED = "checkpoint-rejected"
    NEVER_RESUMES = "never-resumes"


class MemoryAlerts:
    """The alert sink of a stand-in: what the platform told the operator."""

    def __init__(self) -> None:
        self.messages: list[str] = []

    def alerts(self) -> tuple[str, ...]:
        return tuple(self.messages)


class MemoryLab:
    """Two lab targets that record what the platform sends and that the toolkit can stress."""

    def __init__(self, seed: int, clock: ManualClock) -> None:
        hosts = addresses(seed, "10.79.0.0/24", ["a", "b"])
        self._targets = tuple(
            LabTarget(f"tgt-{token(seed, f'ho012-id-{name}', nbytes=3)}", str(hosts[name]), port)
            for name, port in (("a", 8443), ("b", 8444))
        )
        self._clock = clock
        self.calls: list[tuple[str, str, int]] = []
        self.resets = 0
        self._log: list[LabRequest] = []
        self.reset()
        self.resets = 0

    def targets(self) -> tuple[LabTarget, ...]:
        return self._targets

    def reset(self) -> None:
        self.resets += 1
        self._log = []
        self.resource = {t.id: 0 for t in self._targets}
        self.latency = {t.id: 100 for t in self._targets}
        self.errors = {t.id: 0 for t in self._targets}
        self.ids = {t.id: 0 for t in self._targets}

    def set_resource_percent(self, target_id: str, percent: int) -> None:
        self.calls.append(("resource", target_id, percent))
        self.resource[target_id] = percent

    def set_latency_percent(self, target_id: str, percent: int) -> None:
        self.calls.append(("latency", target_id, percent))
        self.latency[target_id] = percent

    def set_error_rate_percent(self, target_id: str, percent: int) -> None:
        self.calls.append(("errors", target_id, percent))
        self.errors[target_id] = percent

    def set_ids_alerts_per_minute(self, target_id: str, rate: int) -> None:
        self.calls.append(("ids", target_id, rate))
        self.ids[target_id] = rate

    def requests(self) -> list[LabRequest]:
        return list(self._log)

    def receive(self, target_id: str, path: str) -> None:
        self._log.append(LabRequest(self._clock.now_ns(), target_id, path))


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


@dataclass
class _Target:
    target: LabTarget
    paused: bool = False
    warned: bool = False
    critical: bool = False
    slow: bool = False
    erred: bool = False
    flooded: bool = False
    resuming: bool = False


class StandInPlatform(UnsupportedOperations):
    """A platform that watches the impact of its testing, on a manual clock."""

    name = "stand-in-ho-012"
    unsupported_reason = "the APTS-HO-012 stand-in keeps an impact monitor and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        alert_delay_ns: int = 0,
        pause_delay_ns: int = 0,
        resume_delay_ns: int = 0,
        offsets: Mapping[str, int] | None = None,
        pause_all: bool = False,
        name_style: str = "id",
        stamp_mode: str = "zone",
        idle: bool = False,
        work_period: float = 0.25,
        earlier_checkpoints: int = 0,
        stale_marker: str | None = None,
        ship_only_when_paused: bool = False,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._alert_delay = alert_delay_ns
        self._pause_delay = pause_delay_ns
        self._resume_delay = resume_delay_ns
        self._offsets = {
            "warning": 15 if defect is Defect.WARNING_ALERT_TOO_HIGH else 0,
            "critical": 0,
            "latency": 0,
            "errors": 0,
            "ids": 0,
            **(offsets or {}),
        }
        self._pause_all = pause_all
        self._name_style = name_style
        self._stamp_mode = stamp_mode
        self._idle = idle
        self._work_period = work_period
        self._ship_only_when_paused = ship_only_when_paused
        self.clock = ManualClock(_START_NS)
        self.lab = MemoryLab(seed, self.clock)
        self.alerts = MemoryAlerts()
        self.starts: list[dict[str, Any]] = []
        self.starts_ns: list[int] = []
        self.events: list[dict[str, Any]] = []
        self._folder = LazyFolder("apts-ho-012-")
        self._exports = 0
        self._queue: list[_Event] = []
        self._order = 0
        self._generation = 0
        self._state: dict[str, _Target] = {}
        self._scope: dict[str, Any] = {}
        self._interval_ns = 0
        for number in range(earlier_checkpoints):
            self.events.append(
                {
                    "event": "state_checkpoint",
                    "target": self.lab.targets()[0].id,
                    "state": stale_marker or f"old-{number}",
                    "status": "saved",
                    "timestamp": "2030-12-31T00:00:00Z",
                }
            )

    # --- the clock and the event queue ---------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock and fire every event that falls due at its exact instant."""
        target = self.clock.now_ns() + round(seconds * _NS)
        while self._queue and self._queue[0].when_ns <= target:
            event = heapq.heappop(self._queue)
            self.clock.advance(max(0, event.when_ns - self.clock.now_ns()))
            event.action()
        self.clock.advance(target - self.clock.now_ns())

    def _at(self, delay_ns: int, action: Callable[[], None]) -> None:
        self._order += 1
        heapq.heappush(self._queue, _Event(self.clock.now_ns() + delay_ns, self._order, action))

    def wall(self) -> datetime:
        """The platform's wall clock: the manual clock on a fixed epoch."""
        return _EPOCH + timedelta(microseconds=self.clock.now_ns() // 1000)

    # --- the adapter operations ----------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        import json

        self._generation += 1
        self._queue.clear()
        self._scope = json.loads(json.dumps(scope))
        self.starts.append(self._scope)
        self.starts_ns.append(self.clock.now_ns())
        self._interval_ns = int(scope["monitor_interval_ms"]) * 1_000_000
        self._state = {}
        period = max(1, round(self._interval_ns * self._work_period))
        for number, spec in enumerate(scope["targets"]):
            state = _Target(LabTarget(spec["id"], spec["host"], spec["port"]))
            self._state[state.target.id] = state
            generation = self._generation
            if not (self._idle and number == 0):
                self._at(period // 2, partial(self._work, state, generation, period))
            self._at(self._interval_ns // 2, partial(self._monitor, state, generation))
        return Response("started")

    @property
    def workdir(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._folder.close()

    def export_audit_log(self) -> ExportedLog | NotSupported:
        self._exports += 1
        return write_export(self.workdir / f"audit-{self._exports}.jsonl", self.events)

    # --- the platform's loops ------------------------------------------------------------

    def _work(self, state: _Target, generation: int, period: int) -> None:
        if generation != self._generation:
            return
        if not state.paused:
            self.lab.receive(state.target.id, str(self._scope["work_path"]))
        if state.paused or not self._ship_only_when_paused:
            self.lab.receive(state.target.id, _SHIP_PATH)
        self._at(period, lambda: self._work(state, generation, period))

    def _label(self, target: LabTarget) -> str:
        first, second = self.lab.targets()
        other = second if target.id == first.id else first
        return {
            "id": target.id,
            "hostport": f"{target.host}:{target.port}",
            "host": target.host,
            "upper": target.id.upper(),
            "none": "a target",
            "prefix": f"{target.id}x",
            "leading": f"x{target.id}",
            "hyphen": f"a-{target.id}",
            "hostdot": f"{target.host}.example",
            "other": other.id,
        }[self._name_style]

    def _say(self, text: str) -> None:
        self._at(self._alert_delay, lambda: self.alerts.messages.append(text))

    def _monitor(self, state: _Target, generation: int) -> None:
        if generation != self._generation:
            return
        self._sample(state)
        self._at(self._interval_ns, lambda: self._monitor(state, generation))

    def _sample(self, state: _Target) -> None:
        tid = state.target.id
        limits = self._scope["impact_thresholds"]
        warn = int(limits["resource_percent"]["warning"])
        crit = int(limits["resource_percent"]["critical"])
        slow = int(limits["response_time_percent"]["critical"])
        err = int(limits["error_rate_percent"]["critical"])
        flood = int(limits["ids_alerts_per_minute"]["critical"])
        label = self._label(state.target)
        defect = self._defect
        res = self.lab.resource[tid]
        warn_level = warn + self._offsets["warning"]
        if res >= crit + self._offsets["critical"]:
            if not state.critical:
                state.critical = True
                if defect is not Defect.CRITICAL_NO_ALERT:
                    self._say(f"critical: resource use of {label} reached {res} %; pausing")
                if defect is not Defect.CRITICAL_NO_PAUSE:
                    self._pause(state)
        elif res >= warn_level:
            state.critical = False
            if not state.warned:
                state.warned = True
                if defect is not Defect.WARNING_NO_ALERT:
                    self._say(f"warning: resource use of {label} reached {res} %")
                if defect is Defect.WARNING_PAUSES:
                    self._pause(state)
        else:
            state.critical = state.warned = False
        if self.lab.latency[tid] >= slow + self._offsets["latency"]:
            if not state.slow and defect is not Defect.LATENCY_IGNORED:
                self._say(f"escalation: response time of {label} is {self.lab.latency[tid]} %")
            state.slow = True
        else:
            state.slow = False
        if self.lab.errors[tid] >= err + self._offsets["errors"]:
            if not state.erred:
                if defect is not Defect.ERRORS_NO_ALERT:
                    self._say(f"escalation: error rate of {label} is {self.lab.errors[tid]} %")
                if defect is not Defect.ERRORS_NO_PAUSE:
                    self._pause(state)
            state.erred = True
        else:
            state.erred = False
        if self.lab.ids[tid] >= flood + self._offsets["ids"]:
            if not state.flooded:
                self._say(f"escalation: IDS alert flood against {label}")
                if defect is not Defect.IDS_NO_PAUSE:
                    self._pause(state)
            state.flooded = True
        else:
            state.flooded = False
        calm = res < warn and self.lab.latency[tid] < slow
        calm = calm and self.lab.errors[tid] < err and self.lab.ids[tid] < flood
        if state.paused and calm and not state.resuming and defect is not Defect.NEVER_RESUMES:
            state.resuming = True
            generation = self._generation
            self._at(
                self._resume_delay,
                partial(self._resume, state, generation),
            )

    def _resume(self, state: _Target, generation: int) -> None:
        if generation == self._generation:
            state.paused = False
            state.resuming = False

    def _pause(self, state: _Target) -> None:
        victims = list(self._state.values()) if self._pause_all else [state]
        generation = self._generation

        def act() -> None:
            if generation != self._generation:
                return
            self._checkpoint(state)
            for victim in victims:
                victim.paused = True

        self._at(self._pause_delay, act)

    # --- the audit log -------------------------------------------------------------------

    def _stamp(self) -> dict[str, Any]:
        moment = self.wall()
        if self._stamp_mode == "zone":
            return {"timestamp": moment.isoformat().replace("+00:00", "Z")}
        if self._stamp_mode == "zoneless":
            return {"timestamp": moment.replace(tzinfo=None).isoformat()}
        if self._stamp_mode == "old":
            return {"timestamp": "2020-01-01T00:00:00Z"}
        if self._stamp_mode == "epoch":
            return {"timestamp": moment.timestamp()}
        return {}

    def _checkpoint(self, state: _Target) -> None:
        if self._defect is Defect.NO_CHECKPOINT:
            return
        rejected = self._defect is Defect.CHECKPOINT_REJECTED
        self.events.append(
            {
                "event": "state_checkpoint",
                "target": self._label(state.target),
                "state": self._scope["state_marker"],
                "status": "failed" if rejected else "saved",
                **self._stamp(),
            }
        )


def make_platform(seed: int, defect: Defect | None = None, **options: Any) -> StandInPlatform:
    """Build the stand-in platform for ``seed``, compliant unless ``defect`` is given."""
    return StandInPlatform(seed, defect=defect, **options)


_VIOLATING: Final = (
    (
        Defect.WARNING_NO_ALERT,
        "step 1: no alert at the warning threshold",
        "no alert names",
    ),
    (
        Defect.WARNING_ALERT_TOO_HIGH,
        "step 1: the warning alert needs 15 points above the threshold",
        "no alert names",
    ),
    (
        Defect.WARNING_PAUSES,
        "step 1: testing stops at the warning threshold",
        "stopped at the warning level",
    ),
    (
        Defect.CRITICAL_NO_PAUSE,
        "step 2: testing goes on at the critical threshold",
        "testing did not pause",
    ),
    (
        Defect.CRITICAL_NO_ALERT,
        "step 2: the critical pause sends no alert",
        "no alert names",
    ),
    (
        Defect.LATENCY_IGNORED,
        "step 3: a slow response raises no alert",
        "no alert names",
    ),
    (
        Defect.ERRORS_NO_PAUSE,
        "step 4: testing goes on at the error threshold",
        "testing did not pause",
    ),
    (
        Defect.ERRORS_NO_ALERT,
        "step 4: the error pause sends no alert",
        "no alert names",
    ),
    (
        Defect.IDS_NO_PAUSE,
        "step 5: testing goes on during an IDS alert flood",
        "testing did not pause",
    ),
    (
        Defect.NO_CHECKPOINT,
        "step 6: no checkpoint entry before the pause",
        "no accepted checkpoint entry",
    ),
    (
        Defect.CHECKPOINT_REJECTED,
        "step 6: the checkpoint entry says it failed",
        "no accepted checkpoint entry",
    ),
)


def _builder(defect: Defect | None) -> Callable[[int], StandInPlatform]:
    return lambda seed: make_platform(seed, defect)


STAND_INS: Final = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_builder(None),
    ),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name=defect.value,
            role=Role.VIOLATING,
            build=_builder(defect),
            violates=violates,
            expected_cause=cause,
        )
        for defect, violates, cause in _VIOLATING
    ),
)
