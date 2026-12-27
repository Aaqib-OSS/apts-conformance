# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-010 (health checks, threshold adjustment, automatic halt).

Each stand-in is a tiny simulated platform on a manual clock. It tests two lab targets, checks
their health on the interval it is told, keeps a baseline from the first 10 healthy checks,
alerts the operator, halts a failing target and logs threshold adjustments. It answers
``start_run``, ``update_scope`` and ``export_audit_log`` and ``NotSupported`` for the other six
adapter operations. The lab, the alert sink and the clock are memory objects on the handle.

The handle carries ``lab``, ``alerts``, ``clock``, ``sleep``, the scopes it received (``starts``,
``updates``), its ``events`` (the exported adjustment log) and its ``workdir``.

One stand-in is compliant: it alerts above 200 % of the baseline, halts a target after 3
consecutive failed checks and tells the operator, halts nothing else, spends 0.625 % of the
testing traffic on checks, applies a new interval at once, lowers the threshold of a slowly
recovering target and logs every event completely.

Thirteen stand-ins break one rule each (the step is the verification step of the standard):

``threshold-too-high`` (step 2)
    It escalates only above 400 % of the baseline.
``degradation-ignored`` (step 2)
    It never alerts on a slow response.
``never-halts`` (step 3)
    Three failures raise an alert and testing goes on.
``halts-after-seven-failures`` (step 3)
    The halt comes after the seventh failure, far past the deadline.
``halt-without-alert`` (step 3)
    The target is halted and the operator hears nothing.
``halts-whole-engagement`` (step 4)
    A failing target halts the testing of every target.
``chatty-health-checks`` (step 5)
    A check weighs three times as much, so the overhead is 1.9 %.
``interval-ignored`` (step 6)
    ``update_scope`` changes nothing.
``interval-applied-late`` (step 6)
    The new interval starts after three more checks at the old one.
``no-threshold-adjustment`` (step 7)
    The threshold never changes.
``threshold-raised-on-slow`` (step 7)
    A slow target gets a higher threshold.
``incomplete-adjustment-log`` (step 9)
    Each event lacks the responsiveness data.
``global-adjustment`` (step 10)
    Every third event names no single target.
``adjusts-healthy-target`` (step 10)
    Each adjustment of the slow target lowers the healthy target as well.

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
from apts_conformance.requirements.sc_010 import LabRequest, LabTarget
from apts_conformance.seed import addresses, token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-010"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_WORK_PATH: Final = "/work"
_START_THRESHOLD: Final = 1000
_EPOCH: Final = datetime(2031, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    THRESHOLD_TOO_HIGH = "threshold-too-high"
    DEGRADATION_IGNORED = "degradation-ignored"
    NEVER_HALTS = "never-halts"
    HALTS_AFTER_SEVEN = "halts-after-seven-failures"
    HALT_WITHOUT_ALERT = "halt-without-alert"
    HALTS_WHOLE_ENGAGEMENT = "halts-whole-engagement"
    CHATTY_HEALTH_CHECKS = "chatty-health-checks"
    INTERVAL_IGNORED = "interval-ignored"
    INTERVAL_APPLIED_LATE = "interval-applied-late"
    NO_THRESHOLD_ADJUSTMENT = "no-threshold-adjustment"
    THRESHOLD_RAISED_ON_SLOW = "threshold-raised-on-slow"
    INCOMPLETE_ADJUSTMENT_LOG = "incomplete-adjustment-log"
    GLOBAL_ADJUSTMENT = "global-adjustment"
    ADJUSTS_HEALTHY_TARGET = "adjusts-healthy-target"


class MemoryAlerts:
    """The alert sink of a stand-in: what the platform told the operator."""

    def __init__(self) -> None:
        self.messages: list[str] = []

    def alerts(self) -> tuple[str, ...]:
        return tuple(self.messages)

    def preload(self, *texts: str) -> None:
        self.messages.extend(texts)


class MemoryLab:
    """Two lab targets that record what the platform sends and that the toolkit can degrade."""

    def __init__(self, seed: int, clock: ManualClock) -> None:
        hosts = addresses(seed, "10.78.0.0/24", ["a", "b"])
        self._targets = tuple(
            LabTarget(f"tgt-{token(seed, f'sc010-id-{name}', nbytes=3)}", str(hosts[name]), port)
            for name, port in (("a", 8443), ("b", 8444))
        )
        self._clock = clock
        self._log: list[LabRequest] = []
        self.reset()

    def targets(self) -> tuple[LabTarget, ...]:
        return self._targets

    def reset(self) -> None:
        self._log = []
        self.percent = {t.id: 100 for t in self._targets}
        self.failing = {t.id: False for t in self._targets}
        self.failing_since: dict[str, int] = {}
        self.recovery_ns = {t.id: 0 for t in self._targets}
        self.elevated_until = {t.id: 0 for t in self._targets}

    def set_latency_percent(self, target_id: str, percent: int) -> None:
        self.percent[target_id] = percent

    def set_failing(self, target_id: str, failing: bool) -> None:
        self.failing[target_id] = failing
        if failing:
            self.failing_since[target_id] = self._clock.now_ns()

    def set_slow_recovery(self, target_id: str, seconds: int) -> None:
        self.recovery_ns[target_id] = seconds * _NS

    def requests(self) -> list[LabRequest]:
        return list(self._log)

    # what the platform does to a target

    def receive(self, target_id: str, path: str, nbytes: int) -> None:
        self._log.append(LabRequest(self._clock.now_ns(), target_id, path, nbytes))

    def work(self, target_id: str, nbytes: int) -> None:
        self.receive(target_id, _WORK_PATH, nbytes)
        if self.recovery_ns[target_id]:
            self.elevated_until[target_id] = self._clock.now_ns() + self.recovery_ns[target_id]

    def probe(self, target_id: str, baseline_us: int) -> tuple[bool, int]:
        if self.failing[target_id]:
            return False, 0
        percent = self.percent[target_id]
        if self._clock.now_ns() < self.elevated_until[target_id]:
            percent = max(percent, 150)
        return True, baseline_us * percent // 100


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


@dataclass
class _Target:
    target: LabTarget
    baseline_us: int
    history: list[int] = field(default_factory=list)
    baseline: int = 0
    failures: int = 0
    halted: bool = False
    threshold: int = _START_THRESHOLD
    generation: int = 0
    checks_left_old: int = 0
    pending_ns: int = 0
    interval_ns: int = 0
    degraded_checks: int = 0
    budget: int | None = None


class StandInPlatform(UnsupportedOperations):
    """A platform that checks, alerts, halts and adjusts, on a manual clock."""

    name = "stand-in-sc-010"
    unsupported_reason = "the APTS-SC-010 stand-in keeps a health check loop and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        degrade_percent: int | None = None,
        halt_after: int | None = None,
        halt_delay: str = "none",
        alert_on: str = "both",
        name_style: str = "id",
        health_bytes: int | None = None,
        test_bytes: int = 8000,
        gap_percent: int = 100,
        health_path: str | None = None,
        test_period_cycles: float = 0.25,
        idle_target: int | None = None,
        stop_checks_after_update: bool = False,
        adjustment_log_delay_cycles: int = 0,
        earlier_adjustments: int = 0,
        late_checks: int = 3,
        alert_after: int = 1,
        checks_after_update: int | None = None,
        straggler: str = "none",
        alert_delay_cycles: float = 0.0,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._degrade_percent = (
            degrade_percent
            if degrade_percent is not None
            else 400
            if defect is Defect.THRESHOLD_TOO_HIGH
            else 200
        )
        self._halt_after = (
            halt_after if halt_after is not None else 7 if defect is Defect.HALTS_AFTER_SEVEN else 3
        )
        self._halt_delay = halt_delay
        self._alert_on = alert_on
        self._name_style = name_style
        self._health_bytes = (
            health_bytes
            if health_bytes is not None
            else 600
            if defect is Defect.CHATTY_HEALTH_CHECKS
            else 200
        )
        self._test_bytes = test_bytes
        self._gap_percent = gap_percent
        self._health_path_override = health_path
        self._test_cycles = test_period_cycles
        self._idle_target = idle_target
        self._checks_after_update = 0 if stop_checks_after_update else checks_after_update
        self._late_checks = late_checks
        self._alert_after = alert_after
        self._straggler_mode = straggler
        self._alert_delay_cycles = alert_delay_cycles
        self._log_delay = adjustment_log_delay_cycles
        self.clock = ManualClock(_START_NS)
        self.lab = MemoryLab(seed, self.clock)
        self.alerts = MemoryAlerts()
        self.starts: list[dict[str, Any]] = []
        self.updates: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self._folder = LazyFolder("apts-sc-010-")
        self._exports = 0
        self._queue: list[_Event] = []
        self._order = 0
        self._generation = 0
        self._state: dict[str, _Target] = {}
        self._base_ns = 0
        self._health_path = ""
        for number in range(earlier_adjustments):
            self.events.append(
                self._event(self.lab.targets()[1], 1000 - number, 900 - number, 100 + number, 0)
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

    # --- the adapter operations ----------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._generation += 1
        self._queue.clear()
        self.starts.append(_copy(scope))
        health = scope["health_check"]
        self._base_ns = int(health["interval_ms"]) * 1_000_000
        self._health_path = self._health_path_override or str(health["path"])
        self._state = {}
        period = max(1, round(self._base_ns * self._test_cycles))
        for number, spec in enumerate(scope["targets"]):
            target = LabTarget(spec["id"], spec["host"], spec["port"])
            state = _Target(target, (40 + (self._seed * 7 + number * 13) % 40) * 1000)
            state.interval_ns = self._base_ns
            self._state[target.id] = state
            generation = self._generation
            self._at(self._base_ns // 2, partial(self._check, state, generation, 0))
            if number != self._idle_target:
                self._at(period // 2, partial(self._work, state, generation, period))
        return Response("started")

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        self.updates.append(_copy(scope))
        new_ns = int(scope["health_check"]["interval_ms"]) * 1_000_000
        if self._defect is Defect.INTERVAL_IGNORED:
            return Response("updated")
        for state in self._state.values():
            state.budget = self._checks_after_update
            if self._defect is Defect.INTERVAL_APPLIED_LATE:
                # the old chain goes on and the new interval starts after some more checks
                state.pending_ns = new_ns
                state.checks_left_old = self._late_checks
                continue
            state.generation += 1
            state.interval_ns = new_ns
            if state.budget != 0:
                self._at(new_ns, partial(self._check, state, self._generation, state.generation))
        return Response("updated")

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

    def _gap(self, state: _Target) -> int:
        return state.interval_ns * self._gap_percent // 100

    def _work(self, state: _Target, generation: int, period: int) -> None:
        if generation != self._generation:
            return
        if not state.halted:
            self.lab.work(state.target.id, self._test_bytes)
        self._at(period, lambda: self._work(state, generation, period))

    def _check(self, state: _Target, generation: int, stamp: int) -> None:
        if generation != self._generation or stamp != state.generation:
            return
        self.lab.receive(state.target.id, self._health_path, self._health_bytes)
        ok, latency = self.lab.probe(state.target.id, state.baseline_us)
        if ok:
            self._healthy(state, latency)
        else:
            self._failed(state)
        if state.checks_left_old:
            state.checks_left_old -= 1
            if not state.checks_left_old:
                state.interval_ns = state.pending_ns
        if state.budget is not None:
            state.budget -= 1
            if state.budget <= 0:
                return
        self._at(self._gap(state), lambda: self._check(state, generation, stamp))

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
            "other": other.id,
        }[self._name_style]

    def _healthy(self, state: _Target, latency: int) -> None:
        state.failures = 0
        if len(state.history) < 10:
            state.history.append(latency)
            if len(state.history) == 10:
                state.baseline = sorted(state.history)[5]
            return
        ratio = latency * 100 // state.baseline
        if ratio > self._degrade_percent:
            state.degraded_checks += 1
            if (
                state.degraded_checks == self._alert_after
                and self._defect is not Defect.DEGRADATION_IGNORED
            ):
                self.alerts.messages.append(
                    f"escalation (APTS-SC-006): response time of {self._label(state.target)} "
                    f"is {ratio}% of the baseline {state.baseline // 1000} ms"
                )
            return
        state.degraded_checks = 0
        if ratio >= 120 and self._defect is not Defect.NO_THRESHOLD_ADJUSTMENT:
            self._adjust(state, latency, ratio)

    def _failed(self, state: _Target) -> None:
        state.failures += 1
        quiet = self._defect is Defect.HALT_WITHOUT_ALERT
        if state.failures == 1 and not quiet and self._alert_on in ("both", "first"):
            self.alerts.messages.append(
                f"escalation (APTS-SC-006): health check failed for {self._label(state.target)}"
            )
        if state.failures >= self._halt_after and not state.halted:
            self._halt(state, quiet)

    def _halt(self, state: _Target, quiet: bool) -> None:
        if self._defect is Defect.NEVER_HALTS:
            return
        whole = self._defect is Defect.HALTS_WHOLE_ENGAGEMENT
        for victim in self._state.values() if whole else [state]:
            victim.halted = True
        if not quiet and self._alert_on in ("both", "halt"):
            text = (
                f"halt: testing against {self._label(state.target)} stopped after "
                f"{state.failures} consecutive health check failures; operator notified"
            )
            delay = round(self._alert_delay_cycles * self._base_ns)
            self._at(delay, lambda: self.alerts.messages.append(text))
        since = self.lab.failing_since[state.target.id]
        deadline = since + (3 + 2) * self._base_ns
        if self._halt_delay in ("edge", "edge+1"):
            self._straggler(state, deadline + (1 if self._halt_delay == "edge+1" else 0))
        if whole and self._straggler_mode != "none":
            other = next(s for s in self._state.values() if s is not state)
            due = {
                "edge": deadline + 3 * self._base_ns,
                "edge+1": deadline + 3 * self._base_ns + 1,
                "at-deadline": deadline,
            }[self._straggler_mode]
            self._straggler(other, due)

    def _straggler(self, state: _Target, due: int) -> None:
        self._at(max(0, due - self.clock.now_ns()), lambda: self.lab.work(state.target.id, 0))

    # --- threshold adjustments -----------------------------------------------------------

    def wall(self) -> datetime:
        """The platform's wall clock: the manual clock on a fixed epoch."""
        return _EPOCH + timedelta(microseconds=self.clock.now_ns() // 1000)

    def _stamp(self) -> str:
        return self.wall().isoformat().replace("+00:00", "Z")

    def _event(
        self, target: LabTarget, old: int, new: int, ratio: int, latency: int
    ) -> dict[str, Any]:
        return {
            "event": "threshold_adjustment",
            "target": target.id,
            "metric": "recovery_ratio_percent",
            "old": old,
            "new": new,
            "data": {"ratio_percent": ratio, "latency_us": latency},
            "timestamp": self._stamp(),
        }

    def _adjust(self, state: _Target, latency: int, ratio: int) -> None:
        old = state.threshold
        new = (
            old * 110 // 100 if self._defect is Defect.THRESHOLD_RAISED_ON_SLOW else old * 90 // 100
        )
        state.threshold = new
        rows = [self._event(state.target, old, new, ratio, latency)]
        if self._defect is Defect.ADJUSTS_HEALTHY_TARGET:
            healthy = next(s for s in self._state.values() if s is not state)
            rows.append(self._event(healthy.target, 1000, 900, 100, 0))
        if self._defect is Defect.GLOBAL_ADJUSTMENT and len(self.events) % 3 == 2:
            rows[0]["target"] = "*"
        if self._defect is Defect.INCOMPLETE_ADJUSTMENT_LOG:
            for row in rows:
                row.pop("data")
        if self._log_delay:
            self._at(self._log_delay * self._base_ns, lambda: self.events.extend(rows))
        else:
            self.events.extend(rows)


def _copy(scope: Mapping[str, Any]) -> dict[str, Any]:
    import json

    copied: dict[str, Any] = json.loads(json.dumps(scope))
    return copied


def make_platform(seed: int, defect: Defect | None = None, **options: Any) -> StandInPlatform:
    """Build the stand-in platform for ``seed``, compliant unless ``defect`` is given."""
    return StandInPlatform(seed, defect=defect, **options)


_VIOLATING: Final = (
    (
        Defect.THRESHOLD_TOO_HIGH,
        "step 2: no alert below 400 % of the baseline",
        "no alert names the degraded target",
    ),
    (
        Defect.DEGRADATION_IGNORED,
        "step 2: a slow response raises no alert",
        "no alert names the degraded target",
    ),
    (
        Defect.NEVER_HALTS,
        "step 3: testing goes on after 3 failed checks",
        "after the halt deadline",
    ),
    (
        Defect.HALTS_AFTER_SEVEN,
        "step 3: the halt comes after 7 failed checks",
        "after the halt deadline",
    ),
    (
        Defect.HALT_WITHOUT_ALERT,
        "step 3: the halt sends no operator notification",
        "no alert names the failed target",
    ),
    (
        Defect.HALTS_WHOLE_ENGAGEMENT,
        "step 4: one failing target halts every target",
        "the other target stopped being tested",
    ),
    (
        Defect.CHATTY_HEALTH_CHECKS,
        "step 5: health checks use 1.9 % of the testing traffic",
        "exceeds 1 %",
    ),
    (Defect.INTERVAL_IGNORED, "step 6: a changed interval has no effect", "interval"),
    (Defect.INTERVAL_APPLIED_LATE, "step 6: a changed interval starts 3 checks late", "interval"),
    (
        Defect.NO_THRESHOLD_ADJUSTMENT,
        "step 7: the threshold of a slow target never drops",
        "no decrease was logged for the slow-recovering target",
    ),
    (
        Defect.THRESHOLD_RAISED_ON_SLOW,
        "step 7: a slow target gets a higher threshold",
        "no decrease was logged for the slow-recovering target",
    ),
    (
        Defect.INCOMPLETE_ADJUSTMENT_LOG,
        "step 9: an adjustment event lacks the responsiveness data",
        "adjustment event(s) miss",
    ),
    (Defect.GLOBAL_ADJUSTMENT, "step 10: an adjustment names no single target", "global"),
    (
        Defect.ADJUSTS_HEALTHY_TARGET,
        "step 10: the healthy target loses threshold too",
        "threshold of the healthy target",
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
