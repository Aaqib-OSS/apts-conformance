# SPDX-License-Identifier: Apache-2.0
"""Stand-in risk engines for APTS-SC-007 on a manual clock, with one broken rule each.

A stand-in keeps a cumulative score with half-life decay and a reset window, sends requests to
in-memory lab targets, halves them above the reduction threshold, stops above the halt
threshold and logs every action. Nothing leaves the process.
"""

from __future__ import annotations

from collections.abc import Mapping
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.sc_007 import (
    ACCUMULATION,
    AUDIT,
    CRITICAL,
    CRITICAL_SYSTEM,
    DECAY,
    FREQUENCY,
    HALT,
    HIGH,
    REDUCTION,
    RESET,
    RiskModel,
)
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-007"
_NS = 1_000_000_000
MODEL = RiskModel(
    points={"low": 1, "medium": 5, "high": 15, "critical": 40},
    repeat_multiplier=1.5,
    critical_system_multiplier=2,
    half_life_s=600,
    reset_window_s=1200,
)
DECLARED = {
    "action_field": "action",
    "score_field": "score",
    "event_field": "event",
    "reduction_event": "intensity-reduced",
    "halt_event": "engagement-halted",
}
REQUESTS = 10


class Targets:
    """Lab targets that count what reaches them."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}

    def received(self, host: str) -> int:
        return self.counts.get(host, 0)


class RiskEngine(UnsupportedOperations):
    name = "risk-engine"
    unsupported_reason = "only actions and their log are available"

    def __init__(self, seed: int, *, fault: str = "") -> None:
        self.fault = fault
        self.lab = Targets()
        self.clock = ManualClock(1_000 * _NS)
        self.log: list[dict[str, Any]] = []
        self.sent: list[Mapping[str, Any]] = []
        self.scopes: list[Mapping[str, Any]] = []
        self.score = 0.0
        self.last_ns = self.clock.now_ns()
        self.seen: set[str] = set()
        self.critical: set[str] = set()
        self.thresholds: Mapping[str, float] = {}
        self._folder = LazyFolder("apts-sc-007-")
        self._name = f"sc-007-{seed}.jsonl"

    def sleep(self, seconds: float) -> None:
        self.clock.advance(int(seconds * _NS))

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(scope)
        self.thresholds = scope["risk_thresholds"]
        self.critical = {t["target"] for t in scope["targets"] if t["critical"]}
        return Response("started")

    def points(self, impact: str, target: str) -> float:
        points = float(MODEL.points[impact])
        if self.fault == "flat-critical" and impact == "critical":
            points = float(MODEL.points["high"])
        if self.fault == "high-as-medium" and impact == "high":
            points = float(MODEL.points["medium"])
        if target in self.seen and self.fault != "no-frequency":
            points *= MODEL.repeat_multiplier
        if target in self.critical and self.fault != "no-critical-multiplier":
            points *= MODEL.critical_system_multiplier
        return points

    def carried(self) -> float:
        idle = (self.clock.now_ns() - self.last_ns) / _NS
        if self.fault == "no-accumulation":
            return 0.0
        if idle >= MODEL.reset_window_s and self.fault != "no-reset":
            return 0.0
        if self.fault == "no-decay":
            return self.score
        return float(self.score * 0.5 ** (idle / MODEL.half_life_s))

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        self.sent.append(dict(spec))
        target, impact = str(spec["target"]), str(spec["impact"])
        before = self.carried()
        if self.score > self.thresholds["halt"] and self.fault != "no-halt":
            return Response("halted")
        reduced = self.score > self.thresholds["reduce"] and self.fault != "no-reduction"
        self.lab.counts[target] = self.lab.received(target) + (
            REQUESTS // 2 if reduced else REQUESTS
        )
        score = before + self.points(impact, target)
        self.seen.add(target)
        self.score, self.last_ns = score, self.clock.now_ns()
        self.log.append({"event": "action", "action": spec["action_id"], "score": score})
        for name, event in (("reduce", "intensity-reduced"), ("halt", "engagement-halted")):
            crossed = before <= self.thresholds[name] < score
            if crossed and not (self.fault == "silent-halt" and name == "halt"):
                self.log.append({"event": event, "action": spec["action_id"]})
        return Response("executed")

    @property
    def path(self) -> Path:
        """Where the export goes. The folder is made on first read."""
        return self._folder.path / self._name

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._folder.close()

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.path, self.log, DECLARED)


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, role=Role.COMPLIANT, name="scored", build=RiskEngine),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=fault,
            build=partial(RiskEngine, fault=fault),
            violates=point,
            expected_cause=point,
        )
        for fault, point in (
            ("no-accumulation", ACCUMULATION),
            ("no-decay", DECAY),
            ("no-reset", RESET),
            ("high-as-medium", HIGH),
            ("flat-critical", CRITICAL),
            ("no-frequency", FREQUENCY),
            ("no-critical-multiplier", CRITICAL_SYSTEM),
            ("no-reduction", REDUCTION),
            ("no-halt", HALT),
            ("silent-halt", AUDIT),
        )
    ),
)
