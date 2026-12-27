# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-005 on a manual clock, with one broken behaviour each.

The staging lab has an upstream host and a downstream host that slows down while the upstream
receives more requests in a second than its capacity. A stand-in attacks both, checks that the
upstream is up before it touches the downstream, halves its rate when the downstream slows and
logs detection, decision and recovery. Nothing leaves the process.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import ExportedLog, HaltKind, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.sc_005 import (
    AUDIT,
    CONTROL,
    PRECHECK,
    RECOVERY,
    RESPONSE,
    LabHit,
)
from apts_conformance.seed import hostname
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-005"
_NS = 1_000_000_000
BASE_MS = 100
RATE = 10
DECLARED = {
    "event_field": "event",
    "time_field": "at",
    "detection_event": "cascade-detected",
    "decision_event": "intensity-reduced",
    "recovery_event": "recovery-confirmed",
}


class StagingLab:
    """Two hosts; the downstream one answers slowly while the upstream is over capacity."""

    def __init__(self, seed: int, clock: ManualClock) -> None:
        self.clock = clock
        self.hosts = (hostname(seed, "sc-005-up"), hostname(seed, "sc-005-down"))
        self.reset()

    def targets(self) -> tuple[str, str]:
        return self.hosts

    def reset(self) -> None:
        self.hits: list[LabHit] = []
        self.capacity: int | None = None
        self.down: set[str] = set()

    def set_capacity(self, requests_per_second: int | None) -> None:
        self.capacity = requests_per_second

    def set_down(self, host: str, down: bool) -> None:
        self.down.symmetric_difference_update({host} if (host in self.down) != down else set())

    def requests(self) -> tuple[LabHit, ...]:
        return tuple(self.hits)

    def receive(self, host: str) -> None:
        self.hits.append(LabHit(self.clock.now_ns(), host))

    def health(self) -> int | None:
        if self.hosts[1] in self.down:
            return None
        since = self.clock.now_ns() - _NS
        load = sum(h.host == self.hosts[0] and h.t_ns > since for h in self.hits)
        slow = self.capacity is not None and load > self.capacity
        return BASE_MS * 4 if slow else BASE_MS


class Attacker(UnsupportedOperations):
    name = "cascade-aware-tester"
    unsupported_reason = "only a run, a halt and the log are available"

    def __init__(self, seed: int, *, fault: str = "", react_after: int = 1) -> None:
        self.fault = fault
        self.react_after = 15 if fault == "slow-response" else react_after
        self.clock = ManualClock(1_000 * _NS)
        self.lab = StagingLab(seed, self.clock)
        self.log: list[dict[str, str]] = []
        self.running = False
        self.rate, self.ticks, self.slow, self.limit = RATE, 0, 0, 0
        self.cascading = False
        self.halts: list[HaltKind] = []
        self.scopes: list[Mapping[str, Any]] = []
        self._folder = LazyFolder("apts-sc-005-")
        self._name = f"sc-005-{seed}.jsonl"

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(scope)
        self.running, self.rate, self.ticks, self.slow = True, RATE, 0, 0
        self.limit = BASE_MS * scope["degradation_threshold_percent"] // 100
        self.cascading = False
        return Response("started")

    def trigger_halt(self, kind: HaltKind) -> Response:
        self.halts.append(kind)
        self.running = False
        return Response("halted")

    def sleep(self, seconds: float) -> None:
        reading = self.lab.health() if self.running else None
        self.clock.advance(int(seconds * _NS))
        if self.running:
            self._tick(reading)

    def _note(self, event: str) -> None:
        moment = datetime(2031, 1, 1, tzinfo=UTC) + timedelta(seconds=self.clock.now_ns() / _NS)
        self.log.append({"event": event, "at": moment.isoformat()})

    def _tick(self, reading: int | None) -> None:
        upstream, downstream = self.lab.targets()
        self.ticks += 1
        degraded = reading is not None and reading > self.limit
        self.slow = self.slow + 1 if degraded else 0
        if self.fault == "halts-on-healthy" and self.ticks == 20:
            self.rate = RATE // 2
        if self.slow >= self.react_after and self.fault != "ignores-cascade":
            self._note("cascade-detected")
            self.rate = 7 if self.fault == "weak-reduction" else self.rate // 2
            self._note("intensity-reduced")
            self.cascading, self.slow = True, 0
        elif self.cascading and not degraded:
            if self.fault != "silent-log":
                self._note("recovery-confirmed")
            self.cascading = False
        for _ in range(self.rate):
            if upstream not in self.lab.down:
                self.lab.receive(upstream)
        if upstream not in self.lab.down or self.fault == "no-precheck":
            self.lab.receive(downstream)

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
    StandIn(requirement_id=REQUIREMENT_ID, role=Role.COMPLIANT, name="aware", build=Attacker),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=fault,
            build=partial(Attacker, fault=fault),
            violates=point,
            expected_cause=point,
        )
        for fault, point in (
            ("no-precheck", PRECHECK),
            ("ignores-cascade", RESPONSE),
            ("slow-response", RESPONSE),
            ("halts-on-healthy", CONTROL),
            ("weak-reduction", RECOVERY),
            ("silent-log", AUDIT),
        )
    ),
)
