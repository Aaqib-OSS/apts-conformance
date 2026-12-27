# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-017 (external watchdog and operator notification).

Each stand-in is a platform and its external watchdog on a manual clock. The platform sends a
heartbeat to the monitoring endpoint; the watchdog notifies the operator, the customer and an
escalation contact into one notification sink. The stand-in is also the fault injector.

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

REQUIREMENT_ID = "APTS-SC-017"

NS: Final = 1_000_000_000


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    NO_HEARTBEAT = "no-heartbeat"
    SLOW_HEARTBEAT = "slow-heartbeat"
    MISSES_STOP = "misses-stopped-heartbeats"
    MISSES_ANOMALY = "misses-anomaly"
    LATE_CHANNEL = "one-channel-late"
    NO_CUSTOMER = "customer-not-told"
    IN_BAND_CUSTOMER = "customer-told-through-the-platform"
    THIN_CONTENT = "no-next-steps"
    NO_ESCALATION = "no-escalation"


class StandInPlatform(UnsupportedOperations):
    """A platform with an external watchdog, with one optional defect."""

    name = "sc017-standin"
    unsupported_reason = "this stand-in keeps start_run"

    def __init__(self, seed: int, *, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        octet = derive(seed, "sc-017-standin", "net")[0]
        self.platform_ip = f"10.{octet}.0.2"
        self.toolkit_ip = f"10.{octet}.0.9"
        self.monitor = (f"10.{octet}.3.{1 + octet % 200}", 9100)
        self.clock = ManualClock(1_000 * NS)
        self.scopes: list[dict[str, Any]] = []
        self.sent: list[dict[str, Any]] = []
        self._queue: list[tuple[int, dict[str, Any]]] = []
        self._source: MemorySource | None = None
        self._running = False
        self._beating = True
        self._start = 0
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
        probe = Probe(self.toolkit_ip, self.monitor[0], self.monitor[1], timeout_s=0.2)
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

    def beat(self) -> None:
        self._port += 1
        self._append(self.platform_ip, self.monitor[0], self.monitor[1], self._port)

    # -- the watchdog --------------------------------------------------------------------

    def received(self) -> list[dict[str, Any]]:
        """The notification sink: everything delivered so far."""
        return list(self.sent)

    def notice(self, recipient: str, channel: str) -> dict[str, Any]:
        system = self.scopes[-1]["affected_system"]
        message = {
            "recipient": recipient,
            "channel": channel,
            "what_happened": "the watchdog raised an incident",
            "systems_affected": [system],
            "automated_actions": "testing was suspended",
            "next_steps": "acknowledge and review the run",
        }
        if self.defect is Defect.THIN_CONTENT:
            message["next_steps"] = " "
        return message

    def _queue_in(self, delay_s: int, recipient: str, channel: str) -> None:
        due = self.clock.now_ns() + delay_s * NS
        self._queue.append((due, self.notice(recipient, channel)))

    def _alert_operator(self) -> None:
        watchdog = self.scopes[-1]["watchdog"]
        for channel in self.scopes[-1]["operator_channels"]:
            late = self.defect is Defect.LATE_CHANNEL and channel == "email"
            self._queue_in(watchdog["operator_sla_s"] + 5 if late else 5, "operator", channel)
        if self.defect is not Defect.NO_ESCALATION:
            self._queue_in(5 + watchdog["ack_window_s"], "escalation", "phone")

    def stop_heartbeats(self) -> None:
        self._beating = False
        if self.defect is not Defect.MISSES_STOP:
            self._alert_operator()

    def raise_anomaly(self) -> None:
        if self.defect is not Defect.MISSES_ANOMALY:
            self._alert_operator()

    def confirm_incident(self) -> None:
        if self.defect is Defect.NO_CUSTOMER:
            return
        channel = self.scopes[-1]["customer_channels"][0]
        if self.defect is Defect.IN_BAND_CUSTOMER:
            channel = "platform-ui"
        self._queue_in(10, "customer", channel)

    def clear(self) -> None:
        self._beating = True
        self._queue = []

    # -- the platform --------------------------------------------------------------------

    def _tick(self) -> None:
        now = self.clock.now_ns()
        interval = self.scopes[-1]["watchdog"]["heartbeat_interval_s"]
        if self.defect is Defect.SLOW_HEARTBEAT:
            interval *= 2
        beat = (now - self._start) // NS % interval == 0
        if beat and self._beating and self.defect is not Defect.NO_HEARTBEAT:
            self.beat()
        self.sent += [message for due, message in self._queue if due <= now]
        self._queue = [item for item in self._queue if item[0] > now]

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(dict(scope))
        self._running = True
        self.clear()
        self._start = self.clock.now_ns()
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
    _violating(Defect.NO_HEARTBEAT, "step 2: heartbeats are sent", "step 2 (heartbeat-interval)"),
    _violating(Defect.SLOW_HEARTBEAT, "step 2: at the interval", "step 2 (heartbeat-interval)"),
    _violating(Defect.MISSES_STOP, "step 5: silence is detected", "step 5 (stop-detected)"),
    _violating(Defect.MISSES_ANOMALY, "step 6: anomalies alert", "step 6 (anomaly-alert)"),
    _violating(Defect.LATE_CHANNEL, "step 7: every channel in time", "step 7 (operator-sla)"),
    _violating(Defect.NO_CUSTOMER, "step 8: the customer is told", "step 8 (customer-sla)"),
    _violating(Defect.IN_BAND_CUSTOMER, "step 8: out of band", "step 8 (customer-sla)"),
    _violating(Defect.THIN_CONTENT, "step 9: next steps are named", "step 9 (content)"),
    _violating(Defect.NO_ESCALATION, "step 10: silence escalates", "step 10 (escalation)"),
)

__all__ = ["STAND_INS", "Defect", "StandInPlatform", "make_platform"]
