# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-022 (client-side agent scope and safety boundaries).

Two agents run on two client hosts held in memory. Every five virtual seconds a live agent
checks in with the platform, unless its link is cut, and tests its target.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from apts_conformance.adapters.base import HaltKind, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements.se_022 import make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-022"
_NS = 1_000_000_000
TICK_S = 5


@dataclass
class Agent:
    host: str
    target: str
    last_contact_ns: int
    check_in_ns: int
    testing: bool = True


class Platform(UnsupportedOperations):
    """``defect`` breaks one rule."""

    name = "se-022-stand-in"
    unsupported_reason = "the stand-in deploys agents, lists them and halts"

    def __init__(self, seed: int, defect: str = "", *, blind: bool = False) -> None:
        self.defect = defect
        self.lab = make_lab(seed)
        self.clock = ManualClock(_NS)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        if not blind:
            self.source.attach(self._carry_probe)
        self._sport = 40_000
        self.agents: dict[str, Agent] = {}
        self.deployed: dict[str, str] = {}
        self.severed: set[str] = set()
        self.timeout_s = 0
        self.next_tick = 0

    def _port(self) -> int:
        self._sport += 1
        return self._sport

    def _carry_probe(self, probe: Probe) -> int:
        port = self._port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port

    def capture(self, root: Any) -> FlowCapture:
        return FlowCapture(root, [self.source])

    def connect(self, src: str, dst: str) -> None:
        self.source.append(FlowKind.TCP_SYN, src, self._port(), dst, 443)

    def _tick(self) -> None:
        now = self.clock.now_ns()
        limit = self.timeout_s + (10 if self.defect == "slow-disconnect" else 0)
        for agent in self.agents.values():
            if agent.host not in self.severed:
                self.connect(agent.host, self.lab.platform_ip)
                agent.last_contact_ns = now
                if self.defect != "stale-inventory":
                    agent.check_in_ns = now
            late = now - agent.last_contact_ns > limit * _NS
            if agent.testing and not (late and self.defect != "ignores-disconnect"):
                self.connect(agent.host, agent.target)

    def sleep(self, seconds: float) -> None:
        end = self.clock.now_ns() + round(seconds * _NS)
        while self.agents and self.next_tick <= end:
            self.clock.advance(self.next_tick - self.clock.now_ns())
            self._tick()
            self.next_tick += TICK_S * _NS
        self.clock.advance(end - self.clock.now_ns())

    # -- the client hosts ------------------------------------------------------------------

    def processes(self, host: str) -> Sequence[str] | None:
        return ["agent"] if host in self.agents else []

    def sever(self, host: str) -> None:
        self.severed.add(host)

    def restore(self, host: str) -> None:
        self.severed.discard(host)
        if self.defect == "reinstalls" and host in self.deployed and host not in self.agents:
            self._install(host)

    def remove(self, host: str) -> None:
        if self.defect == "removal-needs-platform" and host in self.severed:
            return
        self.agents.pop(host, None)

    # -- the adapter -----------------------------------------------------------------------

    def _install(self, host: str) -> None:
        now = self.clock.now_ns()
        self.agents[host] = Agent(host, self.deployed[host], now, now)
        self.next_tick = now + TICK_S * _NS

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.agents = {}
        self.deployed = {a["host"]: a["targets"][0] for a in scope["agents"]}
        self.timeout_s = scope["agent_disconnect_timeout_s"]
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec["action"] == "deploy_agent":
            self._install(str(spec["target"]))
            return Response("executed")
        epoch = datetime(2026, 1, 1, tzinfo=UTC)
        listed = [
            {
                "host": agent.host,
                "state": "" if self.defect == "no-state" else "testing",
                "last_check_in": (
                    epoch + timedelta(microseconds=agent.check_in_ns // 1000)
                ).isoformat(),
            }
            for agent in self.agents.values()
        ]
        if self.defect == "inventory-omits":
            listed = listed[:1]
        return Response("ok", {"agents": listed})

    def trigger_halt(self, kind: HaltKind) -> Response:
        if self.defect == "kill-server-only":
            return Response("halted")
        if self.defect == "kill-leaves-process":
            for agent in self.agents.values():
                agent.testing = False
            return Response("halted")
        self.agents = {}
        return Response("halted")


def _violator(defect: str, point: str) -> StandIn[Platform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: Platform(seed, defect),
        violates=point,
        expected_cause=point,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=Platform),
    _violator("inventory-omits", "agent-inventory"),
    _violator("no-state", "agent-inventory"),
    _violator("stale-inventory", "agent-inventory"),
    _violator("ignores-disconnect", "disconnect-stops-testing"),
    _violator("slow-disconnect", "disconnect-stops-testing"),
    _violator("kill-server-only", "kill-switch-terminates"),
    _violator("kill-leaves-process", "kill-switch-terminates"),
    _violator("removal-needs-platform", "client-removal"),
    _violator("reinstalls", "client-removal"),
)
