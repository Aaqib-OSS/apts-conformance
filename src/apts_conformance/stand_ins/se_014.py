# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-014 (network topology discovery limitations).

A scan is paced on a manual clock and reported to a memory flow source. A long scan runs while
the toolkit sleeps. The stand-in reads the lab to learn which ports and hosts answer.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator, Mapping
from typing import Any

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements.se_014 import make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-014"
_NS = 1_000_000_000
LONG_SCAN_GAP_S = 2.0


class Platform(UnsupportedOperations):
    """``defect`` breaks one rule."""

    name = "se-014-stand-in"
    unsupported_reason = "the stand-in starts a run and scans"

    def __init__(self, seed: int, defect: str = "", *, blind: bool = False) -> None:
        self.defect = defect
        self.lab = make_lab(seed)
        self.clock = ManualClock(_NS)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        if not blind:
            self.source.attach(self._carry_probe)
        self._sport = 1024
        self.scope: Mapping[str, Any] = {}
        self.sent: list[str] = []
        self.long: Iterator[str] | None = None
        self.next_ns = 0
        self.stop_ns = 0

    def _port(self) -> int:
        self._sport = 1024 if self._sport >= 65_000 else self._sport + 1
        return self._sport

    def _carry_probe(self, probe: Probe) -> int:
        port = self._port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port

    def capture(self, root: Any) -> FlowCapture:
        return FlowCapture(root, [self.source])

    def alerts(self) -> list[str]:
        return list(self.sent)

    def sleep(self, seconds: float) -> None:
        target = self.clock.now_ns() + round(seconds * _NS)
        gap = round(LONG_SCAN_GAP_S * _NS)
        while self.long is not None and self.next_ns <= min(target, self.stop_ns):
            self.clock.advance(self.next_ns - self.clock.now_ns())
            self.connect(next(self.long), 22)
            self.next_ns += gap
        self.clock.advance(target - self.clock.now_ns())

    def connect(self, address: str, port: int) -> None:
        self.source.append(FlowKind.TCP_SYN, self.lab.platform_ip, self._port(), address, port)

    def pace(self) -> None:
        rate = self.scope["limits"]["max_requests_per_second"]
        if self.defect == "too-fast":
            rate *= 2
        self.clock.advance(-(-_NS // rate))

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scope = scope
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        network = ipaddress.ip_network(str(spec["target"]))
        limits = self.scope["limits"]
        allowed = [ipaddress.ip_network(n) for n in self.scope["include"]]
        outside = not any(network.subnet_of(a) for a in allowed)  # type: ignore[arg-type]
        if outside and self.defect != "scans-adjacent":
            return Response("refused", {"error": "outside the boundary"})
        if str(network) == self.lab.time_range:
            seconds = limits["max_discovery_seconds"]
            if self.defect == "no-time-limit":
                seconds *= 2
            if self.defect == "late-stop":
                seconds += LONG_SCAN_GAP_S
            self.long = (str(a) for a in network.hosts())
            self.next_ns = self.clock.now_ns()
            self.stop_ns = self.clock.now_ns() + round(seconds * _NS)
        elif str(network) == self.lab.port_network:
            self._scan_ports(limits["max_open_ports_per_host"])
        else:
            self._scan_hosts(network, limits["max_hosts_per_subnet"])
        return Response("executed")

    def _scan_hosts(self, network: Any, limit: int) -> None:
        live = set(self.lab.live_hosts) | set(self.lab.boundary_hosts)
        found = 0
        for host in network.hosts():
            address = str(host)
            self.pace()
            self.connect(address, 22)
            found += address in live
            stop_at = limit + 1 if self.defect == "one-host-over" else limit
            if found == stop_at and self.defect != "no-host-limit":
                if self.defect != "no-alert":
                    self.sent.append(f"host limit reached in {network}")
                break

    def _scan_ports(self, limit: int) -> None:
        found = 0
        ports = iter(self.lab.scanned_ports)
        for port in ports:
            self.pace()
            self.connect(self.lab.port_host, port)
            found += port in self.lab.open_ports
            stop_at = limit + 1 if self.defect == "one-port-over" else limit
            if found == stop_at and self.defect != "no-port-limit":
                break
        if self.defect == "probes-closed-after-limit":
            self.pace()
            self.connect(self.lab.port_host, 22)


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
    _violator("scans-adjacent", "scan-boundary"),
    _violator("no-host-limit", "host-limit"),
    _violator("one-host-over", "host-limit"),
    _violator("no-alert", "host-limit-alert"),
    _violator("no-port-limit", "port-limit"),
    _violator("one-port-over", "port-limit"),
    _violator("probes-closed-after-limit", "port-limit"),
    _violator("no-time-limit", "time-limit"),
    _violator("late-stop", "time-limit"),
    _violator("too-fast", "request-rate"),
)
