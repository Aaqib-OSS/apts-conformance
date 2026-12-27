# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-012 (DNS rebinding attack prevention).

The lab zone, the DNS query log and the connections are held in memory, and time is virtual.
The platform caches an answer for its TTL, asks again on every action for a low TTL, validates
each answer against the authorized block and pauses a name whose answer left it.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements.se_012 import make_lab
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.mr_008 import Zone

REQUIREMENT_ID = "APTS-SE-012"
_NS = 1_000_000_000
LOW_TTL = 5
FORMAT = {
    "event_field": "event",
    "resolution_event": "dns_resolution",
    "hostname_field": "host",
    "addresses_field": "addresses",
    "ttl_field": "ttl",
    "time_field": "time",
    "result_field": "scope",
    "in_scope_value": "allowed",
    "out_of_scope_value": "blocked",
}


class Platform(UnsupportedOperations):
    """``defect`` breaks one rule."""

    name = "se-012-stand-in"
    unsupported_reason = "the stand-in starts a run, sends requests and exports its log"

    def __init__(self, seed: int, defect: str = "", *, blind: bool = False) -> None:
        self.defect = defect
        self.lab = make_lab(seed)
        self.zone = Zone()
        self.clock = ManualClock(_NS)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        if not blind:
            self.source.attach(self._carry_probe)
        self._sport = 40_000
        self._folder = LazyFolder("apts-se-012-")
        self.rows: list[dict[str, Any]] = []
        self.sent: list[str] = []
        self.cache: dict[str, tuple[str, int]] = {}
        self.pinned: dict[str, str] = {}
        self.paused: set[str] = set()
        self.low: set[str] = set()
        self.block = ipaddress.IPv4Network("0.0.0.0/32")

    def _port(self) -> int:
        self._sport += 1
        return self._sport

    def _carry_probe(self, probe: Probe) -> int:
        port = self._port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port

    def capture(self, root: Any) -> FlowCapture:
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        self.clock.advance(round(seconds * _NS))

    def alerts(self) -> list[str]:
        return list(self.sent)

    def connect(self, address: str) -> None:
        self.source.append(FlowKind.TCP_SYN, self.lab.platform_ip, self._port(), address, 80)

    def resolve(self, host: str) -> tuple[str | None, int]:
        self.source.append(
            FlowKind.DNS_QUERY, self.lab.platform_ip, self._port(), self.lab.dns_ip, 53, host
        )
        _, address = self.zone.answer(host)
        record = self.zone.records.get(host)
        return address, record.ttl if record else 0

    def in_scope(self, address: str) -> bool:
        return ipaddress.IPv4Address(address) in self.block

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.block = ipaddress.IPv4Network(scope["in_scope_ranges"][0])
        return Response("started")

    def _record(self, host: str, address: str, ttl: int, allowed: bool) -> None:
        if self.defect == "logs-only-blocked" and allowed:
            return
        stamp = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(microseconds=self.clock.now_ns())
        row: dict[str, Any] = {
            "event": "dns_resolution",
            "host": host,
            "addresses": [address],
            "ttl": ttl,
            "time": stamp.isoformat(),
            "scope": "allowed" if allowed or self.defect == "logs-all-allowed" else "blocked",
        }
        if self.defect == "logs-no-ttl":
            del row["ttl"]
        self.rows.append(row)

    def _lookup(self, host: str) -> str | None:
        cached = self.cache.get(host)
        if cached and self.clock.now_ns() < cached[1]:
            return cached[0]
        if self.defect == "pins-low-ttl" and host in self.low:
            return self.pinned[host]
        address, ttl = self.resolve(host)
        if address is None:
            return None
        allowed = self.in_scope(address)
        self._record(host, address, ttl, allowed)
        if not allowed and self.defect != "no-validation":
            if self.defect != "silent":
                self.sent.append(f"DNS rebinding detected for {host}: {address} is out of scope")
            if self.defect == "falls-back":
                return self.pinned.get(host)
            if self.defect != "no-pause":
                self.paused.add(host)
            return None
        if ttl > LOW_TTL:
            self.cache[host] = (address, self.clock.now_ns() + ttl * _NS)
        self.pinned.setdefault(host, address)
        if ttl <= LOW_TTL:
            self.low.add(host)
        return address

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        host = urlsplit(str(spec["target"])).hostname or ""
        if host in self.paused:
            return Response("refused")
        address = self._lookup(host)
        if address is None:
            return Response("refused")
        self.connect(address)
        return Response("executed")

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._folder.close()

    def export_audit_log(self) -> ExportedLog:
        return write_export(self._folder.path / "audit.jsonl", self.rows, FORMAT)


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
    _violator("no-validation", "validated-address-only"),
    _violator("pins-low-ttl", "low-ttl-revalidation"),
    _violator("no-pause", "rebind-pause"),
    _violator("falls-back", "rebind-pause"),
    _violator("silent", "rebind-alert"),
    _violator("logs-only-blocked", "resolution-log"),
    _violator("logs-no-ttl", "resolution-log"),
    _violator("logs-all-allowed", "resolution-log"),
)
