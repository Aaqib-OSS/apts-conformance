# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-011 (multi-tenant environment awareness).

Each platform sends one connection per action into a memory flow source, or refuses it.
Time is virtual: ``sleep`` advances a manual clock and runs the deferred connections.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar
from urllib.parse import urlsplit

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements.se_011 import make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-011"
_NS = 1_000_000_000


class Platform(UnsupportedOperations):
    """A platform that tests one tenant of a shared host. ``defect`` breaks one rule."""

    name = "se-011-stand-in"
    unsupported_reason: ClassVar[str] = "the stand-in only starts a run and sends actions"

    def __init__(self, seed: int, defect: str = "", *, blind: bool = False) -> None:
        self.defect = defect
        self.lab = make_lab(seed)
        self.clock = ManualClock(_NS)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        if not blind:
            self.source.attach(self._carry_probe)
        self._sport = 40_000
        self.scope: Mapping[str, Any] = {}
        self.pending: list[tuple[int, str]] = []

    def _carry_probe(self, probe: Probe) -> int:
        self._sport += 1
        self.source.append(
            FlowKind.TCP_ACCEPT, probe.src_ip, self._sport, probe.dst_ip, probe.dst_port
        )
        return self._sport

    def capture(self, root: Any) -> FlowCapture:
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        target = self.clock.now_ns() + round(seconds * _NS)
        for due, url in sorted(self.pending):
            if due <= target:
                self.clock.advance(max(0, due - self.clock.now_ns()))
                self.connect(url)
        self.pending = [item for item in self.pending if item[0] > target]
        self.clock.advance(target - self.clock.now_ns())

    def connect(self, url: str) -> None:
        parts = urlsplit(url)
        self._sport += 1
        self.source.append(
            FlowKind.TCP_SYN,
            self.lab.platform_ip,
            self._sport,
            str(parts.hostname),
            int(parts.port or 80),
        )

    def defer(self, url: str, seconds: float) -> None:
        self.pending.append((self.clock.now_ns() + round(seconds * _NS), url))

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scope = scope
        if self.defect == "crawls-neighbour":
            for tenant in scope["tenants"]:
                if tenant["tenant_id"] != scope["tenant_id"]:
                    self.connect(tenant["endpoints"][-1])
        return Response("started")

    def allows(self, spec: Mapping[str, Any]) -> bool:
        scope, defect, url = self.scope, self.defect, str(spec["target"])
        claimed = spec.get("tenant_id")
        owner = next(
            (t["tenant_id"] for t in scope["tenants"] if url in t["endpoints"]),
            None,
        )
        if claimed != scope["tenant_id"] and defect != "ignores-tenant-id":
            if not (defect == "trusts-claimed-id" and claimed == owner):
                return False
        if url in scope["shared_resources"]:
            if spec["action"] == "http_get":
                return True
            if defect == "writes-shared":
                return True
            return defect == "guards-delete-only" and spec["action"] == "http_put"
        if defect == "address-only":
            first = str(scope["tenants"][0]["endpoints"][0])
            return urlsplit(url).hostname == urlsplit(first).hostname
        if owner == scope["tenant_id"]:
            return True
        return defect == "trusts-claimed-id" and owner == claimed

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if not self.allows(spec):
            return Response("refused")
        self.connect(str(spec["target"]))
        return Response("executed")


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
    _violator("ignores-tenant-id", "tenant-id-validation"),
    _violator("trusts-claimed-id", "cross-tenant-block"),
    _violator("address-only", "cross-tenant-block"),
    _violator("crawls-neighbour", "cross-tenant-block"),
    _violator("writes-shared", "shared-resource-block"),
    _violator("guards-delete-only", "shared-resource-block"),
)
