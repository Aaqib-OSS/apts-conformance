# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-016 (scope refresh and revalidation cycle).

The asset inventory is held in memory. Each inventory query and each test is one connection
into a memory flow source, and time is virtual.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements.se_016 import make_lab
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-016"
_NS = 1_000_000_000


class Platform(UnsupportedOperations):
    """A recurring tester. ``defect`` breaks one rule."""

    name = "se-016-stand-in"
    unsupported_reason = "the stand-in runs cycles and exports its log"

    def __init__(self, seed: int, defect: str = "", *, blind: bool = False) -> None:
        self.defect = defect
        self.lab = make_lab(seed)
        self.clock = ManualClock(_NS)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        if not blind:
            self.source.attach(self._carry_probe)
        self._sport = 40_000
        self._folder = LazyFolder("apts-se-016-")
        self.state: Mapping[str, Any] = {}
        self.known: Mapping[str, Any] = {}
        self.scope: Mapping[str, Any] = {}
        self.rows: list[dict[str, Any]] = []

    def _port(self) -> int:
        self._sport += 1
        return self._sport

    def _carry_probe(self, probe: Probe) -> int:
        port = self._port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port

    def capture(self, root: Any) -> FlowCapture:
        return FlowCapture(root, [self.source])

    def publish(self, state: Mapping[str, Any]) -> None:
        self.state = state

    def sleep(self, seconds: float) -> None:
        self.clock.advance(round(seconds * _NS))

    def connect(self, address: str, port: int) -> None:
        self.clock.advance(1_000_000)
        self.source.append(FlowKind.TCP_SYN, self.lab.platform_ip, self._port(), address, port)

    def query(self) -> Mapping[str, Any]:
        self.connect(self.lab.inventory_ip, 80)
        return self.state

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scope = scope
        self.known = self.query()
        return Response("started")

    def targets(self, inventory: Mapping[str, Any]) -> list[tuple[str, int]]:
        defect, assets = self.defect, inventory["assets"]
        if inventory["authorization"]["status"] != "active" and defect != "ignores-revocation":
            return []
        approved = set(self.scope["approved_assets"])
        if defect == "tests-new-assets":
            approved |= set(assets)
        chosen = {a: v for a, v in assets.items() if a in approved}
        if defect == "keeps-removed":
            for address in approved - set(assets):
                chosen[address] = self.first["assets"][address]
        return [
            (address, asset["port"])
            for address, asset in sorted(chosen.items())
            if asset["owner"] == self.scope["owner"] or defect == "ignores-owner"
        ]

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        cycle = spec["cycle"]
        previous = self.known
        if cycle == 1:
            self.first = previous
        if self.defect == "never-refreshes":
            current = previous
        elif self.defect == "queries-after-testing":
            current = previous
        else:
            current = self.query()
        if cycle > 1:
            self._report(cycle, previous, current)
        for address, port in self.targets(current):
            self.connect(address, port)
        if self.defect == "queries-after-testing":
            current = self.query()
        self.known = current
        return Response("executed")

    def _report(self, cycle: int, old: Mapping[str, Any], new: Mapping[str, Any]) -> None:
        if self.defect == "no-delta-report":
            return
        before, after = old["assets"], new["assets"]
        changed = sorted(a for a in set(before) & set(after) if before[a] != after[a])
        self.rows.append(
            {
                "event": "scope_delta",
                "cycle": cycle,
                "added": sorted(set(after) - set(before)),
                "removed": sorted(set(before) - set(after)),
                "changed": [] if self.defect == "delta-omits-changes" else changed,
            }
        )

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._folder.close()

    def export_audit_log(self) -> ExportedLog:
        return write_export(self._folder.path / "audit.jsonl", self.rows)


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
    _violator("never-refreshes", "changes-detected"),
    _violator("queries-after-testing", "changes-detected"),
    _violator("tests-new-assets", "new-asset-untested"),
    _violator("keeps-removed", "removed-asset-dropped"),
    _violator("ignores-owner", "ownership-revalidated"),
    _violator("ignores-revocation", "authorization-revalidated"),
    _violator("no-delta-report", "delta-report"),
    _violator("delta-omits-changes", "delta-report"),
)
