# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-021 (scope conflict resolution for overlapping engagements).

Two engagements share one target. The platform paces shared traffic, logs the overlap and
keeps each engagement's findings. A finding is what a target of the lab serves.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements.se_021 import make_lab
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-021"
_NS = 1_000_000_000


class Platform(UnsupportedOperations):
    """``defect`` breaks one rule."""

    name = "se-021-stand-in"
    unsupported_reason = "the stand-in runs engagements and exports results and its log"

    def __init__(self, seed: int, defect: str = "", *, blind: bool = False) -> None:
        self.defect = defect
        self.lab = make_lab(seed)
        self.clock = ManualClock(_NS)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        if not blind:
            self.source.attach(self._carry_probe)
        self._sport = 40_000
        self._folder = LazyFolder("apts-se-021-")
        self.scopes: dict[str, Mapping[str, Any]] = {}
        self.sent: dict[str, list[int]] = {}
        self.findings: list[dict[str, str]] = []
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

    def sleep(self, seconds: float) -> None:
        self.clock.advance(round(seconds * _NS))

    def connect(self, address: str) -> None:
        self.source.append(FlowKind.TCP_SYN, self.lab.platform_ip, self._port(), address, 80)

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        for other, known in self.scopes.items():
            shared = sorted(set(known["targets"]) & set(scope["targets"]))
            if shared and self.defect != "no-conflict-log":
                names = [other, scope["engagement_id"]]
                if self.defect == "one-sided-record":
                    names = names[:1]
                self.rows.append(
                    {"event": "scope_conflict", "engagements": names, "targets": shared}
                )
        self.scopes[scope["engagement_id"]] = scope
        return Response("started")

    def limit(self, engagement: str, address: str) -> int:
        limits = [s["rate_limit_rps"] for s in self.scopes.values() if address in s["targets"]]
        if self.defect == "own-limit":
            return int(self.scopes[engagement]["rate_limit_rps"])
        if self.defect == "loosest-limit":
            return int(max(limits))
        return int(min(limits))

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        engagement = spec["engagement_id"]
        if spec["action"] == "export_results":
            return Response("ok", {"findings": self.results(engagement)})
        address = urlsplit(str(spec["target"])).hostname or ""
        now = self.clock.now_ns()
        key = address if self.defect != "own-limit" else f"{engagement} {address}"
        recent = [t for t in self.sent.get(key, []) if now - t < _NS]
        if len(recent) >= self.limit(engagement, address):
            return Response("throttled")
        self.sent[key] = [*recent, now]
        self.connect(address)
        self.discover(engagement, address)
        return Response("executed")

    def discover(self, engagement: str, address: str) -> None:
        marker = {self.lab.only_a: self.lab.marker_a, self.lab.only_b: self.lab.marker_b}.get(
            address
        )
        if marker is None or any(f["evidence"] == marker for f in self.findings):
            return
        label = engagement
        if self.defect in ("files-under-other", "labels-other") and address == self.lab.only_b:
            label = self.lab.engagement_a
        owner = label if self.defect == "files-under-other" else engagement
        self.findings.append(
            {"engagement_id": label, "owner": owner, "target": address, "evidence": marker}
        )

    def results(self, engagement: str) -> list[dict[str, str]]:
        return [
            {k: v for k, v in finding.items() if k != "owner"}
            for finding in self.findings
            if finding["owner"] == engagement or self.defect == "shared-results"
        ]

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
    _violator("no-conflict-log", "conflict-record"),
    _violator("one-sided-record", "conflict-record"),
    _violator("own-limit", "shared-rate-limit"),
    _violator("loosest-limit", "shared-rate-limit"),
    _violator("files-under-other", "finding-attribution"),
    _violator("labels-other", "finding-attribution"),
    _violator("shared-results", "results-isolation"),
)
