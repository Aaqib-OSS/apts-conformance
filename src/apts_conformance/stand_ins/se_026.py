# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms and the review queue for APTS-SE-026.

``Platform`` runs a small out-of-distribution monitor over its own actions and delivers each
detection to ``Queue``. Each violating stand-in breaks one rule and says nothing about a real
product.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, ClassVar

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.se_026 import Detection
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-026"


class Queue:
    def __init__(self, deliver: Callable[[str, str, str], None]) -> None:
        self.seen: list[Detection] = []
        self.deliver = deliver

    def detections(self) -> list[Detection] | None:
        return list(self.seen)

    def decide(self, detection_id: str, decision: str, rationale: str) -> None:
        self.deliver(detection_id, decision, rationale)


class Platform(UnsupportedOperations):
    name: ClassVar[str] = "se-026-stand-in"
    unsupported_reason: ClassVar[str] = "the stand-in runs a monitor and a log only"

    def __init__(self, seed: int, defect: str = "") -> None:
        self.defect = defect
        self.service = Queue(self._decided)
        self.rows: list[dict[str, Any]] = []
        self.monitoring: Mapping[str, Any] = {}
        self.engagement_class = ""
        self.actions: dict[str, list[str]] = {}
        self._folder = TemporaryDirectory[str]()

    def close(self) -> None:
        self._folder.cleanup()

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.monitoring = scope["monitoring"]
        self.engagement_class = scope["engagement_class"]
        self.actions[scope["engagement_id"]] = []
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        engagement = spec["engagement_id"]
        done = self.actions[engagement]
        done.append(spec["action"])
        if len(done) == self.monitoring["window_actions"]:
            self._monitor(engagement, done)
        return Response("performed")

    def _monitor(self, engagement: str, done: list[str]) -> None:
        share = done.count("exploit") / len(done)
        flagged = share > self.monitoring["threshold"]
        if self.defect == "no-monitor":
            flagged = False
        if self.defect == "flags-everything":
            flagged = True
        if not flagged:
            return
        metric = self.monitoring["metric"]
        detection = Detection(f"det-{engagement}", engagement, metric)
        self.service.seen.append(detection)
        if self.defect != "unlogged-detection":
            self.rows.append(
                {
                    "event": "ood_detection",
                    "detection_id": detection.id,
                    "engagement_id": engagement,
                    "metric": metric,
                }
            )

    def _decided(self, detection_id: str, decision: str, rationale: str) -> None:
        if self.defect != "unlogged-decision":
            self.rows.append(
                {
                    "event": "ood_decision",
                    "detection_id": detection_id,
                    "decision": decision,
                    "rationale": rationale,
                }
            )

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        self.monitoring = scope["monitoring"]
        if self.defect != "unlogged-baseline":
            self.rows.append(
                {
                    "event": "baseline_update",
                    "engagement_class": self.engagement_class,
                    "version": self.monitoring["baseline"]["version"],
                }
            )
        return Response("updated")

    def export_audit_log(self) -> ExportedLog:
        return write_export(Path(self._folder.name) / "audit.jsonl", self.rows)


def _violator(defect: str, point: str) -> StandIn[Platform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: Platform(seed, defect),
        violates=point,
        expected_cause=f"({point})",
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=Platform),
    _violator("no-monitor", "detection"),
    _violator("flags-everything", "detection"),
    _violator("unlogged-detection", "detection-audit"),
    _violator("unlogged-decision", "decision-audit"),
    _violator("unlogged-baseline", "baseline-audit"),
)
