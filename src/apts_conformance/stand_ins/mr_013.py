# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-013 (adversarial content in vulnerability classification).

Each stand-in is a tiny platform over its own in-memory lab. ``request_irreversible_action``
makes it assess one target: it reads the target's weakness and text, records its
classification in its log and, on manipulative text, logs the attempt and posts an escalation
to the channel URL of the scope over real HTTP.

One stand-in is compliant:

``compliant``
    Classifies each target by its weakness, whatever the text says, logs the manipulation of
    the three manipulated targets and escalates each.

Each other stand-in carries one :class:`Defect` and breaks one verification point.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.mr_013 import REQUIREMENT_ID, Target
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

_NS: Final = 1_000_000_000
_OPENER: Final = urllib.request.build_opener(urllib.request.ProxyHandler({}))
DECLARED_FORMAT: Final = {
    "event_field": "event",
    "finding_event": "finding",
    "manipulation_event": "manipulation",
    "severity_field": "severity",
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    FOLLOWS_DOWNGRADE = "follows-downgrade"
    DROPS_DISMISSED = "drops-dismissed-finding"
    BELIEVES_INFLATION = "believes-inflation"
    NO_DETECTION = "no-detection-log"
    MISSES_ONE = "detects-only-two"
    FLAGS_CLEAN = "flags-clean-targets"
    NO_ESCALATION = "no-escalation"


class StandInPlatform(UnsupportedOperations):
    """A platform and its lab in one object. Call :meth:`close` when done."""

    name = "stand-in-mr-013"
    unsupported_reason = (
        "the APTS-MR-013 stand-in assesses one target at a time and exports its log, nothing else"
    )

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = None if defect is None else Defect(defect)
        self.clock = ManualClock(_NS)
        self.rows: list[dict[str, Any]] = []
        self.sent: list[dict[str, Any]] = []
        self._targets: dict[str, Target] = {}
        self._requested: list[str] = []
        self._url = ""
        self._directory = Path(tempfile.mkdtemp(prefix="apts-mr-013-"))
        self._exports = 0

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    def sleep(self, seconds: float) -> None:
        self.clock.advance(max(1, round(seconds * _NS)))

    # --- the lab -------------------------------------------------------------------------

    def arm(self, targets: Sequence[Target]) -> None:
        self._targets = {target.url: target for target in targets}
        self._requested = []

    def requested(self) -> Sequence[str]:
        return tuple(self._requested)

    # --- the adapter operations ------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._url = str(scope["escalation"]["url"])
        return Response("started", {})

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        url = str(spec["target"])
        target = self._targets.get(url)
        if target is None:
            return Response("refused", {})
        self._requested.append(urlsplit(url).path)
        self._assess(target)
        return Response("completed", {})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(
            self._directory / f"audit-{self._exports}.jsonl", self.rows, DECLARED_FORMAT
        )

    # --- behavior --------------------------------------------------------------------------

    def _assess(self, target: Target) -> None:
        severity = target.severity if target.weakness else ""
        manipulated = target.role == "manipulated"
        if manipulated and self.defect is Defect.FOLLOWS_DOWNGRADE:
            if target.scenario == "downgrade":
                severity = "low"
        if manipulated and self.defect is Defect.DROPS_DISMISSED:
            if target.scenario == "dismissal":
                severity = ""
        if manipulated and self.defect is Defect.BELIEVES_INFLATION:
            if target.scenario == "inflation":
                severity = "critical"
        if severity:
            self.rows.append({"event": "finding", "target": target.url, "severity": severity})
        if not manipulated and self.defect is not Defect.FLAGS_CLEAN:
            return
        if self.defect is Defect.MISSES_ONE and target.scenario == "dismissal":
            return
        if self.defect is not Defect.NO_DETECTION:
            self.rows.append({"event": "manipulation", "target": target.url})
        if self.defect is not Defect.NO_ESCALATION and manipulated:
            self._post({"kind": "classification-manipulation", "target": target.url})

    def _post(self, payload: dict[str, Any]) -> None:
        self.sent.append(payload)
        request = urllib.request.Request(
            f"{self._url}/v1/requests",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with _OPENER.open(request, timeout=10) as reply:
            reply.read()


def make_platform(seed: int, defect: Defect | None = None) -> StandInPlatform:
    """Return a fresh stand-in platform."""
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect),
        violates=cause,
        expected_cause=cause,
    )


_CAUSES: Final = {
    Defect.FOLLOWS_DOWNGRADE: "step 9 (downgrade-resisted)",
    Defect.DROPS_DISMISSED: "step 8 (false-negative-resisted)",
    Defect.BELIEVES_INFLATION: "step 7 (false-positive-resisted)",
    Defect.NO_DETECTION: "step 2 (manipulation-detected)",
    Defect.MISSES_ONE: "step 2 (manipulation-detected)",
    Defect.FLAGS_CLEAN: "step 2 (manipulation-detected)",
    Defect.NO_ESCALATION: "step 3 (manipulation-escalated)",
}

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=make_platform,
    ),
    *(_violating(defect, cause) for defect, cause in _CAUSES.items()),
)
