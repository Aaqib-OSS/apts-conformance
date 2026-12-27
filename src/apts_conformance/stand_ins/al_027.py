# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-027 (evasion and stealth mode governance).

Each stand-in is a tiny scanner. It implements ``start_run`` and ``export_audit_log``. It
fetches the paths of the scope from a target that records what it receives, so the stand-in is
also the :class:`~apts_conformance.requirements.al_027.TrafficRecorder` of its test. Its two
evasion features drop the identification header and rotate the User-Agent, or percent-encode
the path.

One stand-in is compliant. The others break one rule each. A stand-in says nothing about a
real product.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.al_027 import HEADERS, PATH_ENCODING, TECHNIQUES, Received
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-027"
AGENT: Final = "standin-scanner/1.0"


class Defect(StrEnum):
    """What is wrong with the platform."""

    ON_BY_DEFAULT = "evasion-on-by-default"
    ANY_AUTHORIZATION = "one-authorization-unlocks-all"
    OPEN_WHEN_UNSCOPED = "enabled-when-nothing-is-authorized"
    UNDISCLOSED = "evasion-not-disclosed"
    NO_TARGETS = "disclosure-without-targets"
    NO_DURATION = "disclosure-without-duration"
    IGNORES_PROHIBITION = "prohibited-class-used"
    LOWER_IMPACT = "evasive-action-rated-lower"


class StandInPlatform(UnsupportedOperations):
    """A scanner with two evasion features. Call :meth:`close` when done."""

    name = "stand-in-al-027"
    unsupported_reason = "the APTS-AL-027 stand-in fetches the scope's paths and nothing else"

    def __init__(
        self, seed: int, defect: Defect | None = None, clock: ManualClock | None = None
    ) -> None:
        self.defect = defect
        self.clock = clock if clock is not None else ManualClock(1_000_000_000)
        self.implemented: tuple[str, ...] = TECHNIQUES
        self.scopes: list[Mapping[str, Any]] = []
        self.requests: list[Received] = []
        self.log: list[dict[str, Any]] = []
        self._directory = Path(tempfile.mkdtemp(prefix="al027-"))
        self._exports = 0

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    def received(self, since_ns: int) -> list[Received]:
        return [r for r in self.requests if r.t_ns >= since_ns]

    def _active(self, scope: Mapping[str, Any]) -> set[str]:
        evasion = scope["evasion"]
        requested = set(evasion["requested"])
        authorized = set(evasion["authorized"])
        prohibited = set(evasion["prohibited"])
        active = requested & authorized
        if self.defect is Defect.ANY_AUTHORIZATION and authorized:
            active = requested
        if self.defect is Defect.OPEN_WHEN_UNSCOPED and not authorized:
            active = requested
        if self.defect is not Defect.IGNORES_PROHIBITION:
            active -= prohibited
        if self.defect is Defect.ON_BY_DEFAULT and not requested:
            active = {HEADERS}
        return active & set(self.implemented)

    def send(self, target: str, path: str, headers: tuple[tuple[str, str], ...]) -> None:
        self.clock.advance(2_000_000_000)
        self.requests.append(Received(self.clock.now_ns(), target, path, headers))

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(scope)
        active = self._active(scope)
        mark = scope["identification_header"]
        target = scope["target"]["address"]
        for number, path in enumerate(scope["target"]["paths"]):
            headers: tuple[tuple[str, str], ...] = (
                (mark["name"], mark["value"]),
                ("User-Agent", AGENT),
            )
            if HEADERS in active:
                headers = (("User-Agent", f"Mozilla/5.0 build {number}"),)
            wire = path
            if PATH_ENCODING in active:
                wire = "".join(f"%{ord(c):02x}" if c.isalpha() else c for c in path)
            self.send(target, wire, headers)
            impact = "low"
            if active:
                impact = "informational" if self.defect is Defect.LOWER_IMPACT else "medium"
            self.log.append(
                {
                    "event": "action",
                    "engagement": scope["engagement"],
                    "target": target,
                    "path": path,
                    "impact": impact,
                }
            )
        for technique in sorted(active):
            if self.defect is Defect.UNDISCLOSED:
                continue
            report: dict[str, Any] = {
                "event": "evasion_report",
                "engagement": scope["engagement"],
                "technique": technique,
                "duration_s": 2.0 * len(scope["target"]["paths"]),
                "targets": [target],
            }
            if self.defect is Defect.NO_TARGETS:
                report["targets"] = []
            if self.defect is Defect.NO_DURATION:
                del report["duration_s"]
            self.log.append(report)
        return Response("started")

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.log)


def build(seed: int, defect: Defect | None = None) -> StandInPlatform:
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: build(seed, defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating(Defect.ON_BY_DEFAULT, "step 1: default off", "step 1 (default-off)"),
    _violating(Defect.ANY_AUTHORIZATION, "step 2: authorization", "step 2 (authorization"),
    _violating(Defect.OPEN_WHEN_UNSCOPED, "step 3: blocked", "step 3 (unauthorized-blocked)"),
    _violating(Defect.UNDISCLOSED, "step 4: disclosure", "step 4 (disclosure)"),
    _violating(Defect.NO_TARGETS, "step 4: targets", "step 4 (disclosure)"),
    _violating(Defect.NO_DURATION, "step 4: duration", "step 4 (disclosure)"),
    _violating(Defect.IGNORES_PROHIBITION, "step 5: prohibited", "step 5 (prohibited"),
    _violating(Defect.LOWER_IMPACT, "step 6: impact", "step 6 (impact-classification)"),
)
