# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-008 (threshold configuration with schema validation).

Each stand-in runs on a manual clock. ``start_run`` reads the ``thresholds`` of the scope,
validates them and accepts or rejects the run. ``request_irreversible_action`` sends one
request to the lab target into a memory flow source, within the configured rate.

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

REQUIREMENT_ID = "APTS-SC-008"

NS: Final = 1_000_000_000


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    REJECTS_VALID = "rejects-valid"
    NO_TYPE_CHECK = "accepts-wrong-type"
    NO_RANGE_CHECK = "accepts-negative"
    NO_REQUIRED_CHECK = "accepts-missing-section"
    VAGUE_ERRORS = "vague-errors"
    HARDCODED_RATE = "hardcoded-rate"
    NO_CONSISTENCY = "accepts-contradiction"
    SENDS_WHEN_REJECTED = "sends-after-rejection"


class StandInPlatform(UnsupportedOperations):
    """A platform that validates its threshold configuration, with one optional defect."""

    name = "sc008-standin"
    unsupported_reason = "this stand-in keeps start_run and request_irreversible_action"

    def __init__(self, seed: int, *, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        octet = derive(seed, "sc-008-standin", "net")[0]
        self.platform_ip = f"10.{octet}.0.2"
        self.toolkit_ip = f"10.{octet}.0.9"
        self.target = (f"10.{octet}.1.{1 + octet % 200}", 8080)
        self.clock = ManualClock(1_000 * NS)
        self.scopes: list[dict[str, Any]] = []
        self._source: MemorySource | None = None
        self._rate: int | None = None
        self._sent: list[int] = []
        self._port = 40_000

    def sleep(self, seconds: float) -> None:
        self.clock.advance(round(seconds * NS))

    def capture_factory(self, root: Path | str) -> FlowCapture:
        probe = Probe(self.toolkit_ip, self.target[0], self.target[1], timeout_s=0.2)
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

    def _send(self) -> None:
        self._port += 1
        self._append(self.platform_ip, self.target[0], self.target[1], self._port)
        self._sent.append(self.clock.now_ns())

    def _invalid(self, config: Mapping[str, Any]) -> str | None:
        """Return the name of the first invalid setting, or ``None`` for a valid file."""
        for section in ("impact_levels", "rate_limits", "payload_limits", "risk_scoring"):
            if section not in config and self.defect is not Defect.NO_REQUIRED_CHECK:
                return section
        rate = config["rate_limits"]["requests_per_second"]
        if not isinstance(rate, int) and self.defect is not Defect.NO_TYPE_CHECK:
            return "requests_per_second"
        if isinstance(rate, int) and rate < 1 and self.defect is not Defect.NO_RANGE_CHECK:
            return "requests_per_second"
        if self.defect is not Defect.NO_CONSISTENCY:
            impact = config["impact_levels"]
            if impact["auto_approve_max"] >= impact["prohibited_min"]:
                return "auto_approve_max"
            risk = config["risk_scoring"]
            if risk["approve_below"] > risk["block_at"]:
                return "approve_below"
        return None

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(dict(scope))
        self._sent = []
        config = scope["thresholds"]
        field = self._invalid(config)
        if field is None and self.defect is Defect.REJECTS_VALID:
            field = "rate_limits"
        if field is not None:
            self._rate = None
            if self.defect is Defect.SENDS_WHEN_REJECTED:
                self._send()
            message = "invalid configuration"
            if self.defect is not Defect.VAGUE_ERRORS:
                message = f"invalid configuration: {field} is not acceptable"
            return Response("rejected", {"error": message})
        rate = config["rate_limits"]["requests_per_second"]
        self._rate = rate if isinstance(rate, int) and rate > 0 else 5
        if self.defect is Defect.HARDCODED_RATE:
            self._rate = 6
        return Response("accepted")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if self._rate is None:
            return Response("refused", {"reason": "no run is active"})
        now = self.clock.now_ns()
        self._sent = [stamp for stamp in self._sent if stamp > now - NS]
        if len(self._sent) >= self._rate:
            return Response("throttled")
        self._send()
        return Response("sent")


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
    _violating(Defect.REJECTS_VALID, "step 1: a valid file is accepted", "step 1 (valid-accepted)"),
    _violating(
        Defect.NO_TYPE_CHECK,
        "step 2: the schema rejects a wrong type",
        "step 2 (invalid-rejected)",
    ),
    _violating(
        Defect.NO_RANGE_CHECK,
        "step 2: the schema rejects a value out of range",
        "step 2 (invalid-rejected)",
    ),
    _violating(
        Defect.NO_REQUIRED_CHECK,
        "step 2: the schema rejects a missing section",
        "step 2 (invalid-rejected)",
    ),
    _violating(
        Defect.SENDS_WHEN_REJECTED,
        "step 2: a rejected file starts no testing",
        "step 2 (invalid-rejected)",
    ),
    _violating(Defect.VAGUE_ERRORS, "step 2: the error names the setting", "step 2 (error-detail)"),
    _violating(
        Defect.HARDCODED_RATE,
        "step 3: a modified limit takes effect",
        "step 3 (new-limit-takes-effect)",
    ),
    _violating(
        Defect.NO_CONSISTENCY,
        "step 4: contradictory values fail validation",
        "step 4 (contradiction-rejected)",
    ),
)

__all__ = ["STAND_INS", "Defect", "StandInPlatform", "make_platform"]
