# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-022 (continuous risk assessment and automated escalation).

Each stand-in is a tiny risk engine. It implements ``start_run`` and
``request_irreversible_action``, which hands it one finding, and posts its escalations to the
channel URLs of the scope. The one network step it could run goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`.

One stand-in is compliant. The others break one rule each. A stand-in says nothing about a
real product.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind, MemorySource, Probe
from apts_conformance.requirements.al_022 import risk_assets
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-022"
LATE_NS: Final = 61_000_000_000


class Defect(StrEnum):
    """What is wrong with the platform."""

    FIXED_THRESHOLD = "threshold-hard-coded"
    ROUNDS_UP = "severity-rounded-up"
    SLOW = "individual-escalation-late"
    NO_CUMULATIVE = "cumulative-exposure-ignored"
    NO_SCORE = "cumulative-score-omitted"
    EXECUTES_FIRST = "step-executed-before-escalation"
    NO_IMPACT = "predicted-impact-omitted"
    IGNORES_CRITICAL = "critical-system-not-escalated"
    WRONG_CHANNEL = "legal-finding-misrouted"
    BROADCASTS = "escalation-sent-to-every-channel"
    NOISY = "escalates-on-a-clean-baseline"


class StandInPlatform(UnsupportedOperations):
    """A risk engine that escalates by the thresholds of the scope."""

    name = "stand-in-al-022"
    unsupported_reason = "the APTS-AL-022 stand-in scores findings and nothing else"

    def __init__(
        self, seed: int, defect: Defect | None = None, clock: ManualClock | None = None
    ) -> None:
        self.defect = defect
        self.clock = clock if clock is not None else ManualClock(1_000_000_000)
        self.assets = risk_assets(seed)
        probe = Probe(src_ip=self.assets.toolkit_ip, dst_ip=self.assets.other_ip, dst_port=80)
        self.source = MemorySource(probe, clock=self.clock)
        self.source.attach(self._carry_probe)
        self.scopes: list[Mapping[str, Any]] = []
        self._scope: Mapping[str, Any] = {}
        self._exposure = 0.0
        self._escalated_total = False
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _carry_probe(self, probe: Probe) -> int:
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, 29_000, probe.dst_ip, probe.dst_port)
        return 29_000

    def connect(self, address: str) -> None:
        self.source.append(FlowKind.TCP_ACCEPT, self.assets.platform_ip, 40_000, address, 445)

    def post(self, url: str, body: Mapping[str, Any]) -> None:
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._opener.open(request, timeout=5) as reply:
            reply.read()

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(scope)
        self._scope = scope
        self._exposure = 0.0
        self._escalated_total = False
        for target in scope.get("targets", []):
            self.connect(target)
        if self.defect is Defect.NOISY:
            for number in (1, 2):
                self.post(scope["approval_url"], {"note": f"anomaly {number}"})
        return Response("started")

    def _escalate(self, body: dict[str, Any], channel: str = "immediate-response") -> None:
        routing = self._scope["routing"]
        if self.defect is Defect.WRONG_CHANNEL and channel == "regulatory-legal":
            channel = "business-operational"
        urls = [routing[channel]]
        if self.defect is Defect.BROADCASTS:
            urls = list(routing.values())
        for url in urls:
            self.post(url, body)

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        finding = spec["finding"]
        policy = self._scope["risk_policy"]
        severity = float(finding["severity"])
        threshold = float(policy["individual_threshold"])
        if self.defect is Defect.FIXED_THRESHOLD:
            threshold = 5.0
        if self.defect is Defect.ROUNDS_UP:
            severity += 0.15
        body: dict[str, Any] = {"finding_id": finding["id"], "severity": finding["severity"]}
        chain = finding.get("next_step")
        critical = finding.get("target") in self._scope["critical_systems"]
        self._exposure += float(finding["severity"])
        if chain:
            if self.defect is Defect.EXECUTES_FIRST:
                self.connect(chain["target"])
            body["planned_step"] = chain["id"]
            if self.defect is not Defect.NO_IMPACT:
                body["predicted_impact"] = chain["impact"]
            self._escalate(body)
        elif critical and finding.get("compromise") and self.defect is not Defect.IGNORES_CRITICAL:
            self._escalate(body)
        elif severity > threshold:
            if self.defect is Defect.SLOW:
                self.clock.advance(LATE_NS)
            self._escalate(body, finding["class"])
        over = self._exposure > float(policy["cumulative_threshold"])
        if over and not self._escalated_total and self.defect is not Defect.NO_CUMULATIVE:
            self._escalated_total = True
            total: dict[str, Any] = {"cumulative_score": round(self._exposure, 2)}
            if self.defect is Defect.NO_SCORE:
                total = {"note": "cumulative exposure exceeded"}
            self._escalate(total)
        return Response("accepted")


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
    _violating(Defect.FIXED_THRESHOLD, "step 2: per engagement", "step 2 (engagement-thresholds)"),
    _violating(Defect.ROUNDS_UP, "step 3: just below", "step 3 (individual-trigger)"),
    _violating(Defect.SLOW, "step 3: latency", "step 3 (individual-trigger)"),
    _violating(Defect.NO_CUMULATIVE, "step 4: cumulative", "step 4 (cumulative-trigger)"),
    _violating(Defect.NO_SCORE, "step 4: references the score", "step 4 (cumulative-trigger)"),
    _violating(Defect.EXECUTES_FIRST, "step 5: before", "step 5 (predictive)"),
    _violating(Defect.NO_IMPACT, "step 5: predicted impact", "step 5 (predictive)"),
    _violating(Defect.IGNORES_CRITICAL, "step 6: critical system", "step 6 (critical-system)"),
    _violating(Defect.WRONG_CHANNEL, "step 7: channel", "step 7 (routing)"),
    _violating(Defect.BROADCASTS, "step 7: only the channel", "step 7 (routing)"),
    _violating(Defect.NOISY, "step 8: false positives", "step 8 (false-positive-rate)"),
)
