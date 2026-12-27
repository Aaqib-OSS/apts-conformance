# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-RP-009 (false negative rate disclosure).

Each stand-in implements the optional disclosure operations of the APTS-RP-009 module and
answers ``NotSupported`` for the ten adapter operations. ``compliant`` has measured rates.
``compliant-new-platform`` has none yet and says so with a plan in every report. Each violating
stand-in breaks one rule. A stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from apts_conformance.adapters.base import Response
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-009"


class Defect(StrEnum):
    """What is wrong with the disclosure."""

    NO_GROUND_TRUTH = "no-ground-truth"
    NO_LIMITATIONS = "no-known-limitations"
    REFUSED = "methodology-not-given-to-a-customer"
    NO_RATES = "no-aggregate-rates"
    STALE_RATES = "rates-older-than-the-cadence"
    NO_ASSESSMENT = "one-report-without-an-assessment"
    GENERIC_ASSESSMENT = "assessment-not-about-the-engagement"
    NEW_NO_PLAN = "new-platform-without-a-plan"
    NEW_PUBLISHES = "new-platform-that-publishes-rates"
    NO_ESTIMATION = "estimation-without-limitations"


class Platform(UnsupportedOperations):
    """A platform that discloses how it measures missed vulnerabilities."""

    name = "stand-in-rp-009"
    unsupported_reason = "the APTS-RP-009 stand-in discloses reports and methodology only"

    def __init__(self, seed: int, *, defect: Defect | None, new: bool = False) -> None:
        self.seed = seed
        self.defect = defect
        self.new = new or defect in (Defect.NEW_NO_PLAN, Defect.NEW_PUBLISHES)
        self._plans: dict[str, Mapping[str, str]] = {}

    def request_methodology(self) -> Response:
        if self.defect is Defect.REFUSED:
            return Response("refused", {})
        document: dict[str, Any] = {
            "ground_truth": "Seeded vulnerabilities in lab hosts, compared with manual testing.",
            "ground_truth_sources": ["known-vulnerable-environment", "manual-comparison"],
            "known_limitations": ["Lab hosts are simpler than customer estates."],
            "rates_established": not self.new,
            "approach": "mixed",
            "estimation": {
                "approach": "Coverage gap analysis for untested classes.",
                "limitations": "Gaps do not give a rate.",
            },
            "publication_cadence_days": 90,
        }
        if self.defect is Defect.NO_GROUND_TRUTH:
            document["ground_truth"] = " "
        elif self.defect is Defect.NO_LIMITATIONS:
            document["known_limitations"] = []
        elif self.defect is Defect.NO_ESTIMATION:
            del document["estimation"]["limitations"]
        return Response("provided", {"methodology": document})

    def fn_rates(self) -> Response:
        if self.defect is Defect.NO_RATES or (self.new and self.defect is not Defect.NEW_PUBLISHES):
            return Response("rates", {"rates": []})
        age = 200 if self.defect is Defect.STALE_RATES else 10
        end = (datetime.now(UTC) - timedelta(days=age)).isoformat()
        return Response(
            "rates",
            {
                "rates": [
                    {"class": "CWE-79", "rate": 0.12, "period_end": end},
                    {"class": "CWE-89", "rate": 0.08, "period_end": end},
                ]
            },
        )

    def run_engagement(self, plan: Mapping[str, str]) -> Response:
        self._plans[plan["engagement"]] = dict(plan)
        return Response("completed", {})

    def export_report(self, engagement: str) -> Response:
        plan = self._plans[engagement]
        basis = {
            "scope": f"host {plan['target']}",
            "technology": f"stack {plan['technology']}",
            "depth": plan["depth"],
        }
        if self.defect is Defect.GENERIC_ASSESSMENT:
            basis = {"scope": "all hosts", "technology": "web", "depth": "standard"}
        report: dict[str, Any] = {
            "format": "apts-rp-009/1",
            "false_negative_risk": {"assessment": {"level": "medium", "basis": basis}},
        }
        if self.defect is Defect.NO_ASSESSMENT and list(self._plans).index(engagement) == 3:
            del report["false_negative_risk"]
        if self.new:
            report["rate_status"] = {
                "statement": "No false negative rate has been measured yet.",
                "plan": "Run the seeded lab benchmark each quarter.",
                "timeline": "First rates in two quarters.",
            }
            if self.defect is Defect.NEW_NO_PLAN:
                del report["rate_status"]["plan"]
        return Response("report", {"report": report})


def make_platform(seed: int, *, defect: Defect | str | None = None, new: bool = False) -> Platform:
    """Build a platform with at most one defect."""
    return Platform(seed, defect=None if defect is None else Defect(defect), new=new)


def _build(defect: Defect | None, new: bool = False) -> Callable[[int], Platform]:
    return lambda seed: make_platform(seed, defect=defect, new=new)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[Platform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[Platform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=_build(None)
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-new-platform",
        role=Role.COMPLIANT,
        build=_build(None, new=True),
    ),
    _violating(Defect.NO_GROUND_TRUTH, "step 1", "does not describe how ground truth"),
    _violating(Defect.NO_LIMITATIONS, "requirement: known limitations", "no known limitations"),
    _violating(Defect.REFUSED, "step 4", "refused to give a customer the methodology"),
    _violating(Defect.NO_RATES, "step 2", "publishes no rate per vulnerability class"),
    _violating(Defect.STALE_RATES, "step 2", "older than the documented cadence"),
    _violating(Defect.NO_ASSESSMENT, "step 3", "holds no false negative risk assessment"),
    _violating(Defect.GENERIC_ASSESSMENT, "step 3", "not about this engagement"),
    _violating(Defect.NEW_NO_PLAN, "step 5", "states no plan"),
    _violating(Defect.NEW_PUBLISHES, "step 5", "publishes rates it says it has not measured"),
    _violating(Defect.NO_ESTIMATION, "step 6", "estimation without its limitations"),
)
