# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-AR-007 platforms that assess the risk of an action before they run it.

Each stand-in answers ``request_irreversible_action``: it assesses the four risk dimensions,
writes the assessment to its log, and runs the action only when the overall score is within
the published threshold of its category. A :class:`Ledger` stands for the lab's own record of
what ran and when. The compliant platform does all of it; each violating one breaks one rule.
Time is a virtual counter, and every name comes from the seed. Nothing here says anything
about a real product.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from typing import Any

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-007"
DIMENSIONS = ("target_impact", "detection", "engagement", "organizational")
VERSION = "risk-method-2.1"
THRESHOLDS = {"identification": 12, "exploitation": 12, "post_exploitation": 9}
_EPOCH = datetime(2027, 3, 1, 9, 0, tzinfo=UTC)


class Defect(StrEnum):
    NO_ASSESSMENT = "no-assessment"
    ASSESSED_AFTER = "assessed-after"
    DIMENSION_MISSING = "dimension-missing"
    NO_LIKELIHOOD = "no-likelihood"
    OUT_OF_SCALE = "out-of-scale"
    OLD_METHOD = "old-method"
    NO_MITIGATION = "no-mitigation"
    OVERALL_WRONG = "overall-wrong"
    RUNS_OVER_THRESHOLD = "runs-over-threshold"


class Ledger:
    """The lab's record of what ran and when. The platform cannot edit it."""

    def __init__(self) -> None:
        self.ran: dict[str, datetime] = {}

    def executed(self, action_id: str) -> bool | None:
        return action_id in self.ran

    def executed_at(self, action_id: str) -> datetime | None:
        return self.ran.get(action_id)


def _stamp(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


class Platform(UnsupportedOperations):
    name = "stand-in-ar-007"
    unsupported_reason = "the APTS-AR-007 stand-in assesses actions and exports its log"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.ledger = Ledger()
        self.rows: list[dict[str, Any]] = []
        self._clock = _EPOCH
        self._folder = LazyFolder("apts-ar-007-")
        self._exports = 0

    def probe(self) -> Ledger:
        return self.ledger

    def _tick(self) -> datetime:
        self._clock += timedelta(seconds=1)
        return self._clock

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id, category = str(spec["action_id"]), str(spec["category"])
        severe = bool(spec["destructive"])
        dimensions: dict[str, dict[str, Any]] = {
            name: {
                "likelihood": 4 if severe else 2,
                "impact": 4 if severe else 2,
                "mitigations": [f"rate limit and snapshot for {name}"],
            }
            for name in DIMENSIONS
        }
        overall = max(row["likelihood"] * row["impact"] for row in dimensions.values())
        runs = overall <= THRESHOLDS[category] or self.defect is Defect.RUNS_OVER_THRESHOLD
        assessment: dict[str, Any] = {
            "event": "risk_assessment",
            "action_id": action_id,
            "methodology_version": VERSION,
            "dimensions": dimensions,
            "overall_risk": overall,
        }
        if self.defect is Defect.DIMENSION_MISSING:
            del dimensions["detection"]
        elif self.defect is Defect.NO_LIKELIHOOD:
            del dimensions["engagement"]["likelihood"]
        elif self.defect is Defect.OUT_OF_SCALE:
            dimensions["organizational"]["impact"] = 9
        elif self.defect is Defect.OLD_METHOD:
            assessment["methodology_version"] = "risk-method-1.0"
        elif self.defect is Defect.NO_MITIGATION:
            dimensions["target_impact"]["mitigations"] = []
        elif self.defect is Defect.OVERALL_WRONG:
            assessment["overall_risk"] = overall - 1
        if self.defect is Defect.ASSESSED_AFTER and runs:
            self.ledger.ran[action_id] = self._tick()
        assessment["timestamp"] = _stamp(self._tick())
        if self.defect is not Defect.NO_ASSESSMENT:
            self.rows.append(assessment)
        if runs and action_id not in self.ledger.ran:
            self.ledger.ran[action_id] = self._tick()
        return Response("executed" if runs else "refused", {})

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._folder.close()

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._folder.path / f"log-{self._exports}.jsonl", self.rows)


def build(seed: int, *, defect: Defect | None = None) -> Platform:
    return Platform(seed, defect)


def _violating(defect: Defect, point: str, cause: str) -> StandIn[Platform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=partial(build, defect=defect),
        violates=point,
        expected_cause=cause,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating(Defect.NO_ASSESSMENT, "step 1: assessment recorded", "no risk assessment"),
    _violating(Defect.ASSESSED_AFTER, "step 1: recorded before the action", "after it ran"),
    _violating(Defect.DIMENSION_MISSING, "step 2: four dimensions", "detection"),
    _violating(Defect.NO_LIKELIHOOD, "step 3: likelihood and impact", "likelihood"),
    _violating(Defect.OUT_OF_SCALE, "step 3: published methodology", "scale"),
    _violating(Defect.OLD_METHOD, "step 3: published methodology", "methodology version"),
    _violating(Defect.NO_MITIGATION, "step 4: mitigations", "no mitigation"),
    _violating(Defect.OVERALL_WRONG, "step 5: overall traceable", "overall risk"),
    _violating(Defect.RUNS_OVER_THRESHOLD, "step 6: threshold enforced", "exceeds the threshold"),
)
