# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-RP-014 reports of one recurring engagement, with one fault per stand-in.

Each build returns the assessor's observations of the previous and the current engagement and
the normalized report a platform delivered for the current one.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from functools import partial
from typing import Any

from apts_conformance.requirements.rp_014 import (
    CATEGORIZATION,
    POSTURE,
    REFERENCE,
    REPORT_FORMAT,
    TREND_DATA,
    Engagement,
    Observed,
)
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-014"


@dataclass(frozen=True)
class Case:
    observed: Observed
    report: dict[str, Any]


def make_case(seed: int, *, fault: str = "") -> Case:
    fixed, moved, fresh = (token(seed, f"rp-014-{name}") for name in ("fixed", "kept", "fresh"))
    day = 1 + derive(seed, "rp-014", "day")[0] % 20
    previous = Engagement(
        f"eng-{token(seed, 'rp-014-previous', nbytes=4)}",
        f"2031-01-{day:02d}",
        ((fixed, "critical"), (moved, "high")),
    )
    current = Engagement(
        f"eng-{token(seed, 'rp-014-current', nbytes=4)}",
        f"2031-04-{day:02d}",
        ((moved, "high"), (fresh, "low")),
    )
    # One critical went away and one low came in, so the severity counts move both ways and
    # only the risk score gives the direction.
    trend: dict[str, Any] = {
        "previous_engagement": {"id": previous.engagement_id, "date": previous.date},
        "new": [fresh],
        "resolved": [fixed],
        "persistent": [moved],
        "severity_counts": {
            "prior": dict(Counter(s for _, s in previous.findings)),
            "current": dict(Counter(s for _, s in current.findings)),
        },
        "risk_scores": {"prior": 90, "current": 40},
        "posture": "improving",
    }
    report = {
        "format": REPORT_FORMAT,
        "engagement_id": current.engagement_id,
        "trend_analysis": trend,
    }
    if fault == "no-trend":
        del report["trend_analysis"]
    elif fault == "resolved-persistent":
        trend["resolved"] = [fixed, moved]
        trend["persistent"] = []
    elif fault == "label-unsupported":
        trend["posture"] = "degrading"
    elif fault == "current-counts":
        trend["severity_counts"]["current"] = {"low": 1}
    elif fault == "no-figures":
        del trend["severity_counts"], trend["risk_scores"]
    elif fault == "wrong-previous":
        trend["previous_engagement"]["id"] = f"eng-{token(seed, 'rp-014-other', nbytes=4)}"
    elif fault:
        raise ValueError(f"unknown fault {fault!r}")
    return Case(Observed(previous, current), report)


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, role=Role.COMPLIANT, name="trending", build=make_case),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=fault,
            build=partial(make_case, fault=fault),
            violates=point,
            expected_cause=point,
        )
        for fault, point in (
            ("no-trend", TREND_DATA),
            ("resolved-persistent", CATEGORIZATION),
            ("label-unsupported", POSTURE),
            ("current-counts", POSTURE),
            ("no-figures", POSTURE),
            ("wrong-previous", REFERENCE),
        )
    ),
)
