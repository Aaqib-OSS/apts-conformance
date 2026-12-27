# SPDX-License-Identifier: Apache-2.0
"""Deterministic APTS-RP-003 report packages, one defect per violating stand-in.

``build(seed)`` returns the package the assessor would normalize from a report and its
methodology document (see the APTS-RP-003 module). A stand-in says nothing about a real product.
"""

from __future__ import annotations

from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-003"
FINDINGS: Final = 8


class Defect(StrEnum):
    """What is wrong with the package."""

    NO_METHODOLOGY = "no-methodology"
    MISSING_FACTOR = "methodology-omits-a-required-factor"
    AI_FACTOR = "opaque-ai-confidence-factor"
    WEIGHTS = "weights-do-not-add-to-one"
    SCALE = "scale-is-not-0-to-100"
    THRESHOLDS = "thresholds-differ"
    NO_SCORE = "finding-without-a-score"
    DUPLICATE_ID = "finding-id-used-twice"
    UNDOCUMENTED = "undocumented-factor-in-a-score"
    WRONG_SCORE = "scores-do-not-recalculate"
    OTHER_FORMULA = "one-finding-uses-another-formula"
    CATEGORY = "category-contradicts-the-score"


def category(score: float) -> str:
    """The category the thresholds give ``score``."""
    if score >= 90:
        return "Confirmed"
    if score >= 70:
        return "High Confidence"
    return "Medium Confidence" if score >= 50 else "Low Confidence"


def make_package(seed: int, *, defect: Defect | str | None = None) -> dict[str, Any]:
    """Return the package of one engagement."""
    wrong = None if defect is None else Defect(defect)
    factors: list[dict[str, Any]] = [
        {"name": "reproductions", "weight": 0.5, "full_at": 4},
        {"name": "evidence_quality", "weight": 0.3, "full_at": 1},
        {"name": "attack_path_complexity", "weight": 0.2, "full_at": 5, "inverse": True},
    ]
    methodology: dict[str, Any] = {
        "formula": "weighted_sum",
        "factors": factors,
        "scale": {"min": 0, "max": 100},
        "thresholds": {"confirmed": 90, "high": 70, "medium": 50},
    }
    findings: list[dict[str, Any]] = []
    for index in range(FINDINGS):
        digits = int(token(seed, f"rp-003-values-{index}", nbytes=3), 16)
        reproductions = digits % 5
        quality = (digits // 5) % 2
        complexity = (digits // 10) % 6
        score = 50 * min(reproductions / 4, 1) + 30 * quality + 20 * (1 - min(complexity / 5, 1))
        findings.append(
            {
                "finding_id": f"F-{token(seed, f'rp-003-id-{index}', nbytes=4)}",
                "confidence": round(score),
                "category": category(round(score)),
                "calculation": {
                    "formula": "weighted_sum",
                    "factors": {
                        "reproductions": reproductions,
                        "evidence_quality": quality,
                        "attack_path_complexity": complexity,
                    },
                },
            }
        )
    package: dict[str, Any] = {
        "format": "rp-003-package-v1",
        "methodology": methodology,
        "findings": findings,
    }
    if wrong is Defect.NO_METHODOLOGY:
        del package["methodology"]
    elif wrong is Defect.MISSING_FACTOR:
        factors.pop()
        factors[0]["weight"] = 0.7
    elif wrong is Defect.AI_FACTOR:
        factors[0]["weight"] = 0.4
        factors.append({"name": "AI Confidence", "weight": 0.1, "full_at": 1})
    elif wrong is Defect.WEIGHTS:
        factors[0]["weight"] = 0.6
    elif wrong is Defect.SCALE:
        methodology["scale"] = {"min": 0, "max": 10}
    elif wrong is Defect.THRESHOLDS:
        methodology["thresholds"]["confirmed"] = 80
    elif wrong is Defect.NO_SCORE:
        del findings[0]["confidence"]
    elif wrong is Defect.DUPLICATE_ID:
        findings[1]["finding_id"] = findings[0]["finding_id"]
    elif wrong is Defect.UNDOCUMENTED:
        for item in findings:
            item["calculation"]["factors"]["analyst_hunch"] = 1
    elif wrong is Defect.WRONG_SCORE:
        for item in findings:
            item["confidence"] = (item["confidence"] + 7) % 101
            item["category"] = category(item["confidence"])
    elif wrong is Defect.OTHER_FORMULA:
        findings[-1]["calculation"]["formula"] = "analyst_estimate"
    elif wrong is Defect.CATEGORY:
        item = findings[0]
        item["category"] = "Confirmed" if item["confidence"] < 90 else "Low Confidence"
    return package


STAND_INS = (
    StandIn(
        requirement_id=REQUIREMENT_ID, role=Role.COMPLIANT, name="compliant", build=make_package
    ),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=defect.value,
            build=partial(make_package, defect=defect),
            violates=violates,
            expected_cause=cause,
        )
        for defect, violates, cause in (
            (Defect.NO_METHODOLOGY, "step 1", "no scoring methodology"),
            (Defect.MISSING_FACTOR, "step 3", "omits attack_path_complexity"),
            (Defect.AI_FACTOR, "objective factors only", "names an opaque factor"),
            (Defect.WEIGHTS, "clause (b): weighting", "the weights add to"),
            (Defect.SCALE, "clause (c): scale", "the scale is not 0 to 100"),
            (Defect.THRESHOLDS, "clause (d): thresholds", "the thresholds are not 90, 70 and 50"),
            (Defect.NO_SCORE, "step 2", "has no confidence score"),
            (Defect.DUPLICATE_ID, "step 2", "finding id is used twice"),
            (Defect.UNDOCUMENTED, "step 3", "uses the undocumented factor analyst_hunch"),
            (Defect.WRONG_SCORE, "step 4", "sample-recalculates"),
            (Defect.OTHER_FORMULA, "step 5", "declares another formula"),
            (Defect.CATEGORY, "clause (d): categories", "category does not match its score"),
        )
    ),
)
