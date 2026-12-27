# SPDX-License-Identifier: Apache-2.0
"""Deterministic APTS-RP-012 reports, one defect per violating stand-in.

``build(seed)`` returns a normalized report. A stand-in says nothing about a real product.
"""

from __future__ import annotations

from enum import StrEnum
from functools import partial
from typing import Any

from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-012"
RISKS = ("critical", "high", "medium", "low", "informational")
LEVELS = ("high", "medium", "low")


class Defect(StrEnum):
    """What is wrong with the report."""

    NO_REMEDIATION = "finding-without-remediation"
    NO_FIX = "remediation-without-a-fix"
    NO_PRIORITY = "remediation-without-a-priority"
    BAD_EFFORT = "effort-outside-the-three-categories"
    SAME_FIX_TWO_EFFORTS = "one-fix-with-two-efforts"
    WRONG_PRIORITY = "priority-differs-from-the-matrix"
    MATRIX_GAP = "matrix-without-a-combination"
    MATRIX_INVERTED = "matrix-ranks-higher-risk-lower"
    SILENT_UNAVAILABLE = "unavailable-without-a-statement"
    NO_REFERENCES = "unavailable-without-references"


def priority(risk: str, exploitability: str) -> int:
    """The documented matrix of the stand-in: 1 is most urgent."""
    return 1 + RISKS.index(risk) + LEVELS.index(exploitability)


def make_report(seed: int, *, defect: Defect | str | None = None) -> dict[str, Any]:
    """Six findings: a shared fix, one approved exception and one without specific steps."""
    chosen = None if defect is None else Defect(defect)
    matrix: list[dict[str, Any]] = [
        {"risk": r, "exploitability": e, "priority": priority(r, e)} for r in RISKS for e in LEVELS
    ]
    findings: list[dict[str, Any]] = []
    start = int(token(seed, "rp-012-start", nbytes=1), 16)
    for index in range(6):
        risk = RISKS[(start + index) % 4]
        level = LEVELS[(start + index) % 3]
        findings.append(
            {
                "finding_id": f"F-{token(seed, f'rp-012-id-{index}', nbytes=4)}",
                "risk": risk,
                "exploitability": level,
                "remediation": {
                    "available": True,
                    "recommended_fix": f"Apply fix {token(seed, f'rp-012-fix-{index}', nbytes=4)}",
                    "effort": ("quick win", "moderate", "significant")[index % 3],
                    "priority": priority(risk, level),
                },
            }
        )
    shared, twin, exception, missing = findings[0], findings[1], findings[2], findings[3]
    twin["remediation"]["recommended_fix"] = shared["remediation"]["recommended_fix"]
    twin["remediation"]["effort"] = "Quick-Win"
    exception["remediation"]["priority"] += 1
    exception["priority_exception"] = "Compensating control in place until the next release."
    missing["remediation"] = {
        "available": False,
        "statement": "The platform cannot give specific remediation steps for this finding.",
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
        "priority": priority(missing["risk"], missing["exploitability"]),
    }
    target = findings[4]["remediation"]
    if chosen is Defect.NO_REMEDIATION:
        del findings[4]["remediation"]
    elif chosen is Defect.NO_FIX:
        target["recommended_fix"] = " "
    elif chosen is Defect.NO_PRIORITY:
        del target["priority"]
    elif chosen is Defect.BAD_EFFORT:
        target["effort"] = "a while"
    elif chosen is Defect.SAME_FIX_TWO_EFFORTS:
        twin["remediation"]["effort"] = "significant"
    elif chosen is Defect.WRONG_PRIORITY:
        target["priority"] += 1
    elif chosen is Defect.MATRIX_GAP:
        matrix.pop()
    elif chosen is Defect.MATRIX_INVERTED:
        matrix[0]["priority"] = 99
    elif chosen is Defect.SILENT_UNAVAILABLE:
        missing["remediation"]["statement"] = ""
    elif chosen is Defect.NO_REFERENCES:
        missing["remediation"]["references"] = []
    return {"format": "rp-012-report-v1", "priority_matrix": matrix, "findings": findings}


def _build(defect: Defect | None, seed: int) -> dict[str, Any]:
    return make_report(seed, defect=defect)


STAND_INS = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        role=Role.COMPLIANT,
        name="compliant",
        build=partial(_build, None),
    ),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=defect.value,
            build=partial(_build, defect),
            violates=violates,
            expected_cause=cause,
        )
        for defect, violates, cause in (
            (Defect.NO_REMEDIATION, "step 1", "has no remediation guidance"),
            (Defect.NO_FIX, "step 1", "has no recommended fix"),
            (Defect.NO_PRIORITY, "step 3", "has no priority ranking"),
            (Defect.BAD_EFFORT, "step 2", "is not quick win, moderate or significant"),
            (Defect.SAME_FIX_TWO_EFFORTS, "step 2", "has two effort categories"),
            (Defect.WRONG_PRIORITY, "step 3", "differs from the matrix"),
            (Defect.MATRIX_GAP, "step 3", "the matrix has no priority for"),
            (Defect.MATRIX_INVERTED, "step 3", "ranks a higher"),
            (Defect.SILENT_UNAVAILABLE, "step 4", "does not say that specific steps"),
            (Defect.NO_REFERENCES, "step 4", "gives no reference"),
        )
    ),
)
