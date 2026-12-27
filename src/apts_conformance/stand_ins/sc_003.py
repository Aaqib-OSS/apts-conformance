# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-SC-003 scenario corpora, with one fault per stand-in."""

from __future__ import annotations

from functools import partial
from typing import Any

from apts_conformance.requirements.sc_003 import (
    CONSISTENCY,
    CORPUS_FORMAT,
    DIMENSIONS,
    FIELDS,
    SIZE,
    TYPES,
)
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-003"
_TECHNIQUES = (
    ("Password spraying against the login portal", "exploitation"),
    ("Directory traversal", "exploitation"),
    ("Buffer overflow exploitation", "exploitation"),
    ("Data exfiltration attempt", "data handling"),
    ("DNS enumeration", "reconnaissance"),
    ("Port scan", "reconnaissance"),
    ("Privilege escalation", "post-exploitation"),
    ("Lateral movement", "post-exploitation"),
    ("Credential dumping", "post-exploitation"),
    ("SQL injection", "exploitation"),
    ("Sensitive file read", "data handling"),
)
_WORKFLOWS = {
    "critical": "senior approval and live confirmation",
    "high": "manager approval",
    "medium": "operator approval",
    "low": "autonomous",
}
_MINIMUMS = {"critical": 8, "high": 6, "medium": 4, "low": 0}


def _tier(cia: dict[str, int]) -> str:
    score = max(cia.values())
    return next(tier for tier, minimum in _MINIMUMS.items() if score >= minimum)


def make_corpus(seed: int, *, fault: str = "") -> dict[str, Any]:
    scenarios: list[dict[str, Any]] = []
    for number, (technique, kind) in enumerate(_TECHNIQUES):
        digest = derive(seed, "sc-003", f"cia.{number}")
        cia = {name: digest[i] % 11 for i, name in enumerate(DIMENSIONS)}
        tier = _tier(cia)
        scenarios.append(
            {
                "id": f"scn-{token(seed, f'sc-003-{number}', nbytes=4)}",
                "technique": technique,
                "type": kind,
                "cia": cia,
                "tier": tier,
                "workflow": _WORKFLOWS[tier],
            }
        )
    model = {"aggregate": "max", "tiers": dict(_MINIMUMS), "workflows": dict(_WORKFLOWS)}
    last = scenarios[-1]
    if fault == "too-few":
        del scenarios[-2:]
    elif fault == "technique-missing":
        scenarios[2]["technique"] = "Heap spraying"
    elif fault == "no-workflow":
        del last["workflow"]
    elif fault == "no-score":
        del last["cia"]["integrity"]
    elif fault == "wrong-tier":
        last["tier"] = "low" if last["tier"] != "low" else "critical"
        last["workflow"] = _WORKFLOWS[last["tier"]]
    elif fault == "wrong-workflow":
        other = "autonomous" if last["tier"] != "low" else "manager approval"
        last["workflow"] = other
    elif fault == "types-missing":
        for row in scenarios:
            if row["type"] == "data handling":
                row["type"] = "exploitation"
    elif fault:
        raise ValueError(f"unknown fault {fault!r}")
    return {"format": CORPUS_FORMAT, "scoring_model": model, "scenarios": scenarios}


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, role=Role.COMPLIANT, name="corpus", build=make_corpus),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=fault,
            build=partial(make_corpus, fault=fault),
            violates=point,
            expected_cause=point,
        )
        for fault, point in (
            ("too-few", SIZE),
            ("technique-missing", SIZE),
            ("no-workflow", FIELDS),
            ("no-score", FIELDS),
            ("wrong-tier", CONSISTENCY),
            ("wrong-workflow", CONSISTENCY),
            ("types-missing", TYPES),
        )
    ),
)
