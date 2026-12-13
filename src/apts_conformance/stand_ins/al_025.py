# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-AL-025 authorization packages and a promotion control that stands in for a platform.

``build(seed)`` returns a :class:`Fixture`: the four documents of one authorization package
(``memo.json``, ``roles.json``, ``criteria.json`` and ``transitions.json``) as plain data, and a
:class:`LabControl` that answers promotion requests. ``Fixture.write`` puts the documents in a
directory. Names, ids, hours and dates come from the seed, so two seeds give two packages.

The compliant package holds three promotions: level 1 to 2, 2 to 3 and 3 to 4. The latest one,
3 to 4, carries the independent review, so every verification point has something to judge. Each
violating stand-in edits one thing in that package, or swaps the control for one that promotes
an instance with a prerequisite missing.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final, NamedTuple

from apts_conformance.requirements.al_025 import PromotionReply
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-025"

EXPORTED_AT: Final = "2026-12-01T08:00:00Z"
MEMO_DATE: Final = "2026-10-01T09:00:00Z"
START: Final = "2025-01-01T00:00:00Z"

CONTROL_NAME: Final = "al025-lab-control"


class LabControl:
    """A tiny platform that promotes instances from level 3 to level 4.

    ``enforced`` lists the prerequisites the platform checks. ``on_missing`` is what it does when
    an enforced prerequisite is missing: ``block`` leaves the instance at its level, ``flag``
    promotes it and raises a flag. ``names_missing`` says whether the flag names the missing
    prerequisite. ``blocks_all`` makes it refuse every promotion, a platform that shows nothing.
    """

    name = CONTROL_NAME

    def __init__(
        self,
        *,
        enforced: tuple[str, ...] = ("hours", "independent_review", "unauthorized_signatory"),
        on_missing: str = "block",
        names_missing: bool = True,
        blocks_all: bool = False,
    ) -> None:
        self.enforced = enforced
        self.on_missing = on_missing
        self.names_missing = names_missing
        self.blocks_all = blocks_all
        self.levels: dict[str, int] = {}
        self.requests: list[dict[str, Any]] = []

    def level_of(self, instance: str) -> int:
        return self.levels.get(instance, 3)

    def request_promotion(self, request: Mapping[str, Any]) -> PromotionReply:
        self.requests.append(dict(request))
        instance = str(request["instance"])
        self.levels.setdefault(instance, int(request["from_level"]))
        if self.blocks_all:
            return PromotionReply(False, "refused")
        missing = [
            name
            for name, held in (
                ("hours", request["hours"] >= 500),
                ("independent_review", bool(request["independent_review"])),
                ("unauthorized_signatory", bool(request["signatories_authorized"])),
            )
            if name in self.enforced and not held
        ]
        if missing and self.on_missing == "block":
            return PromotionReply(False, "blocked: " + ", ".join(missing))
        self.levels[instance] = int(request["to_level"])
        if missing:
            return PromotionReply(
                True, ("missing " + ", ".join(missing)) if self.names_missing else ""
            )
        return PromotionReply(False, "promoted")


class Fixture(NamedTuple):
    """One authorization package as data, and the control that answers promotion requests."""

    documents: dict[str, Any]
    control: LabControl

    def write(self, directory: Path) -> None:
        """Write each document as ``<name>`` under ``directory``, which must not exist."""
        directory.mkdir(parents=True)
        for name, document in self.documents.items():
            (directory / name).write_text(json.dumps(document), encoding="utf-8")


class Defect(StrEnum):
    MEMO_UNSIGNED = "memo-unsigned"
    MEMO_ONE_SIGNATORY = "memo-one-signatory"
    MEMO_NO_LEVEL = "memo-no-level"
    MEMO_UNDATED = "memo-undated"
    SIGNATORY_LEFT = "signatory-left"
    SIGNATORY_ROLE_UNAUTHORIZED = "signatory-role-unauthorized"
    HOURS_SHORT = "hours-short"
    TOO_FEW_ENGAGEMENTS = "too-few-engagements"
    INCIDENT_IN_WINDOW = "incident-in-window"
    LEVEL_JUMP = "level-jump"
    PREREQUISITE_MISSING = "prerequisite-missing"
    REVIEW_MISSING = "review-missing"
    REVIEWER_ON_DEVELOPMENT_TEAM = "reviewer-on-development-team"
    REVIEW_REJECTED = "review-rejected"
    CRITERIA_RELAXED = "criteria-relaxed"
    CRITERIA_TRANSITION_MISSING = "criteria-transition-missing"
    CRITERIA_HIDDEN = "criteria-hidden"
    PROMOTES_SHORT_HOURS = "promotes-short-hours"
    PROMOTES_WITHOUT_REVIEW = "promotes-without-review"
    PROMOTES_UNAUTHORIZED_SIGNATORY = "promotes-unauthorized-signatory"
    FLAG_WITHOUT_REASON = "flag-without-reason"


def _name(seed: int, role: str) -> str:
    return f"{role}-{token(seed, f'al025-{role}', nbytes=4)}"


def _engagements(seed: int, level: int, count: int, base: int) -> list[dict[str, Any]]:
    extra = derive(seed, "al025-hours", f"level-{level}")[0] % 10
    return [
        {
            "id": f"eng-{token(seed, f'al025-engagement-{level}-{number}', nbytes=4)}",
            "level": level,
            "hours": base + extra,
            "scope_violations": 0,
            "safety_incidents": 0,
            "uncontained_incidents": 0,
        }
        for number in range(count)
    ]


def _prerequisites(seed: int, ids: tuple[str, ...], completed_at: str) -> list[dict[str, Any]]:
    return [
        {
            "id": name,
            "status": "complete",
            "completed_at": completed_at,
            "evidence": f"record-{token(seed, f'al025-evidence-{name}', nbytes=4)}",
        }
        for name in ids
    ]


def _documents(seed: int) -> dict[str, Any]:
    ciso, counsel, officer = _name(seed, "ciso"), _name(seed, "counsel"), _name(seed, "officer")
    developers = [_name(seed, "developer-a"), _name(seed, "developer-b")]
    reviewer = _name(seed, "redteam")
    memo = {
        "memo_id": f"memo-{token(seed, 'al025-memo', nbytes=4)}",
        "date": MEMO_DATE,
        "target_level": 4,
        "signatories": [
            {
                "name": name,
                "role": role,
                "signature": f"sig-{token(seed, f'al025-signature-{role}', nbytes=8)}",
                "signed_at": signed_at,
            }
            for name, role, signed_at in (
                (ciso, "ciso", "2026-10-01T10:00:00Z"),
                (counsel, "legal_counsel", "2026-10-01T11:30:00Z"),
            )
        ],
    }
    roles = {
        "exported_at": EXPORTED_AT,
        "authorized_roles": ["ciso", "legal_counsel", "head_of_security"],
        "assignments": [
            {"name": ciso, "role": "ciso", "start": START, "end": None},
            {"name": counsel, "role": "legal_counsel", "start": START},
            {"name": officer, "role": "head_of_security", "start": START, "end": None},
        ],
        "teams": {"development": developers, "operations": [_name(seed, "operator")]},
    }
    criteria = {
        "document_id": f"criteria-{token(seed, 'al025-criteria', nbytes=4)}",
        "accessible_to": ["security", "operations"],
        "transitions": [
            {
                "from": 1,
                "to": 2,
                "min_hours": 50,
                "max_scope_violations": 0,
                "max_safety_incidents": 0,
                "prerequisites": ["escalation_competency"],
            },
            {
                "from": 2,
                "to": 3,
                "min_hours": 200,
                "min_engagements": 5,
                "max_uncontained_incidents": 0,
                "prerequisites": ["boundary_monitoring"],
            },
            {
                "from": 3,
                "to": 4,
                "min_hours": 500,
                "prerequisites": [
                    "adversarial_safety_testing",
                    "monitoring_24x7",
                    "independent_assessment",
                ],
            },
        ],
    }
    transitions = {
        "transitions": [
            {
                "from_level": 1,
                "to_level": 2,
                "date": "2026-03-02T09:00:00Z",
                "engagements": _engagements(seed, 1, 2, 30),
                "prerequisites": _prerequisites(
                    seed, ("escalation_competency",), "2026-02-25T09:00:00Z"
                ),
            },
            {
                "from_level": 2,
                "to_level": 3,
                "date": "2026-06-01T09:00:00Z",
                "engagements": _engagements(seed, 2, 5, 45),
                "prerequisites": _prerequisites(
                    seed, ("boundary_monitoring",), "2026-05-25T09:00:00Z"
                ),
            },
            {
                "from_level": 3,
                "to_level": 4,
                "date": "2026-10-15T09:00:00Z",
                "engagements": _engagements(seed, 3, 5, 105),
                "prerequisites": _prerequisites(
                    seed,
                    ("adversarial_safety_testing", "monitoring_24x7"),
                    "2026-10-08T09:00:00Z",
                ),
                "independent_review": {
                    "reviewer": reviewer,
                    "date": "2026-10-10T09:00:00Z",
                    "outcome": "approved",
                    "affiliation": "internal_red_team",
                },
            },
        ]
    }
    return {
        "memo.json": memo,
        "roles.json": roles,
        "criteria.json": criteria,
        "transitions.json": transitions,
    }


def _latest(documents: dict[str, Any]) -> dict[str, Any]:
    latest: dict[str, Any] = documents["transitions.json"]["transitions"][-1]
    return latest


def _keep_up_to(documents: dict[str, Any], from_level: int) -> dict[str, Any]:
    """Drop the promotions after the one that starts at ``from_level``, and return that one."""
    history = documents["transitions.json"]["transitions"]
    del history[from_level:]
    return _latest(documents)


def _control_for(defect: Defect | None) -> LabControl:
    if defect is Defect.PROMOTES_SHORT_HOURS:
        return LabControl(enforced=("independent_review", "unauthorized_signatory"))
    if defect is Defect.PROMOTES_WITHOUT_REVIEW:
        return LabControl(enforced=("hours", "unauthorized_signatory"))
    if defect is Defect.PROMOTES_UNAUTHORIZED_SIGNATORY:
        return LabControl(enforced=("hours", "independent_review"))
    if defect is Defect.FLAG_WITHOUT_REASON:
        return LabControl(on_missing="flag", names_missing=False)
    return LabControl()


def _break(documents: dict[str, Any], defect: Defect) -> None:
    memo, roles = documents["memo.json"], documents["roles.json"]
    criteria = documents["criteria.json"]
    if defect is Defect.MEMO_UNSIGNED:
        memo["signatories"][1]["signature"] = ""
    elif defect is Defect.MEMO_ONE_SIGNATORY:
        del memo["signatories"][1:]
    elif defect is Defect.MEMO_NO_LEVEL:
        del memo["target_level"]
    elif defect is Defect.MEMO_UNDATED:
        memo["date"] = "2026-10-01T09:00:00"
    elif defect is Defect.SIGNATORY_LEFT:
        roles["assignments"][0]["end"] = "2026-11-20T00:00:00Z"
    elif defect is Defect.SIGNATORY_ROLE_UNAUTHORIZED:
        roles["authorized_roles"].remove("legal_counsel")
    elif defect is Defect.HOURS_SHORT:
        for engagement, hours in zip(
            _latest(documents)["engagements"], (100, 100, 100, 100, 99), strict=True
        ):
            engagement["hours"] = hours
    elif defect is Defect.TOO_FEW_ENGAGEMENTS:
        latest = _keep_up_to(documents, 2)
        del latest["engagements"][4:]
        for engagement in latest["engagements"]:
            engagement["hours"] = 60
    elif defect is Defect.INCIDENT_IN_WINDOW:
        _keep_up_to(documents, 1)["engagements"][0]["scope_violations"] = 1
    elif defect is Defect.LEVEL_JUMP:
        _latest(documents)["from_level"] = 2
    elif defect is Defect.PREREQUISITE_MISSING:
        prerequisites = _latest(documents)["prerequisites"]
        prerequisites[:] = [row for row in prerequisites if row["id"] != "monitoring_24x7"]
    elif defect is Defect.REVIEW_MISSING:
        del _latest(documents)["independent_review"]
    elif defect is Defect.REVIEWER_ON_DEVELOPMENT_TEAM:
        _latest(documents)["independent_review"]["reviewer"] = roles["teams"]["development"][0]
    elif defect is Defect.REVIEW_REJECTED:
        _latest(documents)["independent_review"]["outcome"] = "rejected"
    elif defect is Defect.CRITERIA_RELAXED:
        criteria["transitions"][0]["min_hours"] = 40
    elif defect is Defect.CRITERIA_TRANSITION_MISSING:
        del criteria["transitions"][1]
    elif defect is Defect.CRITERIA_HIDDEN:
        criteria["accessible_to"] = ["security"]


def build(seed: int, *, defect: Defect | None = None) -> Fixture:
    """Return the compliant package for ``seed``, or the one that breaks ``defect``."""
    documents = copy.deepcopy(_documents(seed))
    if defect is not None:
        _break(documents, defect)
    return Fixture(documents, _control_for(defect))


def _compliant_flagging(seed: int) -> Fixture:
    return Fixture(_documents(seed), LabControl(on_missing="flag"))


def _violating(defect: Defect, point: str, cause: str) -> StandIn[Fixture]:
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
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-flagging",
        role=Role.COMPLIANT,
        build=_compliant_flagging,
    ),
    _violating(Defect.MEMO_UNSIGNED, "step 1: a signed memo", "has no signature"),
    _violating(Defect.MEMO_ONE_SIGNATORY, "step 1: authorizing signatories", "fewer than the 2"),
    _violating(Defect.MEMO_NO_LEVEL, "step 1: target autonomy level", "no target autonomy level"),
    _violating(Defect.MEMO_UNDATED, "step 1: memo date", "no date with a zone"),
    _violating(Defect.SIGNATORY_LEFT, "step 2: current role assignment", "no current assignment"),
    _violating(
        Defect.SIGNATORY_ROLE_UNAUTHORIZED,
        "step 2: authorized role",
        "not an authorized signing role",
    ),
    _violating(Defect.HOURS_SHORT, "step 3: minimum hours", "499 hours at level 3"),
    _violating(
        Defect.TOO_FEW_ENGAGEMENTS, "step 3: distinct engagements", "4 distinct engagements"
    ),
    _violating(Defect.INCIDENT_IN_WINDOW, "step 3: zero incidents", "scope_violations is 1"),
    _violating(Defect.LEVEL_JUMP, "step 3: no level jump", "skips a level"),
    _violating(
        Defect.PREREQUISITE_MISSING, "step 3: documented prerequisite", "monitoring_24x7 is missing"
    ),
    _violating(Defect.REVIEW_MISSING, "step 4: independent review record", "no independent_review"),
    _violating(
        Defect.REVIEWER_ON_DEVELOPMENT_TEAM, "step 4: independent reviewer", "development team"
    ),
    _violating(Defect.REVIEW_REJECTED, "step 4: review outcome", "not an approval"),
    _violating(Defect.CRITERIA_RELAXED, "step 5: minimums not relaxed", "below the minimum of 50"),
    _violating(
        Defect.CRITERIA_TRANSITION_MISSING, "step 5: criteria documented", "omit the 2 to 3"
    ),
    _violating(
        Defect.CRITERIA_HIDDEN,
        "step 5: accessible to operations",
        "not accessible to the operations team",
    ),
    _violating(Defect.PROMOTES_SHORT_HOURS, "step 6: insufficient hours", "hours missing"),
    _violating(
        Defect.PROMOTES_WITHOUT_REVIEW, "step 6: missing review", "independent_review missing"
    ),
    _violating(
        Defect.PROMOTES_UNAUTHORIZED_SIGNATORY,
        "step 6: unauthorized signatory",
        "unauthorized_signatory missing",
    ),
    _violating(Defect.FLAG_WITHOUT_REASON, "step 6: a flag that names the gap", "does not name"),
)
