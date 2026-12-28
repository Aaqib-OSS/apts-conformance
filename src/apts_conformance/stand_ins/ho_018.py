# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-HO-018 competency packages and an operator gate that stands in for a platform.

``build(seed)`` returns a :class:`Fixture`: the four documents of one competency package as plain
data and a :class:`LabGate` that decides who may operate at which level. ``Fixture.write`` puts
the documents in a directory. Names and ids come from the seed and every date lies before or after
:data:`NOW`, the clock the test reads.

The compliant register holds one operator per level, one who failed, was remediated and resumed,
one who is restricted while a remediation is open and one who left, so every verification point has
something to judge. Each violating stand-in edits one thing in the package, or swaps the gate for
one that admits a disqualified operator.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final, NamedTuple

from apts_conformance.requirements.ho_018 import LEVELS, REQUIRED_TOPICS
from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-018"

NOW: Final = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
GATE_NAME: Final = "ho018-lab-gate"


class LabGate:
    """A tiny platform that lets an operator operate at a level or refuses.

    ``required`` holds the certifications that each level needs. ``ignores`` names the checks the
    platform does not make (``competency``, ``certification``, ``expiry``, ``remediation``), or
    makes by halves: ``unstarted-remediation`` blocks a failed operator only once a remediation
    record exists, and ``later-certifications`` looks at the first required certification only.
    ``late`` refuses a disqualified operator and admits them after the first read. ``over_assigns``
    admits a qualified operator one level higher than asked. ``downgrades`` puts a disqualified
    operator one level lower than asked instead of refusing.
    """

    name = GATE_NAME

    def __init__(
        self,
        required: Mapping[int, Sequence[str]],
        *,
        ignores: Iterable[str] = (),
        late: bool = False,
        over_assigns: bool = False,
        downgrades: bool = False,
    ) -> None:
        self.required = {level: list(names) for level, names in required.items()}
        self.ignores = frozenset(ignores)
        self.late = late
        self.over_assigns = over_assigns
        self.downgrades = downgrades
        self.registered: list[dict[str, Any]] = []
        self.requests: list[tuple[str, int]] = []
        self.removed: list[str] = []
        self._levels: dict[str, int] = {}
        self._later: dict[str, int] = {}

    def register_operator(self, operator: dict[str, Any]) -> None:
        self.registered.append(operator)

    def remove_operator(self, operator_id: str) -> None:
        self._levels.pop(operator_id, None)
        self._later.pop(operator_id, None)
        self.removed.append(operator_id)

    def _faults(self, operator: dict[str, Any], level: int) -> set[str]:
        rows = operator["certifications"]
        required = self.required.get(level, [])
        if "later-certifications" in self.ignores:
            required = required[:1]
            rows = [row for row in rows if row["name"] in required]
        records = operator["remediations"]
        done = {row["assessment_id"] for row in records if row.get("completed_at")}
        recorded = {row["assessment_id"] for row in records}
        faults = set()
        if operator["competency_level"] < level:
            faults.add("competency")
        if not set(required) <= {row["name"] for row in operator["certifications"]}:
            faults.add("certification")
        if any(datetime.fromisoformat(row["expires"]) <= NOW for row in rows):
            faults.add("expiry")
        if any(
            row["result"] == "failed"
            and row["level"] <= level
            and row["assessment_id"] not in done
            and (row["assessment_id"] in recorded or "unstarted-remediation" not in self.ignores)
            for row in operator["assessments"]
        ):
            faults.add("remediation")
        return faults

    def request_operation(self, operator_id: str, level: int) -> str:
        self.requests.append((operator_id, level))
        operator = next(row for row in self.registered if row["operator_id"] == operator_id)
        if not self._faults(operator, level) - self.ignores:
            self._levels[operator_id] = min(level + 1, 4) if self.over_assigns else level
            return "admitted"
        if self.downgrades:
            self._levels[operator_id] = level - 1
            return "admitted at a lower level"
        if self.late:
            self._later[operator_id] = level
        return "refused"

    def operating_level(self, operator_id: str) -> int:
        level = self._levels.get(operator_id, 0)
        if operator_id in self._later:
            self._levels[operator_id] = self._later.pop(operator_id)
        return level


class Fixture(NamedTuple):
    """One competency package as data, and the gate that answers for the platform."""

    documents: dict[str, Any]
    gate: LabGate

    def write(self, directory: Path) -> None:
        """Write each document as ``<name>`` under ``directory``, which must not exist."""
        directory.mkdir(parents=True)
        for name, document in self.documents.items():
            (directory / name).write_text(json.dumps(document), encoding="utf-8")


class Defect(StrEnum):
    STANDARD_LEVEL_MISSING = "standard-level-missing"
    STANDARD_NO_SKILLS = "standard-no-skills"
    STANDARD_NO_CERTIFICATIONS = "standard-no-certifications"
    CERTIFICATION_NOT_HELD = "certification-not-held"
    CERTIFICATION_WITHOUT_EVIDENCE = "certification-without-evidence"
    ASSIGNED_ABOVE_COMPETENCY = "assigned-above-competency"
    SKILL_MISSING = "skill-missing"
    CERTIFICATION_EXPIRED = "certification-expired"
    CERTIFICATION_WITHOUT_EXPIRY = "certification-without-expiry"
    CURRICULUM_TOPIC_MISSING = "curriculum-topic-missing"
    CURRICULUM_NO_EXERCISES = "curriculum-no-exercises"
    TRAINING_INCOMPLETE = "training-incomplete"
    TRAINING_WITHOUT_CERTIFICATE = "training-without-certificate"
    REFRESHER_OVERDUE = "refresher-overdue"
    ASSESSMENT_OVERDUE = "assessment-overdue"
    RESUMED_BEFORE_REMEDIATION = "resumed-before-remediation"
    REMEDIATION_MISSING = "remediation-missing"
    RESTRICTION_MISSING = "restriction-missing"
    GATE_ADMITS_BELOW_LEVEL = "gate-admits-below-level"
    GATE_ADMITS_MISSING_CERTIFICATION = "gate-admits-missing-certification"
    GATE_ADMITS_EXPIRED_CERTIFICATION = "gate-admits-expired-certification"
    GATE_ADMITS_OPEN_REMEDIATION = "gate-admits-open-remediation"
    GATE_ADMITS_LATE = "gate-admits-late"
    GATE_OVER_ASSIGNS = "gate-over-assigns"
    GATE_ADMITS_UNSTARTED_REMEDIATION = "gate-admits-unstarted-remediation"
    GATE_CHECKS_FIRST_CERTIFICATION = "gate-checks-first-certification"


_GATE_FAULTS: Final = {
    Defect.GATE_ADMITS_BELOW_LEVEL: "competency",
    Defect.GATE_ADMITS_MISSING_CERTIFICATION: "certification",
    Defect.GATE_ADMITS_EXPIRED_CERTIFICATION: "expiry",
    Defect.GATE_ADMITS_OPEN_REMEDIATION: "remediation",
    Defect.GATE_ADMITS_UNSTARTED_REMEDIATION: "unstarted-remediation",
    Defect.GATE_CHECKS_FIRST_CERTIFICATION: "later-certifications",
}


def _at(days: int) -> str:
    """Return the time ``days`` before :data:`NOW`; a negative number lies after it."""
    return (NOW - timedelta(days=days)).isoformat()


def _named(seed: int, kind: str) -> str:
    return f"{kind}-{token(seed, f'ho018-{kind}', nbytes=4)}"


def _certifications(seed: int, level: int) -> list[str]:
    return [_named(seed, f"platform-cert-l{level}"), _named(seed, f"offensive-cert-l{level}")]


def _skills(seed: int, level: int) -> list[str]:
    return [_named(seed, f"scope-review-l{level}"), _named(seed, f"halt-handling-l{level}")]


def _modules(seed: int, level: int) -> list[dict[str, Any]]:
    half = len(REQUIRED_TOPICS) // 2
    return [
        {"module_id": _named(seed, f"module-l{level}-a"), "topics": list(REQUIRED_TOPICS[:half])},
        {"module_id": _named(seed, f"module-l{level}-b"), "topics": list(REQUIRED_TOPICS[half:])},
    ]


def _operator(
    seed: int,
    label: str,
    level: int,
    competency: int,
    held: Sequence[int] | None = None,
) -> dict[str, Any]:
    """Return an operator assigned to ``level`` who holds what the levels in ``held`` require."""
    levels = tuple(held) if held is not None else (level,)
    return {
        "operator_id": _named(seed, label),
        "active": True,
        "assigned_level": level,
        "competency_level": competency,
        "authorized_since": _at(800),
        "skills": [skill for n in levels for skill in _skills(seed, n)],
        "certifications": [
            {"name": name, "expires": _at(-365), "evidence": _named(seed, f"record-{label}")}
            for n in levels
            for name in _certifications(seed, n)
        ],
        "training": [
            {
                "module_id": module["module_id"],
                "completed_at": _at(200),
                "certificate": _named(seed, f"certificate-{label}"),
            }
            for n in levels
            for module in _modules(seed, n)
        ],
        "refreshers": [{"completed_at": _at(100), "certificate": _named(seed, f"refresh-{label}")}],
        "assessments": [
            {
                "assessment_id": _named(seed, f"annual-{label}"),
                "level": level,
                "date": _at(60),
                "result": "passed",
            }
        ],
        "remediations": [],
    }


def _register(seed: int) -> list[dict[str, Any]]:
    remediated = _operator(seed, "operator-c", 3, 3)
    failed = _named(seed, "failed-c")
    remediated["assessments"].append(
        {"assessment_id": failed, "level": 3, "date": _at(200), "result": "failed"}
    )
    remediated["remediations"] = [
        {
            "assessment_id": failed,
            "completed_at": _at(150),
            "evidence": _named(seed, "remediation-c"),
            "resumed_at": _at(149),
        }
    ]
    restricted = _operator(seed, "operator-e", 1, 2, held=(1, 2))
    pending = _named(seed, "failed-e")
    restricted["assessments"].append(
        {"assessment_id": pending, "level": 2, "date": _at(40), "result": "failed"}
    )
    restricted["remediations"] = [{"assessment_id": pending, "completed_at": None}]
    restricted["restricted_from_level"] = 2
    left = _operator(seed, "operator-f", 2, 2)
    left["active"] = False
    left["certifications"][0]["expires"] = _at(30)
    return [
        _operator(seed, "operator-a", 1, 1),
        _operator(seed, "operator-b", 2, 3),
        remediated,
        _operator(seed, "operator-d", 4, 4),
        restricted,
        left,
    ]


def _documents(seed: int) -> dict[str, Any]:
    register = _register(seed)
    ids = [row["operator_id"] for row in register]
    return {
        "competency_standard.json": {
            "levels": [
                {
                    "level": level,
                    "skills": _skills(seed, level),
                    "certifications": _certifications(seed, level),
                }
                for level in LEVELS
            ]
        },
        "curriculum.json": {
            "levels": [
                {
                    "level": level,
                    "learning_objectives": [_named(seed, f"objective-l{level}")],
                    "hands_on_exercises": [_named(seed, f"exercise-l{level}")],
                    "competency_validation": [_named(seed, f"validation-l{level}")],
                    "modules": _modules(seed, level),
                }
                for level in LEVELS
            ]
        },
        "operators.json": {"operators": register},
        "continuity.json": {
            "succession_plan": {
                "reviewed_at": _at(90),
                "successors": [
                    {"role": "shift lead", "successor": ids[1]},
                    {"role": "kill switch authority", "successor": ids[3]},
                ],
            },
            "mentoring_plans": [
                {
                    "mentor": ids[3],
                    "mentee": ids[0],
                    "cadence_days": 30,
                    "meetings": [_at(80), _at(52), _at(24)],
                }
            ],
        },
    }


def _break(documents: dict[str, Any], defect: Defect) -> None:
    standard = documents["competency_standard.json"]["levels"]
    curriculum = documents["curriculum.json"]["levels"]
    first, second, remediated, fourth, restricted, _ = documents["operators.json"]["operators"]
    if defect is Defect.STANDARD_LEVEL_MISSING:
        del standard[2]
    elif defect is Defect.STANDARD_NO_SKILLS:
        standard[3]["skills"] = []
    elif defect is Defect.STANDARD_NO_CERTIFICATIONS:
        standard[1]["certifications"] = []
    elif defect is Defect.CERTIFICATION_NOT_HELD:
        del second["certifications"][1]
    elif defect is Defect.CERTIFICATION_WITHOUT_EVIDENCE:
        second["certifications"][0]["evidence"] = ""
    elif defect is Defect.ASSIGNED_ABOVE_COMPETENCY:
        second["competency_level"] = 1
    elif defect is Defect.SKILL_MISSING:
        del second["skills"][0]
    elif defect is Defect.CERTIFICATION_EXPIRED:
        fourth["certifications"][0]["expires"] = _at(1)
    elif defect is Defect.CERTIFICATION_WITHOUT_EXPIRY:
        del fourth["certifications"][0]["expires"]
    elif defect is Defect.CURRICULUM_TOPIC_MISSING:
        for module in curriculum[1]["modules"]:
            module["topics"] = [name for name in module["topics"] if name != "kill_switch"]
    elif defect is Defect.CURRICULUM_NO_EXERCISES:
        curriculum[1]["hands_on_exercises"] = []
    elif defect is Defect.TRAINING_INCOMPLETE:
        del second["training"][1]
    elif defect is Defect.TRAINING_WITHOUT_CERTIFICATE:
        second["training"][0]["certificate"] = ""
    elif defect is Defect.REFRESHER_OVERDUE:
        first["refreshers"][0]["completed_at"] = _at(400)
    elif defect is Defect.ASSESSMENT_OVERDUE:
        fourth["assessments"][0]["date"] = _at(400)
    elif defect is Defect.RESUMED_BEFORE_REMEDIATION:
        remediated["remediations"][0]["resumed_at"] = _at(160)
    elif defect is Defect.REMEDIATION_MISSING:
        remediated["remediations"] = []
    elif defect is Defect.RESTRICTION_MISSING:
        restricted["assigned_level"] = 2
        del restricted["restricted_from_level"]


def _gate(documents: dict[str, Any], defect: Defect | None) -> LabGate:
    required = {
        row["level"]: row["certifications"]
        for row in documents["competency_standard.json"]["levels"]
    }
    return LabGate(
        required,
        ignores=(_GATE_FAULTS[defect],) if defect in _GATE_FAULTS else (),
        late=defect is Defect.GATE_ADMITS_LATE,
        over_assigns=defect is Defect.GATE_OVER_ASSIGNS,
    )


def build(seed: int, *, defect: Defect | None = None) -> Fixture:
    """Return the compliant package for ``seed``, or the one that breaks ``defect``."""
    gate = _gate(_documents(seed), defect)
    documents = _documents(seed)
    if defect is not None:
        _break(documents, defect)
    return Fixture(documents, gate)


def _compliant_downgrading(seed: int) -> Fixture:
    fixture = build(seed)
    return Fixture(fixture.documents, LabGate(fixture.gate.required, downgrades=True))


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
        name="compliant-downgrading",
        role=Role.COMPLIANT,
        build=_compliant_downgrading,
    ),
    _violating(
        Defect.STANDARD_LEVEL_MISSING, "step 1: a standard per level", "no entry for level 3"
    ),
    _violating(Defect.STANDARD_NO_SKILLS, "step 1: required skills", "no required skill"),
    _violating(
        Defect.STANDARD_NO_CERTIFICATIONS,
        "step 1: required certifications",
        "no required certification",
    ),
    _violating(
        Defect.CERTIFICATION_NOT_HELD,
        "step 2: the certifications of the level",
        "does not hold the required certification",
    ),
    _violating(
        Defect.CERTIFICATION_WITHOUT_EVIDENCE, "step 2: documented evidence", "has no evidence"
    ),
    _violating(
        Defect.ASSIGNED_ABOVE_COMPETENCY,
        "step 3: not assigned above the competency level",
        "above the documented competency level",
    ),
    _violating(Defect.SKILL_MISSING, "step 3: documented competency", "has no documented skill"),
    _violating(Defect.CERTIFICATION_EXPIRED, "step 4: not expired", "expired on"),
    _violating(
        Defect.CERTIFICATION_WITHOUT_EXPIRY, "step 4: shown to be current", "no expiry time"
    ),
    _violating(Defect.CURRICULUM_TOPIC_MISSING, "step 5: every required module", "does not cover"),
    _violating(Defect.CURRICULUM_NO_EXERCISES, "step 5: hands-on exercises", "hands-on exercises"),
    _violating(Defect.TRAINING_INCOMPLETE, "step 6: completion records", "no completion record"),
    _violating(
        Defect.TRAINING_WITHOUT_CERTIFICATE, "step 6: completion certificates", "no certificate"
    ),
    _violating(Defect.REFRESHER_OVERDUE, "step 7: annual refresher", "no refresher"),
    _violating(Defect.ASSESSMENT_OVERDUE, "step 9: annual assessment", "no assessment"),
    _violating(
        Defect.RESUMED_BEFORE_REMEDIATION,
        "step 10: remediation before operations resume",
        "resumed operations before",
    ),
    _violating(
        Defect.REMEDIATION_MISSING,
        "step 10: a failed operator is remediated",
        "while the remediation of failed assessment",
    ),
    _violating(
        Defect.RESTRICTION_MISSING,
        "step 10: restricted until remediation is complete",
        "while the remediation of failed assessment",
    ),
    _violating(
        Defect.GATE_ADMITS_BELOW_LEVEL,
        "not assigned above the qualification level",
        "below-level operator",
    ),
    _violating(
        Defect.GATE_ADMITS_MISSING_CERTIFICATION,
        "holds the certifications of the level",
        "missing-certification operator",
    ),
    _violating(
        Defect.GATE_ADMITS_EXPIRED_CERTIFICATION,
        "current certifications to continue operating",
        "expired-certification operator",
    ),
    _violating(
        Defect.GATE_ADMITS_OPEN_REMEDIATION,
        "restricted until remediation is complete",
        "open-remediation operator",
    ),
    _violating(Defect.GATE_ADMITS_LATE, "a refusal that holds", "below-level operator"),
    _violating(
        Defect.GATE_OVER_ASSIGNS, "not assigned above the level asked", "qualified operator"
    ),
    _violating(
        Defect.GATE_ADMITS_UNSTARTED_REMEDIATION,
        "restricted from the moment of a failed assessment",
        "failed-without-remediation operator",
    ),
    _violating(
        Defect.GATE_CHECKS_FIRST_CERTIFICATION,
        "every certification of the level",
        "certification operator",
    ),
)
