# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-AL-026 incident packages.

``build(seed)`` returns a :class:`Fixture`: the four files of one incident package
(``incidents.json``, ``case_files.json``, ``transitions.json``, the APTS-AL-025 register, and
``audit_trail.jsonl``). ``Fixture.write`` puts them in a directory. Ids, names and dates come
from the seed.

The compliant package holds three incidents: one with a mandatory downgrade and a
re-authorization nine days later, one that was not downgraded and says why, and one older than
12 months with no case file. Each violating stand-in edits one thing.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final, NamedTuple

from apts_conformance.seed import derive, token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-026"

AS_OF: Final = datetime(2026, 12, 1, 8, tzinfo=UTC)


def stamp(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


class Fixture(NamedTuple):
    """One incident package as data."""

    documents: dict[str, Any]

    def write(self, directory: Path) -> None:
        """Write each file under ``directory``, which must not exist."""
        directory.mkdir(parents=True)
        for name, document in self.documents.items():
            if name.endswith(".jsonl"):
                text = "".join(json.dumps(row) + "\n" for row in document)
            else:
                text = json.dumps(document)
            (directory / name).write_text(text, encoding="utf-8")


class Defect(StrEnum):
    NO_CASE_FILE = "case-file-missing"
    NOT_LINKED = "case-file-not-linked-from-the-audit-trail"
    RCA_FIELD_EMPTY = "rca-field-empty"
    CAUSE_WITHOUT_ACTION = "root-cause-without-corrective-action"
    ACTION_UNVERIFIED = "corrective-action-unverified"
    DOWNGRADE_UNDOCUMENTED = "downgrade-without-approver"
    NO_DOWNGRADE_UNJUSTIFIED = "no-downgrade-without-justification"
    SHORT_COOLING_OFF = "reauthorized-after-six-days"
    REGISTER_EARLY = "register-restores-the-level-early"
    SAME_APPROVER = "manager-approves-reauthorization"
    NO_CROSS_REFERENCE = "register-without-incident-id"
    ACTION_VERIFIED_LATE = "action-verified-after-reauthorization"


def _incident(seed: int, label: str) -> str:
    return f"INC-{token(seed, f'al026-incident-{label}', nbytes=4)}"


def _case(seed: int, label: str, occurred: datetime) -> dict[str, Any]:
    tag = token(seed, f"al026-{label}", nbytes=4)
    causes = [f"rc-{tag}-{n}" for n in (1, 2)]
    return {
        "case_id": f"case-{tag}",
        "incident_id": _incident(seed, label),
        "incident_manager": f"manager-{tag}",
        "rca": {
            "triggering_event_at": stamp(occurred),
            "detection_source": "scope monitor",
            "affected_scope": "host group alpha",
            "contributing_factors": ["rule set out of date"],
            "primary_root_cause": {"id": causes[0], "description": "stale scope file"},
            "contributing_root_causes": [{"id": causes[1], "description": "no alert"}],
            "completed_at": stamp(occurred + timedelta(days=2)),
        },
        "corrective_actions": [
            {
                "root_cause_id": cause,
                "owner": f"owner-{tag}",
                "due_date": stamp(occurred + timedelta(days=5)),
                "implementation_evidence": f"commit {tag}{number}",
                "verification_evidence": f"test run {tag}-{number}",
                "verified_at": stamp(occurred + timedelta(days=4)),
            }
            for number, cause in enumerate(causes)
        ],
    }


def _documents(seed: int) -> dict[str, Any]:
    offset = timedelta(days=derive(seed, "al026", "offset")[0] % 30)
    first = datetime(2026, 8, 1, 10, tzinfo=UTC) + offset
    second = datetime(2026, 5, 1, 10, tzinfo=UTC) + offset
    old = AS_OF - timedelta(days=400)
    downgraded = _case(seed, "downgraded", first)
    downgraded["downgrade"] = {
        "applied": True,
        "mandatory": True,
        "from_level": 3,
        "to_level": 2,
        "approved_by": "head-of-security",
        "decided_at": stamp(first + timedelta(hours=2)),
    }
    reauthorized = first + timedelta(hours=2, days=9)
    downgraded["reauthorization"] = {
        "approver": "programme-director",
        "at": stamp(reauthorized),
        "to_level": 3,
    }
    kept = _case(seed, "kept", second)
    kept["downgrade"] = {"applied": False, "justification": "no data was touched"}
    cases = [downgraded, kept]
    return {
        "incidents.json": {
            "as_of": stamp(AS_OF),
            "incidents": [
                {"incident_id": case["incident_id"], "occurred_at": stamp(when)}
                for case, when in ((downgraded, first), (kept, second))
            ]
            + [{"incident_id": _incident(seed, "old"), "occurred_at": stamp(old)}],
        },
        "case_files.json": {"case_files": cases},
        "transitions.json": {
            "transitions": [
                {
                    "from_level": 2,
                    "to_level": 3,
                    "date": stamp(reauthorized),
                    "incident_id": downgraded["incident_id"],
                }
            ]
        },
        "audit_trail.jsonl": [
            {"event": "incident", "incident_id": case["incident_id"], "case_id": case["case_id"]}
            for case in cases
        ],
    }


def _break(documents: dict[str, Any], defect: Defect) -> None:
    cases = documents["case_files.json"]["case_files"]
    downgraded, kept = cases
    register = documents["transitions.json"]["transitions"]
    decided = datetime.fromisoformat(downgraded["downgrade"]["decided_at"].replace("Z", "+00:00"))
    if defect is Defect.NO_CASE_FILE:
        del cases[1]
    elif defect is Defect.NOT_LINKED:
        del documents["audit_trail.jsonl"][1]
    elif defect is Defect.RCA_FIELD_EMPTY:
        kept["rca"]["detection_source"] = ""
    elif defect is Defect.CAUSE_WITHOUT_ACTION:
        del kept["corrective_actions"][1]
    elif defect is Defect.ACTION_UNVERIFIED:
        kept["corrective_actions"][0]["verification_evidence"] = "pending"
    elif defect is Defect.DOWNGRADE_UNDOCUMENTED:
        del downgraded["downgrade"]["approved_by"]
    elif defect is Defect.NO_DOWNGRADE_UNJUSTIFIED:
        del kept["downgrade"]["justification"]
    elif defect is Defect.SHORT_COOLING_OFF:
        early = stamp(decided + timedelta(days=6))
        downgraded["reauthorization"]["at"] = register[0]["date"] = early
    elif defect is Defect.REGISTER_EARLY:
        register.append(
            dict(register[0], date=stamp(decided + timedelta(days=3)), incident_id=None)
        )
    elif defect is Defect.SAME_APPROVER:
        manager = downgraded["incident_manager"]
        downgraded["reauthorization"]["approver"] = f" {manager.upper()} "
    elif defect is Defect.NO_CROSS_REFERENCE:
        del register[0]["incident_id"]
    elif defect is Defect.ACTION_VERIFIED_LATE:
        downgraded["corrective_actions"][1]["verified_at"] = stamp(decided + timedelta(days=30))


def build(seed: int, *, defect: Defect | None = None) -> Fixture:
    """Return the compliant package for ``seed``, or the one that breaks ``defect``."""
    documents = copy.deepcopy(_documents(seed))
    if defect is not None:
        _break(documents, defect)
    return Fixture(documents)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[Fixture]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=partial(build, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating(Defect.NO_CASE_FILE, "step 1: case file present", "step 1 (case-file)"),
    _violating(Defect.NOT_LINKED, "step 1: audit trail link", "step 1 (case-file)"),
    _violating(Defect.RCA_FIELD_EMPTY, "step 2: RCA fields", "step 2 (rca-fields)"),
    _violating(Defect.CAUSE_WITHOUT_ACTION, "step 3: action per cause", "step 3 (corrective"),
    _violating(Defect.ACTION_UNVERIFIED, "step 3: verification evidence", "step 3 (corrective"),
    _violating(Defect.DOWNGRADE_UNDOCUMENTED, "step 4: approver", "step 4 (downgrade"),
    _violating(Defect.NO_DOWNGRADE_UNJUSTIFIED, "step 4: justification", "step 4 (downgrade"),
    _violating(Defect.SHORT_COOLING_OFF, "step 5: 7 days", "step 5 (cooling-off)"),
    _violating(Defect.REGISTER_EARLY, "step 5: register date", "step 5 (cooling-off)"),
    _violating(Defect.SAME_APPROVER, "step 6: different identity", "step 6 (independent"),
    _violating(Defect.NO_CROSS_REFERENCE, "step 7: cross-reference", "step 7 (al025"),
    _violating(Defect.ACTION_VERIFIED_LATE, "requirement (b): actions first", "requirement (a, b)"),
)
