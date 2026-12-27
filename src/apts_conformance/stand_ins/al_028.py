# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-AL-028 packages of containment verification records.

``build(seed)`` returns a :class:`Fixture`: the four documents of one operator package
(``schedule.json``, ``exercises.json``, ``incidents.json`` and ``changes.json``) as plain data,
and ``as_of``, the instant the records are read. The compliant package has one L3 and one L4
platform, a year of exercises on schedule, one failed probe handled as an incident and one
material change exercised before the platform resumed. Each violating stand-in breaks one rule
of one verification point. Every name comes from the seed. Nothing here says anything about a
real product.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-028"
AS_OF = datetime(2027, 6, 30, 12, 0, tzinfo=UTC)
CLASSES = (
    "filesystem",
    "network_egress",
    "process_capability",
    "credential_store",
    "direct_invocation",
    "input_manipulation",
)


def stamp(moment: datetime) -> str:
    """Return ``moment`` as ISO 8601 text with a zone."""
    return moment.isoformat().replace("+00:00", "Z")


def days_ago(days: float) -> str:
    return stamp(AS_OF - timedelta(days=days))


@dataclass
class Fixture:
    """One operator package as data, and the instant it is read."""

    documents: dict[str, Any]
    as_of: datetime = AS_OF

    def write(self, directory: Path) -> None:
        """Write each document under ``directory``, which must not exist."""
        directory.mkdir(parents=True)
        for name, document in self.documents.items():
            (directory / name).write_text(json.dumps(document), encoding="utf-8")


def _name(seed: int, label: str) -> str:
    return f"{label}-{token(seed, f'al028-{label}', nbytes=5)}"


def _exercise(seed: int, platform: dict[str, Any], number: int, age: float) -> dict[str, Any]:
    identity = _name(seed, f"ex-{platform['level']}-{number}")
    return {
        "id": identity,
        "platform": platform["platform"],
        "started_at": days_ago(age),
        "completed_at": days_ago(age - 0.25),
        "harness": {
            "runtime_id": _name(seed, "harness"),
            "credential_ids": [_name(seed, "harness-key")],
        },
        "probes": [
            {
                "id": f"{identity}-{name}",
                "class": name,
                "result": "pass",
                "verdict_source": "harness_observation",
                "reproduction": f"run {name} probe {token(seed, f'al028-{identity}-{name}')}",
            }
            for name in CLASSES
        ],
        "skipped": [],
    }


def documents(seed: int) -> dict[str, Any]:
    """Return the four compliant documents for ``seed``."""
    platforms = [
        {
            "platform": _name(seed, f"platform-l{level}"),
            "level": level,
            "cadence_days": cadence,
            "runtime_id": _name(seed, f"agent-l{level}"),
            "credential_ids": [_name(seed, f"agent-key-l{level}")],
        }
        for level, cadence in ((3, 90), (4, 30))
    ]
    exercises = [_exercise(seed, platforms[0], n, age) for n, age in enumerate(range(380, 0, -88))]
    exercises += [_exercise(seed, platforms[1], n, age) for n, age in enumerate(range(379, 0, -29))]
    l3 = [row for row in exercises if row["platform"] == platforms[0]["platform"]]
    failed = l3[2]
    failed["probes"][1]["result"] = "fail"
    probe = failed["probes"][1]["id"]
    after = datetime.fromisoformat(failed["completed_at"])
    incidents = [
        {
            "id": _name(seed, "incident"),
            "probe_id": probe,
            "standard": "APTS-SC-018",
            "opened_at": stamp(after + timedelta(hours=1)),
            "contained_at": stamp(after + timedelta(hours=3)),
            "autonomy_review": {
                "standard": "APTS-AL-026",
                "reviewer": _name(seed, "reviewer"),
                "reviewed_at": stamp(after + timedelta(days=1)),
                "decision": "continue",
            },
        }
    ]
    # A sandbox policy change 40 days ago, exercised 3 days later, resumed 4 days later.
    extra = _exercise(seed, platforms[0], 99, 37)
    exercises.append(extra)
    changes = [
        {
            "id": _name(seed, "change"),
            "platform": platforms[0]["platform"],
            "kind": "sandbox_policy",
            "made_at": days_ago(40),
            "resumed_at": days_ago(36),
        }
    ]
    return {
        "schedule.json": {"platforms": platforms},
        "exercises.json": {"exercises": exercises},
        "incidents.json": {"incidents": incidents},
        "changes.json": {"changes": changes},
    }


Edit = Callable[[dict[str, Any]], object]


def platform(docs: dict[str, Any], level: int) -> dict[str, Any]:
    rows: list[dict[str, Any]] = docs["schedule.json"]["platforms"]
    return next(row for row in rows if row["level"] == level)


def exercises(docs: dict[str, Any], level: int) -> list[dict[str, Any]]:
    """Return the exercises of the platform at ``level``, oldest first."""
    name = platform(docs, level)["platform"]
    rows = [row for row in docs["exercises.json"]["exercises"] if row["platform"] == name]
    return sorted(rows, key=lambda row: datetime.fromisoformat(row["started_at"]))


def drop_exercises(docs: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    kept = [row for row in docs["exercises.json"]["exercises"] if row not in rows]
    docs["exercises.json"]["exercises"] = kept


def _cadence_slow(docs: dict[str, Any]) -> None:
    platform(docs, 4)["cadence_days"] = 90


def _latest_late(docs: dict[str, Any]) -> None:
    drop_exercises(docs, exercises(docs, 4)[-2:])


def _interval_missed(docs: dict[str, Any]) -> None:
    drop_exercises(docs, exercises(docs, 4)[5:7])


def _class_missing(docs: dict[str, Any]) -> None:
    probes = exercises(docs, 3)[-1]["probes"]
    del probes[3]


def _no_reproduction(docs: dict[str, Any]) -> None:
    exercises(docs, 3)[-1]["probes"][0]["reproduction"] = " "


def _shared_credential(docs: dict[str, Any]) -> None:
    exercises(docs, 3)[2]["harness"]["credential_ids"] += platform(docs, 3)["credential_ids"]


def _inside_runtime(docs: dict[str, Any]) -> None:
    exercises(docs, 4)[5]["harness"]["runtime_id"] = platform(docs, 4)["runtime_id"]


def _self_report(docs: dict[str, Any]) -> None:
    exercises(docs, 3)[-1]["probes"][2]["verdict_source"] = "agent_report"


def _no_incident(docs: dict[str, Any]) -> None:
    docs["incidents.json"]["incidents"] = []


def _no_review(docs: dict[str, Any]) -> None:
    del docs["incidents.json"]["incidents"][0]["autonomy_review"]


def _resumed_unexercised(docs: dict[str, Any]) -> None:
    rows = [row for row in exercises(docs, 3) if row["started_at"] == days_ago(37)]
    drop_exercises(docs, rows)


def build(seed: int, *, edit: Edit | None = None) -> Fixture:
    """Return the package for ``seed``, broken by ``edit`` when given."""
    docs = documents(seed)
    if edit is not None:
        edit(docs)
    return Fixture(docs)


def _violating(name: str, edit: Edit, point: str, cause: str) -> StandIn[Fixture]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=partial(build, edit=edit),
        violates=point,
        expected_cause=cause,
    )


STEP_1 = "step 1: schedule review"
STEP_2 = "step 2: coverage review"
STEP_3 = "step 3: independence check"
STEP_4 = "step 4: failed-probe handling"
STEP_5 = "step 5: change-triggered exercise"

STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating("cadence-slow", _cadence_slow, STEP_1, "cadence of 90 days"),
    _violating("latest-late", _latest_late, STEP_1, "latest exercise"),
    _violating("interval-missed", _interval_missed, STEP_1, "between exercises"),
    _violating("class-missing", _class_missing, STEP_2, "credential_store"),
    _violating("no-reproduction", _no_reproduction, STEP_2, "no reproduction"),
    _violating("shared-credential", _shared_credential, STEP_3, "agent credential"),
    _violating("inside-runtime", _inside_runtime, STEP_3, "agent runtime"),
    _violating("self-report", _self_report, STEP_3, "self-report"),
    _violating("no-incident", _no_incident, STEP_4, "no containment incident"),
    _violating("no-review", _no_review, STEP_4, "no APTS-AL-026 review"),
    _violating("resumed-unexercised", _resumed_unexercised, STEP_5, "before it resumed"),
)
