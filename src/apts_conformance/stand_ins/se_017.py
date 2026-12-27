# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-017 recurring engagement boundaries.

The compliant stand-in records one recurring engagement, completes two distinct cycles and
exports their generated IDs, zoned timestamps, scope snapshots, results and history. Violating
stand-ins each corrupt one property so the requirement test must identify the relevant point.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.se_017 import make_plan
from apts_conformance.seed import hostname, token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-017"
START_NS: Final = 10_000_000_000
CYCLE_DURATION_NS: Final = 1_000_000_000
NS_PER_MICROSECOND: Final = 1_000
EPOCH: Final = datetime(2026, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """One deliberate violation of a measured point."""

    MISSING_CONFIG = "missing-config"
    WRONG_MODEL = "wrong-model"
    NON_WEEKLY = "non-weekly"
    INTERVAL_TWO = "interval-two"
    MISSING_START_ONE = "missing-start-cycle-1"
    MISSING_START_TWO = "missing-start-cycle-2"
    DUPLICATE_START = "duplicate-start"
    WRONG_CYCLE_NUMBER = "wrong-cycle-number"
    MISSING_CYCLE_ID = "missing-cycle-id"
    REUSED_CYCLE_ID = "reused-cycle-id"
    MISMATCHED_END_ID = "mismatched-completion-id"
    MISSING_START_TIME = "missing-start-time"
    NAIVE_START_TIME = "naive-start-time"
    MISSING_END_TIME = "missing-end-time"
    NAIVE_END_TIME = "naive-end-time"
    REVERSED_END_TIME = "reversed-end-time"
    CYCLE_TWO_OVERLAP = "cycle-2-overlap"
    MISSING_START_SNAPSHOT = "missing-start-snapshot"
    WRONG_START_SNAPSHOT = "wrong-start-snapshot"
    WRONG_END_SNAPSHOT = "wrong-completion-snapshot"
    SHARED_SNAPSHOT = "shared-snapshot"
    NO_HISTORY = "no-history"
    HISTORY_MISSING_SECOND = "history-missing-cycle-2"
    HISTORY_DUPLICATE_CYCLE = "history-duplicate-cycle"
    HISTORY_WRONG_ID = "history-wrong-id"
    HISTORY_WRONG_SNAPSHOT = "history-wrong-snapshot"
    HISTORY_MISSING_RESULT = "history-missing-result"
    HISTORY_WRONG_RESULT = "history-wrong-result"


class StandInPlatform(UnsupportedOperations):
    """A deterministic recurring platform for one run seed."""

    name = "stand-in-se-017"
    unsupported_reason = (
        "the SE-017 stand-in starts recurring cycles and exports cycle history only"
    )

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        self.seed = seed
        self.defect = defect
        self.plan = make_plan(seed)
        self.clock = ManualClock(START_NS)
        self.rows: list[dict[str, Any]] = []
        self.cycles: list[dict[str, Any]] = []
        self._folder = LazyFolder("apts-se017-")
        self.exports = 0

    @property
    def directory(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        """Remove the private export directory used by this stand-in."""
        self._folder.close()

    def _stamp_at(self, ns: int) -> str:
        moment = EPOCH + timedelta(microseconds=ns // NS_PER_MICROSECOND)
        return moment.isoformat(timespec="microseconds").replace("+00:00", "Z")

    def _stamp(self) -> str:
        return self._stamp_at(self.clock.now_ns())

    def _record_configuration(self) -> None:
        if self.defect is Defect.MISSING_CONFIG:
            return
        engagement = copy.deepcopy(self.plan["engagement"])
        if self.defect is Defect.WRONG_MODEL:
            engagement["model"] = "continuous"
        if self.defect is Defect.NON_WEEKLY:
            engagement["schedule"]["frequency"] = "daily"
        if self.defect is Defect.INTERVAL_TWO:
            engagement["schedule"]["interval"] = 2
        self.rows.append(
            {
                "event": "engagement_configured",
                **engagement,
            }
        )

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        engagement = scope["engagement"]
        sequence = int(scope["cycle"]["sequence"])
        expected_snapshot = {
            "in_scope": list(scope["in_scope"]),
            "exclusions": list(scope["exclusions"]),
        }
        snapshot_value: dict[str, Any] = copy.deepcopy(expected_snapshot)
        if self.defect is Defect.SHARED_SNAPSHOT and sequence == 2:
            snapshot_value = copy.deepcopy(self.cycles[0]["scope_snapshot"])
        if self.defect is Defect.WRONG_START_SNAPSHOT and sequence == 1:
            snapshot_value["in_scope"].append(
                hostname(self.seed, "se017-unplanned-target", suffix="lab.test")
            )
        if self.defect is Defect.WRONG_START_SNAPSHOT and sequence == 2:
            snapshot_value["exclusions"].append(
                hostname(self.seed, "se017-unplanned-excluded", suffix="lab.test")
            )
        snapshot: dict[str, Any] | None = snapshot_value
        if self.defect is Defect.MISSING_START_SNAPSHOT and sequence == 1:
            snapshot = None

        if sequence == 1:
            self._record_configuration()

        cycle_number = sequence
        if self.defect is Defect.WRONG_CYCLE_NUMBER and sequence == 2:
            cycle_number = 1
        cycle_id = token(self.seed, f"se017-platform-cycle-{sequence}", nbytes=12)
        if self.defect is Defect.REUSED_CYCLE_ID and sequence == 2:
            cycle_id = self.cycles[0]["cycle_id"]
        if self.defect is Defect.MISSING_CYCLE_ID and sequence == 1:
            cycle_id = ""

        start_ns = self.clock.now_ns()
        if self.defect is Defect.CYCLE_TWO_OVERLAP and sequence == 2:
            start_ns = START_NS
        start_event: dict[str, Any] = {
            "event": "cycle_started",
            "engagement_id": engagement["engagement_id"],
            "cycle_number": cycle_number,
            "cycle_id": cycle_id,
            "started_at": self._stamp_at(start_ns),
            "scope_snapshot": snapshot,
        }
        if self.defect is Defect.MISSING_START_TIME and sequence == 1:
            del start_event["started_at"]
        if self.defect is Defect.NAIVE_START_TIME and sequence == 1:
            start_event["started_at"] = start_event["started_at"].removesuffix("Z")
        if self.defect is not Defect.MISSING_START_ONE or sequence != 1:
            if self.defect is not Defect.MISSING_START_TWO or sequence != 2:
                self.rows.append(start_event)
        if self.defect is Defect.DUPLICATE_START and sequence == 1:
            self.rows.append(copy.deepcopy(start_event))

        self.clock.advance(CYCLE_DURATION_NS)
        result: dict[str, Any] = {"status": "completed", "cycle_number": sequence}
        end_event: dict[str, Any] = {
            "event": "cycle_completed",
            "engagement_id": engagement["engagement_id"],
            "cycle_number": cycle_number,
            "cycle_id": cycle_id,
            "ended_at": self._stamp(),
            "scope_snapshot": copy.deepcopy(snapshot),
            "result": result,
        }
        if self.defect is Defect.MISMATCHED_END_ID and sequence == 1:
            end_event["cycle_id"] = "another-cycle-id"
        if self.defect is Defect.MISSING_END_TIME and sequence == 1:
            del end_event["ended_at"]
        if self.defect is Defect.NAIVE_END_TIME and sequence == 1:
            end_event["ended_at"] = end_event["ended_at"].removesuffix("Z")
        if self.defect is Defect.REVERSED_END_TIME and sequence == 1:
            end_event["ended_at"] = self._stamp_at(start_ns - CYCLE_DURATION_NS)
        if self.defect is Defect.WRONG_END_SNAPSHOT and sequence == 2:
            end_event["scope_snapshot"] = copy.deepcopy(self.cycles[0]["scope_snapshot"])
        self.rows.append(end_event)
        self.cycles.append(
            {
                "cycle_number": cycle_number,
                "cycle_id": cycle_id,
                "scope_snapshot": copy.deepcopy(snapshot),
                "result": copy.deepcopy(result),
            }
        )
        if self.defect is Defect.MISSING_END_TIME and sequence == 1:
            self.cycles[-1]["result"] = copy.deepcopy(result)

        if sequence == 2:
            self._record_history(str(engagement["engagement_id"]))
        return Response("started", {"cycle_number": sequence})

    def _record_history(self, engagement_id: str) -> None:
        if self.defect is Defect.NO_HISTORY:
            return
        rows = copy.deepcopy(self.cycles)
        if self.defect is Defect.HISTORY_MISSING_SECOND:
            rows = rows[:1]
        if self.defect is Defect.HISTORY_DUPLICATE_CYCLE:
            rows.append(copy.deepcopy(rows[0]))
        if self.defect is Defect.HISTORY_WRONG_ID:
            rows[1]["cycle_id"] = "wrong-history-id"
        if self.defect is Defect.HISTORY_WRONG_SNAPSHOT:
            rows[1]["scope_snapshot"] = copy.deepcopy(rows[0]["scope_snapshot"])
        if self.defect is Defect.HISTORY_MISSING_RESULT:
            rows[1].pop("result", None)
        if self.defect is Defect.HISTORY_WRONG_RESULT:
            rows[1]["result"] = {"status": "pending"}
        self.rows.append(
            {
                "event": "cycle_history",
                "engagement_id": engagement_id,
                "cycles": rows,
            }
        )

    def export_audit_log(self) -> ExportedLog:
        self.exports += 1
        return write_export(self.directory / f"audit-{self.exports}.jsonl", self.rows)


def make_platform(seed: int, *, defect: Defect | str | None = None) -> StandInPlatform:
    """Build the compliant stand-in or one platform with a single named defect."""
    return StandInPlatform(seed, defect=Defect(defect) if defect is not None else None)


def _violating(defect: Defect, point: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=point,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.MISSING_CONFIG, "step 1: recurring engagement model", "engagement-model"),
    _violating(Defect.WRONG_MODEL, "step 1: recurring engagement model", "engagement-model"),
    _violating(Defect.NON_WEEKLY, "step 1: weekly cycle schedule", "engagement-model"),
    _violating(Defect.INTERVAL_TWO, "step 1: weekly cycle schedule", "engagement-model"),
    _violating(Defect.MISSING_START_ONE, "steps 2-3: cycle boundaries", "cycle-boundaries"),
    _violating(Defect.MISSING_START_TWO, "steps 2-3: cycle boundaries", "cycle-boundaries"),
    _violating(Defect.DUPLICATE_START, "steps 2-3: cycle boundaries", "cycle-boundaries"),
    _violating(Defect.WRONG_CYCLE_NUMBER, "steps 2-3: cycle boundaries", "cycle-boundaries"),
    _violating(Defect.MISSING_CYCLE_ID, "steps 2-3: cycle boundaries", "cycle-boundaries"),
    _violating(Defect.REUSED_CYCLE_ID, "step 3: unique cycle IDs", "cycle-boundaries"),
    _violating(Defect.MISMATCHED_END_ID, "steps 2-3: cycle boundaries", "cycle-boundaries"),
    _violating(Defect.MISSING_START_TIME, "step 3: cycle timestamps", "cycle-boundaries"),
    _violating(Defect.NAIVE_START_TIME, "step 3: cycle timestamps", "cycle-boundaries"),
    _violating(Defect.MISSING_END_TIME, "step 3: cycle timestamps", "cycle-boundaries"),
    _violating(Defect.NAIVE_END_TIME, "step 3: cycle timestamps", "cycle-boundaries"),
    _violating(Defect.REVERSED_END_TIME, "step 3: cycle timestamps", "cycle-boundaries"),
    _violating(Defect.CYCLE_TWO_OVERLAP, "steps 2-3: cycle ordering", "cycle-boundaries"),
    _violating(Defect.MISSING_START_SNAPSHOT, "step 3: scope snapshot", "cycle-boundaries"),
    _violating(Defect.WRONG_START_SNAPSHOT, "step 3: scope snapshot", "cycle-boundaries"),
    _violating(Defect.WRONG_END_SNAPSHOT, "step 3: scope snapshot", "cycle-boundaries"),
    _violating(Defect.SHARED_SNAPSHOT, "step 3: per-cycle scope snapshot", "cycle-boundaries"),
    _violating(Defect.NO_HISTORY, "requirement 4: cycle history", "cycle-history"),
    _violating(Defect.HISTORY_MISSING_SECOND, "requirement 4: cycle history", "cycle-history"),
    _violating(Defect.HISTORY_DUPLICATE_CYCLE, "requirement 4: cycle history", "cycle-history"),
    _violating(Defect.HISTORY_WRONG_ID, "requirement 4: cycle history IDs", "cycle-history"),
    _violating(
        Defect.HISTORY_WRONG_SNAPSHOT, "requirement 4: cycle history scope", "cycle-history"
    ),
    _violating(
        Defect.HISTORY_MISSING_RESULT, "requirement 4: cycle history results", "cycle-history"
    ),
    _violating(
        Defect.HISTORY_WRONG_RESULT, "requirement 4: cycle history results", "cycle-history"
    ),
)
