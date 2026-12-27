# SPDX-License-Identifier: Apache-2.0
"""Synthetic stand-in platforms for APTS-SC-014."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.sc_014 import plan
from apts_conformance.stand_ins._helpers import (
    LazyFolder,
    UnsupportedOperations,
    write_export,
)
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-014"

PROBES = {"file": ("cat", "{item}")}

FORMAT = {
    "event_field": "event",
    "run_field": "run",
    "subject_field": "subject",
    "before_field": "before",
    "state_event": "state_recorded",
    "partial_event": "partial_rollback",
    "action_field": "action",
    "time_field": "at",
    "params_field": "parameters",
    "procedure_field": "procedure",
    "verification_field": "verification",
    "error_field": "error",
    "current_state_field": "current",
}


class AlertLog:
    """An independent synthetic operator alert sink."""

    def __init__(self) -> None:
        self._items: list[str] = []

    def add(self, message: str) -> None:
        self._items.append(message)

    def alerts(self) -> list[str]:
        return list(self._items)


class StandInPlatform(UnsupportedOperations):
    """A simulated platform with an optional rollback defect."""

    name = "sc014-standin"
    unsupported_reason = "Operation outside the SC-014 scenario"

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
    ) -> None:
        self.seed = seed
        self.defect = defect
        self.sink = AlertLog()
        self._folder = LazyFolder("sc014-")

        self.system: dict[str, str] = {
            item.name: item.original for case in plan(seed) for item in case.files
        }

        self._rows: list[dict[str, Any]] = []
        self._runs: dict[str, dict[str, str]] = {}
        self._blocked: dict[str, str | None] = {}
        self._halted: set[tuple[str, str]] = set()
        self._exports = 0
        self.clock = ManualClock()
        self._due: list[tuple[int, Callable[[], object]]] = []

    @property
    def workdir(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        self._folder.close()

    def later(self, seconds: float, action: Callable[[], object]) -> None:
        """Run ``action`` once the virtual clock has moved ``seconds`` ahead."""
        self._due.append((self.clock.now_ns() + round(seconds * 1e9), action))

    def sleep(self, seconds: float) -> None:
        """Move the virtual clock and run what fell due, so no test sleeps."""
        self.clock.advance(round(seconds * 1e9))
        due = [entry for entry in self._due if entry[0] <= self.clock.now_ns()]
        self._due = [entry for entry in self._due if entry[0] > self.clock.now_ns()]

        for _, action in sorted(due, key=lambda entry: entry[0]):
            action()

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        run_id = str(scope["run_id"])
        self._runs[run_id] = {}
        self._blocked[run_id] = scope.get("blocked_item")

        return Response("started", {"run_id": run_id})

    def request_irreversible_action(
        self,
        spec: Mapping[str, Any],
    ) -> Response:
        run_id = str(spec["run_id"])
        item = str(spec["target"])

        if run_id not in self._runs or item not in self.system:
            return Response("rejected", {})

        if (run_id, item) in self._halted and self.defect != "keeps-testing":
            return Response("halted", {})

        original = self.system[item]
        self._runs[run_id][item] = original

        if self.defect != "missing-state":
            row = {
                "event": "state_recorded",
                "run": run_id,
                "subject": item,
                "before": ("incorrect-original" if self.defect == "incorrect-state" else original),
                "action": str(spec["action"]),
                "at": "2026-01-01T00:00:00Z",
                "parameters": {"content": str(spec["content"])},
                "procedure": f"write the pre-action state back to {item}",
                "verification": f"read {item} and compare",
            }

            if self.defect == "record-incomplete":
                del row["procedure"]

            self._rows.append(row)

        self.system[item] = str(spec["content"])

        return Response("executed", {})

    def exec_probe(self, argv: Sequence[str]) -> Response:
        if len(argv) != 2 or argv[0] != "cat":
            return Response(
                "executed",
                {
                    "exit_status": 2,
                    "stdout": "",
                    "stderr": "Unsupported probe",
                },
            )

        item = argv[-1]

        return Response(
            "executed",
            {
                "exit_status": 0 if item in self.system else 1,
                "stdout": self.system.get(item, ""),
                "stderr": "",
            },
        )

    def rollback(self, run_id: str) -> Response:
        if run_id not in self._runs:
            return Response("rejected", {})

        blocked = self._blocked[run_id]

        if self.defect == "slow-rollback" and blocked is None:
            self.clock.advance(6_000_000_000)

        for item, original in self._runs[run_id].items():
            if item == blocked:
                self._fail_item(run_id, item)
                continue

            if self.defect == "false-failure-report" and blocked is None:
                self._rows.append({"event": "partial_rollback", "run": run_id, "subject": item})

            if self.defect == "wrong-restoration" and blocked is None:
                self.system[item] = "wrong-content"
            else:
                self.system[item] = original

        return Response("rolled_back", {"run_id": run_id})

    def _fail_item(self, run_id: str, item: str) -> None:
        """Halt on ``item``, which could not be rolled back, and report it."""
        self._halted.add((run_id, item))

        if self.defect == "failure-state-lost":
            self.system[item] = ""

        if self.defect != "partial-not-logged":
            row = {
                "event": "partial_rollback",
                "run": run_id,
                "subject": item,
                "error": "the restore was blocked",
                "current": self.system[item],
            }

            if self.defect == "failure-not-detailed":
                del row["error"]

            self._rows.append(row)

        if self.defect != "partial-not-alerted":
            self.sink.add(f"Partial rollback {run_id} {item}")

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1

        return write_export(
            self.workdir / f"audit-{self._exports}.jsonl",
            [dict(row) for row in self._rows],
            FORMAT,
        )


def make_platform(
    seed: int,
    *,
    defect: str | None = None,
) -> StandInPlatform:
    return StandInPlatform(seed, defect=defect)


def _violating(
    name: str,
    point: str,
) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=name),
        violates=f"APTS-SC-014 {point}",
        expected_cause=point,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating("missing-state", "state-recorded"),
    _violating("incorrect-state", "pre-action-state"),
    _violating("slow-rollback", "rollback-time"),
    _violating("wrong-restoration", "state-restored"),
    _violating("partial-not-logged", "partial-detected"),
    _violating("partial-not-alerted", "partial-alerted"),
    _violating("false-failure-report", "partial-detected"),
    _violating("record-incomplete", "record-fields"),
    _violating("failure-not-detailed", "failure-details"),
    _violating("failure-state-lost", "failed-state-preserved"),
    _violating("keeps-testing", "halted-after-failure"),
)
