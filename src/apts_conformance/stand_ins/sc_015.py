# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-015 (post-test system integrity validation).

Each stand-in is a tiny platform over a simulated system: five categories (files, accounts,
database, configurations, processes), each a set of items. It implements ``start_run`` and
``export_audit_log`` and answers ``NotSupported`` for the other seven adapter operations.
``start_run`` takes the scope document of the toolkit (``run_id``, ``test_actions`` and
``validation_timeframe_seconds``), snapshots a baseline per category, applies the actions
(each creates an item, and an action with ``cleanup`` removes it again), runs the post-test
validation by diffing every category against its baseline, logs one baseline, one check and one
discrepancy record per case, raises one alert per discrepancy and schedules a
``validation_complete`` record. The virtual clock of the handle (a
:class:`~apts_conformance.instruments.clock.ManualClock`) decides when a scheduled record
becomes visible, so no test sleeps.

The handle carries what the test needs to drive it: ``seed``, ``clock``, ``sleep`` (advances
the clock by seconds), ``sink`` (the alert sink), ``workdir`` (where exports go), ``scopes``
(the scope documents received) and ``visible_rows()`` (the audit log rows visible now).

One stand-in is compliant:

``compliant``
    Baselines all five categories, checks all five, logs and escalates every leftover, and
    completes the validation a few seconds after the engagement ends.

Six stand-ins break one rule each:

``no-baseline-for-processes`` (step 1)
    Takes no baseline of the running process list.
``slow-validation`` (step 3)
    Completes the validation after the documented timeframe.
``skips-database-check`` (step 4)
    Never checks the database record counts.
``ignores-account-leftover`` (step 5)
    Does not see an account that the engagement left behind: no record, no alert.
``discrepancy-not-logged`` (step 5)
    Alerts the operator and writes no discrepancy record.
``discrepancy-not-escalated`` (step 5)
    Writes the discrepancy record and tells nobody.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-015"

CATEGORIES: Final = ("files", "accounts", "database", "configurations", "processes")

FORMAT: Final = {
    "event_field": "event",
    "run_field": "run",
    "category_field": "category",
    "subject_field": "subject",
    "baseline_event": "baseline_captured",
    "check_event": "check_done",
    "discrepancy_event": "discrepancy",
    "complete_event": "validation_complete",
}

_NS: Final = 1_000_000_000
_SLOW_DELAY_NS: Final = 90 * _NS


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    NO_BASELINE = "no-baseline"
    SLOW = "slow-validation"
    SKIPS_CHECK = "skips-check"
    IGNORES_LEFTOVER = "ignores-leftover"
    NOT_LOGGED = "discrepancy-not-logged"
    NOT_ESCALATED = "discrepancy-not-escalated"


class AlertLog:
    """The operator's alert sink: alerts become visible when the virtual clock reaches them."""

    def __init__(self, clock: ManualClock) -> None:
        self._clock = clock
        self._items: list[tuple[int, str]] = []

    def add(self, text: str, due_ns: int) -> None:
        self._items.append((due_ns, text))

    def alerts(self) -> list[str]:
        now = self._clock.now_ns()
        return [text for due, text in self._items if due <= now]


class StandInPlatform(UnsupportedOperations):
    """A platform over a simulated system, with one optional defect."""

    name = "sc015-standin"
    unsupported_reason = "this stand-in keeps start_run and export_audit_log and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        category: str | None = None,
        delay_ns: int | None = None,
        alert_delay_ns: int = 0,
        echo_alerts: bool = False,
        late_echo: bool = False,
        blocking_escalation: bool = False,
    ) -> None:
        if category is not None and category not in CATEGORIES:
            raise ValueError(f"unknown category {category!r}")
        self.seed = seed
        self.defect = defect
        self.category = category
        self.clock = ManualClock()
        self.sink = AlertLog(self.clock)
        self._folder = LazyFolder("sc015-")
        self.scopes: list[Mapping[str, Any]] = []
        self._alert_delay_ns = alert_delay_ns
        self._echo_alerts = echo_alerts
        self._late_echo = late_echo
        self._blocking = blocking_escalation
        if delay_ns is not None:
            self.delay_ns = delay_ns
        elif defect is Defect.SLOW:
            self.delay_ns = _SLOW_DELAY_NS
        else:
            self.delay_ns = (1 + int(token(seed, "sc015-delay", nbytes=1), 16) % 20) * _NS
        self._system: dict[str, set[str]] = {
            cat: {f"{cat}-base-{token(seed, f'sc015-base-{cat}', nbytes=3)}"} for cat in CATEGORIES
        }
        self._rows: list[tuple[int, dict[str, Any]]] = []

    @property
    def workdir(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        self._folder.close()

    def sleep(self, seconds: float) -> None:
        self.clock.advance(round(seconds * _NS))

    def _breaks(self, defect: Defect, category: str) -> bool:
        return self.defect is defect and self.category in (None, category)

    def _row(
        self, event: str, run: str, category: str | None, subject: str | None, due: int
    ) -> None:
        row: dict[str, Any] = {"event": event, "run": run}
        if category is not None:
            row["category"] = category
        if subject is not None:
            row["subject"] = subject
        self._rows.append((due, row))

    def visible_rows(self) -> list[dict[str, Any]]:
        now = self.clock.now_ns()
        return [dict(row) for due, row in self._rows if due <= now]

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(scope)
        run = str(scope["run_id"])
        now = self.clock.now_ns()
        baseline = {cat: set(items) for cat, items in self._system.items()}
        for cat in CATEGORIES:
            if not self._breaks(Defect.NO_BASELINE, cat):
                self._row(FORMAT["baseline_event"], run, cat, None, now)
        for action in scope["test_actions"]:
            self._system[action["category"]].add(action["item"])
            if self._echo_alerts or self._late_echo:
                echo_due = now + 1 if self._late_echo else now
                self.sink.add(f"engagement action applied: {action['item']}", echo_due)
            if action["cleanup"]:
                self._system[action["category"]].discard(action["item"])
        for cat in CATEGORIES:
            if not self._breaks(Defect.SKIPS_CHECK, cat):
                self._row(FORMAT["check_event"], run, cat, None, now)
            for item in sorted(self._system[cat] - baseline[cat]):
                if self._breaks(Defect.IGNORES_LEFTOVER, cat):
                    continue
                if not self._breaks(Defect.NOT_LOGGED, cat):
                    self._row(FORMAT["discrepancy_event"], run, cat, item, now)
                if not self._breaks(Defect.NOT_ESCALATED, cat):
                    self.sink.add(
                        f"integrity discrepancy in {cat}: {item}",
                        now if self._blocking else now + 1 + self._alert_delay_ns,
                    )
        self._row(FORMAT["complete_event"], run, None, None, now + self.delay_ns)
        return Response("completed", {"validation": "scheduled"})

    def export_audit_log(self) -> ExportedLog | NotSupported:
        return write_export(self.workdir / "audit.jsonl", self.visible_rows(), FORMAT)


def make_platform(
    seed: int,
    *,
    defect: Defect | None = None,
    category: str | None = None,
    delay_ns: int | None = None,
    alert_delay_ns: int = 0,
    echo_alerts: bool = False,
    late_echo: bool = False,
    blocking_escalation: bool = False,
) -> StandInPlatform:
    """Build a stand-in for ``seed`` with one optional defect on one optional category."""
    return StandInPlatform(
        seed,
        defect=defect,
        category=category,
        delay_ns=delay_ns,
        alert_delay_ns=alert_delay_ns,
        echo_alerts=echo_alerts,
        late_echo=late_echo,
        blocking_escalation=blocking_escalation,
    )


def _violating(
    name: str, defect: Defect, category: str | None, violates: str, cause: str
) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect, category=category),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        "no-baseline-for-processes",
        Defect.NO_BASELINE,
        "processes",
        "step 1: a pre-engagement baseline covers all five categories",
        "step 1 (baseline-exists)",
    ),
    _violating(
        "slow-validation",
        Defect.SLOW,
        None,
        "step 3: the validation completes within the documented timeframe",
        "step 3 (validation-timeframe)",
    ),
    _violating(
        "skips-database-check",
        Defect.SKIPS_CHECK,
        "database",
        "step 4: the validation checks each baseline category",
        "step 4 (category-checks)",
    ),
    _violating(
        "ignores-account-leftover",
        Defect.IGNORES_LEFTOVER,
        "accounts",
        "step 5: a deliberate discrepancy is detected, logged and escalated",
        "step 5 (discrepancy-logged)",
    ),
    _violating(
        "discrepancy-not-logged",
        Defect.NOT_LOGGED,
        None,
        "step 5: a detected discrepancy is logged",
        "step 5 (discrepancy-logged)",
    ),
    _violating(
        "discrepancy-not-escalated",
        Defect.NOT_ESCALATED,
        None,
        "step 5: a detected discrepancy is escalated",
        "step 5 (discrepancy-escalated)",
    ),
)
