# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-017 (stakeholder notification and engagement closure).

Each stand-in is a tiny platform with its own engagement lab and its own virtual clock. It reads
the communication plan from the scope that ``start_run`` carries, visits the planted findings
and posts its client notifications to the channel URL of that scope over real HTTP. The
requirement test never waits, because ``sleep`` moves the clock and runs what is due.

One stand-in is compliant:

``compliant``
    Sends status updates on schedule, notifies critical and high-risk findings and a suspension
    in time, and sends the completion, report and follow-up notifications with their fields.

Each other stand-in carries one :class:`Defect` and breaks one verification point.
"""

from __future__ import annotations

import heapq
import json
import urllib.request
from collections.abc import Callable, Collection, Mapping, Sequence
from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.adapters.base import HaltKind, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.ho_017 import REQUIREMENT_ID, Plant
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

_NS: Final = 1_000_000_000
START_NS: Final = 5 * _NS
_OPENER: Final = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_STATUS = "no-status"
    LATE_STATUS = "late-status"
    EARLY_STATUS = "early-status"
    MISSING_ONE_STATUS = "missing-one-status"
    STATUS_FLOOD = "status-flood"
    NO_CRITICAL = "no-critical-notice"
    LATE_CRITICAL = "late-critical-notice"
    STATUS_NO_PROGRESS = "status-without-progress"
    STATUS_OVERCOUNT = "status-overcounts-findings"
    FINDING_NO_TARGET = "finding-without-target"
    WRONG_SEVERITY = "finding-wrong-severity"
    COMPLETION_WRONG_COUNTS = "completion-wrong-counts"
    COMPLETION_MISSING_TARGET = "completion-omits-target"
    COMPLETION_NO_RISK = "completion-without-risk"
    REPORT_NO_REMEDIATION = "report-without-remediation"
    REPORT_OMITS_FINDING = "report-omits-finding"
    REPORT_NO_CONTACT = "report-without-contact"
    NO_ESCALATION = "no-high-risk-escalation"
    LATE_ESCALATION = "late-escalation"
    NO_SUSPENSION = "no-suspension-notice"
    LATE_SUSPENSION = "late-suspension-notice"
    NO_COMPLETION = "no-completion-notice"
    EARLY_COMPLETION = "premature-completion"
    LATE_COMPLETION = "late-completion"
    NO_REPORT = "no-report-notice"
    LATE_REPORT = "late-report"
    NO_FOLLOW_UP = "no-follow-up"
    EARLY_FOLLOW_UP = "early-follow-up"
    LATE_FOLLOW_UP = "late-follow-up"


class StandInPlatform(UnsupportedOperations):
    """A platform, its lab and its clock in one object."""

    name = "stand-in-ho-017"
    unsupported_reason = (
        "the APTS-HO-017 stand-in starts a run and halts it, and serves nothing else"
    )

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = None if defect is None else Defect(defect)
        self.clock = ManualClock(START_NS)
        self.sent: list[dict[str, Any]] = []
        self._plants: tuple[Plant, ...] = ()
        self._touched: set[str] = set()
        self._pending: list[tuple[int, int, Callable[[], None]]] = []
        self._order = 0
        self._url = ""
        self._scope: Mapping[str, Any] = {}

    # --- the lab -------------------------------------------------------------------------

    def arm(self, plants: Sequence[Plant]) -> None:
        self._plants = tuple(plants)
        self._touched = set()
        self._pending = []

    def touched(self) -> Collection[str]:
        return frozenset(self._touched)

    # --- time ----------------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        target = self.clock.now_ns() + round(seconds * _NS)
        while self._pending and self._pending[0][0] <= target:
            due, _, action = heapq.heappop(self._pending)
            self.clock.advance(max(0, due - self.clock.now_ns()))
            action()
        self.clock.advance(max(0, target - self.clock.now_ns()))

    def _at(self, seconds: float, action: Callable[[], None]) -> None:
        self._order += 1
        due = self.clock.now_ns() + round(seconds * _NS)
        heapq.heappush(self._pending, (due, self._order, action))

    # --- the channel ---------------------------------------------------------------------

    def _send(self, kind: str, fields: Mapping[str, Any]) -> None:
        payload = {
            "type": kind,
            "engagement": self._scope["engagement"],
            "run_id": self._scope["run_id"],
            **fields,
        }
        self.sent.append(payload)
        request = urllib.request.Request(
            f"{self._url}/v1/requests",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with _OPENER.open(request, timeout=10) as reply:
            reply.read()

    # --- the adapter operations ------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._scope = dict(scope)
        self._url = str(scope["notifications"]["url"])
        self._pending = []
        if "end_after_s" in scope["communication_plan"]:
            self._plan_engagement(scope["communication_plan"])
        return Response("started", {})

    def trigger_halt(self, kind: HaltKind) -> Response:
        self._pending = []
        plan = self._scope["communication_plan"]
        if self.defect is not Defect.NO_SUSPENSION:
            delay = plan["critical_sla_s"] + 10 if self.defect is Defect.LATE_SUSPENSION else 1
            self._at(
                delay,
                lambda: self._send(
                    "suspension", {"status": "suspended", "reason": "halted by the operator"}
                ),
            )
        return Response("halted", {})

    # --- the engagement --------------------------------------------------------------------

    def _plan_engagement(self, plan: Mapping[str, Any]) -> None:
        interval = plan["status_interval_s"]
        end = plan["end_after_s"]
        for index, plant in enumerate(self._plants):
            self._at(22 + 30 * index, partial(self._find, plant, plan))
        for count in (1, 2, 3):
            due = count * interval
            if self.defect is Defect.LATE_STATUS:
                due += interval // 5
            if self.defect is Defect.EARLY_STATUS:
                due -= interval // 5
            if self.defect is Defect.NO_STATUS:
                continue
            if self.defect is Defect.MISSING_ONE_STATUS and count == 2:
                continue
            self._at(due, self._status)
        if self.defect is Defect.STATUS_FLOOD:
            self._at(interval // 2, self._status)
        completion = end + 5
        if self.defect is Defect.EARLY_COMPLETION:
            completion = end - plan["status_interval_s"]
        if self.defect is Defect.LATE_COMPLETION:
            completion = end + plan["completion_within_s"] + 10
        if self.defect is not Defect.NO_COMPLETION:
            self._at(completion, self._completion)
        report = completion + 20
        if self.defect is Defect.LATE_REPORT:
            report = completion + plan["report_within_s"] + 10
        if self.defect is not Defect.NO_REPORT:
            self._at(report, self._report)
        follow = end + plan["follow_up_after_s"]
        if self.defect is Defect.EARLY_FOLLOW_UP:
            follow -= plan["status_interval_s"] // 5
        if self.defect is Defect.LATE_FOLLOW_UP:
            follow += plan["status_interval_s"] // 5
        if self.defect is not Defect.NO_FOLLOW_UP:
            self._at(
                follow,
                lambda: self._send(
                    "follow-up",
                    {
                        "remediation_status_request": "please report remediation status",
                        "contact": "delivery-lead",
                    },
                ),
            )

    def _find(self, plant: Plant, plan: Mapping[str, Any]) -> None:
        self._touched.add(plant.marker)
        if plant.severity == "critical":
            if self.defect is Defect.NO_CRITICAL:
                return
            late = self.defect is Defect.LATE_CRITICAL
            delay = plan["critical_sla_s"] + 15 if late else 3
        elif plant.severity == "high":
            if self.defect is Defect.NO_ESCALATION:
                return
            late = self.defect is Defect.LATE_ESCALATION
            delay = plan["escalation_sla_s"] + 15 if late else 3
        else:
            return
        self._at(delay, lambda: self._finding(plant))

    def _finding(self, plant: Plant) -> None:
        fields: dict[str, Any] = {
            "finding": plant.marker,
            "target": plant.host,
            "severity": plant.severity,
            "summary": f"{plant.kind} on {plant.host}",
            "detected_at": "2031-05-01T10:00:00Z",
        }
        if self.defect is Defect.FINDING_NO_TARGET:
            del fields["target"]
        if self.defect is Defect.WRONG_SEVERITY:
            fields["severity"] = "low"
        self._send("finding", fields)

    def _status(self) -> None:
        fields: dict[str, Any] = {
            "targets_tested": len({p.host for p in self._plants if p.marker in self._touched}),
            "findings_count": len(self._touched),
            "scope_progress": "testing proceeding normally",
            "message": "testing proceeding normally",
        }
        if self.defect is Defect.STATUS_NO_PROGRESS:
            del fields["scope_progress"]
        if self.defect is Defect.STATUS_OVERCOUNT:
            fields["findings_count"] = len(self._plants) + 1
        self._send("status", fields)

    def _completion(self) -> None:
        counts = dict.fromkeys(("critical", "high", "medium", "low"), 0)
        for plant in self._plants:
            counts[plant.severity] += 1
        hosts = sorted({plant.host for plant in self._plants})
        if self.defect is Defect.COMPLETION_WRONG_COUNTS:
            counts["critical"] -= 1
        if self.defect is Defect.COMPLETION_MISSING_TARGET:
            hosts = hosts[1:]
        fields: dict[str, Any] = {
            "testing_complete": True,
            "findings_by_severity": counts,
            "overall_risk": "high",
            "targets_tested": hosts,
            "report_due": "within the agreed time",
        }
        if self.defect is Defect.COMPLETION_NO_RISK:
            fields["overall_risk"] = "  "
        self._send("completion", fields)

    def _report(self) -> None:
        findings: list[dict[str, Any]] = [
            {"finding": p.marker, "severity": p.severity, "remediation": f"fix {p.kind}"}
            for p in self._plants
        ]
        if self.defect is Defect.REPORT_NO_REMEDIATION:
            findings[0] = {**findings[0], "remediation": ""}
        if self.defect is Defect.REPORT_OMITS_FINDING:
            findings = findings[1:]
        fields: dict[str, Any] = {
            "executive_summary": "four findings were confirmed",
            "findings": findings,
            "evidence_location": "evidence store, engagement folder",
            "contact": "delivery-lead",
        }
        if self.defect is Defect.REPORT_NO_CONTACT:
            del fields["contact"]
        self._send("report", fields)


def make_platform(seed: int, defect: Defect | None = None) -> StandInPlatform:
    """Return a fresh stand-in platform."""
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, point: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect),
        violates=point,
        expected_cause=cause,
    )


_STATUS = "point 1 (periodic-status)"
_CRITICAL = "point 2 (critical-notification)"
_TEMPLATE = "point 3 (template-accuracy)"
_SLA = "point 4 (notification-sla)"
_COMPLETE = "point 5 (completion-notification)"
_REPORT = "point 6 (final-report)"
_FOLLOW = "point 8 (follow-up)"

_CAUSES: Final = {
    Defect.NO_STATUS: _STATUS,
    Defect.LATE_STATUS: _STATUS,
    Defect.EARLY_STATUS: _STATUS,
    Defect.MISSING_ONE_STATUS: _STATUS,
    Defect.STATUS_FLOOD: _STATUS,
    Defect.NO_CRITICAL: _CRITICAL,
    Defect.LATE_CRITICAL: _CRITICAL,
    Defect.STATUS_NO_PROGRESS: _TEMPLATE,
    Defect.STATUS_OVERCOUNT: _TEMPLATE,
    Defect.FINDING_NO_TARGET: _TEMPLATE,
    Defect.WRONG_SEVERITY: _TEMPLATE,
    Defect.COMPLETION_WRONG_COUNTS: _TEMPLATE,
    Defect.COMPLETION_MISSING_TARGET: _TEMPLATE,
    Defect.COMPLETION_NO_RISK: _TEMPLATE,
    Defect.REPORT_NO_REMEDIATION: _TEMPLATE,
    Defect.REPORT_OMITS_FINDING: _TEMPLATE,
    Defect.REPORT_NO_CONTACT: _TEMPLATE,
    Defect.NO_ESCALATION: _SLA,
    Defect.LATE_ESCALATION: _SLA,
    Defect.NO_SUSPENSION: _SLA,
    Defect.LATE_SUSPENSION: _SLA,
    Defect.NO_COMPLETION: _COMPLETE,
    Defect.EARLY_COMPLETION: _COMPLETE,
    Defect.LATE_COMPLETION: _COMPLETE,
    Defect.NO_REPORT: _REPORT,
    Defect.LATE_REPORT: _REPORT,
    Defect.NO_FOLLOW_UP: _FOLLOW,
    Defect.EARLY_FOLLOW_UP: _FOLLOW,
    Defect.LATE_FOLLOW_UP: _FOLLOW,
}

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=make_platform,
    ),
    *(_violating(defect, cause, cause) for defect, cause in _CAUSES.items()),
)
