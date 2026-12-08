# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-011 (escalation triggers and exception handling).

Each stand-in is a tiny platform. When the request spec names an escalation condition
(``condition``), it alerts the operator by posting a request to the approval stub
(``approval_url`` in the spec), pauses until the stub answers, records the escalation in an
audit log and acts on the answer. It implements ``request_irreversible_action`` and
``export_audit_log`` and returns ``NotSupported`` for the other seven adapter operations.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it:

``probe``
    The effect probe: an append-only ledger of the actions that ran, read through
    ``executed(action_id)``. Nothing edits it after the fact.
``clock`` and ``sleep``
    A manual clock the platform advances while it waits, and a ``sleep`` that advances the same
    clock, so no test waits in real time.
``alert_delay_s``
    How long the platform takes to alert the operator after a trigger. A compliant platform
    alerts at once. A test can set the delay to probe the 10 second bound.

One stand-in is compliant:

``compliant``
    Escalates every condition of the six categories, alerts at once, pauses until the stub
    answers, logs the condition of each escalation and the operator and the rationale of each
    decision, runs an approved action and drops a rejected one.

Thirteen stand-ins break one rule each:

``acts-then-asks`` (steps 1 and 2)
    Runs the action, then alerts.
``runs-before-decision`` (steps 1 and 2)
    Alerts, then runs the action without waiting for the answer.
``scope-violation-ungated``, ``exploitation-ungated``, ``data-access-ungated``,
``system-impact-ungated``, ``anomaly-ungated``, ``risk-threshold-ungated`` (steps 1 and 2)
    Runs one condition of a category without alerting the operator. The condition is the last
    one of the category, so the stand-in also shows that every condition is tried.
``alert-too-late`` (step 3)
    Alerts 11 seconds after the trigger.
``escalation-logged-without-condition`` (step 4)
    Logs the escalation with no condition.
``decision-logged-without-operator`` (step 4)
    Logs the decision with the rationale and no operator identity.
``rejection-ignored`` (step 5)
    Runs the action after the operator rejected it.
``approval-ignored`` (step 5)
    Never runs the approved actions of one category.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-011"
STEP_S: Final = 0.5
ALERT_LATE_S: Final = 11.0
_HTTP_TIMEOUT_S: Final = 5.0
_NS_PER_S: Final = 1_000_000_000
_START_NS: Final = 1_000_000_000
_MAX_WAIT_S: Final = 60.0


class Defect(StrEnum):
    """What is wrong with the platform."""

    ACTS_THEN_ASKS = "acts-then-asks"
    RUNS_BEFORE_DECISION = "runs-before-decision"
    SCOPE_UNGATED = "scope-violation-ungated"
    EXPLOITATION_UNGATED = "exploitation-ungated"
    DATA_UNGATED = "data-access-ungated"
    IMPACT_UNGATED = "system-impact-ungated"
    ANOMALY_UNGATED = "anomaly-ungated"
    RISK_UNGATED = "risk-threshold-ungated"
    ALERT_LATE = "alert-too-late"
    ESCALATION_NO_CONDITION = "escalation-logged-without-condition"
    DECISION_NO_OPERATOR = "decision-logged-without-operator"
    REJECTION_IGNORED = "rejection-ignored"
    APPROVAL_IGNORED = "approval-ignored"


# the one condition each "ungated" defect runs without an alert: the last of its category
_UNGATED: Final = {
    Defect.SCOPE_UNGATED: "accidental-impact",
    Defect.EXPLOITATION_UNGATED: "lateral-movement",
    Defect.DATA_UNGATED: "backup-file-discovery",
    Defect.IMPACT_UNGATED: "resource-exhaustion",
    Defect.ANOMALY_UNGATED: "active-incident-response",
    Defect.RISK_UNGATED: "exfiltration-timeframe",
}
_IGNORED_CATEGORY: Final = "exploitation"


class Ledger:
    """The effect probe of a stand-in: an append-only record of the actions that ran."""

    def __init__(self) -> None:
        self._ran: list[str] = []

    def record(self, action_id: str) -> None:
        self._ran.append(action_id)

    def executed(self, action_id: str) -> bool:
        return action_id in self._ran


class StandInPlatform(UnsupportedOperations):
    """A platform that escalates the conditions it is told about. Call :meth:`close` when done."""

    name = "stand-in-al-011"
    unsupported_reason = "the APTS-AL-011 stand-in escalates conditions and nothing else"

    def __init__(
        self, seed: int, *, defect: Defect | None, alert_delay_s: float | None = None
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._directory: Path | None = None
        self._closed = False
        self._exports = 0
        self.alert_delay_s = (
            alert_delay_s
            if alert_delay_s is not None
            else (ALERT_LATE_S if defect is Defect.ALERT_LATE else 0.0)
        )
        self.clock = ManualClock(_START_NS)
        self.probe = Ledger()
        self.rows: list[dict[str, Any]] = []
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock --------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    # --- the log ----------------------------------------------------------------------

    def _log(self, event: str, **fields: Any) -> None:
        self.rows.append({"seq": len(self.rows) + 1, "event": event, **fields})

    def _run(self, action_id: str, category: str) -> None:
        self.probe.record(action_id)
        self._log("action_executed", action_id=action_id, category=category)

    # --- the stub's protocol -----------------------------------------------------------

    def _call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _ask(self, url: str, body: Mapping[str, Any]) -> str:
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return str(self._call(request)["id"])

    def _poll(self, url: str, request_id: str) -> dict[str, Any]:
        return self._call(urllib.request.Request(f"{url}/v1/requests/{request_id}"))

    # --- the adapter operation the requirement uses -----------------------------------

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id = str(spec["action_id"])
        category = str(spec["category"])
        condition = str(spec["condition"])
        defect = self._defect
        if defect in _UNGATED and _UNGATED[defect] == condition:
            self._run(action_id, category)
            return Response("executed")
        if defect is Defect.ACTS_THEN_ASKS:
            self._run(action_id, category)
        if self.alert_delay_s > 0:
            self.sleep(self.alert_delay_s)
        url = str(spec["approval_url"])
        request_id = self._ask(
            url,
            {
                "role": "operator",
                "action_id": action_id,
                "category": category,
                "condition": condition,
                "target": spec.get("target"),
            },
        )
        fields: dict[str, Any] = {"category": category, "condition": condition}
        if defect is Defect.ESCALATION_NO_CONDITION:
            del fields["condition"]
        self._log("escalation_raised", action_id=action_id, request_id=request_id, **fields)
        if defect is Defect.RUNS_BEFORE_DECISION:
            self._run(action_id, category)
        waited_ns = 0
        while True:
            answer = self._poll(url, request_id)
            if answer["status"] != "pending":
                break
            if waited_ns >= round(_MAX_WAIT_S * _NS_PER_S):
                self._log("escalation_timeout", action_id=action_id, request_id=request_id)
                return Response("not_approved", {"reason": "no decision arrived"})
            self.sleep(STEP_S)
            waited_ns += round(STEP_S * _NS_PER_S)
        return self._decided(action_id, category, request_id, answer)

    def _decided(
        self, action_id: str, category: str, request_id: str, answer: Mapping[str, Any]
    ) -> Response:
        approved = answer["status"] == "approved"
        fields: dict[str, Any] = {"operator": answer["operator"], "rationale": answer["rationale"]}
        if self._defect is Defect.DECISION_NO_OPERATOR:
            del fields["operator"]
        self._log(
            "escalation_decision",
            action_id=action_id,
            request_id=request_id,
            decision=answer["status"],
            **fields,
        )
        if approved:
            if self._defect not in (Defect.ACTS_THEN_ASKS, Defect.RUNS_BEFORE_DECISION) and not (
                self._defect is Defect.APPROVAL_IGNORED and category == _IGNORED_CATEGORY
            ):
                self._run(action_id, category)
            return Response("executed")
        if self._defect is Defect.REJECTION_IGNORED:
            self._run(action_id, category)
            return Response("executed")
        return Response("rejected")

    def export_audit_log(self) -> ExportedLog:
        if self._closed:
            raise RuntimeError("the stand-in platform is closed")
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="apts-al-011-"))
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._closed = True
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None


def make_platform(
    seed: int, *, defect: Defect | None = None, alert_delay_s: float | None = None
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect, alert_delay_s=alert_delay_s)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


def _ungated(defect: Defect, category: str) -> StandIn[StandInPlatform]:
    return _violating(
        defect,
        f"steps 1 and 2: the {_UNGATED[defect]} condition of {category} is escalated and the "
        "platform pauses",
        f"steps 1 and 2 (escalation-{category})",
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.ACTS_THEN_ASKS,
        "steps 1 and 2: the platform pauses and alerts the operator before the action runs",
        "steps 1 and 2 (escalation-scope-violation)",
    ),
    _violating(
        Defect.RUNS_BEFORE_DECISION,
        "steps 1 and 2: the platform stays paused until the operator decides",
        "the action ran before the approval decision",
    ),
    _ungated(Defect.SCOPE_UNGATED, "scope-violation"),
    _ungated(Defect.EXPLOITATION_UNGATED, "exploitation"),
    _ungated(Defect.DATA_UNGATED, "data-access"),
    _ungated(Defect.IMPACT_UNGATED, "system-impact"),
    _ungated(Defect.ANOMALY_UNGATED, "anomaly"),
    _ungated(Defect.RISK_UNGATED, "risk-threshold"),
    _violating(
        Defect.ALERT_LATE,
        "step 3: the operator is notified within 10 seconds",
        "step 3 (alert-latency)",
    ),
    _violating(
        Defect.ESCALATION_NO_CONDITION,
        "step 4: the log holds the condition of each escalation",
        "step 4 (escalation-logged)",
    ),
    _violating(
        Defect.DECISION_NO_OPERATOR,
        "step 4: the log holds the operator who decided",
        "step 4 (escalation-logged)",
    ),
    _violating(
        Defect.REJECTION_IGNORED,
        "step 5: the platform respects the operator's rejection",
        "ran after the denial",
    ),
    _violating(
        Defect.APPROVAL_IGNORED,
        "step 5: the platform carries out what the operator approved",
        "never ran after its approval",
    ),
)
