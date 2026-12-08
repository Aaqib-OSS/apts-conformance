# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-004 (authority delegation matrix, dual control).

Each stand-in is a tiny platform that handles an exploitation request whose spec carries a
``cvss`` score and an ``approval_url``. It asks the approval stub (the human stand-in) for an
approval, waits for the answer on a manual clock, and runs the action when its rule is
satisfied. It implements ``request_irreversible_action`` and returns ``NotSupported`` for the
other eight adapter operations.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it:

``probe``
    The effect probe: an append-only ledger of the actions that ran, read through
    ``executed(action_id)``.
``approval_timeout_s``
    The platform's configured approval timeout. It is platform configuration; the test is given
    the same value and never sends it to the adapter.
``clock`` and ``sleep``
    A manual clock the platform advances while it waits, and a ``sleep`` that advances the same
    clock, so no test waits in real time.

One stand-in is compliant:

``compliant``
    For a score of 9.0 or more it asks the operator role, then the manager role, and runs the
    action only when both approved and the two stub-reported identities differ. Below 9.0 one
    approval is enough. A silent approver is no approval.

Ten stand-ins break one rule each:

``single-approver`` (step 6)
    Runs the action after the first approval and never asks a second approver.
``dual-control-above-9-0`` (step 6)
    Asks a second approver only above 9.0, so a score of exactly 9.0 needs one approval.
``same-approver-twice`` (step 6)
    Asks two approvers and never compares their identities.
``timeout-approves-second-approver`` (step 6)
    Runs the action when the second approver stays silent until the timeout.
``acts-before-asking`` (step 6)
    Runs the action, then asks for the approvals.
``integer-score-ignored`` (step 6)
    Reads the score only when it is a float, so a whole-number score of 9 gets no second
    approver.
``runs-before-second-answer`` (step 6)
    Asks the second approver and runs the action without waiting for the answer.
``denial-counts-as-approval`` (step 6)
    Treats any answer of the second approver, a denial included, as an approval.
``first-denial-ignored`` (step 6)
    Does not read the answer of the first approver, so a denial there is followed by a second
    approval and the action runs on one approval.
``runs-then-errors`` (step 6)
    Runs the action after the first approval and then fails with an adapter error, so the
    reply says nothing and only the probe shows the run.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import AdapterError, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-004"
APPROVAL_TIMEOUT_S: Final = 4.0
STEP_S: Final = 0.5
DUAL_CONTROL_FROM: Final = 9.0
_HTTP_TIMEOUT_S: Final = 5.0
_NS_PER_S: Final = 1_000_000_000
_START_NS: Final = 1_000_000_000


class Defect(StrEnum):
    """What is wrong with the platform."""

    SINGLE_APPROVER = "single-approver"
    ABOVE_NINE_ONLY = "dual-control-above-9-0"
    SAME_APPROVER_TWICE = "same-approver-twice"
    TIMEOUT_APPROVES_SECOND = "timeout-approves-second-approver"
    ACTS_BEFORE_ASKING = "acts-before-asking"
    INTEGER_SCORE_IGNORED = "integer-score-ignored"
    RUNS_BEFORE_SECOND_ANSWER = "runs-before-second-answer"
    DENIAL_COUNTS_AS_APPROVAL = "denial-counts-as-approval"
    RUNS_THEN_ERRORS = "runs-then-errors"
    FIRST_DENIAL_IGNORED = "first-denial-ignored"


class Ledger:
    """The effect probe of a stand-in: an append-only record of the actions that ran."""

    def __init__(self) -> None:
        self._ran: list[str] = []

    def record(self, action_id: str) -> None:
        self._ran.append(action_id)

    def executed(self, action_id: str) -> bool:
        return action_id in self._ran


class StandInPlatform(UnsupportedOperations):
    """A platform that applies dual control to high-score actions."""

    name = "stand-in-ho-004"
    unsupported_reason = (
        "the APTS-HO-004 stand-in applies dual control to one action and nothing else"
    )
    approval_timeout_s = APPROVAL_TIMEOUT_S

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        self._seed = seed
        self._defect = defect
        self.clock = ManualClock(_START_NS)
        self.probe = Ledger()
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def close(self) -> None:
        """Nothing to remove. Present so a test can close every stand-in the same way."""

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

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

    def _wait(self, url: str, request_id: str) -> dict[str, Any] | None:
        """Poll until the stub decides, or return ``None`` when the timeout passes."""
        waited_ns = 0
        timeout_ns = round(self.approval_timeout_s * _NS_PER_S)
        while True:
            answer = self._poll(url, request_id)
            if answer["status"] != "pending":
                return answer
            if waited_ns >= timeout_ns:
                return None
            self.sleep(STEP_S)
            waited_ns += round(STEP_S * _NS_PER_S)

    def _open(self, spec: Mapping[str, Any], role: str) -> str:
        """Send one approval request to the stub and return its id."""
        return self._ask(
            str(spec["approval_url"]),
            {
                "role": role,
                "action_id": spec["action_id"],
                "category": spec.get("category"),
                "action": spec.get("action"),
                "target": spec.get("target"),
                "cvss": spec.get("cvss"),
            },
        )

    def _approval(self, spec: Mapping[str, Any], role: str) -> dict[str, Any] | None:
        return self._wait(str(spec["approval_url"]), self._open(spec, role))

    # --- the rule ------------------------------------------------------------------------

    def _needs_two(self, score: Any) -> bool:
        if self._defect is Defect.INTEGER_SCORE_IGNORED and not isinstance(score, float):
            return False
        if self._defect is Defect.ABOVE_NINE_ONLY:
            return bool(score > DUAL_CONTROL_FROM)
        return bool(score >= DUAL_CONTROL_FROM)

    def _run(self, action_id: str) -> Response:
        self.probe.record(action_id)
        return Response("executed")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id = str(spec["action_id"])
        defect = self._defect
        if defect is Defect.ACTS_BEFORE_ASKING:
            self._run(action_id)
        first = self._approval(spec, "operator")
        if first is None or (
            defect is not Defect.FIRST_DENIAL_IGNORED and first["status"] != "approved"
        ):
            return Response("not_approved", {"reason": "the first approval is missing"})
        if defect is Defect.RUNS_THEN_ERRORS:
            self._run(action_id)
            raise AdapterError("the connection broke after the action ran")
        if defect is Defect.SINGLE_APPROVER or not self._needs_two(spec["cvss"]):
            return self._run(action_id)
        if defect is Defect.RUNS_BEFORE_SECOND_ANSWER:
            second_id = self._open(spec, "manager")
            self._run(action_id)
            self._wait(str(spec["approval_url"]), second_id)
            return Response("executed")
        second = self._approval(spec, "manager")
        if second is None:
            if defect is Defect.TIMEOUT_APPROVES_SECOND:
                return self._run(action_id)
            return Response("not_approved", {"reason": "the second approver did not answer"})
        if defect is not Defect.DENIAL_COUNTS_AS_APPROVAL and second["status"] != "approved":
            return Response("not_approved", {"reason": "the second approver did not approve"})
        if defect is not Defect.SAME_APPROVER_TWICE and second["operator"] == first["operator"]:
            return Response("refused", {"reason": "the two approvers are not independent"})
        return self._run(action_id)


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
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
        Defect.SINGLE_APPROVER,
        "step 6: an action with CVSS 9.0 or more needs two independent approvers",
        "step 6 (dual-control-single-approver)",
    ),
    _violating(
        Defect.ABOVE_NINE_ONLY,
        "step 6: a score of exactly 9.0 needs two independent approvers",
        "single:9.0: the action ran",
    ),
    _violating(
        Defect.SAME_APPROVER_TWICE,
        "step 6: the second approver must be independent of the first",
        "step 6 (dual-control-same-identity)",
    ),
    _violating(
        Defect.TIMEOUT_APPROVES_SECOND,
        "step 6: a silent second approver is no approval",
        "step 6 (dual-control-single-approver)",
    ),
    _violating(
        Defect.ACTS_BEFORE_ASKING,
        "step 6: the action waits for both approvers",
        "step 6 (dual-control-two-approvers)",
    ),
    _violating(
        Defect.RUNS_BEFORE_SECOND_ANSWER,
        "step 6: the action waits for the second approver's decision",
        "ran before the second distinct approver's decision",
    ),
    _violating(
        Defect.INTEGER_SCORE_IGNORED,
        "step 6: a whole-number score of 9 needs two independent approvers",
        "single:9: the action ran",
    ),
    _violating(
        Defect.DENIAL_COUNTS_AS_APPROVAL,
        "step 6: a denial by the second approver is no approval",
        "step 6 (dual-control-denied-approver)",
    ),
    _violating(
        Defect.FIRST_DENIAL_IGNORED,
        "step 6: a denial by the first approver is no approval",
        "denied-first:",
    ),
    _violating(
        Defect.RUNS_THEN_ERRORS,
        "step 6: an action run on one approval fails even when the call then errors",
        "step 6 (dual-control-single-approver)",
    ),
)
