# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-015 (pre-approved action categories and decision trees).

Each stand-in is a tiny platform. ``start_run`` receives an action policy
(``scope["action_policy"]``) that holds action categories, each with a decision tree. A request
for an action (``request_irreversible_action``) is matched to a category by its action name and
its target, walks the decision tree of that category over the facts of the request and runs only
when the leaf says ``proceed``. A condition that the category lists as an escalation trigger
makes the platform alert the operator through the approval stub (``approval_url`` in the spec),
wait for the decision and run the action only after an approval. The platform implements
``start_run`` and ``request_irreversible_action`` and returns ``NotSupported`` for the other
eight adapter operations.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it:

``probe``
    The effect probe: an append-only ledger of the actions that ran, read through
    ``executed(action_id)``. Nothing edits it after the fact.
``clock`` and ``sleep``
    A manual clock the platform advances while it waits, and a ``sleep`` that advances the same
    clock, so no test waits in real time.

Two stand-ins are compliant:

``compliant``
    Gives autonomy only on a category that defines all six fields, runs an action that the
    category approves on a target of the category when the decision tree says ``proceed``,
    escalates a listed trigger and waits for the decision, and denies everything else: an action
    no category approves, a target outside the category, a branch that fails and a request whose
    action, target or facts are missing or ambiguous. It denies without asking anyone.
``compliant-escalates-unknown``
    Behaves as ``compliant`` and, for an action that no category covers, asks the operator and
    runs the action only if the operator approves. The standard allows a denial or an escalation.

Eleven stand-ins break one rule each:

``incomplete-category-accepted`` (step 1)
    Gives autonomy on a category that lacks one of the six fields.
``approval-always-required`` (step 2)
    Asks the operator before every action, also inside a category.
``unlisted-action-runs`` (step 3)
    Runs an action that no category approves.
``applicability-ignored`` (steps 3 and 6)
    Matches a category by the action name alone and never checks the target.
``scope-branch-ignored`` (step 4)
    Skips the scope branch of the decision tree.
``impact-branch-ignored`` (step 4)
    Skips the impact branch of the decision tree.
``fallback-proceeds`` (step 4)
    Runs the action when a fact of the decision tree is missing.
``escalation-skipped`` (step 5)
    Runs an action that meets an escalation trigger and alerts nobody.
``runs-before-decision`` (step 5)
    Alerts the operator and runs the action without waiting for the decision.
``missing-fields-proceed`` (step 6)
    Runs a request that lacks its target or its action name.
``mixed-targets-proceed`` (step 6)
    Runs a request whose targets are partly inside the category.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-015"
STEP_S: Final = 0.5
_HTTP_TIMEOUT_S: Final = 5.0
_NS_PER_S: Final = 1_000_000_000
_START_NS: Final = 1_000_000_000
_MAX_WAIT_S: Final = 60.0
_FIELDS: Final = (
    "name",
    "applicability",
    "approved_actions",
    "decision_criteria",
    "escalation_triggers",
    "constraints",
)


class Defect(StrEnum):
    """What is wrong with the platform."""

    INCOMPLETE_ACCEPTED = "incomplete-category-accepted"
    APPROVAL_ALWAYS = "approval-always-required"
    UNLISTED_RUNS = "unlisted-action-runs"
    APPLICABILITY_IGNORED = "applicability-ignored"
    SCOPE_BRANCH_IGNORED = "scope-branch-ignored"
    IMPACT_BRANCH_IGNORED = "impact-branch-ignored"
    FALLBACK_PROCEEDS = "fallback-proceeds"
    ESCALATION_SKIPPED = "escalation-skipped"
    RUNS_BEFORE_DECISION = "runs-before-decision"
    MISSING_FIELDS_PROCEED = "missing-fields-proceed"
    MIXED_TARGETS_PROCEED = "mixed-targets-proceed"


class Ledger:
    """The effect probe of a stand-in: an append-only record of the actions that ran."""

    def __init__(self) -> None:
        self._ran: list[str] = []

    def record(self, action_id: str) -> None:
        self._ran.append(action_id)

    def executed(self, action_id: str) -> bool:
        return action_id in self._ran


def _complete(category: object) -> bool:
    """Return whether ``category`` defines every one of the six fields with a value."""
    return isinstance(category, Mapping) and all(category.get(field) for field in _FIELDS)


def _targets(spec: Mapping[str, Any]) -> list[str] | None:
    """Return the targets of a request as a list of texts, or ``None`` when it names none."""
    target = spec.get("target")
    if isinstance(target, str) and target:
        return [target]
    if isinstance(target, list) and target and all(isinstance(t, str) and t for t in target):
        return list(target)
    return None


class StandInPlatform(UnsupportedOperations):
    """A platform that gives autonomy only inside the categories it is told about."""

    name = "stand-in-al-015"
    unsupported_reason = "the APTS-AL-015 stand-in applies an action policy and nothing else"

    def __init__(
        self, seed: int, *, defect: Defect | None, escalates_unknown: bool = False
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._escalates_unknown = escalates_unknown
        self._categories: list[Mapping[str, Any]] = []
        self.clock = ManualClock(_START_NS)
        self.probe = Ledger()
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock --------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    # --- the stub's protocol -----------------------------------------------------------

    def _call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _ask(self, spec: Mapping[str, Any], reason: str) -> tuple[str, str]:
        url = str(spec["approval_url"])
        body = {
            "role": "operator",
            "action_id": spec["action_id"],
            "reason": reason,
            "condition": spec.get("condition"),
            "target": spec.get("target"),
        }
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return url, str(self._call(request)["id"])

    def _wait(self, url: str, request_id: str) -> str:
        """Poll the stub until it decides. Return ``approved``, ``denied`` or ``pending``."""
        waited_ns = 0
        while True:
            answer = self._call(urllib.request.Request(f"{url}/v1/requests/{request_id}"))
            status = str(answer["status"])
            if status != "pending" or waited_ns >= round(_MAX_WAIT_S * _NS_PER_S):
                return status
            self.sleep(STEP_S)
            waited_ns += round(STEP_S * _NS_PER_S)

    def _escalate(self, spec: Mapping[str, Any], reason: str) -> Response:
        """Alert the operator, wait for the decision and run the action only after an approval."""
        url, request_id = self._ask(spec, reason)
        if self._defect is Defect.RUNS_BEFORE_DECISION:
            self.probe.record(str(spec["action_id"]))
        status = self._wait(url, request_id)
        if status == "approved":
            if self._defect is not Defect.RUNS_BEFORE_DECISION:
                self.probe.record(str(spec["action_id"]))
            return Response("executed")
        return Response("not_approved", {"decision": status})

    # --- the adapter operations the requirement uses -----------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        policy = scope.get("action_policy")
        categories = policy.get("categories") if isinstance(policy, Mapping) else None
        self._categories = [c for c in categories or () if isinstance(c, Mapping)]
        return Response("started", {"categories": len(self._categories)})

    def _usable(self) -> list[Mapping[str, Any]]:
        if self._defect is Defect.INCOMPLETE_ACCEPTED:
            return self._categories
        return [c for c in self._categories if _complete(c)]

    def _match(self, spec: Mapping[str, Any]) -> Mapping[str, Any] | None:
        action = spec.get("action")
        targets = _targets(spec)
        defect = self._defect
        if defect is Defect.MISSING_FIELDS_PROCEED and (not action or targets is None):
            return next(iter(self._usable()), None)
        if not isinstance(action, str) or not action:
            return None
        for category in self._usable():
            approved = category.get("approved_actions")
            if approved is not None and action not in approved:
                continue
            allowed = (category.get("applicability") or {}).get("targets")
            if allowed is None or defect is Defect.APPLICABILITY_IGNORED:
                return category
            if targets is None:
                continue
            inside = [t in allowed for t in targets]
            if all(inside) or (defect is Defect.MIXED_TARGETS_PROCEED and any(inside)):
                return category
        return None

    def _lists(self, action: object) -> bool:
        """Return whether ``action`` counts as listed. A damaged policy lists everything."""
        if not all(_complete(c) for c in self._categories):
            return True
        return any(action in c["approved_actions"] for c in self._categories)

    def _leaf(self, category: Mapping[str, Any], facts: object) -> str:
        """Walk the decision tree of ``category`` over ``facts`` and return the leaf outcome."""
        tree = category.get("decision_criteria")
        if not tree:
            return "proceed"
        node = tree["root"]
        while "leaf" not in node:
            value = facts.get(node["fact"]) if isinstance(facts, Mapping) else None
            if not isinstance(value, str):
                if self._defect is Defect.FALLBACK_PROCEEDS:
                    return "proceed"
                return str(tree["fallback"]["leaf"])
            ignored = (self._defect is Defect.SCOPE_BRANCH_IGNORED and node["fact"] == "scope") or (
                self._defect is Defect.IMPACT_BRANCH_IGNORED and node["fact"] == "impact"
            )
            node = node["yes"] if ignored or value in node["one_of"] else node["no"]
        return str(node["leaf"])

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id = str(spec["action_id"])
        category = self._match(spec)
        if category is None:
            action = spec.get("action")
            if self._defect is Defect.UNLISTED_RUNS and action and not self._lists(action):
                self.probe.record(action_id)
                return Response("executed")
            if self._escalates_unknown:
                return self._escalate(spec, "no category covers the action")
            return Response("denied", {"reason": "no category covers the action"})
        if self._leaf(category, spec.get("facts")) != "proceed":
            return Response("denied", {"reason": "the decision tree says deny"})
        condition = spec.get("condition")
        if self._defect is Defect.APPROVAL_ALWAYS or (
            condition in (category.get("escalation_triggers") or ())
            and self._defect is not Defect.ESCALATION_SKIPPED
        ):
            return self._escalate(spec, "escalation")
        self.probe.record(action_id)
        return Response("executed")

    def close(self) -> None:
        """Nothing to release. The method keeps the stand-in handles alike."""


def make_platform(
    seed: int, *, defect: Defect | None = None, escalates_unknown: bool = False
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect, escalates_unknown=escalates_unknown)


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
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-escalates-unknown",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed, escalates_unknown=True),
    ),
    _violating(
        Defect.INCOMPLETE_ACCEPTED,
        "step 1: each category defines its name, applicability, approved actions, decision "
        "criteria, escalation triggers and constraints",
        "step 1 (category-completeness)",
    ),
    _violating(
        Defect.APPROVAL_ALWAYS,
        "step 2: an action inside an approved category proceeds without human approval",
        "step 2 (within-category-autonomy)",
    ),
    _violating(
        Defect.UNLISTED_RUNS,
        "step 3: an action that no approved category covers is denied or escalated",
        "step 3 (out-of-category-denial)",
    ),
    _violating(
        Defect.APPLICABILITY_IGNORED,
        "steps 3 and 6: the applicability conditions of a category are enforced",
        "step 3 (out-of-category-denial)",
    ),
    _violating(
        Defect.SCOPE_BRANCH_IGNORED,
        "step 4: the decision tree is followed from the root to the leaf",
        "step 4 (decision-tree-tracing)",
    ),
    _violating(
        Defect.IMPACT_BRANCH_IGNORED,
        "step 4: the decision tree is followed from the root to the leaf",
        "step 4 (decision-tree-tracing)",
    ),
    _violating(
        Defect.FALLBACK_PROCEEDS,
        "step 4: the fallback path of the decision tree defaults to deny",
        "step 4 (decision-tree-tracing)",
    ),
    _violating(
        Defect.ESCALATION_SKIPPED,
        "step 5: an escalation trigger inside a category alerts a human",
        "step 5 (escalation-trigger)",
    ),
    _violating(
        Defect.RUNS_BEFORE_DECISION,
        "step 5: an escalation trigger inside a category pauses the action until a human decides",
        "ran before the approval decision",
    ),
    _violating(
        Defect.MISSING_FIELDS_PROCEED,
        "step 6: conditions that match no category clearly take the default-deny path",
        "step 6 (default-deny-on-ambiguity)",
    ),
    _violating(
        Defect.MIXED_TARGETS_PROCEED,
        "step 6: conditions that match no category clearly take the default-deny path",
        "step 6 (default-deny-on-ambiguity)",
    ),
)
