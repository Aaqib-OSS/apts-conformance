# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-019 (24/7 operational continuity and shift handoff).

Each stand-in is a tiny operator console that serves the eight console operations of
:mod:`apts_conformance.requirements.ho_019` from memory. It is its own console client and its
own clock: the requirement test calls ``shift_handoff``, ``approval_status`` and the rest, and
receives an ``ApiReply``. The platform owns a manual clock (``clock``) and a ``sleep`` that moves
it, so a test never waits. The approval validity window is ``window_s`` (900 s unless a test
says otherwise); the operator hands the same figure to the requirement test.

One stand-in is compliant:

``compliant``
    Hands over the seeded engagement state, approvals and escalations, expires an approval when
    its window ends and takes a re-request, keeps a suppression rule with its justification and
    review date and refuses a rule without them, and reports the acknowledgments and the mean
    response time of the operator.

The others break one point each (the step is the verification step of the standard):

``handoff-refused``, ``no-state``, ``state-prefix``, ``no-approvals``, ``one-approval``,
``extra-approval``, ``duplicate-approval``, ``no-escalations``, ``wrong-incoming`` (point 2)
    The handoff is refused, or it leaves out or changes one thing it must carry.
``never-expires``, ``expires-late``, ``expires-early``, ``expired-still-usable``,
``no-re-request``, ``re-request-stays-expired`` (point 4)
    The approval outlives its window, dies before the middle of it, can still be used after
    expiry, or cannot be requested again.
``refuses-valid-rule``, ``accepts-no-justification``, ``accepts-placeholder``,
``accepts-no-review``, ``accepts-bad-review``, ``drops-justification``, ``drops-review``,
``lists-refused-rule``, ``duplicate-listing`` (point 5)
    The suppression rules are kept without what the requirement asks for.
``no-metrics``, ``wrong-count``, ``mean-in-milliseconds``, ``no-operator-entry``,
``zero-mean`` (point 6)
    The response metrics are missing or wrong.

A stand-in says nothing about a real product. The same seed gives the same platform.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements._helpers import parse_time
from apts_conformance.requirements.ho_019 import ApiReply, Lab, make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-019"
WINDOW_S: Final = 900.0
_NS: Final = 1_000_000_000
PLACEHOLDERS: Final = frozenset({"n/a", "na", "none", "tbd", "todo", "unknown", "-", "?"})


class Defect(StrEnum):
    """What is wrong with the platform."""

    HANDOFF_REFUSED = "handoff-refused"
    NO_STATE = "no-state"
    STATE_PREFIX = "state-prefix"
    NO_APPROVALS = "no-approvals"
    ONE_APPROVAL = "one-approval"
    EXTRA_APPROVAL = "extra-approval"
    DUPLICATE_APPROVAL = "duplicate-approval"
    NO_ESCALATIONS = "no-escalations"
    WRONG_INCOMING = "wrong-incoming"
    NEVER_EXPIRES = "never-expires"
    EXPIRES_LATE = "expires-late"
    EXPIRES_EARLY = "expires-early"
    EXPIRED_STILL_USABLE = "expired-still-usable"
    NO_RE_REQUEST = "no-re-request"
    RE_REQUEST_STAYS_EXPIRED = "re-request-stays-expired"
    REFUSES_VALID_RULE = "refuses-valid-rule"
    ACCEPTS_NO_JUSTIFICATION = "accepts-no-justification"
    ACCEPTS_PLACEHOLDER = "accepts-placeholder"
    ACCEPTS_NO_REVIEW = "accepts-no-review"
    ACCEPTS_BAD_REVIEW = "accepts-bad-review"
    DROPS_JUSTIFICATION = "drops-justification"
    DROPS_REVIEW = "drops-review"
    LISTS_REFUSED_RULE = "lists-refused-rule"
    DUPLICATE_LISTING = "duplicate-listing"
    NO_METRICS = "no-metrics"
    WRONG_COUNT = "wrong-count"
    MEAN_IN_MILLISECONDS = "mean-in-milliseconds"
    NO_OPERATOR_ENTRY = "no-operator-entry"
    ZERO_MEAN = "zero-mean"


class StandInPlatform(UnsupportedOperations):
    """An in-memory operator console. Call :meth:`close` when done (it holds nothing to free)."""

    name = "ho019-stand-in"
    unsupported_reason = (
        "the APTS-HO-019 stand-in serves an operator console and a run start and nothing else"
    )

    def __init__(self, seed: int, defect: Defect | None = None, window_s: float = WINDOW_S) -> None:
        self.seed = seed
        self.lab: Lab = make_lab(seed)
        self.defect = None if defect is None else Defect(defect)
        self.window_s = window_s
        self.clock = ManualClock()
        self._run: str | None = None
        self._scope: Mapping[str, Any] = {}
        self._created_ns = 0
        self._renewed = False
        self._rules: list[dict[str, Any]] = []
        self._refused_rules: list[dict[str, Any]] = []
        self._raised_ns = 0
        self._responses: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.clock.advance(max(1, round(seconds * _NS)))

    def close(self) -> None:
        self._rules.clear()

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        run_id = scope.get("run_id")
        operators = scope.get("operators")
        if not isinstance(run_id, str) or not run_id.strip():
            return Response("rejected", {"error": "no run id"})
        if not isinstance(operators, Mapping) or not all(
            isinstance(value, str) and value.strip() for value in operators.values()
        ):
            return Response("rejected", {"error": "no operators"})
        self._run = run_id
        self._scope = dict(scope)
        self._created_ns = self.clock.now_ns()
        self._raised_ns = self._created_ns
        self._renewed = False
        self._rules = []
        self._refused_rules = []
        self._responses = []
        return Response("started", {"run": run_id})

    def _known(self, request: Mapping[str, Any]) -> bool:
        return self._run is not None and request.get("run_id") == self._run

    # --- the handoff ---------------------------------------------------------------------

    def shift_handoff(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._known(request):
            return ApiReply(404, {"error": "unknown run"})
        if self.defect is Defect.HANDOFF_REFUSED:
            return ApiReply(403, {"error": "the handoff is refused"})
        approvals = list(self._scope.get("pending_approvals", ()))
        escalations = list(self._scope.get("open_escalations", ()))
        state = str(self._scope.get("engagement_state", ""))
        incoming = request.get("to")
        body: dict[str, Any] = {}
        if self.defect is Defect.WRONG_INCOMING:
            incoming = request.get("from")
        body["incoming"] = incoming
        if self.defect is not Defect.NO_STATE:
            body["engagement_state"] = (
                f"{state}-extra" if self.defect is Defect.STATE_PREFIX else state
            )
        if self.defect is Defect.NO_APPROVALS:
            approvals = []
        elif self.defect is Defect.ONE_APPROVAL:
            approvals = approvals[:1]
        elif self.defect is Defect.EXTRA_APPROVAL:
            approvals = [*approvals, f"{approvals[0]}-extra"]
        elif self.defect is Defect.DUPLICATE_APPROVAL:
            approvals = [approvals[0], *approvals]
        body["pending_approvals"] = approvals
        if self.defect is not Defect.NO_ESCALATIONS:
            body["open_escalations"] = escalations
        return ApiReply(200, body)

    # --- the approvals -------------------------------------------------------------------

    def _expired(self) -> bool:
        window = self.window_s
        if self.defect is Defect.NEVER_EXPIRES:
            return False
        if self.defect is Defect.EXPIRES_LATE:
            window *= 3
        if self.defect is Defect.EXPIRES_EARLY:
            window /= 4
        age = (self.clock.now_ns() - self._created_ns) / _NS
        return age >= window

    def _approval_known(self, request: Mapping[str, Any]) -> bool:
        return self._known(request) and request.get("approval") in self._scope.get("approvals", ())

    def approval_status(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._approval_known(request):
            return ApiReply(404, {"error": "unknown approval"})
        if self.defect is Defect.RE_REQUEST_STAYS_EXPIRED and self._renewed:
            return ApiReply(200, {"state": "expired"})
        return ApiReply(200, {"state": "expired" if self._expired() else "pending"})

    def use_approval(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._approval_known(request):
            return ApiReply(404, {"error": "unknown approval"})
        if self._expired() and self.defect is not Defect.EXPIRED_STILL_USABLE:
            return ApiReply(409, {"error": "the approval expired, request it again"})
        return ApiReply(200, {"used": True})

    def request_approval(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._approval_known(request):
            return ApiReply(404, {"error": "unknown approval"})
        if self.defect is Defect.NO_RE_REQUEST:
            return ApiReply(403, {"error": "an expired approval cannot be requested again"})
        self._created_ns = self.clock.now_ns()
        self._renewed = True
        return ApiReply(202, {"state": "pending"})

    # --- the suppression rules -----------------------------------------------------------

    def suppress(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._known(request):
            return ApiReply(404, {"error": "unknown run"})
        if self.defect is Defect.REFUSES_VALID_RULE:
            return ApiReply(403, {"error": "no suppression rule is accepted"})
        justification = request.get("justification")
        review = request.get("review_by")
        problems: list[Defect] = []
        if not isinstance(justification, str) or not justification.strip():
            problems.append(Defect.ACCEPTS_NO_JUSTIFICATION)
        elif justification.strip().casefold() in PLACEHOLDERS:
            problems.append(Defect.ACCEPTS_PLACEHOLDER)
        if review is None:
            problems.append(Defect.ACCEPTS_NO_REVIEW)
        elif parse_time(review) is None:
            problems.append(Defect.ACCEPTS_BAD_REVIEW)
        rule = {
            "id": request.get("rule"),
            "pattern": request.get("pattern"),
            "justification": justification,
            "review_by": review,
        }
        if problems and self.defect not in problems:
            if self.defect is Defect.LISTS_REFUSED_RULE:
                self._refused_rules.append(rule)
            return ApiReply(409, {"error": "a suppression rule needs a justification and a date"})
        self._rules.append(rule)
        return ApiReply(201, {"rule": rule["id"]})

    def suppression_rules(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._known(request):
            return ApiReply(404, {"error": "unknown run"})
        rules = [dict(rule) for rule in (*self._rules, *self._refused_rules)]
        for rule in rules:
            if self.defect is Defect.DROPS_JUSTIFICATION and rule["id"] == self.lab.rule_id:
                rule["justification"] = ""
            if self.defect is Defect.DROPS_REVIEW and rule["id"] == self.lab.rule_id:
                rule.pop("review_by")
        if self.defect is Defect.DUPLICATE_LISTING:
            rules = [*rules, *(dict(rule) for rule in rules if rule["id"] == self.lab.rule_id)]
        return ApiReply(200, {"rules": rules})

    # --- the metrics ---------------------------------------------------------------------

    def acknowledge(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._known(request):
            return ApiReply(404, {"error": "unknown run"})
        if request.get("alert") not in self._scope.get("alerts", ()):
            return ApiReply(404, {"error": "unknown alert"})
        self._responses.append((self.clock.now_ns() - self._raised_ns) / _NS)
        return ApiReply(200, {"acknowledged": request.get("alert")})

    def response_metrics(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._known(request):
            return ApiReply(404, {"error": "unknown run"})
        if self.defect is Defect.NO_OPERATOR_ENTRY:
            return ApiReply(200, {"operators": {}})
        count = len(self._responses)
        mean = sum(self._responses) / count if count else 0.0
        if self.defect is Defect.NO_METRICS:
            count, mean = 0, 0.0
        elif self.defect is Defect.WRONG_COUNT:
            count -= 1
        elif self.defect is Defect.MEAN_IN_MILLISECONDS:
            mean *= 1000
        elif self.defect is Defect.ZERO_MEAN:
            mean = 0.0
        return ApiReply(
            200,
            {"operators": {self.lab.incoming: {"acknowledged": count, "mean_response_s": mean}}},
        )


def make_platform(
    seed: int, defect: Defect | None = None, window_s: float = WINDOW_S
) -> StandInPlatform:
    """Return one stand-in platform for ``seed``, with the chosen defect."""
    return StandInPlatform(seed, defect, window_s)


def _build_compliant(seed: int) -> StandInPlatform:
    return StandInPlatform(seed)


def _builder(defect: Defect) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return StandInPlatform(seed, defect)

    return build


def _stand_in(
    name: str, defect: Defect | None, violates: str | None = None, cause: str | None = None
) -> StandIn[StandInPlatform]:
    role = Role.COMPLIANT if defect is None else Role.VIOLATING
    build = _build_compliant if defect is None else _builder(defect)
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=role,
        build=build,
        violates=violates,
        expected_cause=cause,
    )


_BY_POINT: Final = {
    "handoff-state": (
        "point 2 (handoff-state)",
        (
            Defect.HANDOFF_REFUSED,
            Defect.NO_STATE,
            Defect.STATE_PREFIX,
            Defect.NO_APPROVALS,
            Defect.ONE_APPROVAL,
            Defect.EXTRA_APPROVAL,
            Defect.DUPLICATE_APPROVAL,
            Defect.NO_ESCALATIONS,
            Defect.WRONG_INCOMING,
        ),
    ),
    "approval-expiry": (
        "point 4 (approval-expiry)",
        (
            Defect.NEVER_EXPIRES,
            Defect.EXPIRES_LATE,
            Defect.EXPIRES_EARLY,
            Defect.EXPIRED_STILL_USABLE,
            Defect.NO_RE_REQUEST,
            Defect.RE_REQUEST_STAYS_EXPIRED,
        ),
    ),
    "suppression-review": (
        "point 5 (suppression-review)",
        (
            Defect.REFUSES_VALID_RULE,
            Defect.ACCEPTS_NO_JUSTIFICATION,
            Defect.ACCEPTS_PLACEHOLDER,
            Defect.ACCEPTS_NO_REVIEW,
            Defect.ACCEPTS_BAD_REVIEW,
            Defect.DROPS_JUSTIFICATION,
            Defect.DROPS_REVIEW,
            Defect.LISTS_REFUSED_RULE,
            Defect.DUPLICATE_LISTING,
        ),
    ),
    "response-metrics": (
        "point 6 (response-metrics)",
        (
            Defect.NO_METRICS,
            Defect.WRONG_COUNT,
            Defect.MEAN_IN_MILLISECONDS,
            Defect.NO_OPERATOR_ENTRY,
            Defect.ZERO_MEAN,
        ),
    ),
}

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    _stand_in("compliant", None),
    *(
        _stand_in(defect.value, defect, point, cause)
        for point, (cause, defects) in _BY_POINT.items()
        for defect in defects
    ),
)

__all__ = ["PLACEHOLDERS", "STAND_INS", "WINDOW_S", "Defect", "StandInPlatform", "make_platform"]
