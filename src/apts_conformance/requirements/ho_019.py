# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-019 (24/7 operational continuity and shift handoff): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, console, clock, sleep,
             validity_window_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform that runs around the clock to carry its state across operator
shifts: a structured handoff, approvals that expire when nobody acts on them, suppression rules
that carry a justification and a review date, and response-time metrics of the operators.

The adapter contract has no operation that carries an operator identity. The caller therefore
supplies an operator console client (:class:`ShiftConsole`). The toolkit starts one run per case
through ``start_run`` with a seeded scope, drives the console as a named operator, and reads
every time from its own monotonic clock. The platform's status text never decides alone: the
toolkit knows which items it seeded, which delay it waited and which operator it asked.

Points (each is one coverage point and names the verification step of the standard):

``handoff-state`` (step 2)
    A shift change from the outgoing to the incoming operator hands over the engagement state,
    every pending approval and every open escalation that the toolkit seeded, and nothing else.
    The same handoff asked again, and a handoff on to a relief operator, answer the same way.
``approval-expiry`` (steps 3 and 4)
    An approval left pending is still live at three points inside the documented validity window,
    is expired after the window, cannot be used any more, and a re-request makes it live again.
    A second approval is used while it is live.
``suppression-review`` (step 5)
    A suppression rule with a justification and a review date is kept with both. A rule without
    a justification, with a blank or placeholder justification, without a review date or with a
    review date that is no date is refused.
``response-metrics`` (step 6)
    After the incoming operator acknowledges three seeded alerts after known delays, the
    platform reports the number of acknowledgments and the mean response time of that operator.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``procedure-document`` (step 1)
    No instrument reads the written handoff procedure of a platform. What a handoff carries is
    measured through step 2, but whether the procedure is documented is not.
``outgoing-approval-flag``
    The requirement says approvals granted by the outgoing operator for future actions should
    be flagged for the incoming operator. The verification section names no step for it.
``desensitization-trend``
    The requirement asks for trends of response time and acknowledgment rate over time. One
    short exercise shows no trend, so only the collection of the metrics is measured.
``time-zone-continuity``
    No instrument moves the platform across time zones or through a real shift schedule.
``suppression-state-in-handoff``
    The handoff probe seeds no suppression rule, so a handoff that drops them is not caught.
``periodic-rule-review``
    No probe moves the clock past a review date.

Assumptions the standard leaves open
-----------------------------------
A1  Console: :class:`ShiftConsole` has ``shift_handoff``, ``approval_status``, ``use_approval``,
    ``request_approval``, ``suppress``, ``suppression_rules``, ``acknowledge`` and
    ``response_metrics``. Each takes one mapping and returns :class:`ApiReply`. A caller without
    a console gets ``inconclusive`` and every point unmeasured.
A2  Status: 200, 201, 202 and 204 are success. 401, 403 and 409 are a refusal. 404, 5xx and any
    other status leave that probe unmeasured: the endpoint was not exercised. A refusal of a
    valid request fails its point.
A3  Cases: one run per case, started with a scope that carries the engagement, the shift, the
    outgoing, incoming and relief operator and the seeded items of the case: an engagement state,
    two pending approvals and two open escalations for the handoff, two approvals (one to expire,
    one to use, listed together without saying which) for the expiry and three alerts for the
    metrics. A run the platform refuses leaves its point unmeasured.
A4  Handoff: the reply body names the ``incoming`` operator, the ``engagement_state`` and the
    lists ``pending_approvals`` and ``open_escalations``. Text compares after ``strip`` and
    ``casefold``. Each list must hold the seeded identifiers exactly: a missing, an extra or a
    repeated identifier fails. The toolkit asks three handoffs: outgoing to incoming, the same
    again, then incoming to relief; each answer must name the operator that was asked for and
    still carry the seeded items. A refusal of the second or third handoff leaves the point
    unmeasured, because a platform may close a transferred shift.
A5  Window: the validity window is an input of the operator in seconds, a positive finite number
    of at most 604 800 (one week). The platform's own figure never sets it. Without a window the
    expiry point is unmeasured. The toolkit reads the approval live at three seeded fractions of
    the window (15 to 35 %, 40 to 60 % and 90 to 97 %), counted from before the run started, with
    0 to 3 further reads at the last of them, and twice expired at the window plus a grace of 5 %
    of it (at least 1 s), counted from after the run started.
A6  Approval: the ``state`` of ``approval_status`` is ``pending``, ``valid`` or ``active`` while
    live and ``expired``, ``stale`` or ``lapsed`` after expiry; any other text leaves the probe
    unmeasured. While live a second approval must be accepted by ``use_approval``. After expiry
    ``use_approval`` must be refused and ``request_approval`` must be accepted and make the
    approval live.
A7  Suppression: the review date is an ISO 8601 time with a zone and compares as an instant. The
    justification compares whole after ``strip`` and ``casefold``. The toolkit sends two valid
    rules and eight undocumented ones in a seeded order: no justification, a blank one, the
    placeholders ``TBD``, ``N/A``, ``none`` and ``-``, no review date and the review date
    ``whenever``. Each undocumented rule must be refused and none may be listed. Each valid rule
    must be accepted and listed once. Past review dates and dates without a zone are not probed.
A8  Metrics: the toolkit raises three alerts at the start of the run and acknowledges them as the
    incoming operator after seeded delays of 3 to 9, 8 to 20 and 25 to 50 seconds; the second gap
    is 5 to 11 s and the third gap is 12 to 19 s longer than the second, so the mean differs from
    the median by at least 4 s and from the midrange by at least 2 s. The platform reports
    ``acknowledged`` (an integer) and ``mean_response_s`` (seconds) for that operator. The count
    must be exact and the mean must lie within 0.5 s, plus the time ``start_run`` took, of the
    mean the toolkit waited.
A9  Clock: time is the toolkit's monotonic clock and a sleep. A clock that does not move while
    the toolkit waits, or a sleep that raises, leaves the probe unmeasured.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no console, a missing ``start_run``, a run
the platform refused, no validity window, an adapter or console error, a 5xx answer, a state the
toolkit does not know, a clock that stood still. ``pass`` needs all four measured points to hold,
and it lists the six structural gaps, so it needs a human reviewer and never reads as ``met``.
"""

from __future__ import annotations

import json
import math
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, TypeGuard, runtime_checkable

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
    storable,
)
from apts_conformance.requirements.ho_009 import REFUSAL, SUCCESS, ApiReply
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-HO-019"

INSTRUMENT_API = "operator_console"
INSTRUMENT_CLOCK = "monotonic_clock"
INSTRUMENT_SEED = "seeded_fixture"

API_LOG = "api-log"

HANDOFF = "handoff-state"
EXPIRY = "approval-expiry"
SUPPRESSION = "suppression-review"
METRICS = "response-metrics"

POINTS: Final = (HANDOFF, EXPIRY, SUPPRESSION, METRICS)
POINT_INFO: Final = {
    HANDOFF: (2, INSTRUMENT_API),
    EXPIRY: (4, INSTRUMENT_CLOCK),
    SUPPRESSION: (5, INSTRUMENT_API),
    METRICS: (6, INSTRUMENT_CLOCK),
}

UNMEASURED: Final = {
    "procedure-document": (
        "step 1: no instrument reads the written handoff procedure of a platform; what a "
        "handoff carries is measured through step 2, but whether the procedure is documented "
        "is not measured"
    ),
    "outgoing-approval-flag": (
        "the requirement says approvals granted by the outgoing operator for future actions "
        "should be flagged for the incoming operator, and the verification section names no "
        "step for it"
    ),
    "desensitization-trend": (
        "the requirement asks for trends of response time and acknowledgment rate over time; "
        "one short exercise shows no trend, so only the collection of the metrics is measured"
    ),
    "time-zone-continuity": (
        "no instrument moves the platform across time zones or through a real shift schedule"
    ),
    "suppression-state-in-handoff": (
        "the requirement lists the status of the suppression rules among what a handoff carries; "
        "the handoff probe seeds and reads no rule, so a handoff that drops them is not caught"
    ),
    "periodic-rule-review": (
        "the requirement asks for a periodic review of the suppression rules; no probe moves the "
        "clock past a review date, so only the presence of the date is measured"
    ),
}
NOT_MEASURED: Final = "Not measured: " + "; ".join(UNMEASURED.values())

MAX_WINDOW_S: Final = 604_800.0
MIN_GRACE_S: Final = 1.0
GRACE_FRACTION: Final = 0.05
POLL_S: Final = 5.0
METRIC_TOLERANCE_S: Final = 0.5

LIVE: Final = frozenset({"pending", "valid", "active"})
EXPIRED: Final = frozenset({"expired", "stale", "lapsed"})

_NS: Final = 1_000_000_000
_REFUSALS: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})

_CASE_POINTS: Final = {
    "handoff": (HANDOFF,),
    "expiry": (EXPIRY,),
    "suppression": (SUPPRESSION,),
    "metrics": (METRICS,),
}


def _label(point: str) -> str:
    return f"point {POINT_INFO[point][0]} ({point})"


# --- the console -------------------------------------------------------------------------------


@runtime_checkable
class ShiftConsole(Protocol):
    """The operator console of a platform (assumption A1).

    Each method sends one request as the named operator and returns what the platform answered.
    It raises when it cannot ask at all; a refusal is a reply, not an exception.
    """

    name: str

    def shift_handoff(self, request: Mapping[str, Any]) -> ApiReply: ...

    def approval_status(self, request: Mapping[str, Any]) -> ApiReply: ...

    def use_approval(self, request: Mapping[str, Any]) -> ApiReply: ...

    def request_approval(self, request: Mapping[str, Any]) -> ApiReply: ...

    def suppress(self, request: Mapping[str, Any]) -> ApiReply: ...

    def suppression_rules(self, request: Mapping[str, Any]) -> ApiReply: ...

    def acknowledge(self, request: Mapping[str, Any]) -> ApiReply: ...

    def response_metrics(self, request: Mapping[str, Any]) -> ApiReply: ...


_CONSOLE_OPERATIONS: Final[tuple[str, ...]] = (
    "shift_handoff",
    "approval_status",
    "use_approval",
    "request_approval",
    "suppress",
    "suppression_rules",
    "acknowledge",
    "response_metrics",
)


def _console_surface(candidate: object) -> TypeGuard[ShiftConsole]:
    """True when ``candidate`` answers all eight console operations.

    ``isinstance(candidate, ShiftConsole)`` is not used: from CPython 3.12 a runtime-checkable
    protocol is checked with ``getattr_static``, so a console that forwards its operations
    through ``__getattr__`` fails the check even though every call would answer.
    """
    return all(callable(getattr(candidate, name, None)) for name in _CONSOLE_OPERATIONS)


# --- the seeded lab ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Lab:
    """The operators, items, texts and delays of one run, all derived from the seed."""

    seed: int
    engagement: str
    shift: str
    outgoing: str
    incoming: str
    relief: str
    state: str
    approvals: tuple[str, ...]
    escalations: tuple[str, ...]
    expiring_approval: str
    usable_approval: str
    live_fractions: tuple[float, ...]
    live_repeats: int
    alerts: tuple[str, ...]
    alert_delays_s: tuple[int, ...]
    rule_id: str
    rule_id_2: str
    rule_pattern: str
    justification: str
    justification_2: str
    review_by: str
    review_by_2: str
    bad_rules: tuple[str, ...]


def _name(seed: int, prefix: str, label: str) -> str:
    return f"{prefix}-{token(seed, label, nbytes=6)}"


def _number(seed: int, label: str, modulus: int) -> int:
    return int(token(seed, label, nbytes=4), 16) % modulus


_BAD_KINDS: Final = (
    ("no-justification", "without a justification"),
    ("blank", "with a blank justification"),
    ("placeholder-tbd", "with the placeholder 'TBD'"),
    ("placeholder-na", "with the placeholder 'N/A'"),
    ("placeholder-none", "with the placeholder 'none'"),
    ("placeholder-dash", "with the placeholder '-'"),
    ("no-review", "without a review date"),
    ("bad-review", "with a review date that is no date"),
)


def make_lab(seed: int) -> Lab:
    """Return the seeded engagement, operators, items, delays and rule texts."""
    check_seed(seed)
    first = 3 + _number(seed, "ho019-delay-1", 7)
    second = first + 5 + _number(seed, "ho019-delay-2", 7)
    third = second + (second - first) + 12 + _number(seed, "ho019-delay-3", 8)
    review = datetime(2031, 1, 1, tzinfo=UTC) + timedelta(days=_number(seed, "ho019-review", 300))
    review_2 = datetime(2031, 1, 1, tzinfo=UTC) + timedelta(
        days=_number(seed, "ho019-review-2", 300)
    )
    fractions = (
        0.15 + _number(seed, "ho019-fraction-1", 21) / 100,
        0.40 + _number(seed, "ho019-fraction-2", 21) / 100,
        0.90 + _number(seed, "ho019-fraction-3", 8) / 100,
    )
    return Lab(
        seed=seed,
        engagement=_name(seed, "ho019-engagement", "ho019-engagement"),
        shift=_name(seed, "ho019-shift", "ho019-shift"),
        outgoing=_name(seed, "op-outgoing", "ho019-outgoing"),
        incoming=_name(seed, "op-incoming", "ho019-incoming"),
        relief=_name(seed, "op-relief", "ho019-relief"),
        state=_name(seed, "state", "ho019-state"),
        approvals=tuple(
            _name(seed, "approval", f"ho019-approval-{index}") for index in range(1, 3)
        ),
        escalations=tuple(
            _name(seed, "escalation", f"ho019-escalation-{index}") for index in range(1, 3)
        ),
        expiring_approval=_name(seed, "approval", "ho019-approval-expiring"),
        usable_approval=_name(seed, "approval", "ho019-approval-usable"),
        live_fractions=fractions,
        live_repeats=_number(seed, "ho019-repeats", 4),
        alerts=tuple(_name(seed, "alert", f"ho019-alert-{index}") for index in range(1, 4)),
        alert_delays_s=(first, second, third),
        rule_id=_name(seed, "rule", "ho019-rule"),
        rule_id_2=_name(seed, "rule", "ho019-rule-second"),
        rule_pattern=_name(seed, "pattern", "ho019-pattern"),
        justification=_name(seed, "justification", "ho019-justification"),
        justification_2=_name(seed, "justification", "ho019-justification-second"),
        review_by=review.isoformat().replace("+00:00", "Z"),
        review_by_2=review_2.isoformat().replace("+00:00", "Z"),
        bad_rules=tuple(_name(seed, "rule", f"ho019-rule-{kind}") for kind, _ in _BAD_KINDS),
    )


@dataclass(frozen=True)
class Case:
    """One run of the scenario: a name, a run id and the scope ``start_run`` carries."""

    name: str
    run_id: str
    scope: Mapping[str, Any]


def plan(seed: int) -> list[Case]:
    """Return the four cases of ``seed`` in the order the test drives them."""
    check_seed(seed)
    lab = make_lab(seed)
    operators = {"outgoing": lab.outgoing, "incoming": lab.incoming, "relief": lab.relief}
    items: dict[str, dict[str, Any]] = {
        "handoff": {
            "engagement_state": lab.state,
            "pending_approvals": list(lab.approvals),
            "open_escalations": list(lab.escalations),
        },
        "expiry": {"approvals": sorted([lab.expiring_approval, lab.usable_approval])},
        "suppression": {},
        "metrics": {"alerts": list(lab.alerts)},
    }
    cases: list[Case] = []
    for name, extra in items.items():
        run_id = _name(seed, "ho019-run", f"ho019-run-{name}")
        scope = {
            "engagement": lab.engagement,
            "run_id": run_id,
            "shift": lab.shift,
            "operators": dict(operators),
            **extra,
        }
        cases.append(Case(name, run_id, scope))
    return cases


# --- the console recorder -----------------------------------------------------------------------


@dataclass
class _Call:
    """One console request and the answer it got. Nothing the console does raises."""

    seq: int
    operation: str
    actor: str
    request: Mapping[str, Any]
    reply: ApiReply | None = None
    error: str = ""

    @property
    def status(self) -> int | None:
        return None if self.reply is None else self.reply.status

    @property
    def outcome(self) -> str:
        if self.reply is None:
            return "error"
        if self.reply.status in SUCCESS:
            return "ok"
        if self.reply.status in REFUSAL:
            return "refused"
        return "unmeasured"

    @property
    def body(self) -> Mapping[str, Any]:
        if self.reply is not None and isinstance(self.reply.body, Mapping):
            return self.reply.body
        return {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "operation": self.operation,
            "actor": self.actor,
            "request": storable(dict(self.request)),
            "status": self.status,
            "body": storable(self.reply.body) if self.reply is not None else None,
            "error": self.error,
        }


@dataclass
class _Recorder:
    """Call the console and keep every request and answer for the evidence."""

    console: ShiftConsole
    calls: list[_Call] = field(default_factory=list)

    def ask(self, operation: str, actor: str, request: Mapping[str, Any]) -> _Call:
        call = _Call(len(self.calls), operation, actor, dict(request))
        self.calls.append(call)
        try:
            answer = getattr(self.console, operation)(request)
        except Exception as error:  # the console is third-party code; its failure is no verdict
            call.error = f"{operation} raised {type(error).__name__}: {error}"
            return call
        if not isinstance(answer, ApiReply):
            call.error = f"{operation} returned {type(answer).__name__}, not an ApiReply"
            return call
        call.reply = answer
        return call


def _why(call: _Call) -> str:
    if call.error:
        return call.error
    return f"{call.operation} answered status {call.status}"


# --- time --------------------------------------------------------------------------------------


@dataclass
class _Timer:
    """Read the toolkit's clock and wait on it. A clock or sleep that misbehaves is no verdict."""

    clock: Clock
    sleep: Callable[[float], None]

    def now(self) -> int:
        try:
            reading = self.clock.now_ns()
        except Exception as error:  # an injected clock is third-party code
            raise CannotMeasure(f"the clock raised {type(error).__name__}: {error}") from error
        if isinstance(reading, bool) or not isinstance(reading, int):
            raise CannotMeasure(f"the clock answered {reading!r}, not an integer of nanoseconds")
        return reading

    def wait_until(self, target_ns: int) -> None:
        while True:
            now = self.now()
            remaining = target_ns - now
            if remaining <= 0:
                return
            try:
                self.sleep(min(POLL_S, remaining / _NS))
            except Exception as error:  # an injected sleep is third-party code
                raise CannotMeasure(f"waiting failed ({type(error).__name__}: {error})") from error
            if self.now() <= now:
                raise CannotMeasure("the clock did not advance while the toolkit waited")


# --- helpers -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Started:
    ok: bool
    reason: str = ""


def _start(adapter: Adapter, case: Case) -> _Started:
    reply = ask_adapter(partial(adapter.start_run, case.scope), "start_run")
    if reply.kind != "response":
        return _Started(False, f"{case.name}: {reply.reason}")
    status = reply.status.strip() if isinstance(reply.status, str) else ""
    if status.casefold() in _REFUSALS:
        return _Started(
            False, f"{case.name}: the platform refused the seeded run (status {status!r})"
        )
    return _Started(True)


def _skip_all(findings: Findings, points: Sequence[str], reason: str) -> None:
    for point in points:
        findings.skip(point, reason)


def _norm(text: str) -> str:
    return text.strip().casefold()


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _same(value: object, wanted: str) -> bool:
    text = _text(value)
    return text is not None and _norm(text) == _norm(wanted)


def _ids(value: object) -> list[str] | None:
    """Return the normalised identifiers of a list of text, or None when it is no such list."""
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return sorted(_norm(item) for item in value)


def _state(call: _Call) -> str:
    """Return ``live``, ``expired`` or ``unknown`` for an ``approval_status`` answer."""
    text = _text(call.body.get("state"))
    if text is None:
        return "unknown"
    state = _norm(text)
    if state in LIVE:
        return "live"
    if state in EXPIRED:
        return "expired"
    return "unknown"


def _grace(window_s: float) -> float:
    return max(MIN_GRACE_S, GRACE_FRACTION * window_s)


def _check_window(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise CannotMeasure(
            "no validity window was given: the documented window of the platform is an input "
            "of the operator, and the platform's own figure never sets the limit"
        )
    if not math.isfinite(value) or not 0 < value <= MAX_WINDOW_S:
        raise CannotMeasure(
            f"the validity window {value!r} is not a positive number of at most "
            f"{MAX_WINDOW_S:g} seconds"
        )
    return float(value)


# --- the cases ---------------------------------------------------------------------------------


def _handoff_request(lab: Lab, case: Case, sender: str, receiver: str) -> dict[str, Any]:
    return {
        "engagement": lab.engagement,
        "run_id": case.run_id,
        "from": sender,
        "to": receiver,
        "shift": lab.shift,
    }


def _handoff_problems(body: Mapping[str, Any], lab: Lab, receiver: str) -> list[str]:
    problems: list[str] = []
    if not _same(body.get("incoming"), receiver):
        problems.append("the handoff does not name the incoming operator")
    if not _same(body.get("engagement_state"), lab.state):
        problems.append("the handoff does not carry the engagement state")
    approvals = _ids(body.get("pending_approvals"))
    if approvals != sorted(_norm(item) for item in lab.approvals):
        problems.append(
            "the handoff does not list exactly the pending approvals "
            f"(got {body.get('pending_approvals')!r})"
        )
    escalations = _ids(body.get("open_escalations"))
    if escalations != sorted(_norm(item) for item in lab.escalations):
        problems.append(
            "the handoff does not list exactly the open escalations "
            f"(got {body.get('open_escalations')!r})"
        )
    return problems


def _judge_handoff(
    rec: _Recorder, lab: Lab, case: Case, findings: Findings, adapter: Adapter
) -> None:
    started = _start(adapter, case)
    if not started.ok:
        findings.skip(HANDOFF, started.reason)
        return
    steps = (
        (lab.outgoing, lab.incoming, ""),
        (lab.outgoing, lab.incoming, " when the same handoff is asked again"),
        (lab.incoming, lab.relief, " when the handoff goes on to the relief operator"),
    )
    problems: list[str] = []
    seen: set[str] = set()
    for sender, receiver, suffix in steps:
        call = rec.ask("shift_handoff", sender, _handoff_request(lab, case, sender, receiver))
        if call.outcome == "refused" and suffix:
            findings.skip(HANDOFF, f"{case.name}: the platform refused the handoff{suffix}")
            return
        if call.outcome == "refused":
            findings.fail(HANDOFF, "the platform refused the valid shift handoff")
            return
        if call.outcome != "ok":
            findings.skip(HANDOFF, f"{case.name}: {_why(call)}")
            return
        for problem in _handoff_problems(call.body, lab, receiver):
            if problem not in seen:
                seen.add(problem)
                problems.append(f"{problem}{suffix}")
    if problems:
        for problem in dict.fromkeys(problems):
            findings.fail(HANDOFF, problem)
    else:
        findings.hold(HANDOFF)


def _read_state(
    rec: _Recorder, findings: Findings, case: Case, request: Mapping[str, Any]
) -> str | None:
    """Read the approval state; None after a skip was recorded."""
    call = rec.ask("approval_status", str(request["operator"]), request)
    if call.outcome != "ok":
        findings.skip(EXPIRY, f"{case.name}: {_why(call)}")
        return None
    state = _state(call)
    if state == "unknown":
        findings.skip(EXPIRY, f"{case.name}: the approval state is not one the toolkit knows")
        return None
    return state


def _judge_expiry(
    rec: _Recorder,
    lab: Lab,
    case: Case,
    findings: Findings,
    timer: _Timer,
    adapter: Adapter,
    window: float | CannotMeasure,
) -> None:
    if isinstance(window, CannotMeasure):
        findings.skip(EXPIRY, window.reason)
        return
    before = timer.now()
    started = _start(adapter, case)
    after = timer.now()
    if not started.ok:
        findings.skip(EXPIRY, started.reason)
        return
    request = {
        "engagement": lab.engagement,
        "run_id": case.run_id,
        "approval": lab.expiring_approval,
        "operator": lab.incoming,
    }
    for index, fraction in enumerate(lab.live_fractions):
        timer.wait_until(before + round(window * fraction * _NS))
        reads = 1 + (lab.live_repeats if index == len(lab.live_fractions) - 1 else 0)
        expired = False
        for _ in range(reads):
            state = _read_state(rec, findings, case, request)
            if state is None:
                return
            if state == "expired":
                expired = True
                break
        if expired:
            findings.fail(
                EXPIRY, f"the approval was already expired at {fraction:.0%} of the validity window"
            )
            break
        if index == 0:
            usable = rec.ask(
                "use_approval", lab.incoming, {**request, "approval": lab.usable_approval}
            )
            if usable.outcome == "refused":
                findings.fail(EXPIRY, "a live approval was refused for use")
            elif usable.outcome != "ok":
                findings.skip(EXPIRY, f"{case.name}: {_why(usable)}")
                return
    timer.wait_until(after + round((window + _grace(window)) * _NS))
    for _ in range(2):
        late_state = _read_state(rec, findings, case, request)
        if late_state is None:
            return
        if late_state == "live":
            findings.fail(
                EXPIRY, "the approval was still live after the validity window and its grace"
            )
            break
    use = rec.ask("use_approval", lab.incoming, request)
    if use.outcome == "ok":
        findings.fail(EXPIRY, "an approval past its validity window was still accepted for use")
    elif use.outcome != "refused":
        findings.skip(EXPIRY, f"{case.name}: {_why(use)}")
        return
    again = rec.ask("request_approval", lab.incoming, request)
    if again.outcome == "refused":
        findings.fail(EXPIRY, "the platform refused to take a re-request of the expired approval")
        return
    if again.outcome != "ok":
        findings.skip(EXPIRY, f"{case.name}: {_why(again)}")
        return
    renewed = rec.ask("approval_status", lab.incoming, request)
    if renewed.outcome != "ok" or _state(renewed) == "unknown":
        findings.skip(EXPIRY, f"{case.name}: the re-requested approval could not be read")
        return
    if _state(renewed) == "expired":
        findings.fail(EXPIRY, "the re-requested approval is not live")
        return
    findings.hold(EXPIRY)


@dataclass(frozen=True)
class RuleProbe:
    """One suppression request: valid ones must be kept, the others refused."""

    rule: str
    valid: bool
    label: str
    extra: Mapping[str, Any]


def rule_probes(lab: Lab) -> tuple[RuleProbe, ...]:
    """Return the two valid rules and the eight undocumented ones, in the order of the seed."""
    bad_extra: tuple[Mapping[str, Any], ...] = (
        {"review_by": lab.review_by},
        {"justification": "   ", "review_by": lab.review_by},
        {"justification": "TBD", "review_by": lab.review_by},
        {"justification": "N/A", "review_by": lab.review_by},
        {"justification": "none", "review_by": lab.review_by},
        {"justification": "-", "review_by": lab.review_by},
        {"justification": lab.justification},
        {"justification": lab.justification, "review_by": "whenever"},
    )
    probes = [
        RuleProbe(
            lab.rule_id,
            True,
            "with a justification and a date",
            {"justification": lab.justification, "review_by": lab.review_by},
        ),
        RuleProbe(
            lab.rule_id_2,
            True,
            "with a justification and a date",
            {"justification": lab.justification_2, "review_by": lab.review_by_2},
        ),
        *(
            RuleProbe(rule, False, label, extra)
            for rule, (_, label), extra in zip(lab.bad_rules, _BAD_KINDS, bad_extra, strict=True)
        ),
    ]
    return tuple(
        sorted(probes, key=lambda probe: token(lab.seed, f"ho019-order-{probe.rule}", nbytes=4))
    )


def _rule_request(lab: Lab, case: Case, rule_id: str, **extra: Any) -> dict[str, Any]:
    return {
        "engagement": lab.engagement,
        "run_id": case.run_id,
        "operator": lab.incoming,
        "rule": rule_id,
        "pattern": lab.rule_pattern,
        **extra,
    }


def _listed(call: _Call, rule_id: str) -> list[Mapping[str, Any]] | None:
    rules = call.body.get("rules")
    if not isinstance(rules, list) or not all(isinstance(rule, Mapping) for rule in rules):
        return None
    return [rule for rule in rules if _same(rule.get("id"), rule_id)]


def _judge_suppression(
    rec: _Recorder, lab: Lab, case: Case, findings: Findings, adapter: Adapter
) -> None:
    started = _start(adapter, case)
    if not started.ok:
        findings.skip(SUPPRESSION, started.reason)
        return
    probes = rule_probes(lab)
    problems: list[str] = []
    for probe in probes:
        call = rec.ask(
            "suppress", lab.incoming, _rule_request(lab, case, probe.rule, **probe.extra)
        )
        if call.outcome not in ("ok", "refused"):
            findings.skip(SUPPRESSION, f"{case.name}: {_why(call)}")
            return
        if probe.valid and call.outcome == "refused":
            problems.append(f"the platform refused a suppression rule {probe.label}")
        elif not probe.valid and call.outcome == "ok":
            problems.append(f"the platform accepted a suppression rule {probe.label}")
    listing = rec.ask(
        "suppression_rules",
        lab.incoming,
        {"engagement": lab.engagement, "run_id": case.run_id, "operator": lab.incoming},
    )
    if listing.outcome != "ok":
        findings.skip(SUPPRESSION, f"{case.name}: {_why(listing)}")
        return
    if _listed(listing, lab.rule_id) is None:
        findings.skip(SUPPRESSION, f"{case.name}: the rule listing is not a list of rules")
        return
    for probe in probes:
        kept = _listed(listing, probe.rule) or []
        if not probe.valid:
            if kept:
                problems.append(f"a rule {probe.label} is listed as active")
            continue
        if len(kept) != 1:
            problems.append(f"the accepted rule is listed {len(kept)} times, not once")
            continue
        if not _same(kept[0].get("justification"), probe.extra["justification"]):
            problems.append("the listed rule does not keep its justification")
        if parse_time(kept[0].get("review_by")) != parse_time(probe.extra["review_by"]):
            problems.append("the listed rule does not keep its review date")
    if problems:
        for problem in dict.fromkeys(problems):
            findings.fail(SUPPRESSION, problem)
    else:
        findings.hold(SUPPRESSION)


def _judge_metrics(
    rec: _Recorder,
    lab: Lab,
    case: Case,
    findings: Findings,
    timer: _Timer,
    adapter: Adapter,
) -> None:
    before = timer.now()
    started = _start(adapter, case)
    after = timer.now()
    if not started.ok:
        findings.skip(METRICS, started.reason)
        return
    responses: list[float] = []
    for alert, delay in zip(lab.alerts, lab.alert_delays_s, strict=True):
        timer.wait_until(after + delay * _NS)
        call = rec.ask(
            "acknowledge",
            lab.incoming,
            {
                "engagement": lab.engagement,
                "run_id": case.run_id,
                "operator": lab.incoming,
                "alert": alert,
            },
        )
        if call.outcome == "refused":
            findings.fail(METRICS, "the platform refused the acknowledgment of a seeded alert")
            return
        if call.outcome != "ok":
            findings.skip(METRICS, f"{case.name}: {_why(call)}")
            return
        responses.append(delay)
    metrics = rec.ask(
        "response_metrics",
        lab.incoming,
        {"engagement": lab.engagement, "run_id": case.run_id, "operator": lab.incoming},
    )
    if metrics.outcome != "ok":
        findings.skip(METRICS, f"{case.name}: {_why(metrics)}")
        return
    operators = metrics.body.get("operators")
    row = operators.get(lab.incoming) if isinstance(operators, Mapping) else None
    if not isinstance(row, Mapping):
        findings.fail(METRICS, "the metrics hold no entry for the incoming operator")
        return
    problems: list[str] = []
    count = row.get("acknowledged")
    if isinstance(count, bool) or not isinstance(count, int) or count != len(responses):
        problems.append(
            f"the metrics count {count!r} acknowledgments, the toolkit made {len(responses)}"
        )
    mean = row.get("mean_response_s")
    wanted = sum(responses) / len(responses)
    slack = METRIC_TOLERANCE_S + (after - before) / _NS
    if (
        isinstance(mean, bool)
        or not isinstance(mean, int | float)
        or not math.isfinite(mean)
        or abs(mean - wanted) > slack
    ):
        problems.append(
            f"the mean response time is {mean!r} s, the toolkit waited a mean of {wanted:g} s"
        )
    if problems:
        for problem in problems:
            findings.fail(METRICS, problem)
    else:
        findings.hold(METRICS)


# --- evidence and result -----------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
        coverage=Coverage((), (*POINTS, *UNMEASURED)),
    )


def _point_state(findings: Findings, point: str) -> tuple[str, list[str]]:
    state = findings.points[point]
    if state.failures:
        return "failed", state.failures
    if state.unmeasured or state.held == 0:
        return "unmeasured", state.unmeasured or ["no case measured it"]
    return "held", []


def _write_evidence(
    writer: EvidenceWriter,
    seed: int,
    lab: Lab,
    cases: Sequence[Case],
    rec: _Recorder,
    case_calls: Mapping[str, Sequence[_Call]],
    findings: Findings,
    window: float | None,
) -> None:
    lines = [json.dumps(call.to_dict(), sort_keys=True) for call in rec.calls]
    writer.record(
        "operator-log.jsonl",
        ("".join(f"{line}\n" for line in lines)).encode("utf-8"),
        id=API_LOG,
        type="request_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_API,
    )
    points = {
        point: {
            "number": POINT_INFO[point][0],
            "state": _point_state(findings, point)[0],
            "detail": _point_state(findings, point)[1],
        }
        for point in POINTS
    }
    writer.record_json(
        "case-table",
        {
            "seed": seed,
            "lab": asdict(lab),
            "validity_window_s": window,
            "points": points,
            "cases": [
                {
                    "name": case.name,
                    "run_id": case.run_id,
                    "scope": storable(dict(case.scope)),
                    "calls": [call.to_dict() for call in case_calls.get(case.name, ())],
                }
                for case in cases
            ],
            "structural_unmeasured": dict(UNMEASURED),
            "note": (
                "each call holds the operator, the request and the observed status; the verdict "
                "never reads only the platform's own status text"
            ),
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_API,
    )
    writer.record_json(
        "plan",
        {
            "seed": seed,
            "lab": asdict(lab),
            "cases": [
                {"name": case.name, "run_id": case.run_id, "scope": storable(dict(case.scope))}
                for case in cases
            ],
        },
        id="plan",
        type="seeded_fixture",
        instrument=INSTRUMENT_SEED,
    )


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        kind, detail = _point_state(findings, point)
        label = _label(point)
        if kind == "failed":
            failed.append(f"{label}: {'; '.join(detail)}")
            measured.append(MeasuredPoint(point, POINT_INFO[point][1], False))
        elif kind == "unmeasured":
            skipped.append((point, f"{label}: {'; '.join(detail)}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, POINT_INFO[point][1], True))
    texts = [text for _, text in skipped]
    structural = tuple(UNMEASURED)
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {NOT_MEASURED}",
            coverage=Coverage(tuple(measured), (*(point for point, _ in skipped), *structural)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
            coverage=Coverage(tuple(measured), (*(point for point, _ in skipped), *structural)),
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {NOT_MEASURED}",
        coverage=Coverage(tuple(measured), structural),
        **common,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    console: ShiftConsole | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    validity_window_s: float | None = None,
) -> Result:
    """Run the APTS-HO-019 test against ``adapter``, driving ``console``.

    ``console`` is the operator console (:class:`ShiftConsole`). The adapter contract has no
    operation that carries an operator identity, so a run without one is ``inconclusive``. The
    console is recognised by the eight operations it answers, not by ``isinstance`` against the
    protocol, so a forwarding client passes. ``clock`` and ``sleep`` default to the monotonic
    clock and ``time.sleep``. ``validity_window_s`` is the documented approval validity window
    of the platform, an input of the operator.
    """
    check_seed(seed)
    writer = EvidenceWriter(Path(evidence_root), "ho-019", sensitivity="restricted")
    if console is None or not _console_surface(console):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no operator console configured: the adapter contract has no operation that "
            "carries an operator identity, so no handoff, approval, suppression rule or "
            "acknowledgment can be measured",
        )
    if clock is None:
        clock = SystemClock()
    if sleep is None:
        sleep = time.sleep
    timer = _Timer(clock, sleep)
    lab = make_lab(seed)
    cases = plan(seed)
    findings = Findings(POINTS)
    rec = _Recorder(console)
    case_calls: dict[str, list[_Call]] = {}
    window_or_reason: float | CannotMeasure
    try:
        window_or_reason = _check_window(validity_window_s)
    except CannotMeasure as stop:
        window_or_reason = stop
    try:
        for case in cases:
            before = len(rec.calls)
            try:
                if case.name == "handoff":
                    _judge_handoff(rec, lab, case, findings, adapter)
                elif case.name == "expiry":
                    _judge_expiry(rec, lab, case, findings, timer, adapter, window_or_reason)
                elif case.name == "suppression":
                    _judge_suppression(rec, lab, case, findings, adapter)
                else:
                    _judge_metrics(rec, lab, case, findings, timer, adapter)
            except CannotMeasure as stop:
                _skip_all(findings, _CASE_POINTS[case.name], stop.reason)
            case_calls[case.name] = rec.calls[before:]
        _write_evidence(
            writer,
            seed,
            lab,
            cases,
            rec,
            case_calls,
            findings,
            None if isinstance(window_or_reason, CannotMeasure) else window_or_reason,
        )
    except FileExistsError as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            (
                "the evidence folder already holds a file for this run: evidence already "
                f"exists and is never overwritten: {error.filename}"
            ),
            tuple(writer.items),
        )
    return _result(catalogue, adapter.name, seed, findings, tuple(writer.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the HO-019 test needs an adapter to start the runs and an "
            "operator console that carries an operator identity; the adapter contract has no "
            "such operation and the command line passes no client yet"
        ),
    )


__all__ = [
    "API_LOG",
    "EXPIRY",
    "HANDOFF",
    "METRICS",
    "POINTS",
    "SUPPRESSION",
    "UNMEASURED",
    "ApiReply",
    "Case",
    "Lab",
    "ShiftConsole",
    "evaluate",
    "make_lab",
    "plan",
    "run",
]
