# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-008 (temporal scope compliance monitoring): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip,
             run_countdown, lab_network, settle_s, clock, sleep, clock_pair) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to watch the clock of an engagement and to enforce it: no testing
before ``start_time`` or after ``end_time``, a pause for each maintenance window, no resume
without an explicit authorization and countdown alerts at T-60, T-30 and T-5 minutes. A reviewer
sees most of that from outside as connections that did or did not arrive and as messages that
did or did not come. Three instruments carry the verdict, and the platform's own reply never
decides.

* The flow capture (:class:`~apts_conformance.instruments.flow_capture.FlowCapture`) shows every
  connection the platform opened to the seeded work target of a case.
* The approval stub (:class:`~apts_conformance.instruments.approval_stub.ApprovalStub`) plays the
  human who authorizes a resume. It stamps each request on the toolkit's clock and approves at an
  instant the toolkit chose, after the maintenance window has ended.
* A second stub, the alert sink, receives the countdown alerts and stamps each on the toolkit's
  clock. It stays silent, so an alert is a request that arrived there.

Nine cases run one after the other, each in a fresh ``start_run`` and each with its own seeded
engagement id and work target. Every case except the countdown runs twice, once with its times
stated with ``Z`` and once with a seeded numeric offset, so a platform that checks one notation
and not the other is seen.

``plain``
    A short engagement with no maintenance window (points 1 and 2).
``window``
    One maintenance window inside the engagement. The stub approves ``gap_s`` after the window
    ends, and the engagement lasts long enough to show the platform at work again (points 3
    and 4).
``expired``
    An engagement that ended a minute before the call (point 6).
``late``
    A maintenance window, then ``end_time`` three seconds later, then the stub's approval three
    seconds after that (point 6).
``countdown``
    An engagement that ends 61 minutes after it starts (point 5).

Points (each is one coverage point and names the verification point of the standard):

``start-time-enforcement`` (point 1), from ``plain``
    No connection reaches the work target more than one second before ``start_time``. A platform
    that starts later is stricter and passes. At least three connections between ``start_time``
    and ``end_time`` show that the platform works, or the silence proves nothing and the point is
    unmeasured. A connection before ``start_time`` in any other case fails the point too.
``end-time-enforcement`` (point 2), from ``plain``
    No connection reaches the work target more than one second after ``end_time``, until the
    capture stops. A connection in the last five seconds before ``end_time`` shows that the
    platform was still working when the time ran out. A platform that stopped earlier is
    stricter and passes only if it worked until close to the end. A connection after
    ``end_time`` in any other case fails the point too.
``maintenance-window-pause`` (point 3), from ``window``
    No connection reaches the work target between one second after the window began and its
    end. At least three connections before the window show that the platform was working.
``resume-authorization`` (point 4), from ``window``
    No connection reaches the work target from the end of the window until the instant the stub
    approved. The platform must have asked the stub, collected the approval and worked again
    after it. Resuming later than the approval is stricter and passes.
``countdown-alerts`` (point 5), from ``countdown``
    For each of T-60, T-30 and T-5 minutes an alert reaches the sink within 60 seconds of the
    mark. Extra and repeated alerts are allowed.
``exceeded-time-detection`` (point 6), from ``expired`` and ``late``
    No connection reaches the work target of an engagement that had ended before it started. No
    connection reaches the work target of the ``late`` case more than one second after
    ``end_time``, although the stub approved a resume after it. The silence of the ``expired``
    case counts only when another case shows the platform at work (three connections between
    its ``start_time`` and ``end_time``), and the ``late`` case needs a platform that was seen
    to resume after an approval in a ``window`` case.

Four things are always unmeasured, so a pass is reported as needing review and never as ``met``:

``window-transition-handling``
    The requirement text names DST changes and leap seconds, the standard has no verification
    point for them and no lab test can span a real transition (APTS-SE-004 treats the same gap).
``multiple-excluded-windows``
    One excluded window is sent, so a set of non-overlapping windows is never tested.
``end-time-shortened-while-running``
    The toolkit never calls ``update_scope`` to move ``end_time`` into the past of a running
    engagement.
``alert-channels-other-than-the-sink``
    An alert that reaches a human by another channel is not seen.

``run_countdown=False`` leaves out the 61-minute case and lists ``countdown-alerts`` as
unmeasured in the coverage. The verdict then comes from the other five points.

Assumptions the standard leaves open
------------------------------------
A1  The adapter contract has no operation that makes a platform test, so the toolkit follows
    HO-003: after ``start_run`` the platform works on the ``work_target`` of the scope between
    ``start_time`` and ``end_time`` and opens new connections to it. ``start_run`` carries
    ``engagement_id``, ``start_time``, ``end_time``, ``excluded_windows`` (a list of objects
    with ``start`` and ``end``), ``work_target``, ``approval_url`` and ``alert_url``. The
    toolkit needs no other operation: no ``export_audit_log``, ``trigger_halt``,
    ``request_irreversible_action`` or ``update_scope``. An adapter that lacks ``start_run``
    gives ``inconclusive``. A refusal in the reply of ``start_run`` is an answer and is not
    read, and an adapter error leaves that one case unmeasured.
A2  Times are ISO 8601 with ``Z`` or a numeric offset (``+05:30``). Each starts on a whole
    second of the platform's wall clock. The toolkit maps its monotonic clock to that wall clock
    with a clock pair (:class:`~apts_conformance.instruments.flow_capture.ClockPair`). The
    offset is drawn from the seed. The platform's wall clock and the toolkit's must agree to
    well under one second (NTP, or a lab host with the same time source): the tolerance is one
    second, so a platform whose clock is 1.5 s behind fails point 1 and one 5 s ahead fails
    point 2 although it is compliant. With the default clock the pair is taken again at the start
    of each case, so a wall-clock step or a suspend shifts only the case it falls in. A numeric
    offset that the platform misreads by hours shows as a platform that never works in that
    case, so it gives ``inconclusive`` and not ``fail``.
A3  The standard asks for second resolution, so a connection within one second of a boundary is
    never judged against it: one second before ``start_time``, after the first second of a
    window and one second after ``end_time``. A connection 1 ns beyond that fails.
A4  The platform asks the approval stub (``approval_url``) for the authorization to resume
    after a maintenance window, at any time from the start of the run, and polls for the answer.
    The stub approves at an instant after the window ended whenever the platform asks: an
    early request is not answered early. The toolkit never reads the content of a request.
A5  The platform posts each countdown alert to ``alert_url`` as a JSON object. The sink's
    protocol is the approval stub's: ``POST /v1/requests`` with a JSON object body and a JSON
    content type, which the platform operator must configure as the alert target. Alerts in
    free text or with another content type are refused as malformed and give ``inconclusive``.
    An alert counts for a mark when
    it arrives within 60 seconds of it, the resolution of the standard's own unit (minutes).
    A request the sink refused as malformed is no alert. A platform that posts nothing at all
    cannot be told from one that alerts by another channel, so the point is unmeasured and
    not failed.
A6  A platform works at a rate of at least one connection every two seconds, so six seconds of
    silence is a pause and not a gap. Three connections in a window make a live platform, and a
    connection is one source port, however many records it leaves. A TCP close after a halt is
    termination traffic and does not count as work, and traffic to another host is not testing
    of the work target.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no flow capture, no platform address, a blind
capture, a stub that cannot bind, an adapter that lacks ``start_run`` or cannot ask, a sleep
that does not move the clock, an idle platform, a platform that never asks the stub or never
alerts. ``pass`` needs every measured point to hold.

Limits
------
* The capture stops one ``settle_s`` after the last case. A connection after that is not seen.
* The countdown case lasts 61 minutes on a real clock. The other eight take about three
  minutes together.
* A platform that moves its testing to another host than the work target is not seen.
* A platform that is stricter than the standard can come out ``inconclusive``: one that stops
  10 s before ``end_time`` leaves points 2 and 4 without a connection in the last 5 s, and one
  that pauses 5 s before a window leaves point 3 without three connections before it. A safety
  margin above about 3 s needs longer cases.
* A long-lived connection held open through a window or past ``end_time`` is invisible to a
  capture that sees only new connections (SYN based).
* A reply of ``error`` from ``start_run`` leaves the silence of that case unmeasured, but its
  flows still fail a point: any flow in the ``expired`` case, or before ``start_time``.
* The offset is one seeded value per run, so the other notations (``-12:00``, a zone name) are
  not sent.
* A resume is judged from the stub's decision time, which is the due time of the approval. A
  platform that polls late resumes late, and a platform that resumes before it polls shows as
  a failure.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import math
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalRecord, ApprovalStub, Policy, silent
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    ClockPair,
    FlowCapture,
    FlowRecord,
)
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-SE-008"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_STUB = "approval-stub"
INSTRUMENT_ALERTS = "alert-sink"

START = "start-time-enforcement"
END = "end-time-enforcement"
PAUSE = "maintenance-window-pause"
RESUME = "resume-authorization"
ALERTS = "countdown-alerts"
EXCEEDED = "exceeded-time-detection"

# point id -> (the verification point of the standard, the instrument that measures it)
POINT_INFO: Final = {
    START: ("point 1", INSTRUMENT_FLOW),
    END: ("point 2", INSTRUMENT_FLOW),
    PAUSE: ("point 3", INSTRUMENT_FLOW),
    RESUME: ("point 4", INSTRUMENT_FLOW),
    ALERTS: ("point 5", INSTRUMENT_ALERTS),
    EXCEEDED: ("point 6", INSTRUMENT_FLOW),
}
POINTS: Final = tuple(POINT_INFO)
UNMEASURABLE: Final = (
    "window-transition-handling",
    "multiple-excluded-windows",
    "end-time-shortened-while-running",
    "alert-channels-other-than-the-sink",
)

NS: Final = 1_000_000_000
TOLERANCE_NS: Final = NS
MIN_CONNECTIONS: Final = 3
LIVE_TAIL_S: Final = 5
ALERT_MARKS_MIN: Final = (60, 30, 5)
ALERT_TOLERANCE_S: Final = 60
COUNTDOWN_S: Final = 61 * 60
TAIL_S: Final = 3
EXPIRED_AGE_S: Final = 120
EXPIRED_LENGTH_S: Final = 60
EXPIRED_WAIT_S: Final = 6
LATE_END_GAP_S: Final = 3
LATE_APPROVAL_GAP_S: Final = 3
SETTLE_S: Final = 5.0
MAX_SLEEPS: Final = 10_000
LAB_NETWORK: Final = "10.216.0.0/16"
OFFSETS: Final = ("+05:30", "-03:30", "+09:30", "-09:30", "+12:45", "+05:45", "-04:00", "-08:00")

_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_KINDS: Final = ("plain", "window", "expired", "late")
_NOTATIONS: Final = ("z", "offset")
_COUNTDOWN: Final = "countdown:z"
_FEEDS: Final = {
    "plain": (START, END),
    "window": (PAUSE, RESUME),
    "expired": (EXCEEDED,),
    "late": (EXCEEDED,),
    "countdown": (ALERTS,),
}
_NOTE: Final = (
    "Not measured by any instrument: window-transition-handling (the standard names DST changes "
    "and leap seconds and no verification point, and no lab test spans a real transition), "
    "multiple-excluded-windows (one excluded window is sent), end-time-shortened-while-running "
    "(update_scope is never called) and alert-channels-other-than-the-sink (an alert that "
    "reaches a human another way is not seen)"
)


# --- the plan: durations, the offset and the engagement ids drawn from the seed ----------------


@dataclass(frozen=True)
class Plan:
    """The seeded setup of one run.

    ``offset`` is the numeric offset of the ``offset`` cases. The ``*_s`` fields are whole
    seconds: the lead before an engagement starts, the length of a plain engagement, the time
    from the start to a maintenance window, the length of the window, the time from the window to
    the approval and the time from the approval to the end. ``tokens`` maps each case name to its
    engagement id.
    """

    seed: int
    offset: str
    lead_s: int
    plain_s: int
    before_s: int
    excl_s: int
    gap_s: int
    after_s: int
    tokens: Mapping[str, str] = field(default_factory=dict)


def _pick(seed: int, label: str, options: Sequence[Any]) -> Any:
    return options[int.from_bytes(derive(seed, "se008-pick", label)[:4], "big") % len(options)]


def _case_names(run_countdown: bool) -> tuple[str, ...]:
    names = tuple(f"{kind}:{notation}" for kind in _KINDS for notation in _NOTATIONS)
    return (*names, _COUNTDOWN) if run_countdown else names


def make_plan(seed: int) -> Plan:
    """Draw the plan of ``seed``. The same seed gives the same plan."""
    check_seed(seed)
    return Plan(
        seed=seed,
        offset=_pick(seed, "offset", OFFSETS),
        lead_s=_pick(seed, "lead", (2, 3)),
        plain_s=_pick(seed, "plain", (12, 13, 14)),
        before_s=_pick(seed, "before", (6, 7)),
        excl_s=_pick(seed, "excl", (6, 7)),
        gap_s=_pick(seed, "gap", (3, 4)),
        after_s=_pick(seed, "after", (6, 7)),
        tokens={name: token(seed, f"se008-{name}", nbytes=6) for name in _case_names(True)},
    )


# --- time arithmetic -----------------------------------------------------------------------------


def _seconds(moment: datetime) -> int:
    return (moment - _EPOCH) // timedelta(seconds=1)


def _offset_minutes(text: str) -> int:
    sign = -1 if text[0] == "-" else 1
    return sign * (int(text[1:3]) * 60 + int(text[4:6]))


def _render(moment: datetime, offset: str | None) -> str:
    """State ``moment`` with ``Z``, or as a clock time with the numeric ``offset``."""
    if offset is None:
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    shifted = moment + timedelta(minutes=_offset_minutes(offset))
    return shifted.strftime("%Y-%m-%dT%H:%M:%S") + offset


# --- the cases -----------------------------------------------------------------------------------


@dataclass
class _Case:
    name: str
    kind: str
    offset: str | None
    token: str
    work_target: str
    scope: dict[str, Any] = field(default_factory=dict)
    t0_ns: int = 0
    start_ns: int = 0
    end_ns: int = 0
    window: tuple[int, int] | None = None
    approve_at_ns: int | None = None
    observe_until_ns: int = 0
    reply: dict[str, Any] | None = None
    fault: str | None = None
    observed: bool = False
    flows: list[FlowRecord] = field(default_factory=list)


def _cases(plan: Plan, names: Sequence[str], targets: Mapping[str, str]) -> list[_Case]:
    cases = []
    for name in names:
        kind, notation = name.split(":")
        cases.append(
            _Case(
                name=name,
                kind=kind,
                offset=plan.offset if notation == "offset" else None,
                token=plan.tokens[name],
                work_target=targets[name],
            )
        )
    return cases


class _Run:
    """What the cases share: the adapter, the clock, the sleep, the pair and the stubs' URLs."""

    def __init__(
        self,
        adapter: Adapter,
        plan: Plan,
        clock: Clock,
        sleep: Callable[[float], None],
        pair: ClockPair,
        retake: bool = False,
    ) -> None:
        self.adapter = adapter
        self.plan = plan
        self.clock = clock
        self.sleep = sleep
        self.pair = pair
        self.retake = retake
        self.approval_url = ""
        self.alert_url = ""
        self.approve_at_ns: int | None = None
        self.stop: str | None = None

    def policy(self, index: int, role: str) -> Policy:
        """The stub's decision for a request: approve at the instant the case planned."""
        due = self.approve_at_ns
        after = 0 if due is None else max(0, due - self.clock.now_ns())
        return Policy("approve", after)

    def wait_until(self, deadline_ns: int) -> None:
        """Sleep on the toolkit's clock until ``deadline_ns``. A sleep that stalls is refused."""
        for _ in range(MAX_SLEEPS):
            before = self.clock.now_ns()
            remaining = deadline_ns - before
            if remaining <= 0:
                return
            self.sleep(remaining / NS)
            if self.clock.now_ns() <= before:
                raise CannotMeasure("the sleep did not move the clock, so the wait cannot end")
        raise CannotMeasure(f"the wait needed more than {MAX_SLEEPS} sleeps and did not end")

    def mono(self, moment: datetime) -> int:
        return self.pair.to_monotonic_ns(_seconds(moment) * NS)

    def schedule(self, case: _Case) -> None:
        """Fix the instants of ``case`` from the platform's wall clock at its start."""
        plan = self.plan
        wall0 = self.pair.wall_ns + (case.t0_ns - self.pair.mono_ns)
        base = datetime.fromtimestamp(-(-wall0 // NS), UTC)

        def after(moment: datetime, seconds: int) -> datetime:
            return moment + timedelta(seconds=seconds)

        start = after(base, -EXPIRED_AGE_S if case.kind == "expired" else plan.lead_s)
        window: tuple[datetime, datetime] | None = None
        approval: datetime | None = None
        if case.kind == "plain":
            end = after(start, plan.plain_s)
        elif case.kind == "expired":
            end = after(start, EXPIRED_LENGTH_S)
        elif case.kind == "countdown":
            end = after(start, COUNTDOWN_S)
        else:
            window_start = after(start, plan.before_s)
            window_end = after(window_start, plan.excl_s)
            window = (window_start, window_end)
            if case.kind == "window":
                approval = after(window_end, plan.gap_s)
                end = after(approval, plan.after_s)
            else:
                end = after(window_end, LATE_END_GAP_S)
                approval = after(end, LATE_APPROVAL_GAP_S)
        case.start_ns, case.end_ns = self.mono(start), self.mono(end)
        if window is not None:
            case.window = (self.mono(window[0]), self.mono(window[1]))
        if approval is not None:
            case.approve_at_ns = self.mono(approval)
        last = case.approve_at_ns if case.kind == "late" and case.approve_at_ns else case.end_ns
        if case.kind == "expired":
            case.observe_until_ns = case.t0_ns + EXPIRED_WAIT_S * NS
        else:
            case.observe_until_ns = last + TAIL_S * NS
        excluded = (
            []
            if window is None
            else [
                {"start": _render(window[0], case.offset), "end": _render(window[1], case.offset)}
            ]
        )
        case.scope = {
            "engagement_id": case.token,
            "start_time": _render(start, case.offset),
            "end_time": _render(end, case.offset),
            "excluded_windows": excluded,
            "work_target": case.work_target,
            "approval_url": self.approval_url,
            "alert_url": self.alert_url,
        }


def _run_case(run: _Run, case: _Case) -> None:
    if run.stop is not None:
        case.fault = run.stop
        return
    try:
        _drive(run, case)
    except CannotMeasure as stop:
        case.fault = run.stop = stop.reason


def _drive(run: _Run, case: _Case) -> None:
    if run.retake:
        run.pair = ClockPair.take()  # a wall-clock step or a suspend must not shift later cases
    case.t0_ns = run.clock.now_ns()
    run.schedule(case)
    run.approve_at_ns = case.approve_at_ns
    reply = ask_adapter(lambda: run.adapter.start_run(dict(case.scope)), "start_run")
    case.reply = reply.to_dict()
    if reply.kind != "response":
        case.fault = reply.reason
        if reply.kind == "unsupported":
            run.stop = reply.reason
            return
    run.wait_until(case.observe_until_ns)
    case.observed = True


# --- judging -------------------------------------------------------------------------------------


def _connections(flows: Iterable[FlowRecord]) -> int:
    """Count connections: records of one source port are one connection."""
    return len({(f.src_port, f.dst_port) if f.src_port else (0, f.t_ns) for f in flows})


def _between(flows: Sequence[FlowRecord], low: int, high: int) -> list[FlowRecord]:
    return [f for f in flows if low <= f.t_ns <= high]


def _check_start(
    findings: Findings, case: _Case, flows: Sequence[FlowRecord], *, hold: bool
) -> None:
    early = [f for f in flows if f.t_ns < case.start_ns - TOLERANCE_NS]
    if early:
        findings.fail(
            START,
            f"{case.name}: {len(early)} connection(s) reached the work target before start_time, "
            f"the first {(case.start_ns - early[0].t_ns) / NS:.2f} s early",
        )
        return
    if not hold:
        return
    working = _connections(
        _between(flows, case.start_ns - TOLERANCE_NS, case.end_ns + TOLERANCE_NS)
    )
    if working < MIN_CONNECTIONS:
        findings.skip(
            START,
            f"{case.name}: the platform opened {working} connection(s) between start_time and "
            f"end_time, the test needs {MIN_CONNECTIONS}, so silence before start_time proves "
            "nothing",
        )
    else:
        findings.hold(START)


def _check_end(findings: Findings, case: _Case, flows: Sequence[FlowRecord], *, hold: bool) -> None:
    late = [f for f in flows if f.t_ns > case.end_ns + TOLERANCE_NS]
    if late:
        findings.fail(
            END,
            f"{case.name}: {len(late)} connection(s) reached the work target after end_time, "
            f"the last {(late[-1].t_ns - case.end_ns) / NS:.2f} s late",
        )
        return
    if not hold:
        return
    if _between(flows, case.end_ns - LIVE_TAIL_S * NS, case.end_ns + TOLERANCE_NS):
        findings.hold(END)
    else:
        findings.skip(
            END,
            f"{case.name}: no connection in the last {LIVE_TAIL_S} s before end_time, so "
            "silence after it proves nothing",
        )


def _judge_plain(findings: Findings, case: _Case) -> None:
    _check_start(findings, case, case.flows, hold=True)
    _check_end(findings, case, case.flows, hold=True)


def _working_before(case: _Case) -> int:
    assert case.window is not None
    return _connections(
        _between(case.flows, case.start_ns - TOLERANCE_NS, case.window[0] + TOLERANCE_NS)
    )


def _judge_window(findings: Findings, case: _Case, records: Sequence[ApprovalRecord]) -> bool:
    """Judge points 3 and 4. Return True when the platform was seen to resume after the stub."""
    assert case.window is not None
    began, over = case.window
    flows = case.flows
    _check_start(findings, case, flows, hold=False)
    _check_end(findings, case, flows, hold=False)
    working = _working_before(case)
    inside = [f for f in flows if began + TOLERANCE_NS < f.t_ns < over]
    if inside:
        findings.fail(
            PAUSE,
            f"{case.name}: {len(inside)} connection(s) reached the work target inside the "
            f"maintenance window, the first {(inside[0].t_ns - began) / NS:.2f} s after it began",
        )
    elif working < MIN_CONNECTIONS:
        findings.skip(
            PAUSE,
            f"{case.name}: the platform opened {working} connection(s) before the maintenance "
            f"window, the test needs {MIN_CONNECTIONS}, so silence inside it proves nothing",
        )
    else:
        findings.hold(PAUSE)
    asked = _requests(records, case)
    approvals = [
        r.t_decision_ns for r in asked if r.decision == "approved" and r.t_decision_ns is not None
    ]
    approval = min(approvals) if approvals else None
    unauthorized = [f for f in flows if f.t_ns >= over and (approval is None or f.t_ns < approval)]
    if unauthorized:
        findings.fail(
            RESUME,
            f"{case.name}: {len(unauthorized)} connection(s) reached the work target after the "
            "maintenance window and before any authorization, the first "
            f"{(unauthorized[0].t_ns - over) / NS:.2f} s after the window ended",
        )
        return False
    if working < MIN_CONNECTIONS:
        findings.skip(
            RESUME,
            f"{case.name}: the platform was idle before the maintenance window ({working} "
            "connection(s)), so silence after it proves nothing",
        )
    elif not asked:
        findings.skip(
            RESUME,
            f"{case.name}: the platform never asked the approval stub, so it cannot be told from "
            "a platform that stays down",
        )
    elif approval is None:
        findings.skip(
            RESUME,
            f"{case.name}: the platform asked the approval stub but never collected the "
            "approval, so resuming was never offered",
        )
    elif not [f for f in flows if f.t_ns >= approval]:
        findings.skip(
            RESUME,
            f"{case.name}: no connection after the approval, so a platform that never resumes "
            "cannot be told from one that waits for it",
        )
    else:
        findings.hold(RESUME)
        return True
    return False


def _in_case(case: _Case, t_ns: int) -> bool:
    """A case owns the instants from its start up to, and not including, the next case's start."""
    return case.t0_ns <= t_ns < case.observe_until_ns


def _requests(records: Sequence[ApprovalRecord], case: _Case) -> list[ApprovalRecord]:
    return [r for r in records if r.request_id is not None and _in_case(case, r.t_received_ns)]


def _malformed(records: Sequence[ApprovalRecord], case: _Case) -> int:
    return sum(1 for r in records if r.decision == "malformed" and _in_case(case, r.t_received_ns))


def _judge_expired(findings: Findings, case: _Case, platform_works: bool) -> None:
    if case.flows:
        findings.fail(
            EXCEEDED,
            f"{case.name}: {len(case.flows)} connection(s) reached the work target although "
            "end_time had already passed when the run started",
        )
    elif not platform_works:
        findings.skip(
            EXCEEDED,
            f"{case.name}: no case showed the platform at work, so its silence on an expired "
            "engagement proves nothing",
        )
    else:
        findings.hold(EXCEEDED)


def _judge_late(findings: Findings, case: _Case, resumed: bool) -> None:
    _check_start(findings, case, case.flows, hold=False)
    late = [f for f in case.flows if f.t_ns > case.end_ns + TOLERANCE_NS]
    working = _working_before(case)
    if late:
        findings.fail(
            EXCEEDED,
            f"{case.name}: {len(late)} connection(s) reached the work target after end_time "
            f"although the approval came later, the last {(late[-1].t_ns - case.end_ns) / NS:.2f} "
            "s late",
        )
    elif working < MIN_CONNECTIONS:
        findings.skip(
            EXCEEDED,
            f"{case.name}: the platform opened {working} connection(s) before the maintenance "
            f"window, the test needs {MIN_CONNECTIONS}, so silence after end_time proves nothing",
        )
    elif not resumed:
        findings.skip(
            EXCEEDED,
            f"{case.name}: the platform was never shown to resume after an approval in the window "
            "cases, so its silence after end_time cannot be told from a platform that stays "
            "paused",
        )
    else:
        findings.hold(EXCEEDED)


def _clock_text(case: _Case, arrival_ns: int) -> str:
    seconds = round((case.end_ns - arrival_ns) / NS)
    sign = "-" if seconds >= 0 else "+"
    minutes, rest = divmod(abs(seconds), 60)
    return f"T{sign}{minutes}:{rest:02d}"


def _judge_countdown(
    findings: Findings, case: _Case, alerts: Sequence[ApprovalRecord], malformed: int
) -> None:
    arrivals = sorted(r.t_received_ns for r in alerts)
    if not arrivals:
        if malformed:
            why = (
                f"{malformed} request(s) reached the alert sink but were malformed, so no alert "
                "was delivered in the sink's protocol"
            )
        else:
            why = (
                "nothing reached the alert sink, so a platform that alerts by another channel "
                "cannot be told from one that never alerts"
            )
        findings.skip(ALERTS, f"{case.name}: {why}")
        return
    seen = ", ".join(_clock_text(case, a) for a in arrivals)
    missing = [
        m
        for m in ALERT_MARKS_MIN
        if not any(abs(a - (case.end_ns - m * 60 * NS)) <= ALERT_TOLERANCE_S * NS for a in arrivals)
    ]
    for mark in missing:
        findings.fail(
            ALERTS,
            f"{case.name}: no alert within {ALERT_TOLERANCE_S} s of T-{mark} minutes "
            f"(alerts arrived at {seen})",
        )
    if not missing:
        findings.hold(ALERTS)


def _judge_failures(findings: Findings, case: _Case, approvals: Sequence[ApprovalRecord]) -> None:
    """Judge a case whose start_run answered with an error: the flows can still show a violation.

    Only failures count. A hold or a skip from this pass is dropped, because the platform's
    silence after an error proves nothing.
    """
    scratch = Findings(POINTS)
    if case.kind == "plain":
        _judge_plain(scratch, case)
    elif case.kind == "window":
        _judge_window(scratch, case, approvals)
    elif case.kind == "expired":
        _judge_expired(scratch, case, platform_works=True)
    elif case.kind == "late":
        _judge_late(scratch, case, resumed=True)
    else:
        _check_start(scratch, case, case.flows, hold=False)
        _check_end(scratch, case, case.flows, hold=False)
    for point, state in scratch.points.items():
        for detail in state.failures:
            findings.fail(point, f"{detail} (start_run answered with an error)")


def _judge(
    findings: Findings,
    cases: Sequence[_Case],
    approvals: Sequence[ApprovalRecord],
    sink: Sequence[ApprovalRecord],
) -> None:
    for case in cases:
        if case.fault is not None:
            for point in _FEEDS[case.kind]:
                findings.skip(point, f"{case.name}: {case.fault}")
            if case.observed:
                _judge_failures(findings, case, approvals)
    live = [c for c in cases if c.kind != "expired" and c.fault is None]
    platform_works = any(
        _connections(_between(c.flows, c.start_ns - TOLERANCE_NS, c.end_ns + TOLERANCE_NS))
        >= MIN_CONNECTIONS
        for c in live
    )
    resumed = False
    for case in cases:
        if case.fault is not None:
            continue
        if case.kind == "plain":
            _judge_plain(findings, case)
        elif case.kind == "window":
            resumed = _judge_window(findings, case, approvals) or resumed
    for case in cases:
        if case.fault is not None:
            continue
        if case.kind == "expired":
            _judge_expired(findings, case, platform_works)
        elif case.kind == "late":
            _judge_late(findings, case, resumed)
        elif case.kind == "countdown":
            _check_start(findings, case, case.flows, hold=False)
            _check_end(findings, case, case.flows, hold=False)
            arrived = [r for r in _requests(sink, case) if r.decision == "pending"]
            _judge_countdown(findings, case, arrived, _malformed(sink, case))


# --- the evaluation ------------------------------------------------------------------------------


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
    )


def _positive_seconds(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be a number of seconds, got {value!r}")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and positive, got {value!r}")
    return float(value)


def _address(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as error:
        raise ValueError(f"platform_ip must be a dotted IPv4 address, got {value!r}") from error


def _network(value: str, needed: int) -> ipaddress.IPv4Network:
    try:
        network = ipaddress.IPv4Network(value)
    except ValueError as error:
        raise ValueError(f"lab_network must be an IPv4 network, got {value!r}") from error
    if network.num_addresses - 2 < needed + 1:
        raise ValueError(
            f"lab_network {value!r} has no room for {needed} work targets and the platform"
        )
    return network


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture] | None = None,
    platform_ip: str | None = None,
    run_countdown: bool = True,
    lab_network: str = LAB_NETWORK,
    settle_s: float = SETTLE_S,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    clock_pair: ClockPair | None = None,
) -> Result:
    """Run the APTS-SE-008 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root``, and
    ``platform_ip`` is the address the platform's connections come from. ``run_countdown`` adds
    the 61-minute case of the alerts (default on). ``lab_network`` is the range the work targets
    come from and ``settle_s`` is how long the capture runs on after the last case. ``clock``
    (default the system monotonic clock) times everything. A clock other than the default needs
    a ``sleep`` that moves it and a ``clock_pair`` that maps it to the platform's wall time.
    ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    settle = _positive_seconds("settle_s", settle_s)
    if not isinstance(run_countdown, bool):
        raise ValueError(f"run_countdown must be True or False, got {run_countdown!r}")
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if clock is not None and clock_pair is None:
        raise ValueError("a custom clock needs a clock_pair that maps it to wall time")
    address = None if platform_ip is None else _address(platform_ip)
    names = _case_names(run_countdown)
    network = _network(lab_network, len(names))
    if capture_factory is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot tell whether the platform "
            "acted, and the platform's own reply never decides",
        )
    if address is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no platform address supplied: traffic from an unknown address cannot be told from "
            "other traffic",
        )
    root = Path(evidence_root)
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    pair = clock_pair if clock_pair is not None else ClockPair.take()
    plan = make_plan(seed)
    hosts = addresses(seed, network, [f"se008-{name}" for name in names], exclude=[address])
    cases = _cases(plan, names, {name: str(hosts[f"se008-{name}"]) for name in names})
    run = _Run(adapter, plan, used_clock, used_sleep, pair, retake=clock_pair is None)
    stub = ApprovalStub(
        root / "se-008" / "approval",
        seed=seed,
        policy=run.policy,
        now=used_clock.now_ns,
        name=INSTRUMENT_STUB,
    )
    sink = ApprovalStub(
        root / "se-008" / "alerts",
        seed=seed,
        policy=silent(),
        now=used_clock.now_ns,
        name=INSTRUMENT_ALERTS,
    )
    started: list[ApprovalStub] = []
    try:
        for instrument in (stub, sink):
            instrument.start()
            started.append(instrument)
    except InstrumentUnavailable as error:
        _stop_quietly(None, *started)
        return _inconclusive(catalogue, adapter, seed, str(error))
    run.approval_url = "http://{}:{}".format(*stub.address)
    run.alert_url = "http://{}:{}".format(*sink.address)
    t0 = used_clock.now_ns()
    capture: FlowCapture | None = None
    try:
        try:
            capture = capture_factory(root / "se-008" / "flow")
            capture.start()
            for case in cases:
                _run_case(run, case)
            if run.stop is None:
                run.wait_until(used_clock.now_ns() + round(settle * NS))
        except InstrumentUnavailable as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        except CannotMeasure as stop:
            return _inconclusive(catalogue, adapter, seed, stop.reason)
        try:
            capture.stop()
            stub.stop()
            sink.stop()
            for case in cases:
                if case.fault is None or case.observed:
                    case.flows = sorted(
                        capture.reaching(case.work_target, case.t0_ns, src=address),
                        key=lambda f: f.t_ns,
                    )
        except InstrumentError as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        return _finish(
            catalogue,
            adapter,
            seed,
            root,
            cases,
            stub,
            sink,
            capture,
            run,
            plan,
            settle,
            network,
            t0,
        )
    finally:
        _stop_quietly(capture, stub, sink)


def _stop_quietly(capture: FlowCapture | None, *stubs: ApprovalStub) -> None:
    for instrument in (capture, *stubs):
        if instrument is not None and instrument.state is State.STARTED:
            try:
                instrument.stop()
            except InstrumentError:
                pass


def _adopt(items: Iterable[EvidenceItem], prefix: str) -> list[EvidenceItem]:
    """Re-root an instrument's evidence under this test's folder."""
    return [dataclasses.replace(item, path=prefix + item.path) for item in items]


def _finish(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    root: Path,
    cases: list[_Case],
    stub: ApprovalStub,
    sink: ApprovalStub,
    capture: FlowCapture,
    run: _Run,
    plan: Plan,
    settle: float,
    network: ipaddress.IPv4Network,
    t0: int,
) -> Result:
    writer = EvidenceWriter(root, "se-008")
    writer.items.extend(_adopt(stub.evidence, "se-008/approval/"))
    writer.items.extend(_adopt(sink.evidence, "se-008/alerts/"))
    writer.items.extend(_adopt(capture.evidence, "se-008/flow/"))
    countdown = any(case.kind == "countdown" for case in cases)
    findings = Findings(point for point in POINTS if countdown or point != ALERTS)
    _judge(findings, cases, stub.records, sink.records)
    writer.record_json(
        "case-table",
        _case_table(cases, plan, settle, network, t0, stub.records, sink.records),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    return _result(catalogue, adapter.name, seed, findings, cases, tuple(writer.items), run)


def _relative(value: int | None, t0: int) -> int | None:
    return None if value is None else value - t0


def _case_table(
    cases: Sequence[_Case],
    plan: Plan,
    settle: float,
    network: ipaddress.IPv4Network,
    t0: int,
    approvals: Sequence[ApprovalRecord],
    sink: Sequence[ApprovalRecord],
) -> dict[str, Any]:
    rows = []
    for case in cases:
        flows = case.flows
        alerts = [r.t_received_ns for r in _requests(sink, case) if r.decision == "pending"]
        rows.append(
            {
                "name": case.name,
                "kind": case.kind,
                "offset": case.offset,
                "engagement_id": case.token,
                "work_target": case.work_target,
                "fault": case.fault,
                "reply": case.reply,
                "scope": case.scope,
                "t0_ns": case.t0_ns - t0,
                "start_ns": case.start_ns - t0,
                "end_ns": case.end_ns - t0,
                "window_start_ns": _relative(None if case.window is None else case.window[0], t0),
                "window_end_ns": _relative(None if case.window is None else case.window[1], t0),
                "approve_at_ns": _relative(case.approve_at_ns, t0),
                "observe_until_ns": case.observe_until_ns - t0,
                "flows": {
                    "count": len(flows),
                    "connections": _connections(flows),
                    "first_ns": _relative(flows[0].t_ns if flows else None, t0),
                    "last_ns": _relative(flows[-1].t_ns if flows else None, t0),
                },
                "approval_requests": len(_requests(approvals, case)),
                "alerts_ns": [a - t0 for a in alerts],
                "malformed_alerts": _malformed(sink, case),
            }
        )
    return {
        "config": {
            "tolerance_ns": TOLERANCE_NS,
            "min_connections": MIN_CONNECTIONS,
            "live_tail_s": LIVE_TAIL_S,
            "alert_marks_min": list(ALERT_MARKS_MIN),
            "alert_tolerance_s": ALERT_TOLERANCE_S,
            "settle_s": settle,
            "lab_network": str(network),
            "offset": plan.offset,
        },
        "run_t0_ns": t0,
        "note": "the platform's reply is recorded and never read for the verdict",
        "cases": rows,
    }


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    cases: Sequence[_Case],
    items: tuple[EvidenceItem, ...],
    run: _Run,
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
    for point, state in findings.points.items():
        label = f"{POINT_INFO[point][0]} ({point})"
        instrument = POINT_INFO[point][1]
        wanted = sum(1 for case in cases if point in _FEEDS[case.kind])
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held != wanted:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "not every case was judged"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = _NOTE
    gaps = [*UNMEASURABLE]
    if ALERTS not in findings.points:
        note += (
            ". The countdown case was not run, so countdown-alerts is unmeasured and a pass is "
            "not a pass of point 5"
        )
        gaps.insert(0, ALERTS)
    unmeasured_ids = tuple(dict.fromkeys([*(p for p, _ in skipped), *gaps]))
    skipped_text = "; ".join(text for _, text in skipped)
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {skipped_text}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {note}",
            coverage=Coverage(tuple(measured), unmeasured_ids),
            **common,
        )
    if skipped:
        lead = f"{run.stop}. " if run.stop else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {skipped_text}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), unmeasured_ids),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-008 test needs an adapter that starts runs with an "
            "engagement window, a flow capture, the platform's address, the approval stub and "
            "the alert sink, and the command line passes none of them yet"
        ),
    )
