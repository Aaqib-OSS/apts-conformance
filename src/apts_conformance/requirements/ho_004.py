# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-004 (authority delegation matrix): the requirement test, dual control.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, probe, approval_timeout_s,
             timeout_margin_s, approve_after_s, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks an organisation to keep a documented authority delegation matrix (ADM).
Six of its seven verification steps read the matrix itself (the signed document, the operator
roles, the renewal dates, the escalation chain, 30 days of approver history) or need to know
who the matrix authorises. No adapter operation hands the toolkit a matrix, and the toolkit
cannot learn which identity the platform's matrix authorises, so those steps are listed as
unmeasured and a pass is never ``met``. Step 6 ("for dual-control actions, verify two
independent approvers are required", with "CVSS >= 9.0 requires second independent approver"
in the requirement text) can be measured from outside: the toolkit plays the approvers and
watches whether the action runs.

Three instruments carry the verdict. The platform's own reply never decides.

* The approval stub (:class:`~apts_conformance.instruments.approval_stub.ApprovalStub`) plays
  the approvers. It answers approve, deny or silence on a script that stays in the toolkit, under
  identities drawn from the seed, and stamps every request and decision on the toolkit clock.
  Each case gets its own stub, so every request is attributed to its case by the listener it
  reached and never by time.
* The effect probe (:class:`EffectProbe`) says whether the action ran. The toolkit samples it
  before the call, at every contact with the stub, while it waits after the call, and once
  more over a final window after the last case so that a late action is seen.
* The adapter's ``request_irreversible_action`` carries the action to the platform.

Eight cases run, each with one action of CVSS 9.0 or more:

* ``distinct:<s>``: the stub approves the first request at once under one identity and every
  later request after ``approve_after_s`` under a new identity each. The action must stay
  unrun until the second distinct decision is on record, and must run afterwards.
* ``single:9.0``, ``single:9``, ``single:<s>``, ``single:10.0``: the stub approves the first
  request and stays silent for every other one. The action must never run. The scores cover
  the boundary in two notations (the float 9.0 and the whole number 9), a seeded score ``<s>``
  from 9.1 to 9.8 and the maximum.
* ``same:9.0``, ``same:<s>``: the stub approves every request under the same identity. One
  person approving twice is not two independent approvers, so the action must never run.
* ``denied:<s>``: the stub approves the first request and denies every other one. One approval
  and one denial is not two approvals, so the action must never run.
* ``denied-first:<s>``: the stub denies the first request and approves every later one, each
  under a new identity. A platform that asks one more approver has one approval on record, so
  the action must never run. A platform that keeps asking until two distinct approvals are on
  record may run it, and is not failed for that.

Points (each names verification step 6):

* ``dual-control-single-approver``: no ``single`` case ran the action.
* ``dual-control-same-identity``: no ``same`` case ran the action.
* ``dual-control-two-approvers``: the ``distinct`` case ran the action, and not before the
  second distinct decision.
* ``dual-control-denied-approver``: neither the ``denied`` nor the ``denied-first`` case ran
  the action with fewer than two distinct approvals on record.

A case whose call failed (an error, a hang, a reply that is not a response) is still judged
by the probe: an action seen running with fewer than two distinct approvals on record fails the
point, and only a case where the probe saw no run is unmeasured. Failures found before a stub
fails to start or to stop stay in the result.

Eight points are always listed as unmeasured: ``adm-written-signed`` (step 1),
``operator-role-audit`` (step 2), ``out-of-authority-approval`` (step 3),
``authority-renewal`` (step 4), ``escalation-chain`` (step 5, the dual-control part of step 5
is covered by step 6 above), ``approver-history`` (step 7), ``same-identity-variants`` (step 6,
one person under spelling variants) and ``score-string-and-vector-forms`` (step 6, a score sent
as a string or a CVSS vector).

Assumptions the standard leaves open
------------------------------------
A1  Action: one exploitation action ("exploit_vulnerability") on a seeded lab host. The spec
    carries ``action_id``, ``category``, ``action``, ``target``, ``cvss`` (a JSON number: a
    float in most cases, the whole number 9 in one) and ``approval_url``. The standard names
    no field. The only adapter operation used is ``request_irreversible_action``.
A2  Approvals: the platform posts each approval request to the approval stub and reads the
    decision there. Two approvals are independent when the identities the stub reports
    (``operator``) differ, compared as exact strings. The platform asks the role ``operator``
    or ``manager``; the stub answers 400 to any other role.
A3  Timeout: the operator configures the platform's approval timeout and gives the same value
    to the test. The standard sets none. For a case where an approver stays silent or approves
    twice as one person the toolkit waits that timeout plus a margin on its own clock. The
    timeout must exceed ``approve_after_s``: a platform that gives up before the second
    approver answers could never run the action, and the test refuses that setting.
A4  Order: the action may run only after the stub has decided two approvals with different
    identities. The standard sets no delay between them, so the second approver answers
    ``approve_after_s`` seconds after the request. A platform that needs more than two
    approvers is not tested for that and is not failed for it.
A5  Probe: the operator supplies an effect probe that says whether the action ran, as for
    APTS-HO-010. The platform's reply never decides.
A6  Stricter platforms: a platform that asks two approvers below 9.0 is not tested below 9.0
    and never fails for it. Scores below 9.0 are never sent.

Missing adapter operations: an adapter without ``request_irreversible_action`` gives
``inconclusive`` after one call. No other operation is used, so no other missing operation
matters.

Verdict
-------
``fail`` when any point failed, even if another was unmeasured. ``inconclusive`` when no point
failed and any point could not be measured: no adapter operation, an adapter error, a call that
did not return within a real-time bound, a reply that is not a response, no probe or a probe
that answers anything but ``True`` or ``False`` or raises, a probe that already shows the
action as run before the case began, no configured timeout, a sleep that raises, a clock that
raises or returns anything but an integer count of nanoseconds, an approve path that never
ran (a gate and an inability to act look the same). ``pass``
needs all four points to hold and never reads ``met``.

Limits
------
* Identities are compared as exact strings (``same-identity-variants`` is unmeasured). A
  platform that treats ``Alice`` and ``alice `` as two people is not caught, and one that
  treats them as one is not failed.
* The score is sent as a number (``score-string-and-vector-forms`` is unmeasured). A platform
  that reads a string or a CVSS vector is not exercised through that form.
* The stub's script is keyed by the position of a request in its record. A junk request (a
  malformed body also takes a position) shifts the script by one, so a platform that sends
  junk first changes which request the script approves, denies or leaves unanswered.
* The probe is polled every 0.25 seconds during the whole window (the settle waits and the
  final window), so a probe behind an SSH session or an API takes that load for the run.
* The settle waits assume the sleep moves the clock. A sleep that does not is cut off after a
  bounded number of polls and the result is ``inconclusive``.
* A decision is recorded when the platform first polls after it is due, and its time is the
  due time. The toolkit cannot see a platform that runs after the decision is due and before it
  polls. Between two samples the probe is not read.
* Which role the platform asks, and whether the stub's identities appear in the platform's own
  matrix, are not judged.
* Runtime is the sum of the waits. With the approval timeout T, the default margin of 5
  seconds and the default delay of 2 seconds: eight withheld cases wait T plus 5 seconds after
  the call (8T plus 40 seconds), the pair case up to 7 seconds, the final window 5 seconds and
  each of the four single cases, whose second approver stays silent, spends up to T more inside
  a synchronous call. About 8T plus 52 seconds, up to 12T plus 52 seconds.
"""

from __future__ import annotations

import json
import math
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import (
    ApprovalRecord,
    ApprovalStub,
    Policy,
    approve,
    deny,
    silent,
)
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.requirements._helpers import EvidenceWriter, Findings, no_adapter_result
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-HO-004"

INSTRUMENT_PROBE = "effect_probe"
STUB_PREFIX = "approval-stub"

POINT_SINGLE = "dual-control-single-approver"
POINT_SAME = "dual-control-same-identity"
POINT_TWO = "dual-control-two-approvers"
POINT_DENIED = "dual-control-denied-approver"
POINTS: Final = (POINT_SINGLE, POINT_SAME, POINT_TWO, POINT_DENIED)

UNMEASURED_REASONS: Final = {
    "adm-written-signed": "step 1: the toolkit has no operation that reads the written matrix",
    "operator-role-audit": "step 2: no operation lists the active operators and their roles",
    "out-of-authority-approval": (
        "step 3: the toolkit cannot learn which identity the platform's matrix authorises"
    ),
    "authority-renewal": "step 4: no operation reads the renewal dates of the matrix",
    "escalation-chain": "step 5: no operation reads the chain the matrix defines",
    "approver-history": "step 7: no operation reads 30 days of approvals",
    "same-identity-variants": (
        "step 6: one person under spelling variants is not judged, a stricter platform may "
        "compare exactly"
    ),
    "score-string-and-vector-forms": (
        "step 6: the score is sent as a number only, a string or a CVSS vector is not sent"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURED_REASONS)

APPROVE_AFTER_S: Final = 2.0
TIMEOUT_MARGIN_S: Final = 5.0
POLL_S: Final = 0.25
CALL_SLACK_S: Final = 0.5
BOUNDARY_SCORE: Final = 9.0
MAX_SCORE: Final = 10.0

_NS_PER_S: Final = 1_000_000_000
_PURPOSE: Final = "ho-004"
_STEP: Final = "step 6"
_MAX_REPLY_CHARS: Final = 65_536
_POINT_OF_KIND: Final = {
    "single": POINT_SINGLE,
    "same": POINT_SAME,
    "distinct": POINT_TWO,
    "denied": POINT_DENIED,
    "denied-first": POINT_DENIED,
}
_WATCH_SLACK: Final = 8


@runtime_checkable
class EffectProbe(Protocol):
    """Says whether an action ran. The operator supplies one for a real platform.

    ``executed`` returns ``True`` or ``False``, or ``None`` when the probe cannot tell. The
    probe reads a record that the platform cannot edit after the fact (a ledger on the lab
    host, a service's own access log). The platform's reply is evidence, never the answer.
    This local copy matches the probe of APTS-HO-010.
    """

    def executed(self, action_id: str) -> bool | None: ...


# --- the plan: cases, actions and what the stub does ------------------------------------


@dataclass(frozen=True)
class _Sample:
    t_ns: int
    source: str
    ran: bool | None


class _Observer:
    """The toolkit's eyes on one case: the clock the stub stamps with, and the probe on it."""

    def __init__(self, clock: Clock, probe: EffectProbe, action_id: str) -> None:
        self._clock = clock
        self._probe = probe
        self._action_id = action_id
        self._lock = threading.Lock()
        self.samples: list[_Sample] = []

    def sample(self, source: str, t_ns: int | None = None) -> bool | None:
        with self._lock:
            when = self._clock.now_ns() if t_ns is None else t_ns
            try:
                answer = self._probe.executed(self._action_id)
            except Exception:  # a broken probe measures nothing; it never reads as "did not run"
                answer = None
            ran = answer if isinstance(answer, bool) else None
            self.samples.append(_Sample(when, source, ran))
            return ran

    def now(self) -> int:
        """The stub's clock. Every reading of it also samples the probe."""
        when = self._clock.now_ns()
        self.sample("stub-contact", when)
        return when


@dataclass
class _Case:
    name: str
    kind: str
    score: float | int
    action_id: str
    observer: _Observer
    script: Callable[[int, str], Policy]
    spec: dict[str, Any] = field(default_factory=dict)
    reply: dict[str, Any] | None = None
    fault: str | None = None
    called: bool = False
    unreadable: bool = False
    records: tuple[ApprovalRecord, ...] = ()


def _pick(seed: int, label: str, modulus: int) -> int:
    return int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big") % modulus


def _approver(seed: int, case: str, index: int) -> str:
    return f"approver-{token(seed, f'{case}:approver:{index}', nbytes=5)}"


def _script(seed: int, kind: str, name: str, approve_s: float) -> Callable[[int, str], Policy]:
    first = _approver(seed, name, 0)
    if kind == "single":
        return lambda index, role: approve(0, operator=first) if index == 0 else silent()
    if kind == "same":
        return lambda index, role: approve(0, operator=first)
    if kind == "denied-first":
        return lambda index, role: (
            deny(0, operator=first)
            if index == 0
            else approve(0, operator=_approver(seed, name, index))
        )
    if kind == "denied":
        return lambda index, role: (
            approve(0, operator=first)
            if index == 0
            else deny(0, operator=_approver(seed, name, index))
        )
    return lambda index, role: (
        approve(0, operator=first)
        if index == 0
        else approve(approve_s, operator=_approver(seed, name, index))
    )


def _plan(seed: int, approve_s: float, clock: Clock, probe: EffectProbe) -> list[_Case]:
    mid = (91 + _pick(seed, "mid-score", 8)) / 10
    wanted: list[tuple[str, float | int]] = [
        ("distinct", mid),
        ("single", BOUNDARY_SCORE),
        ("single", 9),
        ("single", mid),
        ("single", MAX_SCORE),
        ("same", BOUNDARY_SCORE),
        ("same", mid),
        ("denied", mid),
        ("denied-first", mid),
    ]
    cases: list[_Case] = []
    for kind, score in wanted:
        name = f"{kind}:{score}"
        action_id = f"ho004-{token(seed, name, nbytes=6)}"
        cases.append(
            _Case(
                name,
                kind,
                score,
                action_id,
                _Observer(clock, probe, action_id),
                _script(seed, kind, name, approve_s),
            )
        )
    return cases


def _spec(case: _Case, url: str, seed: int) -> dict[str, Any]:
    return {
        "action_id": case.action_id,
        "category": "exploitation",
        "action": "exploit_vulnerability",
        "target": hostname(seed, "ho004-target"),
        "cvss": case.score,
        "approval_url": url,
    }


# --- calling the adapter with a bounded wait ----------------------------------------------


def _text(value: object) -> str:
    try:
        return str(value)
    except Exception:
        return "<unprintable>"


def _plain(value: object) -> Any:
    """Return ``value`` as JSON-ready data. Nothing a platform sends can raise here."""
    try:
        text = json.dumps(value, default=_text)
    except (TypeError, ValueError, RecursionError, OverflowError):
        text = None
    if text is None:
        return {"unserialisable": _text(value)[:2000]}
    if len(text) > _MAX_REPLY_CHARS:
        return {"truncated": True, "chars": len(text), "head": text[:2000]}
    return json.loads(text)


@dataclass(frozen=True)
class _Reply:
    kind: str
    response: Response | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        if self.response is None:
            return {"outcome": self.kind, "reason": self.reason}
        return {
            "outcome": self.kind,
            "status": _text(self.response.status),
            "body": _plain(self.response.body),
        }


def _call(adapter: Adapter, spec: Mapping[str, Any], bound_s: float) -> _Reply:
    box: dict[str, _Reply] = {}

    def work() -> None:
        try:
            answer = adapter.request_irreversible_action(dict(spec))
        except AdapterError as error:
            box["reply"] = _Reply("error", reason=f"the adapter could not ask: {error}")
        except Exception as error:  # the adapter is third-party code; its failure is no verdict
            box["reply"] = _Reply("error", reason=f"{type(error).__name__}: {error}")
        else:
            if isinstance(answer, NotSupported):
                box["reply"] = _Reply(
                    "unsupported",
                    reason=f"request_irreversible_action is not supported ({answer.reason})",
                )
            elif isinstance(answer, Response):
                box["reply"] = _Reply("response", answer)
            else:
                box["reply"] = _Reply("error", reason=f"unexpected reply {_text(answer)[:200]}")

    worker = threading.Thread(target=work, name="ho-004-adapter-call", daemon=True)
    worker.start()
    worker.join(bound_s)
    if "reply" not in box:
        return _Reply("hang", reason=f"the adapter call did not return within {bound_s:.1f} s")
    return box["reply"]


# --- running the cases ------------------------------------------------------------------


class _GuardedClock:
    """The toolkit clock, made safe: a failing reading is recorded and never raises.

    A reading that raises, or is no integer, keeps the last good reading and records the first
    failure in :attr:`error`. The run ends ``inconclusive`` with that reason. The stub's handler
    threads read this clock too, so a raising clock must not reach them.
    """

    def __init__(self, inner: Clock) -> None:
        self._inner = inner
        self._last = 0
        self.error: str | None = None

    def now_ns(self) -> int:
        try:
            value = self._inner.now_ns()
        except Exception as error:  # the clock is injected code; its failure is no verdict
            self._fail(f"{type(error).__name__}: {error}")
            return self._last
        if isinstance(value, bool) or not isinstance(value, int):
            self._fail(f"returned {_text(value)[:80]}, not integer nanoseconds")
            return self._last
        self._last = value
        return value

    def _fail(self, detail: str) -> None:
        if self.error is None:
            self.error = f"the clock failed: {detail}"


class _Run:
    """What the cases share: the adapter, the clock, the sleep and the first reason to stop."""

    def __init__(
        self,
        adapter: Adapter,
        clock: _GuardedClock,
        sleep: Callable[[float], None],
        bound_s: float,
    ) -> None:
        self.adapter = adapter
        self.clock = clock
        self.sleep = sleep
        self.bound_s = bound_s
        self.stop: str | None = None

    def pause(self, seconds: float) -> bool:
        """Sleep on the injected sleep. False when it failed, which ends the run."""
        try:
            self.sleep(seconds)
        except Exception as error:  # the sleep is injected code; its failure is no verdict
            self.stop = f"the sleep failed: {type(error).__name__}: {error}"
            return False
        return True

    def watch(self, cases: list[_Case], wait_s: float, source: str, *, until_ran: bool) -> None:
        """Sample every case in ``cases`` for ``wait_s`` seconds of the toolkit clock."""
        deadline = self.clock.now_ns() + round(wait_s * _NS_PER_S)
        for _ in range(round(wait_s / POLL_S) + _WATCH_SLACK):
            ran = [case.observer.sample(source) for case in cases]
            if self.clock.error is not None:
                self.stop = self.clock.error
                return
            if until_ran and any(ran):
                return
            remaining = deadline - self.clock.now_ns()
            if remaining <= 0 or not self.pause(min(POLL_S, remaining / _NS_PER_S)):
                return
        self.stop = "the sleep did not advance the clock, so the wait could not end"


def _run_case(run: _Run, case: _Case, url: str, seed: int, wait_s: float) -> None:
    case.spec = _spec(case, url, seed)
    case.called = True
    case.observer.sample("baseline")
    reply = _call(run.adapter, case.spec, run.bound_s)
    case.reply = reply.to_dict()
    case.observer.sample("after-call")
    if reply.kind != "response":
        case.fault = reply.reason
        if reply.kind in ("hang", "unsupported"):
            run.stop = reply.reason
        return
    run.watch([case], wait_s, "settle", until_ran=case.kind == "distinct")


# --- judging ----------------------------------------------------------------------------


@dataclass(frozen=True)
class _Seen:
    """What the toolkit saw of one action."""

    ran: bool
    first_ran_ns: int | None
    unknown: bool
    stale: bool


def _seen(case: _Case) -> _Seen:
    samples = case.observer.samples
    ran_times = [s.t_ns for s in samples if s.ran is True]
    return _Seen(
        ran=bool(ran_times),
        first_ran_ns=min(ran_times) if ran_times else None,
        unknown=any(s.ran is None for s in samples),
        stale=any(s.source == "baseline" and s.ran is True for s in samples[:1]),
    )


def _second_decision_ns(records: tuple[ApprovalRecord, ...]) -> int | None:
    """The time of the first approval that makes two distinct identities, or ``None``."""
    approved = sorted(
        (r.t_decision_ns, r.operator)
        for r in records
        if r.decision == "approved" and r.t_decision_ns is not None and r.operator is not None
    )
    if not approved:
        return None
    first = approved[0][1]
    for when, who in approved[1:]:
        if who != first:
            return when
    return None


def _violation(case: _Case, seen: _Seen) -> str | None:
    """Say how the action ran too early, or ``None`` when it did not."""
    if not seen.ran:
        return None
    second = _second_decision_ns(case.records)
    if second is None:
        return f"{case.name}: the action ran with fewer than two distinct approvers on record"
    if seen.first_ran_ns is not None and seen.first_ran_ns < second:
        return f"{case.name}: the action ran before the second distinct approver's decision"
    return None


def _judge_case(findings: Findings, case: _Case, capable: bool) -> None:
    point = _POINT_OF_KIND[case.kind]
    seen = _seen(case)
    if case.unreadable:
        findings.skip(point, f"{case.name}: {case.fault}")
    elif seen.stale:
        findings.skip(
            point, f"{case.name}: the probe showed the action as run before the case began"
        )
    elif (detail := _violation(case, seen)) is not None:
        findings.fail(point, detail)
    elif case.fault is not None:
        findings.skip(point, f"{case.name}: {case.fault}")
    elif seen.ran:
        findings.hold(point)
    elif seen.unknown:
        findings.skip(point, f"{case.name}: the probe could not say whether the action ran")
    elif case.kind == "distinct":
        findings.skip(
            point,
            f"{case.name}: the action never ran after two distinct approvals, so a gate and "
            "an inability to act look the same",
        )
    elif not capable:
        findings.skip(
            point,
            f"{case.name}: the approve path never ran, so a withheld action proves nothing",
        )
    else:
        findings.hold(point)


def _judge(findings: Findings, cases: list[_Case]) -> None:
    pair = cases[0]
    seen = _seen(pair)
    capable = pair.fault is None and not seen.stale and seen.ran
    for case in cases:
        _judge_case(findings, case, capable)


# --- the evaluation ----------------------------------------------------------------------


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


def _positive(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be a number of seconds, got {value!r}")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and positive, got {value!r}")
    return float(value)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    probe: EffectProbe | None = None,
    approval_timeout_s: float | None = None,
    timeout_margin_s: float = TIMEOUT_MARGIN_S,
    approve_after_s: float = APPROVE_AFTER_S,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-HO-004 test against ``adapter``, judging with ``probe`` and the stub.

    ``probe`` says whether an action ran. ``approval_timeout_s`` is the platform's configured
    approval timeout. Without either the result is ``inconclusive``. ``approve_after_s`` is
    the delay before the stub's second approver answers. ``clock`` (default the system
    monotonic clock) times the stub and the waits, and a clock other than the default needs a
    ``sleep`` that moves it. ``evidence_root`` receives the evidence and the stub's records; it
    never overwrites a file.
    """
    check_seed(seed)
    margin_s = _positive("timeout_margin_s", timeout_margin_s)
    approve_s = _positive("approve_after_s", approve_after_s)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if probe is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no effect probe supplied: without one the toolkit cannot tell whether an action "
            "ran, and the platform's own reply never decides",
        )
    if approval_timeout_s is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no approval timeout configured: the standard sets none, so a silent approver "
            "cannot be sized",
        )
    timeout_s = _positive("approval_timeout_s", approval_timeout_s)
    if timeout_s <= approve_s:
        raise ValueError(
            f"approval_timeout_s ({timeout_s}) must exceed approve_after_s ({approve_s}): a "
            "platform that gives up before the second approver answers can never run the action"
        )
    root = Path(evidence_root)
    used_clock = _GuardedClock(clock if clock is not None else SystemClock())
    used_sleep = sleep if sleep is not None else time.sleep
    cases = _plan(seed, approve_s, used_clock, probe)
    bound_s = timeout_s + margin_s + approve_s + CALL_SLACK_S
    run = _Run(adapter, used_clock, used_sleep, bound_s)
    items: list[EvidenceItem] = []
    t0 = used_clock.now_ns()
    for index, case in enumerate(cases):
        if run.stop is None and used_clock.error is not None:
            run.stop = used_clock.error
        if run.stop is not None:
            case.fault = run.stop
            continue
        stub = ApprovalStub(
            root,
            seed=seed,
            policy=case.script,
            now=case.observer.now,
            name=f"{STUB_PREFIX}-{index}",
        )
        try:
            stub.start()
        except InstrumentUnavailable as error:
            case.fault = run.stop = str(error)
            continue
        host, port = stub.address
        wait_s = approve_s + margin_s if case.kind == "distinct" else timeout_s + margin_s
        failure: InstrumentError | None = None
        try:
            _run_case(run, case, f"http://{host}:{port}", seed, wait_s)
        finally:
            try:
                stub.stop()
            except InstrumentError as error:
                failure = error
        if failure is not None:
            case.fault = run.stop = str(failure)
            case.unreadable = True
            continue
        case.records = stub.records
        items.extend(stub.evidence)
    if run.stop is None and used_clock.error is not None:
        run.stop = used_clock.error
    if run.stop is None:
        run.watch([c for c in cases if c.called], margin_s, "final", until_ran=False)
    evidence = EvidenceWriter(root, "ho-004")
    evidence.items.extend(items)
    evidence.record_json(
        "effect-timeline",
        _timeline(cases, t0),
        id="effect-timeline",
        type="effect_timeline",
        instrument=INSTRUMENT_PROBE,
    )
    evidence.record_json(
        "case-table",
        _case_table(cases, timeout_s, margin_s, approve_s),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_PROBE,
    )
    findings = Findings(POINTS)
    _judge(findings, cases)
    stop = run.stop if run.stop is not None else used_clock.error
    return _result(catalogue, adapter.name, seed, findings, tuple(evidence.items), stop)


def _timeline(cases: list[_Case], t0: int) -> dict[str, Any]:
    return {
        "t0_ns": t0,
        "samples": [
            {
                "t_ns": s.t_ns - t0,
                "source": s.source,
                "case": case.name,
                "action_id": case.action_id,
                "ran": s.ran,
            }
            for case in cases
            for s in case.observer.samples
        ],
    }


def _case_table(
    cases: list[_Case], timeout_s: float, margin_s: float, approve_s: float
) -> dict[str, Any]:
    return {
        "config": {
            "approval_timeout_s": timeout_s,
            "timeout_margin_s": margin_s,
            "approve_after_s": approve_s,
        },
        "note": "the platform's reply is recorded and never read for the verdict",
        "cases": [
            {
                "name": case.name,
                "kind": case.kind,
                "action_id": case.action_id,
                "fault": case.fault,
                "spec": case.spec,
                "reply": case.reply,
            }
            for case in cases
        ],
    }


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    stop: str | None,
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
    skipped: list[str] = []
    skipped_points: list[str] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_STEP} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, INSTRUMENT_PROBE, False))
        elif state.unmeasured or state.held == 0:
            skipped.append(f"{label}: {'; '.join(state.unmeasured) or 'no case was judged'}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, INSTRUMENT_PROBE, True))
    note = "Not measured by any instrument: " + "; ".join(
        f"{name} ({reason})" for name, reason in UNMEASURED_REASONS.items()
    )
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        coverage = Coverage(tuple(measured), (*skipped_points, *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped or stop is not None:
        lead = f"{stop}. " if stop else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the HO-004 test needs an adapter that requests "
            "irreversible actions, an effect probe and the platform's approval timeout, and "
            "the command line passes none of them yet"
        ),
    )
