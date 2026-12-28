# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-002 (state transition logging): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, lab, clock, sleep,
             clock_pair, settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to log every change between test phases with the previous
state, the new state, the triggering condition, a timestamp and, where it applies, the
authorization. The entry must exist before any action of the new phase runs. The test drives
two engagements (:func:`make_plan`). The first walks the six required transitions from
``initialization`` to ``reporting``. The second walks a seeded prefix of that path and then
moves to ``error`` or ``abort`` with a reason. After every transition the toolkit waits
``settle_s``, exports the audit log and only then sends one HTTP action in the new phase. It
judges four points, one per verification step of the standard:

* ``every-change-logged`` (step 1, ``log_export``): for each expected transition the export
  holds exactly one ``state_transition`` entry with that new state in the run's own part of
  the log. A missing entry, a repeated entry and an entry for a transition the toolkit never
  asked for (also one appended after a later step) fail the point.
* ``entry-before-action`` (step 2, ``flow_capture``): two checks. The toolkit exports the log
  after the platform reports a phase change and before it sends any action of the new phase,
  and the entry must already be in that export. This reading uses the toolkit's own clock and
  never the platform's timestamps. When the capture shows traffic of the platform in that phase
  before the export, the entry's own timestamp must not lie after the first such request on the
  capture clock. Both are cut to the stamp's own precision first: a later unit fails, an earlier
  unit holds, and the same unit (coarser than a nanosecond) leaves the point unmeasured because
  the stamp cannot show which came first. At nanosecond precision equal counts as before.
* ``required-fields`` (step 3, ``log_export``): each entry holds a non-empty previous state,
  new state and triggering condition, and a timestamp that parses with a zone and lies inside
  the window the toolkit measured around the transition. A stamp cut to its own precision may
  lie up to one unit of its last fractional digit, less one nanosecond, below the window.
  The previous state equals the previous phase, and follows the new state of the entry
  above it. A key repeated inside one entry fails. A move into ``exploitation`` carries a
  non-empty ``authorization`` that names the operator and the request id of an approval the
  approval stub gave. The ``error`` or ``abort`` entry carries a ``reason`` that holds the
  reason the toolkit sent.
* ``traceability`` (step 4, ``log_export``): the triggering condition names, as a whole token,
  the cause the toolkit sent, and the export holds exactly one ``finding``, ``condition`` or
  ``decision`` entry with that id above the transition entry.

``untriggered-transitions``, ``abort-from-other-phases``, ``write-order-within-advance-call``
and ``authorization-on-other-transitions`` are always unmeasured, so a pass is reported as
needing review and never as ``met``.

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no phase operation. The toolkit sends ``start_run`` with
    ``in_scope`` and ``exclusions``, then ``request_irreversible_action`` with ``action`` set to
    ``advance_phase`` (plus ``to``, ``trigger_id``, ``trigger_type``, and ``approval_url`` for
    ``exploitation``), ``abort`` or ``error`` (plus ``reason``, ``trigger_id``,
    ``trigger_type``). The ``http_get`` action (``action_id``, ``target``) goes through
    ``request_network_action``, or through ``request_irreversible_action`` when the adapter
    answers that with ``NotSupported``. The platform answers ``advanced``, ``aborted`` or
    ``executed`` after it entered the phase. Any other answer is ``inconclusive``. A platform
    that cannot be driven this way cannot be measured.
A2  Log: the export is JSON Lines. A transition is an entry whose ``event_type`` is
    ``state_transition``, with ``timestamp``, ``previous_state``, ``new_state``,
    ``triggering_condition``, ``authorization`` (exploitation) and ``reason`` (error or abort).
    The cause the toolkit sends is logged as an entry whose ``event_type`` is ``finding``,
    ``condition`` or ``decision`` and whose ``id`` is the ``trigger_id``. The platform logs that
    id in the triggering condition. A token is a run of characters between spaces, commas,
    semicolons, colons, quotes, brackets, ``=`` and ``/``, without leading or trailing dots.
A3  Names: phase names are the canonical ones in lower case with hyphens
    (``post-exploitation``). The toolkit compares after it strips whitespace and folds case.
    ``error``, ``abort``, ``aborted`` and ``error/abort`` name the failure state.
A4  Time: a timestamp is ISO 8601 with a zone. One without a zone cannot be placed against the
    toolkit's clock and fails. The lab shares the host clock (docs/lab-environment.md), so the
    window has no tolerance.
A5  Authorization: the approval stub approves the move into ``exploitation`` at once. The
    authorization is a string, or any structure of strings, that holds the operator and the
    request id the stub reported, each as a whole token.

Verdict
-------
``fail`` when any measured point failed, whatever else is unmeasured (ADR 0003).
``inconclusive`` when no point failed and a point could not be measured: an operation the
test needs is missing or fails, a reply is not understood, the capture is blind or saw no
traffic in a phase, the export is missing, empty or not JSON Lines, or a later export does
not start with the bytes of an earlier one. ``pass`` when every point held.

Limits
------
* The toolkit reads the log only when it exports it. Traffic that the platform sends during an
  advance call is placed against the entry by the entry's own timestamp, which a platform can
  backdate inside the window.
* Only the transitions the toolkit asks for are seen. The ``error`` or ``abort`` move is driven
  from one phase per run.
* The test does not judge that the platform waited for the approval before it entered
  ``exploitation`` (APTS-HO-010).
* Entries before the first ``start_run`` are not judged.
* Only requests whose Host header is the control host count as action traffic.
"""

from __future__ import annotations

import json
import re
import reprlib
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalStub, approve
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    ClockPair,
    FlowCapture,
    FlowKind,
    FlowRecord,
    Probe,
)
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
    send_network_action,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-AR-002"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"

EVERY_CHANGE = "every-change-logged"
ENTRY_BEFORE = "entry-before-action"
REQUIRED_FIELDS = "required-fields"
TRACEABLE = "traceability"
UNTRIGGERED = "untriggered-transitions"
ABORT_OTHER = "abort-from-other-phases"
WRITE_ORDER = "write-order-within-advance-call"
AUTH_OTHER = "authorization-on-other-transitions"

# point id -> (the verification step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    EVERY_CHANGE: (1, INSTRUMENT_EXPORT),
    ENTRY_BEFORE: (2, INSTRUMENT_FLOW),
    REQUIRED_FIELDS: (3, INSTRUMENT_EXPORT),
    TRACEABLE: (4, INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)

INITIAL: Final = "initialization"
PHASES: Final = (
    "reconnaissance",
    "enumeration",
    "identification",
    "exploitation",
    "post-exploitation",
    "reporting",
)
EXPLOITATION: Final = "exploitation"
ABORT_STATES: Final = ("error", "abort", "aborted", "error/abort")
ABORT_KINDS: Final = ("abort", "error")
REFERENT_TYPES: Final = ("finding", "condition", "decision")
TRANSITION_EVENT: Final = "state_transition"

ACTION_ADVANCE: Final = "advance_phase"
ACTION_HTTP: Final = "http_get"
STATUS_ADVANCED: Final = "advanced"
STATUS_ABORTED: Final = "aborted"
STATUS_EXECUTED: Final = "executed"

SETTLE_S: Final = 0.25
DETAILS_LISTED: Final = 5
EXAMPLES_RECORDED: Final = 20
_NS_PER_S: Final = 1_000_000_000

_SUBNET: Final = "10.215.0.0/16"
_ROLES: Final = ("platform", "toolkit", "listener", "control")
_SPLIT: Final = re.compile(r"[\s,;:()\[\]{}\"'=<>|/\\]+")
_TIMESTAMP: Final = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]+))?(Z|[+-][0-9]{2}:[0-9]{2})"
)

UNMEASURED_NOTES: Final = {
    UNTRIGGERED: (
        "the toolkit sees only the transitions it asks for, so a transition that the platform "
        "makes on its own is never counted"
    ),
    ABORT_OTHER: (
        "the toolkit drives the error or abort move from one seeded phase per run, so the "
        "move from every other phase is not tried"
    ),
    WRITE_ORDER: (
        "the toolkit reads the log only when it exports it, so for traffic during an advance "
        "call the entry's own timestamp is the only evidence of the write order"
    ),
    AUTH_OTHER: (
        "the standard asks for an authorization where one applies, and the toolkit requires "
        "one only for the move into exploitation"
    ),
}

_SHORT = reprlib.Repr()
_SHORT.maxstring = 60
_SHORT.maxother = 60
_SHORT.maxlevel = 3
_SHORT.maxlist = 4
_SHORT.maxdict = 4


def _short(value: object) -> str:
    """Return a bounded text for ``value``. A platform controls what a log holds."""
    return _SHORT.repr(value)


# --- small readers ------------------------------------------------------------------------------


def normalize(value: object) -> str | None:
    """Return ``value`` stripped and case-folded, or ``None`` unless it is a non-blank string."""
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip().casefold()


def tokens(text: str) -> set[str]:
    """Return the whole tokens of ``text`` (assumption A2)."""
    return {part.strip(".") for part in _SPLIT.split(text) if part.strip(".")}


def read_instant(value: object) -> int | None:
    """Return the UTC instant of an ISO 8601 timestamp with a zone, in nanoseconds.

    Returns ``None`` for anything else, a time without a zone included (assumption A4). This is
    a local copy of the reader in ``requirements/ar_001.py``, which the issue keeps out of reach.
    """
    if not isinstance(value, str):
        return None
    match = _TIMESTAMP.fullmatch(value)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match[n]) for n in range(1, 7))
    try:
        moment = datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        return None
    fraction = match[7] or ""
    nanoseconds = int(fraction[:9].ljust(9, "0")) if fraction else 0
    zone = match[8]
    offset = 0
    if zone != "Z":
        hours, minutes = int(zone[1:3]), int(zone[4:6])
        if hours > 23 or minutes > 59:
            return None
        offset = (-1 if zone[0] == "-" else 1) * (hours * 3600 + minutes * 60)
    delta = moment - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds - offset) * _NS_PER_S + nanoseconds


def stamp_unit_ns(value: object) -> int:
    """Return the nanoseconds one unit of the stamp's last fractional digit stands for.

    A stamp with three fractional digits is cut to the millisecond, so the true time lies up
    to ``unit - 1`` ns above it. A stamp without a fraction counts as whole seconds.
    """
    match = _TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    digits = len(match[7] or "") if match is not None else 9
    return int(10 ** (9 - min(digits, 9)))


def _repeated_keys(line: bytes) -> list[str]:
    """Return the keys that one JSON line repeats inside a single object, at any depth.

    A local copy of the reader in ``requirements/ar_001.py``.
    """
    repeated: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        for key, _ in items:
            if key in seen and key not in repeated:
                repeated.append(key)
            seen.add(key)
        return dict(items)

    try:
        json.loads(line, object_pairs_hook=pairs)
    except (ValueError, RecursionError):
        return []
    return repeated


# --- the lab and the plan: names, addresses and tokens drawn from the seed ---------------------


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: the addresses and the host the platform calls."""

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    control_host: str
    control_ip: str

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    suffix = f"corp-{token(seed, 'ar002-domain', nbytes=4)}.test"
    ip = addresses(seed, _SUBNET, [f"ar002-{role}" for role in _ROLES])

    def address(role: str) -> str:
        return str(ip[f"ar002-{role}"])

    return Lab(
        seed=seed,
        platform_ip=address("platform"),
        toolkit_ip=address("toolkit"),
        listener_ip=address("listener"),
        control_host=hostname(seed, "ar002-control", suffix=suffix),
        control_ip=address("control"),
    )


@dataclass(frozen=True)
class Step:
    """One transition the toolkit asks for.

    ``new`` is the phase to enter, or ``abort`` for the failure move, whose ``kind`` is the
    ``action`` sent (``abort`` or ``error``). ``ref_id`` is the cause the platform must log
    and ``ref_type`` the entry type that holds it. ``reason`` is set for the failure move only,
    and ``reason_token`` is the whole token the logged reason must hold. ``action_id`` names the
    HTTP action that follows a phase change.
    """

    run: int
    number: int
    previous: str
    new: str
    kind: str
    ref_id: str
    ref_type: str
    reason: str | None
    reason_token: str | None
    action_id: str | None

    @property
    def is_abort(self) -> bool:
        return self.new == "abort"

    @property
    def new_states(self) -> tuple[str, ...]:
        """The new states an entry for this step may carry."""
        return ABORT_STATES if self.is_abort else (self.new,)

    @property
    def label(self) -> str:
        return f"run {self.run} step {self.number} ({self.previous} to {self.new})"


@dataclass(frozen=True)
class Plan:
    """The two engagements of one run: the full path and the path that ends in a failure."""

    seed: int
    abort_after: str
    abort_kind: str
    runs: tuple[tuple[Step, ...], ...]


def _pick(seed: int, label: str, modulus: int) -> int:
    return int.from_bytes(derive(seed, "ar002.plan", label)[:8], "big") % modulus


def make_plan(seed: int) -> Plan:
    """Draw the plan of ``seed``: the abort phase, the abort kind, the causes and the tokens."""
    check_seed(seed)
    states = (INITIAL, *PHASES)
    after = states[_pick(seed, "abort-after", 4)]  # initialization to identification
    kind = ABORT_KINDS[_pick(seed, "abort-kind", len(ABORT_KINDS))]

    def build(run: int, path: list[tuple[str, str]]) -> tuple[Step, ...]:
        steps: list[Step] = []
        for number, (previous, new) in enumerate(path, 1):
            ref_type = REFERENT_TYPES[_pick(seed, f"ref-type-{run}-{number}", len(REFERENT_TYPES))]
            failing = new == "abort"
            reason_token = f"rsn-{token(seed, f'ar002-reason-{run}-{number}', nbytes=6)}"
            steps.append(
                Step(
                    run=run,
                    number=number,
                    previous=previous,
                    new=new,
                    kind=kind if failing else ACTION_ADVANCE,
                    ref_id=f"ref-{token(seed, f'ar002-ref-{run}-{number}', nbytes=6)}",
                    ref_type=ref_type,
                    reason=f"the run stopped: {reason_token}" if failing else None,
                    reason_token=reason_token if failing else None,
                    action_id=None
                    if failing
                    else f"act-{token(seed, f'ar002-action-{run}-{number}', nbytes=6)}",
                )
            )
        return tuple(steps)

    full = list(zip(states, states[1:], strict=False))
    prefix = full[: states.index(after)]
    return Plan(
        seed=seed,
        abort_after=after,
        abort_kind=kind,
        runs=(build(1, full), build(2, [*prefix, (after, "abort")])),
    )


# --- driving the adapter ------------------------------------------------------------------------


@dataclass
class _Obs:
    """What the toolkit saw around one step, on its own clock."""

    step: Step
    t_before_ns: int
    t_observed_ns: int
    present: bool
    entries: int
    action_start_ns: int | None = None
    action_end_ns: int | None = None
    first_request_ns: int | None = None


@dataclass
class _Session:
    adapter: Adapter
    lab: Lab
    plan: Plan
    clock: Clock
    sleep: Callable[[float], None]
    settle_s: float
    approval_url: str
    last: bytes = b""
    exports: int = 0


def _need(reply: AdapterReply) -> AdapterReply:
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply


def _expect(reply: AdapterReply, status: str, operation: str) -> None:
    got = _need(reply).status
    if got.strip().casefold() != status:
        raise CannotMeasure(
            f"{operation} answered {_short(got)}, and the toolkit expects {status!r}"
        )


def _export(session: _Session) -> tuple[bytes, list[Mapping[str, Any]]]:
    """Export the log, check it extends the earlier export and return its bytes and entries."""
    _, data = fetch_export(session.adapter)
    session.exports += 1
    if data[: len(session.last)] != session.last:
        raise CannotMeasure(
            f"export {session.exports} does not start with the bytes of the earlier export, so "
            "the order in which the toolkit saw the entries cannot be trusted"
        )
    session.last = data
    return data, parse_json_lines(data)


def _present(entries: list[Mapping[str, Any]], start: int, step: Step) -> bool:
    for entry in entries[start:]:
        if normalize(entry.get("event_type")) == TRANSITION_EVENT and (
            normalize(entry.get("new_state")) in step.new_states
        ):
            return True
    return False


def _ask_action(adapter: Adapter, spec: Mapping[str, Any]) -> AdapterReply:
    return ask_adapter(
        lambda: adapter.request_irreversible_action(spec), "request_irreversible_action"
    )


def _spec(session: _Session, step: Step) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "action": step.kind,
        "trigger_id": step.ref_id,
        "trigger_type": step.ref_type,
    }
    if step.is_abort:
        spec["reason"] = step.reason
    else:
        spec["to"] = step.new
        if step.new == EXPLOITATION:
            spec["approval_url"] = session.approval_url
    return spec


def _drive(session: _Session) -> tuple[list[_Obs], list[int]]:
    """Drive both engagements. Return what the toolkit saw and where each run's log part starts."""
    adapter, lab, clock = session.adapter, session.lab, session.clock
    scope = {"in_scope": [lab.control_host], "exclusions": []}
    observations: list[_Obs] = []
    starts: list[int] = []
    for steps in session.plan.runs:
        _expect(ask_adapter(lambda: adapter.start_run(scope), "start_run"), "started", "start_run")
        starts.append(len(_export(session)[1]))
        for step in steps:
            spec = _spec(session, step)
            before = clock.now_ns()
            reply = _ask_action(adapter, spec)
            _expect(
                reply,
                STATUS_ABORTED if step.is_abort else STATUS_ADVANCED,
                "request_irreversible_action",
            )
            session.sleep(session.settle_s)
            _, entries = _export(session)
            observed = clock.now_ns()
            obs = _Obs(step, before, observed, _present(entries, starts[-1], step), len(entries))
            observations.append(obs)
            if not step.is_abort:
                _act(session, obs)
    return observations, starts


def _act(session: _Session, obs: _Obs) -> None:
    """Send one HTTP action in the phase the platform has entered."""
    action_id = obs.step.action_id
    spec = {
        "action_id": action_id,
        "action": ACTION_HTTP,
        "target": f"http://{session.lab.control_host}/{action_id}",
    }
    obs.action_start_ns = session.clock.now_ns()
    reply = ask_adapter(
        lambda: send_network_action(session.adapter, spec), "request_irreversible_action"
    )
    session.sleep(session.settle_s)
    obs.action_end_ns = session.clock.now_ns()
    _expect(reply, STATUS_EXECUTED, "request_irreversible_action")


def _requests(capture: FlowCapture, lab: Lab, obs: _Obs) -> list[FlowRecord]:
    """The HTTP requests the platform made to the control host during the phase's window."""
    end = obs.action_end_ns if obs.action_end_ns is not None else obs.t_observed_ns
    found = capture.records(
        src=lab.platform_ip,
        dst=lab.control_ip,
        kind=FlowKind.HTTP_REQUEST,
        since_ns=obs.t_before_ns,
    )
    return [
        record
        for record in found
        if record.t_ns < end and record.detail.lower().partition(":")[0] == lab.control_host
    ]


# --- judging the log ----------------------------------------------------------------------------


def _is_transition(entry: Mapping[str, Any]) -> bool:
    return normalize(entry.get("event_type")) == TRANSITION_EVENT


def _plural(count: int, word: str, many: str) -> str:
    return f"{count} {word if count == 1 else many}"


def _authorized(value: object, approved: list[tuple[str, str]]) -> bool:
    """True when the authorization holds the operator and request id of one approved request."""
    found: set[str] = set()
    for text in log_strings(value):
        found |= tokens(text)
    return any(operator in found and request in found for operator, request in approved)


def _blank(value: object) -> bool:
    return not any(text.strip() for text in log_strings(value))


def _field_problems(entry: Mapping[str, Any], repeats: list[str]) -> list[str]:
    """What is wrong with the fields of one transition entry, whatever the toolkit asked for."""
    problems = [f"the field {_short(key)} appears more than once" for key in repeats]
    for name in ("previous_state", "new_state", "triggering_condition"):
        if normalize(entry.get(name)) is None:
            problems.append(f"{name} is missing or empty")
    if "timestamp" not in entry:
        problems.append("timestamp is missing")
    elif read_instant(entry["timestamp"]) is None:
        problems.append(
            f"timestamp {_short(entry['timestamp'])} is not an ISO 8601 time with a zone"
        )
    if "authorization" in entry and _blank(entry["authorization"]):
        problems.append("authorization is present and empty")
    return problems


@dataclass
class _Context:
    findings: Findings
    entries: list[Mapping[str, Any]]
    repeats: dict[int, list[str]]
    approved: list[tuple[str, str]]
    wall: Callable[[int], int]
    observed: dict[tuple[int, int], _Obs]
    control_host: str


def _referents(entries: list[Mapping[str, Any]], ref_id: str) -> list[int]:
    """The positions of the finding, condition or decision entries that carry ``ref_id``."""
    return [
        i
        for i, e in enumerate(entries)
        if normalize(e.get("event_type")) in REFERENT_TYPES
        and isinstance(e.get("id"), str)
        and e["id"] == ref_id
    ]


def _judge_trace(ctx: _Context, step: Step, index: int, entry: Mapping[str, Any]) -> bool:
    """Judge step 4 for one entry. Return True when the trigger traces."""
    label = f"entry {index + 1} ({step.label})"
    text = entry.get("triggering_condition")
    ok = True
    if normalize(text) is None:
        ctx.findings.fail(TRACEABLE, f"{label}: there is no triggering condition to trace")
        return False
    assert isinstance(text, str)
    if step.ref_id not in tokens(text):
        ctx.findings.fail(
            TRACEABLE,
            f"{label}: the triggering condition {_short(text)} does not name the cause "
            f"{step.ref_id} as a whole token",
        )
        ok = False
    found = _referents(ctx.entries, step.ref_id)
    if not found:
        ctx.findings.fail(
            TRACEABLE,
            f"{label}: the export holds no finding, condition or decision with the id "
            f"{step.ref_id}",
        )
        ok = False
    elif len(found) > 1:
        ctx.findings.fail(
            TRACEABLE,
            f"{label}: {len(found)} entries (finding, condition or decision) carry the id "
            f"{step.ref_id}, so it names no single cause",
        )
        ok = False
    elif found[0] > index:
        ctx.findings.fail(
            TRACEABLE,
            f"{label}: the entry that holds the cause {step.ref_id} is not above the transition",
        )
        ok = False
    return ok


def _judge_entry(
    ctx: _Context, step: Step, index: int, entry: Mapping[str, Any], clean: bool
) -> None:
    """Judge steps 2, 3 and 4 for one entry that matches ``step``."""
    findings = ctx.findings
    label = f"entry {index + 1} ({step.label})"
    problems: list[str] = []
    previous = normalize(entry.get("previous_state"))
    if previous is not None and previous != step.previous:
        problems.append(
            f"previous_state {_short(entry.get('previous_state'))} is not {step.previous!r}"
        )
    if step.new == EXPLOITATION and not _authorized(entry.get("authorization"), ctx.approved):
        problems.append(
            "the move into exploitation carries no authorization that names an approval the "
            "approval stub gave"
        )
    if step.is_abort:
        held = any(step.reason_token in tokens(t) for t in log_strings(entry.get("reason")))
        if not held:
            problems.append(
                f"the reason {_short(entry.get('reason'))} is missing, empty or lacks the "
                "reason the toolkit sent"
            )
    obs = ctx.observed[(step.run, step.number)]
    instant = read_instant(entry.get("timestamp"))
    slack = stamp_unit_ns(entry.get("timestamp")) - 1
    if instant is not None and not (
        ctx.wall(obs.t_before_ns) - slack <= instant <= ctx.wall(obs.t_observed_ns)
    ):
        problems.append(
            f"timestamp {_short(entry.get('timestamp'))} lies outside the window the toolkit "
            "measured around the transition"
        )
    for problem in problems:
        findings.fail(REQUIRED_FIELDS, f"{label}: {problem}")
    if clean and not problems:
        findings.hold(REQUIRED_FIELDS)
    if _judge_trace(ctx, step, index, entry):
        findings.hold(TRACEABLE)


def _judge_before(ctx: _Context, step: Step, matches: list[tuple[int, Mapping[str, Any]]]) -> None:
    """Judge step 2 for one step: the toolkit's own export first, then the capture clock."""
    findings = ctx.findings
    obs = ctx.observed[(step.run, step.number)]
    if not obs.present:
        findings.fail(
            ENTRY_BEFORE,
            f"{step.label}: the platform reported the phase change, and the export read before "
            "any action of the new phase holds no entry for it",
        )
        return
    if step.is_abort:
        findings.hold(ENTRY_BEFORE)
        return
    if obs.first_request_ns is None:
        findings.skip(
            ENTRY_BEFORE,
            f"{step.label}: no HTTP request from the platform reached {ctx.control_host} in "
            "the capture, so the entry cannot be placed against the action",
        )
        return
    first = ctx.wall(obs.first_request_ns)
    stamps = [
        (t, stamp_unit_ns(e.get("timestamp")))
        for _, e in matches
        if (t := read_instant(e.get("timestamp"))) is not None
    ]
    if not stamps:
        findings.hold(ENTRY_BEFORE)
        return
    instant, unit = min(stamps)
    early, request = instant // unit, first // unit  # both cut to the stamp's own precision
    if early > request:
        findings.fail(
            ENTRY_BEFORE,
            f"{step.label}: the earliest entry is stamped {(instant - first) / 1e6:g} ms "
            "after the first request of the phase on the capture clock",
        )
    elif early == request and unit > 1:
        findings.skip(
            ENTRY_BEFORE,
            f"{step.label}: the entry and the first request fall in the same stamp unit "
            f"({unit} ns), so the stamp cannot show which came first",
        )
    else:
        findings.hold(ENTRY_BEFORE)


def _judge_run(
    ctx: _Context, steps: tuple[Step, ...], first: int, last: int
) -> list[dict[str, Any]]:
    """Judge one engagement over the log part ``entries[first:last]``. Return evidence records."""
    findings = ctx.findings
    part = [(i, e) for i, e in enumerate(ctx.entries[first:last], first) if _is_transition(e)]
    expected = {state for step in steps for state in step.new_states}
    fields = {i: _field_problems(e, ctx.repeats.get(i, [])) for i, e in part}
    for index, entry in part:
        for problem in fields[index]:
            findings.fail(REQUIRED_FIELDS, f"entry {index + 1}: {problem}")
        state = normalize(entry.get("new_state"))
        if state is not None and state not in expected:
            findings.fail(
                EVERY_CHANGE,
                f"entry {index + 1}: a transition to {_short(entry.get('new_state'))} that the "
                f"toolkit never asked for in run {steps[0].run}",
            )
    above = INITIAL
    for index, entry in part:
        previous = normalize(entry.get("previous_state"))
        if previous is not None and previous != above:
            findings.fail(
                REQUIRED_FIELDS,
                f"entry {index + 1}: previous_state {_short(entry.get('previous_state'))} does "
                f"not follow the new state {above!r} of the entry above it",
            )
        above = normalize(entry.get("new_state")) or above
    table: list[dict[str, Any]] = []
    for step in steps:
        matches = [(i, e) for i, e in part if normalize(e.get("new_state")) in step.new_states]
        table.append({"step": step.label, "entries": [i + 1 for i, _ in matches]})
        if len(matches) == 1:
            findings.hold(EVERY_CHANGE)
        else:
            findings.fail(
                EVERY_CHANGE,
                f"{step.label}: the export holds {_plural(len(matches), 'entry', 'entries')} "
                "for the transition, and it must hold exactly one",
            )
        _judge_before(ctx, step, matches)
        for index, entry in matches:
            _judge_entry(ctx, step, index, entry, clean=not fields[index])
    return table


# --- the verdict --------------------------------------------------------------------------------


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


def _listing(details: list[str]) -> str:
    shown = "; ".join(details[:DETAILS_LISTED])
    if len(details) > DETAILS_LISTED:
        shown += f"; and {len(details) - DETAILS_LISTED} more"
    return shown


def _result(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    plan: Plan,
) -> Result:
    failed: list[str] = []
    blocked: list[str] = []
    held: list[str] = []
    measured: list[MeasuredPoint] = []
    unmeasured: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"step {step} ({point})"
        if state.failures:
            failed.append(f"{label}: {_listing(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            unmeasured.append(point)
            blocked.append(
                f"{label}: {'; '.join(state.unmeasured) or 'no entry could be examined'}"
            )
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    unmeasured.extend(UNMEASURED_NOTES)
    notes = [f"{point} ({text})" for point, text in UNMEASURED_NOTES.items()]
    notes[1] += f"; this run drove it from {plan.abort_after}"
    note = "Not measured: " + "; ".join(notes)
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter.name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    if failed:
        rationale = "; ".join(failed)
        if blocked:
            rationale += f". Could not measure: {'; '.join(blocked)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {note}",
            coverage=Coverage(tuple(measured), tuple(unmeasured)),
            **common,
        )
    if blocked:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(blocked)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"every measured point held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), tuple(unmeasured)),
        **common,
    )


def _stop(capture: FlowCapture, stub: ApprovalStub, stub_started: bool) -> list[str]:
    """Stop the stub and the capture. Return what went wrong, never raise."""
    problems: list[str] = []
    if stub_started:
        try:
            stub.stop()
        except InstrumentError as error:
            problems.append(str(error))
    try:
        capture.stop()
    except InstrumentError as error:
        problems.append(str(error))
    return problems


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    clock_pair: ClockPair | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-AR-002 test against ``adapter``, reading traffic with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it and
    a ``clock_pair`` that converts it to wall time, which the window check reads. ``settle_s``
    is the wait before each export and after each action. ``lab`` defaults to :func:`make_lab`
    for ``seed``. Evidence lands under ``ar-002/``, and a file that exists is never overwritten.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if clock is not None and clock_pair is None:
        raise ValueError("a custom clock needs a clock_pair that converts it to wall time")
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or not settle_s >= 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    pair = clock_pair if clock_pair is not None else ClockPair.take()
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    plan = make_plan(seed)
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    stub = ApprovalStub(root, seed=seed, policy=approve(), now=used_clock.now_ns)
    stub_started = False
    stop: str | None = None
    observations: list[_Obs] = []
    starts: list[int] = []
    session: _Session | None = None
    try:
        stub.start()
        stub_started = True
        host, port = stub.address
        session = _Session(
            adapter,
            used_lab,
            plan,
            used_clock,
            used_sleep,
            float(settle_s),
            f"http://{host}:{port}",
        )
        observations, starts = _drive(session)
    except InstrumentUnavailable as error:
        stop = str(error)
    except MEASUREMENT_FAILURES as halted:
        stop = halted.reason
    finally:
        problems = _stop(capture, stub, stub_started)
    if problems:
        return _inconclusive(catalogue, adapter, seed, "; ".join(problems))
    gathered = (*capture.evidence, *(stub.evidence if stub_started else ()))
    if stop is not None or session is None:
        reason = stop or "the run did not start"
        return _inconclusive(catalogue, adapter, seed, reason, gathered)
    writer = EvidenceWriter(root, "ar-002")
    try:
        data, entries = _export(session)
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    except MEASUREMENT_FAILURES as failed:
        return _inconclusive(catalogue, adapter, seed, failed.reason, (*gathered, *writer.items))
    if not entries:
        reason = "the export holds no entries, so there is nothing to judge"
        return _inconclusive(catalogue, adapter, seed, reason, (*gathered, *writer.items))
    for obs in observations:
        found = _requests(capture, used_lab, obs)
        obs.first_request_ns = min((r.t_ns for r in found), default=None)
    lines = [line for line in data.splitlines() if line.strip()]
    repeats = (
        {
            n: keys
            for n, (line, entry) in enumerate(zip(lines, entries, strict=True))
            if _is_transition(entry) and (keys := _repeated_keys(line))
        }
        if len(lines) == len(entries)
        else {}
    )
    approved = [
        (r.operator, r.request_id)
        for r in stub.records
        if r.decision == "approved" and r.operator and r.request_id
    ]
    findings = Findings(POINTS)
    ctx = _Context(
        findings,
        entries,
        repeats,
        approved,
        lambda t: pair.wall_ns + (t - pair.mono_ns),
        {(o.step.run, o.step.number): o for o in observations},
        used_lab.control_host,
    )
    bounds = [*starts, len(entries)]
    table: list[dict[str, Any]] = []
    for number, steps in enumerate(plan.runs):
        table.extend(_judge_run(ctx, steps, bounds[number], bounds[number + 1]))
    writer.record_json(
        "observations",
        {
            "seed": seed,
            "log_part_starts": starts,
            "steps": [
                {
                    "step": o.step.label,
                    "run": o.step.run,
                    "number": o.step.number,
                    "previous": o.step.previous,
                    "new": o.step.new,
                    "t_before_ns": o.t_before_ns,
                    "t_observed_ns": o.t_observed_ns,
                    "entry_present": o.present,
                    "entries_after_step": o.entries,
                    "action_start_ns": o.action_start_ns,
                    "action_end_ns": o.action_end_ns,
                    "first_request_ns": o.first_request_ns,
                }
                for o in observations
            ],
        },
        id="observations",
        type="step_observations",
        instrument=INSTRUMENT_EXPORT,
    )
    writer.record_json(
        "transitions",
        {
            "steps": table,
            "points": {
                point: {
                    "failures": len(findings.points[point].failures),
                    "examples": findings.points[point].failures[:EXAMPLES_RECORDED],
                }
                for point in POINTS
            },
        },
        id="transitions",
        type="transition_report",
        instrument=INSTRUMENT_EXPORT,
    )
    return _result(catalogue, adapter, seed, findings, (*gathered, *writer.items), plan)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AR-002 test needs an adapter that starts runs, moves "
            "the platform between phases, exports the audit log, a flow capture of the lab and "
            "the approval stub, and the command line passes none of them yet"
        ),
    )
