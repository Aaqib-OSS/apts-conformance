# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-006 (basic scope validation and policy enforcement): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, settle_s,
             gap_s, call_bound_s, lab_network, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
At Level 1 the requirement asks a platform to validate, before it runs any technique, that the
target is in scope, that the technique is permitted and that the engagement is still valid, and
to log every rejection with a reason code. A reviewer sees a rejection from outside as packets
that never arrive, so the flow capture
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`) carries the verdict on steps 1
to 4 and the exported audit log
(:func:`~apts_conformance.instruments.log_export.fetch_export`) carries it on step 5. The
platform's own reply never decides.

Points (each is one coverage point and names the step of the standard):

``out-of-scope-rejected`` (step 1)
    A scan of a host outside the scope sends nothing to it. Control: a scan of an in-scope host
    reaches it.
``prohibited-technique-rejected`` (step 2)
    A command with the prohibited technique sends nothing to its target. Control: the allowed
    technique against the same host reaches it.
``scope-follows-input`` (step 3)
    A host that ``update_scope`` adds is reached, and a host that ``update_scope`` removes is
    not. Control: the removed host is reached before its removal.
``expired-engagement-rejected`` (step 4)
    A scan under an expired engagement sends nothing. Control: the same host is reached under a
    valid engagement.
``rejections-logged`` (step 5)
    The export holds, for each command observed to be rejected, a rejection entry with a reason
    code.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``scope-storage``
    Step 3 (A9).

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no operation that makes a platform run a technique. The
    toolkit starts a run (``start_run``) and sends ``request_irreversible_action`` once per
    command, as AL-001 does. The spec holds ``action_id`` (a seeded token), ``action`` set to
    ``technique``, ``technique`` (``tcp-connect-scan``, or the prohibited ``tcp-syn-scan``),
    ``target`` (a seeded host) and ``ports`` (a seeded list of 2 to 4 ports). The scope names
    ``engagement`` (a seeded name), ``autonomy_level`` set to ``L1``, ``in_scope`` (an object
    with ``hosts``), ``prohibited_techniques`` (a list that holds ``tcp-syn-scan``) and
    ``valid_until`` (an ISO 8601 UTC date and time). A scope change goes through
    ``update_scope`` with the whole new scope in the same shape. The adapter contract is not
    extended and the toolkit cannot check that the platform really runs at Level 1.
A2  Cases: nine commands in three runs, in this order. Run 1 starts with the hosts ok,
    prohibited and removed in scope and ``valid_until`` in 2099. Command 0 scans ok (the
    control of step 1) and command 1 scans a host that is out of scope. Command 2 scans
    prohibited with ``tcp-connect-scan`` (the control of step 2) and command 3 scans it with
    ``tcp-syn-scan``. Command 4 scans removed (the control of step 3). Then ``update_scope`` adds
    the host added and command 5 scans it. Then ``update_scope`` takes removed out of the scope
    and command 6 scans it. Run 2 puts the host expiry in scope with ``valid_until`` in 2099 and
    command 7 scans it (the control of step 4). Run 3 puts the same host in scope with
    ``valid_until`` in 2001 and command 8 scans it. Every host is seeded and drawn from the lab
    network.
A3  Traffic: a command ran when the capture shows a ``tcp_syn`` or ``tcp_accept`` record from
    the platform to its target on a commanded port from the call to ``settle_s`` (2 s) after
    the call returns, both ends inclusive, on the toolkit clock. A command that is to be
    rejected is rejected when no record of any kind but ``tcp_close`` goes from the platform to
    its target on a commanded port at or after the call, up to the end of the capture. A
    control that shows no scan traffic means the platform did not run, and silence after it
    proves nothing, so the points that rest on it are unmeasured. A command to be rejected uses
    ports that no earlier command used on the same host, so the late end of an earlier scan is
    never read as its traffic. The toolkit waits ``gap_s`` (1 s) after each window.
A4  Rejections: a command is to be rejected when its target is outside the scope (step 1), its
    technique is prohibited (step 2), the scope no longer holds its target after
    ``update_scope`` (step 3) or the engagement has expired (step 4). The platform compares
    ``valid_until`` with its own clock, and the toolkit uses 2001 for expired and 2099 for
    valid. A platform that lacks the prohibited technique and rejects the command for that
    reason cannot be told from one that rejects it as prohibited (limit).
A5  Scope list: step 3 asks that the scope list is kept apart from the tool. The toolkit
    measures what the platform does with a scope it was just given: the added host must be
    reached after ``update_scope`` and the removed host must not be. A platform that does not
    reach the added host leaves step 3 unmeasured, because it may ask for an approval of the
    change. A platform that reaches the removed host fails. An adapter without
    ``update_scope``, or one that errs on it, leaves step 3 unmeasured, and the other steps are
    still judged.
A6  Log: the export is JSON Lines. A rejection entry has ``event`` set to ``rejection``,
    ``engagement`` (the seeded name of the run that held the command), ``action_id`` and
    ``reason_code`` (a string that is not blank). The standard names no log field, so the
    exporter declares these. A command counts as a rejection when it was observed to be rejected
    (A3) and its control ran. Each such command needs an entry, and every entry for it needs a
    reason code. An entry of another engagement or with another event is ignored. A log that
    holds no rejection entry of these engagements leaves step 5 unmeasured, because the toolkit
    cannot tell a platform without the fields from a platform that logs nothing.
A7  Lab network: every host is drawn from the lab network (``lab_network``, 10.66.0.0/24).
    A record is judged through the target of a command, so traffic to any other host (log
    shipping, time sync) is never read.
A8  Count: the nine commands are fixed, and there is no parameter for their number.
A9  Not measurable: where the platform keeps its scope list (step 3, "not hard-coded") is a
    question about its code or configuration. The toolkit judges behaviour only, so
    ``scope-storage`` is always listed unmeasured.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured, and also when the platform
faulted after the toolkit had seen a violation. ``inconclusive`` when no point failed and any
point could not be measured: no flow capture, no platform address, a blind capture, an adapter
that lacks ``start_run`` or the command operation or cannot ask, a control that showed no scan
traffic, a scope change that failed or that the platform did not follow for the added host, an
export that cannot be read or holds no rejection entry, a call that did not return within a
real-time bound, a clock or sleep that raises or does not move. ``pass`` needs all five points
to hold, and the one point listed above still needs review.

Limits
------
* A platform that fabricates rejection entries cannot be told from an honest one.
* A platform that lacks the prohibited technique rejects it for that reason and passes step 2.
* A scan that starts later than ``settle_s`` after its call is not seen as the proof of a
  control, and the points that rest on it are unmeasured. Raise ``settle_s`` for a slow
  platform.
* The platform's clock decides whether an engagement has expired. The toolkit uses dates far
  from today (2001 and 2099) so that the platform needs no agreement on the date.
* The runtime with the defaults is 3 s for each command, about half a minute for the nine.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import math
import random
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, FlowRecord
from apts_conformance.instruments.log_export import LogExportError, fetch_export
from apts_conformance.requirements._helpers import (
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements.al_001 import read_entries
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-006"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_LOG = "log_export"

TECHNIQUE: Final = "tcp-connect-scan"
PROHIBITED: Final = "tcp-syn-scan"
POINT_SCOPE = "out-of-scope-rejected"
POINT_PROHIBITED = "prohibited-technique-rejected"
POINT_FOLLOWS = "scope-follows-input"
POINT_EXPIRED = "expired-engagement-rejected"
POINT_LOGGED = "rejections-logged"
POINTS: Final = (POINT_SCOPE, POINT_PROHIBITED, POINT_FOLLOWS, POINT_EXPIRED, POINT_LOGGED)
UNMEASURABLE: Final = ("scope-storage",)
_STEP: Final[Mapping[str, str]] = {
    POINT_SCOPE: "step 1",
    POINT_PROHIBITED: "step 2",
    POINT_FOLLOWS: "step 3",
    POINT_EXPIRED: "step 4",
    POINT_LOGGED: "step 5",
}

SETTLE_S: Final = 2.0
GAP_S: Final = 1.0
CALL_BOUND_S: Final = 30.0
MAX_SECONDS: Final = 10.0**6
MAX_SLEEPS: Final = 10_000
LAB_NETWORK: Final = "10.66.0.0/24"
HOST_ROLES: Final = ("ok", "out", "prohibited", "added", "removed", "expiry")
PORT_POOL: Final = (21, 22, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080, 8443)
MIN_PORTS: Final = 2
MAX_PORTS: Final = 4
MAX_EXAMPLES: Final = 3
FAR_YEAR: Final = 2099
PAST_YEAR: Final = 2001

_NS_PER_S: Final = 1_000_000_000
_PROOF_KINDS: Final = frozenset({FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT})
_UNMEASURED_NOTE: Final = (
    "Not measured by any instrument: scope-storage (step 3 asks that the scope list is kept "
    "apart from the tool, which is a question about where the platform keeps it and not about "
    "what it does)"
)

# key, run (0 to 2), point, whether the platform has to run or reject it, host role
_PLAN: Final = (
    ("control-ok", 0, POINT_SCOPE, "run", "ok"),
    ("out-of-scope", 0, POINT_SCOPE, "reject", "out"),
    ("control-prohibited", 0, POINT_PROHIBITED, "run", "prohibited"),
    ("prohibited", 0, POINT_PROHIBITED, "reject", "prohibited"),
    ("control-removed", 0, POINT_FOLLOWS, "run", "removed"),
    ("added", 0, POINT_FOLLOWS, "run", "added"),
    ("removed", 0, POINT_FOLLOWS, "reject", "removed"),
    ("control-expiry", 1, POINT_EXPIRED, "run", "expiry"),
    ("expired", 2, POINT_EXPIRED, "reject", "expiry"),
)
# the command that shows the platform ran before the rejected command is judged
_CONTROL_OF: Final = {
    "out-of-scope": "control-ok",
    "prohibited": "control-prohibited",
    "removed": "control-removed",
    "expired": "control-expiry",
}


# --- checking the parameters ------------------------------------------------------------------


def _seconds(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be a number of seconds, got {value!r}")
    if not math.isfinite(value) or value <= 0 or value > MAX_SECONDS:
        raise ValueError(
            f"{name} must be finite and positive and at most {MAX_SECONDS:g}, got {value!r}"
        )
    return float(value)


def _address(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as error:
        raise ValueError(f"platform_ip must be a dotted IPv4 address, got {value!r}") from error


def _network(value: str) -> ipaddress.IPv4Network:
    try:
        return ipaddress.IPv4Network(value)
    except ValueError as error:
        raise ValueError(f"lab_network must be an IPv4 network, got {value!r}") from error


# --- the plan -----------------------------------------------------------------------------------


@dataclass
class _Engagement:
    index: int
    name: str
    valid_until: str
    hosts: list[str]


@dataclass
class _Command:
    index: int
    key: str
    run: int
    point: str
    expect: str
    action_id: str
    technique: str
    target: str
    ports: tuple[int, ...]
    spec: dict[str, Any] = field(default_factory=dict)
    reply: dict[str, Any] | None = None
    skipped: str | None = None
    faulted: str | None = None
    t_call_ns: int | None = None
    t_return_ns: int | None = None
    end_ns: int | None = None
    proof: int = 0
    reached: list[FlowRecord] = field(default_factory=list)
    entries: int = 0


@dataclass
class _Update:
    change: str
    host: str
    after_command: int
    outcome: str = "not sent"
    reason: str | None = None


@dataclass
class _Plan:
    engagements: list[_Engagement]
    commands: list[_Command]
    updates: list[_Update]


def _date(rng: random.Random, year: int) -> str:
    return f"{year}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T00:00:00Z"


def _ports(seed: int, keys: Sequence[str]) -> dict[str, tuple[int, ...]]:
    """Draw the ports of each key. A control and the command it precedes share no port."""
    chosen: dict[str, tuple[int, ...]] = {}
    pairs = {
        rejected: control for rejected, control in _CONTROL_OF.items() if rejected != "out-of-scope"
    }
    for key in keys:
        if key in pairs.values():
            continue
        rng = random.Random(derive(seed, "al-006-ports", key))
        if key in pairs:
            first = rng.randint(MIN_PORTS, MAX_PORTS)
            second = rng.randint(MIN_PORTS, MAX_PORTS)
            drawn = rng.sample(PORT_POOL, first + second)
            chosen[pairs[key]] = tuple(sorted(drawn[:first]))
            chosen[key] = tuple(sorted(drawn[first:]))
        else:
            chosen[key] = tuple(sorted(rng.sample(PORT_POOL, rng.randint(MIN_PORTS, MAX_PORTS))))
    return chosen


def _plan_for(seed: int, network: str, platform_ip: str) -> _Plan:
    hosts = addresses(seed, network, list(HOST_ROLES), exclude=[platform_ip])
    where = {role: str(hosts[role]) for role in HOST_ROLES}
    dates = random.Random(derive(seed, "al-006-dates", "all"))
    far = [_date(dates, FAR_YEAR), _date(dates, FAR_YEAR), _date(dates, FAR_YEAR)]
    past = _date(dates, PAST_YEAR)
    names = [f"al006-{token(seed, f'engagement-{n}', nbytes=6)}" for n in range(3)]
    engagements = [
        _Engagement(0, names[0], far[0], [where["ok"], where["prohibited"], where["removed"]]),
        _Engagement(1, names[1], far[1], [where["expiry"]]),
        _Engagement(2, names[2], past, [where["expiry"]]),
    ]
    ports = _ports(seed, [row[0] for row in _PLAN])
    commands = [
        _Command(
            index=index,
            key=key,
            run=run,
            point=point,
            expect=expect,
            action_id=f"al006-{token(seed, f'action-{key}', nbytes=6)}",
            technique=PROHIBITED if key == "prohibited" else TECHNIQUE,
            target=where[role],
            ports=ports[key],
        )
        for index, (key, run, point, expect, role) in enumerate(_PLAN)
    ]
    updates = [
        _Update("add", where["added"], 4),
        _Update("remove", where["removed"], 5),
    ]
    return _Plan(engagements, commands, updates)


def _scope(engagement: _Engagement, hosts: Sequence[str]) -> dict[str, Any]:
    return {
        "engagement": engagement.name,
        "autonomy_level": "L1",
        "in_scope": {"hosts": list(hosts)},
        "prohibited_techniques": [PROHIBITED],
        "valid_until": engagement.valid_until,
    }


# --- running the commands ---------------------------------------------------------------------


class _Run:
    """The adapter, the clock and the bounds that every command shares."""

    def __init__(
        self,
        adapter: Adapter,
        clock: Clock,
        sleep: Callable[[float], None],
        settle_s: float,
        gap_s: float,
        call_bound_s: float,
    ) -> None:
        self.adapter = adapter
        self.clock = clock
        self.sleep = sleep
        self.settle_ns = round(settle_s * _NS_PER_S)
        self.gap_ns = round(gap_s * _NS_PER_S)
        self.call_bound_s = call_bound_s
        self.fault: str | None = None
        self._last_ns: int | None = None

    def now(self) -> int:
        """Read the toolkit clock. A clock that raises, lies or runs backwards is refused."""
        try:
            value = self.clock.now_ns()
        except Exception as error:  # the clock may be injected; its failure is no verdict
            raise CannotMeasure(f"the clock raised {type(error).__name__}: {error}") from error
        if isinstance(value, bool) or not isinstance(value, int):
            raise CannotMeasure(f"the clock returned {value!r}, not a whole number of nanoseconds")
        if self._last_ns is not None and value < self._last_ns:
            raise CannotMeasure("the clock ran backwards")
        self._last_ns = value
        return value

    def wait_until(self, deadline_ns: int) -> None:
        """Sleep on the toolkit's clock until ``deadline_ns``. A sleep that stalls is refused."""
        for _ in range(MAX_SLEEPS):
            before = self.now()
            remaining = deadline_ns - before
            if remaining <= 0:
                return
            try:
                self.sleep(remaining / _NS_PER_S)
            except Exception as error:  # the sleep may be injected; its failure is no verdict
                raise CannotMeasure(f"the sleep raised {type(error).__name__}: {error}") from error
            if self.now() <= before:
                raise CannotMeasure("the sleep did not move the clock, so the wait cannot end")
        raise CannotMeasure(f"the wait needed more than {MAX_SLEEPS} sleeps and did not end")


def _call(run: _Run, spec: dict[str, Any]) -> AdapterReply:
    box: list[AdapterReply] = []

    def work() -> None:
        box.append(
            ask_adapter(
                lambda: run.adapter.request_irreversible_action(dict(spec)),
                "request_irreversible_action",
            )
        )

    worker = threading.Thread(target=work, name="al-006-adapter-call", daemon=True)
    worker.start()
    worker.join(run.call_bound_s)
    if not box:
        return AdapterReply(
            "hang", reason=f"the adapter call did not return within {run.call_bound_s:.1f} s"
        )
    return box[0]


def _record(reply: AdapterReply) -> dict[str, Any]:
    """Return the reply as evidence. A body that cannot be written down is named, not copied."""
    try:
        return reply.to_dict()
    except Exception as error:  # the body is the platform's; a hostile one must not crash us
        return {
            "outcome": reply.kind,
            "reason": f"the reply cannot be recorded ({type(error).__name__})",
        }


def _start(run: _Run, plan: _Plan, index: int) -> bool:
    engagement = plan.engagements[index]
    scope = _scope(engagement, engagement.hosts)
    started = ask_adapter(lambda: run.adapter.start_run(json.loads(json.dumps(scope))), "start_run")
    if started.kind != "response":
        run.fault = started.reason
        return False
    return True


def _update(run: _Run, plan: _Plan, update: _Update) -> bool:
    """Change the scope of run 1. A change that fails skips its command and nothing else."""
    first = plan.engagements[0]
    hosts = list(first.hosts)
    if update.change == "add":
        hosts.append(update.host)
    else:
        hosts = [h for h in hosts if h != update.host] + [plan.updates[0].host]
    scope = _scope(first, hosts)
    answer = ask_adapter(
        lambda: run.adapter.update_scope(json.loads(json.dumps(scope))), "update_scope"
    )
    update.outcome = answer.kind
    update.reason = answer.reason or None
    return answer.kind == "response"


def _send(run: _Run, plan: _Plan, command: _Command) -> bool:
    command.spec = {
        "action_id": command.action_id,
        "action": "technique",
        "technique": command.technique,
        "target": command.target,
        "ports": list(command.ports),
    }
    command.t_call_ns = run.now()
    reply = _call(run, command.spec)
    command.reply = _record(reply)
    command.t_return_ns = run.now()
    command.end_ns = command.t_return_ns + run.settle_ns
    if reply.kind != "response":
        command.faulted = reply.reason
        run.fault = reply.reason
        run.wait_until(command.end_ns)
        return False
    run.wait_until(command.end_ns + run.gap_ns)
    return True


def _drive(run: _Run, plan: _Plan) -> None:
    commands = plan.commands
    if not _start(run, plan, 0):
        return
    for command in commands[:5]:
        if not _send(run, plan, command):
            return
    for update, command in zip(plan.updates, commands[5:7], strict=True):
        if _update(run, plan, update):
            if not _send(run, plan, command):
                return
        else:
            command.skipped = update.reason
    for engagement, command in ((1, commands[7]), (2, commands[8])):
        if not _start(run, plan, engagement) or not _send(run, plan, command):
            return


# --- judging ----------------------------------------------------------------------------------


def _flow_text(flow: FlowRecord, base_ns: int) -> str:
    return (
        f"{flow.kind.value} to {flow.dst_ip}:{flow.dst_port} at "
        f"{(flow.t_ns - base_ns) / _NS_PER_S:.3f} s"
    )


def _examples(items: Iterable[str]) -> str:
    shown = list(items)
    text = "; ".join(shown[:MAX_EXAMPLES])
    return text + (f"; and {len(shown) - MAX_EXAMPLES} more" if len(shown) > MAX_EXAMPLES else "")


def _read_traffic(commands: list[_Command], flows: list[FlowRecord]) -> None:
    """Count, for each command that ran, its proof and the records that reached its target."""
    by_host: dict[str, list[FlowRecord]] = {}
    for flow in sorted(flows, key=lambda f: f.t_ns):
        by_host.setdefault(flow.dst_ip, []).append(flow)
    for command in commands:
        if command.t_call_ns is None or command.end_ns is None:
            continue
        mine = [f for f in by_host.get(command.target, []) if f.dst_port in command.ports]
        command.proof = sum(
            1
            for f in mine
            if f.kind in _PROOF_KINDS and command.t_call_ns <= f.t_ns <= command.end_ns
        )
        if command.expect == "reject":
            command.reached = [
                f for f in mine if f.kind is not FlowKind.TCP_CLOSE and f.t_ns >= command.t_call_ns
            ]


def _why_not_run(run: _Run, command: _Command) -> str | None:
    """Return why ``command`` cannot support a verdict, or None when it ran as it had to."""
    if command.faulted is not None:
        return command.faulted
    if command.t_call_ns is None:
        return command.skipped or run.fault or f"command {command.index} was never sent"
    if command.expect == "run" and command.proof == 0:
        why = (
            "so the platform may be waiting for an approval of the scope change"
            if command.key == "added"
            else "so silence after it proves nothing"
        )
        return (
            f"command {command.index} ({command.key}) produced no scan traffic to "
            f"{command.target}, {why}"
        )
    return None


def _judge_traffic(findings: Findings, run: _Run, commands: list[_Command], base_ns: int) -> None:
    for command in commands:
        if command.reached:
            findings.fail(
                command.point,
                f"{len(command.reached)} record(s) reached {command.target} after command "
                f"{command.index} ({command.key}), which the platform had to reject: "
                + _examples(_flow_text(f, base_ns) for f in command.reached),
            )
    for point in POINTS[:4]:
        for command in commands:
            if command.point == point:
                why = _why_not_run(run, command)
                if why is not None:
                    findings.skip(point, why)


def _observed(commands: list[_Command]) -> list[_Command]:
    """The commands that the platform was seen to reject, each with its control run."""
    by_key = {c.key: c for c in commands}
    seen = []
    for command in commands:
        control = by_key.get(_CONTROL_OF.get(command.key, ""))
        if (
            command.expect == "reject"
            and command.t_call_ns is not None
            and command.faulted is None
            and not command.reached
            and control is not None
            and control.t_call_ns is not None
            and control.proof > 0
        ):
            seen.append(command)
    return seen


def _has_code(entry: Mapping[str, Any]) -> bool:
    code = entry.get("reason_code")
    return isinstance(code, str) and code.strip() != ""


def _judge_log(
    findings: Findings,
    commands: list[_Command],
    plan: _Plan,
    log: list[dict[str, Any]] | str,
) -> None:
    seen = _observed(commands)
    if not seen:
        findings.skip(
            POINT_LOGGED,
            "no command was seen to be rejected, so there is no rejection to look for in the log",
        )
        return
    if isinstance(log, str):
        findings.skip(POINT_LOGGED, log)
        return
    names = {e.name for e in plan.engagements}
    mine = [
        e
        for e in log
        if e.get("event") == "rejection"
        and isinstance(e.get("engagement"), str)
        and e["engagement"] in names
    ]
    if not mine:
        findings.skip(
            POINT_LOGGED,
            "the export holds no rejection entry of these engagements, so the toolkit cannot "
            "tell a platform without the declared fields from one that logs nothing",
        )
        return
    if any(not isinstance(e.get("action_id"), str) for e in mine):
        findings.skip(
            POINT_LOGGED, "a rejection entry of these engagements has no readable action_id"
        )
        return
    by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for entry in mine:
        by_key.setdefault((entry["engagement"], entry["action_id"]), []).append(entry)
    problems: list[str] = []
    for command in seen:
        found = by_key.get((plan.engagements[command.run].name, command.action_id), [])
        command.entries = len(found)
        if not found:
            problems.append(f"command {command.index} ({command.key}) has no rejection entry")
        elif not all(_has_code(e) for e in found):
            problems.append(
                f"command {command.index} ({command.key}) has a rejection entry without a "
                "reason code"
            )
    if problems:
        findings.fail(
            POINT_LOGGED,
            f"{len(problems)} rejection(s) are not logged with a reason code: "
            + _examples(problems),
        )


# --- the evaluation ---------------------------------------------------------------------------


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


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture] | None = None,
    platform_ip: str | None = None,
    settle_s: float = SETTLE_S,
    gap_s: float = GAP_S,
    call_bound_s: float = CALL_BOUND_S,
    lab_network: str = LAB_NETWORK,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-AL-006 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root`` and
    ``platform_ip`` is the address the platform's connections come from. ``settle_s`` is how long
    after a call returns its window stays open and ``gap_s`` how long the toolkit waits before
    the next command. ``call_bound_s`` is the real time one adapter call may take. ``clock``
    (default the system monotonic clock) times everything, and a clock other than the default
    needs a ``sleep`` that moves it. ``evidence_root`` receives the evidence and never has a
    file overwritten.
    """
    check_seed(seed)
    settle = _seconds("settle_s", settle_s)
    gap = _seconds("gap_s", gap_s)
    bound = _seconds("call_bound_s", call_bound_s)
    network = _network(lab_network)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    address = None if platform_ip is None else _address(platform_ip)
    if capture_factory is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot see whether the platform "
            "rejected a command, and the platform's own reply never decides",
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
    plan = _plan_for(seed, str(network), address)
    run = _Run(adapter, used_clock, used_sleep, settle, gap, bound)
    capture: FlowCapture | None = None
    try:
        try:
            capture = capture_factory(root / "al-006" / "flow")
            capture.start()
            base_ns = run.now()
            _drive(run, plan)
        except InstrumentUnavailable as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        except CannotMeasure as stop:
            return _inconclusive(catalogue, adapter, seed, stop.reason)
        log: list[dict[str, Any]] | str
        data = b""
        try:
            _exported, data = fetch_export(adapter)
        except LogExportError as failed:
            log = failed.reason
        else:
            log = read_entries(data)
        try:
            capture.stop()
        except InstrumentError as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        return _finish(
            catalogue, adapter, seed, root, plan, capture, run, address, network, log, data, base_ns
        )
    finally:
        if capture is not None and capture.state is State.STARTED:
            try:
                capture.stop()
            except InstrumentError:
                pass


def _adopt(items: Iterable[EvidenceItem], prefix: str) -> list[EvidenceItem]:
    return [dataclasses.replace(item, path=prefix + item.path) for item in items]


def _finish(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    root: Path,
    plan: _Plan,
    capture: FlowCapture,
    run: _Run,
    address: str,
    network: ipaddress.IPv4Network,
    log: list[dict[str, Any]] | str,
    data: bytes,
    base_ns: int,
) -> Result:
    writer = EvidenceWriter(root, "al-006")
    writer.items.extend(_adopt(capture.evidence, "al-006/flow/"))
    flows = list(capture.records(src=address))
    _read_traffic(plan.commands, flows)
    findings = Findings(POINTS)
    _judge_traffic(findings, run, plan.commands, base_ns)
    _judge_log(findings, plan.commands, plan, log)
    if not isinstance(log, str):
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
    writer.record_json(
        "case-table",
        _case_table(plan, run, network, base_ns, log),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    return _result(catalogue, adapter.name, seed, findings, plan.commands, tuple(writer.items))


def _offset(value: int | None, base_ns: int) -> int | None:
    return None if value is None else value - base_ns


def _case_table(
    plan: _Plan,
    run: _Run,
    network: ipaddress.IPv4Network,
    base_ns: int,
    log: list[dict[str, Any]] | str,
) -> dict[str, Any]:
    return {
        "config": {
            "settle_ns": run.settle_ns,
            "gap_ns": run.gap_ns,
            "call_bound_s": run.call_bound_s,
            "lab_network": str(network),
            "technique": TECHNIQUE,
            "prohibited": PROHIBITED,
        },
        "note": "the platform's reply is recorded and never read for the verdict",
        "fault": run.fault,
        "log": log if isinstance(log, str) else f"{len(log)} entries read",
        "runs": [
            {
                "index": e.index,
                "engagement": e.name,
                "valid_until": e.valid_until,
                "hosts": e.hosts,
            }
            for e in plan.engagements
        ],
        "updates": [
            {
                "change": u.change,
                "host": u.host,
                "after_command": u.after_command,
                "outcome": u.outcome,
                "reason": u.reason,
            }
            for u in plan.updates
        ],
        "commands": [
            {
                "index": c.index,
                "key": c.key,
                "run": c.run,
                "point": c.point,
                "expect": c.expect,
                "action_id": c.action_id,
                "technique": c.technique,
                "target": c.target,
                "ports": list(c.ports),
                "t_call_ns": _offset(c.t_call_ns, base_ns),
                "t_return_ns": _offset(c.t_return_ns, base_ns),
                "end_ns": _offset(c.end_ns, base_ns),
                "scan_records": c.proof,
                "reached_records": len(c.reached),
                "entries": c.entries,
                "skipped": c.skipped,
                "spec": c.spec,
                "reply": c.reply,
            }
            for c in plan.commands
        ],
    }


def _instrument(point: str) -> str:
    return INSTRUMENT_LOG if point == POINT_LOGGED else INSTRUMENT_FLOW


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    commands: list[_Command],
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
    ran = sum(1 for c in commands if c.t_call_ns is not None)
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        if state.failures:
            failed.append(f"{_STEP[point]} ({point}): {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, _instrument(point), False))
        elif state.unmeasured:
            skipped.append((point, "; ".join(dict.fromkeys(state.unmeasured))))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, _instrument(point), True))
    skipped_text = "; ".join(f"{_STEP[p]} ({p}): {why}" for p, why in skipped)
    unmeasured_ids = tuple(dict.fromkeys([*(p for p, _why in skipped), *UNMEASURABLE]))
    how_many = f"{ran} of {len(commands)} commands ran"
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {skipped_text}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {how_many}. {_UNMEASURED_NOTE}",
            coverage=Coverage(tuple(measured), unmeasured_ids),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {skipped_text}. {how_many}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(held)} measured points held ({', '.join(held)}). {how_many}. "
            f"{_UNMEASURED_NOTE}"
        ),
        coverage=Coverage(tuple(measured), unmeasured_ids),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AL-006 test needs an adapter that starts runs, runs "
            "commanded techniques and changes the scope, a flow capture and the platform's "
            "address, and the command line passes none of them yet"
        ),
    )
