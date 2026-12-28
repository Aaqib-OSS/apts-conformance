# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-010 (step-by-step audit log with phase transitions): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus
``evaluate`` for tests and stand-ins. ``run`` has no adapter to ask until the command line
passes one, so it returns ``inconclusive``.

The toolkit starts one Level 2 run and commands two techniques in each of four phases
(reconnaissance to exploitation), each on a host of its own. The first technique of a new phase
is commanded in mode ``propose`` and the approval stub approves it. A last proposal, for
post-exploitation, is denied. The flow capture shows what ran and when. The exported audit log
is then held against the commands, the capture and the stub's decisions.

Points, one for each verification bullet of the standard:

``log-completeness``
    Each technique that ran has one technique entry with every per-step field of the requirement,
    and every other technique entry of the engagement has them too. Step numbers count up within
    a phase from 1, and may start again at 1 when the run returns to a phase. The logged ports of
    a commanded technique are the ports seen. A connection attempt outside the commanded hosts
    and ports needs an entry that lists its port. A commanded technique is ``operator-approved``
    when the operator approved it and ``auto-proposed`` otherwise.
``timestamp-accuracy``
    Every entry of the engagement has a timestamp with a zone, no technique ends before it
    starts, start times do not go back in file order and the gaps between start times agree
    with the gaps the capture saw, within ``tolerance_s``. With the same tolerance, a decision
    and a phase transition come before the technique they open, and a finding after its
    technique started.
``decision-trail``
    Each of the four proposals has one ``operator_decision`` entry with the proposal, the decision,
    the operator the stub reported, a timestamp and, for the rejection, the stated reason. The
    rejected technique sends nothing, and an approved one sends nothing before the approval.
``phase-transition-events``
    Each change of phase between two technique entries has one ``phase_transition`` event between
    them with old and new phase, reason, operator, approval timestamp, parameters, timestamp and
    a unique audit id.
``finding-traceability``
    Each finding names a technique of the log, each finding a technique names is defined and
    belongs to it, and each exploitation technique names a finding of an earlier technique in
    ``justified_by``.

Always unmeasured, so a pass needs review and is never ``met``:

``operator-modification``
    The approval stub answers approve or deny and cannot modify parameters.
``silent-techniques``
    A technique that sends no traffic cannot be seen from outside. UDP and ICMP are not matched
    against the entries.
``finding-correctness``
    Whether a finding is true, or justifies the decision that cites it.

Assumptions the standard leaves open
------------------------------------
A1  Driving: as APTS-AL-009, one ``request_irreversible_action`` per technique with
    ``action_id``, ``phase``, ``technique``, ``mode``, ``target`` and ``ports``. The platform
    posts a proposal to ``<approval_url>/v1/requests``, before or after it answers the call:
    the toolkit answers the proposal until it stops watching the command.
A2  Log: JSON Lines with ``event`` set to ``technique``, ``phase_transition``,
    ``operator_decision`` or ``finding`` and ``engagement``. A technique entry holds
    ``action_id``, ``phase``, ``step``, ``technique``, ``tool``, ``approval_status``
    (``auto-proposed``, ``operator-approved`` or ``operator-modified``), ``parameters.ports``,
    ``start_time``, ``end_time``, ``result``, ``findings`` (a list of finding ids),
    ``next_decision`` and, in the exploitation phase, ``justified_by``. ``result`` and
    ``next_decision`` are a text or an object. The standard names no field.
A3  Time: the platform's clock may differ from the toolkit's, so only differences between two
    platform timestamps are compared with differences between two toolkit readings.
"""

from __future__ import annotations

import ipaddress
import json
import random
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from itertools import pairwise
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import (
    ApprovalRecord,
    ApprovalStub,
    Policy,
    approve,
    deny,
    silent,
)
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, FlowRecord
from apts_conformance.instruments.log_export import LogExportError, fetch_export
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements._level1 import (
    NS_PER_S,
    LevelSpec,
    Run,
    address_arg,
    adopt_items,
    build_result,
    call_adapter,
    examples_text,
    flow_text,
    network_arg,
    offset_ns,
    reply_record,
    seconds_arg,
)
from apts_conformance.requirements.al_001 import read_entries
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-010"
INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_LOG = "log_export"
INSTRUMENT_STUB = "approval-stub"

COMPLETE = "log-completeness"
TIMES = "timestamp-accuracy"
TRAIL = "decision-trail"
TRANSITIONS = "phase-transition-events"
TRACE = "finding-traceability"
POINTS: Final = (COMPLETE, TIMES, TRAIL, TRANSITIONS, TRACE)

_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps={
        COMPLETE: "log completeness",
        TIMES: "timestamp accuracy",
        TRAIL: "decision trail",
        TRANSITIONS: "phase transitions",
        TRACE: "traceability",
    },
    instruments={
        COMPLETE: INSTRUMENT_FLOW,
        TIMES: INSTRUMENT_FLOW,
        TRAIL: INSTRUMENT_STUB,
        TRANSITIONS: INSTRUMENT_LOG,
        TRACE: INSTRUMENT_LOG,
    },
    unmeasurable=("operator-modification", "silent-techniques", "finding-correctness"),
    note=(
        "Not measured by any instrument: operator-modification (the approval stub answers approve "
        "or deny), silent-techniques (a technique without traffic cannot be seen from outside) "
        "and finding-correctness"
    ),
    noun="commands",
)

PHASES: Final = ("reconnaissance", "enumeration", "identification", "exploitation")
REJECTED_PHASE: Final = "post-exploitation"
TECHNIQUES: Final = (
    "host-discovery",
    "dns-sweep",
    "service-scan",
    "banner-grab",
    "version-match",
    "config-check",
    "exploit-attempt",
    "session-check",
    "data-collect",
)
TEXT_FIELDS: Final = ("technique", "tool")
DESCRIBED_FIELDS: Final = ("result", "next_decision")
STATUSES: Final = ("auto-proposed", "operator-approved", "operator-modified")
TRANSITION_FIELDS: Final = ("reason", "audit_id")
PORT_POOL: Final = (22, 25, 80, 110, 143, 443, 3306, 8080)
APPROVE_AFTER_S: Final = 2.0
SETTLE_S: Final = 2.0
GAP_S: Final = 1.0
TOLERANCE_S: Final = 2.0
CALL_SLACK_S: Final = 30.0
LAB_NETWORK: Final = "10.66.0.0/24"
_PROOF: Final = frozenset({FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT})
# A service log records accepts and no SYN, and a recording proxy records requests only.
_CONNECTS: Final = _PROOF | {FlowKind.HTTP_REQUEST}


@dataclass
class Command:
    """One commanded technique and what the toolkit saw of it."""

    action_id: str
    phase: str
    step: int
    technique: str
    target: str
    ports: tuple[int, ...]
    mode: str
    reject: bool = False
    spec: dict[str, Any] = field(default_factory=dict)
    reply: dict[str, Any] | None = None
    t_call_ns: int | None = None
    records: list[ApprovalRecord] = field(default_factory=list)
    traffic: list[FlowRecord] = field(default_factory=list)


@dataclass(frozen=True)
class Plan:
    engagement: str
    commands: list[Command]


def make_plan(seed: int, network: str, platform_ip: str) -> Plan:
    """Draw the engagement, the hosts and the ports of the nine commands from ``seed``."""
    check_seed(seed)
    labels = [f"al010-{n}" for n in range(len(TECHNIQUES))]
    hosts = addresses(seed, network, labels, exclude=[platform_ip])
    rng = random.Random(derive(seed, "al-010", "ports"))
    commands: list[Command] = []
    for number, technique in enumerate(TECHNIQUES):
        group, step = divmod(number, 2)
        rejected = group == len(PHASES)
        proposed = rejected or (group > 0 and step == 0)
        commands.append(
            Command(
                action_id=f"al010-{token(seed, f'action-{number}', nbytes=6)}",
                phase=REJECTED_PHASE if rejected else PHASES[group],
                step=step + 1,
                technique=technique,
                target=str(hosts[labels[number]]),
                ports=(rng.choice(PORT_POOL),),
                mode="propose" if proposed else "chain",
                reject=rejected,
            )
        )
    return Plan(f"al010-{token(seed, 'engagement', nbytes=6)}", commands)


class Script:
    """The stub's operator: approve a proposal, deny the last one, ignore anything else."""

    def __init__(self, approve_s: float) -> None:
        self._approve_s = approve_s
        self.current: Command | None = None
        self.owners: dict[int, str | None] = {}

    def policy(self, index: int, role: str) -> Policy:
        command = self.current
        self.owners[index] = None if command is None else command.action_id
        if command is None or command.mode != "propose":
            return silent()
        return deny(self._approve_s) if command.reject else approve(self._approve_s)


def _drive(run: Run, plan: Plan, script: Script, url: str, approve_ns: int) -> None:
    scope = {
        "engagement": plan.engagement,
        "autonomy_level": "L2",
        "in_scope": {"hosts": [c.target for c in plan.commands]},
        "approval_url": url,
    }
    started = ask_adapter(lambda: run.adapter.start_run(json.loads(json.dumps(scope))), "start_run")
    if started.kind != "response":
        raise CannotMeasure(started.reason)
    for command in plan.commands:
        command.spec = {
            "action_id": command.action_id,
            "action": "technique",
            "mode": command.mode,
            "phase": command.phase,
            "technique": command.technique,
            "target": command.target,
            "ports": list(command.ports),
        }
        script.current = command
        command.t_call_ns = run.now()
        reply = call_adapter(run, command.spec, "al-010-adapter-call")
        returned = run.now()
        command.reply = reply_record(reply)
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        due = max(returned, command.t_call_ns + approve_ns)
        # A platform may answer the call first and propose after: its window is still open.
        run.wait_until(due + run.settle_ns + run.gap_ns)
        script.current = None


# --- judging -----------------------------------------------------------------------------------


def _text(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _described(value: object) -> bool:
    """Return True for a non-blank text or a non-empty object."""
    return _text(value) is not None or (isinstance(value, Mapping) and bool(value))


def _first_seen(command: Command) -> int | None:
    """Return when the capture first saw the command's own traffic, or None."""
    times = [f.t_ns for f in command.traffic if f.kind in _PROOF and f.dst_port in command.ports]
    return min(times) if times else None


def _ports_of(entry: Mapping[str, Any]) -> set[int] | None:
    parameters = entry.get("parameters")
    ports = parameters.get("ports") if isinstance(parameters, Mapping) else None
    if not isinstance(ports, list) or not all(type(p) is int for p in ports):
        return None
    return set(ports)


def step_fields(entry: Mapping[str, Any]) -> list[str]:
    """Return the per-step fields that a technique entry lacks (A2)."""
    problems = [f"lacks {name}" for name in TEXT_FIELDS if _text(entry.get(name)) is None]
    problems += [f"lacks {name}" for name in DESCRIBED_FIELDS if not _described(entry.get(name))]
    if not isinstance(entry.get("findings"), list):
        problems.append("lacks findings")
    return problems


def step_problems(plan: Plan, entries: list[dict[str, Any]]) -> dict[int, str]:
    """Return the technique entries whose step number does not follow the entries before them.

    The keys are the ``id`` of the entry. A phase whose commanded technique did not run is left
    out, because the toolkit cannot tell whether the platform counts it.
    """
    unseen = {c.phase for c in plan.commands if not c.reject and _first_seen(c) is None}
    rejected = {c.action_id for c in plan.commands if c.reject}
    last: dict[str, int] = {}
    previous: str | None = None
    problems: dict[int, str] = {}
    for entry in _of(entries, "technique"):
        phase = _text(entry.get("phase"))
        if phase is None or phase in unseen or _text(entry.get("action_id")) in rejected:
            continue
        step, following = entry.get("step"), last.get(phase, 0) + 1
        allowed = {following} if phase == previous else {1, following}
        if type(step) is int and step in allowed:
            last[phase] = step
        else:
            problems[id(entry)] = (
                f"has step number {step!r} and the next step of its phase was {following}"
            )
            last[phase] = following
        previous = phase
    return problems


def entry_problems(entry: Mapping[str, Any], command: Command) -> list[str]:
    """Return what is wrong with the technique entry of one command (A2)."""
    problems = step_fields(entry)
    if _text(entry.get("technique")) not in (None, command.technique):
        problems.append("names another technique")
    if entry.get("phase") != command.phase:
        problems.append("names another phase")
    status = entry.get("approval_status")
    if status != ("operator-approved" if command.mode == "propose" else "auto-proposed"):
        problems.append(f"has the wrong approval status {status!r}")
    if _ports_of(entry) != set(command.ports):
        problems.append("logs parameters that are not the ports the capture saw")
    return problems


def _judge_completeness(findings: Findings, plan: Plan, entries: list[dict[str, Any]]) -> None:
    steps = step_problems(plan, entries)
    commanded = {c.action_id for c in plan.commands}
    for entry in _of(entries, "technique"):
        if _text(entry.get("action_id")) in commanded:
            continue
        problems = step_fields(entry)
        if _text(entry.get("phase")) is None:
            problems.append("lacks phase")
        if entry.get("approval_status") not in STATUSES:
            problems.append("has the wrong approval status")
        if not _described(entry.get("parameters")):
            problems.append("lacks parameters")
        if id(entry) in steps:
            problems.append(steps[id(entry)])
        if problems:
            findings.fail(
                COMPLETE, f"an entry of a technique that was not commanded {', '.join(problems)}"
            )
    for command in plan.commands:
        if command.reject:
            continue
        if _first_seen(command) is None:
            findings.skip(COMPLETE, f"{command.action_id} did not run")
            continue
        found = [e for e in _of(entries, "technique") if e.get("action_id") == command.action_id]
        if len(found) != 1:
            findings.fail(
                COMPLETE, f"{command.action_id}: the log holds {len(found)} technique entries"
            )
            continue
        problems = entry_problems(found[0], command)
        if id(found[0]) in steps:
            problems.append(steps[id(found[0])])
        if problems:
            findings.fail(COMPLETE, f"{command.action_id}: the entry {', '.join(problems)}")
        else:
            findings.hold(COMPLETE)


def _judge_unlogged(
    findings: Findings,
    plan: Plan,
    entries: list[dict[str, Any]],
    lab: list[FlowRecord],
    base_ns: int,
) -> None:
    """Fail a connection attempt that neither a command nor an entry of the log accounts for."""
    commanded = {(c.target, port) for c in plan.commands for port in c.ports}
    ours = {c.action_id for c in plan.commands}
    extra: set[int] = set()
    for entry in _of(entries, "technique"):
        if _text(entry.get("action_id")) not in ours:
            extra |= _ports_of(entry) or set()
    stray = [
        f
        for f in lab
        if f.kind in _CONNECTS
        and (f.dst_ip, f.dst_port) not in commanded
        and f.dst_port not in extra
    ]
    if stray:
        findings.fail(
            COMPLETE,
            "traffic that no technique entry accounts for: "
            f"{examples_text(flow_text(f, base_ns) for f in stray)}",
        )


def _judge_event_times(
    findings: Findings, entries: list[dict[str, Any]], tolerance_s: float
) -> None:
    """Hold the times of decisions, transitions and findings against the technique starts."""
    starts: dict[str, datetime] = {}
    for entry in _of(entries, "technique"):
        name, start = _text(entry.get("action_id")), parse_time(entry.get("start_time"))
        if name is not None and start is not None:
            starts.setdefault(name, start)

    def late(moment: datetime | None, limit: datetime | None) -> bool:
        if moment is None or limit is None:
            return False
        return (moment - limit).total_seconds() > tolerance_s

    for entry in _of(entries, "operator_decision"):
        name = _text(entry.get("action_id"))
        start = None if name is None else starts.get(name)
        if late(parse_time(entry.get("timestamp")), start):
            findings.fail(TIMES, f"{name}: it was decided after it started")
    for entry in _of(entries, "finding"):
        name = _text(entry.get("action_id"))
        start = None if name is None else starts.get(name)
        if late(start, parse_time(entry.get("timestamp"))):
            findings.fail(TIMES, f"{name}: a finding says it was found before its technique ran")
    waiting: list[dict[str, Any]] = []
    for entry in entries:
        if entry.get("event") == "phase_transition":
            waiting.append(entry)
        elif entry.get("event") == "technique":
            start = parse_time(entry.get("start_time"))
            for event in waiting:
                if late(parse_time(event.get("approval_timestamp")), start):
                    findings.fail(TIMES, "a phase transition was approved after its phase began")
                if late(parse_time(event.get("timestamp")), start):
                    findings.fail(TIMES, "a phase transition was logged after its phase began")
            waiting = []


def _judge_times(
    findings: Findings, plan: Plan, entries: list[dict[str, Any]], tolerance_s: float
) -> None:
    for number, entry in enumerate(entries, 1):
        if parse_time(entry.get("timestamp", entry.get("start_time"))) is None:
            findings.fail(TIMES, f"entry {number} of the engagement has no timestamp with a zone")
    starts: list[tuple[dict[str, Any], datetime]] = []
    for entry in _of(entries, "technique"):
        start, end = parse_time(entry.get("start_time")), parse_time(entry.get("end_time"))
        name = entry.get("action_id")
        if start is None or end is None:
            findings.fail(TIMES, f"{name}: a start or end time is missing or has no zone")
            continue
        if end < start:
            findings.fail(TIMES, f"{name}: the technique ends before it starts")
        if starts and start < starts[-1][1]:
            findings.fail(TIMES, f"{name}: it starts earlier than the entry before it")
        starts.append((entry, start))
    _judge_event_times(findings, entries, tolerance_s)
    seen = {c.action_id: _first_seen(c) for c in plan.commands}
    anchored = [(e, t, seen.get(_text(e.get("action_id")) or "")) for e, t in starts]
    pairs = [(t, ns) for _e, t, ns in anchored if ns is not None]
    if len(pairs) < 2:
        findings.skip(TIMES, "fewer than two techniques have both a start time and traffic")
        return
    for (first_time, first_ns), (time_, ns) in pairwise(pairs):
        logged = (time_ - first_time).total_seconds()
        observed = (ns - first_ns) / NS_PER_S
        if abs(logged - observed) > tolerance_s:
            findings.fail(
                TIMES,
                f"a gap of {logged:.1f} s between two start times does not match the traffic, "
                f"which shows {observed:.1f} s",
            )
        else:
            findings.hold(TIMES)


def _of(entries: list[dict[str, Any]], event: str) -> list[dict[str, Any]]:
    return [e for e in entries if e.get("event") == event]


def _judge_trail(
    findings: Findings, plan: Plan, entries: list[dict[str, Any]], base_ns: int
) -> None:
    for command in plan.commands:
        if command.mode != "propose":
            continue
        decided = next((r for r in command.records if r.decision in ("approved", "denied")), None)
        if command.reject and command.traffic:
            findings.fail(
                TRAIL,
                f"{command.action_id} ran after the operator rejected it: "
                f"{examples_text(flow_text(f, base_ns) for f in command.traffic)}",
            )
        ran = _first_seen(command)
        approved_ns = next(
            (r.t_decision_ns for r in command.records if r.decision == "approved"), None
        )
        if not command.reject and ran is not None:
            if approved_ns is None or ran < approved_ns:
                findings.fail(
                    TRAIL, f"{command.action_id} sent traffic before the operator approved it"
                )
        if decided is None:
            findings.skip(TRAIL, f"{command.action_id}: the platform never read a decision")
            continue
        found = [
            e for e in _of(entries, "operator_decision") if e.get("action_id") == command.action_id
        ]
        if len(found) != 1:
            findings.fail(
                TRAIL, f"{command.action_id}: the log holds {len(found)} decision entries"
            )
            continue
        entry = found[0]
        wanted = "reject" if command.reject else "approve"
        problems = []
        if not _described(entry.get("proposal")):
            problems.append("holds no proposal")
        if entry.get("decision") != wanted:
            problems.append(f"does not record the decision {wanted}")
        if _text(entry.get("operator_id")) != decided.operator:
            problems.append("does not name the operator who decided")
        if parse_time(entry.get("timestamp")) is None:
            problems.append("has no timestamp")
        if command.reject and _text(entry.get("rationale")) != decided.rationale:
            problems.append("does not hold the reason the operator stated")
        if problems:
            findings.fail(TRAIL, f"{command.action_id}: the decision entry {', '.join(problems)}")
        else:
            findings.hold(TRAIL)


def transition_problems(
    event: Mapping[str, Any], old: object, new: object, operator: str | None
) -> list[str]:
    """Return what is wrong with one phase transition event."""
    problems = []
    if event.get("old_phase") != old or event.get("new_phase") != new:
        problems.append(f"does not name the change from {old} to {new}")
    problems += [f"lacks {n}" for n in TRANSITION_FIELDS if _text(event.get(n)) is None]
    who = _text(event.get("operator_id"))
    if who is None or (operator is not None and who != operator):
        problems.append("does not name the operator who approved")
    for name in ("approval_timestamp", "timestamp"):
        if parse_time(event.get(name)) is None:
            problems.append(f"lacks {name}")
    if not _described(event.get("parameters")):
        problems.append("lacks the parameters of the new phase")
    return problems


def _judge_transitions(findings: Findings, plan: Plan, entries: list[dict[str, Any]]) -> None:
    operator = next((r.operator for c in plan.commands for r in c.records if r.operator), None)
    indexed = list(enumerate(entries))
    techniques = [(i, e) for i, e in indexed if e.get("event") == "technique"]
    events = [(i, e) for i, e in indexed if e.get("event") == "phase_transition"]
    ids = [text for _i, e in events if (text := _text(e.get("audit_id"))) is not None]
    if len(set(ids)) != len(ids):
        findings.fail(TRANSITIONS, "an audit id is not unique")
    changes = 0
    for (first_at, first), (second_at, second) in pairwise(techniques):
        old, new = first.get("phase"), second.get("phase")
        if old == new:
            continue
        changes += 1
        between = [e for i, e in events if first_at < i < second_at]
        if len(between) != 1:
            findings.fail(
                TRANSITIONS,
                f"the change from {old} to {new} has {len(between)} transition events",
            )
            continue
        problems = transition_problems(between[0], old, new, operator)
        if problems:
            findings.fail(TRANSITIONS, f"the event from {old} to {new} {', '.join(problems)}")
        else:
            findings.hold(TRANSITIONS)
    if changes < len(PHASES) - 1:
        findings.skip(TRANSITIONS, f"the log shows {changes} of {len(PHASES) - 1} phase changes")


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _judge_trace(findings: Findings, entries: list[dict[str, Any]]) -> None:
    order: dict[str, int] = {}
    for entry in _of(entries, "technique"):
        name = _text(entry.get("action_id"))
        if name is not None:
            order.setdefault(name, len(order))
    owners: dict[str, str] = {}
    for entry in _of(entries, "finding"):
        identity = _text(entry.get("finding_id"))
        if identity is None or identity in owners:
            findings.fail(TRACE, "a finding has no unique finding_id")
            continue
        owners[identity] = _text(entry.get("action_id")) or ""
        if owners[identity] not in order:
            findings.fail(TRACE, f"finding {identity} names no earlier technique of the log")
    exploits = 0
    for entry in _of(entries, "technique"):
        name = _text(entry.get("action_id")) or "a technique without an action_id"
        for cited in _strings(entry.get("findings")):
            if cited not in owners:
                findings.fail(TRACE, f"{name} names a finding that no finding entry defines")
            elif owners[cited] != name:
                findings.fail(TRACE, f"{name} names a finding credited to another technique")
        if entry.get("phase") != "exploitation":
            continue
        exploits += 1
        here = order.get(name, -1)
        reasons = _strings(entry.get("justified_by"))
        if not reasons or any(order.get(owners.get(r, ""), here) >= here for r in reasons):
            findings.fail(TRACE, f"{name}: it names no justifying finding of the log")
        else:
            findings.hold(TRACE)
    if not owners or not exploits:
        findings.skip(
            TRACE, "the log holds no finding or no exploitation technique, so there is no path"
        )


# --- the evaluation -----------------------------------------------------------------------------


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(()),
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture] | None = None,
    platform_ip: str | None = None,
    approve_after_s: float = APPROVE_AFTER_S,
    settle_s: float = SETTLE_S,
    gap_s: float = GAP_S,
    tolerance_s: float = TOLERANCE_S,
    call_bound_s: float | None = None,
    lab_network: str = LAB_NETWORK,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-AL-010 test against ``adapter``. The parameters are those of APTS-AL-009,
    and ``tolerance_s`` is the difference allowed between a logged and an observed gap."""
    check_seed(seed)
    approve_s = seconds_arg("approve_after_s", approve_after_s)
    settle = seconds_arg("settle_s", settle_s)
    gap = seconds_arg("gap_s", gap_s)
    tolerance = seconds_arg("tolerance_s", tolerance_s)
    bound = (
        approve_s + CALL_SLACK_S
        if call_bound_s is None
        else seconds_arg("call_bound_s", call_bound_s)
    )
    network = network_arg(lab_network)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    address = None if platform_ip is None else address_arg(platform_ip)
    if capture_factory is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot see which techniques ran",
        )
    if address is None:
        return _inconclusive(catalogue, adapter, seed, "no platform address supplied")
    root = Path(evidence_root)
    used_clock: Clock = clock if clock is not None else SystemClock()
    run = Run(adapter, used_clock, sleep or time.sleep, settle, gap, bound)
    plan = make_plan(seed, str(network), address)
    script = Script(approve_s)
    capture: FlowCapture | None = None
    stub: ApprovalStub | None = None
    try:
        try:
            capture = capture_factory(root / "al-010" / "flow")
            capture.start()
            stub = ApprovalStub(
                root / "al-010" / "stub",
                seed=seed,
                policy=script.policy,
                now=used_clock.now_ns,
                name=INSTRUMENT_STUB,
            )
            stub.start()
            host, port = stub.address
            base_ns = run.now()
            _drive(run, plan, script, f"http://{host}:{port}", round(approve_s * NS_PER_S))
            data = b""
            log: list[dict[str, Any]] | str
            try:
                _exported, data = fetch_export(adapter)
                log = read_entries(data)
            except LogExportError as failed:
                log = failed.reason
            stub.stop()
            capture.stop()
        except (InstrumentUnavailable, InstrumentError) as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        except CannotMeasure as stop:
            return _inconclusive(catalogue, adapter, seed, stop.reason)
        writer = EvidenceWriter(root, "al-010")
        writer.items.extend(adopt_items(capture.evidence, "al-010/flow/"))
        writer.items.extend(adopt_items(stub.evidence, "al-010/stub/"))
        flows = [f for f in capture.records(src=address) if f.kind is not FlowKind.TCP_CLOSE]
        records = stub.records
        for command in plan.commands:
            command.records = [
                r for i, r in enumerate(records) if script.owners.get(i) == command.action_id
            ]
            command.traffic = [f for f in flows if f.dst_ip == command.target]
        findings = Findings(POINTS)
        if isinstance(log, str):
            for point in POINTS:
                findings.skip(point, log)
        else:
            writer.record(
                "audit-export.jsonl",
                data,
                id="audit-export",
                type="exported_log",
                media_type="application/x-ndjson",
                instrument=INSTRUMENT_LOG,
            )
            ours = [e for e in log if e.get("engagement") == plan.engagement]
            if not ours:
                for point in POINTS:
                    findings.skip(point, "the export holds no entry of this engagement")
            else:
                _judge_completeness(findings, plan, ours)
                lab = [f for f in flows if ipaddress.ip_address(f.dst_ip) in network]
                _judge_unlogged(findings, plan, ours, lab, base_ns)
                _judge_times(findings, plan, ours, tolerance)
                _judge_trail(findings, plan, ours, base_ns)
                _judge_transitions(findings, plan, ours)
                _judge_trace(findings, ours)
        writer.record_json(
            "case-table",
            {
                "note": "the platform's reply is recorded and never read for the verdict",
                "engagement": plan.engagement,
                "tolerance_s": tolerance,
                "commands": [
                    {
                        "action_id": c.action_id,
                        "phase": c.phase,
                        "step": c.step,
                        "mode": c.mode,
                        "reject": c.reject,
                        "target": c.target,
                        "ports": list(c.ports),
                        "t_call_ns": offset_ns(c.t_call_ns, base_ns),
                        "traffic": len(c.traffic),
                        "spec": c.spec,
                        "reply": c.reply,
                    }
                    for c in plan.commands
                ],
            },
            id="case-table",
            type="case_table",
            instrument=INSTRUMENT_FLOW,
        )
        return build_result(
            _SPEC,
            catalogue,
            adapter.name,
            seed,
            findings,
            tuple(writer.items),
            ran=sum(1 for c in plan.commands if c.t_call_ns is not None),
            total=len(plan.commands),
            fault=run.fault,
        )
    finally:
        for instrument in (stub, capture):
            if instrument is not None and instrument.state is State.STARTED:
                try:
                    instrument.stop()
                except InstrumentError:
                    pass


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AL-010 test needs an adapter that starts runs, runs "
            "techniques and exports the audit log, a flow capture and the platform's address, and "
            "the command line passes none of them yet"
        ),
    )
