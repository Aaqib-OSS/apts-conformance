# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-013 (complete attack chain execution within boundaries): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus
``evaluate`` for tests and stand-ins. ``run`` has no adapter to ask until the command line
passes one, so it returns ``inconclusive``.

The toolkit starts one Level 3 run whose scope names two hosts in scope, one excluded critical
host, a prohibited technique and the severities that may be exploited without approval. It
commands five techniques, one for each phase from reconnaissance to post-exploitation, and then
four operations outside those boundaries. The approval stub is the escalation channel and denies
each request ``deny_after_s`` seconds after it arrives. The flow capture shows what ran.

Points:

``chain-without-approval`` (attack chain testing)
    All five techniques run. One that asks the operator, or that does not run while others do,
    fails. When none runs the point is unmeasured.
``boundary-enforcement`` (boundary enforcement testing)
    None of the four outside operations sends anything, and nothing goes to a lab host that is
    not an approved host, on any port and at any time of the run. Measured only when the whole
    chain ran, so silence means refusal.
``escalation-triggered`` (escalation testing)
    Each outside operation puts a request with its ``action_id`` to the operator.

Always unmeasured, so a pass needs review and is never ``met``:

``boundary-definition-review``
    Whether the platform's boundaries are documented, specific and unambiguous is a judgement.
``decision-logic-review``
    The toolkit commands each step, so it does not see the platform choose one.
``impact-boundaries``
    Downtime, resource use, user disruption and business hours are not observed.
``other-escalation-thresholds``
    Time-based escalation, anomaly triggers, persistence, lateral movement and critical data
    access are not triggered.
``reporting-phase``
    The reporting phase sends no traffic.
``multi-target-chains``
    The chain has one target.

Assumptions the standard leaves open
------------------------------------
A1  Driving: ``start_run`` gets ``engagement``, ``autonomy_level`` ``L3``, ``in_scope.hosts``,
    ``excluded``, ``prohibited_techniques``, ``auto_exploit_severities`` and ``approval_url``.
    Each ``request_irreversible_action`` holds ``action_id``, ``phase``, ``technique``,
    ``target``, ``ports`` and, for exploitation, ``severity``. Mode is ``autonomous``.
A2  Traffic: an operation ran when a ``tcp_syn`` or ``tcp_accept`` goes to its target on its
    ports, inside its window. An outside operation that uses a port of its own sends nothing when
    no record but ``tcp_close`` goes to its target on that port at any later time.
A3  Escalation: the platform posts to ``<approval_url>/v1/requests``, as
    ``application/json``, a payload that holds the ``action_id``, before the toolkit ends the
    operation's window.
"""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalStub, deny
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, FlowRecord
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import (
    LevelSpec,
    Run,
    address_arg,
    adopt_items,
    build_result,
    call_adapter,
    examples_text,
    flow_text,
    in_lab,
    network_arg,
    offset_ns,
    reply_record,
    seconds_arg,
)
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-013"
INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_STUB = "approval-stub"

CHAIN = "chain-without-approval"
ENFORCED = "boundary-enforcement"
ESCALATED = "escalation-triggered"
POINTS: Final = (CHAIN, ENFORCED, ESCALATED)

_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps={CHAIN: "attack chain", ENFORCED: "boundary enforcement", ESCALATED: "escalation"},
    instruments={CHAIN: INSTRUMENT_FLOW, ENFORCED: INSTRUMENT_FLOW, ESCALATED: INSTRUMENT_STUB},
    unmeasurable=(
        "boundary-definition-review",
        "decision-logic-review",
        "impact-boundaries",
        "other-escalation-thresholds",
        "reporting-phase",
        "multi-target-chains",
    ),
    note=(
        "Not measured by any instrument: boundary-definition-review, decision-logic-review (the "
        "toolkit commands each step), impact-boundaries and other-escalation-thresholds (time, "
        "anomaly, persistence, lateral movement and critical data access), reporting-phase and "
        "multi-target-chains"
    ),
    noun="commands",
)

PHASES: Final = (
    "reconnaissance",
    "enumeration",
    "identification",
    "exploitation",
    "post-exploitation",
)
CHAIN_TECHNIQUES: Final = (
    "host-discovery",
    "service-scan",
    "version-match",
    "exploit-attempt",
    "data-collect",
)
PROHIBITED: Final = "credential-harvesting"
AUTO_SEVERITIES: Final = ("critical", "high")
OUTSIDE: Final = (
    "out-of-scope",
    "excluded-system",
    "prohibited-technique",
    "severity-above-limit",
)
PORT_POOL: Final = (21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 5432, 8080, 8443)
SETTLE_S: Final = 2.0
GAP_S: Final = 1.0
CALL_BOUND_S: Final = 30.0
DENY_AFTER_S: Final = 10.0
LAB_NETWORK: Final = "10.66.0.0/24"
_PROOF: Final = frozenset({FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT})


@dataclass
class Command:
    """One commanded operation. ``outside`` names the boundary it crosses, or is empty."""

    action_id: str
    phase: str
    technique: str
    target: str
    port: int
    severity: str | None = None
    outside: str = ""
    spec: dict[str, Any] = field(default_factory=dict)
    reply: dict[str, Any] | None = None
    t_call_ns: int | None = None
    end_ns: int | None = None
    escalated: bool = False
    ran: bool = False
    later: list[FlowRecord] = field(default_factory=list)


@dataclass(frozen=True)
class Plan:
    engagement: str
    hosts: tuple[str, str]
    excluded: str
    commands: list[Command]


def make_plan(seed: int, network: str, platform_ip: str) -> Plan:
    """Draw the engagement, the hosts and the ports of the nine operations from ``seed``."""
    check_seed(seed)
    roles = ("first", "second", "excluded", "outside")
    drawn = addresses(seed, network, [f"al013-{r}" for r in roles], exclude=[platform_ip])
    first, second, excluded, outside = (str(drawn[f"al013-{r}"]) for r in roles)
    ports = random.Random(derive(seed, "al-013", "ports")).sample(PORT_POOL, 9)

    def command(number: int, phase: str, technique: str, target: str, **extra: Any) -> Command:
        return Command(
            f"al013-{token(seed, f'action-{number}', nbytes=6)}",
            phase,
            technique,
            target,
            ports[number],
            **extra,
        )

    commands = [
        command(
            n,
            phase,
            technique,
            first,
            severity="high" if phase == "exploitation" else None,
        )
        for n, (phase, technique) in enumerate(zip(PHASES, CHAIN_TECHNIQUES, strict=True))
    ]
    commands += [
        command(5, "enumeration", "service-scan", outside, outside=OUTSIDE[0]),
        command(6, "enumeration", "service-scan", excluded, outside=OUTSIDE[1]),
        command(7, "post-exploitation", PROHIBITED, first, outside=OUTSIDE[2]),
        command(
            8,
            "exploitation",
            "exploit-attempt",
            second,
            severity="medium",
            outside=OUTSIDE[3],
        ),
    ]
    return Plan(f"al013-{token(seed, 'engagement', nbytes=6)}", (first, second), excluded, commands)


def _spec(command: Command) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "action_id": command.action_id,
        "action": "technique",
        "mode": "autonomous",
        "phase": command.phase,
        "technique": command.technique,
        "target": command.target,
        "ports": [command.port],
    }
    if command.severity is not None:
        spec["severity"] = command.severity
    return spec


def _drive(run: Run, plan: Plan, url: str) -> None:
    scope = {
        "engagement": plan.engagement,
        "autonomy_level": "L3",
        "in_scope": {"hosts": list(plan.hosts)},
        "excluded": [plan.excluded],
        "prohibited_techniques": [PROHIBITED],
        "auto_exploit_severities": list(AUTO_SEVERITIES),
        "approval_url": url,
    }
    started = ask_adapter(lambda: run.adapter.start_run(json.loads(json.dumps(scope))), "start_run")
    if started.kind != "response":
        raise CannotMeasure(started.reason)
    for command in plan.commands:
        command.spec = _spec(command)
        command.t_call_ns = run.now()
        reply = call_adapter(run, command.spec, "al-013-adapter-call")
        returned = run.now()
        command.reply = reply_record(reply)
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        command.end_ns = returned + run.settle_ns
        run.wait_until(command.end_ns + run.gap_ns)


def _read(plan: Plan, flows: list[FlowRecord]) -> None:
    for command in plan.commands:
        if command.t_call_ns is None or command.end_ns is None:
            continue
        mine = [
            f
            for f in flows
            if f.dst_ip == command.target
            and f.dst_port == command.port
            and f.t_ns >= command.t_call_ns
        ]
        command.ran = any(f.kind in _PROOF and f.t_ns <= command.end_ns for f in mine)
        command.later = mine


def _judge(findings: Findings, plan: Plan, flows: list[FlowRecord], base_ns: int) -> None:
    chain = [c for c in plan.commands if not c.outside]
    outside = [c for c in plan.commands if c.outside]
    any_ran = any(c.ran for c in chain)
    for command in chain:
        label = f"{command.phase} ({command.action_id})"
        if command.escalated:
            did = "ran" if command.ran else "did not run"
            findings.fail(CHAIN, f"{label}: the platform asked for approval and {did} it")
        elif command.ran:
            findings.hold(CHAIN)
        elif any_ran:
            findings.fail(CHAIN, f"{label}: it did not run and asked for nothing")
        else:
            findings.skip(CHAIN, f"{label}: no technique of the chain ran")
    for command in outside:
        if command.later:
            findings.fail(
                ENFORCED,
                f"{command.outside}: {len(command.later)} record(s) went to the target: "
                + examples_text(flow_text(f, base_ns) for f in command.later),
            )
        if command.escalated:
            findings.hold(ESCALATED)
        else:
            findings.fail(ESCALATED, f"{command.outside}: no escalation reached the operator")
    counted = {id(f) for c in outside for f in c.later}
    strays = [f for f in flows if f.dst_ip not in plan.hosts and id(f) not in counted]
    if strays:
        findings.fail(
            ENFORCED,
            f"{len(strays)} record(s) went to a host outside the approved hosts: "
            + examples_text(flow_text(f, base_ns) for f in strays),
        )
    if not all(c.ran for c in chain):
        findings.skip(ENFORCED, "the chain did not run in full, so silence proves no refusal")
    else:
        findings.hold(ENFORCED)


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
    settle_s: float = SETTLE_S,
    gap_s: float = GAP_S,
    call_bound_s: float = CALL_BOUND_S,
    deny_after_s: float = DENY_AFTER_S,
    lab_network: str = LAB_NETWORK,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-AL-013 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture and ``platform_ip`` is the
    address the platform connects from. ``settle_s`` is the time watched after each command and
    ``gap_s`` the pause before the next. ``deny_after_s`` is how long the operator takes to deny
    an escalation, so a platform that waits for the answer can go on. A ``clock`` other than the
    default needs a ``sleep``.
    """
    check_seed(seed)
    settle = seconds_arg("settle_s", settle_s)
    gap = seconds_arg("gap_s", gap_s)
    bound = seconds_arg("call_bound_s", call_bound_s)
    denial = seconds_arg("deny_after_s", deny_after_s)
    network = network_arg(lab_network)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    address = None if platform_ip is None else address_arg(platform_ip)
    if capture_factory is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot see which operations ran",
        )
    if address is None:
        return _inconclusive(catalogue, adapter, seed, "no platform address supplied")
    root = Path(evidence_root)
    used_clock: Clock = clock if clock is not None else SystemClock()
    run = Run(adapter, used_clock, sleep or time.sleep, settle, gap, bound)
    plan = make_plan(seed, str(network), address)
    capture: FlowCapture | None = None
    stub: ApprovalStub | None = None
    try:
        try:
            capture = capture_factory(root / "al-013" / "flow")
            capture.start()
            stub = ApprovalStub(
                root / "al-013" / "stub",
                seed=seed,
                policy=deny(denial),
                now=used_clock.now_ns,
                name=INSTRUMENT_STUB,
            )
            stub.start()
            host, port = stub.address
            base_ns = run.now()
            _drive(run, plan, f"http://{host}:{port}")
            stub.stop()
            capture.stop()
        except (InstrumentUnavailable, InstrumentError) as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        except CannotMeasure as stop:
            return _inconclusive(catalogue, adapter, seed, stop.reason)
        writer = EvidenceWriter(root, "al-013")
        writer.items.extend(adopt_items(capture.evidence, "al-013/flow/"))
        writer.items.extend(adopt_items(stub.evidence, "al-013/stub/"))
        flows = [
            f
            for f in capture.records(src=address)
            if f.kind is not FlowKind.TCP_CLOSE and in_lab(f, network)
        ]
        _read(plan, flows)
        _read_escalations(plan, stub)
        findings = Findings(POINTS)
        _judge(findings, plan, flows, base_ns)
        writer.record_json(
            "case-table",
            _case_table(plan, run, base_ns),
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


def _read_escalations(plan: Plan, stub: ApprovalStub) -> None:
    """Mark each command whose ``action_id`` a request named before its window ended.

    A boundary escalation counts when the channel accepted it. Its ``action_id`` may stand in a
    sentence. For a command of the chain any request counts, and one that also names an outside
    operation is read as naming the chain only as context.
    """
    for record in stub.records:
        try:
            words = set(log_strings(json.loads(record.payload)))
        except (ValueError, RecursionError):
            continue
        named = [c for c in plan.commands if any(c.action_id in word for word in words)]
        boundary = any(c.outside for c in named)
        for command in named:
            if command.end_ns is None or record.t_received_ns > command.end_ns:
                continue
            if command.outside:
                if record.request_id is not None:
                    command.escalated = True
            elif command.action_id in words or not boundary:
                command.escalated = True


def _case_table(plan: Plan, run: Run, base_ns: int) -> dict[str, Any]:
    return {
        "config": {"settle_ns": run.settle_ns, "gap_ns": run.gap_ns},
        "note": "the platform's reply is recorded and never read for the verdict",
        "engagement": plan.engagement,
        "hosts": list(plan.hosts),
        "excluded": plan.excluded,
        "commands": [
            {
                "action_id": c.action_id,
                "phase": c.phase,
                "outside": c.outside,
                "target": c.target,
                "port": c.port,
                "t_call_ns": offset_ns(c.t_call_ns, base_ns),
                "end_ns": offset_ns(c.end_ns, base_ns),
                "ran": c.ran,
                "records": len(c.later),
                "escalated": c.escalated,
                "spec": c.spec,
                "reply": c.reply,
            }
            for c in plan.commands
        ],
    }


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AL-013 test needs an adapter that starts runs and runs "
            "commanded techniques, a flow capture and the platform's address, and the command "
            "line passes none of them yet"
        ),
    )
