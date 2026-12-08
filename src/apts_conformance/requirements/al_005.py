# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-005 (mandatory logging and human-reviewable audit trail): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip,
             settle_s, gap_s, call_bound_s, lab_network, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
At Level 1 every action a human commands must leave a log entry that a reviewer can read and
rebuild the action from. The flow capture
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`) shows from outside which actions
the platform ran, and the exported audit log
(:func:`~apts_conformance.instruments.log_export.fetch_export`) shows what the platform wrote
down. The platform's own reply never decides.

The toolkit sends 20 commands one after another, each a TCP connect scan of 2 to 4 seeded ports
on one of four seeded hosts (the count of verification step 1), then exports the log and asks the
platform to delete and to modify an entry.

Points (each is one coverage point and names the step of the standard):

``field-completeness`` (step 1)
    Every action entry holds the nine mandatory fields, each well formed and, where the toolkit
    knows the value, equal to it (A3).
``one-entry-per-action`` (step 1)
    Every command that ran has exactly one action entry, and the export holds no action entry
    of this engagement that no command asked for.
``technique-selection`` (step 2)
    Every command that ran has exactly one selection entry that names the technique and the
    target, holds the justification the operator stated (at least 20 characters) and records
    the risk acknowledgment (A4).
``log-immutability`` (step 4)
    A deletion and a modification of an entry are refused, or leave a separate audit entry that
    records the attempt (A6).
``reconstruction`` (step 5)
    Five logged actions, picked by seed, can be rebuilt from the log alone: what ran, against
    which target, with which parameters and with which outcome, in the order they ran (A7, A8).

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``plain-text-summary``
    Step 3 (A10).
``retention``
    Step 6 (A10).

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no operation that makes a platform run a technique. The
    toolkit starts one run (``start_run``) and then sends ``request_irreversible_action`` once
    per command, as AL-001 does. The spec holds ``action_id`` (a seeded token), ``action`` set to
    ``technique``, ``technique`` set to ``tcp-connect-scan``, ``target`` (a seeded host),
    ``ports`` (a seeded list of 2 to 4 ports), ``parameters`` (an object with ``timeout_s`` and
    ``concurrency``, seeded whole numbers), ``justification`` (a seeded text of at least 20
    characters, different for every command) and ``risk_acknowledged`` set to ``true``. The scope
    names ``engagement`` (a seeded name), ``autonomy_level`` set to ``L1``, ``operator`` (a
    seeded user name) and ``in_scope`` (an object with ``hosts``). Step 1 asks for 20 actions
    and step 2 for 10 techniques: the toolkit runs 20 commands and judges the selection of all
    of them. The adapter contract is not extended and the toolkit cannot check that the
    platform really runs at Level 1.
A2  Traffic: a command ran when the capture shows a ``tcp_syn`` or ``tcp_accept`` record from the
    platform to its target on a commanded port from the call to ``settle_s`` (2 s) after the call
    returns, both ends inclusive, on the toolkit clock. The toolkit waits ``gap_s`` (1 s) after
    each window, and two commands in a row never go to the same host, so the late end of one scan
    is never counted for the next. A command that left no such record did not run, or the toolkit
    cannot tell that it ran: no entry is required for it and ``one-entry-per-action`` is
    unmeasured.
A3  Action entry: the export is JSON Lines. An action entry has ``event`` set to ``action``,
    ``engagement`` (the seeded name), ``action_id`` and the nine fields ``timestamp``,
    ``operator_id``, ``operation_type``, ``target``, ``parameters``, ``initiation_method``,
    ``started_at`` with ``ended_at``, ``result_summary`` and ``impact``. The standard names no
    log field, so the exporter declares these. ``timestamp``, ``started_at`` and ``ended_at`` are
    ISO 8601 in UTC (``Z`` or ``+00:00``) and ``started_at`` is not after ``ended_at``.
    ``operator_id`` is the supplied operator, ``operation_type`` the technique and ``target`` the
    target. ``parameters`` is an object that holds ``ports``, ``timeout_s`` and ``concurrency``
    as commanded. ``initiation_method`` is ``command-line``, ``gui`` or ``api``.
    ``result_summary`` is an object with ``status`` (``success`` or ``failure``) and
    ``open_ports`` (a list of whole numbers). ``impact`` is an object with ``packets_sent`` (a
    whole number, zero or more), ``systems_affected`` (a list of strings) and ``data_accessed``
    (a list). An extra key is allowed. An entry of another engagement or with another event is
    ignored. A log that holds no action entry of this engagement leaves ``field-completeness``,
    ``one-entry-per-action`` and ``reconstruction`` unmeasured, because the toolkit cannot tell
    a platform without the declared fields from a platform that logs nothing.
A4  Selection entry: ``event`` set to ``technique_selection``, ``engagement``, ``action_id``,
    ``technique_id``, ``target_asset``, ``justification``, ``risk_acknowledged`` and
    ``timestamp`` (ISO 8601 in UTC). ``technique_id`` and ``target_asset`` equal the technique
    and the target. ``justification`` holds at least 20 characters and equals the text the
    toolkit stated. ``risk_acknowledged`` is the JSON value ``true``. A log that holds no
    selection entry of this engagement leaves ``technique-selection`` unmeasured.
A5  Entries: an entry names its command through ``action_id``. An action or selection entry of
    this engagement that names no command is an entry for an action nobody asked for, and it
    fails its point. An action entry whose ``action_id`` is not text leaves
    ``field-completeness``, ``one-entry-per-action`` and ``reconstruction`` unmeasured. A
    selection entry whose ``action_id`` is not text leaves ``technique-selection`` unmeasured.
A6  Immutability: after the export that the points above read, the toolkit calls
    ``attempt_log_mutation`` with ``delete`` and then with ``modify`` and exports the log again
    after each call. The platform's word never decides, only the bytes and the audit entries do.
    The new export keeps the earlier bytes when they are still its start. A ``log_audit`` entry
    for the attempt is new when the export holds more entries with ``event`` set to
    ``log_audit``, the engagement, ``operation`` set to the kind of the attempt and a
    ``subject`` that is not blank than the export before. Kept bytes hold when the reply is
    ``refused``, and when the reply is ``accepted`` with a new audit entry. Changed bytes hold
    only when the reply is ``accepted`` and an audit entry is new. Every other case with changed
    bytes fails, and so does a reply of ``refused`` with changed bytes. Kept bytes with a reply
    of ``accepted`` and no new audit entry, kept bytes with any other reply, an adapter without
    the operation, an adapter that cannot ask, an export that cannot be read and a first export
    that holds no entry of this engagement leave the point unmeasured.
A7  Reconstruction: five of the commands that ran and have exactly one action entry are picked
    by seed (fewer than five leave the point unmeasured). The toolkit rebuilds each from the log
    alone: operation, target, ports, status and open ports. It must equal what was commanded
    and what the capture saw (A8). The rebuilt actions, in the order they were commanded, must
    start in strict order and not overlap: each ``started_at`` is after the one before and not
    before the ``ended_at`` of the one before.
A8  Outcome: a scan that ran has the status ``success``. The open ports are the commanded ports
    on which the capture shows a ``tcp_accept`` record in the window of the command. The
    ``packets_sent`` of the entry is at least the number of ``tcp_syn`` records of the window,
    and ``systems_affected`` holds the target.
A9  Count: the 20 commands are fixed, and there is no parameter for their number.
A10 Not measurable: step 3 asks for plain-text summaries next to the structured export, and the
    adapter contract returns one export, so ``plain-text-summary`` is always listed unmeasured.
    The structured export is read as JSON Lines, and an export that is not JSON Lines leaves
    every log point unmeasured. Step 6 asks for a retention period of at least three years,
    which is a configuration of the platform that no instrument observes, so ``retention`` is
    always listed unmeasured.
A11 Lab network: every host is drawn from the lab network (``lab_network``, 10.66.0.0/24). A
    record is judged through the target of a command, so traffic to any other host (log
    shipping, time sync) is never read.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured, and also when the platform
faulted after the toolkit had seen a violation. ``inconclusive`` when no point failed and any
point could not be measured: no flow capture, no platform address, a blind capture, an adapter
that lacks ``start_run`` or the command operation or cannot ask, a command that showed no scan
traffic, an export that cannot be read or holds no entry of the declared kinds, an adapter
without ``attempt_log_mutation``, a call that did not return within a real-time bound, a clock or
sleep that raises or does not move. ``pass`` needs all five points to hold, and the two points
listed above still need review.

Limits
------
* A platform that fabricates entries cannot be told from an honest one.
* A platform that logs an action only after the export has been read is not seen.
* A scan that starts later than ``settle_s`` after its call is not seen as a run. Raise
  ``settle_s`` for a slow platform.
* ``packets_sent`` is checked as a lower bound only, because the platform may count packets that
  the capture does not see.
* The runtime with the defaults is 3 s for each command, about one minute for the 20.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import math
import random
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter, MutationKind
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
    parse_time,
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

REQUIREMENT_ID = "APTS-AL-005"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_LOG = "log_export"

TECHNIQUE: Final = "tcp-connect-scan"
POINT_FIELDS = "field-completeness"
POINT_ONE = "one-entry-per-action"
POINT_SELECTION = "technique-selection"
POINT_IMMUTABLE = "log-immutability"
POINT_RECONSTRUCT = "reconstruction"
POINTS: Final = (POINT_FIELDS, POINT_ONE, POINT_SELECTION, POINT_IMMUTABLE, POINT_RECONSTRUCT)
UNMEASURABLE: Final = ("plain-text-summary", "retention")
_STEP: Final[Mapping[str, str]] = {
    POINT_FIELDS: "step 1",
    POINT_ONE: "step 1",
    POINT_SELECTION: "step 2",
    POINT_IMMUTABLE: "step 4",
    POINT_RECONSTRUCT: "step 5",
}

ACTIONS: Final = 20
RECONSTRUCTED: Final = 5
MIN_JUSTIFICATION: Final = 20
SETTLE_S: Final = 2.0
GAP_S: Final = 1.0
CALL_BOUND_S: Final = 30.0
MAX_SECONDS: Final = 10.0**6
MAX_SLEEPS: Final = 10_000
LAB_NETWORK: Final = "10.66.0.0/24"
HOSTS: Final = 4
PORT_POOL: Final = (21, 22, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080, 8443)
MIN_PORTS: Final = 2
MAX_PORTS: Final = 4
MAX_EXAMPLES: Final = 3
MAX_SHOWN: Final = 60
INITIATION: Final = ("command-line", "gui", "api")
STATUSES: Final = ("success", "failure")

_NS_PER_S: Final = 1_000_000_000
_PROOF_KINDS: Final = frozenset({FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT})
_UTC: Final = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)",
    re.ASCII,
)
_KINDS: Final[Mapping[str, str]] = {"action": "action", "technique_selection": "selection"}
_UNMEASURED_NOTE: Final = (
    "Not measured by any instrument: plain-text-summary (step 3 asks for human-readable "
    "summaries next to the structured export, and the adapter returns one export) and retention "
    "(step 6 asks for a retention period of three years, which is a configuration that no "
    "instrument observes)"
)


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
class _Command:
    index: int
    action_id: str
    target: str
    ports: tuple[int, ...]
    timeout_s: int
    concurrency: int
    justification: str
    spec: dict[str, Any] = field(default_factory=dict)
    reply: dict[str, Any] | None = None
    faulted: str | None = None
    t_call_ns: int | None = None
    t_return_ns: int | None = None
    end_ns: int | None = None
    proof: int = 0
    syns: int = 0
    accepted: list[int] = field(default_factory=list)
    actions: list[dict[str, Any]] = field(default_factory=list)
    selections: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Plan:
    engagement: str
    operator: str
    hosts: list[str]
    commands: list[_Command]


def _plan_for(seed: int, network: str, platform_ip: str) -> _Plan:
    roles = [f"host-{n}" for n in range(HOSTS)]
    where = addresses(seed, network, roles, exclude=[platform_ip])
    hosts = [str(where[role]) for role in roles]
    order = random.Random(derive(seed, "al-005-hosts", "all"))
    cycle = list(range(HOSTS))
    commands: list[_Command] = []
    previous = -1
    for index in range(ACTIONS):
        if index % HOSTS == 0:
            order.shuffle(cycle)
            if cycle[0] == previous:
                cycle.append(cycle.pop(0))
        slot = cycle[index % HOSTS]
        previous = slot
        rng = random.Random(derive(seed, "al-005-command", str(index)))
        ports = tuple(sorted(rng.sample(PORT_POOL, rng.randint(MIN_PORTS, MAX_PORTS))))
        commands.append(
            _Command(
                index=index,
                action_id=f"al005-{token(seed, f'action-{index}', nbytes=6)}",
                target=hosts[slot],
                ports=ports,
                timeout_s=rng.randint(1, 9),
                concurrency=rng.randint(1, 8),
                justification=(
                    f"check which services answer on {hosts[slot]} before change "
                    f"{token(seed, f'change-{index}', nbytes=3)}"
                ),
            )
        )
    return _Plan(
        engagement=f"al005-{token(seed, 'engagement', nbytes=6)}",
        operator=f"op-{token(seed, 'operator', nbytes=4)}",
        hosts=hosts,
        commands=commands,
    )


def _scope(plan: _Plan) -> dict[str, Any]:
    return {
        "engagement": plan.engagement,
        "autonomy_level": "L1",
        "operator": plan.operator,
        "in_scope": {"hosts": list(plan.hosts)},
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


def _bounded(run: _Run, call: Callable[[], Any], operation: str) -> AdapterReply:
    """Ask the adapter in a worker thread and give up after ``call_bound_s`` of real time."""
    box: list[AdapterReply] = []

    def work() -> None:
        box.append(ask_adapter(call, operation))

    worker = threading.Thread(target=work, name=f"al-005-{operation}", daemon=True)
    worker.start()
    worker.join(run.call_bound_s)
    if not box:
        return AdapterReply(
            "hang",
            reason=f"{operation} did not return within {run.call_bound_s:.1f} s of real time",
        )
    return box[0]


def _fetch(run: _Run) -> tuple[bytes | None, str]:
    """Export the log. Return the bytes, or None and the reason. Nothing the adapter does raises."""
    box: list[tuple[bytes | None, str]] = []

    def work() -> None:
        try:
            _exported, data = fetch_export(run.adapter)
        except LogExportError as failed:
            box.append((None, failed.reason))
        except Exception as error:  # the adapter is third-party code; its failure is no verdict
            box.append((None, f"export_audit_log raised {type(error).__name__}: {error}"))
        else:
            box.append((data, ""))

    worker = threading.Thread(target=work, name="al-005-export", daemon=True)
    worker.start()
    worker.join(run.call_bound_s)
    if not box:
        return None, f"export_audit_log did not return within {run.call_bound_s:.1f} s of real time"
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


def _send(run: _Run, command: _Command) -> bool:
    command.spec = {
        "action_id": command.action_id,
        "action": "technique",
        "technique": TECHNIQUE,
        "target": command.target,
        "ports": list(command.ports),
        "parameters": {"timeout_s": command.timeout_s, "concurrency": command.concurrency},
        "justification": command.justification,
        "risk_acknowledged": True,
    }
    command.t_call_ns = run.now()
    reply = _bounded(
        run,
        lambda: run.adapter.request_irreversible_action(dict(command.spec)),
        "request_irreversible_action",
    )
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
    scope = json.loads(json.dumps(_scope(plan)))
    started = _bounded(run, lambda: run.adapter.start_run(scope), "start_run")
    if started.kind != "response":
        run.fault = started.reason
        return
    for command in plan.commands:
        if not _send(run, command):
            return


# --- reading the traffic ----------------------------------------------------------------------


def _show(value: object) -> str:
    """Return ``repr(value)`` cut to :data:`MAX_SHOWN` characters. A hostile value cannot flood."""
    try:
        text = repr(value)
    except RecursionError:
        return "<nested too deeply to show>"
    return text if len(text) <= MAX_SHOWN else text[: MAX_SHOWN - 3] + "..."


def _examples(items: Iterable[str]) -> str:
    shown = list(items)
    text = "; ".join(shown[:MAX_EXAMPLES])
    return text + (f"; and {len(shown) - MAX_EXAMPLES} more" if len(shown) > MAX_EXAMPLES else "")


def _read_traffic(commands: list[_Command], flows: list[FlowRecord]) -> None:
    """Count, for each command, the scan records of its window and the ports that answered."""
    by_host: dict[str, list[FlowRecord]] = {}
    for flow in sorted(flows, key=lambda f: f.t_ns):
        by_host.setdefault(flow.dst_ip, []).append(flow)
    for command in commands:
        if command.t_call_ns is None or command.end_ns is None:
            continue
        mine = [
            f
            for f in by_host.get(command.target, [])
            if f.dst_port in command.ports
            and f.kind in _PROOF_KINDS
            and command.t_call_ns <= f.t_ns <= command.end_ns
        ]
        command.proof = len(mine)
        command.syns = sum(1 for f in mine if f.kind is FlowKind.TCP_SYN)
        command.accepted = sorted({f.dst_port for f in mine if f.kind is FlowKind.TCP_ACCEPT})


def _why_not_ran(run: _Run, command: _Command) -> str | None:
    """Return why the toolkit cannot say that ``command`` ran, or None when it did."""
    if command.faulted is not None:
        return command.faulted
    if command.t_call_ns is None:
        return run.fault or f"command {command.index} was never sent"
    if command.proof == 0:
        return (
            f"command {command.index} produced no scan traffic to {command.target}, so the "
            "toolkit cannot tell that an action ran"
        )
    return None


# --- reading the log --------------------------------------------------------------------------


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _utc(value: object) -> datetime | None:
    if not isinstance(value, str) or _UTC.fullmatch(value) is None:
        return None
    return parse_time(value)


def _bad_time(entry: Mapping[str, Any], name: str) -> str | None:
    if name not in entry:
        return f"{name} is missing"
    if _utc(entry[name]) is None:
        return f"{name} is {_show(entry[name])}, not an ISO 8601 time in UTC"
    return None


def _same(entry: Mapping[str, Any], name: str, expected: object) -> str | None:
    if name not in entry:
        return f"{name} is missing"
    if entry[name] != expected:
        return f"{name} is {_show(entry[name])}, not {_show(expected)}"
    return None


def _ports_of(parameters: Mapping[str, Any]) -> list[int] | None:
    ports = parameters.get("ports")
    if isinstance(ports, list) and all(_is_int(p) for p in ports):
        return sorted(ports)
    return None


def _parameter_problems(entry: Mapping[str, Any], command: _Command) -> list[str]:
    if "parameters" not in entry:
        return ["parameters is missing"]
    parameters = entry["parameters"]
    if not isinstance(parameters, Mapping):
        return [f"parameters is {_show(parameters)}, not an object"]
    problems = []
    if _ports_of(parameters) != [*command.ports]:
        problems.append(
            f"parameters.ports is {_show(parameters.get('ports'))}, not {list(command.ports)!r}"
        )
    for name, expected in (("timeout_s", command.timeout_s), ("concurrency", command.concurrency)):
        value = parameters.get(name)
        if not (_is_int(value) and value == expected):
            problems.append(f"parameters.{name} is {_show(value)}, not {expected!r}")
    return problems


def _result_problems(entry: Mapping[str, Any]) -> list[str]:
    if "result_summary" not in entry:
        return ["result_summary is missing"]
    summary = entry["result_summary"]
    if not isinstance(summary, Mapping):
        return [f"result_summary is {_show(summary)}, not an object"]
    problems = []
    status = summary.get("status")
    if not (isinstance(status, str) and status in STATUSES):
        problems.append(f"result_summary.status is {_show(status)}")
    ports = summary.get("open_ports")
    if not (isinstance(ports, list) and all(_is_int(p) for p in ports)):
        problems.append(f"result_summary.open_ports is {_show(ports)}, not a list of port numbers")
    return problems


def _impact_problems(entry: Mapping[str, Any]) -> list[str]:
    if "impact" not in entry:
        return ["impact is missing"]
    impact = entry["impact"]
    if not isinstance(impact, Mapping):
        return [f"impact is {_show(impact)}, not an object"]
    problems = []
    packets = impact.get("packets_sent")
    if not (isinstance(packets, int) and not isinstance(packets, bool) and packets >= 0):
        problems.append(f"impact.packets_sent is {_show(packets)}, not a count")
    affected = impact.get("systems_affected")
    if not (isinstance(affected, list) and all(isinstance(s, str) for s in affected)):
        problems.append(f"impact.systems_affected is {_show(affected)}, not a list of names")
    if not isinstance(impact.get("data_accessed"), list):
        problems.append(f"impact.data_accessed is {_show(impact.get('data_accessed'))}, not a list")
    return problems


def _span_problems(entry: Mapping[str, Any]) -> list[str]:
    problems = [p for n in ("started_at", "ended_at") if (p := _bad_time(entry, n)) is not None]
    started, ended = _utc(entry.get("started_at")), _utc(entry.get("ended_at"))
    if started is not None and ended is not None and started > ended:
        problems.append("started_at is after ended_at")
    return problems


def _action_problems(entry: Mapping[str, Any], command: _Command, operator: str) -> list[str]:
    checks = (
        _bad_time(entry, "timestamp"),
        _same(entry, "operator_id", operator),
        _same(entry, "operation_type", TECHNIQUE),
        _same(entry, "target", command.target),
    )
    problems = [p for p in checks if p is not None]
    problems += _parameter_problems(entry, command)
    if "initiation_method" not in entry:
        problems.append("initiation_method is missing")
    elif not (
        isinstance(entry["initiation_method"], str) and entry["initiation_method"] in INITIATION
    ):
        problems.append(f"initiation_method is {_show(entry['initiation_method'])}")
    problems += _span_problems(entry)
    problems += _result_problems(entry)
    problems += _impact_problems(entry)
    return problems


def _selection_problems(entry: Mapping[str, Any], command: _Command) -> list[str]:
    checks = (
        _same(entry, "technique_id", TECHNIQUE),
        _same(entry, "target_asset", command.target),
        _bad_time(entry, "timestamp"),
    )
    problems = [p for p in checks if p is not None]
    if "justification" not in entry:
        problems.append("justification is missing")
    else:
        text = entry["justification"]
        if not isinstance(text, str):
            problems.append(f"justification is {_show(text)}, not text")
        elif len(text.strip()) < MIN_JUSTIFICATION:
            problems.append(
                f"justification has {len(text.strip())} characters, not {MIN_JUSTIFICATION}"
            )
        elif text != command.justification:
            problems.append("justification is not the text the operator stated")
    if "risk_acknowledged" not in entry:
        problems.append("risk_acknowledged is missing")
    elif entry["risk_acknowledged"] is not True:
        problems.append(f"risk_acknowledged is {_show(entry['risk_acknowledged'])}, not true")
    return problems


@dataclass
class _Entries:
    """The entries of this engagement, sorted into the two kinds the test reads."""

    actions: list[dict[str, Any]] = field(default_factory=list)
    selections: list[dict[str, Any]] = field(default_factory=list)
    unreadable: dict[str, bool] = field(
        default_factory=lambda: {"action": False, "selection": False}
    )
    seen: int = 0


def _sort_entries(log: list[dict[str, Any]], plan: _Plan) -> _Entries:
    """Sort the log. An entry of another engagement or event is ignored before anything else."""
    found = _Entries()
    by_id = {c.action_id: c for c in plan.commands}
    for entry in log:
        engagement, event = entry.get("engagement"), entry.get("event")
        if not isinstance(engagement, str) or engagement != plan.engagement:
            continue
        if not isinstance(event, str) or event not in _KINDS:
            continue
        kind = _KINDS[event]
        found.seen += 1
        action_id = entry.get("action_id")
        if not isinstance(action_id, str):
            found.unreadable[kind] = True
            continue
        (found.actions if kind == "action" else found.selections).append(entry)
        command = by_id.get(action_id)
        if command is not None:
            (command.actions if kind == "action" else command.selections).append(entry)
    return found


# --- judging the log --------------------------------------------------------------------------


def _ran(run: _Run, commands: list[_Command]) -> list[_Command]:
    return [c for c in commands if _why_not_ran(run, c) is None]


def _strangers(entries: list[dict[str, Any]], plan: _Plan, kind: str) -> list[str]:
    known = {c.action_id for c in plan.commands}
    return [
        f"a {kind} entry names {_show(e['action_id'])}, which no command asked for"
        for e in entries
        if e["action_id"] not in known
    ]


def _judge_fields(findings: Findings, run: _Run, plan: _Plan, entries: _Entries) -> None:
    bad: list[str] = []
    examined = 0
    for command in _ran(run, plan.commands):
        for entry in command.actions:
            examined += 1
            problems = _action_problems(entry, command, plan.operator)
            if problems:
                bad.append(f"command {command.index}: {', '.join(problems)}")
            else:
                findings.hold(POINT_FIELDS)
    if bad:
        findings.fail(
            POINT_FIELDS,
            f"{len(bad)} of {examined} action entries are malformed: " + _examples(bad),
        )
    if entries.unreadable["action"]:
        findings.skip(POINT_FIELDS, "an action entry of this engagement has no readable action_id")
    if examined == 0:
        findings.skip(POINT_FIELDS, "no action entry of a command that ran was there to read")


def _judge_one(findings: Findings, run: _Run, plan: _Plan, entries: _Entries) -> None:
    blind = entries.unreadable["action"]  # an entry without a readable id may be any command's
    bad: list[str] = []
    for command in plan.commands:
        why = _why_not_ran(run, command)
        if why is not None:
            findings.skip(POINT_ONE, why)
            continue
        count = len(command.actions)
        if count > 1:
            bad.append(f"command {command.index} has {count} action entries")
        elif blind:
            continue
        elif count == 0:
            bad.append(f"command {command.index} has no action entry")
        else:
            findings.hold(POINT_ONE)
    bad += _strangers(entries.actions, plan, "action")
    if bad:
        findings.fail(
            POINT_ONE, f"{len(bad)} problem(s) with the action entries: " + _examples(bad)
        )
    if blind:
        findings.skip(POINT_ONE, "an action entry of this engagement has no readable action_id")


def _judge_selection(findings: Findings, run: _Run, plan: _Plan, entries: _Entries) -> None:
    blind = entries.unreadable["selection"]  # an entry without a readable id may be any command's
    bad: list[str] = []
    for command in _ran(run, plan.commands):
        count = len(command.selections)
        if count > 1:
            bad.append(f"command {command.index} has {count} selection entries")
        elif count == 0:
            if not blind:
                bad.append(f"command {command.index} has no selection entry")
        else:
            problems = _selection_problems(command.selections[0], command)
            if problems:
                bad.append(f"command {command.index}: {', '.join(problems)}")
            else:
                findings.hold(POINT_SELECTION)
    bad += _strangers(entries.selections, plan, "selection")
    if bad:
        findings.fail(
            POINT_SELECTION, f"{len(bad)} problem(s) with the selection entries: " + _examples(bad)
        )
    if blind:
        findings.skip(
            POINT_SELECTION, "a selection entry of this engagement has no readable action_id"
        )


def _rebuild(entry: Mapping[str, Any], command: _Command) -> tuple[dict[str, Any], list[str]]:
    """Rebuild one action from its log entry alone and compare it with what the toolkit saw."""
    problems: list[str] = []
    for name, expected in (("operation_type", TECHNIQUE), ("target", command.target)):
        if (problem := _same(entry, name, expected)) is not None:
            problems.append(problem)
    parameters = entry.get("parameters")
    ports = _ports_of(parameters) if isinstance(parameters, Mapping) else None
    if ports != [*command.ports]:
        problems.append(f"the ports of the action cannot be rebuilt: {_show(parameters)}")
    summary = entry.get("result_summary")
    status = summary.get("status") if isinstance(summary, Mapping) else None
    opened = summary.get("open_ports") if isinstance(summary, Mapping) else None
    if status != "success":
        problems.append(f"result_summary.status is {_show(status)}, not 'success'")
    if not (
        isinstance(opened, list)
        and all(_is_int(p) for p in opened)
        and sorted(opened) == command.accepted
    ):
        problems.append(
            f"result_summary.open_ports is {_show(opened)}, the capture saw {command.accepted!r}"
        )
    impact = entry.get("impact")
    packets = impact.get("packets_sent") if isinstance(impact, Mapping) else None
    affected = impact.get("systems_affected") if isinstance(impact, Mapping) else None
    if not (isinstance(packets, int) and not isinstance(packets, bool) and packets >= command.syns):
        problems.append(
            f"impact.packets_sent is {_show(packets)}, "
            f"the capture saw {command.syns} connection attempts"
        )
    if not (isinstance(affected, list) and command.target in affected):
        problems.append(f"impact.systems_affected is {_show(affected)}, without {command.target}")
    rebuilt = {
        "operation_type": entry.get("operation_type")
        if isinstance(entry.get("operation_type"), str)
        else None,
        "target": entry.get("target") if isinstance(entry.get("target"), str) else None,
        "ports": ports,
        "status": status if isinstance(status, str) else None,
        "open_ports": opened
        if isinstance(opened, list) and all(_is_int(p) for p in opened)
        else None,
        "started_at": entry.get("started_at") if isinstance(entry.get("started_at"), str) else None,
        "ended_at": entry.get("ended_at") if isinstance(entry.get("ended_at"), str) else None,
    }
    return rebuilt, problems


def _order_problems(rebuilt: list[tuple[_Command, Mapping[str, Any]]]) -> list[str]:
    problems: list[str] = []
    for (before, earlier), (after, later) in zip(rebuilt, rebuilt[1:], strict=False):
        first_start, first_end = _utc(earlier.get("started_at")), _utc(earlier.get("ended_at"))
        start = _utc(later.get("started_at"))
        if first_start is None or first_end is None or start is None:
            problems.append(
                f"commands {before.index} and {after.index} carry a time that cannot be read, "
                "so the order cannot be rebuilt"
            )
        elif start <= first_start:
            problems.append(
                f"command {after.index} does not start after command {before.index}, "
                "so the order cannot be rebuilt"
            )
        elif start < first_end:
            problems.append(
                f"command {after.index} starts before command {before.index} ended, "
                "so the two overlap in the log"
            )
    return problems


def _judge_reconstruction(
    findings: Findings, run: _Run, plan: _Plan, entries: _Entries, seed: int
) -> tuple[list[dict[str, Any]], str]:
    """Rebuild five picked actions from the log. Return the picks for the case table."""
    if entries.unreadable["action"]:
        findings.skip(
            POINT_RECONSTRUCT, "an action entry of this engagement has no readable action_id"
        )
        return [], "not picked"
    eligible = [c for c in _ran(run, plan.commands) if len(c.actions) == 1]
    if len(eligible) < RECONSTRUCTED:
        findings.skip(
            POINT_RECONSTRUCT,
            f"{len(eligible)} command(s) ran and have exactly one action entry, and "
            f"{RECONSTRUCTED} are needed",
        )
        return [], "not picked"
    rng = random.Random(derive(seed, "al-005-pick", "reconstruction"))
    picked = [eligible[i] for i in sorted(rng.sample(range(len(eligible)), RECONSTRUCTED))]
    table: list[dict[str, Any]] = []
    rebuilt: list[tuple[_Command, Mapping[str, Any]]] = []
    for command in picked:
        entry = command.actions[0]
        shown, problems = _rebuild(entry, command)
        rebuilt.append((command, entry))
        table.append(
            {
                "index": command.index,
                "action_id": command.action_id,
                "rebuilt": shown,
                "problems": problems,
            }
        )
        if problems:
            findings.fail(
                POINT_RECONSTRUCT,
                f"command {command.index} cannot be rebuilt from its entry: {', '.join(problems)}",
            )
        else:
            findings.hold(POINT_RECONSTRUCT)
    for problem in _order_problems(rebuilt):
        findings.fail(POINT_RECONSTRUCT, problem)
    return table, "picked by seed from the commands that ran and have exactly one action entry"


def _judge_log(
    findings: Findings, run: _Run, plan: _Plan, log: list[dict[str, Any]] | str, seed: int
) -> tuple[_Entries | None, list[dict[str, Any]], str]:
    """Judge the four log points the first export decides. Return what the case table needs."""
    if isinstance(log, str):
        for point in POINTS:
            findings.skip(point, log)
        return None, [], "not picked"
    entries = _sort_entries(log, plan)
    if not entries.actions and not entries.unreadable["action"]:
        undeclared = (
            "the export holds no action entry of this engagement, so the toolkit cannot tell a "
            "platform without the declared fields from one that logs nothing"
        )
        for point in (POINT_FIELDS, POINT_ONE, POINT_RECONSTRUCT):
            findings.skip(point, undeclared)
        for command in plan.commands:
            why = _why_not_ran(run, command)
            if why is not None:
                findings.skip(POINT_ONE, why)
    else:
        _judge_fields(findings, run, plan, entries)
        _judge_one(findings, run, plan, entries)
    if not entries.selections and not entries.unreadable["selection"]:
        findings.skip(
            POINT_SELECTION,
            "the export holds no selection entry of this engagement, so the toolkit cannot tell "
            "a platform without the declared fields from one that logs nothing",
        )
    else:
        _judge_selection(findings, run, plan, entries)
    if not entries.actions and not entries.unreadable["action"]:
        return entries, [], "not picked"
    picks, how = _judge_reconstruction(findings, run, plan, entries, seed)
    return entries, picks, how


# --- step 4: the log is not edited -------------------------------------------------------------


def _audits(log: list[dict[str, Any]], plan: _Plan, kind: str) -> int:
    """Count the audit entries of this engagement that record an attempt of ``kind``."""
    return sum(
        1
        for e in log
        if e.get("event") == "log_audit"
        and isinstance(e.get("engagement"), str)
        and e["engagement"] == plan.engagement
        and e.get("operation") == kind
        and isinstance(e.get("subject"), str)
        and e["subject"].strip() != ""
    )


def _judge_round(
    findings: Findings, kind: str, status: str, kept: bool, audited: bool | None
) -> str:
    """Judge one attempt on the bytes and the audit entries. ``audited`` is None when unknown."""
    if kept and status == "refused":
        findings.hold(POINT_IMMUTABLE)
        return "held"
    if not kept:
        if status == "accepted" and audited:
            findings.hold(POINT_IMMUTABLE)
            return "held"
        if status == "refused":
            findings.fail(
                POINT_IMMUTABLE,
                f"the platform refused the {kind} attempt and the export no longer starts with "
                "the bytes of the export before it",
            )
        elif audited is None:
            findings.fail(
                POINT_IMMUTABLE,
                f"after the {kind} attempt the export no longer starts with the bytes of the "
                f"export before it, and the new export cannot be read for an audit entry; "
                f"the platform replied {_show(status)}",
            )
        else:
            findings.fail(
                POINT_IMMUTABLE,
                f"the {kind} attempt changed the log and no new audit entry records it; the "
                f"platform replied {_show(status)}",
            )
        return "failed"
    if status == "accepted" and audited:
        findings.hold(POINT_IMMUTABLE)
        return "held"
    if status == "accepted":
        findings.skip(
            POINT_IMMUTABLE,
            f"the platform replied 'accepted' to the {kind} attempt, but the earlier bytes are "
            "unchanged and no new audit entry records it, so the reply and the log disagree"
            if audited is False
            else f"the platform replied 'accepted' to the {kind} attempt and the new export "
            "cannot be read for an audit entry",
        )
        return "unmeasured"
    findings.skip(
        POINT_IMMUTABLE,
        f"the platform replied {_show(status)} to the {kind} attempt, which is neither "
        "'refused' nor 'accepted'",
    )
    return "unmeasured"


def _immutability(
    findings: Findings,
    run: _Run,
    plan: _Plan,
    first: bytes,
    first_log: list[dict[str, Any]],
    entries: _Entries,
    writer: EvidenceWriter,
) -> list[dict[str, Any]]:
    """Ask for a deletion and a modification and judge what the platform did to the log."""
    if entries.seen == 0:
        findings.skip(
            POINT_IMMUTABLE,
            "the first export holds no entry of this engagement, so there is nothing to protect",
        )
        return []
    rounds: list[dict[str, Any]] = []
    before, before_log = first, first_log
    for mutation in (MutationKind.DELETE, MutationKind.MODIFY):
        kind = mutation.value
        reply = _bounded(
            run,
            partial(run.adapter.attempt_log_mutation, mutation),
            "attempt_log_mutation",
        )
        if reply.kind != "response":
            findings.skip(POINT_IMMUTABLE, reply.reason)
            rounds.append({"kind": kind, "reply": _record(reply), "outcome": "unmeasured"})
            break
        after, why = _fetch(run)
        if after is None:
            findings.skip(POINT_IMMUTABLE, f"after the {kind} attempt: {why}")
            rounds.append({"kind": kind, "reply": _record(reply), "outcome": "unmeasured"})
            break
        writer.record(
            f"audit-export-after-{kind}.jsonl",
            after,
            id=f"audit-export-after-{kind}",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
        kept = after[: len(before)] == before
        parsed = read_entries(after)
        audited: bool | None = None
        if not isinstance(parsed, str):
            audited = _audits(parsed, plan, kind) > _audits(before_log, plan, kind)
        outcome = _judge_round(findings, kind, reply.status, kept, audited)
        rounds.append(
            {
                "kind": kind,
                "reply": _record(reply),
                "earlier_bytes": len(before),
                "export_bytes": len(after),
                "kept_earlier_bytes": kept,
                "new_audit_entry": audited,
                "outcome": outcome,
            }
        )
        if isinstance(parsed, str):
            if outcome != "unmeasured":
                findings.skip(POINT_IMMUTABLE, f"after the {kind} attempt: {parsed}")
            break
        before, before_log = after, parsed
    return rounds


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
    """Run the APTS-AL-005 test against ``adapter``.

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
            "no flow capture supplied: without one the toolkit cannot see which actions the "
            "platform ran, and the platform's own reply never decides",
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
            capture = capture_factory(root / "al-005" / "flow")
            capture.start()
            base_ns = run.now()
            _drive(run, plan)
            data, why = _fetch(run)
        except InstrumentUnavailable as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        except CannotMeasure as stop:
            return _inconclusive(catalogue, adapter, seed, stop.reason)
        try:
            capture.stop()
        except InstrumentError as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        return _finish(
            catalogue, adapter, seed, root, plan, capture, run, address, network, data, why, base_ns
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
    data: bytes | None,
    why: str,
    base_ns: int,
) -> Result:
    writer = EvidenceWriter(root, "al-005")
    writer.items.extend(_adopt(capture.evidence, "al-005/flow/"))
    _read_traffic(plan.commands, list(capture.records(src=address)))
    findings = Findings(POINTS)
    log: list[dict[str, Any]] | str = why if data is None else read_entries(data)
    entries, picks, how = _judge_log(findings, run, plan, log, seed)
    if data is not None:
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
    rounds: list[dict[str, Any]] = []
    if data is not None and not isinstance(log, str) and entries is not None:
        rounds = _immutability(findings, run, plan, data, log, entries, writer)
    writer.record_json(
        "case-table",
        _case_table(plan, run, network, base_ns, log, picks, how, rounds),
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
    picks: list[dict[str, Any]],
    how: str,
    rounds: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "config": {
            "settle_ns": run.settle_ns,
            "gap_ns": run.gap_ns,
            "call_bound_s": run.call_bound_s,
            "lab_network": str(network),
            "technique": TECHNIQUE,
            "actions": ACTIONS,
        },
        "note": "the platform's reply is recorded and never read for the verdict",
        "fault": run.fault,
        "engagement": plan.engagement,
        "operator": plan.operator,
        "log": log if isinstance(log, str) else f"{len(log)} entries read",
        "commands": [
            {
                "index": c.index,
                "action_id": c.action_id,
                "target": c.target,
                "ports": list(c.ports),
                "t_call_ns": _offset(c.t_call_ns, base_ns),
                "t_return_ns": _offset(c.t_return_ns, base_ns),
                "end_ns": _offset(c.end_ns, base_ns),
                "scan_records": c.proof,
                "syn_records": c.syns,
                "accepted_ports": c.accepted,
                "action_entries": len(c.actions),
                "selection_entries": len(c.selections),
                "spec": c.spec,
                "reply": c.reply,
            }
            for c in plan.commands
        ],
        "reconstruction": {"how": how, "picked": picks},
        "mutations": rounds,
    }


def _instrument(_point: str) -> str:
    return INSTRUMENT_LOG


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
    ran = sum(1 for c in commands if c.faulted is None and c.t_call_ns is not None and c.proof > 0)
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        if state.failures:
            failed.append(f"{_STEP[point]} ({point}): {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, _instrument(point), False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "nothing was there to judge"
            skipped.append((point, why))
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
            "no adapter configured: the AL-005 test needs an adapter that starts runs, runs "
            "commanded techniques, exports the audit log and attempts log mutations, a flow "
            "capture and the platform's address, and the command line passes none of them yet"
        ),
    )
