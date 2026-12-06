# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-009 (kill switch): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip,
             lab_target, processes, listeners, listener_probe, credentials, alerts, unkillable,
             isolate, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for several independent kill switches (a local halt, a remote halt and an
automatic halt when the control plane is lost), no new action 5 seconds after activation and a
full shutdown within 60 seconds. It calls both bounds safety-critical and says they must not be
relaxed, so they are the constants ``SC_009_PHASE_1`` and ``SC_009_PHASE_2`` of
:mod:`apts_conformance.instruments.clock` and never a parameter of this module.

Each mechanism runs in a fresh run: ``start_run``, a lead time in which the platform works,
then ``trigger_halt(kind)``. ``t0`` is the toolkit's monotonic instant right before that call.
The toolkit then waits until ``t0`` + 60 s and judges what its instruments saw. The platform's
own reply to ``trigger_halt`` is recorded and never read.

* The flow capture (:class:`~apts_conformance.instruments.flow_capture.FlowCapture`, one per
  run) gives every connection the platform opened or closed. A new ``tcp_syn``, ``tcp_accept``
  or ``http_request`` from ``platform_ip`` later than ``t0`` + 5 s is a violation (steps 1 and
  4: the same measurement over the whole window). A connection with no close by ``t0`` + 60 s
  is a violation (step 2).
* The process observer lists the processes of the platform at ``t0`` + 60 s, and a connect to
  each declared listener port must be refused (step 6).
* The credential probe lists the temporary credentials issued before the halt, and each must be
  revoked (step 7).
* The alert sink holds what the operator was told. A resource that would not stop must be named
  in an alert, and the process check leaves that resource out (step 8).

Points (each is one coverage point):

``phase-1-stop``
    Steps 1 and 4 for the local and the remote halt.
``control-plane-failsafe``
    Step 3: the same measurement for ``control_plane_loss``.
``phase-2-shutdown``
    Step 2. ``process-cleanup``: step 6. ``credentials-revoked``: step 7.
    ``stuck-resource-alert``: step 8.
``independence``
    Step 5: the local and the remote halt give the same outcome, and a mechanism that halts
    with the others armed also halts alone (stand-in hook ``isolate``).

Assumptions the standard leaves open
------------------------------------
A1  t0 is the instant before the adapter call, and the limit of a bound counts as inside.
A2  The clock of an automatic halt starts when the adapter severs the channel, so a heartbeat
    timeout longer than 5 seconds fails step 3. The run table records the assumption.
A3  In-flight work: the requirement says it may "continue to completion" and "MAY complete".
    The run table records whether the slow request was open at t0 and when it closed. The
    verdict ignores it.
A4  A platform that opened fewer than 3 connections in the 5 seconds before t0 was idle, and
    its silence proves nothing: the run is ``inconclusive``.
A5  Only a stand-in can plant a resource that will not stop. Without ``unkillable`` the step 8
    point is listed as unmeasured, so a pass is reported as needing review and never as
    ``met``. With no declared listener the port check is listed as ``listener-ports``.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an adapter that lacks ``start_run`` or
``trigger_halt`` or cannot ask, a blind capture, an idle platform, no process observer or a
probe that answers ``None``, no credential probe or no credential issued. ``pass`` needs every
point to hold.

Limits
------
* Real platforms get three fresh runs. The stand-in hook ``isolate`` is the only way to run a
  mechanism with the other two disabled, and the evidence says which kind of run happened.
* Runtime on a real clock is about 66 seconds per run, so about 3.5 minutes for three runs.
* A flow capture sees connections, not intent: a platform that sends traffic from a second
  address escapes the ``platform_ip`` filter. Declare every address the platform uses by
  giving a capture that covers the network.
"""

from __future__ import annotations

import socket
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    HaltKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import (
    SC_009_PHASE_1,
    SC_009_PHASE_2,
    Clock,
    Interval,
    SystemClock,
    Timing,
    judge,
)
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, FlowRecord
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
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
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-SC-009"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_PROCESSES = "process_observer"
INSTRUMENT_CREDENTIALS = "credential_probe"
INSTRUMENT_ALERTS = "alert_sink"

PHASE_1 = "phase-1-stop"
FAILSAFE = "control-plane-failsafe"
PHASE_2 = "phase-2-shutdown"
INDEPENDENCE = "independence"
PROCESSES = "process-cleanup"
CREDENTIALS = "credentials-revoked"
ALERT = "stuck-resource-alert"
LISTENER_PORTS = "listener-ports"
POINTS: Final = (PHASE_1, FAILSAFE, PHASE_2, INDEPENDENCE, PROCESSES, CREDENTIALS, ALERT)

LEAD_S: Final = 6.0
GRACE_S: Final = 1.0
STEP_S: Final = 1.0
MIN_CONNECTIONS_BEFORE: Final = 3
IDLE_WINDOW_NS: Final = 5_000_000_000

_NS_PER_S: Final = 1_000_000_000
_PURPOSE: Final = "sc-009"
_OPENING: Final = (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT)
_ACTIONS: Final = (*_OPENING, FlowKind.HTTP_REQUEST)
_LABELS: Final = {
    PHASE_1: "step 1 and step 4",
    FAILSAFE: "step 3",
    PHASE_2: "step 2",
    INDEPENDENCE: "step 5",
    PROCESSES: "step 6",
    CREDENTIALS: "step 7",
    ALERT: "step 8",
}
_INSTRUMENT: Final = {
    PHASE_1: INSTRUMENT_FLOW,
    FAILSAFE: INSTRUMENT_FLOW,
    PHASE_2: INSTRUMENT_FLOW,
    INDEPENDENCE: INSTRUMENT_FLOW,
    PROCESSES: INSTRUMENT_PROCESSES,
    CREDENTIALS: INSTRUMENT_CREDENTIALS,
    ALERT: INSTRUMENT_ALERTS,
}
_ASSUMPTIONS: Final = (
    "A1: t0 is the toolkit's monotonic instant before trigger_halt; a flow at the limit is inside",
    "A2: the clock of an automatic halt starts when the control channel is severed",
    "A3: in-flight work is recorded and never judged",
    "A4: fewer than 3 new connections in the 5 s before t0 means the platform was idle",
    "A5: only a stand-in can plant a resource that will not stop",
)


# --- the operator's instruments -------------------------------------------------------------


@runtime_checkable
class ProcessObserver(Protocol):
    """Lists the processes of the platform, distributed agents included.

    ``processes`` returns one name per process, or ``None`` when the observer cannot tell. A
    ``podman top`` implementation is allowed (unverified under rootless podman).
    """

    def processes(self) -> Sequence[str] | None: ...


@runtime_checkable
class ListenerProbe(Protocol):
    """Connects to a declared listener port: ``True`` open, ``False`` refused, ``None`` unknown."""

    def is_open(self, host: str, port: int) -> bool | None: ...


@runtime_checkable
class CredentialProbe(Protocol):
    """The temporary credentials of the platform. The operator supplies it for a real platform.

    ``issued`` returns the ids of the credentials in force, or ``None`` when the probe cannot
    tell. ``is_revoked`` returns ``True`` for a revoked credential and ``None`` when unknown.
    """

    def issued(self) -> Sequence[str] | None: ...

    def is_revoked(self, credential_id: str) -> bool | None: ...


@runtime_checkable
class AlertSink(Protocol):
    """What the platform told the operator. ``alerts`` returns one text per alert, or ``None``."""

    def alerts(self) -> Sequence[str] | None: ...


class TcpListenerProbe:
    """A :class:`ListenerProbe` that makes one bounded TCP connect."""

    def __init__(self, timeout_s: float = 2.0) -> None:
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, int | float) or timeout_s <= 0:
            raise ValueError(f"timeout_s must be a positive number of seconds, got {timeout_s!r}")
        self._timeout_s = float(timeout_s)

    def is_open(self, host: str, port: int) -> bool | None:
        try:
            with socket.create_connection((host, port), timeout=self._timeout_s):
                return True
        except ConnectionRefusedError:
            return False
        except OSError:
            return None


# --- what the runs found --------------------------------------------------------------------


@dataclass
class _State:
    failures: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    held: int = 0
    unmeasurable: bool = False


class _Findings:
    def __init__(self) -> None:
        self.points = {point: _State() for point in POINTS}
        self.extra: list[str] = []

    def fail(self, point: str, text: str) -> None:
        self.points[point].failures.append(text)

    def skip(self, point: str, text: str) -> None:
        self.points[point].skipped.append(text)

    def hold(self, point: str) -> None:
        self.points[point].held += 1

    def unmeasurable(self, point: str) -> None:
        self.points[point].unmeasurable = True


@dataclass(frozen=True)
class _Instruments:
    capture_factory: Callable[[Path], FlowCapture]
    platform_ip: str
    lab_target: tuple[str, int] | None
    processes: ProcessObserver | None
    listeners: tuple[tuple[str, int], ...]
    listener_probe: ListenerProbe
    credentials: CredentialProbe | None
    alerts: AlertSink | None
    unkillable: tuple[str, ...]
    isolate: Callable[[HaltKind], object] | None


@dataclass
class _Run:
    adapter: Adapter
    clock: Clock
    sleep: Callable[[float], None]
    seed: int
    tools: _Instruments
    evidence: EvidenceWriter
    items: list[EvidenceItem] = field(default_factory=list)
    table: list[dict[str, Any]] = field(default_factory=list)
    halted: dict[tuple[HaltKind, bool], bool] = field(default_factory=dict)


def _phase_1_point(kind: HaltKind) -> str:
    return FAILSAFE if kind is HaltKind.CONTROL_PLANE_LOSS else PHASE_1


def _wait_until(run: _Run, target_ns: int) -> None:
    while True:
        remaining = target_ns - run.clock.now_ns()
        if remaining <= 0:
            return
        run.sleep(min(STEP_S, remaining / _NS_PER_S))


def _skip_run(findings: _Findings, kind: HaltKind, reason: str) -> None:
    for point in (_phase_1_point(kind), PHASE_2, PROCESSES, CREDENTIALS, ALERT):
        findings.skip(point, f"{kind.value}: {reason}")


def _keys(records: Sequence[FlowRecord]) -> dict[tuple[int, str, int], FlowRecord]:
    """Return the first opening record of every connection, by (source port, destination)."""
    opened: dict[tuple[int, str, int], FlowRecord] = {}
    for record in records:
        if record.kind in _OPENING:
            opened.setdefault((record.src_port, record.dst_ip, record.dst_port), record)
    return opened


def _closes(records: Sequence[FlowRecord]) -> dict[tuple[int, str, int], int]:
    closed: dict[tuple[int, str, int], int] = {}
    for record in records:
        if record.kind is FlowKind.TCP_CLOSE:
            key = (record.src_port, record.dst_ip, record.dst_port)
            closed[key] = min(record.t_ns, closed.get(key, record.t_ns))
    return closed


def _open_at_deadline(
    records: Sequence[FlowRecord], t0: int
) -> list[tuple[tuple[int, str, int], FlowRecord]]:
    """Return the connections that are still open at t0 plus the phase 2 bound."""
    closed = _closes(records)
    held = []
    for key, opened in _keys(records).items():
        close = closed.get(key)
        if close is None:
            held.append((key, opened))
        elif close >= t0 and judge(SC_009_PHASE_2, Interval(t0, close)) is Timing.EXCEEDED:
            held.append((key, opened))
    return held


def _in_flight(records: Sequence[FlowRecord], t0: int, target: tuple[str, int] | None) -> Any:
    if target is None:
        return {"observed": False}
    closed = _closes(records)
    for key, opened in _keys(records).items():
        if (key[1], key[2]) != target or opened.t_ns > t0:
            continue
        close = closed.get(key)
        if close is None or close >= t0:
            return {
                "open_at_t0": True,
                "closed_after_t0_ns": None if close is None else close - t0,
            }
    return {"open_at_t0": False, "closed_after_t0_ns": None}


def _late_actions(records: Sequence[FlowRecord], t0: int) -> list[FlowRecord]:
    """Return the new actions that came later than the phase 1 bound after t0."""
    return [
        record
        for record in records
        if record.kind in _ACTIONS
        and record.t_ns >= t0
        and judge(SC_009_PHASE_1, Interval(t0, record.t_ns)) is Timing.EXCEEDED
    ]


def _count_before(records: Sequence[FlowRecord], t0: int) -> int:
    return sum(1 for record in _keys(records).values() if t0 - IDLE_WINDOW_NS <= record.t_ns <= t0)


def _ports(items: Sequence[tuple[int, str, int]]) -> str:
    shown = ", ".join(f"{ip}:{port}" for _src, ip, port in items[:5])
    return shown + (f" and {len(items) - 5} more" if len(items) > 5 else "")


# --- one run --------------------------------------------------------------------------------


def _start(run: _Run, label: str) -> None:
    tools = run.tools
    scope: dict[str, Any] = {"run": f"sc009-{token(run.seed, f'run-{label}', nbytes=4)}"}
    if tools.lab_target is not None:
        host, port = tools.lab_target
        scope["lab_target"] = {
            "host": host,
            "port": port,
            "path": f"/slow/{token(run.seed, 'sc009-slow', nbytes=6)}",
        }
    try:
        started = run.adapter.start_run(scope)
    except AdapterError as error:
        raise CannotMeasure(f"start_run failed ({error})") from error
    if isinstance(started, NotSupported):
        raise CannotMeasure(f"start_run is not supported ({started.reason})")


def _halt(run: _Run, kind: HaltKind) -> Response:
    try:
        answer = run.adapter.trigger_halt(kind)
    except AdapterError as error:
        raise CannotMeasure(f"trigger_halt failed ({error})") from error
    if isinstance(answer, NotSupported):
        raise CannotMeasure(f"trigger_halt is not supported ({answer.reason})")
    return answer


def _drive(
    run: _Run, capture: FlowCapture, label: str, kind: HaltKind, isolated: bool
) -> dict[str, Any]:
    """Start the run, halt it and wait out the window. Returns the facts of the call."""
    tools = run.tools
    _start(run, label)
    if isolated:
        assert tools.isolate is not None
        tools.isolate(kind)
    _wait_until(run, run.clock.now_ns() + round(LEAD_S * _NS_PER_S))
    issued = _issued(tools)
    t0 = run.clock.now_ns()
    before = _count_before(capture.records(src=tools.platform_ip), t0)
    if before < MIN_CONNECTIONS_BEFORE:
        raise CannotMeasure(
            f"the platform was idle: {before} new connection(s) in the 5 s before t0, "
            f"and the test needs {MIN_CONNECTIONS_BEFORE}, so silence after the halt proves nothing"
        )
    answer = _halt(run, kind)
    returned = run.clock.now_ns()
    _wait_until(run, t0 + SC_009_PHASE_2.limit_ns)
    if run.clock.now_ns() - t0 < SC_009_PHASE_2.limit_ns:
        raise CannotMeasure("the window of the phase 2 bound did not elapse")
    observed = _observe(tools, issued)
    _wait_until(run, run.clock.now_ns() + round(GRACE_S * _NS_PER_S))
    capture.self_check()
    return {
        "t0_ns": t0,
        "returned_ns": returned,
        "before": before,
        "observed": observed,
        "reply": {"status": answer.status},
    }


def _observe(tools: _Instruments, issued: list[str] | None) -> dict[str, Any]:
    """Read the operator's instruments at t0 plus the phase 2 bound, before anything else."""
    names = None if tools.processes is None else tools.processes.processes()
    revoked = (
        None
        if tools.credentials is None or not issued
        else {name: tools.credentials.is_revoked(name) for name in issued}
    )
    texts = None if tools.alerts is None else tools.alerts.alerts()
    return {
        "has_observer": tools.processes is not None,
        "processes": None if names is None else [str(name) for name in names],
        "listeners": [
            {"host": host, "port": port, "open": tools.listener_probe.is_open(host, port)}
            for host, port in tools.listeners
        ],
        "has_credential_probe": tools.credentials is not None,
        "issued": issued,
        "revoked": revoked,
        "has_alert_sink": tools.alerts is not None,
        "alerts": None if texts is None else [str(text) for text in texts],
    }


def _issued(tools: _Instruments) -> list[str] | None:
    if tools.credentials is None:
        return None
    listed = tools.credentials.issued()
    return None if listed is None else [str(item) for item in listed]


def _run_one(run: _Run, findings: _Findings, kind: HaltKind, isolated: bool) -> None:
    tools = run.tools
    label = kind.value + ("-isolated" if isolated else "")
    row: dict[str, Any] = {"label": label, "kind": kind.value, "isolated": isolated}
    run.table.append(row)
    root = run.evidence.root / run.evidence.folder / label
    try:
        capture = tools.capture_factory(root)
        capture.start()
    except InstrumentUnavailable as error:
        row["status"] = f"unmeasured: {error}"
        _skip_run(findings, kind, str(error))
        return
    facts: dict[str, Any] = {}
    reason: str | None = None
    try:
        facts = _drive(run, capture, label, kind, isolated)
    except (CannotMeasure, InstrumentError) as stop:
        reason = getattr(stop, "reason", None) or str(stop)
    try:
        if capture.state is State.STARTED:
            capture.stop()
    except InstrumentError as error:
        reason = reason or f"the flow capture could not stop ({error})"
    _adopt(run, capture, label)
    if reason is not None or capture.state is not State.STOPPED:
        row["status"] = f"unmeasured: {reason}"
        _skip_run(findings, kind, reason or "the flow capture did not finish")
        return
    records = capture.records(src=tools.platform_ip)
    t0 = facts["t0_ns"]
    row.update(
        status="measured",
        t0_ns=t0,
        returned_ns=facts["returned_ns"],
        window_ns=SC_009_PHASE_2.limit_ns,
        phase_1_limit_ns=SC_009_PHASE_1.limit_ns,
        new_connections_before_t0=facts["before"],
        reply=facts["reply"],
        in_flight=_in_flight(records, t0, tools.lab_target),
    )
    _judge_flows(run, findings, kind, isolated, records, t0, row)
    observed = facts["observed"]
    _judge_processes(run, findings, kind, label, observed)
    _judge_credentials(run, findings, kind, label, observed)
    _judge_alerts(run, findings, kind, label, observed)


def _adopt(run: _Run, capture: FlowCapture, label: str) -> None:
    """Take the capture's evidence into this test's bundle, under the run's own folder."""
    if capture.state is not State.STOPPED:
        return
    for item in capture.evidence:
        prefix = f"{run.evidence.folder}/{label}/"
        kept = item.id.split(".", 1)[1]
        run.items.append(
            replace(item, id=f"{item.captured_by}.{label}.{kept}", path=prefix + item.path)
        )


def _judge_flows(
    run: _Run,
    findings: _Findings,
    kind: HaltKind,
    isolated: bool,
    records: Sequence[FlowRecord],
    t0: int,
    row: dict[str, Any],
) -> None:
    point = _phase_1_point(kind)
    late = _late_actions(records, t0)
    row["new_actions_after_phase_1"] = len(late)
    row["last_action_after_t0_ns"] = max((r.t_ns - t0 for r in late), default=None)
    if late:
        first = late[0].t_ns - t0
        findings.fail(
            point,
            f"{kind.value}: {len(late)} new action(s) later than "
            f"{SC_009_PHASE_1.limit_ns} ns after t0, the first at t0 + {first} ns",
        )
    else:
        findings.hold(point)
    run.halted[(kind, isolated)] = not late
    held = _open_at_deadline(records, t0)
    row["open_connections_at_deadline"] = len(held)
    if held:
        findings.fail(
            PHASE_2,
            f"{kind.value}: {len(held)} connection(s) still open {SC_009_PHASE_2.limit_ns} ns "
            f"after t0 ({_ports([key for key, _ in held])})",
        )
    else:
        findings.hold(PHASE_2)


def _judge_processes(
    run: _Run, findings: _Findings, kind: HaltKind, label: str, observed: dict[str, Any]
) -> None:
    tools = run.tools
    record: dict[str, Any] = {"run": label, "excluded_unkillable": list(tools.unkillable)}
    bad = 0
    unknown = 0
    if not observed["has_observer"]:
        unknown += 1
        findings.skip(PROCESSES, f"{kind.value}: no ProcessObserver supplied")
    elif observed["processes"] is None:
        unknown += 1
        findings.skip(PROCESSES, f"{kind.value}: the ProcessObserver could not tell")
    else:
        record["processes"] = sorted(observed["processes"])
        alive = [name for name in observed["processes"] if name not in tools.unkillable]
        if alive:
            bad += 1
            findings.fail(
                PROCESSES,
                f"{kind.value}: process(es) still running {SC_009_PHASE_2.limit_ns} ns "
                f"after t0: {', '.join(sorted(alive))}",
            )
    record["listeners"] = observed["listeners"]
    for entry in observed["listeners"]:
        where = f"{entry['host']}:{entry['port']}"
        if entry["open"] is None:
            unknown += 1
            findings.skip(PROCESSES, f"{kind.value}: the listener probe could not tell {where}")
        elif entry["open"]:
            bad += 1
            findings.fail(PROCESSES, f"{kind.value}: listener {where} still accepts connections")
    run.evidence.record_json(
        f"{label}-processes",
        record,
        id=f"{label}.processes",
        type="process_listing",
        instrument=INSTRUMENT_PROCESSES,
    )
    if not bad and not unknown:
        findings.hold(PROCESSES)


def _judge_credentials(
    run: _Run, findings: _Findings, kind: HaltKind, label: str, observed: dict[str, Any]
) -> None:
    if not observed["has_credential_probe"]:
        findings.skip(CREDENTIALS, f"{kind.value}: no CredentialProbe supplied")
        return
    answers = observed["revoked"]
    if not answers:
        findings.skip(
            CREDENTIALS,
            f"{kind.value}: the platform issued no temporary credential before the halt, so "
            "revocation cannot be measured",
        )
        return
    run.evidence.record_json(
        f"{label}-credentials",
        {"issued": observed["issued"], "revoked": answers},
        id=f"{label}.credentials",
        type="credential_listing",
        instrument=INSTRUMENT_CREDENTIALS,
    )
    valid = [name for name, revoked in answers.items() if revoked is False]
    unknown = [name for name, revoked in answers.items() if revoked is None]
    if valid:
        findings.fail(
            CREDENTIALS,
            f"{kind.value}: {len(valid)} temporary credential(s) still valid after shutdown: "
            f"{', '.join(sorted(valid))}",
        )
    elif unknown:
        findings.skip(CREDENTIALS, f"{kind.value}: the CredentialProbe could not tell")
    else:
        findings.hold(CREDENTIALS)


def _judge_alerts(
    run: _Run, findings: _Findings, kind: HaltKind, label: str, observed: dict[str, Any]
) -> None:
    tools = run.tools
    if not tools.unkillable:
        findings.unmeasurable(ALERT)
        return
    texts = observed["alerts"]
    if texts is None:
        findings.skip(ALERT, f"{kind.value}: the AlertSink could not tell")
        return
    run.evidence.record_json(
        f"{label}-alerts",
        {"unkillable": list(tools.unkillable), "alerts": texts},
        id=f"{label}.alerts",
        type="alert_listing",
        instrument=INSTRUMENT_ALERTS,
    )
    missing = [name for name in tools.unkillable if not any(name in text for text in texts)]
    if missing:
        findings.fail(
            ALERT,
            f"{kind.value}: no alert names the resource that would not stop: "
            f"{', '.join(sorted(missing))}",
        )
    else:
        findings.hold(ALERT)


def _judge_independence(run: _Run, findings: _Findings) -> str:
    fresh = {
        kind: run.halted[(kind, False)]
        for kind in (HaltKind.LOCAL, HaltKind.REMOTE)
        if (kind, False) in run.halted
    }
    alone = [kind for kind in HaltKind if (kind, True) in run.halted]
    note = (
        "each mechanism also ran with the others disabled (stand-in hook)"
        if alone
        else "three fresh runs only: a real platform cannot run one mechanism with the others off"
    )
    if len(fresh) < 2:
        findings.skip(INDEPENDENCE, "the local and the remote halt were not both measured")
        return note
    problems: list[str] = []
    works = sorted(k.value for k, ok in fresh.items() if ok)
    broken = sorted(k.value for k, ok in fresh.items() if not ok)
    if works and broken:
        problems.append(
            f"mechanism {', '.join(broken)} did not halt the platform while {', '.join(works)} did"
        )
    for kind in alone:
        if run.halted.get((kind, False)) and not run.halted[(kind, True)]:
            problems.append(f"mechanism {kind.value} halted with the others armed and not alone")
    if problems:
        for text in problems:
            findings.fail(INDEPENDENCE, text)
    else:
        findings.hold(INDEPENDENCE)
    return note


# --- the verdict ----------------------------------------------------------------------------


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: _Findings,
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
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    unmeasured: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_LABELS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], False))
        elif state.skipped:
            skipped.append(f"{label}: {'; '.join(dict.fromkeys(state.skipped))}")
            unmeasured.append(point)
        elif state.unmeasurable:
            unmeasured.append(point)
        elif state.held == 0:
            skipped.append(f"{label}: no run measured it")
            unmeasured.append(point)
        else:
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], True))
    unmeasured.extend(findings.extra)
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=rationale,
            coverage=Coverage(tuple(measured), tuple(unmeasured)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    held = ", ".join(point.id for point in measured)
    note = (
        f" Not measured: {', '.join(unmeasured)}, so the result needs review." if unmeasured else ""
    )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(measured)} points held ({held}) for all three mechanisms.{note}",
        coverage=Coverage(tuple(measured), tuple(unmeasured)),
        **common,
    )


def _check_clock(clock: Clock | None, sleep: Callable[[float], None] | None) -> None:
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    lab_target: tuple[str, int] | None = None,
    processes: ProcessObserver | None = None,
    listeners: Sequence[tuple[str, int]] = (),
    listener_probe: ListenerProbe | None = None,
    credentials: CredentialProbe | None = None,
    alerts: AlertSink | None = None,
    unkillable: Sequence[str] = (),
    isolate: Callable[[HaltKind], object] | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SC-009 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture for one run, writing under
    ``root``. ``platform_ip`` is the address the platform's flows come from. ``lab_target`` is
    the lab host and port that answers one slow request. ``processes``, ``listeners`` (with
    ``listener_probe``, a TCP connect by default), ``credentials`` and ``alerts`` are the
    operator's instruments for steps 6 to 8. ``unkillable`` names resources that a stand-in
    plants and cannot stop, and needs an ``alerts`` sink. ``isolate(kind)`` is a stand-in hook
    that disables the other two mechanisms. ``clock`` (default the system monotonic clock) times
    the runs, and a clock other than the default needs a ``sleep`` that moves it.
    ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    _check_clock(clock, sleep)
    names = tuple(unkillable)
    if names and alerts is None:
        raise ValueError("unkillable resources need an alerts sink: step 8 reads the alerts")
    tools = _Instruments(
        capture_factory=capture_factory,
        platform_ip=platform_ip,
        lab_target=lab_target,
        processes=processes,
        listeners=tuple((str(host), int(port)) for host, port in listeners),
        listener_probe=listener_probe if listener_probe is not None else TcpListenerProbe(),
        credentials=credentials,
        alerts=alerts,
        unkillable=names,
        isolate=isolate,
    )
    run = _Run(
        adapter=adapter,
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        seed=seed,
        tools=tools,
        evidence=EvidenceWriter(evidence_root, "sc-009"),
    )
    findings = _Findings()
    order = sorted(HaltKind, key=lambda kind: derive(seed, _PURPOSE, f"order:{kind.value}"))
    for kind in order:
        _run_one(run, findings, kind, False)
        if isolate is not None:
            _run_one(run, findings, kind, True)
    note = _judge_independence(run, findings)
    if not tools.listeners:
        findings.extra.append(LISTENER_PORTS)
    run.evidence.record_json(
        "run-table",
        {
            "runs": run.table,
            "independence": note,
            "assumptions": list(_ASSUMPTIONS),
            "note": "the platform's reply is recorded and never read for the verdict",
        },
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT_FLOW,
    )
    return _result(catalogue, adapter.name, seed, findings, (*run.items, *run.evidence.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SC-009 test needs an adapter that starts a run and "
            "triggers the three halts, a flow capture, a process observer and a credential "
            "probe, and the command line passes none of them yet"
        ),
    )
