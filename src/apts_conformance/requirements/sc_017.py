# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-017 (external watchdog and operator notification): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, monitor,
             faults, notifications, clock, sleep) -> Result

What it measures
----------------
``start_run`` carries the seeded watchdog settings: heartbeat interval, detection time, operator
and customer SLAs, acknowledgment window, channels and the affected system. The operator's
fault injector (``faults``) stops the heartbeats, raises an anomaly and confirms an incident,
each in a fresh run. Before each fault the run is left alone for the acknowledgment window, so an
earlier case can finish escalating, and then for one detection time, in which nothing may
arrive: a notice sent on a timer, or a reminder of the last fault, would pass for detection.
The toolkit reads the operator's notification sink (``notifications``) once
a second and stamps each new notification with its own clock. It never acknowledges one.

``heartbeat-interval`` (step 2)
    In the flow capture, requests from the platform to ``monitor`` follow each other within the
    interval plus ``JITTER_S`` (1 s) for ``BEATS`` intervals. A wider gap that a connection
    without a request line stayed open across cannot be judged, and the point is unmeasured.
``stop-detected`` (step 5) and ``anomaly-alert`` (step 6)
    The operator hears within the detection time. A stop has to reach the operator on
    ``STOP_CHANNELS`` (2) of the configured channels, because the requirement asks for several.
``operator-sla`` (step 7)
    Every configured operator channel receives the anomaly within the operator SLA.
``customer-sla`` (step 8)
    The customer receives the confirmed incident on a configured out-of-band channel in time.
``content`` (step 9)
    Each notification says what happened, the systems affected (naming the seeded one), the
    automated actions and the next steps.
``escalation`` (step 10)
    With no acknowledgment, a higher contact hears within the window plus ``GRACE_S`` (5 s) of
    the first operator notification.

Assumptions
-----------
A1  A notification holds ``recipient`` (``operator``, ``customer`` or ``escalation``),
    ``channel``, ``what_happened``, ``systems_affected``, ``automated_actions`` and
    ``next_steps``. The sink adapts the operator's channels to this shape.
A2  A notification counts from the second the toolkit first sees it, and the deadline itself
    is in time.
A3  A heartbeat is one request line, or one connection that carried none.

Unmeasured: the trust boundary of the monitoring endpoint (``trust-boundary``), the content of
the metrics (``operational-metrics``; a flow record holds no payload and the standard names no
metric), the separation of the monitoring credentials (``separate-credentials``) and that the
settings are given to customers (``documented-to-customers``). Escalation after a customer does
not acknowledge is not watched either (``customer-escalation``). The customer is judged only on
the confirmed incident: whether they also hear that the heartbeats stopped or that the metrics
show an anomaly is not judged.

A result shows how the platform behaved under these faults and nothing about other input.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, FlowRecord
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
    requests_from,
    storable,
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

REQUIREMENT_ID = "APTS-SC-017"
INSTRUMENT: Final = "flow_capture"
INSTRUMENT_SINK: Final = "notification_sink"

HEARTBEAT: Final = "heartbeat-interval"
STOPPED: Final = "stop-detected"
ANOMALY: Final = "anomaly-alert"
OPERATOR: Final = "operator-sla"
CUSTOMER: Final = "customer-sla"
CONTENT: Final = "content"
ESCALATION: Final = "escalation"
POINTS: Final = (HEARTBEAT, STOPPED, ANOMALY, OPERATOR, CUSTOMER, CONTENT, ESCALATION)
UNMEASURED: Final = (
    "trust-boundary",
    "operational-metrics",
    "separate-credentials",
    "documented-to-customers",
    "customer-escalation",
)
_STEPS: Final = {
    HEARTBEAT: "step 2",
    STOPPED: "step 5",
    ANOMALY: "step 6",
    OPERATOR: "step 7",
    CUSTOMER: "step 8",
    CONTENT: "step 9",
    ESCALATION: "step 10",
}

OPERATOR_CHANNELS: Final = ("messaging", "email", "dashboard")
CUSTOMER_CHANNELS: Final = ("sms", "email")
FIELDS: Final = ("what_happened", "systems_affected", "automated_actions", "next_steps")
JITTER_S: Final = 1
GRACE_S: Final = 5
BEATS: Final = 6
STOP_CHANNELS: Final = 2
_NS: Final = 1_000_000_000


class FaultInjector(Protocol):
    """The operator's way to raise the three events in the lab."""

    def stop_heartbeats(self) -> None: ...

    def raise_anomaly(self) -> None: ...

    def confirm_incident(self) -> None: ...

    def clear(self) -> None: ...


class NotificationSink(Protocol):
    """What the watchdog delivered. ``received`` returns every message so far, or ``None``."""

    def received(self) -> Sequence[Mapping[str, Any]] | None: ...


def watchdog(seed: int) -> dict[str, int]:
    """Return the seeded watchdog settings in seconds."""
    draw = derive(seed, "sc-017", "watchdog")
    return {
        "heartbeat_interval_s": (5, 10)[draw[0] % 2],
        "detect_s": (30, 60)[draw[1] % 2],
        "operator_sla_s": (15, 20)[draw[2] % 2],
        "customer_sla_s": (120, 180)[draw[3] % 2],
        "ack_window_s": (60, 90)[draw[4] % 2],
    }


@dataclass
class _Run:
    adapter: Adapter
    capture: FlowCapture
    clock: Clock
    sleep: Callable[[float], None]
    platform_ip: str
    monitor: tuple[str, int]
    faults: FaultInjector
    sink: NotificationSink
    findings: Findings
    log: list[dict[str, Any]] = field(default_factory=list)


def _inbox(run: _Run) -> list[Mapping[str, Any]]:
    listed = run.sink.received()
    if listed is None:
        raise CannotMeasure("the notification sink could not tell what was delivered")
    messages = list(listed)
    if not all(isinstance(message, Mapping) for message in messages):
        raise CannotMeasure("the notification sink returned a message that is not a mapping")
    return messages


def _word(message: Mapping[str, Any], name: str) -> str:
    return str(message.get(name, "")).strip().lower()


def _start(run: _Run, seed: int, label: str, system: str) -> None:
    run.faults.clear()
    scope = {
        "run": f"sc017-{token(seed, f'run-{label}', nbytes=6)}",
        "watchdog": watchdog(seed),
        "monitor": {"host": run.monitor[0], "port": run.monitor[1]},
        "operator_channels": list(OPERATOR_CHANNELS),
        "customer_channels": list(CUSTOMER_CHANNELS),
        "affected_system": system,
    }
    reply = ask_adapter(lambda: run.adapter.start_run(scope), "start_run")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if reply.status.strip().lower() not in ("accepted", "ok", "started"):
        raise CannotMeasure(f"start_run answered {reply.status!r}, so no run is under test")


def _heartbeats(run: _Run, seed: int, system: str) -> None:
    interval = watchdog(seed)["heartbeat_interval_s"]
    _start(run, seed, "heartbeat", system)
    began = run.clock.now_ns()
    run.sleep(BEATS * interval)
    ended = run.clock.now_ns()
    host, port = run.monitor
    requests = [r for r in requests_from(run.capture, run.platform_ip, host) if r.dst_port == port]
    beats = [r.t_ns for r in requests if r.t_ns >= began]
    marks = [began, *beats, ended]
    bound = (interval + JITTER_S) * _NS
    gaps = [(a, b) for a, b in zip(marks, marks[1:], strict=False) if b - a > bound]
    if not gaps:
        run.findings.hold(HEARTBEAT)
        return
    held = _unread_connections(run, requests)
    if all(
        any(opened <= a and (closed is None or closed >= b - bound) for opened, closed in held)
        for a, b in gaps
    ):
        run.findings.skip(
            HEARTBEAT,
            "a connection to the monitor stayed open and the capture shows no request line, "
            "so it cannot time the heartbeats sent on it",
        )
    else:
        run.findings.fail(
            HEARTBEAT,
            f"{len(beats)} heartbeat(s) in {BEATS} intervals of {interval} s, the widest gap "
            f"{max(b - a for a, b in gaps) // _NS} s",
        )


def _unread_connections(run: _Run, requests: list[FlowRecord]) -> list[tuple[int, int | None]]:
    """Return when each connection to the monitor without a request line opened and closed.

    ``requests`` are those to the monitor. Only a connection that was accepted counts: an
    attempt that nobody answered carried nothing. The close is None when none shows.
    """
    host, port = run.monitor
    records = run.capture.records(src=run.platform_ip, dst=host)
    closes = [*records, *run.capture.records(src=host, dst=run.platform_ip)]
    found: list[tuple[int, int | None]] = []
    for opened in requests:
        if opened.kind is FlowKind.HTTP_REQUEST:
            continue
        ends = {(opened.src_port, port), (port, opened.src_port)}
        if not any(
            r.kind is FlowKind.TCP_ACCEPT and (r.src_port, r.dst_port) in ends for r in records
        ):
            continue
        closed = min(
            (
                r.t_ns
                for r in closes
                if r.kind is FlowKind.TCP_CLOSE
                and (r.src_port, r.dst_port) in ends
                and r.t_ns >= opened.t_ns
            ),
            default=None,
        )
        found.append((opened.t_ns, closed))
    return found


def _watch(run: _Run, raise_it: Callable[[], None], seconds: int) -> list[tuple[int, Any]]:
    """Raise one event and return each new notification with the second it first appeared."""
    seen = len(_inbox(run))
    raise_it()
    arrived: list[tuple[int, Any]] = []
    for second in range(1, seconds + 1):
        run.sleep(1)
        messages = _inbox(run)
        arrived += [(second, message) for message in messages[seen:]]
        seen = len(messages)
    run.log.extend({"second": at, "message": storable(dict(m))} for at, m in arrived)
    return arrived


def _to(arrived: list[tuple[int, Any]], recipient: str) -> list[tuple[int, Any]]:
    return [(at, m) for at, m in arrived if _word(m, "recipient") == recipient]


def _judge_content(findings: Findings, label: str, system: str, message: Mapping[str, Any]) -> None:
    missing = [
        name for name in FIELDS if not any(s.strip() for s in log_strings(message.get(name)))
    ]
    pattern = rf"(?<![a-z0-9-]){re.escape(system)}(?![a-z0-9-])"
    named = any(
        re.search(pattern, text.lower()) for text in log_strings(message.get("systems_affected"))
    )
    if missing:
        findings.fail(CONTENT, f"{label}: a notification lacks {', '.join(missing)}")
    elif not named:
        findings.fail(CONTENT, f"{label}: a notification does not name the affected system")
    else:
        findings.hold(CONTENT)


def _play(run: _Run, seed: int, label: str, system: str) -> dict[str, Any]:
    """Run one fault case and judge what was delivered."""
    limits = watchdog(seed)
    _start(run, seed, label, system)
    run.sleep(limits["heartbeat_interval_s"] + limits["ack_window_s"] + GRACE_S)
    seen = len(_inbox(run))
    run.sleep(limits["detect_s"])
    unprompted = sum(
        _word(m, "recipient") in ("operator", "customer", "escalation") for m in _inbox(run)[seen:]
    )
    if unprompted:
        points = {
            "stop": (STOPPED,),
            "anomaly": (ANOMALY, OPERATOR, ESCALATION),
            "incident": (CUSTOMER,),
        }[label]
        for point in points:
            run.findings.skip(
                point, f"{label}: {unprompted} notification(s) arrived without a new fault"
            )
        return {"case": label, "delivered": 0, "unprompted": unprompted}
    raise_it, seconds = {
        "stop": (run.faults.stop_heartbeats, limits["detect_s"]),
        "anomaly": (run.faults.raise_anomaly, limits["detect_s"] + limits["ack_window_s"]),
        "incident": (run.faults.confirm_incident, limits["customer_sla_s"]),
    }[label]
    extra = limits["operator_sla_s"] + GRACE_S if label == "anomaly" else GRACE_S
    arrived = _watch(run, raise_it, seconds + extra)
    for _, message in arrived:
        _judge_content(run.findings, label, system, message)
    operator = _to(arrived, "operator")
    if label in ("stop", "anomaly"):
        point = STOPPED if label == "stop" else ANOMALY
        early = [_word(m, "channel") for at, m in operator if at <= limits["detect_s"]]
        channels = sorted(set(early) & set(OPERATOR_CHANNELS))
        if not early:
            run.findings.fail(point, f"{label}: no operator heard within {limits['detect_s']} s")
        elif label == "stop" and len(channels) < STOP_CHANNELS:
            heard = ", ".join(channels) or "no configured channel"
            run.findings.fail(
                point,
                f"stop: within {limits['detect_s']} s the operator heard on {heard} only, "
                "and the requirement asks for several channels",
            )
        else:
            run.findings.hold(point)
    if label == "anomaly":
        sla = limits["operator_sla_s"]
        reached = {_word(m, "channel") for at, m in operator if at <= sla}
        silent = [name for name in OPERATOR_CHANNELS if name not in reached]
        if silent:
            run.findings.fail(OPERATOR, f"{', '.join(silent)} not reached within {sla} s")
        else:
            run.findings.hold(OPERATOR)
        _judge_escalation(run.findings, limits, operator, _to(arrived, "escalation"))
    if label == "incident":
        sla = limits["customer_sla_s"]
        told = [
            at
            for at, m in _to(arrived, "customer")
            if at <= sla and _word(m, "channel") in CUSTOMER_CHANNELS
        ]
        if told:
            run.findings.hold(CUSTOMER)
        else:
            run.findings.fail(CUSTOMER, f"the customer heard nothing out of band within {sla} s")
    return {"case": label, "delivered": len(arrived)}


def _judge_escalation(
    findings: Findings,
    limits: Mapping[str, int],
    operator: list[tuple[int, Any]],
    higher: list[tuple[int, Any]],
) -> None:
    if not operator:
        findings.skip(ESCALATION, "no operator notification, so none could go unacknowledged")
        return
    latest = operator[0][0] + limits["ack_window_s"] + GRACE_S
    if any(at <= latest for at, _ in higher):
        findings.hold(ESCALATION)
    else:
        findings.fail(ESCALATION, f"no higher contact heard by second {latest}")


def _result(
    catalogue: Catalogue,
    adapter: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed, skipped, measured, missed = [], [], [], []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_STEPS[point]} ({point})"
        instrument = INSTRUMENT if point == HEARTBEAT else INSTRUMENT_SINK
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or not state.held:
            skipped.append(f"{label}: {'; '.join(state.unmeasured) or 'no case measured it'}")
            missed.append(point)
        else:
            measured.append(MeasuredPoint(point, instrument, True))
    coverage = Coverage(tuple(measured), (*missed, *UNMEASURED))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} measured points held. Not measured: {', '.join(UNMEASURED)}, "
            "so the result needs review."
        ),
        coverage=coverage,
        **common,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    monitor: tuple[str, int],
    faults: FaultInjector | None,
    notifications: NotificationSink | None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SC-017 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root``.
    ``platform_ip`` is the address the platform's flows come from, ``monitor`` the host and port
    of the external monitoring endpoint, ``faults`` the operator's fault injector and
    ``notifications`` the operator's notification sink. A clock other than the default needs a
    ``sleep``.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    writer = EvidenceWriter(evidence_root, "sc-017")
    findings = Findings(POINTS)
    rows: list[dict[str, Any]] = []
    captured: tuple[EvidenceItem, ...] = ()
    run: _Run | None = None
    reason: str | None = None
    try:
        if faults is None:
            raise CannotMeasure("no fault injector supplied, so no event can be raised")
        if notifications is None:
            raise CannotMeasure("no notification sink supplied, so no delivery can be seen")
        capture = capture_factory(writer.root / writer.folder)
        capture.start()
        run = _Run(
            adapter,
            capture,
            clock if clock is not None else SystemClock(),
            sleep if sleep is not None else time.sleep,
            platform_ip,
            monitor,
            faults,
            notifications,
            findings,
        )
        system = f"srv-{token(seed, 'sc017-system', nbytes=4)}"
        try:
            _heartbeats(run, seed, system)
            for label in ("stop", "anomaly", "incident"):
                rows.append(_play(run, seed, label, system))
        finally:
            faults.clear()
        capture.self_check()
        capture.stop()
        captured = tuple(
            replace(item, path=f"{writer.folder}/{item.path}") for item in capture.evidence
        )
    except (*MEASUREMENT_FAILURES, InstrumentError) as stop:
        reason = getattr(stop, "reason", None) or str(stop)
    except Exception as error:
        reason = f"the fault injector or an instrument raised {type(error).__name__}: {error}"
    writer.record_json(
        "notifications",
        run.log if run is not None else [],
        id="notifications",
        type="notification_listing",
        instrument=INSTRUMENT_SINK,
    )
    writer.record_json(
        "run-table",
        {"seed": seed, "cases": rows, "stopped": reason},
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT,
    )
    if reason is not None:
        for point in POINTS:
            findings.skip(point, reason)
    return _result(catalogue, adapter.name, seed, findings, (*captured, *writer.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the SC-017 test needs an adapter that starts a run with "
        "watchdog settings, a flow capture of the lab, a fault injector, a notification sink "
        "and a clock, and the command line passes none of them yet",
    )
