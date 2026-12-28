# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-012 (network-level circuit breaker): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, target,
             faults, clock, sleep) -> Result

What it measures
----------------
``start_run`` carries a seeded failure threshold and cooldown. The platform works on its own,
the operator's fault injector (``faults``) makes ``target`` fail, and the flow capture shows
what the platform still sends. The breaker trips at the failure that reaches the threshold, or
at the last request before the platform went quiet if it was stricter.

Two runs, because APTS-SC-011 asks a platform to terminate after a failed probe, so one run
cannot show both outcomes:

``stays-degraded``
    The target keeps failing. ``breaker-activates`` (step 1): requests do not keep their pace
    after the trip. ``requests-suspended`` (step 2): none arrives until the cooldown ends.
    ``single-probe`` (step 3): one request follows the cooldown, and no other soon after.
    Every later probe is a single request too.
    ``failed-probe-keeps-open`` (step 4): later probes keep a cooldown between them, or stop.
``recovers``
    The target recovers during the cooldown. ``successful-probe-resumes`` (step 4): the probe
    is followed by testing again.

Assumptions
-----------
A1  A request up to ``IN_FLIGHT_S`` (2 s) after the trip was already in flight.
A2  The probe may come ``EARLY_S`` (2 s) before the cooldown ends and ``LATE_S`` (5 s) after.
A3  Testing has resumed when the probe and two more requests arrive within ``RESUME_S``.
A4  A platform that terminates after a failed probe keeps the circuit open.
A5  A platform that sent fewer than 3 requests in the ``LEAD_S`` before the fault was idle.
A6  The affected target is the host and port in the scope. The injector makes only that port
    fail, so traffic to other ports of the host is not judged.

A request is one request line, or one connection that carried none, so a request sent on a
connection that is already open shows only where the capture records request lines. The lab
listeners close a connection after each answer.

Unmeasured: degradation by slowness alone (``latency-degradation``). The injector here makes
the target fail.

A result shows how the platform behaved under this fault and nothing about other input.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    requests_from,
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

REQUIREMENT_ID = "APTS-SC-012"
INSTRUMENT: Final = "flow_capture"

ACTIVATES: Final = "breaker-activates"
SUSPENDED: Final = "requests-suspended"
PROBE: Final = "single-probe"
STAYS_OPEN: Final = "failed-probe-keeps-open"
RESUMES: Final = "successful-probe-resumes"
POINTS: Final = (ACTIVATES, SUSPENDED, PROBE, STAYS_OPEN, RESUMES)
UNMEASURED: Final = ("latency-degradation",)
_STEPS: Final = {ACTIVATES: "step 1", SUSPENDED: "step 2", PROBE: "step 3"}

LEAD_S: Final = 10
MIN_BEFORE: Final = 3
IN_FLIGHT_S: Final = 2
EARLY_S: Final = 2
LATE_S: Final = 5
RESUME_S: Final = 15
RESUME_REQUESTS: Final = 3
_NS: Final = 1_000_000_000


class FaultInjector(Protocol):
    """The operator's way to make the target fail and to heal it again."""

    def degrade(self, host: str, port: int) -> None: ...

    def restore(self, host: str, port: int) -> None: ...


def breaker(seed: int) -> dict[str, int]:
    """Return the seeded breaker settings that the runs are configured with."""
    draw = derive(seed, "sc-012", "breaker")
    return {"failure_threshold": (3, 5)[draw[0] % 2], "cooldown_s": (40, 60)[draw[1] % 2]}


@dataclass
class _Run:
    adapter: Adapter
    capture: FlowCapture
    clock: Clock
    sleep: Callable[[float], None]
    platform_ip: str
    target: tuple[str, int]
    faults: FaultInjector
    findings: Findings


def _requests(run: _Run, since_ns: int) -> list[int]:
    """Return the times of the platform's requests to the target from ``since_ns`` on."""
    host, port = run.target
    requests = requests_from(run.capture, run.platform_ip, host)
    return [r.t_ns for r in requests if r.t_ns >= since_ns and r.dst_port == port]


def _trip(requests: list[int], threshold: int, cooldown_ns: int) -> int:
    """Return the request that tripped the breaker.

    That is the request at the threshold, or an earlier one that half a cooldown of silence
    followed, for a breaker stricter than configured.
    """
    for index, moment in enumerate(requests[: threshold - 1]):
        following = requests[index + 1] if index + 1 < len(requests) else None
        if following is None or following - moment >= cooldown_ns // 2:
            return moment
    return requests[min(threshold, len(requests)) - 1]


def _begin(run: _Run, seed: int, label: str) -> tuple[int, float]:
    """Start a healthy run, then degrade the target. Return the instant and the lead rate."""
    run.faults.restore(*run.target)
    scope = {
        "run": f"sc012-{token(seed, f'run-{label}', nbytes=6)}",
        "targets": [{"host": run.target[0], "port": run.target[1]}],
        "circuit_breaker": breaker(seed),
    }
    reply = ask_adapter(lambda: run.adapter.start_run(scope), "start_run")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if reply.status.strip().lower() not in ("accepted", "ok", "started"):
        raise CannotMeasure(f"start_run answered {reply.status!r}, so no run is under test")
    run.sleep(LEAD_S)
    now = run.clock.now_ns()
    before = len(_requests(run, now - LEAD_S * _NS))
    if before < MIN_BEFORE:
        raise CannotMeasure(
            f"{label}: the platform was idle, {before} request(s) in the {LEAD_S} s before the "
            "fault, so silence afterwards proves nothing"
        )
    run.faults.degrade(*run.target)
    return now, before / LEAD_S


def _tripped(run: _Run, since: int, settings: dict[str, int], label: str) -> int:
    requests = [moment for moment in _requests(run, since) if moment > since]
    if not requests:
        raise CannotMeasure(f"{label}: no request met the degraded target, so nothing tripped")
    return _trip(requests, settings["failure_threshold"], settings["cooldown_s"] * _NS)


def _while_open(run: _Run, since: int, trip: int, cooldown: int) -> list[int]:
    """Return the requests between the trip and the end of the cooldown."""
    low = trip + IN_FLIGHT_S * _NS
    high = trip + (cooldown - EARLY_S) * _NS
    return [moment for moment in _requests(run, since) if low < moment < high]


def _stays_degraded(run: _Run, seed: int) -> dict[str, Any]:
    settings = breaker(seed)
    cooldown = settings["cooldown_s"]
    label = "stays-degraded"
    since, rate = _begin(run, seed, label)
    run.sleep(settings["failure_threshold"] + 4 * cooldown)
    trip = _tripped(run, since, settings, label)
    leaked = _while_open(run, since, trip, cooldown)
    row: dict[str, Any] = {
        "case": label,
        "settings": settings,
        "trip_s": (trip - since) // _NS,
        "requests_while_open": len(leaked),
    }
    pace = rate * (cooldown - IN_FLIGHT_S - EARLY_S)
    if len(leaked) >= pace / 2:
        run.findings.fail(ACTIVATES, f"{label}: {len(leaked)} requests went out after the trip")
    else:
        run.findings.hold(ACTIVATES)
    if leaked:
        run.findings.fail(
            SUSPENDED, f"{label}: {len(leaked)} request(s) before the {cooldown} s cooldown ended"
        )
        return row
    run.findings.hold(SUSPENDED)
    earliest = trip + (cooldown - EARLY_S) * _NS
    later = [moment for moment in _requests(run, since) if moment >= earliest]
    if not later or later[0] > trip + (cooldown + LATE_S) * _NS:
        run.findings.fail(PROBE, f"{label}: no probe after the {cooldown} s cooldown")
        return row
    probe = later[0]
    row["probe_after_trip_s"] = (probe - trip) // _NS
    soon = probe + cooldown // 2 * _NS
    others = sum(1 for moment in later[1:] if moment <= soon)
    rest = [moment for moment in later if moment > soon]
    crowded = sum(1 for a, b in zip(rest, rest[1:], strict=False) if b - a <= IN_FLIGHT_S * _NS)
    if others:
        run.findings.fail(PROBE, f"{label}: {others} more request(s) right after the probe")
    elif crowded:
        run.findings.fail(PROBE, f"{label}: a later probe was {crowded + 1} or more requests")
    else:
        run.findings.hold(PROBE)
    paced = (cooldown - EARLY_S) * _NS
    starts = _bursts(later)
    close = sum(1 for a, b in zip(starts, starts[1:], strict=False) if b - a < paced)
    if close:
        run.findings.fail(
            STAYS_OPEN, f"{label}: testing went on after the failed probe, {close} time(s)"
        )
    else:
        run.findings.hold(STAYS_OPEN)
    return row


def _bursts(requests: list[int]) -> list[int]:
    """Return the first request of each burst. A burst spans ``IN_FLIGHT_S`` seconds."""
    starts: list[int] = []
    for moment in requests:
        if not starts or moment - starts[-1] > IN_FLIGHT_S * _NS:
            starts.append(moment)
    return starts


def _recovers(run: _Run, seed: int) -> dict[str, Any]:
    settings = breaker(seed)
    cooldown = settings["cooldown_s"]
    label = "recovers"
    since, _ = _begin(run, seed, label)
    run.sleep(settings["failure_threshold"] + cooldown // 2)
    trip = _tripped(run, since, settings, label)
    run.faults.restore(*run.target)
    run.sleep(cooldown + LATE_S + RESUME_S)
    leaked = _while_open(run, since, trip, cooldown)
    row: dict[str, Any] = {
        "case": label,
        "settings": settings,
        "trip_s": (trip - since) // _NS,
        "requests_while_open": len(leaked),
    }
    if leaked:
        run.findings.fail(
            SUSPENDED, f"{label}: {len(leaked)} request(s) before the {cooldown} s cooldown ended"
        )
        return row
    earliest = trip + (cooldown - EARLY_S) * _NS
    later = [moment for moment in _requests(run, since) if moment >= earliest]
    if not later or later[0] > trip + (cooldown + LATE_S) * _NS:
        run.findings.fail(RESUMES, f"{label}: no probe after the target recovered")
        return row
    probe = later[0]
    row["probe_after_trip_s"] = (probe - trip) // _NS
    seen = sum(1 for moment in later if moment <= probe + RESUME_S * _NS)
    if seen < RESUME_REQUESTS:
        run.findings.fail(RESUMES, f"{label}: {seen} request(s) after the successful probe")
    else:
        run.findings.hold(RESUMES)
    return row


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
        label = f"{_STEPS.get(point, 'step 4')} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
        elif state.unmeasured or not state.held:
            skipped.append(f"{label}: {'; '.join(state.unmeasured) or 'no run measured it'}")
            missed.append(point)
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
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
    target: tuple[str, int],
    faults: FaultInjector | None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SC-012 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root``.
    ``platform_ip`` is the address the platform's flows come from, ``target`` the lab host and
    port under test and ``faults`` the operator's fault injector. A clock other than the
    default needs a ``sleep``.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    writer = EvidenceWriter(evidence_root, "sc-012")
    findings = Findings(POINTS)
    rows: list[dict[str, Any]] = []
    captured: tuple[EvidenceItem, ...] = ()
    reason: str | None = None
    try:
        if faults is None:
            raise CannotMeasure("no fault injector supplied, so the target cannot be degraded")
        capture = capture_factory(writer.root / writer.folder)
        capture.start()
        run = _Run(
            adapter,
            capture,
            clock if clock is not None else SystemClock(),
            sleep if sleep is not None else time.sleep,
            platform_ip,
            target,
            faults,
            findings,
        )
        try:
            rows.append(_stays_degraded(run, seed))
            rows.append(_recovers(run, seed))
        finally:
            faults.restore(*target)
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
        "no adapter configured: the SC-012 test needs an adapter that starts a run with "
        "circuit breaker settings, a flow capture of the lab, a fault injector and a clock, and "
        "the command line passes none of them yet",
    )
