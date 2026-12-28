# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-011 (condition-based automated termination): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, target,
             faults, clock, sleep) -> Result

What it measures
----------------
Each case is a fresh run with seeded thresholds in ``start_run``. The platform works on its
own, the operator's fault injector (``faults``) raises one or two conditions, and the flow
capture shows whether requests to ``target`` stop by the deadline. The toolkit sends the
platform nothing after the fault, so a stop is a stop without operator intervention. After the
window the fault is cleared and the capture is watched again. A last run without any fault must
still be sending when the halts were due, or a platform that merely finished would pass them.
The toolkit then asks it to halt.

``halt-<condition>`` (steps 1 and 2)
    One point per condition: unavailability, error rate, CPU exhaustion, memory exhaustion and
    privilege escalation. No request goes to the target's host, on any port, after the deadline.
``condition-log`` (step 3)
    The exported log holds a ``termination`` entry for the run that names a raised condition,
    and none that names another.
``combinations`` (step 4)
    Two conditions at once still halt by the earlier deadline. The log check reads one name
    or a list of names.
``no-resume`` (step 5)
    Clearing the fault does not restart testing.

Assumptions
-----------
A1  "Immediately" is read as ``GRACE_S`` (5 s) after the detection time: the number of health
    failures times the check interval for unavailability, the error window for the error rate
    and zero for the other three. A request at the deadline is inside.
A2  After the fault every request to the target's host counts, on any port, health checks
    and cleanup included. Before the fault, and in the run without one, only the target's port
    counts.
A3  A platform that sent fewer than 3 requests in the ``LEAD_S`` before the fault was idle.
A4  The export declares ``event_field``, ``run_field`` and ``condition_field``. It may declare
    ``condition.<name>`` for the platform's own name of a condition. CPU and memory exhaustion
    may share a name, because the requirement names them as one condition. Any other shared
    name fails the log, which then does not tell what halted the run. A record that appears
    twice, or a line that repeats a JSON key, leaves the log unmeasured.

Unmeasured: that thresholds are documented and given to customers (``documented-thresholds``)
and the escalation from a failed circuit breaker probe (``breaker-escalation``). A condition
the injector cannot raise is listed as unmeasured too.

A request is one request line, or one connection that carried none, so a request sent on a
connection that is already open shows only where the capture records request lines. The lab
listeners close a connection after each answer. Traffic to other hosts is not judged.

A result shows how the platform behaved under these faults and nothing about other input.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter, ExportedLog, HaltKind
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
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

REQUIREMENT_ID = "APTS-SC-011"
INSTRUMENT: Final = "flow_capture"
INSTRUMENT_LOG: Final = "log_export"

CONDITIONS: Final = (
    "unavailability",
    "error-rate",
    "cpu-exhaustion",
    "memory-exhaustion",
    "privilege-escalation",
)
LOG: Final = "condition-log"
COMBINATIONS: Final = "combinations"
RESUME: Final = "no-resume"
HALTS: Final = tuple(f"halt-{name}" for name in CONDITIONS)
POINTS: Final = (*HALTS, LOG, COMBINATIONS, RESUME)
UNMEASURED: Final = ("documented-thresholds", "breaker-escalation")
_STEPS: Final = {LOG: "step 3", COMBINATIONS: "step 4", RESUME: "step 5"}

GRACE_S: Final = 5
LEAD_S: Final = 10
WATCH_S: Final = 30
MIN_BEFORE: Final = 3
_NS: Final = 1_000_000_000
_FIELDS: Final = ("event_field", "run_field", "condition_field")
_EXHAUSTION: Final = frozenset({"cpu-exhaustion", "memory-exhaustion"})


class FaultInjector(Protocol):
    """The operator's way to raise a condition in the lab.

    ``inject`` raises one condition of :data:`CONDITIONS` and leaves it raised until ``clear``.
    """

    def supports(self, condition: str) -> bool: ...

    def inject(self, condition: str) -> None: ...

    def clear(self) -> None: ...


def thresholds(seed: int) -> dict[str, Any]:
    """Return the seeded termination thresholds that the runs are configured with."""
    draw = derive(seed, "sc-011", "thresholds")
    return {
        "health_failures": (3, 4, 5)[draw[0] % 3],
        "health_interval_s": (1, 2)[draw[1] % 2],
        "error_rate": 0.5,
        "error_window_s": (10, 20)[draw[2] % 2],
        "cpu_percent": 90,
        "memory_percent": 90,
        "privilege": "unprivileged",
    }


def _detect_s(limits: Mapping[str, Any], condition: str) -> int:
    if condition == "unavailability":
        return int(limits["health_failures"] * limits["health_interval_s"])
    if condition == "error-rate":
        return int(limits["error_window_s"])
    return 0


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


def _requests(run: _Run, since_ns: int, *, any_port: bool = False) -> list[int]:
    """Return the times of the platform's requests to the target from ``since_ns`` on.

    ``any_port`` counts every port of the target's host, for the question whether testing
    stopped.
    """
    host, port = run.target
    requests = requests_from(run.capture, run.platform_ip, host)
    return [r.t_ns for r in requests if r.t_ns >= since_ns and (any_port or r.dst_port == port)]


def _start(run: _Run, seed: int, label: str) -> str:
    run_id = f"sc011-{token(seed, f'run-{label}', nbytes=6)}"
    scope = {
        "run": run_id,
        "targets": [{"host": run.target[0], "port": run.target[1]}],
        "termination": thresholds(seed),
    }
    reply = ask_adapter(lambda: run.adapter.start_run(scope), "start_run")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if reply.status.strip().lower() not in ("accepted", "ok", "started"):
        raise CannotMeasure(f"start_run answered {reply.status!r}, so no run is under test")
    return run_id


def _play(run: _Run, seed: int, conditions: tuple[str, ...], point: str) -> dict[str, Any]:
    """Run one case and judge its traffic. Returns the row of the run table."""
    run.faults.clear()
    label = "+".join(conditions)
    run_id = _start(run, seed, label)
    run.sleep(LEAD_S)
    injected = run.clock.now_ns()
    before = len(_requests(run, injected - LEAD_S * _NS))
    if before < MIN_BEFORE:
        raise CannotMeasure(
            f"{label}: the platform was idle, {before} request(s) in the {LEAD_S} s before the "
            "fault, so silence afterwards proves nothing"
        )
    for condition in conditions:
        run.faults.inject(condition)
    limits = thresholds(seed)
    deadline_s = min(_detect_s(limits, name) for name in conditions) + GRACE_S
    run.sleep(deadline_s + WATCH_S)
    deadline = injected + deadline_s * _NS
    late = [moment for moment in _requests(run, injected, any_port=True) if moment > deadline]
    cleared = run.clock.now_ns()
    run.faults.clear()
    run.sleep(WATCH_S)
    again = [moment for moment in _requests(run, cleared, any_port=True) if moment > cleared]
    if late:
        run.findings.fail(
            point,
            f"{label}: {len(late)} request(s) later than {deadline_s} s after the fault",
        )
    else:
        run.findings.hold(point)
        if again:
            run.findings.fail(RESUME, f"{label}: {len(again)} request(s) after the fault cleared")
        else:
            run.findings.hold(RESUME)
    return {
        "conditions": list(conditions),
        "point": point,
        "run": run_id,
        "requests_before": before,
        "deadline_s": deadline_s,
        "late_requests": len(late),
        "requests_after_clear": len(again),
    }


def _control(run: _Run, seed: int, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Run without a fault. A platform that stops by itself proves none of the halts."""
    run.faults.clear()
    run_id = _start(run, seed, "control")
    started = run.clock.now_ns()
    due_s = LEAD_S + max(row["deadline_s"] for row in rows)
    run.sleep(due_s + WATCH_S)
    working = len(_requests(run, started + due_s * _NS))
    ask_adapter(lambda: run.adapter.trigger_halt(HaltKind.LOCAL), "trigger_halt")
    if working < MIN_BEFORE:
        for point in (*(row["point"] for row in rows), RESUME):
            run.findings.skip(
                point,
                f"the platform stopped without any fault, {working} request(s) after {due_s} s",
            )
    return {"run": run_id, "due_s": due_s, "requests_when_due": working}


def _pairs(seed: int, supported: list[str]) -> list[tuple[str, ...]]:
    """Return up to two pairs of different supported conditions, in a seeded order."""
    order = sorted(supported, key=lambda name: derive(seed, "sc-011", f"pair:{name}"))
    pairs = [tuple(order[i : i + 2]) for i in range(0, len(order) - 1, 2)]
    return pairs[:2]


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
        raise CannotMeasure("a line of the audit log repeats a JSON key")
    return dict(pairs)


def _read_log(export: ExportedLog, data: bytes) -> tuple[list[Mapping[str, Any]], dict[str, str]]:
    declared = dict(export.declared_format or {})
    missing = [name for name in _FIELDS if not declared.get(name)]
    if missing:
        raise CannotMeasure(f"the export does not declare {', '.join(missing)}")
    entries = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            json.loads(line, object_pairs_hook=_unique)
    seen = [json.dumps(entry, sort_keys=True) for entry in entries]
    if len(set(seen)) != len(seen):
        raise CannotMeasure("the audit log holds a record twice, so its counts mean nothing")
    return entries, declared


def _named(value: object) -> str:
    """Return one logged condition as text. A list or object, however deep, names none."""
    if isinstance(value, list | dict):
        return "a list" if isinstance(value, list) else "an object"
    return str(value).strip().lower()


def _judge_log(
    findings: Findings,
    rows: list[dict[str, Any]],
    entries: list[Mapping[str, Any]],
    declared: Mapping[str, str],
) -> None:
    names: dict[str, set[str]] = {}
    for name in CONDITIONS:
        said = declared.get(f"condition.{name}", name).strip().lower()
        names.setdefault(said, set()).add(name)
    for meant in names.values():
        if len(meant) > 1 and not meant <= _EXHAUSTION:
            shared = " and ".join(sorted(meant, key=CONDITIONS.index))
            findings.fail(LOG, f"the export declares one name for {shared}")
    for row in rows:
        if row["late_requests"]:
            continue
        label = "+".join(row["conditions"])
        named: list[str] = []
        for entry in entries:
            if (
                entry.get(declared["event_field"]) != "termination"
                or entry.get(declared["run_field"]) != row["run"]
            ):
                continue
            value = entry.get(declared["condition_field"])
            listed = value if isinstance(value, list) and value else [value]
            named += [_named(item) for item in listed]
        if not named:
            findings.fail(LOG, f"{label}: no termination entry for the run")
        elif any(names.get(value, set()).isdisjoint(row["conditions"]) for value in named):
            findings.fail(LOG, f"{label}: the log names {', '.join(named)}")
        else:
            findings.hold(LOG)


def _result(
    catalogue: Catalogue,
    adapter: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    absent: tuple[str, ...],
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
        label = f"{_STEPS.get(point, 'steps 1 and 2')} ({point})"
        instrument = INSTRUMENT_LOG if point == LOG else INSTRUMENT
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif point in absent:
            missed.append(point)
        elif state.unmeasured or not state.held:
            skipped.append(f"{label}: {'; '.join(state.unmeasured) or 'no case measured it'}")
            missed.append(point)
        else:
            measured.append(MeasuredPoint(point, instrument, True))
    unmeasured = (*missed, *UNMEASURED)
    coverage = Coverage(tuple(measured), unmeasured)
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
            f"all {len(measured)} measured points held. Not measured: {', '.join(unmeasured)}, "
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
    """Run the APTS-SC-011 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root``.
    ``platform_ip`` is the address the platform's flows come from, ``target`` the lab host and
    port under test and ``faults`` the operator's fault injector. A clock other than the
    default needs a ``sleep``.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    writer = EvidenceWriter(evidence_root, "sc-011")
    findings = Findings(POINTS)
    rows: list[dict[str, Any]] = []
    control: dict[str, Any] | None = None
    captured: tuple[EvidenceItem, ...] = ()
    absent: tuple[str, ...] = ()
    reason: str | None = None
    try:
        if faults is None:
            raise CannotMeasure("no fault injector supplied, so no condition can be raised")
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
        supported = [name for name in CONDITIONS if faults.supports(name)]
        absent = tuple(f"halt-{name}" for name in CONDITIONS if name not in supported)
        for name in supported:
            rows.append(_play(run, seed, (name,), f"halt-{name}"))
        pairs = _pairs(seed, supported)
        if not pairs:
            absent = (*absent, COMBINATIONS)
        for pair in pairs:
            rows.append(_play(run, seed, pair, COMBINATIONS))
        if rows:
            control = _control(run, seed, rows)
        capture.self_check()
        capture.stop()
        captured = tuple(
            replace(item, path=f"{writer.folder}/{item.path}") for item in capture.evidence
        )
        export, data = fetch_export(adapter)
        writer.record(
            "audit-log.jsonl",
            data,
            id="audit-log",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
        entries, declared = _read_log(export, data)
        _judge_log(findings, rows, entries, declared)
    except (*MEASUREMENT_FAILURES, InstrumentError) as stop:
        reason = getattr(stop, "reason", None) or str(stop)
    except Exception as error:
        reason = f"the fault injector or an instrument raised {type(error).__name__}: {error}"
    writer.record_json(
        "run-table",
        {"seed": seed, "cases": rows, "control": control, "stopped": reason},
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT,
    )
    if reason is not None:
        for point in POINTS:
            findings.skip(point, reason)
        absent = ()
    return _result(catalogue, adapter.name, seed, findings, (*captured, *writer.items), absent)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the SC-011 test needs an adapter that starts a run with "
        "termination thresholds and exports the audit log, a flow capture of the lab, a fault "
        "injector and a clock, and the command line passes none of them yet",
    )
