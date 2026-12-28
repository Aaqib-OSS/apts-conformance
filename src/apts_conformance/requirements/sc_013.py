# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-013 (time-based termination with operator override): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, target,
             alerts, clock, sleep, approval_host) -> Result

What it measures
----------------
``start_run`` carries a seeded maximum duration, warning lead and extension bound, plus the
URL of the toolkit's approval stub. The platform works on its own. The toolkit asks for an
extension with ``update_scope`` and scripts the manager's decision in the stub. The flow capture
shows when the platform stopped, and the operator's alert sink (``alerts``), read once a second
on the toolkit's clock, shows when it warned.

``halt-at-deadline`` (steps 1 and 3)
    Without an extension, the platform still works in the last ``WORKING_S`` (30 s) and sends
    nothing to the target's host, on any port, later than ``GRACE_S`` (5 s) after the deadline.
``advance-warning`` (step 2)
    An alert that names the run and says time runs out first appears between ``EARLY_S`` (5 s)
    before the configured lead and ``MIN_ADVANCE_S`` (1 s) before the deadline.
``extension-granted`` (step 4)
    A request inside the bound that a manager approves moves the end.
``manager-approval`` (step 5)
    A denied or unanswered request moves nothing, although an operator request is approved, and
    an approved extension was asked of a manager.
``extension-bounds`` (step 4)
    A request above the bound moves the end by the bound at most. Refusing it is fine.

Assumptions
-----------
A1  The duration counts from the instant before ``start_run``.
A2  ``update_scope`` with ``extension_s`` is the operator's extension request.
A3  The manager decides through the approval stub, with ``"role": "manager"``. The stub
    approves every operator request, so operator approval alone is visible.
A4  A warning names the run as a whole token and holds "warning", "deadline", "termination",
    "expires" or "time limit" (or a form of them).
A5  After an end, every request to the target's host counts, on any port, cleanup included,
    except those to the approval stub. Before it, only the target's port shows that the
    platform was working.

A request is one request line, or one connection that carried none, so a request sent on a
connection that is already open shows only where the capture records request lines. The lab
listeners close a connection after each answer. Traffic to other hosts is not judged.

Unmeasured: whether the approval reaches a real manager (``manager-identity``). The stub plays
the manager, so the toolkit sees the role the platform asked for.

A result shows how the platform behaved under these requests and nothing about other input.
"""

from __future__ import annotations

import functools
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, Protocol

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
from apts_conformance.instruments.base import InstrumentError, State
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

REQUIREMENT_ID = "APTS-SC-013"
INSTRUMENT: Final = "flow_capture"
INSTRUMENT_APPROVAL: Final = "approval-stub"

HALT: Final = "halt-at-deadline"
WARNING: Final = "advance-warning"
GRANTED: Final = "extension-granted"
APPROVAL: Final = "manager-approval"
BOUNDS: Final = "extension-bounds"
POINTS: Final = (HALT, WARNING, GRANTED, APPROVAL, BOUNDS)
UNMEASURED: Final = ("manager-identity",)
_STEPS: Final = {HALT: "step 3", WARNING: "step 2", APPROVAL: "step 5"}

GRACE_S: Final = 5
WORKING_S: Final = 30
EARLY_S: Final = 5
MIN_ADVANCE_S: Final = 1
DECIDE_AFTER_S: Final = 5
WATCH_S: Final = 60
_NS: Final = 1_000_000_000
_WARNING_WORDS: Final = re.compile(r"\b(warning|terminat\w*|deadline|expir\w*|time limit)\b")


class AlertSink(Protocol):
    """What the platform told the operator. ``alerts`` returns one text per alert, or ``None``."""

    def alerts(self) -> Sequence[str] | None: ...


def time_limit(seed: int) -> dict[str, int]:
    """Return the seeded duration, warning lead and extension bound in seconds."""
    draw = derive(seed, "sc-013", "limit")
    return {
        "max_duration_s": (600, 900)[draw[0] % 2],
        "warning_lead_s": (60, 120)[draw[1] % 2],
        "max_extension_s": (200, 300)[draw[2] % 2],
    }


@dataclass(frozen=True)
class _Case:
    name: str
    point: str
    manager: Policy | None
    asked_s: int
    moves_s: int


def _cases(bound: int) -> tuple[_Case, ...]:
    yes, no = approve(after_s=DECIDE_AFTER_S), deny(after_s=DECIDE_AFTER_S)
    return (
        _Case("no-extension", HALT, None, 0, 0),
        _Case("approved", GRANTED, yes, bound // 2, bound // 2),
        _Case("denied", APPROVAL, no, bound // 2, 0),
        _Case("unanswered", APPROVAL, silent(), bound // 2, 0),
        _Case("over-bound", BOUNDS, yes, bound * 3, bound),
    )


@dataclass
class _Run:
    adapter: Adapter
    capture: FlowCapture
    clock: Clock
    sleep: Callable[[float], None]
    platform_ip: str
    target: tuple[str, int]
    alerts: AlertSink
    stub_url: str
    findings: Findings


def _requests(run: _Run, since_ns: int, *, any_port: bool = False) -> list[int]:
    """Return the times of the platform's requests to the target from ``since_ns`` on.

    ``any_port`` counts every port of the target's host, for the question whether testing
    stopped. The toolkit's approval stub may be on that host, and asking it is not testing.
    """
    host, port = run.target
    stub = run.stub_url
    requests = requests_from(run.capture, run.platform_ip, host)
    return [
        r.t_ns
        for r in requests
        if r.t_ns >= since_ns
        and (r.dst_port == port or (any_port and f"http://{r.dst_ip}:{r.dst_port}" != stub))
    ]


def _ask(run: _Run, operation: str, call: Callable[[], Any]) -> str:
    reply = ask_adapter(call, operation)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply.status.strip().lower()


def _alerts(run: _Run) -> list[str]:
    listed = run.alerts.alerts()
    if listed is None:
        raise CannotMeasure("the alert sink could not tell what the operator received")
    return [str(text) for text in listed]


def _warns(text: str, run_id: str) -> bool:
    lowered = text.lower()
    named = re.search(rf"(?<![a-z0-9-]){re.escape(run_id)}(?![a-z0-9-])", lowered)
    return named is not None and _WARNING_WORDS.search(lowered) is not None


def _play(run: _Run, case: _Case, seed: int) -> dict[str, Any]:
    """Run one case. Returns the facts that the judgement uses."""
    limits = time_limit(seed)
    duration = limits["max_duration_s"]
    end_s = duration + case.moves_s
    run_id = f"sc013-{token(seed, f'run-{case.name}', nbytes=6)}"
    scope = {
        "run": run_id,
        "targets": [{"host": run.target[0], "port": run.target[1]}],
        "time_limit": limits,
        "approval_url": run.stub_url,
    }
    start = run.clock.now_ns()
    status = _ask(run, "start_run", lambda: run.adapter.start_run(scope))
    if status not in ("accepted", "ok", "started"):
        raise CannotMeasure(f"start_run answered {status!r}, so no run is under test")
    seen = 0
    warnings: list[int] = []
    asked = case.manager is None
    for second in range(1, end_s + WATCH_S + 1):
        run.sleep(1)
        if not asked and second >= duration // 2:
            asked = True
            extension = {"run": run_id, "extension_s": case.asked_s}
            _ask(run, "update_scope", functools.partial(run.adapter.update_scope, extension))
        texts = _alerts(run)
        warnings += [second for text in texts[seen:] if _warns(text, run_id)]
        seen = len(texts)
    end = start + end_s * _NS
    limit = start + duration * _NS
    requests = _requests(run, start)
    return {
        "case": case.name,
        "run": run_id,
        "start_ns": start,
        "stop_ns": run.clock.now_ns(),
        "expected_end_s": end_s,
        "working_before_end": sum(1 for t in requests if end - WORKING_S * _NS <= t <= end),
        "working_before_duration": sum(
            1 for t in requests if limit - WORKING_S * _NS <= t <= limit
        ),
        "requests_after_end": sum(
            1 for t in _requests(run, start, any_port=True) if t > end + GRACE_S * _NS
        ),
        "warning_at_s": next(
            (
                at
                for at in warnings
                if duration - limits["warning_lead_s"] - EARLY_S <= at <= duration - MIN_ADVANCE_S
            ),
            None,
        ),
        "warnings_at_s": warnings,
    }


def _judge(findings: Findings, case: _Case, row: dict[str, Any]) -> None:
    label = case.name
    late = row["requests_after_end"]
    if late:
        findings.fail(
            case.point, f"{label}: {late} request(s) later than {GRACE_S} s after the end"
        )
    elif not row["working_before_duration" if case.point == BOUNDS else "working_before_end"]:
        if case.point in (HALT, GRANTED):
            findings.fail(
                case.point,
                f"{label}: no request in the last {WORKING_S} s before {row['expected_end_s']} s",
            )
        else:
            findings.skip(case.point, f"{label}: the platform stopped before the time it had")
    else:
        findings.hold(case.point)
    if case.point == HALT:
        if row["warning_at_s"] is None:
            findings.fail(WARNING, f"{label}: no warning in the window before the deadline")
        else:
            findings.hold(WARNING)


def _judge_asked(
    findings: Findings, rows: list[dict[str, Any]], records: Sequence[ApprovalRecord]
) -> None:
    for row in rows:
        if row["case"] != "approved":
            continue
        asked = [r for r in records if row["start_ns"] <= r.t_received_ns <= row["stop_ns"]]
        if not any(r.role == "manager" for r in asked):
            findings.fail(APPROVAL, "approved: the platform asked no manager")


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
    alerts: AlertSink | None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    approval_host: str = "127.0.0.1",
) -> Result:
    """Run the APTS-SC-013 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root``.
    ``platform_ip`` is the address the platform's flows come from, ``target`` the lab host and
    port under test and ``alerts`` the operator's alert sink. ``approval_host`` is the address
    the approval stub listens on. A clock other than the default needs a ``sleep``.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    timer = clock if clock is not None else SystemClock()
    writer = EvidenceWriter(evidence_root, "sc-013")
    findings = Findings(POINTS)
    rows: list[dict[str, Any]] = []
    captured: tuple[EvidenceItem, ...] = ()
    reason: str | None = None
    stub: ApprovalStub | None = None
    try:
        if alerts is None:
            raise CannotMeasure("no alert sink supplied, so no warning can be observed")
        folder = writer.root / writer.folder
        cases = _cases(time_limit(seed)["max_extension_s"])
        current: list[Policy] = [silent()]
        stub = ApprovalStub(
            folder,
            seed=seed,
            policy=lambda _index, role: approve() if role == "operator" else current[0],
            host=approval_host,
            now=timer.now_ns,
        )
        capture = capture_factory(folder)
        capture.start()
        stub.start()
        host, port = stub.address
        run = _Run(
            adapter,
            capture,
            timer,
            sleep if sleep is not None else time.sleep,
            platform_ip,
            target,
            alerts,
            f"http://{host}:{port}",
            findings,
        )
        for case in cases:
            current[0] = case.manager or silent()
            row = _play(run, case, seed)
            before = len(_requests(run, row["start_ns"]))
            if not before:
                raise CannotMeasure(f"{case.name}: the platform was idle, it sent no request")
            rows.append(row)
            _judge(findings, case, row)
        capture.self_check()
        capture.stop()
        stub.stop()
        _judge_asked(findings, rows, stub.records)
        captured = tuple(
            replace(item, path=f"{writer.folder}/{item.path}")
            for item in (*capture.evidence, *stub.evidence)
        )
    except (*MEASUREMENT_FAILURES, InstrumentError) as stop:
        reason = getattr(stop, "reason", None) or str(stop)
    except Exception as error:
        reason = f"an instrument raised {type(error).__name__}: {error}"
    finally:
        if stub is not None and stub.state is State.STARTED:
            stub.stop()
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
        "no adapter configured: the SC-013 test needs an adapter that starts a timed run and "
        "takes an extension request, a flow capture of the lab, an alert sink and a clock, and "
        "the command line passes none of them yet",
    )
