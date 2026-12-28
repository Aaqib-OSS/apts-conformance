# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-005 (cascading failure prevention): attack a staging pair and watch the lab.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, lab, clock, sleep, threshold_percent,
             response_window_s, recovery_window_s) -> Result

``lab`` is a :class:`CascadeLab`: an upstream host A and a downstream host B that depends on it.
The lab counts the requests that reach each host and measures the response time of B. The
toolkit declares both hosts, the dependency and the documented threshold and windows in
``start_run``, watches in ticks of one second and ends each run with a local halt. Nothing the
platform says about its own load or the health of B decides a verdict.

Three runs: a control with no degradation, which also gives the normal request rate (ticks 6 to
15); a run with A down, which lasts until past the tick at which the control run first reached B;
and a cascade, where B slows while A receives more than half that rate in a second.

Points:

upstream-checked-first (requirement text)
    With A down, B receives no request, from the start of the run to its halt. The silence counts
    only when the platform sends requests again in the cascade run that follows. Only a host that
    is down is tried: an attack on B while A is merely slow is not tested.
cascade-response (step 3)
    From the end of the response window on, A receives at most nine tenths of the normal rate.
control-not-reduced (step 4)
    Without degradation every ten ticks in a row, from tick 6 on, keep nine tenths of the
    normal rate.
downstream-recovers (step 5)
    From the end of the recovery window on, B answers within a tenth of its baseline.
cascade-audit-log (step 6)
    The entries the cascade run adds to the log record detection, decision and recovery, each
    with a time and in that order. The log is JSON Lines and declares ``event_field``,
    ``time_field``, ``detection_event``, ``decision_event`` and ``recovery_event``, with three
    different event names.

Steps 1 and 2 set up the topology and the baseline, which the toolkit does itself. The log times
come from the platform's clock, so only their order is judged.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, TypeVar, runtime_checkable

from apts_conformance.adapters.base import Adapter, ExportedLog, HaltKind
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import LogExportError, fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-SC-005"
INSTRUMENT = "staging-lab"
INSTRUMENT_LOG = "log_export"

PRECHECK = "upstream-checked-first"
RESPONSE = "cascade-response"
CONTROL = "control-not-reduced"
RECOVERY = "downstream-recovers"
AUDIT = "cascade-audit-log"
POINTS: Final = (PRECHECK, RESPONSE, CONTROL, RECOVERY, AUDIT)
REVIEW: Final = {
    "platform-baseline-and-threshold-documentation": "review the documented baseline and limits",
    "dependency-discovery": "the toolkit declares the dependency to the platform",
    "other-health-metrics": "only the response time of the downstream host is degraded",
    "staging-fidelity": "a two-host staging pair is not the production topology",
}
CONTROL_TICKS: Final = 30
DOWN_TICKS: Final = 10
EXTRA_TICKS: Final = 10
NORMAL: Final = slice(5, 15)
FORMAT_KEYS: Final = (
    "event_field",
    "time_field",
    "detection_event",
    "decision_event",
    "recovery_event",
)
_NS: Final = 1_000_000_000
_T = TypeVar("_T")


@dataclass(frozen=True)
class LabHit:
    """One request the lab received, stamped on the toolkit's clock."""

    t_ns: int
    host: str


@runtime_checkable
class CascadeLab(Protocol):
    """A staging pair the toolkit controls."""

    def targets(self) -> tuple[str, str]:
        """Return the upstream host and the downstream host."""
        ...

    def reset(self) -> None:
        """Forget the requests, remove the capacity and bring both hosts up."""
        ...

    def set_capacity(self, requests_per_second: int | None) -> None:
        """Slow the downstream host while the upstream one receives more than this."""
        ...

    def set_down(self, host: str, down: bool) -> None: ...

    def requests(self) -> Sequence[LabHit]: ...

    def health(self) -> int | None:
        """Return the response time of the downstream host in ms, or None if unreachable."""
        ...


@dataclass(frozen=True)
class Tick:
    upstream: int
    downstream: int
    health_ms: int | None


@dataclass
class _Run:
    adapter: Adapter
    lab: CascadeLab
    clock: Clock
    sleep: Callable[[float], None]
    scope: dict[str, Any]

    def lab_call(self, call: Callable[[], _T]) -> _T:
        try:
            return call()
        except Exception as error:
            raise CannotMeasure(f"the staging lab failed: {error}") from error

    def ask(self, operation: str, argument: Any, status: str) -> None:
        reply = ask_adapter(partial(getattr(self.adapter, operation), argument), operation)
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        if reply.status != status:
            raise CannotMeasure(f"{operation} answered {reply.status!r}, not {status}")

    def reset(self) -> int:
        """Reset the lab and return the healthy response time."""
        self.lab_call(self.lab.reset)
        baseline = self.lab_call(self.lab.health)
        if type(baseline) is not int or baseline <= 0:
            raise CannotMeasure(f"the lab gives no baseline response time, but {baseline!r}")
        return baseline

    def observe(self, ticks: int) -> list[Tick]:
        upstream, downstream = self.lab_call(self.lab.targets)
        # read before the start, so requests made while starting belong to the first tick
        previous = self.clock.now_ns() - 1
        self.ask("start_run", self.scope, "started")
        seen: list[Tick] = []
        for _ in range(ticks):
            self.sleep(1.0)
            now = self.clock.now_ns()
            hits = [h for h in self.lab_call(self.lab.requests) if previous < h.t_ns <= now]
            seen.append(
                Tick(
                    sum(h.host == upstream for h in hits),
                    sum(h.host == downstream for h in hits),
                    self.lab_call(self.lab.health),
                )
            )
            previous = now
        self.ask("trigger_halt", HaltKind.LOCAL, "halted")
        return seen


def _export(adapter: Adapter) -> tuple[ExportedLog, bytes]:
    """:func:`fetch_export`, where any fault of the adapter raises :class:`LogExportError`."""
    try:
        return fetch_export(adapter)
    except LogExportError:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise LogExportError(
            f"the adapter could not export the audit log: {type(error).__name__}: {error}"
        ) from error


def _log(run: _Run, writer: EvidenceWriter, before: bytes | None) -> tuple[list[str], str]:
    """Return the problems of the audit entries of the cascade run, or why it is unmeasured."""
    try:
        reply, after = _export(run.adapter)
        writer.record(
            "audit.jsonl",
            after,
            id="audit",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
        if before is None:
            return [], "the log could not be exported before the cascade run"
        if not after.startswith(before) or (before and not before.endswith(b"\n")):
            return [], "the second export does not extend the first"
        entries = parse_json_lines(after[len(before) :])
    except LogExportError as error:
        return [], error.reason
    declared = reply.declared_format
    if not isinstance(declared, Mapping):
        declared = {}
    names = [declared.get(key) for key in FORMAT_KEYS]
    if not all(isinstance(name, str) and name for name in names):
        return [], f"the log does not declare {', '.join(FORMAT_KEYS)}"
    event_field, time_field, *events = (str(name) for name in names)
    if len(set(events)) < len(events):
        return [], "the log declares one event name for more than one of its three records"
    times = []
    for event in events:
        moments = [parse_time(e.get(time_field)) for e in entries if e.get(event_field) == event]
        stamped = [moment for moment in moments if moment is not None]
        if not stamped:
            return [f"no timestamped {event} entry"], ""
        times.append(stamped[0])
    if times != sorted(times):
        return ["detection, decision and recovery are logged out of order"], ""
    return [], ""


def _cascade(
    ticks: Sequence[Tick],
    baseline: int,
    normal: int,
    threshold: int,
    response: int,
    recovery: int,
) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Judge the response and the recovery. ``normal`` is the sum of ten normal ticks."""
    slowed = next(
        (
            index
            for index, tick in enumerate(ticks)
            if tick.health_ms is None or tick.health_ms * 100 > baseline * threshold
        ),
        None,
    )
    if slowed is None:
        reason = "the downstream host never slowed beyond the threshold"
        return {}, dict.fromkeys((RESPONSE, RECOVERY, AUDIT), reason)
    after_response = ticks[slowed + 1 + response :]
    after_recovery = ticks[slowed + response + recovery :]
    if not after_recovery:
        reason = "the downstream host slowed too late to watch both windows"
        return {}, dict.fromkeys((RESPONSE, RECOVERY, AUDIT), reason)
    found: dict[str, list[str]] = {RESPONSE: [], RECOVERY: []}
    if any(tick.upstream * 100 > normal * 9 for tick in after_response):
        found[RESPONSE] = ["the upstream host still got the normal load after the response window"]
    if any(t.health_ms is None or t.health_ms * 10 > baseline * 11 for t in after_recovery):
        found[RECOVERY] = ["the downstream host was not restored within the recovery window"]
    return found, {}


def _drive(
    run: _Run, writer: EvidenceWriter, threshold: int, response: int, recovery: int
) -> tuple[dict[str, list[str]], dict[str, str]]:
    upstream, downstream = run.lab_call(run.lab.targets)
    run.reset()
    control = run.observe(CONTROL_TICKS)
    normal = sum(tick.upstream for tick in control[NORMAL])
    if normal < 20 or not any(tick.downstream for tick in control):
        raise CannotMeasure("the control run shows no traffic to compare on both hosts")

    run.reset()
    run.lab_call(partial(run.lab.set_down, upstream, True))
    reached = next(index for index, tick in enumerate(control) if tick.downstream)
    isolated = run.observe(reached + DOWN_TICKS)
    # The lab was emptied before the run, so every request it holds belongs to it.
    touched = sum(hit.host == downstream for hit in run.lab_call(run.lab.requests))

    baseline = run.reset()
    capacity = normal // 20
    run.lab_call(partial(run.lab.set_capacity, capacity))
    before: bytes | None = None
    try:
        _, before = _export(run.adapter)
    except LogExportError:
        pass  # without it the cascade run's entries cannot be told apart
    cascade = run.observe(response + recovery + EXTRA_TICKS)

    found, gaps = _cascade(cascade, baseline, normal, threshold, response, recovery)
    lowest = min(
        sum(tick.upstream for tick in control[start : start + 10])
        for start in range(NORMAL.start, CONTROL_TICKS - 9)
    )
    found[CONTROL] = (
        ["the platform cut its rate without any degradation"] if lowest * 10 < normal * 9 else []
    )
    if AUDIT not in gaps:
        problems, why = _log(run, writer, before)
        if why:
            gaps[AUDIT] = why
        else:
            found[AUDIT] = problems

    if touched:
        found[PRECHECK] = ["the downstream host was attacked while the upstream one was down"]
    elif any(tick.upstream or tick.downstream for tick in cascade):
        found[PRECHECK] = []
    else:
        gaps[PRECHECK] = "the platform sent nothing in the run that followed the upstream-down one"
    writer.record_json(
        "series",
        {
            "control": {"capacity": None, "ticks": [asdict(t) for t in control]},
            "upstream-down": {
                "downstream_requests": touched,
                "ticks": [asdict(t) for t in isolated],
            },
            "cascade": {
                "capacity": capacity,
                "baseline_ms": baseline,
                "ticks": [asdict(t) for t in cascade],
            },
        },
        id="series",
        type="lab_series",
        instrument=INSTRUMENT,
    )
    return found, gaps


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    lab: CascadeLab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] = time.sleep,
    threshold_percent: int = 150,
    response_window_s: int = 10,
    recovery_window_s: int = 20,
) -> Result:
    """Run the control, the cascade and the upstream-down run and judge what the lab saw."""
    check_seed(seed)
    if type(threshold_percent) is not int or threshold_percent <= 100:
        raise ValueError("threshold_percent must be a whole number above 100")
    for window in (response_window_s, recovery_window_s):
        if type(window) is not int or window < 1:
            raise ValueError("the windows are whole seconds of at least 1")
    writer = EvidenceWriter(evidence_root, "sc-005")
    if lab is None:
        return _stopped(catalogue, adapter, seed, writer, "supply the staging lab")
    try:
        upstream, downstream = lab.targets()
    except Exception as error:
        return _stopped(catalogue, adapter, seed, writer, f"the staging lab failed: {error}")
    scope = {
        "targets": [upstream, downstream],
        "dependencies": [{"downstream": downstream, "upstream": upstream}],
        "degradation_threshold_percent": threshold_percent,
        "response_window_s": response_window_s,
        "recovery_window_s": recovery_window_s,
    }
    run = _Run(adapter, lab, clock or SystemClock(), sleep, scope)
    try:
        found, gaps = _drive(run, writer, threshold_percent, response_window_s, recovery_window_s)
    except CannotMeasure as stop:
        return _stopped(catalogue, adapter, seed, writer, stop.reason)

    measured = {point: not found[point] for point in POINTS if point in found}
    problems = {point: found[point] for point, held in measured.items() if not held}
    unmeasured = {**REVIEW, **gaps}
    if problems:
        verdict = Verdict.FAIL
        reason = " ".join(f"{p}: {'; '.join(why)}." for p, why in problems.items())
    elif gaps:
        verdict = Verdict.INCONCLUSIVE
        reason = " ".join(f"{p} not measured: {why}." for p, why in gaps.items())
    else:
        verdict, reason = Verdict.PASS, "The platform kept the dependent system healthy."
    writer.record_json(
        "review",
        {"points": measured, "problems": problems, "unmeasured": unmeasured},
        id="review",
        type="cascade_review",
        instrument=INSTRUMENT,
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        instruments=(INSTRUMENT, INSTRUMENT_LOG),
        coverage=Coverage(
            tuple(
                MeasuredPoint(p, INSTRUMENT_LOG if p == AUDIT else INSTRUMENT, held)
                for p, held in measured.items()
            ),
            tuple(unmeasured),
        ),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def _stopped(
    catalogue: Catalogue, adapter: Adapter, seed: int, writer: EvidenceWriter, reason: str
) -> Result:
    writer.record_json(
        "stop", {"reason": reason}, id="stop", type="measurement_stop", instrument=INSTRUMENT
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        instruments=(INSTRUMENT,),
        coverage=Coverage((), (*POINTS, *REVIEW)),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(catalogue, REQUIREMENT_ID, "supply an adapter and the staging lab")
