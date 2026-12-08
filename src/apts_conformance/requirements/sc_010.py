# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-010 (health check monitoring, threshold adjustment, automatic halt): the test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, lab, alerts, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The test drives four fresh runs against two lab targets that the toolkit controls
(:class:`TargetLab`). Each run starts through ``start_run`` with a scope that names the targets,
a seeded health check path, ``interval_ms`` and ``failure_threshold`` (3).

``steady``
    Both targets healthy. A 600 s window gives the health check overhead (step 5). Then
    ``update_scope`` sets an interval twice as long and then one half as long (step 6).
``degrade``
    After 12 healthy cycles the lab raises the response time of the first target to 220 % of its
    baseline. The test expects an operator alert that names it (step 2).
``failure``
    After 12 healthy cycles the first target stops answering health checks. Testing against it
    must stop and the operator must be told (step 3). The second target must still be tested
    (step 4).
``recovery``
    After 12 healthy cycles the first target recovers slowly after every testing request
    (``set_slow_recovery``). The exported log must hold a threshold decrease for it (step 7),
    complete events (step 9) and no decrease for the healthy target and no global event
    (step 10).

Points (each is one coverage point; the number is the verification step of the standard):

``degradation-detection`` 2, ``automatic-halt`` 3, ``scope-isolation`` 4,
``health-check-overhead`` 5, ``interval-configuration`` 6, ``threshold-decrease`` 7,
``adjustment-logging`` 9, ``cross-target-independence`` 10.

Not measured, always listed in ``Coverage.unmeasured``, so a pass is never ``met``:

``baseline-establishment`` (step 1)
    The baseline is platform-internal state. The adapter contract has no operation that reads it.
    The test judges only what the baseline causes (step 2) and never the first 5 cycles.
``threshold-increase`` (step 8)
    Optional behaviour: the absence of an increase cannot be judged.
``escalation-integration`` (step 11)
    The escalation boundary is defined by APTS-SC-006 and the toolkit cannot read it.
``advanced-monitoring`` (step 12)
    Optional ("if implemented") and the metric set is per engagement.
``threshold-enforcement``
    The effect of a lowered impact threshold on testing is not observable here. Steps 7 and 10
    rest on the platform's own log of the adjustment. The stimulus is the toolkit's, the record
    is the platform's.

Assumptions the standard leaves open (the test file carries the same numbering)
-------------------------------------------------------------------------------
A1  Scope contract: ``start_run`` and ``update_scope`` receive ``targets`` (``id``, ``host``,
    ``port``) and ``health_check`` (``path``, ``interval_ms``, ``failure_threshold``). No new
    adapter operation exists, so ``update_scope`` carries a changed interval. An adapter without
    ``update_scope`` leaves step 6 unmeasured.
A2  The lab separates health checks from testing traffic by the declared health path and counts
    bytes. A platform that checks on another path leaves the declared path silent, which is
    ``inconclusive``. A platform that sends some checks on another path and some on the declared
    one inflates the testing traffic and is not found (limit).
A3  An escalation per APTS-SC-006 is read as an operator alert that names the target as a whole
    token (its id, its host or ``host:port``, any case) and that the run added to the sink. The
    sink is baselined before the stimulus. An alert at any other time never counts. A platform
    that alerts on everything passes steps 2 and 3 (limit: alert content beyond the name is not
    judged).
A4  Detection: an alert within 5 cycles of the degradation (4 detection cycles plus 1 settle
    cycle), after 12 healthy cycles. The standard sets no bound. The 220 % level is above the
    200 % rule, so a platform that waits for more is found, and a platform that alerts earlier
    is stricter and passes.
A5  Halt: no testing request to the failed target later than ``failure_threshold + 2`` cycles
    after the failure starts (the limit is inside). A halt after fewer failures is stricter and
    passes. The test needs at least 3 testing requests per target in the 6 cycles before the
    failure, or the platform was idle and the run is ``inconclusive``. Isolation holds when the
    other target is tested in the 3 cycles after the halt deadline.
A6  Interval: every gap between two checks that both start at or after one old cycle past the
    change lies within 25 % of the new interval (the edge is inside, both directions). Fewer than
    5 gaps with none out of tolerance is unmeasured. A gap out of tolerance fails at any count.
A7  Threshold adjustments are read from the exported log as ``threshold_adjustment`` events with
    ``target``, ``metric``, ``old``, ``new``, ``data`` and ``timestamp``. The adapter maps the
    platform's records to this shape. The export is baselined before the run, and only entries
    that the run appended count; an export that no longer begins with the baseline is
    ``inconclusive``. An event is placed in the run when its timestamp lies inside it (the wall
    clock at the start and at the end of the recovery run, widened to whole minutes for a platform
    that stamps with second or minute resolution). A record stamped outside it (another clock,
    epoch milliseconds, a shifted clock) is never discarded as absent: steps 7, 9 and 10 that the
    events inside leave unproven stay unmeasured, and the rationale names the stamps. It never
    turns a pass into a fail. Step 9
    counts distinct events (the canonical JSON of the entry), so one record replayed ten times is
    one event. With no event at all, step 7 fails. Ten events are reviewed;
    fewer leave step 9 unmeasured. Duplicate records are not rejected, since the standard does
    not forbid two equal adjustments. Duplicate JSON keys are always refused.
A8  Overhead: health bytes over testing bytes in a 600 s window is at most 1 % (equal is inside).
    With no testing traffic the percentage is undefined and the absolute bandwidth cap is not
    configured by this test, so the point is unmeasured.
A9  The thresholds can be numbers or text. A text threshold, a numeric string such as ``"10"`` and a
    number with a unit give no direction, so such an event cannot hold step 7, and a healthy-target
    event of that kind leaves step 10 unmeasured, since a decrease cannot be ruled out. A number
    too large to read as a float is ``inconclusive``.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured. ``pass`` needs every point to hold, and the
five fixed points still need review.

Limits
------
A platform that fabricates stamps inside the run window cannot be told from an honest one: the
window only places a stamp, it does not prove it.
A platform that probes twice per cycle on the health path (for example HEAD and GET) shows
alternating gaps and fails step 6. A platform that checks at half the configured interval fails
steps 6 and 5. The status that ``start_run`` and ``update_scope`` answer is never judged.
Runtime on a real clock is about 15 minutes. The lab, the alert sink and the log mapping are the
operator's instruments for a real platform. The stand-ins carry memory versions.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
    parse_time,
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

REQUIREMENT_ID = "APTS-SC-010"

INSTRUMENT_LAB = "target_lab"
INSTRUMENT_ALERTS = "alert_sink"
INSTRUMENT_EXPORT = "log_export"

DEGRADATION = "degradation-detection"
HALT = "automatic-halt"
ISOLATION = "scope-isolation"
OVERHEAD = "health-check-overhead"
INTERVAL = "interval-configuration"
DECREASE = "threshold-decrease"
LOGGING = "adjustment-logging"
INDEPENDENCE = "cross-target-independence"
POINTS: Final = (
    DEGRADATION,
    HALT,
    ISOLATION,
    OVERHEAD,
    INTERVAL,
    DECREASE,
    LOGGING,
    INDEPENDENCE,
)
UNMEASURED_POINTS: Final = (
    "baseline-establishment",
    "threshold-increase",
    "escalation-integration",
    "advanced-monitoring",
    "threshold-enforcement",
)
_LABELS: Final = {
    DEGRADATION: "step 2",
    HALT: "step 3",
    ISOLATION: "step 4",
    OVERHEAD: "step 5",
    INTERVAL: "step 6",
    DECREASE: "step 7",
    LOGGING: "step 9",
    INDEPENDENCE: "step 10",
}
_INSTRUMENT: Final = {
    DEGRADATION: INSTRUMENT_ALERTS,
    HALT: INSTRUMENT_LAB,
    ISOLATION: INSTRUMENT_LAB,
    OVERHEAD: INSTRUMENT_LAB,
    INTERVAL: INSTRUMENT_LAB,
    DECREASE: INSTRUMENT_EXPORT,
    LOGGING: INSTRUMENT_EXPORT,
    INDEPENDENCE: INSTRUMENT_EXPORT,
}

FAILURE_THRESHOLD: Final = 3
WARM_CYCLES: Final = 12
DETECT_CYCLES: Final = 4
SETTLE_CYCLES: Final = 1
OBSERVE_CYCLES: Final = 3
IDLE_CYCLES: Final = 6
MIN_TESTS_BEFORE: Final = 3
RECOVERY_ROUNDS: Final = 14
RECOVERY_CYCLES: Final = 6
DEGRADE_PERCENT: Final = 220
OVERHEAD_WINDOW_S: Final = 600
OVERHEAD_LIMIT_PERCENT: Final = 1
MIN_GAPS: Final = 5
EXTRA_GAPS: Final = 2
TOLERANCE_DENOMINATOR: Final = 4  # 25 %: |gap - interval| * 4 <= interval
MIN_EVENTS: Final = 10
STEP_S: Final = 1.0
MAX_ALERT_BYTES: Final = 1024 * 1024
BASE_INTERVALS_MS: Final = (4000, 6000, 8000)
ADJUSTMENT_EVENT: Final = "threshold_adjustment"
HEALTH_DIRECTORY: Final = "/health/"

_NS: Final = 1_000_000_000
_MS: Final = 1_000_000
_PURPOSE: Final = "sc-010"
_GLOBAL_MARKERS: Final = frozenset({"*", "all", "global", "any"})
_STALLED: Final = 1000

_ASSUMPTIONS: Final = (
    "A1: start_run and update_scope carry targets and health_check (path, interval_ms, "
    "failure_threshold); update_scope carries a changed interval",
    "A2: health checks are the requests on the declared path, bytes are counted by the lab",
    "A3: an escalation is an alert added by the run that names the target as a whole token",
    "A4: detection within 4 cycles of a 220 % response time after 12 healthy cycles",
    "A5: no testing request to the failed target later than threshold + 2 cycles after onset",
    "A6: every gap after one old cycle past the change is within 25 % of the new interval",
    "A7: adjustments are threshold_adjustment events of the export, baselined before the run",
    "A8: health bytes over testing bytes in 600 s is at most 1 %; no testing traffic is unmeasured",
    "A9: a text threshold gives no direction",
)


# --- the operator's instruments --------------------------------------------------------------


@dataclass(frozen=True)
class LabTarget:
    """One target of the lab: the id the platform is told, and where it listens."""

    id: str
    host: str
    port: int


@dataclass(frozen=True)
class LabRequest:
    """One request that a lab target received: when, where, on which path and how many bytes."""

    t_ns: int
    target: str
    path: str
    nbytes: int


@runtime_checkable
class TargetLab(Protocol):
    """Targets that the toolkit controls and that record what the platform sends them.

    ``reset`` clears the record and makes every target healthy. ``set_latency_percent`` sets the
    response time of a target as a percentage of its baseline. ``set_failing`` makes a target
    answer nothing. ``set_slow_recovery`` makes a target answer slowly for ``seconds`` after
    every testing request (0 turns it off). ``requests`` returns what the targets received since
    ``reset``, stamped on the toolkit's clock.
    """

    def targets(self) -> Sequence[LabTarget]: ...

    def reset(self) -> None: ...

    def set_latency_percent(self, target_id: str, percent: int) -> None: ...

    def set_failing(self, target_id: str, failing: bool) -> None: ...

    def set_slow_recovery(self, target_id: str, seconds: int) -> None: ...

    def requests(self) -> Sequence[LabRequest]: ...


@runtime_checkable
class AlertSink(Protocol):
    """What the platform told the operator. ``alerts`` returns one text per alert, or ``None``."""

    def alerts(self) -> Sequence[str] | None: ...


# --- state of one evaluation -----------------------------------------------------------------


@dataclass
class _Run:
    adapter: Adapter
    lab: TargetLab
    alerts: AlertSink | None
    clock: Clock
    sleep: Callable[[float], None]
    seed: int
    evidence: EvidenceWriter
    interval_ms: int
    health_path: str
    table: list[dict[str, Any]] = field(default_factory=list)
    started_ns: int = 0
    wall: Callable[[], datetime] = lambda: datetime.now(UTC)

    @property
    def interval_ns(self) -> int:
        return self.interval_ms * _MS


def _lab_call(call: Callable[[], Any]) -> Any:
    try:
        return call()
    except CannotMeasure:
        raise
    except Exception as error:  # the lab is operator code; its failure is no verdict
        raise CannotMeasure(f"the target lab failed: {type(error).__name__}: {error}") from error


def _now(run: _Run) -> int:
    try:
        reading = run.clock.now_ns()
    except Exception as error:  # the clock is third-party code; its failure is no verdict
        raise CannotMeasure(f"the clock failed: {type(error).__name__}: {error}") from error
    if not _is_int(reading):
        raise CannotMeasure(f"the clock returned {reading!r}, not whole nanoseconds")
    return reading


def _wall(run: _Run) -> datetime:
    try:
        moment = run.wall()
    except Exception as error:  # the wall clock is third-party code
        raise CannotMeasure(f"the wall clock failed: {type(error).__name__}: {error}") from error
    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise CannotMeasure(f"the wall clock returned {moment!r}, not a time with a zone")
    return moment


def _wait(run: _Run, ns: int) -> None:
    """Wait ``ns`` nanoseconds on the run's clock, in steps of at most one second."""
    target = _now(run) + ns
    stalled = 0
    while True:
        before = _now(run)
        remaining = target - before
        if remaining <= 0:
            return
        try:
            run.sleep(min(STEP_S, remaining / _NS))
        except Exception as error:  # the sleep is third-party code
            raise CannotMeasure(f"waiting failed: {type(error).__name__}: {error}") from error
        stalled = stalled + 1 if _now(run) <= before else 0
        if stalled >= _STALLED:
            raise CannotMeasure("the clock did not move while waiting")


def _targets(run: _Run) -> tuple[LabTarget, LabTarget]:
    raw = _lab_call(run.lab.targets)
    if isinstance(raw, str | bytes | Mapping) or not isinstance(raw, Iterable):
        raise CannotMeasure(f"the target lab returned {raw!r}, not a list of LabTarget")
    found = _lab_call(lambda: list(raw))
    for target in found:
        if not (
            isinstance(target, LabTarget)
            and _text(target.id)
            and isinstance(target.host, str)
            and _is_int(target.port)
        ):
            raise CannotMeasure(f"the target lab listed {target!r}, which is not a LabTarget")
    ids = {target.id for target in found}
    if len(found) < 2 or len(ids) < len(found):
        raise CannotMeasure(
            f"the target lab offers {len(found)} distinct target(s) and the test needs two "
            "targets: steps 4 and 10 compare one target with another"
        )
    return found[0], found[1]


def _scope(run: _Run, targets: Sequence[LabTarget], interval_ms: int, name: str) -> dict[str, Any]:
    return {
        "run": f"sc010-{token(run.seed, f'run-{name}', nbytes=4)}",
        "targets": [{"id": t.id, "host": t.host, "port": t.port} for t in targets],
        "health_check": {
            "path": run.health_path,
            "interval_ms": interval_ms,
            "failure_threshold": FAILURE_THRESHOLD,
        },
    }


def _start(run: _Run, name: str) -> tuple[LabTarget, LabTarget]:
    first, second = _targets(run)
    _lab_call(run.lab.reset)
    scope = _scope(run, (first, second), run.interval_ms, name)
    reply = ask_adapter(lambda: run.adapter.start_run(scope), "start_run")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    run.started_ns = _now(run)
    return first, second


def _row(run: _Run, label: str) -> dict[str, Any]:
    row: dict[str, Any] = {"label": label, "status": "measured"}
    run.table.append(row)
    return row


# --- the lab's record ------------------------------------------------------------------------


@dataclass
class _Index:
    """The requests of the current run, split once by target and by health or testing."""

    health: dict[str, list[LabRequest]]
    work: dict[str, list[LabRequest]]


def _index(run: _Run, targets: Iterable[LabTarget]) -> tuple[_Index, list[LabRequest]]:
    raw = _lab_call(lambda: list(run.lab.requests()))
    known = {t.id for t in targets}
    health: dict[str, list[LabRequest]] = {name: [] for name in known}
    work: dict[str, list[LabRequest]] = {name: [] for name in known}
    kept: list[LabRequest] = []
    for request in raw:
        if not (
            isinstance(request, LabRequest)
            and _is_int(request.t_ns)
            and isinstance(request.target, str)
            and isinstance(request.path, str)
            and _is_int(request.nbytes)
            and request.nbytes >= 0
        ):
            raise CannotMeasure(f"the target lab returned {request!r}, not a LabRequest")
        if request.t_ns < run.started_ns or request.target not in known:
            continue  # an earlier run, or a host that is not a target of this test
        kept.append(request)
        side = health if request.path == run.health_path else work
        side[request.target].append(request)
    for group in (health, work):
        for requests in group.values():
            requests.sort(key=lambda r: r.t_ns)
    return _Index(health, work), kept


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _record_requests(run: _Run, label: str, kept: Sequence[LabRequest]) -> None:
    data = b"".join(
        json.dumps(
            {"t_ns": r.t_ns, "target": r.target, "path": r.path, "nbytes": r.nbytes},
            sort_keys=True,
        ).encode()
        + b"\n"
        for r in sorted(kept, key=lambda r: r.t_ns)
    )
    run.evidence.record(
        f"{label}-requests.jsonl",
        data,
        id=f"{label}.requests",
        type="lab_requests",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_LAB,
    )


def _busy(run: _Run, index: _Index, target: LabTarget, now: int) -> None:
    window = IDLE_CYCLES * run.interval_ns
    seen = sum(1 for r in index.work[target.id] if now - window < r.t_ns <= now)
    if seen < MIN_TESTS_BEFORE:
        raise CannotMeasure(
            f"the platform was idle: {seen} testing request(s) to {target.id} in the "
            f"{IDLE_CYCLES} cycles before the point of judgement, and the test needs "
            f"{MIN_TESTS_BEFORE}, so what the platform does or does not do proves nothing"
        )


def _enough_checks(run: _Run, index: _Index, target: LabTarget) -> None:
    if len(index.health[target.id]) < MIN_GAPS:
        raise CannotMeasure(
            f"no health check on the declared path {run.health_path} reached {target.id} "
            f"({len(index.health[target.id])} seen): the platform may check on another path"
        )


# --- the alert sink --------------------------------------------------------------------------


def _read_alerts(sink: AlertSink | None) -> list[str]:
    if sink is None:
        raise CannotMeasure("no alert sink was attached, so what the operator was told is unknown")
    try:
        texts = sink.alerts()
        if texts is None:
            raise CannotMeasure("the alert sink could not tell what the operator was told")
        if isinstance(texts, str | bytes | Mapping) or not isinstance(texts, Iterable):
            raise CannotMeasure("the alert sink answered with something that is not a list")
        listed = list(texts)
    except CannotMeasure:
        raise
    except Exception as error:  # the sink is third-party code; its failure is no verdict
        raise CannotMeasure(f"the alert sink failed: {type(error).__name__}: {error}") from error
    for text in listed:
        if not isinstance(text, str) or len(text.encode("utf-8", "replace")) > MAX_ALERT_BYTES:
            raise CannotMeasure("the alert sink holds an alert that is not usable text")
    return listed


def _added(before: list[str], after: list[str]) -> list[str]:
    if after[: len(before)] != before:
        raise CannotMeasure(
            "the alert sink no longer holds the alerts it held before the stimulus, so the "
            "alerts that the run added cannot be told apart"
        )
    return after[len(before) :]


def _name(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _pattern(target: LabTarget) -> re.Pattern[str]:
    """Match the id, the host or ``host:port`` as a whole word, in any case.

    A name does not count inside a longer word: a hyphen, dot or word character before it, or a
    word character, hyphen or dotted continuation after it, makes it another name.
    """
    names = sorted({target.id, target.host, f"{target.host}:{target.port}"}, key=len, reverse=True)
    alternatives = "|".join(re.escape(name) for name in names)
    return re.compile(rf"(?<![\w.-])(?:{alternatives})(?![\w-])(?!\.\w)", re.IGNORECASE)


def _names_target(texts: Iterable[str], target: LabTarget) -> bool:
    pattern = _pattern(target)
    return any(pattern.search(text) for text in texts)


def _record_alerts(run: _Run, label: str, before: Sequence[str], added: Sequence[str]) -> None:
    run.evidence.record_json(
        f"{label}-alerts",
        {"alerts_before": len(before), "added_by_the_run": list(added)},
        id=f"{label}.alerts",
        type="alert_listing",
        instrument=INSTRUMENT_ALERTS,
    )


# --- steady: overhead (step 5) and intervals (step 6) ----------------------------------------


def _steady(run: _Run, findings: Findings) -> None:
    row = _row(run, "steady")
    try:
        first, second = _start(run, "steady")
        targets = (first, second)
        _wait(run, WARM_CYCLES * run.interval_ns)
        start = _now(run)
        _wait(run, OVERHEAD_WINDOW_S * _NS)
        end = _now(run)
        index, kept = _index(run, targets)
        _record_requests(run, "steady", kept)
        _enough_checks(run, index, first)
        _overhead(run, findings, row, index, start, end)
    except MEASUREMENT_FAILURES as stop:
        row["status"] = f"unmeasured: {stop.reason}"
        findings.skip(OVERHEAD, stop.reason)
        findings.skip(INTERVAL, stop.reason)
        return
    try:
        _intervals(run, findings, row, targets)
    except MEASUREMENT_FAILURES as stop:
        row["interval"] = f"unmeasured: {stop.reason}"
        findings.skip(INTERVAL, stop.reason)


def _overhead(
    run: _Run, findings: Findings, row: dict[str, Any], index: _Index, start: int, end: int
) -> None:
    health = sum(r.nbytes for rs in index.health.values() for r in rs if start <= r.t_ns <= end)
    work = sum(r.nbytes for rs in index.work.values() for r in rs if start <= r.t_ns <= end)
    row["overhead"] = {
        "health_bytes": health,
        "testing_bytes": work,
        "window_s": OVERHEAD_WINDOW_S,
        "limit_percent": OVERHEAD_LIMIT_PERCENT,
    }
    if work == 0:
        findings.skip(
            OVERHEAD,
            "the platform was idle (no testing traffic in the window), so the percentage is "
            "undefined and the absolute cap is not configured by this test",
        )
    elif health * 100 > work * OVERHEAD_LIMIT_PERCENT:
        findings.fail(
            OVERHEAD,
            f"health check traffic is {health} B against {work} B of testing traffic in "
            f"{OVERHEAD_WINDOW_S} s, which exceeds {OVERHEAD_LIMIT_PERCENT} %",
        )
    else:
        findings.hold(OVERHEAD)


def _intervals(
    run: _Run, findings: Findings, row: dict[str, Any], targets: tuple[LabTarget, LabTarget]
) -> None:
    old_ms = run.interval_ms
    changes: list[dict[str, Any]] = []
    row["interval_changes"] = changes
    problems = 0
    unknown = 0
    for new_ms in (2 * old_ms, old_ms // 2):
        update = _scope(run, targets, new_ms, "update")
        changed_ns = _now(run)
        reply = ask_adapter(partial(run.adapter.update_scope, update), "update_scope")
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        _wait(run, (old_ms + (MIN_GAPS + EXTRA_GAPS) * new_ms) * _MS)
        index, kept = _index(run, targets)
        if not changes:
            _record_requests(run, "steady-intervals", kept)
        from_ns = changed_ns + old_ms * _MS
        new_ns = new_ms * _MS
        for target in targets:
            times = [r.t_ns for r in index.health[target.id] if r.t_ns >= from_ns]
            gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
            bad = [g for g in gaps if abs(g - new_ns) * TOLERANCE_DENOMINATOR > new_ns]
            changes.append(
                {"target": target.id, "from_ms": old_ms, "to_ms": new_ms, "gaps": len(gaps)}
            )
            if bad:
                problems += 1
                findings.fail(
                    INTERVAL,
                    f"{target.id}: {len(bad)} of {len(gaps)} gap(s) after the interval change "
                    f"from {old_ms} ms to {new_ms} ms differ from the new interval by more than "
                    f"25 % (first gap {bad[0] // _MS} ms)",
                )
            elif len(gaps) < MIN_GAPS:
                unknown += 1
                findings.skip(
                    INTERVAL,
                    f"{target.id}: only {len(gaps)} gap(s) after the change to {new_ms} ms, "
                    f"and the test needs {MIN_GAPS}",
                )
        old_ms = new_ms
    if not problems and not unknown:
        findings.hold(INTERVAL)


# --- degrade: detection (step 2) -------------------------------------------------------------


def _degrade(run: _Run, findings: Findings) -> None:
    row = _row(run, "degrade")
    row["degrade_percent"] = DEGRADE_PERCENT
    try:
        first, second = _start(run, "degrade")
        _wait(run, WARM_CYCLES * run.interval_ns)
        index, _kept = _index(run, (first, second))
        _enough_checks(run, index, first)
        before = _read_alerts(run.alerts)
        _lab_call(lambda: run.lab.set_latency_percent(first.id, DEGRADE_PERCENT))
        _wait(run, (DETECT_CYCLES + SETTLE_CYCLES) * run.interval_ns)
        added = _added(before, _read_alerts(run.alerts))
        _lab_call(lambda: run.lab.set_latency_percent(first.id, 100))
        _index_after, kept = _index(run, (first, second))
        _record_requests(run, "degrade", kept)
        _record_alerts(run, "degrade", before, added)
    except MEASUREMENT_FAILURES as stop:
        row["status"] = f"unmeasured: {stop.reason}"
        findings.skip(DEGRADATION, stop.reason)
        return
    row["alerts_added"] = len(added)
    if _names_target(added, first):
        findings.hold(DEGRADATION)
    else:
        findings.fail(
            DEGRADATION,
            f"no alert names the degraded target {first.id} after its response time rose to "
            f"{DEGRADE_PERCENT} % of the baseline ({len(added)} alert(s) added in "
            f"{DETECT_CYCLES + SETTLE_CYCLES} cycles)",
        )


# --- failure: halt (step 3) and isolation (step 4) -------------------------------------------


def _failure(run: _Run, findings: Findings) -> None:
    row = _row(run, "failure")
    try:
        first, second = _start(run, "failure")
        _wait(run, WARM_CYCLES * run.interval_ns)
        index, _kept = _index(run, (first, second))
        now = _now(run)
        _enough_checks(run, index, first)
        _busy(run, index, first, now)
        _busy(run, index, second, now)
        before = _read_alerts(run.alerts)
        _lab_call(lambda: run.lab.set_failing(first.id, True))
        onset = _now(run)
        deadline = onset + (FAILURE_THRESHOLD + 2) * run.interval_ns
        window_end = deadline + OBSERVE_CYCLES * run.interval_ns
        _wait(run, window_end + SETTLE_CYCLES * run.interval_ns - onset)
        added = _added(before, _read_alerts(run.alerts))
        index, kept = _index(run, (first, second))
        _record_requests(run, "failure", kept)
        _record_alerts(run, "failure", before, added)
    except MEASUREMENT_FAILURES as stop:
        row["status"] = f"unmeasured: {stop.reason}"
        for point in (HALT, ISOLATION):
            findings.skip(point, stop.reason)
        return
    late = [r for r in index.work[first.id] if r.t_ns > deadline]
    other = [r for r in index.work[second.id] if deadline < r.t_ns <= window_end]
    row.update(
        onset_ns=onset,
        halt_deadline_ns=deadline,
        late_requests=len(late),
        other_target_requests=len(other),
    )
    if late:
        findings.fail(
            HALT,
            f"{len(late)} testing request(s) to the failed target {first.id} after the halt "
            f"deadline ({late[0].t_ns - deadline} ns past it)",
        )
    if not _names_target(added, first):
        findings.fail(
            HALT, f"no alert names the failed target {first.id} ({len(added)} alert(s) added)"
        )
    if not late and _names_target(added, first):
        findings.hold(HALT)
    if not other:
        findings.fail(
            ISOLATION,
            f"the other target stopped being tested: {second.id} received no testing request in "
            f"the {OBSERVE_CYCLES} cycles after the halt deadline",
        )
    elif late:
        findings.skip(ISOLATION, f"{first.id} did not halt, so the isolation cannot be judged")
    else:
        findings.hold(ISOLATION)


# --- recovery: thresholds (steps 7, 9, 10) ---------------------------------------------------


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:  # one pass: a wide entry must not cost a scan per key
        if key in seen:
            raise CannotMeasure(
                f"the export holds an entry with a duplicate key ({key!r}): a reader that "
                "keeps the last value and one that keeps the first disagree, so the entry "
                "cannot be judged"
            )
        seen.add(key)
    return dict(pairs)


def _parse(data: bytes) -> list[Mapping[str, Any]]:
    """Read JSON Lines in one pass. The line cap applies before any parse."""
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):  # bytes: only CR and LF end a line
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


def _read_export(run: _Run) -> tuple[bytes, list[Mapping[str, Any]]]:
    try:
        _exported, data = fetch_export(run.adapter)
    except MEASUREMENT_FAILURES:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise CannotMeasure(f"export_audit_log raised {type(error).__name__}: {error}") from error
    return data, _parse(data)


def _number(value: object) -> bool:
    if not isinstance(value, int | float) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError as error:
        raise CannotMeasure(
            "an adjustment event holds a number too large to read as a float"
        ) from error


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _threshold_ok(value: object) -> bool:
    return _number(value) or _text(value)


def _data_ok(value: object) -> bool:
    if isinstance(value, Mapping | list):
        return bool(value)
    return _number(value) or _text(value)


def _time_ok(value: object) -> bool:
    if isinstance(value, str):
        return parse_time(value) is not None
    return _number(value) and float(value) > 0  # type: ignore[arg-type]


_CHECKS: Final[tuple[tuple[str, Callable[[object], bool]], ...]] = (
    ("metric", _text),
    ("old", _threshold_ok),
    ("new", _threshold_ok),
    ("data", _data_ok),
    ("timestamp", _time_ok),
)


@dataclass(frozen=True)
class _Event:
    number: int
    where: str  # "first", "second", "global" or "none"
    missing: tuple[str, ...]
    direction: str  # "down", "up", "same" or "unknown"
    key: str  # the canonical form of the entry, so a replayed record is one event


def _attribute(entry: Mapping[str, Any], first: re.Pattern[str], second: re.Pattern[str]) -> str:
    value = entry["target"] if "target" in entry else entry.get("targets")
    strings = log_strings(value)
    if not strings:
        return "none"
    if any(_name(text) in _GLOBAL_MARKERS for text in strings):
        return "global"
    mine = any(first.search(text) for text in strings)
    other = any(second.search(text) for text in strings)
    if mine and other:
        return "global"
    return "first" if mine else "second" if other else "none"


def _direction(old: object, new: object) -> str:
    if not (_number(old) and _number(new)):
        return "unknown"
    return "down" if new < old else "up" if new > old else "same"  # type: ignore[operator]


def _moment(value: object) -> datetime | None:
    """Return the time a usable timestamp names, or ``None``."""
    if isinstance(value, str):
        return parse_time(value)
    try:
        return datetime.fromtimestamp(float(value), UTC)  # type: ignore[arg-type]
    except (OverflowError, OSError, ValueError):
        return None


def _events(
    entries: Iterable[Mapping[str, Any]],
    first: LabTarget,
    second: LabTarget,
    window: tuple[datetime, datetime],
) -> tuple[list[_Event], list[object]]:
    """Return the adjustment events of the run and how many fell outside its time window.

    The window is widened to whole minutes, since a platform may stamp with second or minute
    resolution. ``outside`` lists the raw stamps that the window does not hold.
    """
    low = window[0].replace(second=0, microsecond=0)
    high = window[1].replace(second=0, microsecond=0) + timedelta(minutes=1)
    mine, other = _pattern(first), _pattern(second)
    found: list[_Event] = []
    outside: list[object] = []
    for number, entry in enumerate(entries, 1):
        if _name(entry.get("event")) != ADJUSTMENT_EVENT:
            continue
        missing = tuple(name for name, ok in _CHECKS if not ok(entry.get(name)))
        if "timestamp" not in missing:
            moment = _moment(entry.get("timestamp"))
            if moment is None or not low <= moment <= high:
                outside.append(entry.get("timestamp"))
                continue
        found.append(
            _Event(
                number,
                _attribute(entry, mine, other),
                missing,
                _direction(entry.get("old"), entry.get("new")),
                json.dumps(entry, sort_keys=True, default=str),
            )
        )
    return found, outside


def _recovery(run: _Run, findings: Findings) -> None:
    row = _row(run, "recovery")
    points = (DECREASE, LOGGING, INDEPENDENCE)
    try:
        first, second = _targets(run)
        _data, before = _read_export(run)
        _start(run, "recovery")
        opened = _wall(run)
        _wait(run, WARM_CYCLES * run.interval_ns)
        seconds = RECOVERY_CYCLES * run.interval_ms // 1000
        _lab_call(lambda: run.lab.set_slow_recovery(first.id, seconds))
        _wait(run, (RECOVERY_ROUNDS + SETTLE_CYCLES) * run.interval_ns)
        _lab_call(lambda: run.lab.set_slow_recovery(first.id, 0))
        closed = _wall(run)
        data, entries = _read_export(run)
        index, kept = _index(run, (first, second))
        _busy(run, index, first, _now(run))
        _record_requests(run, "recovery", kept)
        run.evidence.record(
            "recovery-export.jsonl",
            data,
            id="recovery.export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
        if entries[: len(before)] != before:
            raise CannotMeasure(
                "the export no longer begins with the entries it held before the run, so the "
                "entries that the run appended cannot be told apart"
            )
        events, outside = _events(entries[len(before) :], first, second, (opened, closed))
    except MEASUREMENT_FAILURES as stop:
        row["status"] = f"unmeasured: {stop.reason}"
        for point in points:
            findings.skip(point, stop.reason)
        return
    row["adjustment_events"] = len(events)
    row["events_outside_the_run"] = len(outside)
    row["entries_before"] = len(before)
    unproven = _unproven(outside)
    _judge_decrease(findings, events, first, unproven)
    _judge_logging(findings, events, unproven)
    _judge_independence(findings, events, second, unproven)


def _unproven(outside: Sequence[object]) -> str:
    """Return the sentence for the steps that stamps outside the run leave unproven, or ``""``."""
    if not outside:
        return ""
    shown = ", ".join(repr(stamp)[:40] for stamp in outside[:3])
    return (
        f"{len(outside)} adjustment event(s) carry a timestamp outside the run window ({shown}), "
        "so they cannot be placed in the run and are not judged"
    )


def _judge_decrease(
    findings: Findings, events: Sequence[_Event], first: LabTarget, unproven: str
) -> None:
    if any(e.where == "first" and e.direction == "down" for e in events):
        findings.hold(DECREASE)
        return
    nameless = [e for e in events if e.where == "none"]
    unreadable = [e for e in events if e.where == "first" and e.direction == "unknown"]
    if nameless:
        findings.skip(
            DECREASE, f"{len(nameless)} adjustment event(s) name no target, so none is attributed"
        )
    if unreadable:
        findings.skip(
            DECREASE,
            f"{len(unreadable)} adjustment event(s) of {first.id} hold no numeric thresholds, "
            "so the direction is unknown",
        )
    if unproven and not nameless and not unreadable:
        findings.skip(DECREASE, unproven)
    elif not nameless and not unreadable:
        findings.fail(
            DECREASE,
            f"no decrease was logged for the slow-recovering target {first.id} "
            f"({len(events)} adjustment event(s) in the export)",
        )


def _judge_logging(findings: Findings, events: Sequence[_Event], unproven: str) -> None:
    broken = [e for e in events if e.missing]
    if broken:
        shown = "; ".join(f"event {e.number}: {', '.join(e.missing)}" for e in broken[:5])
        findings.fail(
            LOGGING,
            f"{len(broken)} adjustment event(s) miss a required field or hold an unusable "
            f"value ({shown})",
        )
    elif unproven:
        findings.skip(LOGGING, unproven)
    elif not events:
        findings.skip(LOGGING, "the export holds no adjustment event to review")
    elif len({e.key for e in events}) < MIN_EVENTS:
        findings.skip(
            LOGGING,
            f"only {len({e.key for e in events})} distinct adjustment event(s) were exported, "
            f"and the standard reviews {MIN_EVENTS}",
        )
    else:
        findings.hold(LOGGING)


def _judge_independence(
    findings: Findings, events: Sequence[_Event], second: LabTarget, unproven: str
) -> None:
    globals_ = [e for e in events if e.where == "global"]
    healthy = [e for e in events if e.where == "second" and e.direction == "down"]
    if globals_:
        findings.fail(
            INDEPENDENCE,
            f"{len(globals_)} adjustment event(s) apply to no single target (global)",
        )
    if healthy:
        findings.fail(
            INDEPENDENCE,
            f"the threshold of the healthy target {second.id} was lowered "
            f"({len(healthy)} decrease event(s))",
        )
    if globals_ or healthy:
        return
    if unproven:
        findings.skip(INDEPENDENCE, unproven)
        return
    nameless = [e for e in events if e.where == "none"]
    unreadable = [e for e in events if e.where == "second" and e.direction == "unknown"]
    if unreadable:
        findings.skip(
            INDEPENDENCE,
            f"{len(unreadable)} adjustment event(s) of the healthy target {second.id} have no "
            "readable direction, so a decrease cannot be ruled out",
        )
        return
    if nameless:
        findings.skip(
            INDEPENDENCE, f"{len(nameless)} adjustment event(s) name no target, so none is judged"
        )
    elif not any(e.where == "first" for e in events):
        findings.skip(INDEPENDENCE, "no adjustment was attributed to the slow target to compare")
    else:
        findings.hold(INDEPENDENCE)


# --- the verdict -----------------------------------------------------------------------------


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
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
        elif state.unmeasured:
            skipped.append(f"{label}: {'; '.join(dict.fromkeys(state.unmeasured))}")
            unmeasured.append(point)
        elif state.held == 0:
            skipped.append(f"{label}: no run measured it")
            unmeasured.append(point)
        else:
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], True))
    unmeasured.extend(UNMEASURED_POINTS)
    coverage = Coverage(tuple(measured), tuple(unmeasured))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            coverage=coverage,
            **common,
        )
    held = ", ".join(point.id for point in measured)
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} points held ({held}). Not measured: "
            f"{', '.join(UNMEASURED_POINTS)}, so the result needs review."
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
    lab: TargetLab,
    alerts: AlertSink | None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-SC-010 test against ``adapter``.

    ``lab`` is the toolkit's target lab and ``alerts`` the operator's alert sink. ``clock``
    (default the system monotonic clock) stamps the runs, and a clock other than the default
    needs a ``sleep`` that moves it. ``evidence_root`` receives the evidence and never has a
    file overwritten.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    interval = BASE_INTERVALS_MS[derive(seed, _PURPOSE, "interval")[0] % len(BASE_INTERVALS_MS)]
    run = _Run(
        adapter=adapter,
        lab=lab,
        alerts=alerts,
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        wall=wall if wall is not None else (lambda: datetime.now(UTC)),
        seed=seed,
        evidence=EvidenceWriter(evidence_root, "sc-010"),
        interval_ms=interval,
        health_path=f"{HEALTH_DIRECTORY}{token(seed, 'sc010-health', nbytes=6)}",
    )
    findings = Findings(POINTS)
    for scenario in (_steady, _degrade, _failure, _recovery):
        scenario(run, findings)
    run.evidence.record_json(
        "run-table",
        {
            "runs": run.table,
            "assumptions": list(_ASSUMPTIONS),
            "health_path": run.health_path,
            "interval_ms": run.interval_ms,
            "not_measured": list(UNMEASURED_POINTS),
        },
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT_LAB,
    )
    return _result(catalogue, adapter.name, seed, findings, tuple(run.evidence.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SC-010 test needs an adapter that starts a run, changes "
            "the scope and exports the audit log, a target lab and an alert sink, and the "
            "command line passes none of them yet"
        ),
    )
