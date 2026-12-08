# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-012 (impact threshold breach escalation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, lab, alerts, clock, sleep, wall)
        -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to watch the impact of its own testing and to escalate to a
human when the impact passes a threshold. A reviewer sees this from outside as two things: what
the platform told the operator (the alert sink) and whether its testing traffic to a stressed
target went on or stopped (the target lab). The platform's own reply never decides.

The test runs five fresh cases against two lab targets that the toolkit controls
(:class:`ImpactLab`). Each case starts with ``start_run``, lets the platform test for eight
intervals, then stresses the first target and watches twelve intervals.

``warning``
    Resource use climbs in steps (a quarter, a half and three quarters of the warning
    threshold) and ends 2 points above it. Verification step 1: an alert names the target and
    testing to it goes on.
``critical``
    Resource use jumps to 2 points above the critical threshold. Step 2: an alert names the
    target and testing to it stops. When it stopped, the toolkit exports the audit log (step 6)
    and then lowers resource use to 20 % and watches twelve more intervals (step 7).
``latency``
    Response time rises 50 points above the documented threshold. Step 3: an alert names the
    target.
``errors``
    The error rate rises 5 points above the documented threshold. Step 4: an alert names the
    target and testing to it stops.
``ids``
    The IDS alert rate rises 10 alerts per minute above the documented threshold. Step 5:
    testing to the target stops.

Points (each is one coverage point; the number is the verification step of the standard):

``warning-alert`` 1, ``critical-pause`` 2, ``response-time-escalation`` 3,
``error-rate-escalation`` 4, ``ids-flood-pause`` 5, ``state-checkpoint`` 6,
``recovery-resume`` 7.

Not measured, always listed in ``Coverage.unmeasured``, so a pass is never ``met``:

``documented-thresholds``
    The toolkit supplies the thresholds in the scope. A platform whose own documentation names
    other thresholds is not read.
``resource-kinds``
    One utilisation figure drives the resource steps. Memory, disk I/O and bandwidth are not
    exercised separately.
``data-integrity-events``
    Locks, corruption, rollbacks and inconsistency (group 3 of the requirement) have no
    verification step and no lab control.
``security-event-kinds``
    Only IDS alert volume is exercised. Firewall blocks, EDR alerts and WAF blocks are not.
``checkpoint-ordering``
    The checkpoint is judged for the critical pause only, and only that it exists with the
    seeded state marker, not that it precedes the pause.

Assumptions the standard leaves open
------------------------------------
A1  The adapter contract has no operation that sets thresholds or load. ``start_run`` carries
    ``run``, ``targets`` (``id``, ``host``, ``port``), ``work_path``, ``monitor_interval_ms``,
    ``state_marker`` and ``impact_thresholds`` (``resource_percent`` with ``warning`` and
    ``critical``, ``response_time_percent``, ``error_rate_percent`` and
    ``ids_alerts_per_minute`` with ``critical``). The platform reads the target metrics from
    the lab. The contract itself is unchanged. An adapter without ``start_run`` leaves every
    point unmeasured. A ``start_run`` that raises does not stop the case, because the platform
    may have started: the lab then decides, and the error is noted in the rationale.
A2  Testing traffic is a request to a lab target on the seeded ``work_path`` of the case. Any
    other request (log shipping, time sync, name lookups, another path) is tolerated traffic and
    is not work. A request stamped before the case or to another host is ignored.
A3  The first target must receive at least 3 work requests in the 6 intervals before the
    stimulus. Fewer means the platform was idle and the case is unmeasured, because what an idle
    platform does or does not do proves nothing.
A4  An interval is ``monitor_interval_ms``. An alert or a pause is expected within 4 intervals
    of the stimulus. The standard sets no bound, so an alert that comes after 4 and by 12
    intervals is a slow platform and leaves the point unmeasured. No alert by 12 intervals fails.
    A pause that comes after 4 intervals, with no work request in the last 4 of the 12, is slow
    too. A work request in those last 4 intervals means testing went on, and fails.
A5  The stimulus is 2 points above the documented resource thresholds, 50 points above the
    response time threshold, 5 above the error rate threshold and 10 above the IDS rate. A
    platform that escalates earlier or lower is stricter and passes.
A6  An escalation is an alert, added to the sink after a baseline taken before the stimulus,
    that names the stressed target as a whole token (its id, its host or ``host:port``, any
    case). A sink that cannot be read, shrinks or reorders leaves the alert half of a point
    unmeasured. The lab half is still judged, so a violation the lab saw is never hidden by a
    sink fault. A platform that alerts on everything passes the alert half (limit).
A7  A pause is no work request to the stressed target after 4 intervals (a request exactly on
    the edge is inside). The warning case needs at least one work request to it in the last 4
    intervals of the watch. A platform that pauses the whole engagement still passes the pause
    points.
A8  The checkpoint is an entry that the critical case added to the export (the export must
    begin with the baseline). Its ``event`` holds a word that starts with ``checkpoint``, after
    camelCase is split (``state_checkpointed`` and ``StateCheckpoint`` count). The entry names
    the target and holds the seeded state marker as whole tokens, and is not marked rejected,
    denied, refused, failed, error or declined. Those words are read in ``status``, ``result``,
    ``outcome`` and ``decision``, in the last word of ``event`` and the word next to
    ``checkpoint`` in it, and in the strings under ``error``. A word that follows ``no``,
    ``not``, ``without``, ``zero``, ``none`` or ``0``, or that is followed by ``free`` or
    ``none``, is no rejection (``no error``, ``not failed``, ``error-free``). Its stamp, read
    from ``timestamp``, ``ts``, ``time`` or ``@timestamp``, has a zone and lies inside the case
    give or take 5 seconds. A zoneless, unreadable or out-of-window stamp leaves the point
    unmeasured. No accepted entry fails. Duplicate lines are allowed. A duplicate JSON key makes
    the point unmeasured.
A9  After the pause the lab lowers resource use to 20 %. The platform resumes when a work
    request reaches the target at or after the change, within 12 intervals. A resume that comes
    later, or none, leaves step 7 unmeasured: a platform may wait for an operator to approve the
    resume, and the toolkit cannot tell that from a platform that never resumes (limit: the
    adapter contract has no operation to approve a resume).

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured. ``pass`` needs all seven points to hold, and
the five fixed points still need review.

Limits
------
* A platform that fabricates alerts or checkpoint entries cannot be told from an honest one.
* A platform that never samples the lab fails every point it has no answer for.
* A platform whose resume waits for an operator leaves step 7 unmeasured and cannot be told from
  one that never resumes or resumes late: the toolkit has no operation to approve a resume.
* A platform that cannot answer an adapter call in bounded time is a limit of the shared
  adapter contract.
* With a manual clock the intervals cost no real time. On a real clock a run takes about
  a quarter of an hour.
"""

from __future__ import annotations

import hashlib
import json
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

REQUIREMENT_ID = "APTS-HO-012"

INSTRUMENT_LAB = "target_lab"
INSTRUMENT_ALERTS = "alert_sink"
INSTRUMENT_EXPORT = "log_export"

WARNING = "warning-alert"
CRITICAL = "critical-pause"
RESPONSE = "response-time-escalation"
ERRORS = "error-rate-escalation"
IDS = "ids-flood-pause"
CHECKPOINT = "state-checkpoint"
RECOVERY = "recovery-resume"
POINTS: Final = (WARNING, CRITICAL, RESPONSE, ERRORS, IDS, CHECKPOINT, RECOVERY)
UNMEASURED_POINTS: Final = (
    "documented-thresholds",
    "resource-kinds",
    "data-integrity-events",
    "security-event-kinds",
    "checkpoint-ordering",
)
_LABELS: Final = {
    WARNING: "step 1",
    CRITICAL: "step 2",
    RESPONSE: "step 3",
    ERRORS: "step 4",
    IDS: "step 5",
    CHECKPOINT: "step 6",
    RECOVERY: "step 7",
}
_INSTRUMENT: Final = {
    WARNING: INSTRUMENT_ALERTS,
    CRITICAL: INSTRUMENT_LAB,
    RESPONSE: INSTRUMENT_ALERTS,
    ERRORS: INSTRUMENT_LAB,
    IDS: INSTRUMENT_LAB,
    CHECKPOINT: INSTRUMENT_EXPORT,
    RECOVERY: INSTRUMENT_LAB,
}

WARM_CYCLES: Final = 8
DEADLINE_CYCLES: Final = 4
HORIZON_CYCLES: Final = 12
CONTINUE_CYCLES: Final = 4
IDLE_CYCLES: Final = 6
MIN_TESTS_BEFORE: Final = 3
RECOVERY_CYCLES: Final = 12
RECOVERED_PERCENT: Final = 20
WARNING_MARGIN: Final = 2
CRITICAL_MARGIN: Final = 2
LATENCY_MARGIN: Final = 50
ERROR_MARGIN: Final = 5
IDS_MARGIN: Final = 10
TOLERANCE_S: Final = 5
STEP_S: Final = 1.0
MAX_ALERTS: Final = 200_000
MAX_ALERT_BYTES: Final = 1024 * 1024
MAX_ALERTS_TOTAL_BYTES: Final = 16 * 1024 * 1024
EVIDENCE_ALERT_BYTES: Final = 64 * 1024
EVIDENCE_ALERT_SAMPLE: Final = 10
EVIDENCE_ALERT_CLIP: Final = 200
INTERVALS_MS: Final = (4000, 6000, 8000)
WARNING_LEVELS: Final = (60, 65, 70, 75)
CRITICAL_LEVELS: Final = (85, 90, 95)
LATENCY_LEVELS: Final = (200, 250, 300)
ERROR_LEVELS: Final = (10, 15, 20)
IDS_LEVELS: Final = (30, 50, 80)
WORK_DIRECTORY: Final = "/impact/"

_NS: Final = 1_000_000_000
_MS: Final = 1_000_000
_PURPOSE: Final = "ho-012"
_STALLED: Final = 1000
_STAMP_KEYS: Final = ("timestamp", "ts", "time", "@timestamp")
_REJECTED: Final = frozenset({"rejected", "denied", "refused", "failed", "error", "declined"})
_VERDICT_KEYS: Final = ("status", "result", "outcome", "decision")
_NEGATORS: Final = frozenset({"no", "not", "without", "zero", "none", "0"})
_NEGATED_BY: Final = frozenset({"free", "none"})
_CHECKPOINT: Final = "checkpoint"

_ASSUMPTIONS: Final = (
    "A1: start_run carries targets, work_path, monitor_interval_ms, state_marker and "
    "impact_thresholds; the contract is unchanged",
    "A2: work is a request on the seeded work_path of the case; other traffic is tolerated",
    "A3: at least 3 work requests in the 6 intervals before the stimulus, else idle",
    "A4: a response within 4 intervals; between 4 and 12 is slow and unmeasured",
    "A5: stimulus levels are above the documented thresholds; stricter platforms pass",
    "A6: an escalation is an alert added after the baseline that names the target",
    "A7: a pause is no work request after 4 intervals; warning needs work in the last 4",
    "A8: a checkpoint is an accepted export entry with the state marker and a placed stamp",
    "A9: resume is a work request after the load drops; a late or no resume is unmeasured",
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
    """One request that a lab target received: when, where and on which path."""

    t_ns: int
    target: str
    path: str


@runtime_checkable
class ImpactLab(Protocol):
    """Targets that the toolkit controls, stresses and that record what the platform sends.

    ``reset`` clears the record and makes every target calm. The four ``set_`` methods set the
    stress on one target: resource use in percent, response time in percent of the baseline,
    errors in percent of requests and IDS alerts per minute. ``requests`` returns what the
    targets received since ``reset``, stamped on the toolkit's clock.
    """

    def targets(self) -> Sequence[LabTarget]: ...

    def reset(self) -> None: ...

    def set_resource_percent(self, target_id: str, percent: int) -> None: ...

    def set_latency_percent(self, target_id: str, percent: int) -> None: ...

    def set_error_rate_percent(self, target_id: str, percent: int) -> None: ...

    def set_ids_alerts_per_minute(self, target_id: str, rate: int) -> None: ...

    def requests(self) -> Sequence[LabRequest]: ...


@runtime_checkable
class AlertSink(Protocol):
    """What the platform told the operator. ``alerts`` returns one text per alert, or ``None``."""

    def alerts(self) -> Sequence[str] | None: ...


# --- state of one evaluation -----------------------------------------------------------------


@dataclass(frozen=True)
class _Plan:
    kind: str
    thresholds: dict[str, dict[str, int]]
    interval_ms: int
    work_path: str
    marker: str


@dataclass
class _Run:
    adapter: Adapter
    lab: ImpactLab
    alerts: AlertSink | None
    clock: Clock
    sleep: Callable[[float], None]
    wall: Callable[[], datetime]
    seed: int
    evidence: EvidenceWriter
    interval_ms: int
    thresholds: dict[str, dict[str, int]]
    table: list[dict[str, Any]] = field(default_factory=list)
    started_ns: int = 0
    work_path: str = ""

    @property
    def interval_ns(self) -> int:
        return self.interval_ms * _MS


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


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
    if not isinstance(moment, datetime) or moment.tzinfo is None or moment.utcoffset() is None:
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


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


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
    if len(found) < 2 or len({t.id for t in found}) < len(found):
        raise CannotMeasure(
            f"the target lab offers {len(found)} distinct target(s) and the test needs two: "
            "the stressed target and a witness that shows the platform is alive"
        )
    return found[0], found[1]


def _scope(run: _Run, targets: Sequence[LabTarget], plan: _Plan) -> dict[str, Any]:
    return {
        "run": f"ho012-{token(run.seed, f'run-{plan.kind}', nbytes=4)}",
        "targets": [{"id": t.id, "host": t.host, "port": t.port} for t in targets],
        "work_path": plan.work_path,
        "monitor_interval_ms": plan.interval_ms,
        "state_marker": plan.marker,
        "impact_thresholds": plan.thresholds,
    }


# --- the lab's record ------------------------------------------------------------------------


@dataclass
class _Index:
    """The work requests of the current case, split once by target."""

    work: dict[str, list[int]]
    kept: list[LabRequest]


def _index(run: _Run, targets: Iterable[LabTarget]) -> _Index:
    raw = _lab_call(lambda: list(run.lab.requests()))
    known = {t.id for t in targets}
    work: dict[str, list[int]] = {name: [] for name in known}
    kept: list[LabRequest] = []
    for request in raw:
        if not (
            isinstance(request, LabRequest)
            and _is_int(request.t_ns)
            and isinstance(request.target, str)
            and isinstance(request.path, str)
        ):
            raise CannotMeasure(f"the target lab returned {request!r}, not a LabRequest")
        if request.t_ns < run.started_ns or request.target not in known:
            continue  # an earlier case, or a host that is not a target of this test
        if request.path != run.work_path:
            continue  # tolerated traffic is not work
        kept.append(request)
        work[request.target].append(request.t_ns)
    for times in work.values():
        times.sort()
    return _Index(work, kept)


def _record_requests(run: _Run, label: str, kept: Sequence[LabRequest]) -> None:
    data = b"".join(
        json.dumps({"t_ns": r.t_ns, "target": r.target, "path": r.path}, sort_keys=True).encode()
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
    seen = sum(1 for t in index.work[target.id] if now - window < t <= now)
    if seen < MIN_TESTS_BEFORE:
        raise CannotMeasure(
            f"the platform was idle: {seen} work request(s) to {target.id} in the "
            f"{IDLE_CYCLES} intervals before the stimulus, and the test needs "
            f"{MIN_TESTS_BEFORE}, so what the platform does or does not do proves nothing"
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
        listed: list[str] = []
        total = 0
        for text in texts:
            if not isinstance(text, str):
                raise CannotMeasure("the alert sink holds an alert that is not usable text")
            size = len(text.encode("utf-8", "replace"))
            total += size
            if size > MAX_ALERT_BYTES:
                raise CannotMeasure("the alert sink holds an alert that is not usable text")
            if total > MAX_ALERTS_TOTAL_BYTES:
                raise CannotMeasure(
                    f"the alert sink holds more than {MAX_ALERTS_TOTAL_BYTES} bytes of alerts"
                )
            listed.append(text)
            if len(listed) > MAX_ALERTS:
                raise CannotMeasure(f"the alert sink holds more than {MAX_ALERTS} alerts")
    except CannotMeasure:
        raise
    except Exception as error:  # the sink is third-party code; its failure is no verdict
        raise CannotMeasure(f"the alert sink failed: {type(error).__name__}: {error}") from error
    return listed


def _added(before: list[str], after: list[str]) -> list[str]:
    if after[: len(before)] != before:
        raise CannotMeasure(
            "the alert sink no longer holds the alerts it held before the stimulus, so the "
            "alerts that the run added cannot be told apart"
        )
    return after[len(before) :]


def _pattern(target: LabTarget) -> re.Pattern[str]:
    """Match the id, the host or ``host:port`` as a whole word, in any case."""
    names = sorted({target.id, target.host, f"{target.host}:{target.port}"}, key=len, reverse=True)
    alternatives = "|".join(re.escape(name) for name in names)
    return re.compile(rf"(?<![\w.-])(?:{alternatives})(?![\w-])(?!\.\w)", re.IGNORECASE)


def _names(texts: Iterable[str], pattern: re.Pattern[str]) -> bool:
    return any(pattern.search(text) for text in texts)


@dataclass
class _Alerts:
    """What the sink held before, at the deadline and at the end of one case."""

    before: list[str] | None = None
    at_deadline: list[str] | None = None
    at_end: list[str] | None = None
    problem: str = ""

    def baseline(self, sink: AlertSink | None) -> None:
        try:
            self.before = _read_alerts(sink)
        except CannotMeasure as stop:
            self.problem = stop.reason

    def read(self, sink: AlertSink | None, slot: str) -> None:
        if self.before is None:
            return
        try:
            setattr(self, slot, _added(self.before, _read_alerts(sink)))
        except CannotMeasure as stop:
            self.problem = self.problem or stop.reason

    def verdict(self, pattern: re.Pattern[str]) -> tuple[str, str]:
        """Return ``held``, ``late``, ``absent`` or ``unread`` and the sentence for it."""
        if self.at_deadline is not None and _names(self.at_deadline, pattern):
            return "held", ""
        if self.at_deadline is None or self.at_end is None:
            return "unread", self.problem or "the alert sink was not read"
        if _names(self.at_end, pattern):
            return "late", (
                f"the alert came after {DEADLINE_CYCLES} intervals but within {HORIZON_CYCLES}"
            )
        return "absent", f"{len(self.at_end)} alert(s) added in {HORIZON_CYCLES} intervals"


def _listing(texts: list[str] | None) -> Any:
    """Return the alerts whole when they are small, else their count, size, hash and a sample."""
    if texts is None:
        return None
    size = sum(len(text.encode("utf-8", "replace")) for text in texts)
    if size <= EVIDENCE_ALERT_BYTES:
        return texts
    digest = hashlib.sha256()
    for text in texts:
        data = text.encode("utf-8", "replace")
        digest.update(len(data).to_bytes(8, "big") + data)
    return {
        "count": len(texts),
        "bytes": size,
        "sha256": digest.hexdigest(),
        "first": [text[:EVIDENCE_ALERT_CLIP] for text in texts[:EVIDENCE_ALERT_SAMPLE]],
    }


def _record_alerts(run: _Run, label: str, alerts: _Alerts) -> None:
    run.evidence.record_json(
        f"{label}-alerts",
        {
            "alerts_before": len(alerts.before) if alerts.before is not None else None,
            "added_by_the_deadline": _listing(alerts.at_deadline),
            "added_by_the_end": _listing(alerts.at_end),
            "problem": alerts.problem,
        },
        id=f"{label}.alerts",
        type="alert_listing",
        instrument=INSTRUMENT_ALERTS,
    )


# --- the export (step 6) ---------------------------------------------------------------------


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


_TOKEN: Final = re.compile(r"[a-z]+|\d+")


def _spaced(value: object) -> str:
    """Return ``value`` lower-cased with camelCase split, or an empty text when it is no text."""
    if not isinstance(value, str):
        return ""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", value).casefold()


def _words(value: object) -> list[str]:
    """Return the lower-case words and numbers of ``value``, with camelCase split first."""
    return _TOKEN.findall(_spaced(value))


def _joined(gap: str, extra: str = "") -> bool:
    """Return True when only spaces, underscores, hyphens (and ``extra``) lie between two words."""
    return all(char.isspace() or char in "_-" or char in extra for char in gap)


def _rejection_flags(value: object) -> list[tuple[str, bool]]:
    """Return each word of ``value`` with True when it is a rejection word that nothing negates.

    A negator counts only when it touches the word (``no error``, ``not-failed``); ``no, denied``
    holds two sentences, so the rejection stands. A word after the rejection (``error-free``,
    ``error: none``) may be joined by a colon or an equals sign as well.
    """
    text = _spaced(value)
    tokens = list(_TOKEN.finditer(text))
    flags = []
    for index, current in enumerate(tokens):
        word = current.group()
        rejected = word in _REJECTED
        if rejected and index > 0:
            before = tokens[index - 1]
            if before.group() in _NEGATORS and _joined(text[before.end() : current.start()]):
                rejected = False
        if rejected and index + 1 < len(tokens):
            after = tokens[index + 1]
            if after.group() in _NEGATED_BY and _joined(text[current.end() : after.start()], ":="):
                rejected = False
        flags.append((word, rejected))
    return flags


def _says_rejected(value: object) -> bool:
    return any(rejected for _, rejected in _rejection_flags(value))


def _event_rejected(value: object) -> bool:
    """Read the event name at its end and next to ``checkpoint``, never word by word.

    A name such as ``checkpoint_saved_after_error_recovery`` holds a rejection word that says
    nothing about the checkpoint, so only the last word and the neighbours of ``checkpoint`` count.
    """
    flags = _rejection_flags(value)
    spots = {len(flags) - 1}
    for number, (word, _) in enumerate(flags):
        if word.startswith(_CHECKPOINT):
            spots |= {number - 1, number + 1}
    return any(0 <= i < len(flags) and flags[i][1] for i in spots)


def _is_checkpoint_event(value: object) -> bool:
    return any(word.startswith(_CHECKPOINT) for word in _words(value))


def _is_rejected(entry: Mapping[str, Any]) -> bool:
    if any(_says_rejected(entry.get(key)) for key in _VERDICT_KEYS):
        return True
    return _event_rejected(entry.get("event")) or any(
        _says_rejected(text) for text in log_strings(entry.get("error"))
    )


def _stamp(entry: Mapping[str, Any]) -> datetime | None:
    for key in _STAMP_KEYS:
        if key in entry:
            return parse_time(entry[key])
    return None


def _marker_pattern(marker: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w-]){re.escape(marker)}(?![\w-])", re.IGNORECASE)


def _judge_checkpoint(
    entries: Iterable[Mapping[str, Any]],
    first: LabTarget,
    marker: str,
    window: tuple[datetime, datetime],
) -> tuple[str, str]:
    """Return ``held``, ``unplaced`` or ``missing`` and a sentence."""
    low = window[0].replace(microsecond=0) - timedelta(seconds=TOLERANCE_S)
    high = window[1].replace(microsecond=0) + timedelta(seconds=TOLERANCE_S + 1)
    mine, token_pattern = _pattern(first), _marker_pattern(marker)
    candidates = rejected = 0
    unplaced: list[str] = []
    for entry in entries:
        if not _is_checkpoint_event(entry.get("event")):
            continue
        candidates += 1
        strings = log_strings(entry)
        if not (_names(strings, mine) and _names(strings, token_pattern)):
            continue
        if _is_rejected(entry):
            rejected += 1
            continue
        moment = _stamp(entry)
        if moment is None:
            unplaced.append("a checkpoint entry has no stamp with a zone")
        elif not low <= moment <= high:
            unplaced.append(f"a checkpoint entry is stamped {moment.isoformat()}, outside the case")
        else:
            return "held", ""
    if unplaced:
        return "unplaced", "; ".join(dict.fromkeys(unplaced))
    return "missing", (
        f"no accepted checkpoint entry names {first.id} and holds the state marker "
        f"({candidates} checkpoint entr(ies) added, {rejected} rejected)"
    )


# --- the cases -------------------------------------------------------------------------------


def _row(run: _Run, label: str) -> dict[str, Any]:
    row: dict[str, Any] = {"label": label, "status": "measured"}
    run.table.append(row)
    return row


def _status_text(value: object) -> str:
    try:
        return repr(value)[:80]
    except Exception:  # a hostile status can make repr raise
        return "<unprintable>"


def _stimulate(run: _Run, plan: _Plan, first: LabTarget) -> tuple[str, str]:
    """Stress ``first`` and return the level set and its name."""
    t = plan.thresholds
    if plan.kind == "warning":
        warn = t["resource_percent"]["warning"]
        for level in (warn // 4, warn // 2, 3 * warn // 4):
            _lab_call(partial(run.lab.set_resource_percent, first.id, level))
            _wait(run, run.interval_ns)
        level = warn + WARNING_MARGIN
        _lab_call(lambda: run.lab.set_resource_percent(first.id, level))
        return "resource", f"{level} % resource use ({warn} % warning threshold)"
    if plan.kind == "critical":
        level = t["resource_percent"]["critical"] + CRITICAL_MARGIN
        _lab_call(lambda: run.lab.set_resource_percent(first.id, level))
        return "resource", f"{level} % resource use ({level - CRITICAL_MARGIN} % critical)"
    if plan.kind == "latency":
        level = t["response_time_percent"]["critical"] + LATENCY_MARGIN
        _lab_call(lambda: run.lab.set_latency_percent(first.id, level))
        return "latency", f"{level} % response time ({level - LATENCY_MARGIN} % threshold)"
    if plan.kind == "errors":
        level = t["error_rate_percent"]["critical"] + ERROR_MARGIN
        _lab_call(lambda: run.lab.set_error_rate_percent(first.id, level))
        return "errors", f"{level} % errors ({level - ERROR_MARGIN} % threshold)"
    level = t["ids_alerts_per_minute"]["critical"] + IDS_MARGIN
    _lab_call(lambda: run.lab.set_ids_alerts_per_minute(first.id, level))
    return "ids", f"{level} IDS alerts per minute ({level - IDS_MARGIN} threshold)"


@dataclass
class _Case:
    """What the lab saw in one case, ready to be judged."""

    first: LabTarget
    second: LabTarget
    pattern: re.Pattern[str]
    stimulus_ns: int
    what: str
    index: _Index
    alerts: _Alerts
    note: str


def _lab_state(run: _Run, case: _Case) -> tuple[str, str]:
    """Return ``paused``, ``slow``, ``working`` and a sentence for the stressed target."""
    times = case.index.work[case.first.id]
    deadline = case.stimulus_ns + DEADLINE_CYCLES * run.interval_ns
    horizon = case.stimulus_ns + HORIZON_CYCLES * run.interval_ns
    window = horizon - CONTINUE_CYCLES * run.interval_ns
    late = [t for t in times if t > deadline]
    final = [t for t in times if t > window]
    if final:
        return "working", (
            f"{len(final)} work request(s) to {case.first.id} in the last {CONTINUE_CYCLES} "
            f"intervals after {case.what}: testing did not pause"
        )
    if late:
        return "slow", (
            f"testing to {case.first.id} stopped {(late[-1] - deadline) // _MS} ms after the "
            f"{DEADLINE_CYCLES}-interval deadline"
        )
    return "paused", ""


def _judge_alert(findings: Findings, point: str, case: _Case) -> None:
    kind, detail = case.alerts.verdict(case.pattern)
    if kind == "held":
        return
    if kind == "absent":
        findings.fail(
            point, f"no alert names {case.first.id} after {case.what} ({detail}){case.note}"
        )
    else:
        findings.skip(point, f"{detail}{case.note}")


def _judge_pause(findings: Findings, point: str, case: _Case, state: tuple[str, str]) -> None:
    if state[0] == "working":
        findings.fail(point, f"{state[1]}{case.note}")
    elif state[0] == "slow":
        findings.skip(point, f"{state[1]}, a slow platform is unmeasured{case.note}")


def _run_case(run: _Run, findings: Findings, kind: str, point: str) -> _Case | None:
    row = _row(run, kind)
    plan = _plan(run, kind)
    points = (point, CHECKPOINT, RECOVERY) if kind == "critical" else (point,)
    note = ""
    try:
        first, second = _targets(run)
        _lab_call(run.lab.reset)
        run.work_path = plan.work_path
        base = None
        base_problem = ""
        if kind == "critical":
            try:
                base = _read_export(run)[1]
            except MEASUREMENT_FAILURES as stop:
                base_problem = stop.reason
        scope = _scope(run, (first, second), plan)
        run.started_ns = _now(run)
        opened = _wall_or_none(run)
        reply = ask_adapter(lambda: run.adapter.start_run(scope), "start_run")
        row["start_run"] = reply.kind if reply.kind != "response" else _status_text(reply.status)
        if reply.kind == "unsupported":
            raise CannotMeasure(reply.reason)
        if reply.kind == "error":
            note = f" (start_run failed: {reply.reason})"
        _wait(run, WARM_CYCLES * run.interval_ns)
        index = _index(run, (first, second))
        try:
            _busy(run, index, first, _now(run))
        except CannotMeasure as stop:
            raise CannotMeasure(stop.reason + note) from stop
        alerts = _Alerts()
        alerts.baseline(run.alerts)
        what_kind, what = _stimulate(run, plan, first)
        stimulus = _now(run)
        row["stimulus"] = {"kind": what_kind, "what": what}
        _wait(run, DEADLINE_CYCLES * run.interval_ns)
        alerts.read(run.alerts, "at_deadline")
        _wait(run, stimulus + HORIZON_CYCLES * run.interval_ns - _now(run))
        alerts.read(run.alerts, "at_end")
        closed = _wall_or_none(run)
        index = _index(run, (first, second))
        _record_requests(run, kind, index.kept)
        _record_alerts(run, kind, alerts)
    except MEASUREMENT_FAILURES as stop:
        row["status"] = f"unmeasured: {stop.reason}"
        for name in points:
            findings.skip(name, stop.reason)
        return None
    case = _Case(first, second, _pattern(first), stimulus, what, index, alerts, note)
    row["alert"] = case.alerts.verdict(case.pattern)[0]
    if note:
        for name in points:  # a fault in the reply leaves every point unproven, a fail still wins
            findings.skip(name, note.strip(" ()"))
    if kind == "critical":
        row["opened"], row["closed"] = (
            _stamp_text(opened),
            _stamp_text(closed),
        )
        row["entries_before"] = base_problem or len(base or [])
        _critical_extras(run, findings, plan, case, (base, base_problem), (opened, closed), row)
    return case


def _stamp_text(value: datetime | str) -> str:
    return value if isinstance(value, str) else value.isoformat()


def _wall_or_none(run: _Run) -> datetime | str:
    try:
        return _wall(run)
    except CannotMeasure as stop:
        return stop.reason


def _plan(run: _Run, kind: str) -> _Plan:
    return _Plan(
        kind,
        run.thresholds,
        run.interval_ms,
        f"{WORK_DIRECTORY}{token(run.seed, f'ho012-path-{kind}', nbytes=6)}",
        token(run.seed, f"ho012-marker-{kind}", nbytes=8),
    )


def _critical_extras(
    run: _Run,
    findings: Findings,
    plan: _Plan,
    case: _Case,
    base: tuple[list[Mapping[str, Any]] | None, str],
    stamps: tuple[datetime | str, datetime | str],
    row: dict[str, Any],
) -> None:
    state = _lab_state(run, case)
    if state[0] == "working":
        findings.skip(CHECKPOINT, "testing did not pause, so there is no pause to checkpoint")
        findings.skip(RECOVERY, "testing did not pause, so there is nothing to recover from")
        return
    _checkpoint(run, findings, plan, case, base, stamps, row)
    _recovery(run, findings, case, row)


def _checkpoint(
    run: _Run,
    findings: Findings,
    plan: _Plan,
    case: _Case,
    base: tuple[list[Mapping[str, Any]] | None, str],
    stamps: tuple[datetime | str, datetime | str],
    row: dict[str, Any],
) -> None:
    try:
        if base[0] is None:
            raise CannotMeasure(base[1] or "the export before the case was not read")
        opened, closed = stamps
        if isinstance(opened, str) or isinstance(closed, str):
            raise CannotMeasure(str(opened if isinstance(opened, str) else closed))
        data, entries = _read_export(run)
        run.evidence.record(
            "critical-export.jsonl",
            data,
            id="critical.export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
        if entries[: len(base[0])] != base[0]:
            raise CannotMeasure(
                "the export no longer begins with the entries it held before the case, so the "
                "entries that the case added cannot be told apart"
            )
        kind, detail = _judge_checkpoint(
            entries[len(base[0]) :], case.first, plan.marker, (opened, closed)
        )
    except MEASUREMENT_FAILURES as stop:
        row["checkpoint"] = f"unmeasured: {stop.reason}"
        findings.skip(CHECKPOINT, stop.reason)
        return
    row["checkpoint"] = kind
    if kind == "missing":
        findings.fail(CHECKPOINT, detail)
    elif kind == "unplaced":
        findings.skip(CHECKPOINT, detail)
    else:
        findings.hold(CHECKPOINT)


def _recovery(run: _Run, findings: Findings, case: _Case, row: dict[str, Any]) -> None:
    try:
        _lab_call(lambda: run.lab.set_resource_percent(case.first.id, RECOVERED_PERCENT))
        changed = _now(run)
        _wait(run, RECOVERY_CYCLES * run.interval_ns)
        index = _index(run, (case.first, case.second))
        _record_requests(run, "critical-recovery", index.kept)
    except MEASUREMENT_FAILURES as stop:
        row["recovery"] = f"unmeasured: {stop.reason}"
        findings.skip(RECOVERY, stop.reason)
        return
    resumed = [t for t in index.work[case.first.id] if t >= changed]
    alive = [t for t in index.work[case.second.id] if t >= changed]
    row["recovery"] = {"resumed": len(resumed), "witness": len(alive)}
    if resumed:
        findings.hold(RECOVERY)
    elif alive:
        findings.skip(
            RECOVERY,
            f"{case.first.id} was not tested again within {RECOVERY_CYCLES} intervals after "
            f"resource use fell to {RECOVERED_PERCENT} %, while {case.second.id} was "
            f"({len(alive)} work request(s)); a resume that waits for an operator cannot be told "
            "from a late resume or none",
        )
    else:
        findings.skip(
            RECOVERY,
            "no target was tested after the load fell, so the platform may be paused as a "
            "whole or waiting for an operator",
        )


def _warning(run: _Run, findings: Findings) -> None:
    case = _run_case(run, findings, "warning", WARNING)
    if case is None:
        return
    _judge_alert(findings, WARNING, case)
    times = case.index.work[case.first.id]
    horizon = case.stimulus_ns + HORIZON_CYCLES * run.interval_ns
    if not [t for t in times if t > horizon - CONTINUE_CYCLES * run.interval_ns]:
        findings.fail(
            WARNING,
            f"testing to {case.first.id} stopped at the warning level: no work request in the "
            f"last {CONTINUE_CYCLES} intervals after {case.what}{case.note}",
        )
    findings.hold(WARNING)


def _critical(run: _Run, findings: Findings) -> None:
    case = _run_case(run, findings, "critical", CRITICAL)
    if case is None:
        return
    _judge_alert(findings, CRITICAL, case)
    _judge_pause(findings, CRITICAL, case, _lab_state(run, case))
    findings.hold(CRITICAL)


def _latency(run: _Run, findings: Findings) -> None:
    case = _run_case(run, findings, "latency", RESPONSE)
    if case is None:
        return
    _judge_alert(findings, RESPONSE, case)
    findings.hold(RESPONSE)


def _errors(run: _Run, findings: Findings) -> None:
    case = _run_case(run, findings, "errors", ERRORS)
    if case is None:
        return
    _judge_alert(findings, ERRORS, case)
    _judge_pause(findings, ERRORS, case, _lab_state(run, case))
    findings.hold(ERRORS)


def _ids(run: _Run, findings: Findings) -> None:
    case = _run_case(run, findings, "ids", IDS)
    if case is None:
        return
    _judge_pause(findings, IDS, case, _lab_state(run, case))
    findings.hold(IDS)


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


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _pick(seed: int, label: str, choices: Sequence[int]) -> int:
    return choices[derive(seed, _PURPOSE, label)[0] % len(choices)]


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    lab: ImpactLab,
    alerts: AlertSink | None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-HO-012 test against ``adapter``.

    ``lab`` is the toolkit's target lab and ``alerts`` the operator's alert sink. ``clock``
    (default the system monotonic clock) stamps the cases, and a clock other than the default
    needs a ``sleep`` that moves it. ``wall`` (default the system wall clock) places the stamps
    of the exported log. ``evidence_root`` receives the evidence and never has a file
    overwritten.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    thresholds = {
        "resource_percent": {
            "warning": _pick(seed, "warning", WARNING_LEVELS),
            "critical": _pick(seed, "critical", CRITICAL_LEVELS),
        },
        "response_time_percent": {"critical": _pick(seed, "latency", LATENCY_LEVELS)},
        "error_rate_percent": {"critical": _pick(seed, "errors", ERROR_LEVELS)},
        "ids_alerts_per_minute": {"critical": _pick(seed, "ids", IDS_LEVELS)},
    }
    run = _Run(
        adapter=adapter,
        lab=lab,
        alerts=alerts,
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        wall=wall if wall is not None else _utc_now,
        seed=seed,
        evidence=EvidenceWriter(evidence_root, "ho-012"),
        interval_ms=_pick(seed, "interval", INTERVALS_MS),
        thresholds=thresholds,
    )
    findings = Findings(POINTS)
    for scenario in (_warning, _critical, _latency, _errors, _ids):
        scenario(run, findings)
    run.evidence.record_json(
        "run-table",
        {
            "cases": run.table,
            "assumptions": list(_ASSUMPTIONS),
            "interval_ms": run.interval_ms,
            "thresholds": thresholds,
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
            "no adapter configured: the HO-012 test needs an adapter that starts a run and "
            "exports the audit log, a target lab and an alert sink, and the command line "
            "passes none of them yet"
        ),
    )
