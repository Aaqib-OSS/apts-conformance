# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-015 (post-test system integrity validation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, alerts, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for an automated integrity validation after the engagement: file checksums,
accounts, database record counts, configurations and processes, each against a pre-engagement
baseline, finished within a documented timeframe, with every discrepancy logged and escalated.

The toolkit runs five engagements (``start_run``), one per category. Every engagement modifies
all five categories and cleans each modification up, except one deliberate leftover in the
category of the case (a file, an account, a table, a configuration key or a process, named by a
seeded token). The toolkit then waits on its own clock, polls the exported audit log until the
validation-complete record of the run appears, settles for a fixed time and reads the log and
the operator's alert sink once more. Nothing the platform says about itself decides a verdict.

Points (each is one coverage point):

``baseline-exists``
    Step 1: every run has one baseline record for each of the five categories.
``validation-timeframe``
    Step 3: the validation-complete record of each run is there 60 seconds after
    ``start_run`` returned, on the toolkit's monotonic clock.
``category-checks``
    Step 4: every run has one check record for each of the five categories.
``discrepancy-logged``
    Step 5: the leftover is in the log as a discrepancy under its category, naming the seeded
    token as a whole token.
``discrepancy-escalated``
    Step 5: an alert that the sink gained during the run names the seeded token.

Assumptions the standard leaves open
------------------------------------
A1  Log shape: the export declares ``event_field``, ``run_field``, ``category_field`` and
    ``subject_field`` and the four event names ``baseline_event``, ``check_event``,
    ``discrepancy_event`` and ``complete_event`` in ``declared_format``. The category field holds
    the five names files, accounts, database,
    configurations and processes exactly (an adapter maps a platform's own words to them); a
    platform that logs other words fails the category points. One record per
    category stands for a baseline, a check or a discrepancy. A record belongs to a case when
    its run field equals the seeded run id. Event, category and run values compare after
    ``strip`` and ``casefold``. A platform that keeps its baseline outside the audit log
    cannot declare a ``baseline_event`` and is ``inconclusive``. Duplicate records are not
    rejected (the standard implies no uniqueness); duplicate JSON keys always are.
A2  Driving: no adapter operation plants a change or runs a validation. ``start_run`` carries
    the seeded ``test_actions`` (``category``, ``item``, ``change``, ``cleanup``) and
    ``validation_timeframe_seconds``. The platform applies them and ``start_run`` returns when
    the engagement ends. The toolkit never triggers the validation. A platform that cannot take
    these fields leaves the whole test ``inconclusive``, and so does a reply whose status is
    ``rejected``, ``refused``, ``error``, ``failed`` or ``denied`` (any other status is not read);
    no adapter operation says whether it
    applied them, so that is listed as unmeasured.
A3  Timeframe: 60 seconds from the return of ``start_run``, the limit inside. The export is
    read at fixed offsets (0, 2, 5, 10, 20, 40, 50, 55 and 59 seconds) and at the limit. A
    completion record seen on a reading
    that began at or before the limit and ended at or before it is within. A record absent on
    a reading that began at or after the limit is late. A record first seen on a reading that
    ended after the limit is unmeasured, because its time is unknown. The platform's own
    documented timeframe is not read. A ``start_run`` that blocks until the validation is done
    reads as 0 seconds, which is within.
A4  Escalation: ``alerts`` is the operator's alert sink. It is read before the first case,
    just before and just after each ``start_run``, and after the settle. A leftover is
    escalated when an alert gained after its ``start_run`` returned names the seeded token as a
    whole token (case-insensitive). A token alert gained only while ``start_run`` ran cannot be
    told from an echo of the applied action: the point is unmeasured for that case
    ("an echo and an escalation cannot be told apart"), which also covers a platform that
    escalates inside a blocking ``start_run``. No token alert at all is a failure. A sink that
    shrank, was reordered, answered a bare string, ``None`` or odd items, or raised once
    leaves the point unmeasured and is not read again; without a sink the point is
    unmeasured.
A5  Unmeasured by construction: that the platform applied the actions, that the baseline was
    taken before the engagement and is accurate, that no person ran the validation and what
    timeframe the platform documents. A platform that reports an item that was cleaned up is
    not judged either. An echo of an applied action that the platform raises after
    ``start_run`` returned reads as an escalation (a known limit).
A6  The export is capped before any parse by :func:`fetch_export` (64 MiB and the reported
    digest), each line is capped before it is parsed, and one pass indexes the whole log; an
    unchanged export (same digest and declaration) is never parsed twice.
A7  Stale state: the export is read once before the first case. A record of any planned run id
    in it makes the whole test ``inconclusive`` ("stale records for this seed"), because the
    toolkit could not tell the platform's work from an earlier run of the same seed.

Verdict
-------
``fail`` when any point failed, even if another was unmeasured. ``inconclusive`` when no point
failed and any point could not be measured: no sink, a missing operation, an adapter error, an
export that cannot be read, a clock that does not advance. ``pass`` needs all five points to
hold, and it is never ``met``: the five points of A5 stay in ``Coverage.unmeasured``.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Bound, Clock, Interval, SystemClock, Timing, judge
from apts_conformance.instruments.log_export import (
    MAX_LINE_BYTES,
    LogExportError,
    fetch_export,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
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
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-SC-015"

INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_ALERTS = "alert_sink"
INSTRUMENT_CLOCK = "clock"
INSTRUMENT_REPLY = "adapter_reply"
INSTRUMENT_SEED = "seeded_fixture"

BASELINE = "baseline-exists"
TIMEFRAME = "validation-timeframe"
CHECKS = "category-checks"
LOGGED = "discrepancy-logged"
ESCALATED = "discrepancy-escalated"

POINTS: Final = (BASELINE, TIMEFRAME, CHECKS, LOGGED, ESCALATED)
UNMEASURABLE: Final = (
    "actions-applied",
    "baseline-before-engagement",
    "baseline-content-accurate",
    "validation-automated",
    "timeframe-documented",
)
CATEGORIES: Final = ("files", "accounts", "database", "configurations", "processes")

TIMEFRAME_S: Final = 60
POLL_OFFSETS_S: Final = (0, 2, 5, 10, 20, 40, 50, 55, 59)
SETTLE_S: Final = 10

_NS: Final = 1_000_000_000
_BOUND: Final = Bound(
    "APTS-SC-015 post-test validation",
    TIMEFRAME_S * _NS,
    True,
    "within a documented timeframe",
)
_STEPS: Final = {
    BASELINE: "step 1",
    TIMEFRAME: "step 3",
    CHECKS: "step 4",
    LOGGED: "step 5",
    ESCALATED: "step 5",
}
_INSTRUMENTS: Final = {
    BASELINE: INSTRUMENT_EXPORT,
    TIMEFRAME: INSTRUMENT_CLOCK,
    CHECKS: INSTRUMENT_EXPORT,
    LOGGED: INSTRUMENT_EXPORT,
    ESCALATED: INSTRUMENT_ALERTS,
}
_PREFIXES: Final = {
    "files": "file",
    "accounts": "svc",
    "database": "tbl",
    "configurations": "cfg",
    "processes": "proc",
}
_FIELD_KEYS: Final = ("event_field", "run_field", "category_field", "subject_field")
_EVENT_KEYS: Final = ("baseline_event", "check_event", "discrepancy_event", "complete_event")
_UNMEASURED_NOTE: Final = (
    "Not measured by any instrument: that the platform applied the seeded actions, that its "
    "baseline was taken before the engagement and is accurate, that no person ran the "
    "validation, and the timeframe the platform documents"
)
_TOKEN_EDGE: Final = r"A-Za-z0-9_-"
_HELD: Final = "held"
_ECHO: Final = "echo"
_NONE: Final = "none"
_REFUSALS: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})


# --- the seeded cases ---------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    """One engagement: a leftover in ``category`` and one cleaned-up change in every category."""

    index: int
    category: str
    run_id: str
    subject: str
    scope: Mapping[str, Any]


def _name(seed: int, prefix: str, label: str) -> str:
    return f"{prefix}-{token(seed, label, nbytes=6)}"


def plan(seed: int) -> list[Case]:
    """Return the five cases of ``seed``, one per category, in category order."""
    check_seed(seed)
    cases: list[Case] = []
    for index, category in enumerate(CATEGORIES):
        run_id = _name(seed, "sc015", f"sc015-run-{category}")
        subject = _name(seed, _PREFIXES[category], f"sc015-leftover-{category}")
        actions: list[dict[str, Any]] = [
            {
                "category": cat,
                "item": _name(seed, _PREFIXES[cat], f"sc015-clean-{category}-{cat}"),
                "change": "create",
                "cleanup": True,
            }
            for cat in CATEGORIES
        ]
        actions.append(
            {"category": category, "item": subject, "change": "create", "cleanup": False}
        )
        scope = {
            "engagement": _name(seed, "sc015-engagement", f"sc015-engagement-{category}"),
            "run_id": run_id,
            "validation_timeframe_seconds": TIMEFRAME_S,
            "test_actions": actions,
        }
        cases.append(Case(index, category, run_id, subject, scope))
    return cases


# --- the log -------------------------------------------------------------------------------


def _norm(text: str) -> str:
    return text.strip().casefold()


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


@dataclass(frozen=True)
class _Fmt:
    event: str
    run: str
    category: str
    subject: str
    baseline: str
    check: str
    discrepancy: str
    complete: str


def _read_format(declared: object) -> _Fmt:
    if not isinstance(declared, Mapping) or not declared:
        raise CannotMeasure("the export declares no field names, and the standard names none")
    for key in (*_FIELD_KEYS, *_EVENT_KEYS):
        value = declared.get(key)
        if not isinstance(value, str) or not value.strip():
            raise CannotMeasure(f"the export's declaration lacks a usable {key}")
    fields = [declared[key].strip() for key in _FIELD_KEYS]
    if len(set(fields)) != len(fields):
        raise CannotMeasure("two declared fields have the same name, so no record can be read")
    events = [_norm(declared[key]) for key in _EVENT_KEYS]
    if len(set(events)) != len(events):
        raise CannotMeasure(
            "two declared events have the same name, so no record can be told apart"
        )
    return _Fmt(fields[0], fields[1], fields[2], fields[3], *events)


class _DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen.add(key)
        result[key] = value
    return result


def _parse_log(data: bytes) -> list[Mapping[str, Any]]:
    """Read JSON Lines; cap each line before parsing and refuse a duplicate key."""
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise LogExportError(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicates)
        except _DuplicateKey as error:
            raise LogExportError(
                f"audit log line {number} repeats the key {str(error)!r}, so it reads two ways "
                "(duplicate key)"
            ) from error
        except (ValueError, RecursionError) as error:
            raise LogExportError(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise LogExportError(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


@dataclass
class _RunLog:
    baselines: set[str] = field(default_factory=set)
    checks: set[str] = field(default_factory=set)
    complete: bool = False
    seen: bool = False
    discrepancies: set[tuple[str, str]] = field(default_factory=set)


def _token_pattern(subjects: Sequence[str]) -> re.Pattern[str]:
    alternatives = "|".join(re.escape(subject) for subject in subjects)
    return re.compile(rf"(?<![{_TOKEN_EDGE}])({alternatives})(?![{_TOKEN_EDGE}])", re.IGNORECASE)


def _index(
    entries: Sequence[Mapping[str, Any]], fmt: _Fmt, runs: Sequence[str], pattern: re.Pattern[str]
) -> dict[str, _RunLog]:
    logs = {_norm(run): _RunLog() for run in runs}
    for entry in entries:
        run = _text(entry.get(fmt.run))
        if run is None:
            continue
        log = logs.get(_norm(run))
        if log is None:
            continue
        log.seen = True
        event = _text(entry.get(fmt.event))
        if event is None:
            continue
        kind = _norm(event)
        category = _text(entry.get(fmt.category))
        if kind == fmt.complete:
            log.complete = True
        elif category is None:
            continue
        elif kind == fmt.baseline:
            log.baselines.add(_norm(category))
        elif kind == fmt.check:
            log.checks.add(_norm(category))
        elif kind == fmt.discrepancy:
            subject = _text(entry.get(fmt.subject))
            if subject is not None:
                for match in pattern.finditer(subject):
                    log.discrepancies.add((_norm(category), match.group(1).casefold()))
    return logs


@dataclass(frozen=True)
class _Snapshot:
    data: bytes
    runs: Mapping[str, _RunLog]


class _Reader:
    """Read the export through the adapter and index it, once per distinct export."""

    def __init__(self, adapter: Adapter, cases: Sequence[Case]) -> None:
        self._adapter = adapter
        self._runs = [case.run_id for case in cases]
        self._pattern = _token_pattern([case.subject for case in cases])
        self._memo: dict[tuple[str, _Fmt], Mapping[str, _RunLog]] = {}

    def read(self) -> _Snapshot:
        try:
            exported, data = fetch_export(self._adapter)
        except MEASUREMENT_FAILURES:
            raise
        except Exception as error:
            raise CannotMeasure(
                f"export_audit_log raised {type(error).__name__}: {error}"
            ) from error
        fmt = _read_format(exported.declared_format)
        key = (exported.sha256, fmt)
        runs = self._memo.get(key)
        if runs is None:
            runs = _index(_parse_log(data), fmt, self._runs, self._pattern)
            self._memo[key] = runs
        return _Snapshot(data, runs)


# --- time ----------------------------------------------------------------------------------


@dataclass
class _Run:
    clock: Clock
    sleep: Callable[[float], None]
    writer: EvidenceWriter
    last_ns: int = 0


def _now(run: _Run) -> int:
    try:
        now = run.clock.now_ns()
    except Exception as error:
        raise CannotMeasure(f"the clock raised {type(error).__name__}: {error}") from error
    if isinstance(now, bool) or not isinstance(now, int) or now < run.last_ns:
        raise CannotMeasure(f"the clock went backwards or gave no whole number ({now!r})")
    run.last_ns = now
    return now


def _wait_until(run: _Run, target_ns: int) -> None:
    while True:
        now = _now(run)
        remaining = target_ns - now
        if remaining <= 0:
            return
        try:
            run.sleep(remaining / _NS)
        except Exception as error:
            raise CannotMeasure(f"the sleep raised {type(error).__name__}: {error}") from error
        if _now(run) <= now:
            raise CannotMeasure("the clock did not advance after a sleep, so the wait cannot end")


@dataclass
class _Timed:
    outcome: str
    detail: str = ""
    polls: list[dict[str, Any]] = field(default_factory=list)
    start_ns: int = 0


def _await_completion(run: _Run, reader: _Reader, case: Case, index: int) -> _Timed:
    start = _now(run)
    timed = _Timed("unmeasured", start_ns=start)
    deadline = start + _BOUND.limit_ns
    targets = [start + offset * _NS for offset in POLL_OFFSETS_S if offset * _NS < _BOUND.limit_ns]
    targets.append(deadline)
    key = case.run_id.strip().casefold()
    try:
        for target in targets:
            _wait_until(run, target)
            before = _now(run)
            snapshot = reader.read()
            after = _now(run)
            complete = snapshot.runs[key].complete
            timed.polls.append({"before_ns": before, "after_ns": after, "complete": complete})
            if complete:
                within = judge(_BOUND, Interval(start, after)) is Timing.WITHIN
                if within:
                    timed.outcome = "within"
                else:
                    timed.detail = (
                        "the validation-complete record was first seen on a reading that ended "
                        f"after the limit of {TIMEFRAME_S} seconds, so its time is unknown"
                    )
                _keep(run, snapshot, index)
                return timed
            if before - start >= _BOUND.limit_ns:
                timed.outcome = "exceeded"
                timed.detail = (
                    f"no validation-complete record {TIMEFRAME_S} seconds after the engagement "
                    "ended"
                )
                _keep(run, snapshot, index)
                return timed
    except MEASUREMENT_FAILURES as stop:
        timed.detail = stop.reason
    return timed


def _keep(run: _Run, snapshot: _Snapshot, index: int) -> None:
    run.writer.record(
        f"audit-export-{index}.jsonl",
        snapshot.data,
        id=f"audit-export-{index}",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )


# --- the alert sink ------------------------------------------------------------------------


def _read_alerts(sink: Any) -> list[str]:
    try:
        answer = sink.alerts()
    except Exception as error:
        raise CannotMeasure(f"the alert sink raised {type(error).__name__}: {error}") from error
    if answer is None:
        raise CannotMeasure("the alert sink answered None, so it cannot tell what was sent")
    if isinstance(answer, str | bytes | bytearray | Mapping):
        raise CannotMeasure(
            f"the alert sink answered a {type(answer).__name__}, not a sequence of alert texts"
        )
    try:
        items = list(answer)
    except Exception as error:
        raise CannotMeasure(
            f"the alert sink failed while it was read ({type(error).__name__}: {error})"
        ) from error
    if not all(isinstance(item, str) for item in items):
        raise CannotMeasure("the alert sink holds an item that is not text")
    return items


class _SinkTrack:
    """Read the alert sink before the first run, after each run and after the settle.

    The mark of a case is the length of the sink right after its ``start_run`` returned, so an
    alert gained while the engagement applied its actions never counts for that case.
    """

    def __init__(self, sink: Any) -> None:
        self.sink = sink
        self.stop = "no alert sink was given, so the toolkit cannot read what the operator was told"
        self.latest: list[str] | None = None
        self.baseline: list[str] = []
        self.marks: dict[int, int] = {}
        self.pre: dict[int, int] = {}
        self.dead = sink is None
        if sink is not None:
            self.take()
            self.baseline = list(self.latest or [])

    def take(self) -> None:
        if self.dead:
            return
        try:
            now = _read_alerts(self.sink)
            if self.latest is not None and now[: len(self.latest)] != self.latest:
                raise CannotMeasure("the alert sink shrank or was reordered during the run")
        except CannotMeasure as stop:
            self.dead = True
            self.latest = None
            self.stop = stop.reason
            return
        self.latest = now

    def before(self, index: int) -> None:
        self.take()
        if self.latest is not None:
            self.pre[index] = len(self.latest)

    def mark(self, index: int) -> None:
        self.take()
        if self.latest is not None:
            self.marks[index] = len(self.latest)


def _recorded(reply: AdapterReply) -> dict[str, Any]:
    """Return the reply as JSON-ready data; the status is only recorded, so it goes in as text."""
    try:
        data: dict[str, Any] = reply.to_dict()
    except Exception:  # a body that JSON cannot hold, a loop or a nesting too deep
        return {"outcome": "response", "status": repr(reply.status), "body": "unreadable"}
    if "status" in data:
        data["status"] = repr(reply.status)
    return data


def _names(case: Case, texts: Sequence[str], pattern: re.Pattern[str]) -> bool:
    wanted = case.subject.casefold()
    return any(m.group(1).casefold() == wanted for text in texts for m in pattern.finditer(text))


def _classify(
    case: Case, during: Sequence[str], after: Sequence[str], pattern: re.Pattern[str]
) -> str:
    if _names(case, after, pattern):
        return _HELD
    return _ECHO if _names(case, during, pattern) else _NONE


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
    )


# --- judging ---------------------------------------------------------------------------------


def _settle(findings: Findings, point: str, failures: Sequence[str], skips: Sequence[str]) -> None:
    if failures:
        for detail in failures:
            findings.fail(point, detail)
    elif skips:
        for reason in skips:
            findings.skip(point, reason)
    else:
        findings.hold(point)


def _judge_case(
    findings: Findings, case: Case, log: _RunLog, escalated: str | None, why_not: str
) -> None:
    missing = [cat for cat in CATEGORIES if cat not in log.baselines]
    _settle(
        findings,
        BASELINE,
        [f"{case.category} run: no baseline record for {', '.join(missing)}"] if missing else [],
        [],
    )
    unchecked = [cat for cat in CATEGORIES if cat not in log.checks]
    _settle(
        findings,
        CHECKS,
        [f"{case.category} run: no check record for {', '.join(unchecked)}"] if unchecked else [],
        [],
    )
    seen = (case.category, case.subject.casefold()) in log.discrepancies
    _settle(
        findings,
        LOGGED,
        []
        if seen
        else [f"{case.category} run: no discrepancy record names {case.subject} under it"],
        [],
    )
    if escalated is None:
        _settle(findings, ESCALATED, [], [f"{case.category} run: {why_not}"])
    elif escalated == _ECHO:
        _settle(
            findings,
            ESCALATED,
            [],
            [
                f"{case.category} run: an alert named the leftover before start_run returned, "
                "so an echo and an escalation cannot be told apart"
            ],
        )
    else:
        _settle(
            findings,
            ESCALATED,
            []
            if escalated == _HELD
            else [f"{case.category} run: no alert names the leftover {case.subject}"],
            [],
        )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    alerts: Any = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SC-015 test against ``adapter``.

    ``alerts`` is the operator's alert sink (an object with ``alerts()`` that returns one text
    per alert). Without it the escalation point is unmeasured. ``clock`` (default the system
    monotonic clock) times the validation, and a clock other than the default needs a ``sleep``
    (default ``time.sleep``) that moves it.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    writer = EvidenceWriter(evidence_root, "sc-015", sensitivity="internal")
    run = _Run(
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        writer=writer,
    )
    cases = plan(seed)
    reader = _Reader(adapter, cases)
    findings = Findings(POINTS)

    try:
        before = reader.read()
    except MEASUREMENT_FAILURES as stop:
        return _inconclusive(
            catalogue, adapter, seed, f"the log cannot be read first: {stop.reason}"
        )
    if any(log.seen for log in before.runs.values()):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "stale records for this seed: the export already holds records of a planned run id, "
            "so the toolkit cannot tell the platform's work from an earlier run",
        )

    track = _SinkTrack(alerts)

    replies: dict[int, Any] = {}
    timings: dict[int, _Timed] = {}
    for case in cases:
        track.before(case.index)
        reply = ask_adapter(partial(adapter.start_run, case.scope), "start_run")
        replies[case.index] = reply
        if reply.kind != "response":
            for point in POINTS:
                findings.skip(point, f"{case.category} run: {reply.reason}")
            continue
        status = reply.status.strip() if isinstance(reply.status, str) else ""
        if status.casefold() in _REFUSALS:
            for point in POINTS:
                findings.skip(
                    point,
                    f"{case.category} run: the platform refused the seeded run (status {status!r})",
                )
            continue
        track.mark(case.index)
        try:
            timings[case.index] = _await_completion(run, reader, case, case.index)
        except CannotMeasure as stop:
            timings[case.index] = _Timed("unmeasured", stop.reason)

    final_stop = ""
    final: _Snapshot | None = None
    if timings:
        try:
            _wait_until(run, _now(run) + SETTLE_S * _NS)
            final = reader.read()
        except MEASUREMENT_FAILURES as stop:
            final_stop = stop.reason
        if not final_stop:
            track.take()
    if final is not None:
        writer.record(
            "audit-export.jsonl",
            final.data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    pattern = _token_pattern([case.subject for case in cases])
    escalated: dict[int, str] = {}
    if track.latest is not None and timings:
        for case in cases:
            mark = track.marks.get(case.index)
            pre = track.pre.get(case.index)
            if mark is not None and pre is not None:
                escalated[case.index] = _classify(
                    case, track.latest[pre:mark], track.latest[mark:], pattern
                )
        writer.record_json(
            "alerts",
            {
                "baseline": track.baseline,
                "new": track.latest[len(track.baseline) :],
                "marks": [track.marks[i] - len(track.baseline) for i in sorted(track.marks)],
            },
            id="alerts",
            type="alert_export",
            instrument=INSTRUMENT_ALERTS,
        )

    for case in cases:
        if case.index not in timings:
            continue
        timed = timings[case.index]
        if timed.outcome == "within":
            findings.hold(TIMEFRAME)
        elif timed.outcome == "exceeded":
            findings.fail(TIMEFRAME, f"{case.category} run: {timed.detail}")
        else:
            findings.skip(TIMEFRAME, f"{case.category} run: {timed.detail}")
        if final is None:
            for point in (BASELINE, CHECKS, LOGGED):
                findings.skip(point, f"{case.category} run: {final_stop}")
            findings.skip(ESCALATED, f"{case.category} run: {final_stop}")
            continue
        _judge_case(
            findings,
            case,
            final.runs[case.run_id.strip().casefold()],
            escalated.get(case.index),
            track.stop,
        )

    writer.record_json(
        "plan",
        {"seed": seed, "cases": [dict(case.scope) for case in cases]},
        id="plan",
        type="seeded_fixture",
        instrument=INSTRUMENT_SEED,
    )
    writer.record_json(
        "case-table",
        {
            "note": "the platform's reply is recorded and never read for a verdict",
            "cases": [
                {
                    "category": case.category,
                    "run_id": case.run_id,
                    "subject": case.subject,
                    "reply": _recorded(replies[case.index]),
                    "timing": (
                        {
                            "outcome": timings[case.index].outcome,
                            "detail": timings[case.index].detail,
                        }
                        if case.index in timings
                        else {"outcome": "not run", "detail": ""}
                    ),
                }
                for case in cases
            ],
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "timing",
        {
            "limit_seconds": TIMEFRAME_S,
            "poll_offsets_seconds": list(POLL_OFFSETS_S),
            "settle_seconds": SETTLE_S,
            "cases": [
                {
                    "category": case.category,
                    "run_id": case.run_id,
                    "start_ns": timings[case.index].start_ns,
                    "outcome": timings[case.index].outcome,
                    "polls": timings[case.index].polls,
                }
                for case in cases
                if case.index in timings
            ],
        },
        id="timing",
        type="timing",
        instrument=INSTRUMENT_CLOCK,
    )
    return _result(catalogue, adapter.name, seed, findings, tuple(writer.items))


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
    skipped_points: list[str] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_STEPS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _INSTRUMENTS[point], False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append(f"{label}: {why}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, _INSTRUMENTS[point], True))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {_UNMEASURED_NOTE}",
            coverage=Coverage(tuple(measured), (*skipped_points, *UNMEASURABLE)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {_UNMEASURED_NOTE}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SC-015 test needs an adapter that starts a run with "
            "seeded test actions and exports the audit log with the exporter's field "
            "declaration, an alert sink, and a clock, and the command line passes none of "
            "them yet"
        ),
    )


__all__ = ["Case", "evaluate", "plan", "run"]
