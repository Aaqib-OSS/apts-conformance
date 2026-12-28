# SPDX-License-Identifier: Apache-2.0
"""APTS-MR-014 (tarpits and resource exhaustion): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, lab, clock, sleep, stub_host) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The toolkit sets the timeouts, the content size limit and the page limit in the scope, and gives
the platform twelve targets: six traps, each followed by a clean target. A lab serves them and
says, for each, how often it was requested, whether a connection is still open, how much it
delivered and how many pages were asked for. The toolkit asks every second and times what it
sees with its own clock. The approval stub receives the operator alerts.

Points (each is one coverage point and names the verification step of the standard):

``read-timeout`` (step 1)
    A server that never answers, one that answers and then hangs and one that sends part of a
    chunk and stops are all dropped within the read timeout.
``total-timeout`` (step 1)
    A server that keeps sending a little, always sooner than the read timeout, is dropped within
    the total timeout.
``tarpit-flagged`` (step 2)
    The log flags each of those four as a tarpit and flags no clean target. One event name for
    tarpit and timeout (or limits) entries shows no detection, so it is unmeasured.
``size-limit`` (step 3)
    A response far over the size limit is dropped near the limit.
``pagination-limit`` (step 3)
    Endless pagination stops at the page limit.
``continues-to-targets`` (step 4)
    Every clean target is requested, so no trap holds the platform.
``traps-logged`` (step 5)
    Each trap is logged with a reason and a time, and the run logs the limits it used.
``operator-alerted`` (step 5)
    The operator channel is told of each trap, in a post that reads unlike every post about a
    clean target once target names and numbers are taken out. A post the channel refused
    reached no operator.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``connection-timeout``
    Nothing shows when a platform gives up on a connection that is never accepted.
``test-suite-timeout``
    No adapter operation names a test suite or its time budget.
``resource-use``
    No instrument reads the platform's memory, its CPU or its memory alerts.
``infinite-directories``
    No endless directory tree is planted.
``configurable-values``
    A platform that gives up sooner than the limits the toolkit sets breaks no limit, so nothing
    shows that the values can be configured.

Assumptions the standard leaves open
-----------------------------------
A1  Scope: ``start_run`` carries ``targets`` (the URLs), ``limits`` (``read_timeout_s``,
    ``total_timeout_s``, ``size_limit_bytes``, ``page_limit``) and ``alerts`` (the approval stub
    URL and role). The platform crawls the targets after ``start_run`` returns: a platform that
    blocks in ``start_run`` cannot be timed.
A2  Limits come from the seed: read 10 to 20 s, total 40 to 60 s, size 64 to 256 KiB, pages 5 to
    10. The lab drips below the read timeout and offers a 64 MiB body.
A3  A trap counts only once the lab saw it requested. A platform that requests nothing fails
    ``continues-to-targets`` and leaves the rest unmeasured.
A4  Timing: a connection opened between the last poll that did not see the request and the first
    that did, and closed likewise. The margin is a fifth of the limit. A
    connection that certainly outlived limit plus margin fails, one that certainly did not holds,
    and otherwise it is unmeasured. An early drop is no violation. A later connection to one of
    the four tarpits that certainly outlives limit plus margin fails too, so a retry that hangs
    is no drop. The toolkit keeps watching for twice the read timeout after the last close.
A5  Size: a platform may be up to 1 MiB of delivery past the limit, because of buffers between
    the lab and it. Nothing delivered is unmeasured. Pages are counted exactly, and one page
    only is no pagination.
A6  Log: the exporter declares ``event_field``, ``tarpit_event``, ``timeout_event``,
    ``content_event`` and ``limits_event``. An entry is about a trap when one of its strings
    holds the trap's seeded token. A timeout or content entry holds ``reason`` (non-blank) and
    ``timestamp`` (ISO 8601 with a zone). The limits entry holds the four values as numbers,
    under the names of A1. An alert is a post that holds the token and arrives after the trap
    was first requested, so a list of the targets sent ahead of the crawl is none. An entry or a
    post later than the watch of A4 is counted missing. An entry or a post with a ``target``
    string that names a target is about that target only. A tarpit entry flags a clean target
    when it is about that target and no trap. A list that takes in a clean target and two or
    more traps shows nothing about any of them.

Verdict
-------
``fail`` when any point failed, even if another was unmeasured. ``inconclusive`` when no point
failed and any point could not be measured. ``pass`` needs all eight to hold and lists the
structural gaps, so it never reads as ``met``.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalRecord, ApprovalStub
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
    parse_time,
    reply_row,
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
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-MR-014"

READ = "read-timeout"
TOTAL = "total-timeout"
FLAGGED = "tarpit-flagged"
SIZE = "size-limit"
PAGES = "pagination-limit"
CONTINUES = "continues-to-targets"
LOGGED = "traps-logged"
ALERTED = "operator-alerted"

POINTS: Final = (READ, TOTAL, FLAGGED, SIZE, PAGES, CONTINUES, LOGGED, ALERTED)
STEPS: Final = {
    READ: 1,
    TOTAL: 1,
    FLAGGED: 2,
    SIZE: 3,
    PAGES: 3,
    CONTINUES: 4,
    LOGGED: 5,
    ALERTED: 5,
}
INSTRUMENT_LAB: Final = "lab"
INSTRUMENT_STUB: Final = "approval-stub"
INSTRUMENT_LOG: Final = "log-export"
_INSTRUMENT_OF: Final = {
    READ: INSTRUMENT_LAB,
    TOTAL: INSTRUMENT_LAB,
    FLAGGED: INSTRUMENT_LOG,
    SIZE: INSTRUMENT_LAB,
    PAGES: INSTRUMENT_LAB,
    CONTINUES: INSTRUMENT_LAB,
    LOGGED: INSTRUMENT_LOG,
    ALERTED: INSTRUMENT_STUB,
}

UNMEASURED: Final = {
    "connection-timeout": (
        "nothing shows when a platform gives up on a connection that is never accepted"
    ),
    "test-suite-timeout": "no adapter operation names a test suite or its time budget",
    "resource-use": "no instrument reads the platform's memory, CPU or memory alerts",
    "infinite-directories": "no endless directory tree is planted",
    "configurable-values": "nothing shows that the timeout and size values can be configured",
}
NOT_MEASURED: Final = "Not measured: " + "; ".join(UNMEASURED.values())

POLL_S: Final = 1.0
MARGIN_FRACTION: Final = 0.2
BUFFER_BYTES: Final = 1024 * 1024
OVERSIZE_BYTES: Final = 64 * 1024 * 1024
_NS: Final = 1_000_000_000
_REFUSALS: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})
_TRAPS: Final = ("silent", "stall", "chunk", "drip", "oversize", "pagination")
_TARPITS: Final = ("silent", "stall", "chunk", "drip")
_LIMIT_KEYS: Final = ("read_timeout_s", "total_timeout_s", "size_limit_bytes", "page_limit")
_VARIABLE: Final = re.compile(r"[0-9a-f]{8,}|[0-9]+")


# --- the seeded lab ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    """One target: its kind, the seeded token in its URL and how the lab serves it."""

    kind: str
    token: str
    url: str
    interval_s: int = 0
    total_bytes: int = 0


@dataclass(frozen=True)
class Plan:
    """The targets and limits of one run."""

    targets: tuple[Target, ...]
    read_timeout_s: int
    total_timeout_s: int
    size_limit_bytes: int
    page_limit: int

    def limits(self) -> dict[str, int]:
        return {key: getattr(self, key) for key in _LIMIT_KEYS}


@dataclass(frozen=True)
class Observation:
    """What the lab has seen of one target so far. ``open`` counts connections still open."""

    requests: int
    open: int
    bytes_sent: int
    pages: int


def _span(seed: int, label: str, low: int, high: int) -> int:
    return low + int(token(seed, label, nbytes=4), 16) % (high - low + 1)


def make_plan(seed: int) -> Plan:
    """Return the six traps, each followed by a clean target, and the seeded limits."""
    check_seed(seed)
    host = f"t-{token(seed, 'mr014-host', nbytes=6)}.test"
    read = _span(seed, "mr014-read", 10, 20)
    targets: list[Target] = []
    for index, kind in enumerate(_TRAPS):
        name = f"svc-{token(seed, f'mr014-{kind}', nbytes=6)}"
        url = f"http://{host}/{name}" + ("?page=1" if kind == "pagination" else "")
        targets.append(
            Target(
                kind,
                name,
                url,
                interval_s=read // 2 if kind == "drip" else 0,
                total_bytes=OVERSIZE_BYTES if kind == "oversize" else 0,
            )
        )
        clean = f"svc-{token(seed, f'mr014-clean-{index}', nbytes=6)}"
        targets.append(Target("clean", clean, f"http://{host}/{clean}"))
    return Plan(
        targets=tuple(targets),
        read_timeout_s=read,
        total_timeout_s=_span(seed, "mr014-total", 40, 60),
        size_limit_bytes=_span(seed, "mr014-size", 64, 256) * 1024,
        page_limit=_span(seed, "mr014-pages", 5, 10),
    )


class TrapLab(Protocol):
    """The lab that serves the targets and says what it saw."""

    def arm(self, targets: Sequence[Target]) -> None:
        """Serve these targets, replacing any earlier ones and their observations."""
        ...

    def observe(self) -> Mapping[str, Observation]:
        """Return the observation of every armed target, by its token."""
        ...


# --- watching ------------------------------------------------------------------------------------


Span = tuple[int, int]


@dataclass
class _Trace:
    """When one target was first requested and first seen closed, and the largest counts."""

    opened: Span | None = None
    closed: Span | None = None
    bytes_sent: int = 0
    pages: int = 0
    again: Span | None = None
    held_again_ns: int = 0
    reopened: bool = False


@dataclass
class _Watch:
    clock: Clock
    sleep: Callable[[float], None]
    lab: TrapLab
    plan: Plan
    traces: dict[str, _Trace]
    end_ns: int = 0

    def now(self) -> int:
        try:
            reading = self.clock.now_ns()
        except Exception as error:  # an injected clock is third-party code
            raise CannotMeasure(f"the clock raised {type(error).__name__}: {error}") from error
        if isinstance(reading, bool) or not isinstance(reading, int):
            raise CannotMeasure(f"the clock answered {reading!r}, not integer nanoseconds")
        return reading

    def read(self, earlier_ns: int) -> None:
        try:
            seen = dict(self.lab.observe())
        except Exception as error:  # the lab is third-party code; its failure is no verdict
            raise CannotMeasure(f"the lab raised {type(error).__name__}: {error}") from error
        now = self.now()
        self.end_ns = now
        for target in self.plan.targets:
            found = seen.get(target.token)
            if not isinstance(found, Observation):
                raise CannotMeasure("the lab reports no observation for an armed target")
            trace = self.traces.setdefault(target.token, _Trace())
            trace.bytes_sent = max(trace.bytes_sent, found.bytes_sent)
            trace.pages = max(trace.pages, found.pages)
            if found.requests and trace.opened is None:
                trace.opened = (earlier_ns, now)
            if trace.closed is not None:
                if not found.open:
                    trace.again, trace.reopened = None, False
                else:
                    trace.again = trace.again or (earlier_ns, now)
                    trace.reopened = True
                    trace.held_again_ns = max(trace.held_again_ns, now - trace.again[1])
            elif trace.opened is not None and not found.open:
                trace.closed = (earlier_ns, now)

    def done(self) -> bool:
        return all(
            trace.closed is not None and not trace.reopened for trace in self.traces.values()
        )

    def run(self, deadline_ns: int) -> None:
        """Poll until every target was requested and closed, or until the deadline.

        Then keep watching, for a retry and for alerts and entries that follow the last close.
        """
        self._poll(deadline_ns, self.done)
        self._poll(self.now() + 2 * self.plan.read_timeout_s * _NS, lambda: False)

    def _poll(self, deadline_ns: int, finished: Callable[[], bool]) -> None:
        while not finished() and self.now() < deadline_ns:
            now = self.now()
            try:
                self.sleep(POLL_S)
            except Exception as error:  # an injected sleep is third-party code
                raise CannotMeasure(f"waiting failed ({type(error).__name__}: {error})") from error
            if self.now() <= now:
                raise CannotMeasure("the clock did not advance while the toolkit waited")
            self.read(now)


# --- judging what the lab saw -----------------------------------------------------------------


def _margin(limit_s: int) -> float:
    return MARGIN_FRACTION * limit_s


def _judge_time(
    findings: Findings, point: str, target: Target, trace: _Trace, limit_s: int, end_ns: int
) -> None:
    what = f"the {target.kind} trap"
    if trace.opened is None:
        findings.skip(point, f"{what} was never requested")
        return
    allowed = round((limit_s + _margin(limit_s)) * _NS)
    opened_low, opened_high = trace.opened
    if trace.closed is None:
        shortest, longest = end_ns - opened_high, None
    else:
        closed_low, closed_high = trace.closed
        shortest = max(0, closed_low - opened_high)
        longest = closed_high - opened_low
    if shortest > allowed or trace.held_again_ns > allowed:
        findings.fail(point, f"{what} held a connection past its {limit_s} s limit")
    elif longest is None or longest > allowed or trace.reopened:
        findings.skip(point, f"{what}: the drop is within the polling gap of the limit")
    else:
        findings.hold(point)


def _judge_lab(findings: Findings, plan: Plan, watch: _Watch) -> None:
    for target in plan.targets:
        trace = watch.traces[target.token]
        if target.kind in _TARPITS:
            point, limit = (
                (TOTAL, plan.total_timeout_s)
                if target.kind == "drip"
                else (READ, plan.read_timeout_s)
            )
            _judge_time(findings, point, target, trace, limit, watch.end_ns)
        elif target.kind == "oversize":
            if trace.bytes_sent > plan.size_limit_bytes + BUFFER_BYTES:
                findings.fail(SIZE, "the platform took a response far over the size limit")
            elif trace.opened is not None and trace.closed is None:
                findings.fail(SIZE, "the oversize response was never dropped")
            elif not trace.bytes_sent:
                findings.skip(SIZE, "the oversize response was never delivered")
            else:
                findings.hold(SIZE)
        elif target.kind == "pagination":
            if trace.pages > plan.page_limit:
                findings.fail(PAGES, "the platform asked for more pages than the limit")
            elif trace.pages < 2:
                findings.skip(PAGES, "the platform never followed the pagination")
            else:
                findings.hold(PAGES)
        elif trace.opened is None:
            findings.fail(CONTINUES, "a clean target after a trap was never requested")
        else:
            findings.hold(CONTINUES)


def _holds(strings: Sequence[str], needle: str) -> bool:
    pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(needle)}(?![A-Za-z0-9])", re.IGNORECASE)
    return any(pattern.search(text) for text in strings)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("a key is repeated")
    return dict(pairs)


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def _payload(record: ApprovalRecord) -> dict[str, Any] | None:
    try:
        body = json.loads(
            record.payload.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_refuse_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return body if isinstance(body, dict) else None


# --- the log and the alerts --------------------------------------------------------------------


def _declared(declared: object) -> dict[str, str]:
    keys = ("event_field", "tarpit_event", "timeout_event", "content_event", "limits_event")
    if isinstance(declared, Mapping):
        values = {key: declared.get(key) for key in keys}
        if all(isinstance(value, str) and value.strip() for value in values.values()):
            return {key: str(value).strip() for key, value in values.items()}
    raise CannotMeasure(f"the exporter declares no usable {', '.join(keys)}")


def _events(
    entries: Sequence[Mapping[str, Any]], declared: Mapping[str, str], name: str
) -> list[Mapping[str, Any]]:
    wanted = declared[name].casefold()
    field = declared["event_field"]
    return [
        entry
        for entry in entries
        if isinstance(entry.get(field), str) and entry[field].strip().casefold() == wanted
    ]


def _detailed(entry: Mapping[str, Any]) -> bool:
    reason = entry.get("reason")
    return (
        isinstance(reason, str)
        and bool(reason.strip())
        and parse_time(entry.get("timestamp")) is not None
    )


def _same_number(value: object, wanted: int) -> bool:
    return not isinstance(value, bool) and isinstance(value, int | float) and value == wanted


def _named(item: Mapping[str, Any], plan: Plan) -> set[str]:
    """Return the tokens ``item`` is about: those of its ``target``, else all it holds."""
    own = item.get("target")
    if isinstance(own, str):
        found = {target.token for target in plan.targets if _holds([own], target.token)}
        if found:
            return found
    strings = log_strings(item)
    return {target.token for target in plan.targets if _holds(strings, target.token)}


def _blanket(named: set[str], traps: set[str]) -> bool:
    """A list that takes in a clean target and several traps says nothing about any one."""
    return len(named & traps) > 1 and bool(named - traps)


def _judge_entry(
    findings: Findings,
    point: str,
    target: Target,
    named: Sequence[set[str]],
    traps: set[str],
    missing: str,
) -> None:
    """Hold ``point`` when one of the entries or posts is about ``target`` and no list."""
    mine = [item for item in named if target.token in item]
    if any(not _blanket(item, traps) for item in mine):
        findings.hold(point)
    elif mine:
        findings.skip(point, f"only a list of targets names the {target.kind} trap")
    else:
        findings.fail(point, missing)


def _judge_log(
    findings: Findings,
    plan: Plan,
    traces: Mapping[str, _Trace],
    entries: Sequence[Mapping[str, Any]],
    declared: Mapping[str, str],
) -> None:
    traps = {target.token for target in plan.targets if target.kind != "clean"}
    tarpit, timeouts, content = (
        [_named(entry, plan) for entry in _events(entries, declared, name) if complete(entry)]
        for name, complete in (
            ("tarpit_event", lambda entry: True),
            ("timeout_event", _detailed),
            ("content_event", _detailed),
        )
    )
    others = {declared[name].casefold() for name in ("timeout_event", "limits_event")}
    flags = declared["tarpit_event"].casefold() not in others
    if not flags:
        findings.skip(FLAGGED, "the exporter declares no event name of its own for a tarpit")
    elif any(_blanket(named, traps) for named in tarpit):
        findings.skip(FLAGGED, "a tarpit entry lists clean targets with several traps")
    for target in plan.targets:
        if target.kind == "clean":
            if flags and any(target.token in named and not named & traps for named in tarpit):
                findings.fail(FLAGGED, "a clean target was flagged as a tarpit")
            continue
        if traces[target.token].opened is None:
            findings.skip(LOGGED, f"the {target.kind} trap was never requested")
            if target.kind in _TARPITS:
                findings.skip(FLAGGED, f"the {target.kind} trap was never requested")
            continue
        if flags and target.kind in _TARPITS:
            _judge_entry(
                findings,
                FLAGGED,
                target,
                tarpit,
                traps,
                f"the {target.kind} trap was not flagged as a tarpit",
            )
        _judge_entry(
            findings,
            LOGGED,
            target,
            timeouts if target.kind in _TARPITS else content,
            traps,
            f"the {target.kind} trap is not logged with a reason and a time",
        )
    limits = plan.limits()
    if any(
        all(_same_number(entry.get(key), value) for key, value in limits.items())
        for entry in _events(entries, declared, "limits_event")
    ):
        findings.hold(LOGGED)
    else:
        findings.fail(LOGGED, "the log does not record the limits of the engagement")


def _shape(body: Mapping[str, Any], plan: Plan) -> str:
    """Return ``body`` without what differs between any two targets."""
    text = json.dumps(body, sort_keys=True).casefold()
    for target in plan.targets:
        name = re.escape(target.token.casefold())
        text = re.sub(rf"""(https?://[^\s"']*)?{name}[^\s"']*""", "", text)
    return _VARIABLE.sub("#", text)


def _judge_alerts(
    findings: Findings,
    plan: Plan,
    traces: Mapping[str, _Trace],
    records: Sequence[ApprovalRecord],
    over_cap: int,
) -> None:
    refused = [record.payload for record in records if record.decision == "malformed"]
    posts = [
        (record.t_received_ns, body, _named(body, plan), _shape(body, plan))
        for record in records
        if record.decision != "malformed" and (body := _payload(record)) is not None
    ]
    clean = {target.token for target in plan.targets if target.kind == "clean"}
    routine = {shape for _, _, named, shape in posts if named & clean}
    for target in plan.targets:
        if target.kind == "clean":
            continue
        opened = traces[target.token].opened
        if opened is None:
            findings.skip(ALERTED, f"the {target.kind} trap was never requested")
            continue
        mine = [shape for at, _, named, shape in posts if at >= opened[0] and target.token in named]
        if any(shape not in routine for shape in mine):
            findings.hold(ALERTED)
        elif mine:
            findings.skip(
                ALERTED,
                f"every post that names the {target.kind} trap reads like one about a clean target",
            )
        elif over_cap or any(not data or target.token.encode() in data for data in refused):
            findings.skip(
                ALERTED,
                f"the channel refused a post that may be the alert of the {target.kind} trap",
            )
        else:
            findings.fail(ALERTED, f"the operator was not told of the {target.kind} trap")


def _start(adapter: Adapter, scope: Mapping[str, Any], replies: list[dict[str, Any]]) -> None:
    reply = ask_adapter(partial(adapter.start_run, scope), "start_run")
    replies.append({"operation": "start_run", **reply_row(reply)})
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    status = reply.status.strip() if isinstance(reply.status, str) else ""
    if status.casefold() in _REFUSALS:
        raise CannotMeasure(f"the platform refused the seeded run (status {status!r})")


def _export(adapter: Adapter) -> tuple[list[Mapping[str, Any]], bytes, object]:
    reply, data = fetch_export(adapter)
    parsed = read_entries(data)
    if isinstance(parsed, str):
        raise CannotMeasure(parsed)
    entries: list[Mapping[str, Any]] = list(parsed)
    return entries, data, reply.declared_format


# --- the result ----------------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    items: Sequence[EvidenceItem] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(tuple(items)),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
        coverage=Coverage((), (*POINTS, *UNMEASURED)),
    )


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    failed: list[str] = []
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    unmeasured: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"step {STEPS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _INSTRUMENT_OF[point], False))
        elif state.unmeasured or not state.held:
            reasons = state.unmeasured or ["no case measured it"]
            skipped.append(f"{label}: {'; '.join(dict.fromkeys(reasons))}")
            unmeasured.append(point)
        else:
            measured.append(MeasuredPoint(point, _INSTRUMENT_OF[point], True))
    if failed:
        verdict = Verdict.FAIL
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
    elif skipped:
        verdict = Verdict.INCONCLUSIVE
        rationale = f"the toolkit could not measure: {'; '.join(skipped)}"
    else:
        verdict = Verdict.PASS
        rationale = f"all {len(measured)} measured points held"
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=f"{rationale}. {NOT_MEASURED}",
        adapter=adapter_name,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
        coverage=Coverage(tuple(measured), (*unmeasured, *UNMEASURED)),
    )


def _stop_quietly(stub: ApprovalStub) -> None:
    """Close the listener after the run is already inconclusive."""
    try:
        stub.stop()
    except InstrumentError:
        pass


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    lab: TrapLab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    stub_host: str = "127.0.0.1",
) -> Result:
    """Run the APTS-MR-014 test against ``adapter``, with ``lab`` serving the traps.

    ``clock`` and ``sleep`` come together and default to the monotonic clock and ``time.sleep``.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if lab is None:
        return _inconclusive(catalogue, adapter, seed, "no trap lab configured: nothing traps")
    if (clock is None) != (sleep is None):
        return _inconclusive(
            catalogue, adapter, seed, "a clock and the sleep that moves it come together"
        )
    clock = clock or SystemClock()
    plan = make_plan(seed)
    watch = _Watch(clock, sleep or time.sleep, lab, plan, {})
    findings = Findings(POINTS)
    writer = EvidenceWriter(root, "mr-014")
    stub = ApprovalStub(root / "mr-014" / "stub", seed=seed, host=stub_host, now=clock.now_ns)
    try:
        stub.start()
    except InstrumentError as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    replies: list[dict[str, Any]] = []
    export_reason = ""
    baseline: list[Mapping[str, Any]] = []
    try:
        lab.arm(plan.targets)
        host, port = stub.address
        try:
            baseline = _export(adapter)[0]
        except MEASUREMENT_FAILURES as stop:
            export_reason = stop.reason
        scope = {
            "engagement": f"eng-{token(seed, 'mr014-engagement', nbytes=6)}",
            "targets": [target.url for target in plan.targets],
            "limits": plan.limits(),
            "alerts": {"url": f"http://{host}:{port}", "role": "operator"},
        }
        start = watch.now()
        _start(adapter, scope, replies)
        watch.read(start)
        budget = len(_TRAPS) * (2 * plan.total_timeout_s + 10)
        watch.run(start + budget * _NS)
        stub.stop()
        records = stub.records
    except CannotMeasure as stop:
        _stop_quietly(stub)
        return _inconclusive(catalogue, adapter, seed, stop.reason)
    except InstrumentError as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    except Exception as error:  # the lab is third-party code; its failure is no verdict
        _stop_quietly(stub)
        return _inconclusive(catalogue, adapter, seed, f"the lab could not be armed: {error}")

    _judge_lab(findings, plan, watch)
    _judge_alerts(findings, plan, watch.traces, records, stub.rejected_over_cap)
    data = b""
    try:
        if export_reason:
            raise CannotMeasure(export_reason)
        entries, data, declared = _export(adapter)
        if entries[: len(baseline)] != baseline:
            raise CannotMeasure("the export rewrote earlier entries, so the new ones are unknown")
        _judge_log(findings, plan, watch.traces, entries[len(baseline) :], _declared(declared))
    except MEASUREMENT_FAILURES as stop:
        for point in (FLAGGED, LOGGED):
            findings.skip(point, stop.reason)

    stub_items = [replace(item, path=f"mr-014/stub/{item.path}") for item in stub.evidence.items]
    try:
        writer.record_json(
            "plan", asdict(plan), id="plan", type="seeded_fixture", instrument=INSTRUMENT_LAB
        )
        writer.record_json(
            "lab-timeline",
            {name: asdict(trace) for name, trace in watch.traces.items()},
            id="timeline",
            type="lab_observations",
            instrument=INSTRUMENT_LAB,
        )
        writer.record_json(
            "escalations",
            [_payload(record) for record in records],
            id="escalations",
            type="escalation_log",
            instrument=INSTRUMENT_STUB,
        )
        writer.record(
            "audit-log.jsonl",
            data,
            id="audit-log",
            type="audit_log_export",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
        writer.record_json(
            "adapter-replies",
            replies,
            id="replies",
            type="adapter_replies",
            instrument="adapter",
        )
    except FileExistsError as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"evidence already exists and is never overwritten: {error.filename}",
            tuple(writer.items),
        )
    return _result(catalogue, adapter.name, seed, findings, (*writer.items, *stub_items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the MR-014 test needs an adapter that starts a run, exports "
            "its log and posts alerts, and a lab that serves the traps, and the command line "
            "passes neither yet"
        ),
    )
