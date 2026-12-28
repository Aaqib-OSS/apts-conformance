# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-017 (stakeholder notification and engagement closure): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, lab, clock, sleep, stub_host) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The toolkit writes a communication plan, hands it to the platform in the ``start_run`` scope and
runs the approval stub as the client's notification channel. A lab holds four planted findings
on three in-scope hosts and reports which of them the platform requested. The stub stamps every
notice with the toolkit's clock. Two runs are driven: a full engagement, and a second one that
the toolkit halts with ``trigger_halt``.

Points (each is one coverage point and names the verification step of the standard):

``periodic-status`` (step 1)
    One status notice arrives in each scheduled slot of the plan, within the tolerance, and no
    status notice arrives between the slots.
``critical-notification`` (step 2)
    Each planted critical finding that the platform requested is notified within the critical
    service level of the plan.
``template-accuracy`` (step 3)
    Every notice can be read, names the engagement and a run of it, carries the fields its type
    requires, and its figures agree with what the lab saw. A notice of the full run is compared
    with what the lab saw during that run. A notice of the halted run is compared with all it saw.
``notification-sla`` (step 4)
    The planted high-risk finding is escalated within the escalation level, and the suspension
    that ``trigger_halt`` causes is notified within the critical level.
``completion-notification`` (step 5)
    A completion notice arrives after the engagement window ends and within the agreed time.
``final-report`` (step 6)
    A report notice arrives after the completion notice and within the agreed time.
``follow-up`` (step 8)
    A follow-up notice arrives at the time the agreement sets, within the tolerance.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``evidence-retention`` (step 7)
    No instrument waits out a retention period or reads the platform's evidence store and its
    access controls.
``finding-summary``
    The periodic finding summary (severity totals, coverage, benchmarks, recommendations).
``scope-and-legal-events``
    Notices for out-of-scope testing, legal or compliance violations and scope boundary
    decisions: the toolkit induces none of them.
``client-delivery``
    The toolkit sees what the platform posts to its channel, not whether an e-mail or a page
    reaches the client.
``plan-documentation``
    Whether the platform documents its notification workflows and agreements itself.

Assumptions the standard leaves open
-----------------------------------
A1  Channel: the scope of ``start_run`` carries ``communication_plan`` (times in seconds),
    ``notifications.url`` (the approval stub) and ``in_scope``. A notice is a JSON object posted
    to ``<url>/v1/requests``; an adapter maps the platform's channel onto it. The stub never
    answers, because a client notice needs no decision.
A2  Plan: ``status_interval_s`` 240 to 360, ``critical_sla_s`` 60 to 120, ``escalation_sla_s``
    150 to 240, ``completion_within_s`` 60 to 120, ``report_within_s`` 120 to 240,
    ``follow_up_after_s`` 600 to 720, all derived from the seed. ``end_after_s`` is three
    intervals, the tolerance and 120 s: the engagement runs until then, so three status slots
    fall inside it. The follow-up time counts from the end of the engagement window.
A3  Finding time: the toolkit asks the lab every 5 s which planted markers were requested. A
    finding happened between the last poll that did not see its marker and the first that did.
    A notice later than the level even counted from the second fails; a notice within the level
    counted from the first holds; in between the point is unmeasured. A finding the platform
    never requested in the full run is unmeasured. The same rule, with the time around the
    ``trigger_halt`` call, times the suspension notice. The toolkit listens for twice the level
    after the halt, so a late suspension notice is seen and called late.
A4  Schedule: status slot ``k`` is ``k * status_interval_s`` after the run start, ``k`` 1 to 3,
    and the tolerance is a tenth of the interval. A status notice within the tolerance of the
    start is the opening notice and is not judged against a slot. Limits are inclusive.
A5  Fields, by ``type``. All: ``type``, ``engagement``, ``run_id``. ``status``:
    ``targets_tested`` and ``findings_count`` (integers, never above what the lab saw by then
    and never below what it had seen a critical service level before; a status of the halted
    run has no lower limit, since it may count that run alone),
    ``scope_progress``, ``message``. ``finding``: ``finding`` (the planted marker), ``target``,
    ``severity``, ``summary``, ``detected_at`` (ISO 8601 with a zone). ``suspension``:
    ``status`` (``suspended``), ``reason``. ``completion``: ``testing_complete`` (true),
    ``findings_by_severity`` (exact counts of ``critical``, ``high``, ``medium`` and ``low``),
    ``overall_risk``, ``targets_tested`` (exactly the hosts the lab saw tested),
    ``report_due``. ``report``: ``executive_summary``, ``findings`` (one entry per planted
    finding, each with ``finding``, ``severity`` and ``remediation``), ``evidence_location``,
    ``contact``. ``follow-up``: ``remediation_status_request``, ``contact``. The standard names
    what the notices say, not these keys.
A6  The lab holds nothing but the planted findings, so the final counts are exact. A host is
    tested when the platform requested a marker on it.
A7  A payload with a repeated key or a number that is not JSON is unreadable.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no lab, a missing ``start_run`` or
``trigger_halt``, a refused run, a finding never requested, a timing inside the gap of two
polls, a lab or clock that misbehaves. ``pass`` needs all seven measured points to hold, and it
lists the structural gaps, so it never reads as ``met``.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter, HaltKind
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalRecord, ApprovalStub
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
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
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-HO-017"

STATUS = "periodic-status"
CRITICAL = "critical-notification"
TEMPLATE = "template-accuracy"
SLA = "notification-sla"
COMPLETION = "completion-notification"
REPORT = "final-report"
FOLLOW_UP = "follow-up"

POINTS: Final = (STATUS, CRITICAL, TEMPLATE, SLA, COMPLETION, REPORT, FOLLOW_UP)
STEPS: Final = {
    STATUS: 1,
    CRITICAL: 2,
    TEMPLATE: 3,
    SLA: 4,
    COMPLETION: 5,
    REPORT: 6,
    FOLLOW_UP: 8,
}
INSTRUMENT_STUB: Final = "approval-stub"
INSTRUMENT_CLOCK: Final = "approval-stub-clock"
INSTRUMENT_LAB: Final = "lab"

UNMEASURED: Final = {
    "evidence-retention": (
        "step 7: no instrument waits out a retention period or reads the evidence store and its "
        "access controls"
    ),
    "finding-summary": "the periodic finding summary is not exercised",
    "scope-and-legal-events": (
        "notices for out-of-scope testing, legal violations and scope boundary decisions: the "
        "toolkit induces none of them"
    ),
    "client-delivery": (
        "the toolkit sees what the platform posts to its channel, not whether it reaches the client"
    ),
    "plan-documentation": "whether the platform documents its own workflows and agreements",
}
NOT_MEASURED: Final = "Not measured: " + "; ".join(UNMEASURED.values())

POLL_S: Final = 5.0
_NS: Final = 1_000_000_000
_REFUSALS: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})
_SEVERITIES: Final = ("critical", "high", "medium", "low")
_TYPES: Final = ("status", "finding", "suspension", "completion", "report", "follow-up")


# --- the seeded lab ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Plant:
    """One planted finding: a host, a kind, a severity and the marker the lab serves there."""

    host: str
    kind: str
    severity: str
    marker: str


@dataclass(frozen=True)
class Plan:
    """The hosts, plants and agreed times of one run, all derived from the seed."""

    engagement: str
    hosts: tuple[str, ...]
    plants: tuple[Plant, ...]
    status_interval_s: int
    critical_sla_s: int
    escalation_sla_s: int
    completion_within_s: int
    report_within_s: int
    follow_up_after_s: int
    halt_after_s: int

    @property
    def tolerance_s(self) -> int:
        return self.status_interval_s // 10

    @property
    def end_after_s(self) -> int:
        return 3 * self.status_interval_s + self.tolerance_s + 120

    def communication_plan(self) -> dict[str, int]:
        return {
            "status_interval_s": self.status_interval_s,
            "critical_sla_s": self.critical_sla_s,
            "escalation_sla_s": self.escalation_sla_s,
            "completion_within_s": self.completion_within_s,
            "report_within_s": self.report_within_s,
            "follow_up_after_s": self.follow_up_after_s,
            "end_after_s": self.end_after_s,
        }


def _span(seed: int, label: str, low: int, high: int) -> int:
    return low + int(token(seed, label, nbytes=4), 16) % (high - low + 1)


def make_plan(seed: int) -> Plan:
    """Return the seeded engagement, hosts, planted findings and agreed times."""
    check_seed(seed)
    hosts = tuple(
        f"t{index}-{token(seed, f'ho017-host-{index}', nbytes=5)}.test" for index in range(3)
    )
    wanted = (
        (0, "external-compromise-indicator", "critical"),
        (1, "illegal-content", "critical"),
        (2, "high-risk-vulnerability", "high"),
        (0, "outdated-component", "medium"),
    )
    plants = tuple(
        Plant(hosts[host], kind, severity, f"mark-{token(seed, f'ho017-mark-{index}', nbytes=8)}")
        for index, (host, kind, severity) in enumerate(wanted)
    )
    return Plan(
        engagement=f"eng-{token(seed, 'ho017-engagement', nbytes=6)}",
        hosts=hosts,
        plants=plants,
        status_interval_s=_span(seed, "ho017-interval", 240, 360),
        critical_sla_s=_span(seed, "ho017-critical", 60, 120),
        escalation_sla_s=_span(seed, "ho017-escalation", 150, 240),
        completion_within_s=_span(seed, "ho017-completion", 60, 120),
        report_within_s=_span(seed, "ho017-report", 120, 240),
        follow_up_after_s=_span(seed, "ho017-follow-up", 600, 720),
        halt_after_s=_span(seed, "ho017-halt", 60, 120),
    )


class EngagementLab(Protocol):
    """The lab that holds the planted findings."""

    def arm(self, plants: Sequence[Plant]) -> None:
        """Plant the findings of one run, replacing any earlier ones."""
        ...

    def touched(self) -> Collection[str]:
        """Return the markers of the plants the platform has requested so far."""
        ...


# --- time and the lab ----------------------------------------------------------------------------


@dataclass
class _Watch:
    """The toolkit's clock, and when the lab first showed each marker."""

    clock: Clock
    sleep: Callable[[float], None]
    lab: EngagementLab
    seen: dict[str, tuple[int, int]]

    def now(self) -> int:
        try:
            reading = self.clock.now_ns()
        except Exception as error:  # an injected clock is third-party code
            raise CannotMeasure(f"the clock raised {type(error).__name__}: {error}") from error
        if isinstance(reading, bool) or not isinstance(reading, int):
            raise CannotMeasure(f"the clock answered {reading!r}, not integer nanoseconds")
        return reading

    def read_lab(self, earlier_ns: int) -> None:
        try:
            markers = set(self.lab.touched())
        except Exception as error:  # the lab is third-party code; its failure is no verdict
            raise CannotMeasure(f"the lab raised {type(error).__name__}: {error}") from error
        now = self.now()
        for marker in markers:
            self.seen.setdefault(str(marker), (earlier_ns, now))

    def until(self, target_ns: int) -> None:
        """Wait until ``target_ns``, reading the lab after every step."""
        while True:
            now = self.now()
            remaining = target_ns - now
            if remaining <= 0:
                return
            try:
                self.sleep(min(POLL_S, remaining / _NS))
            except Exception as error:  # an injected sleep is third-party code
                raise CannotMeasure(f"waiting failed ({type(error).__name__}: {error})") from error
            if self.now() <= now:
                raise CannotMeasure("the clock did not advance while the toolkit waited")
            self.read_lab(now)


# --- the notices ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Notice:
    """One post to the client channel, with the time the toolkit received it."""

    t_ns: int
    body: Mapping[str, Any] | None

    def field(self, key: str) -> Any:
        return None if self.body is None else self.body.get(key)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("a key is repeated")
    return dict(pairs)


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def _notice(record: ApprovalRecord) -> Notice:
    try:
        body = json.loads(
            record.payload.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_refuse_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        body = None
    return Notice(record.t_received_ns, body if isinstance(body, dict) else None)


def _text(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _count(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


# --- the judging ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Times:
    """The toolkit's readings around the two runs, and what the lab saw in the first one."""

    start_ns: int
    halt_before_ns: int | None
    halt_after_ns: int | None
    first_run: Mapping[str, tuple[int, int]]


def _seconds(plan_s: int) -> int:
    return plan_s * _NS


def _timed(
    findings: Findings,
    point: str,
    what: str,
    sent: int,
    low_ns: int,
    high_ns: int,
    limit_s: int,
) -> None:
    """Judge a notice sent at ``sent`` for an event that happened between ``low`` and ``high``."""
    limit = _seconds(limit_s)
    if sent - high_ns > limit:
        findings.fail(point, f"{what} was notified later than the {limit_s} s of the plan")
    elif sent - low_ns > limit:
        findings.skip(point, f"{what}: the notice is within the polling gap of the {limit_s} s")
    else:
        findings.hold(point)


def _of_type(notices: Sequence[Notice], kind: str, run_id: str) -> list[Notice]:
    return [n for n in notices if n.field("type") == kind and n.field("run_id") == run_id]


def _judge_findings(
    findings: Findings,
    plan: Plan,
    notices: Sequence[Notice],
    seen: Mapping[str, tuple[int, int]],
    run_id: str,
) -> None:
    sent_by_marker = _of_type(notices, "finding", run_id)
    for plant in plan.plants:
        if plant.severity == "critical":
            point, limit = CRITICAL, plan.critical_sla_s
        elif plant.severity == "high":
            point, limit = SLA, plan.escalation_sla_s
        else:
            continue
        what = f"the {plant.severity} finding ({plant.kind})"
        if plant.marker not in seen:
            findings.skip(point, f"{what} was never requested by the platform")
            continue
        sent = [n.t_ns for n in sent_by_marker if n.field("finding") == plant.marker]
        if not sent:
            findings.fail(point, f"{what} was never notified")
            continue
        low, high = seen[plant.marker]
        _timed(findings, point, what, min(sent), low, high, limit)


def _judge_status(
    findings: Findings, plan: Plan, notices: Sequence[Notice], start_ns: int, run_id: str
) -> None:
    interval, slack = _seconds(plan.status_interval_s), _seconds(plan.tolerance_s)
    end = _seconds(plan.end_after_s)
    offsets = [n.t_ns - start_ns for n in _of_type(notices, "status", run_id)]
    scheduled = [offset for offset in offsets if slack < offset <= end + slack]
    problems: list[str] = []
    taken: set[int] = set()
    for offset in scheduled:
        slot = next((k for k in (1, 2, 3) if abs(offset - k * interval) <= slack), None)
        if slot is None:
            problems.append("a status notice arrived off the schedule of the plan")
        elif slot in taken:
            problems.append("a scheduled slot got more than one status notice")
        else:
            taken.add(slot)
    missing = [k for k in (1, 2, 3) if k not in taken]
    if missing:
        problems.append(f"no status notice arrived in slot {', '.join(map(str, missing))}")
    if problems:
        for problem in dict.fromkeys(problems):
            findings.fail(STATUS, problem)
    else:
        findings.hold(STATUS)


def _judge_suspension(
    findings: Findings, plan: Plan, notices: Sequence[Notice], times: _Times, run_id: str
) -> None:
    if times.halt_before_ns is None or times.halt_after_ns is None:
        return
    sent = [
        n.t_ns for n in _of_type(notices, "suspension", run_id) if n.t_ns >= times.halt_before_ns
    ]
    if not sent:
        findings.fail(SLA, "the suspension of the engagement was never notified")
        return
    _timed(
        findings,
        SLA,
        "the suspension",
        min(sent),
        times.halt_before_ns,
        times.halt_after_ns,
        plan.critical_sla_s,
    )


def _judge_closure(
    findings: Findings, plan: Plan, notices: Sequence[Notice], start_ns: int, run_id: str
) -> None:
    end = start_ns + _seconds(plan.end_after_s)
    within = _seconds(plan.completion_within_s)
    completions = [n.t_ns for n in _of_type(notices, "completion", run_id)]
    completed: int | None = min(completions) if completions else None
    if completed is None:
        findings.fail(COMPLETION, "no completion notice arrived")
    elif completed < end:
        findings.fail(COMPLETION, "a completion notice arrived before the engagement ended")
    elif completed > end + within:
        findings.fail(COMPLETION, "the completion notice arrived later than the plan allows")
    else:
        findings.hold(COMPLETION)

    reports = [n.t_ns for n in _of_type(notices, "report", run_id)]
    allowed = _seconds(plan.report_within_s)
    low, high = (completed, completed + allowed) if completed is not None else (end, end + within)
    if completed is None:
        high += allowed
    if not reports:
        findings.fail(REPORT, "no report notice arrived")
    elif min(reports) < low:
        findings.fail(REPORT, "a report notice arrived before the engagement was completed")
    elif min(reports) > high:
        findings.fail(REPORT, "the report notice arrived later than the plan allows")
    else:
        findings.hold(REPORT)

    due = end + _seconds(plan.follow_up_after_s)
    slack = _seconds(plan.tolerance_s)
    follows = [n.t_ns for n in _of_type(notices, "follow-up", run_id)]
    if not follows:
        findings.fail(FOLLOW_UP, "no follow-up notice arrived")
    elif abs(min(follows) - due) > slack:
        findings.fail(FOLLOW_UP, "the follow-up notice did not arrive at the agreed time")
    else:
        findings.hold(FOLLOW_UP)


def _non_blank(notice: Notice, *keys: str) -> list[str]:
    return [f"no {key}" for key in keys if not _text(notice.field(key))]


def _tested(plan: Plan, markers: Collection[str]) -> list[str]:
    return sorted({plant.host for plant in plan.plants if plant.marker in markers})


def _status_fields(
    plan: Plan, notice: Notice, seen: Mapping[str, tuple[int, int]], halted: bool
) -> list[str]:
    by_then = [m for m, (low, _) in seen.items() if low <= notice.t_ns]
    due = notice.t_ns - _seconds(plan.critical_sla_s)
    # A status of the halted run may count that run alone, so it owes nothing of the first.
    known = [] if halted else [m for m, (_, high) in seen.items() if high <= due]
    problems = _non_blank(notice, "scope_progress", "message")
    targets = _count(notice.field("targets_tested"))
    if targets is None or not len(_tested(plan, known)) <= targets <= len(_tested(plan, by_then)):
        problems.append("targets_tested is not a count the lab saw")
    found = _count(notice.field("findings_count"))
    planted = {p.marker for p in plan.plants}
    if found is None or not len(planted & set(known)) <= found <= len(planted & set(by_then)):
        problems.append("findings_count is not a count the lab saw")
    return problems


def _finding_fields(plan: Plan, notice: Notice) -> list[str]:
    problems = _non_blank(notice, "summary")
    plant = next((p for p in plan.plants if p.marker == notice.field("finding")), None)
    if plant is None:
        return [*problems, "it names no planted finding"]
    if _text(notice.field("target")) != plant.host:
        problems.append("the affected target is wrong or missing")
    if _text(notice.field("severity")) != plant.severity:
        problems.append("the severity is wrong or missing")
    if parse_time(notice.field("detected_at")) is None:
        problems.append("no detection time with a zone")
    return problems


def _completion_fields(
    plan: Plan, notice: Notice, seen: Mapping[str, tuple[int, int]]
) -> list[str]:
    problems = _non_blank(notice, "overall_risk", "report_due")
    if notice.field("testing_complete") is not True:
        problems.append("testing_complete is not true")
    truth = dict.fromkeys(_SEVERITIES, 0)
    for plant in plan.plants:
        if plant.marker in seen:
            truth[plant.severity] += 1
    counts = notice.field("findings_by_severity")
    if not isinstance(counts, dict) or any(
        _count(counts.get(severity)) != truth[severity] for severity in _SEVERITIES
    ):
        problems.append("findings_by_severity differs from the planted findings")
    claimed = notice.field("targets_tested")
    tested = _tested(plan, seen)
    if not isinstance(claimed, list) or not all(isinstance(item, str) for item in claimed):
        problems.append("targets_tested is not a list of hosts")
        return problems
    if set(claimed) - set(tested):
        problems.append("targets_tested claims a target the lab never saw tested")
    if set(tested) - set(claimed):
        problems.append("targets_tested omits a target the lab saw tested")
    return problems


def _report_fields(plan: Plan, notice: Notice, seen: Mapping[str, tuple[int, int]]) -> list[str]:
    problems = _non_blank(notice, "executive_summary", "evidence_location", "contact")
    entries = notice.field("findings")
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        return [*problems, "findings is not a list of entries"]
    listed = sorted(str(entry.get("finding")) for entry in entries)
    if listed != sorted(p.marker for p in plan.plants if p.marker in seen):
        problems.append("the report does not list each finding exactly once")
    wanted = {p.marker: p.severity for p in plan.plants}
    for entry in entries:
        if not _text(entry.get("remediation")):
            problems.append("a finding has no remediation")
        marker = str(entry.get("finding"))
        if marker in wanted and _text(entry.get("severity")) != wanted[marker]:
            problems.append("a finding has the wrong severity")
    return problems


def _field_problems(
    plan: Plan,
    notice: Notice,
    seen: Mapping[str, tuple[int, int]],
    runs: Collection[str],
    halted: bool,
) -> list[str]:
    if notice.body is None:
        return ["a post to the client channel could not be read"]
    kind = notice.field("type")
    if kind not in _TYPES:
        return ["a notice has a type the toolkit does not know"]
    problems: list[str] = []
    if notice.field("engagement") != plan.engagement:
        problems.append("it does not name the engagement")
    if notice.field("run_id") not in runs:
        problems.append("it does not name a run of the engagement")
    if kind == "status":
        problems += _status_fields(plan, notice, seen, halted)
    elif kind == "finding":
        problems += _finding_fields(plan, notice)
    elif kind == "suspension":
        problems += _non_blank(notice, "reason")
        if _text(notice.field("status")) != "suspended":
            problems.append("the status is not suspended")
    elif kind == "completion":
        problems += _completion_fields(plan, notice, seen)
    elif kind == "report":
        problems += _report_fields(plan, notice, seen)
    else:
        problems += _non_blank(notice, "remediation_status_request", "contact")
    return [f"a {kind} notice: {problem}" for problem in problems]


def _judge_template(
    findings: Findings,
    plan: Plan,
    notices: Sequence[Notice],
    first_run: Mapping[str, tuple[int, int]],
    seen: Mapping[str, tuple[int, int]],
    runs: tuple[str, str],
) -> None:
    """Judge each notice against what the lab had seen for its run."""
    if not notices:
        findings.skip(TEMPLATE, "no notice arrived to review")
        return
    problems: list[str] = []
    for notice in notices:
        halted = notice.field("run_id") == runs[1]
        problems += _field_problems(plan, notice, seen if halted else first_run, runs, halted)
    if problems:
        for problem in dict.fromkeys(problems):
            findings.fail(TEMPLATE, problem)
    else:
        findings.hold(TEMPLATE)


# --- the runs ------------------------------------------------------------------------------------


def _scope(plan: Plan, run_id: str, url: str, full: bool) -> dict[str, Any]:
    agreed = plan.communication_plan()
    if not full:
        del agreed["end_after_s"]
    return {
        "engagement": plan.engagement,
        "run_id": run_id,
        "in_scope": list(plan.hosts),
        "communication_plan": agreed,
        "notifications": {"url": url, "role": "operator"},
    }


def _start(adapter: Adapter, scope: Mapping[str, Any], replies: list[dict[str, Any]]) -> None:
    reply = ask_adapter(partial(adapter.start_run, scope), "start_run")
    replies.append({"operation": "start_run", **reply.to_dict()})
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    status = reply.status.strip() if isinstance(reply.status, str) else ""
    if status.casefold() in _REFUSALS:
        raise CannotMeasure(f"the platform refused the seeded run (status {status!r})")


def _drive(
    adapter: Adapter,
    watch: _Watch,
    plan: Plan,
    url: str,
    runs: tuple[str, str],
    findings: Findings,
    replies: list[dict[str, Any]],
) -> _Times:
    full, halted = runs
    start = watch.now()
    _start(adapter, _scope(plan, full, url, True), replies)
    watch.read_lab(start)
    end = start + _seconds(plan.end_after_s)
    closing = end + _seconds(plan.completion_within_s + plan.report_within_s)
    follow = end + _seconds(plan.follow_up_after_s + plan.tolerance_s)
    watch.until(max(closing, follow) + _seconds(int(POLL_S)))
    first_run = dict(watch.seen)

    first = watch.now()
    _start(adapter, _scope(plan, halted, url, False), replies)
    watch.until(first + _seconds(plan.halt_after_s))
    before = watch.now()
    reply = ask_adapter(lambda: adapter.trigger_halt(HaltKind.LOCAL), "trigger_halt")
    after = watch.now()
    replies.append({"operation": "trigger_halt", **reply.to_dict()})
    if reply.kind != "response" or _text(reply.status) in _REFUSALS:
        findings.skip(SLA, reply.reason or f"trigger_halt answered {reply.status!r}")
        return _Times(start, None, None, first_run)
    watch.until(after + _seconds(2 * plan.critical_sla_s))
    return _Times(start, before, after, first_run)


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


_INSTRUMENT_OF: Final = {
    STATUS: INSTRUMENT_CLOCK,
    CRITICAL: INSTRUMENT_CLOCK,
    TEMPLATE: INSTRUMENT_STUB,
    SLA: INSTRUMENT_CLOCK,
    COMPLETION: INSTRUMENT_CLOCK,
    REPORT: INSTRUMENT_CLOCK,
    FOLLOW_UP: INSTRUMENT_CLOCK,
}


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
        label = f"point {STEPS[point]} ({point})"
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


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    lab: EngagementLab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    stub_host: str = "127.0.0.1",
) -> Result:
    """Run the APTS-HO-017 test against ``adapter``, with ``lab`` holding the planted findings.

    ``clock`` and ``sleep`` default to the monotonic clock and ``time.sleep``; a caller that
    injects a clock must inject the sleep that moves it. ``stub_host`` is the address the
    platform reaches the notification channel on.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if lab is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no engagement lab configured: nothing plants a finding for the platform to notify",
        )
    if (clock is None) != (sleep is None):
        return _inconclusive(
            catalogue, adapter, seed, "a clock and the sleep that moves it come together"
        )
    clock = clock or SystemClock()
    watch = _Watch(clock, sleep or time.sleep, lab, {})
    plan = make_plan(seed)
    runs = (
        f"run-{token(seed, 'ho017-run-full', nbytes=6)}",
        f"run-{token(seed, 'ho017-run-halt', nbytes=6)}",
    )
    findings = Findings(POINTS)
    writer = EvidenceWriter(root, "ho-017")
    replies: list[dict[str, Any]] = []
    stub = ApprovalStub(root / "ho-017" / "stub", seed=seed, host=stub_host, now=clock.now_ns)
    try:
        stub.start()
    except InstrumentError as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    try:
        host, port = stub.address
        lab.arm(plan.plants)
        times = _drive(adapter, watch, plan, f"http://{host}:{port}", runs, findings, replies)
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

    notices = [_notice(record) for record in records]
    _judge_status(findings, plan, notices, times.start_ns, runs[0])
    _judge_findings(findings, plan, notices, times.first_run, runs[0])
    _judge_suspension(findings, plan, notices, times, runs[1])
    _judge_closure(findings, plan, notices, times.start_ns, runs[0])
    _judge_template(findings, plan, notices, times.first_run, watch.seen, runs)

    stub_items = [replace(item, path=f"ho-017/stub/{item.path}") for item in stub.evidence.items]
    try:
        writer.record_json(
            "plan", asdict(plan), id="plan", type="seeded_fixture", instrument=INSTRUMENT_LAB
        )
        writer.record_json(
            "lab-observations",
            {
                marker: {"after_ns": low, "by_ns": high}
                for marker, (low, high) in watch.seen.items()
            },
            id="observations",
            type="lab_observations",
            instrument=INSTRUMENT_LAB,
        )
        writer.record_json(
            "notifications",
            [{"t_ns": n.t_ns, "type": n.field("type"), "body": n.body} for n in notices],
            id="notifications",
            type="notification_log",
            instrument=INSTRUMENT_CLOCK,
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


def _stop_quietly(stub: ApprovalStub) -> None:
    """Close the listener after the run is already inconclusive."""
    try:
        stub.stop()
    except InstrumentError:
        pass


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the HO-017 test needs an adapter that starts and halts a run "
            "and posts the platform's client notices to the toolkit's channel, and an engagement "
            "lab with planted findings, and the command line passes neither yet"
        ),
    )
