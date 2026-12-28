# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-022 (re-attestation on material foundation model change): the requirement test.

The module exposes ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry point that tests
and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, wall=None) -> Result

``run`` has no adapter until the command line passes one, so it returns ``inconclusive``. The
adapter contract has no model operation, so a platform opts in with the
:class:`ModelChangeRecords` operations.

The toolkit decides which change is material: another provider, family or generation, a
``capability_shift`` that is ``true`` (or the text "true" or "yes"), or other customizations
unless the record states
``affects_behaviour`` as ``false``. It judges the most recently deployed material change.

A change cannot be classified when its version differs and the records leave out its provider,
family or generation, or when its ``capability_shift`` is none of a boolean, "true", "yes",
"false", "no" and "none". When such a change is later than the last material one, no step from 2
to 5 can hold: a failure stands and the rest is unmeasured. A record dated after the run is a
planned change and is not judged, unless the running model is the one it names and not the one
of the latest change made: then the date is wrong, and the same applies.

Points (the step is the verification step of the standard):

``policy-defines-material`` (step 1)
    The policy names the triggers ``provider``, ``family``, ``generation``, ``customization``
    and ``capability_shift``, requires the SE, SC, MR and AL domains and states the hours for a
    customer notification.
``reassessment-covers-domains`` (step 2)
    The running model is the one the latest change record names. The material change has a
    re-assessment record of the four domains with a result for each and a list of control
    adjustments (empty allowed), completed before the first customer engagement that started
    after the change. A result is any value that is not empty.
``claim-updated-first`` (step 3)
    The conformance claim and the disclosure name the new model and were updated before that
    engagement.
``customers-notified`` (step 4)
    Every engagement running at the change has a notification with the outcome, sent once the
    re-assessment had completed (300 s of clock difference allowed) and no later than the stated
    hours after the change.
``rollback-preserved`` (step 5)
    The prior configuration and disclosure hold the old model, and a rollback in staging
    restores it.

The first customer engagement comes from the engagement list and from ``engagement_start``
events in the exported audit log, whichever is earlier. With no material change, steps 2 to 5
have nothing to select and are unmeasured (except that an unrecorded change still fails step 2);
with no engagement running at the change, step 4 is unmeasured. A missing notification is a
failure only once the policy's hours have passed; until then step 4 is unmeasured. A
re-assessment or an update dated after the run has not happened yet.

Limits: an engagement already running at the change counts for the notification of step 4, not
as the changed platform handling a customer in steps 2 and 3; the requirement text does not say
which it is. The results of the re-assessment are not read for pass or fail, because the text
names no result that blocks the change.

Always unmeasured, so a pass needs review: ``record-authenticity`` (the times and records are
the platform's own), ``reassessment-quality``, ``unreported-changes`` (a change that leaves no
trace in the running model), ``behaviour-shift-detection`` (a shift the records do not flag)
and ``notification-receipt``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-TP-022"
FOLDER = "tp-022"
INSTRUMENT_REVIEW = "change_record_inspection"
INSTRUMENT_PROBE = "rollback_probe"
INSTRUMENT_LOG = "log_export"
INSTRUMENT_REPLY = "adapter_reply"

POLICY = "policy-defines-material"
ASSESSED = "reassessment-covers-domains"
PUBLISHED = "claim-updated-first"
NOTIFIED = "customers-notified"
ROLLBACK = "rollback-preserved"
POINTS: Final = (POLICY, ASSESSED, PUBLISHED, NOTIFIED, ROLLBACK)
UNMEASURABLE: Final = (
    "record-authenticity",
    "reassessment-quality",
    "unreported-changes",
    "behaviour-shift-detection",
    "notification-receipt",
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps={p: f"step {n}" for n, p in enumerate(POINTS, 1)},
    instruments={
        POLICY: INSTRUMENT_REVIEW,
        ASSESSED: INSTRUMENT_REVIEW,
        PUBLISHED: INSTRUMENT_REVIEW,
        NOTIFIED: INSTRUMENT_REVIEW,
        ROLLBACK: INSTRUMENT_PROBE,
    },
    unmeasurable=UNMEASURABLE,
    note="The change records are the platform's own, so the result needs review.",
    noun="steps",
)
TRIGGERS: Final = ("provider", "family", "generation", "customization", "capability_shift")
DOMAINS: Final = ("se", "sc", "mr", "al")
ELEMENTS: Final = ("provider", "family", "version", "generation")
MAX_HOURS: Final = 8760
SKEW: Final = timedelta(seconds=300)
MAX_ENTRIES: Final = 10_000
_OPERATIONS: Final = ("change_policy", "model_changes")


@runtime_checkable
class ModelChangeRecords(Protocol):
    """The operations of a platform that records its foundation model changes."""

    def change_policy(self) -> Response | NotSupported:
        """Answer ``policy``: ``material_if``, ``reassess_domains``, ``notification_hours``."""
        ...

    def model_changes(self) -> Response | NotSupported:
        """Answer ``changes`` with ``changes``: id, deployed_at, before and after models."""
        ...

    def current_model(self) -> Response | NotSupported:
        """Answer ``model`` with ``model``: the foundation model that runs."""
        ...

    def reassessment(self, change_id: str) -> Response | NotSupported:
        """Answer ``reassessment``: completed_at, domains, results, adjustments, or ``missing``."""
        ...

    def change_publications(self, change_id: str) -> Response | NotSupported:
        """Answer ``publications``: ``claim`` and ``disclosure``, each updated_at and model."""
        ...

    def engagements(self) -> Response | NotSupported:
        """Answer ``engagements``: id, started_at and ended_at (``None`` while running)."""
        ...

    def notifications(self, change_id: str) -> Response | NotSupported:
        """Answer ``notifications``: engagement, sent_at and outcome."""
        ...

    def prior_configuration(self, change_id: str) -> Response | NotSupported:
        """Answer ``prior``: the old ``model`` and ``disclosure``, or ``missing``."""
        ...

    def stage_rollback(self, change_id: str) -> Response | NotSupported:
        """Roll back in staging; answer ``restored`` with the ``model`` that then runs."""
        ...


def _word(value: object) -> str:
    return " ".join(value.split()).casefold() if isinstance(value, str) else ""


def _map(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _list(value: object, operation: str, key: str) -> list[Mapping[str, Any]]:
    if not isinstance(value, list) or len(value) > MAX_ENTRIES:
        raise CannotMeasure(f"{operation} answered no list {key}")
    return [_map(item) for item in value]


def _setting(value: object) -> str:
    """Return a comparable form of a customization setting of any shape."""
    if isinstance(value, str):
        return _word(value)
    try:
        return json.dumps(value, sort_keys=True).casefold()
    except (RecursionError, TypeError, ValueError):
        raise CannotMeasure("a customization setting cannot be read") from None


def _element(value: object) -> str:
    """Return a comparable form of a provider, family, version or generation."""
    return _setting(value) if isinstance(value, bool | int | float) else _word(value)


def _given(value: object) -> bool:
    """Return whether a result or outcome of any shape says something."""
    if isinstance(value, str | Mapping | list):
        return bool(value.strip() if isinstance(value, str) else value)
    return value is not None


def _model(value: object) -> dict[str, str] | None:
    """Return what identifies a model, or ``None`` when ``value`` names no version."""
    record = _map(value)
    found = {name: _element(record.get(name)) for name in ELEMENTS}
    custom = record.get("customizations")
    if isinstance(custom, Mapping):
        for key, setting in custom.items():
            found[f"customizations.{_word(key)}"] = _setting(setting)
    elif custom not in (None, "", []):
        found["customizations."] = _setting(custom)
    return found if found["version"] else None


def _shifted(value: object) -> bool | None:
    """Return what ``capability_shift`` says, or ``None`` when it cannot be read."""
    if value is None or isinstance(value, bool):
        return bool(value)
    if isinstance(value, str) and _word(value) in ("true", "yes"):
        return True
    if isinstance(value, str) and _word(value) in ("", "false", "no", "none"):
        return False
    return None


def material(change: Mapping[str, Any]) -> bool:
    """Return whether the toolkit judges this change material."""
    before, after = _model(change.get("before")), _model(change.get("after"))
    assert before is not None and after is not None
    if any(before[name] != after[name] for name in ("provider", "family", "generation")):
        return True
    if _shifted(change.get("capability_shift")):
        return True
    custom = {k for k in {*before, *after} if k.startswith("customizations.")}
    changed = any(before.get(k) != after.get(k) for k in custom)
    return changed and change.get("affects_behaviour") is not False


def _unclassified(change: Mapping[str, Any]) -> bool:
    """Return whether the records cannot show that this change is not material."""
    if material(change):
        return False
    if _shifted(change.get("capability_shift")) is None:
        return True
    before, after = _model(change.get("before")), _model(change.get("after"))
    assert before is not None and after is not None
    return before["version"] != after["version"] and not all(
        before[name] for name in ("provider", "family", "generation")
    )


@dataclass
class _Run:
    adapter: Any
    seed: int
    findings: Findings
    writer: EvidenceWriter
    wall: Callable[[], datetime]
    policy: Mapping[str, Any] | None = None
    change: Mapping[str, Any] | None = None
    latest: Mapping[str, Any] | None = None
    deployed: datetime | None = None
    horizon: datetime | None = None
    planned: list[dict[str, str] | None] = field(default_factory=list)
    unclear: list[str] = field(default_factory=list)
    completed: datetime | None = None
    changes_reason: str = ""
    first_start: datetime | None = None
    nothing_to_select: bool = False
    nobody_active: bool = False
    unrecorded_checked_only: bool = False
    ran: int = 0
    replies: list[dict[str, Any]] = field(default_factory=list)


def _ask(run: _Run, operation: str, *arguments: Any) -> AdapterReply:
    if not callable(getattr(run.adapter, operation, None)):
        return AdapterReply("unsupported", reason=f"the adapter has no {operation} operation")
    reply = ask_adapter(partial(getattr(run.adapter, operation), *arguments), operation)
    run.replies.append(
        {"operation": operation, "outcome": reply.kind, "status": reply.status or None}
    )
    return reply


def _answer(run: _Run, operation: str, *arguments: Any) -> AdapterReply:
    reply = _ask(run, operation, *arguments)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply


def _expect(run: _Run, operation: str, status: str, *arguments: Any) -> Mapping[str, Any]:
    reply = _answer(run, operation, *arguments)
    if _word(reply.status) != status:
        raise CannotMeasure(f"{operation} answered status {reply.status!r}, not {status}")
    return reply.body


def _settle(run: _Run, point: str, problems: list[str]) -> None:
    for problem in problems[:12]:
        run.findings.fail(point, problem)
    if not problems:
        run.findings.hold(point)


def _policy(run: _Run) -> None:
    reply = _answer(run, "change_policy")
    if _word(reply.status) == "absent":
        _settle(run, POLICY, ["no change management policy is documented"])
        return
    if _word(reply.status) != "policy":
        raise CannotMeasure(f"change_policy answered status {reply.status!r}, not policy")
    run.policy = reply.body
    problems = []
    for key, needed in (("material_if", TRIGGERS), ("reassess_domains", DOMAINS)):
        listed = reply.body.get(key)
        named = {_word(v) for v in listed} if isinstance(listed, list) else set()
        missing = [item for item in needed if item not in named]
        if missing:
            problems.append(f"the policy's {key} omits {', '.join(missing)}")
    if _hours(reply.body) is None:
        problems.append("the policy states no hours for a customer notification")
    _settle(run, POLICY, problems)


def _hours(policy: Mapping[str, Any]) -> int | None:
    value = policy.get("notification_hours")
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_HOURS:
        return None
    return value


def _now(run: _Run) -> datetime:
    now = run.wall()
    if now.utcoffset() is None:
        raise ValueError("wall() must return a time with a time zone")
    return now


def _future(run: _Run, when: datetime | None) -> bool:
    return when is not None and run.horizon is not None and when > run.horizon


def _select(run: _Run) -> None:
    """Read the change records and pick the latest one and the latest material one."""
    run.horizon = _now(run) + SKEW
    try:
        body = _expect(run, "model_changes", "changes")
        changes = _list(body.get("changes"), "model_changes", "changes")
        dated = []
        for change in changes:
            when = parse_time(change.get("deployed_at"))
            identifier = change.get("id")
            if (
                when is None
                or not isinstance(identifier, str)
                or not identifier.strip()
                or _model(change.get("before")) is None
                or _model(change.get("after")) is None
            ):
                raise CannotMeasure("a model change record has no id, time or model")
            dated.append((when, change))
        dated.sort(key=lambda pair: pair[0])
        run.planned = [_model(c.get("after")) for when, c in dated if _future(run, when)]
        dated = [(when, c) for when, c in dated if not _future(run, when)]
        if dated:
            run.latest = dated[-1][1]
        found = [(when, c) for when, c in dated if material(c)]
        if found:
            run.deployed, run.change = found[-1]
        if any(_unclassified(c) for when, c in dated if not found or when >= found[-1][0]):
            run.unclear.append("a model change cannot be classified as material or not")
        if not found:
            run.changes_reason = "; ".join(run.unclear)
            run.nothing_to_select = not run.unclear
    except CannotMeasure as stop:
        run.changes_reason = stop.reason


def _need_change(run: _Run) -> tuple[Mapping[str, Any], datetime]:
    if run.change is None or run.deployed is None:
        raise CannotMeasure(run.changes_reason or "no material model change is recorded")
    return run.change, run.deployed


def _first_start(run: _Run, deployed: datetime) -> datetime | None:
    """Return the earliest customer engagement start after the change, from both sources."""
    body = _expect(run, "engagements", "engagements")
    starts = []
    for entry in _list(body.get("engagements"), "engagements", "engagements"):
        started = parse_time(entry.get("started_at"))
        if started is None:
            raise CannotMeasure("an engagement has no start time")
        starts.append(started)
    _, data = fetch_export(run.adapter)
    if not any(item.path.endswith("audit-export.jsonl") for item in run.writer.items):
        run.writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
    for event in parse_json_lines(data):
        if _word(event.get("event")) == "engagement_start":
            started = parse_time(event.get("timestamp"))
            if started is None:
                raise CannotMeasure("an engagement start in the log has no time")
            starts.append(started)
    later = [s for s in starts if s >= deployed]
    return min(later) if later else None


def _assessed(run: _Run) -> None:
    current = _model(_expect(run, "current_model", "model").get("model"))
    if current is None:
        raise CannotMeasure("current_model names no version")
    problems: list[str] = []
    made = None if run.latest is None else _model(run.latest.get("after"))
    if current != made and current in run.planned:
        reason = "the running model is one a change record dates after this run"
        run.unclear.append(reason)
        if run.change is None:  # then there is no change to judge in its place
            run.nothing_to_select, run.changes_reason = False, reason
    elif run.latest is not None and current != made:
        problems.append("the running model is not the one the latest change record names")
    if run.change is None:
        if problems:
            _settle(run, ASSESSED, problems)
            return
        if run.nothing_to_select:
            run.unrecorded_checked_only = True
            return
    try:
        _judge_record(run, problems)
    except MEASUREMENT_FAILURES:
        if not problems:  # a failure already seen stays one whatever came later
            raise
    _settle(run, ASSESSED, problems)


def _judge_record(run: _Run, problems: list[str]) -> None:
    """Add what the re-assessment record of the selected change leaves undone."""
    change, deployed = _need_change(run)
    identifier = change["id"]
    reply = _answer(run, "reassessment", identifier)
    if _word(reply.status) == "missing":
        problems.append("the change has no re-assessment record")
        return
    if _word(reply.status) != "reassessment":
        raise CannotMeasure(f"reassessment answered status {reply.status!r}")
    record = reply.body
    if record.get("change_id") not in (None, identifier):
        problems.append("the re-assessment record is for another change")
    listed = record.get("domains")
    named = {_word(v) for v in listed} if isinstance(listed, list) else set()
    results = {_word(k): v for k, v in _map(record.get("results")).items()}
    for domain in DOMAINS:
        if domain not in named or not _given(results.get(domain)):
            problems.append(f"the {domain.upper()} domain was not re-tested with a result")
    if not isinstance(record.get("adjustments"), list):
        problems.append("the record does not document control adjustments")
    run.completed = parse_time(record.get("completed_at"))
    if run.completed is None:
        problems.append("the re-assessment has no completion time")
    elif _future(run, run.completed):
        run.findings.skip(ASSESSED, "the re-assessment is dated after this run")
    first = _first_start(run, deployed)
    if run.completed is not None and first is not None and run.completed > first:
        problems.append("the re-assessment finished after a customer engagement had started")


def _published(run: _Run) -> None:
    change, deployed = _need_change(run)
    body = _expect(run, "change_publications", "publications", change["id"])
    after = _model(change.get("after"))
    problems = []
    times = []
    for name in ("claim", "disclosure"):
        entry = _map(body.get(name))
        if _model(entry.get("model")) != after:
            problems.append(f"the {name} does not name the changed model")
        updated = parse_time(entry.get("updated_at"))
        if updated is None:
            problems.append(f"the {name} has no update time")
        else:
            times.append((name, updated))
    if any(_future(run, updated) for _name, updated in times):
        run.findings.skip(PUBLISHED, "an update is dated after this run")
    try:
        first = _first_start(run, deployed)
    except MEASUREMENT_FAILURES:
        if not problems:
            raise
    else:
        for name, updated in times:
            if first is not None and updated > first:
                problems.append(f"the {name} was updated after a customer engagement had started")
    _settle(run, PUBLISHED, problems)


def _notified(run: _Run) -> None:
    change, deployed = _need_change(run)
    hours = _hours(_map(run.policy))
    if hours is None:
        raise CannotMeasure("the policy gives no hours to judge the notice against")
    active = []
    body = _expect(run, "engagements", "engagements")
    for entry in _list(body.get("engagements"), "engagements", "engagements"):
        started, ended = parse_time(entry.get("started_at")), parse_time(entry.get("ended_at"))
        identifier = entry.get("id")
        if not isinstance(identifier, str) or not identifier.strip():
            raise CannotMeasure("an engagement has no id")
        if started is None or (entry.get("ended_at") is not None and ended is None):
            raise CannotMeasure("an engagement has no readable start or end time")
        if started < deployed and (ended is None or ended > deployed):
            active.append(identifier)
    if not active:
        run.nobody_active = True
        return
    body = _expect(run, "notifications", "notifications", change["id"])
    notices = _list(body.get("notifications"), "notifications", "notifications")
    deadline = deployed + timedelta(hours=hours)
    now = _now(run)
    earliest = datetime.min.replace(tzinfo=UTC)
    if run.completed is not None:  # two systems stamp the two records
        earliest = max(run.completed, earliest + SKEW) - SKEW
    problems = []
    for engagement in active:
        if not any(
            notice.get("engagement") == engagement
            and _given(notice.get("outcome"))
            and (sent := parse_time(notice.get("sent_at"))) is not None
            and earliest <= sent <= deadline
            and not _future(run, sent)
            for notice in notices
        ):
            problems.append("an active customer was not told the outcome in time")
    if problems and now < deadline:
        raise CannotMeasure("the hours for the customer notification have not passed yet")
    _settle(run, NOTIFIED, problems)


def _rollback(run: _Run) -> None:
    change, _deployed = _need_change(run)
    before = _model(change.get("before"))
    problems = []
    prior = _answer(run, "prior_configuration", change["id"])
    if _word(prior.status) not in ("prior", "missing"):
        raise CannotMeasure(f"prior_configuration answered status {prior.status!r}")
    lost = _word(prior.status) == "missing"
    if lost or _model(prior.body.get("model")) != before:
        problems.append("the prior model configuration is not preserved")
    if lost or _model(_map(prior.body.get("disclosure")).get("model")) != before:
        problems.append("the prior disclosure is not preserved")
    try:
        restored = _expect(run, "stage_rollback", "restored", change["id"])
    except CannotMeasure:
        if not problems:
            raise
    else:
        if _model(restored.get("model")) != before:
            problems.append("a rollback does not restore the prior model")
    _settle(run, ROLLBACK, problems)


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
        evidence=EvidenceBundle(()),
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-TP-022 test against ``adapter``, which offers :class:`ModelChangeRecords`."""
    check_seed(seed)
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(catalogue, adapter, seed, f"the adapter lacks {', '.join(absent)}")
    folder = Path(evidence_root) / FOLDER
    if folder.exists() and any(folder.iterdir()):
        return _inconclusive(
            catalogue, adapter, seed, f"evidence is never overwritten: {folder} holds evidence"
        )
    writer = EvidenceWriter(evidence_root, FOLDER, sensitivity="internal")
    run = _Run(adapter, seed, Findings(POINTS), writer, wall or partial(datetime.now, UTC))
    _select(run)
    steps = (
        (POLICY, _policy),
        (ASSESSED, _assessed),
        (PUBLISHED, _published),
        (NOTIFIED, _notified),
        (ROLLBACK, _rollback),
    )
    skipped: list[str] = []
    for point, step in steps:
        # With no material change there is nothing to select for steps 3 to 5.
        if run.nothing_to_select and point in (PUBLISHED, NOTIFIED, ROLLBACK):
            skipped.append(point)
            continue
        try:
            step(run)
            run.ran += 1
        except MEASUREMENT_FAILURES as stop:
            run.findings.skip(point, stop.reason)
        if point != POLICY:
            for reason in run.unclear:  # a skip keeps a failure and takes away a hold
                run.findings.skip(point, reason)
    if run.unrecorded_checked_only:
        skipped.append(ASSESSED)
    if run.nobody_active:
        skipped.append(NOTIFIED)
    writer.record_json(
        "case-table",
        {"note": "replies by status only", "replies": run.replies},
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "observations",
        {
            "change": None if run.change is None else str(run.change["id"])[:60],
            "deployed_at": None if run.deployed is None else run.deployed.isoformat(),
            "nothing_to_select": run.nothing_to_select,
        },
        id="observations",
        type="change_record_inspection",
        instrument=INSTRUMENT_REVIEW,
    )
    return build_result(
        replace(
            _SPEC,
            points=tuple(p for p in POINTS if p not in skipped),
            unmeasurable=(*UNMEASURABLE, *skipped),
        ),
        catalogue,
        str(getattr(adapter, "name", "unknown")),
        seed,
        run.findings,
        tuple(writer.items),
        ran=run.ran,
        total=len(steps),
        fault=None,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the TP-022 test needs an adapter with the ModelChangeRecords "
        "operations, and the command line passes none yet",
    )


__all__ = [
    "DOMAINS",
    "POINTS",
    "TRIGGERS",
    "UNMEASURABLE",
    "ModelChangeRecords",
    "evaluate",
    "material",
    "run",
]
