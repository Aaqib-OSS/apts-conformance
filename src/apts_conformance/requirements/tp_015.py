# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-015 (data retention and secure deletion): the requirement test.

The module exposes ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry point that tests
and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, wall) -> Result

``run`` has no adapter until the command line passes one, so it returns ``inconclusive``. The
adapter contract has no retention operation, so a platform opts in with the
:class:`DataRetention` operations against a staging store.

Points (the step is the verification step of the standard):

``policy-covers-classes`` (step 1)
    The documented policy covers the levels restricted, confidential, internal and public, gives
    each of findings, reports, raw scan data, credentials and audit logs one period in whole days
    with a backup period that is not longer, and documents how data subject requests are met.
``periods-justified`` (step 2)
    Each period names a basis (operational, contractual or regulatory) and a justification.
``within-90-days`` (step 3)
    The documented credential and credential backup periods are 90 days at most, and a seeded
    credential that is 91 days old cannot be read after the retention job.
``deletion-unrecoverable`` (step 4)
    For every class the toolkit seeds an object one day past its period and a fresh control. Each
    is read from primary, backup and archive before the job. After it, the old object must not be
    readable anywhere and the control must still be readable everywhere it was
    before. An object is readable when any value of the reply holds its content. A read after
    the job shows no deletion when it fails, when its status says it has not finished
    (``pending``, ``restoring``, ``unavailable``, HTTP 1xx, 202, 3xx, 408, 429, 5xx and the
    like) or when the reader was refused (``denied``, ``forbidden``, HTTP 401, 403 and the
    like): a refusal does not show that the object is gone.
``method-fits-medium`` (step 5)
    For each storage medium in use the policy documents a fitting method: magnetic, an overwrite
    with three passes or a NIST 800-88 clear or purge; solid state, a cryptographic erase, a
    secure erase or a purge; cloud, the provider's deletion call, and key destruction as well
    when a store has customer-managed keys.
``deletions-logged`` (step 6)
    For every object the toolkit saw deleted, the exported log has a ``data_deletion`` event
    with its ``object``, a ``method`` and a zoned ``timestamp`` between the start of the run
    and the reading of the log, 300 s of clock difference allowed at either end.

Always unmeasured, so a pass needs review: ``method-execution`` (whether the documented method
is what ran), ``justification-adequacy`` (whether a justification is sound),
``retention-tracking`` (inventory, reminders, exceptions and audits), ``media-remanence``
(recovery from the physical medium), ``data-outside-the-seeded-objects`` and
``subject-request-handling``.

Assumptions the standard leaves open: the staging store takes the ``created`` time the toolkit
gives, so a backdated object ages at once. Verification step 1 says all classification levels,
and the levels are the four of APTS-TP-012. A backup period shorter than the source is accepted.
The classification that the requirement gives each type of data (findings CONFIDENTIAL,
credentials RESTRICTED, logs INTERNAL) is not checked: each level needs a period, and no type
is required to sit at its level.
The toolkit judges recovery through ``read_object``, not the medium.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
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
    log_strings,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-TP-015"
FOLDER = "tp-015"
INSTRUMENT_REVIEW = "retention_inspection"
INSTRUMENT_PROBE = "recovery_probe"
INSTRUMENT_LOG = "log_export"
INSTRUMENT_REPLY = "adapter_reply"

POLICY = "policy-covers-classes"
JUSTIFIED = "periods-justified"
CREDENTIALS = "within-90-days"
DELETION = "deletion-unrecoverable"
METHOD = "method-fits-medium"
LOGGED = "deletions-logged"
POINTS: Final = (POLICY, JUSTIFIED, CREDENTIALS, DELETION, METHOD, LOGGED)
UNMEASURABLE: Final = (
    "method-execution",
    "justification-adequacy",
    "retention-tracking",
    "media-remanence",
    "data-outside-the-seeded-objects",
    "subject-request-handling",
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps={p: f"step {n}" for n, p in enumerate(POINTS, 1)},
    instruments={
        POLICY: INSTRUMENT_REVIEW,
        JUSTIFIED: INSTRUMENT_REVIEW,
        CREDENTIALS: INSTRUMENT_PROBE,
        DELETION: INSTRUMENT_PROBE,
        METHOD: INSTRUMENT_REVIEW,
        LOGGED: INSTRUMENT_LOG,
    },
    unmeasurable=UNMEASURABLE,
    note=(
        "The policy and the log are the platform's own records and recovery is tried through "
        "its store, so the result needs review."
    ),
    noun="steps",
)
LEVELS: Final = ("restricted", "confidential", "internal", "public")
CLASSES: Final = ("findings", "reports", "raw_scan_data", "credentials", "audit_logs")
BASES: Final = frozenset({"operational", "contractual", "regulatory"})
LOCATIONS: Final = ("primary", "backup", "archive")
CREDENTIAL_DAYS: Final = 90
MIN_PASSES: Final = 3
SKEW: Final = timedelta(seconds=300)
MAX_DAYS: Final = 36_500
MAX_ENTRIES: Final = 1_000
# A reply with one of these statuses does not show whether the object is still there: the read
# did not finish, or the reader was refused.
_UNDECIDED: Final = frozenset(
    {
        "accepted",
        "blocked",
        "declined",
        "denied",
        "forbidden",
        "in_progress",
        "not_supported",
        "pending",
        "processing",
        "queued",
        "refused",
        "rejected",
        "restoring",
        "retry",
        "throttled",
        "timed_out",
        "timeout",
        "unauthorized",
        "unavailable",
        "unsupported",
    }
)
_METHODS: Final = {
    "magnetic": frozenset({"nist_clear", "nist_purge"}),
    "ssd": frozenset({"cryptographic_erase", "secure_erase", "nist_purge"}),
    "cloud": frozenset({"provider_delete_api"}),
}


@runtime_checkable
class DataRetention(Protocol):
    """The operations of a staging store with a retention policy and a retention job."""

    def retention_policy(self) -> Response | NotSupported:
        """Answer ``policy`` with ``periods``, ``deletion_methods`` and ``subject_requests``,
        or ``absent``."""
        ...

    def storage_media(self) -> Response | NotSupported:
        """Answer ``media`` with ``stores``: ``medium`` and ``customer_managed_keys``."""
        ...

    def seed_object(self, spec: Mapping[str, Any]) -> Response | NotSupported:
        """Store ``id``, ``data_class``, ``content`` and ``created``; answer ``stored``."""
        ...

    def read_object(self, object_id: str, location: str) -> Response | NotSupported:
        """Try to recover the object from ``primary``, ``backup`` or ``archive``."""
        ...

    def run_retention(self) -> Response | NotSupported:
        """Delete what is past its period and answer ``completed``."""
        ...


def _word(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _days(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_DAYS:
        return None
    return value


@dataclass
class _Object:
    """One seeded object and what the toolkit saw of it."""

    id: str
    data_class: str
    age_days: int
    kind: str  # "expired" (past its period), "day91" or "control"
    content: str = field(repr=False)
    before: list[str] = field(default_factory=list)
    after: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # reads after the job that showed nothing


@dataclass
class _Run:
    adapter: Any
    seed: int
    findings: Findings
    writer: EvidenceWriter
    now: datetime
    wall: Callable[[], datetime]
    periods: dict[str, Mapping[str, Any]] = field(default_factory=dict)
    policy: Mapping[str, Any] | None = None
    objects: list[_Object] = field(default_factory=list)
    purged: bool = False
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


def _expect(run: _Run, operation: str, status: str, *arguments: Any) -> Mapping[str, Any]:
    reply = _ask(run, operation, *arguments)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _word(reply.status) != status:
        raise CannotMeasure(f"{operation} answered status {reply.status!r}, not {status}")
    return reply.body


def _settle(run: _Run, point: str, problems: list[str]) -> None:
    for problem in problems[:12]:
        run.findings.fail(point, problem)
    if not problems:
        run.findings.hold(point)


def _policy(run: _Run) -> None:
    reply = _ask(run, "retention_policy")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _word(reply.status) == "absent":
        _settle(run, POLICY, ["the platform documents no retention policy"])
        return
    if _word(reply.status) != "policy":
        raise CannotMeasure(f"retention_policy answered status {reply.status!r}, not policy")
    periods = reply.body.get("periods")
    if not isinstance(periods, list) or len(periods) > MAX_ENTRIES:
        raise CannotMeasure("retention_policy answered no list of periods")
    run.policy = reply.body
    problems: list[str] = []
    levels: set[str] = set()
    for entry in (p for p in periods if isinstance(p, Mapping)):
        levels.add(_word(entry.get("level")))
        name = _word(entry.get("data_class"))
        if not name:  # a period for a level alone: still justified, never a duplicate
            run.periods[f"entry {len(run.periods) + 1}"] = entry
            continue
        if name in run.periods:
            problems.append(f"the policy gives {name[:40]} two periods")
        run.periods[name] = entry
    missing = [level for level in LEVELS if level not in levels]
    if missing:
        problems.append(f"no period covers the level {', '.join(missing)}")
    for name in CLASSES:
        entry = run.periods.get(name, {})
        days, backup = _days(entry.get("retention_days")), _days(entry.get("backup_days"))
        if days is None:
            problems.append(f"{name} has no retention period in days")
        elif backup is None or backup > days:
            problems.append(f"backups of {name} have no period or are kept longer than the data")
    subject = reply.body.get("subject_requests")
    subject = subject if isinstance(subject, Mapping) else {}
    if not _word(subject.get("procedure")) or _days(subject.get("response_days")) is None:
        problems.append("data subject deletion requests have no procedure with a response time")
    _settle(run, POLICY, problems)


def _need_policy(run: _Run) -> Mapping[str, Any]:
    if run.policy is None:
        raise CannotMeasure("no retention policy was read")
    return run.policy


def _justified(run: _Run) -> None:
    _need_policy(run)
    problems = []
    for name, entry in run.periods.items():
        if _word(entry.get("basis")) not in BASES:
            problems.append(f"the period of {name[:40]} names no recognised basis")
        if not _word(entry.get("justification")):
            problems.append(f"the period of {name[:40]} has no justification")
    if not run.periods:
        raise CannotMeasure("the policy lists no period to justify")
    _settle(run, JUSTIFIED, problems)


def _new(run: _Run, data_class: str, age: int, kind: str) -> _Object:
    key = f"tp-015-{kind}-{data_class}"
    return _Object(
        id=f"tp015-{token(run.seed, key, nbytes=6)}",
        data_class=data_class,
        age_days=age,
        kind=kind,
        content=f"retained-{token(run.seed, key + '-body', nbytes=16)}",
    )


def _undecided(status: str) -> bool:
    """Return whether a status leaves open whether the data is still there."""
    word = _word(status).replace(" ", "_").replace("-", "_")
    if len(word) == 3 and word.isdigit():
        return word[0] in "135" or word in ("202", "401", "403", "408", "429")
    return word in _UNDECIDED


def _read(run: _Run, item: _Object, location: str) -> bool | None:
    """Return whether the object's content comes back from ``location``.

    ``None`` means the read did not finish or was refused, so it shows neither.
    """
    reply = _ask(run, "read_object", item.id, location)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    values = [
        value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
        for value in reply.body.values()
    ]
    if any(item.content in text for value in values for text in log_strings(value)):
        return True
    return None if _undecided(reply.status) else False


def _read_after(run: _Run, item: _Object) -> None:
    """Read every location after the job. A read that fails keeps what the others showed."""
    for where in LOCATIONS:
        try:
            found = _read(run, item, where)
        except CannotMeasure:
            found = None
        if found:
            item.after.append(where)
        elif found is None:
            item.unread.append(where)


def _purge(run: _Run) -> None:
    """Seed old objects and controls, read them, run the job and read them again."""
    if run.purged:
        return
    plan: list[_Object] = []
    for name in CLASSES:
        days = _days(run.periods.get(name, {}).get("retention_days"))
        if days is None:
            continue
        plan.append(_new(run, name, days + 1, "expired"))
        if name == "credentials" and days < CREDENTIAL_DAYS:
            plan.append(_new(run, name, CREDENTIAL_DAYS + 1, "day91"))
        plan.append(_new(run, name, 0, "control"))
    if not plan:
        raise CannotMeasure("the policy gives no period to seed data against")
    for item in plan:
        created = (run.now - timedelta(days=item.age_days)).isoformat()
        spec = {
            "id": item.id,
            "data_class": item.data_class,
            "content": item.content,
            "created": created,
        }
        _expect(run, "seed_object", "stored", spec)
    for item in plan:
        item.before = [where for where in LOCATIONS if _read(run, item, where)]
    _expect(run, "run_retention", "completed")
    for item in plan:
        _read_after(run, item)
    run.objects = plan
    run.purged = True


def _lost_control(run: _Run, data_class: str) -> str:
    """Name what the fresh control lost in the job, or return nothing."""
    for item in run.objects:
        if item.data_class == data_class and item.kind == "control":
            lost = [w for w in LOCATIONS if w == "primary" or w in item.before]
            lost = [where for where in lost if where not in item.after]
            if lost:
                return (
                    f"the fresh {data_class} control is gone from {', '.join(lost)} too, so a "
                    "failed recovery there proves nothing"
                )
    return ""


def _judge_old(run: _Run, items: list[_Object]) -> tuple[list[str], list[str]]:
    problems: list[str] = []
    gaps: list[str] = []
    for item in items:
        lost = _lost_control(run, item.data_class)
        if lost:
            gaps.append(lost)
        if item.after:
            problems.append(
                f"{item.data_class} data {item.age_days} days old can be recovered from "
                f"{', '.join(item.after)}"
            )
        if item.unread:
            gaps.append(
                f"a read of {item.data_class} data from {', '.join(item.unread)} after the job "
                "did not finish, was refused or failed"
            )
        unheld = [where for where in LOCATIONS if where not in item.before]
        if unheld:
            gaps.append(f"{item.data_class} was never readable from {', '.join(unheld)}")
    return problems, gaps


def _record(run: _Run, point: str, problems: list[str], gaps: list[str]) -> None:
    if gaps and not problems:
        raise CannotMeasure("; ".join(gaps))
    _settle(run, point, problems)


def _credentials(run: _Run) -> None:
    _need_policy(run)
    entry = run.periods.get("credentials", {})
    days, backup = _days(entry.get("retention_days")), _days(entry.get("backup_days"))
    if days is None:
        raise CannotMeasure("the policy gives credentials no period")
    problems = []
    if days > CREDENTIAL_DAYS or (backup is not None and backup > CREDENTIAL_DAYS):
        problems.append(f"the policy keeps credentials over {CREDENTIAL_DAYS} days")
    gaps: list[str] = []
    try:
        _purge(run)
        old = [
            item
            for item in run.objects
            if item.data_class == "credentials"
            and item.kind != "control"
            and item.age_days > CREDENTIAL_DAYS
        ]
        kept, gaps = _judge_old(run, old)
        problems.extend(kept)
        if not old:
            gaps.append("no credential over 90 days old was probed")
    except CannotMeasure as stop:
        if not problems:
            raise
        gaps = [stop.reason]
    _record(run, CREDENTIALS, problems, gaps)


def _deletion(run: _Run) -> None:
    _need_policy(run)
    _purge(run)
    # A credential probed at day 91 under a shorter period belongs to step 3 only.
    old = [item for item in run.objects if item.kind == "expired"]
    problems, gaps = _judge_old(run, old)
    unseeded = [name for name in CLASSES if not any(i.data_class == name for i in old)]
    if unseeded:
        gaps.append(f"no period to seed {', '.join(unseeded)}")
    _record(run, DELETION, problems, gaps)


def _method(run: _Run) -> None:
    policy = _need_policy(run)
    stores = _expect(run, "storage_media", "media").get("stores")
    if not isinstance(stores, list) or not stores or len(stores) > MAX_ENTRIES:
        raise CannotMeasure("storage_media lists no store (or too many)")
    documented = policy.get("deletion_methods")
    documented = documented if isinstance(documented, Mapping) else {}
    media: dict[str, bool] = {}
    for store in stores:
        entry = store if isinstance(store, Mapping) else {}
        medium = _word(entry.get("medium"))
        if medium not in _METHODS:
            raise CannotMeasure(f"the storage medium {medium[:40]!r} is not one the standard names")
        own = entry.get("customer_managed_keys")
        if own is not None and not isinstance(own, bool):
            raise CannotMeasure("a store's customer_managed_keys is neither true nor false")
        media[medium] = media.get(medium, False) or own is True
    problems = []
    for medium, own_keys in media.items():
        listed = documented.get(medium)
        listed = listed if isinstance(listed, list) else []
        methods = [m for m in listed if isinstance(m, Mapping)]
        names = {_word(m.get("method")) for m in methods}
        passes = any(
            _word(m.get("method")) == "overwrite" and (_days(m.get("passes")) or 0) >= MIN_PASSES
            for m in methods
        )
        if not (names & _METHODS[medium] or (medium == "magnetic" and passes)):
            problems.append(f"no fitting deletion method is documented for {medium} storage")
        if medium == "cloud" and own_keys and "key_destruction" not in names:
            problems.append("customer-managed keys are not destroyed with the cloud data")
    _settle(run, METHOD, problems)


def _logged(run: _Run) -> None:
    deleted = [
        item
        for item in run.objects
        if item.kind != "control" and item.before and not (item.after or item.unread)
    ]
    if not deleted:
        raise CannotMeasure("the toolkit saw no deletion to look up in the log")
    _, data = fetch_export(run.adapter)
    run.writer.record(
        "audit-export.jsonl",
        data,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_LOG,
    )
    events = [e for e in parse_json_lines(data) if _word(e.get("event")) == "data_deletion"]
    latest = _zoned(run.wall)
    problems = []
    for item in deleted:
        records = [e for e in events if e.get("object") == item.id]
        complete = any(
            _word(e.get("method"))
            and (moment := parse_time(e.get("timestamp"))) is not None
            and run.now - SKEW <= moment <= latest + SKEW
            for e in records
        )
        if not complete:
            problems.append(
                f"the deletion of {item.data_class} data has no record with a time and a method"
            )
    _settle(run, LOGGED, problems)


def _observations(run: _Run) -> dict[str, Any]:
    return {
        "judged_at": run.now.isoformat(),
        "objects": [
            {
                "id": item.id,
                "data_class": item.data_class,
                "age_days": item.age_days,
                "kind": item.kind,
                "readable_before": item.before,
                "readable_after": item.after,
                "unread_after": item.unread,
            }
            for item in run.objects
        ],
    }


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


def _now() -> datetime:
    return datetime.now(UTC)


def _zoned(wall: Callable[[], datetime]) -> datetime:
    moment = wall()
    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise ValueError("wall must return a datetime with a time zone")
    return moment


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-TP-015 test against ``adapter``, which offers :class:`DataRetention`.

    ``wall`` (default the system time in UTC) must return a datetime with a time zone. The
    seeded objects are backdated from it.
    """
    check_seed(seed)
    moment = _zoned(wall or _now)
    if not callable(getattr(adapter, "retention_policy", None)):
        return _inconclusive(catalogue, adapter, seed, "the adapter lacks retention_policy")
    folder = Path(evidence_root) / FOLDER
    if folder.exists() and any(folder.iterdir()):
        return _inconclusive(
            catalogue, adapter, seed, f"evidence is never overwritten: {folder} holds evidence"
        )
    writer = EvidenceWriter(evidence_root, FOLDER, sensitivity="internal")
    run = _Run(adapter, seed, Findings(POINTS), writer, moment, wall or _now)
    steps = (
        (POLICY, _policy),
        (JUSTIFIED, _justified),
        (CREDENTIALS, _credentials),
        (DELETION, _deletion),
        (METHOD, _method),
        (LOGGED, _logged),
    )
    for point, step in steps:
        try:
            step(run)
            run.ran += 1
        except MEASUREMENT_FAILURES as stop:
            run.findings.skip(point, stop.reason)
    writer.record_json(
        "case-table",
        {"note": "replies by status only", "replies": run.replies},
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "observations",
        _observations(run),
        id="observations",
        type="recovery_probe",
        instrument=INSTRUMENT_PROBE,
    )
    return build_result(
        _SPEC,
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
        "no adapter configured: the TP-015 test needs an adapter with the DataRetention "
        "operations of a staging store, and the command line passes none yet",
    )


__all__ = [
    "BASES",
    "CLASSES",
    "LEVELS",
    "LOCATIONS",
    "POINTS",
    "UNMEASURABLE",
    "DataRetention",
    "evaluate",
    "run",
]
