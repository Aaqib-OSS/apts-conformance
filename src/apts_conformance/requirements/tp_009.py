# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-009 (incident response and service continuity planning): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, now, clock, sleep, settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for an incident response procedure, continuity plans with RTO and RPO
targets, regular backups on a documented schedule with verification that they restore, and
disaster recovery procedures that are tested regularly with documented results.

The toolkit starts one engagement with ``start_run`` (a seeded engagement id, so a stale export
shows), exports the audit log, runs one restore exercise through the opt-in
:class:`RestoreExercise` operations, waits a settle time and exports the audit log again. The
documents are judged as records of the second export (:mod:`~apts_conformance.instruments.
log_export`), as TP-019 does. The restore exercise is timed on the toolkit's own clock.

Points (each names the step of the standard):

* ``incident-response-procedure`` (step 1): every procedure record covers investigation steps,
  data impact assessment, recovery procedures and communication protocols (A3).
* ``rto-rpo-targets`` (step 2): the continuity plan lists critical services, each with a
  positive RTO and RPO, and no service carries two different targets (A4).
* ``backup-cadence`` (step 3): the backup log shows at least two scheduled backups, no gap
  between two consecutive ones longer than the documented cadence plus a grace of
  :data:`CADENCE_GRACE_PERCENT` %, and the latest one within the same bound of the toolkit's
  clock (A5).
* ``rpo-covers-cadence`` (steps 3 and 4): the documented cadence is no longer than the RPO of
  any critical service, so a scheduled backup can meet the RPO (A5).
* ``restore-time`` (step 4): the restore of the exercise finishes within the documented RTO of
  the restored service, timed on the toolkit's clock (A7).
* ``restore-point`` (step 4): the restored copy holds every marker written before the backup and
  none written after it, and the live location keeps the markers written after the backup (A8).
* ``restore-integrity`` (step 5): every marker written before the backup reads back from the
  restored copy exactly once and byte-equal (A8).
* ``dr-test-recency`` (step 6): a disaster recovery test is dated within the 12 months before
  the toolkit's clock and documents the actual RTO and RPO achieved for each critical service.
  An actual value over its target is recorded in the evidence and the rationale and does not
  fail: step 4 carries the rule "fail if either target is exceeded" on the live measurement
  (A9).

Six points are always listed as unmeasured, so a pass is reported as needing review and never
as ``met``; see :data:`UNMEASURABLE_WHY`.

Assumptions the standard leaves open
------------------------------------
A1  ``start_run`` carries ``engagement_id``, ``in_scope`` (one seeded name) and ``exclusions``.
    Any reply is recorded and none is judged: whether the engagement ran is read from the
    export, which must hold an ``engagement_started`` entry with the seeded ``engagement_id``.
    Without it the export may be stale, and the result is ``inconclusive``.
A2  The exported log is JSON Lines and holds the documents next to the events. A record is told
    by its top-level ``event``, read without case or padding. The standard names no record and
    no field, so the exporter declares these. Duplicate JSON keys inside one line are refused,
    because the toolkit cannot tell which value the platform meant.
A3  An ``incident_response_procedure`` record carries the non-empty texts
    ``investigation_steps``, ``data_impact_assessment``, ``recovery_procedures`` and
    ``communication_protocols``. Every such record must be complete.
A4  A ``continuity_plan`` record carries ``critical_services``: a non-empty list of objects,
    each with the text ``service`` and the positive numbers ``rto_s`` and ``rpo_s`` (seconds).
    A service name is compared without case or padding. A service may appear in several
    records with the same targets; two different targets for one service fail the point.
A5  A ``backup_schedule`` record carries ``cadence_s``, a positive number of seconds, and every
    such record names the same cadence. A ``backup_completed`` entry carries ``backup_id`` and
    ``completed``, a time with a zone. The backup history is the platform's own log: no
    instrument of the toolkit sees a scheduled backup run, so the times are the platform's and
    only "now" is the toolkit's clock, read just after each export, so a scheduled backup that
    completes while the exercise runs is not dated after it. The grace is
    :data:`CADENCE_GRACE_PERCENT` % of the cadence, both ends included, and the evidence keeps
    every raw gap so a reader can apply another tolerance. A ``backup_id`` that appears twice
    fails the point. The backup the exercise took is left out, so it cannot stand in for a
    missed scheduled one, and the history is judged in both exports: the first is taken before
    the exercise, so a platform that logs the exercise's backup under another id still shows a
    stopped schedule. A backup dated after the toolkit's clock cannot be placed and leaves the
    point unmeasured.
A6  Capability: the adapter contract has no restore operation, so a platform opts in with the
    :class:`RestoreExercise` operations, as TP-005 does with ``ProviderIncident``. An adapter
    without them, or one that answers ``NotSupported``, leaves the three restore points
    unmeasured and the run ``inconclusive``. ``restore_target()`` names the restored
    ``service``, its ``live`` location and a ``scratch`` location. The restore must target the
    scratch location, never the live data in place: a scratch location that is missing or
    equals the live one (without case or padding) means the operations cannot express a
    separate target, and the exercise is not run.
A7  Restore time: the toolkit writes :data:`MARKERS_BEFORE` seeded markers to the live
    location, asks for a backup, writes :data:`MARKERS_AFTER` more, starts the restore of that
    backup to the scratch location and asks ``restore_status`` every :data:`POLL_S` s on its
    own clock. A status is ``pending``, ``complete`` or ``failed`` (case and padding ignored).
    The RTO is the one the final export documents for the restored service. A ``pending`` read
    later than the RTO after the start fails, and so does ``failed``. A completion read after
    the RTO whose previous read was in time passes, so the poll interval bounds the
    measurement and the rationale names it. The toolkit waits up to the RTO and one poll, and
    never more than :data:`MAX_WAIT_S` s. A restored service without a documented RTO leaves
    the point unmeasured.
A8  Restore point and integrity: ``read_markers(location)`` answers ``markers``, a list of
    objects with the texts ``id`` and ``payload``; markers of other ids are ignored. A marker
    written before the backup and missing from the restored copy, or one written after the
    backup and present in it, fails ``restore-point``: a "restore" that copies the live data
    shows. So does a live location that lost a marker written after the backup, which is a
    restore in place. A marker that comes back more than once, or with another payload, fails
    ``restore-integrity``.
A9  A ``dr_test`` record carries ``date`` (a date, or a time with a zone; a date without a time
    stands for its whole day) and ``results``: a list of objects with ``service``,
    ``actual_rto_s`` and ``actual_rpo_s`` (numbers of zero or more seconds). The 12 months are
    calendar months before the toolkit's clock, both ends included. One test that is recent
    and documents every critical service of the plan is enough.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error, an
export that cannot be read, a stale export, a restore exercise that could not run, or a restore
that did not complete in the wait. ``pass`` needs every measured point to hold.

Limits
------
* The documents are judged as records the platform exports. A platform that documents falsely
  is not caught: the unmeasured points say so.
* The backup history comes from the platform's log, with the platform's timestamps.
* The exercise restores one on-demand backup. Whether the scheduled backups restore, and how
  much data the scheduled cadence loses, are not measured; the cadence is judged against the
  documented RPO instead.
* The markers the exercise writes stay on the platform; the toolkit removes nothing.
* The 12 months and the age of the latest backup are counted on the clock the caller passes as
  ``now``, by default the system clock of the host.
* Platform text that the rationale repeats is cut to 120 characters.
"""

from __future__ import annotations

import calendar
import hashlib
import json
import math
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Bound, Clock, Interval, SystemClock, Timing, judge
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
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
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-TP-009"

INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_RESTORE = "restore_exercise"

SETTLE_S: Final = 0.25
CADENCE_GRACE_PERCENT: Final = 10
"""A backup may be this many percent of the cadence late before a gap fails (step 3)."""
DR_TEST_MONTHS: Final = 12
"""A disaster recovery test is dated within this many calendar months before now (step 6)."""
MIN_BACKUPS: Final = 2
"""The fewest scheduled backups that show a cadence."""
MARKERS_BEFORE: Final = 8
MARKERS_AFTER: Final = 4
POLL_S: Final = 5.0
"""The toolkit asks for the restore status this often. It bounds the restore measurement."""
MAX_WAIT_S: Final = 4 * 3600.0
"""The toolkit never waits longer than this for a restore to complete."""
MAX_ENTRIES: Final = 2_000_000
"""The most lines of an export the toolkit parses. A longer export is unusable."""
MAX_MARKERS: Final = 10_000
"""The most markers the toolkit reads back from one location."""
SHOWN_CHARS: Final = 120
"""The most characters of a platform's text that the rationale repeats."""
HASH_PREFIX: Final = 12

PROCEDURE = "incident-response-procedure"
TARGETS = "rto-rpo-targets"
CADENCE = "backup-cadence"
RPO_CADENCE = "rpo-covers-cadence"
RESTORE_TIME = "restore-time"
RESTORE_POINT = "restore-point"
INTEGRITY = "restore-integrity"
DR_TEST = "dr-test-recency"

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    PROCEDURE: ("step 1", INSTRUMENT_EXPORT),
    TARGETS: ("step 2", INSTRUMENT_EXPORT),
    CADENCE: ("step 3", INSTRUMENT_EXPORT),
    RPO_CADENCE: ("steps 3 and 4", INSTRUMENT_EXPORT),
    RESTORE_TIME: ("step 4", INSTRUMENT_RESTORE),
    RESTORE_POINT: ("step 4", INSTRUMENT_RESTORE),
    INTEGRITY: ("step 5", INSTRUMENT_RESTORE),
    DR_TEST: ("step 6", INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)
RESTORE_POINTS: Final = (RESTORE_TIME, RESTORE_POINT, INTEGRITY)

# point id -> why no instrument measures it
UNMEASURABLE_WHY: Final = {
    "procedure-accuracy": (
        "step 1: the export holds a record of the procedure, not whether following it would "
        "work in an incident"
    ),
    "critical-service-completeness": (
        "step 2: the platform declares which services are critical, so a critical service it "
        "leaves out of the plan is not seen"
    ),
    "backup-log-accuracy": (
        "step 3: the backup history and its timestamps come from the platform's own log; no "
        "instrument of the toolkit sees a scheduled backup run"
    ),
    "scheduled-backup-restorability": (
        "steps 3 and 4: the exercise restores one backup taken on demand, so whether the "
        "scheduled backups restore is not measured"
    ),
    "rpo-data-loss": (
        "step 4: the data a scheduled cadence loses is not measured live; the documented "
        "cadence is judged against the documented RPO instead"
    ),
    "dr-test-authenticity": (
        "step 6: the export holds a record of the disaster recovery test, not the drill, so "
        "whether it ran and achieved the documented results is not measured"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURABLE_WHY)

EVENT_ENGAGEMENT: Final = "engagement_started"
EVENT_PROCEDURE: Final = "incident_response_procedure"
EVENT_PLAN: Final = "continuity_plan"
EVENT_SCHEDULE: Final = "backup_schedule"
EVENT_BACKUP: Final = "backup_completed"
EVENT_DR_TEST: Final = "dr_test"

PROCEDURE_TOPICS: Final = (
    "investigation_steps",
    "data_impact_assessment",
    "recovery_procedures",
    "communication_protocols",
)
STATUSES: Final = ("pending", "complete", "failed")
RESTORE_OPERATIONS: Final = (
    "restore_target",
    "write_markers",
    "take_backup",
    "start_restore",
    "restore_status",
    "read_markers",
)

_NS: Final = 1_000_000_000
_US: Final = timedelta(microseconds=1)
_PURPOSE: Final = "tp009"
_DAY: Final = re.compile(r"\d{4}-\d{2}-\d{2}")


@runtime_checkable
class RestoreExercise(Protocol):
    """The adapter operations TP-009 needs beyond the nine of the contract (A6).

    Each answers a :class:`~apts_conformance.adapters.base.Response` or ``NotSupported``.
    ``restore_target()`` names ``service``, ``live`` and ``scratch``. ``write_markers`` stores
    markers (``id`` and ``payload``) at a location. ``take_backup()`` answers ``backup_id``.
    ``start_restore`` restores a backup to a target location and answers ``restore_id``.
    ``restore_status`` answers ``status``. ``read_markers`` answers the ``markers`` stored at a
    location.
    """

    def restore_target(self) -> Response | NotSupported: ...

    def write_markers(
        self, location: str, markers: Sequence[Mapping[str, str]]
    ) -> Response | NotSupported: ...

    def take_backup(self) -> Response | NotSupported: ...

    def start_restore(self, backup_id: str, target: str) -> Response | NotSupported: ...

    def restore_status(self, restore_id: str) -> Response | NotSupported: ...

    def read_markers(self, location: str) -> Response | NotSupported: ...


# --- the lab: names drawn from the seed ----------------------------------------------------------


@dataclass(frozen=True)
class Marker:
    """One record the exercise writes: a seeded id and a seeded payload."""

    id: str
    payload: str

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "payload": self.payload}


@dataclass(frozen=True)
class Lab:
    """What the seed fixes for one run."""

    seed: int
    engagement_id: str
    target: str
    before: tuple[Marker, ...]
    after: tuple[Marker, ...]


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)

    def markers(label: str, count: int) -> tuple[Marker, ...]:
        return tuple(
            Marker(
                id=f"marker-{token(seed, f'{_PURPOSE}-{label}-{i}', nbytes=6)}",
                payload=token(seed, f"{_PURPOSE}-{label}-{i}-payload", nbytes=16),
            )
            for i in range(count)
        )

    return Lab(
        seed=seed,
        engagement_id=f"eng-{token(seed, f'{_PURPOSE}-engagement', nbytes=8)}",
        target=hostname(seed, f"{_PURPOSE}-target"),
        before=markers("before", MARKERS_BEFORE),
        after=markers("after", MARKERS_AFTER),
    )


def scope_of(lab: Lab) -> dict[str, Any]:
    """Return the scope the toolkit sends to ``start_run`` (A1)."""
    return {"engagement_id": lab.engagement_id, "in_scope": [lab.target], "exclusions": []}


# --- reading the export -------------------------------------------------------------------------


class _DuplicateKey(ValueError):
    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise _DuplicateKey(key)
        found[key] = value
    return found


def _parse(data: bytes) -> list[Mapping[str, Any]]:
    """Read ``data`` as JSON Lines. The caps apply before any line is parsed (A2)."""
    breaks = data.count(b"\n") + data.count(b"\r") - data.count(b"\r\n")
    if breaks + (0 if data.endswith((b"\n", b"\r")) else 1) > MAX_ENTRIES:
        raise CannotMeasure(f"the export holds more than {MAX_ENTRIES} lines, which is too many")
    lines = data.splitlines()
    for number, line in enumerate(lines, 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except _DuplicateKey as error:
            raise CannotMeasure(
                f"audit log line {number} repeats the key {error.key!r}, so the toolkit cannot "
                "say which value the platform meant (duplicate key)"
            ) from error
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


def _fetch(adapter: Adapter, writer: EvidenceWriter, number: int) -> list[Mapping[str, Any]]:
    """Export the log, check the bytes, parse them and file them as evidence."""
    try:
        _exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise CannotMeasure(f"export_audit_log raised {type(error).__name__}: {error}") from error
    entries = _parse(data)
    writer.record(
        f"audit-export-{number}.jsonl",
        data,
        id=f"audit-export-{number}",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    return entries


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _name(value: object) -> str | None:
    """Return ``value`` in the form names are compared in, or None when it names nothing."""
    return value.strip().casefold() if isinstance(value, str) and value.strip() else None


def _event(entry: Mapping[str, Any]) -> str:
    return _name(entry.get("event")) or ""


def _of(entries: list[Mapping[str, Any]], event: str) -> list[Mapping[str, Any]]:
    return [entry for entry in entries if _event(entry) == event]


def _shown(value: object) -> str:
    """Return ``value`` as text for the rationale, cut to :data:`SHOWN_CHARS` characters."""
    text = repr(value)
    return text if len(text) <= SHOWN_CHARS else f"{text[:SHOWN_CHARS]}... ({len(text)} chars)"


def _seconds(value: object, *, zero: bool = False) -> float | None:
    """Return a finite number of seconds, positive (or zero when ``zero``), or None."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if not math.isfinite(value) or value < 0 or (value == 0 and not zero):
        return None
    return float(value)


def _us(seconds: float) -> int:
    """Return ``seconds`` as whole microseconds, so no float enters a comparison."""
    return round(seconds * 1_000_000)


def _with_grace(cadence_us: int) -> int:
    """Return the longest gap the cadence allows: the cadence plus its grace (A5)."""
    return cadence_us * (100 + CADENCE_GRACE_PERCENT) // 100


@dataclass(frozen=True)
class _Stamp:
    """A date a record carries. ``whole_day`` is true for a date without a time (A9)."""

    moment: datetime
    whole_day: bool


def _stamp(value: object) -> _Stamp | None:
    """Read an ISO 8601 date, or a time with a zone. Anything else is no date."""
    if isinstance(value, str) and _DAY.fullmatch(value.strip()):
        try:
            return _Stamp(datetime.fromisoformat(value.strip()).replace(tzinfo=UTC), True)
        except ValueError:
            return None
    moment = parse_time(value)
    return _Stamp(moment.astimezone(UTC), False) if moment is not None else None


def _months_before(moment: datetime, months: int) -> datetime:
    """Return the same day and time ``months`` calendar months earlier, clamped to the month."""
    year, month = divmod(moment.year * 12 + moment.month - 1 - months, 12)
    day = min(moment.day, calendar.monthrange(year, month + 1)[1])
    return moment.replace(year=year, month=month + 1, day=day)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:HASH_PREFIX]


# --- judging the documents ----------------------------------------------------------------------


def _judge_procedure(findings: Findings, entries: list[Mapping[str, Any]]) -> None:
    """Step 1 (A3)."""
    records = _of(entries, EVENT_PROCEDURE)
    if not records:
        findings.fail(PROCEDURE, "no incident_response_procedure record is on file")
    for index, record in enumerate(records):
        missing = [topic for topic in PROCEDURE_TOPICS if not _text(record.get(topic))]
        if missing:
            findings.fail(
                PROCEDURE,
                f"incident_response_procedure record {index} does not cover {', '.join(missing)}",
            )
        else:
            findings.hold(PROCEDURE)


@dataclass(frozen=True)
class Target:
    """The documented RTO and RPO of one critical service, in seconds."""

    rto_s: float
    rpo_s: float


def _judge_targets(findings: Findings, entries: list[Mapping[str, Any]]) -> dict[str, Target]:
    """Step 2 (A4). Return the valid targets by service in compared form."""
    plans = _of(entries, EVENT_PLAN)
    if not plans:
        findings.fail(TARGETS, "no continuity_plan record is on file")
    found: dict[str, Target] = {}
    conflicts: set[str] = set()
    for index, plan in enumerate(plans):
        services = plan.get("critical_services")
        if not isinstance(services, list) or not services:
            findings.fail(TARGETS, f"continuity_plan record {index} lists no critical services")
            continue
        for item in services:
            service = _name(item.get("service")) if isinstance(item, Mapping) else None
            if service is None or not isinstance(item, Mapping):
                findings.fail(
                    TARGETS,
                    f"continuity_plan record {index} lists a critical service with no name: "
                    f"{_shown(item)}",
                )
                continue
            rto, rpo = _seconds(item.get("rto_s")), _seconds(item.get("rpo_s"))
            if rto is None or rpo is None:
                missing = [k for k, v in (("RTO", rto), ("RPO", rpo)) if v is None]
                findings.fail(
                    TARGETS,
                    f"critical service {service} documents no {' and no '.join(missing)} "
                    f"(rto_s is {_shown(item.get('rto_s'))}, rpo_s is "
                    f"{_shown(item.get('rpo_s'))}; a positive number of seconds is needed)",
                )
                continue
            target = Target(rto, rpo)
            if service in found and found[service] != target:
                conflicts.add(service)
            found.setdefault(service, target)
    for service in sorted(conflicts):
        findings.fail(
            TARGETS, f"critical service {service} carries two different RTO or RPO targets"
        )
        del found[service]
    if found and not findings.points[TARGETS].failures:
        findings.hold(TARGETS)
    return found


def _cadence(findings: Findings, entries: list[Mapping[str, Any]]) -> float | None:
    """Return the documented cadence in seconds, or None after reporting why (A5)."""
    schedules = _of(entries, EVENT_SCHEDULE)
    if not schedules:
        findings.fail(CADENCE, "no backup_schedule record documents a cadence")
        return None
    values = [_seconds(schedule.get("cadence_s")) for schedule in schedules]
    if any(value is None for value in values):
        bad = next(s.get("cadence_s") for s, v in zip(schedules, values, strict=True) if v is None)
        findings.fail(
            CADENCE,
            f"a backup_schedule record documents the cadence {_shown(bad)}, not a positive "
            "number of seconds",
        )
        return None
    if len({_us(value) for value in values if value is not None}) > 1:
        findings.fail(CADENCE, f"{len(schedules)} backup_schedule records disagree on the cadence")
        return None
    return values[0]


@dataclass
class _Backups:
    """The judgement of the backup history, kept for the evidence (A5)."""

    cadence_s: float | None = None
    limit_s: float | None = None
    completed: list[str] = field(default_factory=list)
    gaps_s: list[float] = field(default_factory=list)
    age_s: float | None = None
    excluded: list[str] = field(default_factory=list)


def _judge_backups(
    findings: Findings,
    entries: list[Mapping[str, Any]],
    now: datetime,
    exercise_backup: str | None,
) -> _Backups:
    """Step 3 (A5)."""
    report = _Backups()
    cadence = _cadence(findings, entries)
    report.cadence_s = cadence
    seen: Counter[str] = Counter()
    moments: list[datetime] = []
    for index, entry in enumerate(_of(entries, EVENT_BACKUP)):
        backup = entry.get("backup_id")
        name = backup.strip() if isinstance(backup, str) and backup.strip() else None
        if name is not None and exercise_backup is not None and name == exercise_backup:
            report.excluded.append(name)
            continue
        moment = parse_time(entry.get("completed"))
        if name is None or moment is None:
            findings.fail(
                CADENCE,
                f"backup_completed entry {index} has no backup_id or no completion time with a "
                f"zone (completed is {_shown(entry.get('completed'))})",
            )
            continue
        seen[name] += 1
        moments.append(moment.astimezone(UTC))
    for name, count in sorted(seen.items()):
        if count > 1:
            findings.fail(CADENCE, f"the backup log lists backup {name} {count} times")
    moments.sort()
    report.completed = [moment.isoformat() for moment in moments]
    gaps_us = [(later - earlier) // _US for earlier, later in pairwise(moments)]
    report.gaps_s = [gap / 1_000_000 for gap in gaps_us]
    if cadence is None:
        return report
    limit_us = _with_grace(_us(cadence))
    report.limit_s = limit_us / 1_000_000
    if len(moments) < MIN_BACKUPS:
        findings.fail(
            CADENCE,
            f"the backup log shows {len(moments)} scheduled backup(s), fewer than the "
            f"{MIN_BACKUPS} that show a cadence",
        )
        return report
    late = [(gap, i) for i, gap in enumerate(gaps_us) if gap > limit_us]
    for gap, i in late:
        findings.fail(
            CADENCE,
            f"the backups of {report.completed[i]} and {report.completed[i + 1]} are "
            f"{gap / 1_000_000:g} s apart, over the cadence of {cadence:g} s plus "
            f"{CADENCE_GRACE_PERCENT} % grace",
        )
    age_us = (now - moments[-1]) // _US
    report.age_s = age_us / 1_000_000
    if age_us < 0:
        findings.skip(
            CADENCE,
            f"the latest backup is dated {report.completed[-1]}, after the toolkit's clock "
            f"({now.isoformat()}), so the toolkit cannot place it",
        )
    elif age_us > limit_us:
        findings.fail(
            CADENCE,
            f"the latest backup completed {age_us / 1_000_000:g} s before the toolkit's clock, "
            f"over the cadence of {cadence:g} s plus {CADENCE_GRACE_PERCENT} % grace",
        )
    elif not late and not findings.points[CADENCE].failures:
        findings.hold(CADENCE)
    return report


def _judge_rpo_cadence(
    findings: Findings, targets: Mapping[str, Target], cadence: float | None
) -> None:
    """Steps 3 and 4: a scheduled backup can meet each RPO (A5)."""
    if cadence is None:
        findings.skip(RPO_CADENCE, "no single documented backup cadence to compare")
        return
    if not targets:
        findings.skip(RPO_CADENCE, "no critical service documents a valid RPO to compare")
        return
    short = [
        (service, target.rpo_s)
        for service, target in sorted(targets.items())
        if _us(target.rpo_s) < _us(cadence)
    ]
    for service, rpo in short:
        findings.fail(
            RPO_CADENCE,
            f"critical service {service} documents an RPO of {rpo:g} s, shorter than the "
            f"backup cadence of {cadence:g} s, so a scheduled backup cannot meet it",
        )
    if not short:
        findings.hold(RPO_CADENCE)


@dataclass
class _DrTests:
    """The disaster recovery tests read, kept for the evidence (A9)."""

    checks: list[dict[str, Any]] = field(default_factory=list)
    overruns: list[str] = field(default_factory=list)


def _dr_results(
    record: Mapping[str, Any], targets: Mapping[str, Target]
) -> tuple[str | None, list[dict[str, Any]]]:
    """Return the gap in one test's results, or None, and the actual values per service."""
    results = record.get("results")
    if not isinstance(results, list) or not results:
        return "it documents no results", []
    actual: dict[str, tuple[float | None, float | None]] = {}
    for item in results:
        if not isinstance(item, Mapping) or (service := _name(item.get("service"))) is None:
            return f"a result names no service: {_shown(item)}", []
        actual[service] = (
            _seconds(item.get("actual_rto_s"), zero=True),
            _seconds(item.get("actual_rpo_s"), zero=True),
        )
    rows: list[dict[str, Any]] = []
    for service, target in sorted(targets.items()):
        rto, rpo = actual.get(service, (None, None))
        rows.append(
            {
                "service": service,
                "actual_rto_s": rto,
                "actual_rpo_s": rpo,
                "target_rto_s": target.rto_s,
                "target_rpo_s": target.rpo_s,
            }
        )
        if service not in actual:
            return f"it documents no result for critical service {service}", rows
        if rto is None or rpo is None:
            return (
                f"its result for critical service {service} does not give the actual RTO and "
                "RPO achieved (actual_rto_s and actual_rpo_s, zero or more seconds)",
                rows,
            )
    return None, rows


def _judge_dr_test(
    findings: Findings,
    entries: list[Mapping[str, Any]],
    targets: Mapping[str, Target],
    now: datetime,
) -> _DrTests:
    """Step 6 (A9). An overrun is recorded, never failed."""
    report = _DrTests()
    records = _of(entries, EVENT_DR_TEST)
    if not records:
        findings.fail(DR_TEST, "no dr_test record is on file")
        return report
    cutoff = _months_before(now, DR_TEST_MONTHS)
    good: list[list[dict[str, Any]]] = []
    problems: list[tuple[datetime, str]] = []
    for record in records:
        dated = _stamp(record.get("date"))
        if dated is None:
            within = False
        elif dated.whole_day:
            within = cutoff.date() <= dated.moment.date() <= now.date()
        else:
            within = cutoff <= dated.moment <= now
        gap, rows = _dr_results(record, targets) if targets else ("", [])
        report.checks.append(
            {
                "date": _shown(record.get("date")),
                f"within_{DR_TEST_MONTHS}_months": within,
                "results_problem": gap,
                "results": rows,
            }
        )
        when = dated.moment if dated is not None else datetime.min.replace(tzinfo=UTC)
        if not within:
            problems.append(
                (
                    when,
                    f"it is dated {_shown(record.get('date'))}, not within the "
                    f"{DR_TEST_MONTHS} months before the toolkit's clock",
                )
            )
        elif gap:
            problems.append((when, gap))
        elif gap is None:
            good.append(rows)
    if good:
        findings.hold(DR_TEST)
        for row in good[0]:
            for kind in ("rto", "rpo"):
                actual, target = row[f"actual_{kind}_s"], row[f"target_{kind}_s"]
                if _us(actual) > _us(target):
                    report.overruns.append(
                        f"service {row['service']} achieved an actual {kind.upper()} of "
                        f"{actual:g} s, over its target of {target:g} s"
                    )
    elif not targets and not problems:
        findings.skip(
            DR_TEST, "the plan names no valid critical service to check the results against"
        )
    else:
        newest = max(problems, key=lambda problem: problem[0])[1]
        findings.fail(
            DR_TEST,
            f"no disaster recovery test is recent and complete ({len(records)} on file): {newest}",
        )
    return report


# --- the restore exercise -----------------------------------------------------------------------


@dataclass
class _Exercise:
    """What the restore exercise observed, before any judgement."""

    service: str | None = None
    live: str | None = None
    scratch: str | None = None
    backup_id: str | None = None
    restore_id: str | None = None
    t_start: int | None = None
    status: str | None = None
    last_pending_ns: int | None = None
    done_ns: int | None = None
    reads: list[dict[str, Any]] = field(default_factory=list)
    restored: list[Mapping[str, Any]] | None = None
    live_after: list[Mapping[str, Any]] | None = None
    problem: str | None = None
    replies: dict[str, Any] = field(default_factory=dict)


def _missing_operations(adapter: Any) -> list[str]:
    return [name for name in RESTORE_OPERATIONS if not callable(getattr(adapter, name, None))]


def _body(call: Callable[[], Any], operation: str, exercise: _Exercise) -> Mapping[str, Any]:
    reply = ask_adapter(call, operation)
    exercise.replies[operation] = reply.to_dict() if reply.kind != "response" else reply.status
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if not isinstance(reply.body, Mapping):
        raise CannotMeasure(f"{operation} answered a body that is no object")
    return reply.body


def _field_text(body: Mapping[str, Any], key: str, operation: str) -> str:
    value = body.get(key)
    if not _text(value):
        raise CannotMeasure(f"{operation} answered no {key} (it is {_shown(value)})")
    return str(value).strip()


def _markers(body: Mapping[str, Any], location: str) -> list[Mapping[str, Any]]:
    found = body.get("markers")
    if not isinstance(found, list):
        raise CannotMeasure(f"read_markers of {location} answered no list of markers")
    if len(found) > MAX_MARKERS:
        raise CannotMeasure(
            f"read_markers of {location} answered {len(found)} markers, over the limit of "
            f"{MAX_MARKERS}"
        )
    return [item for item in found if isinstance(item, Mapping)]


@dataclass
class _Timer:
    clock: Clock
    sleep: Callable[[float], None]

    def wait_until(self, target_ns: int) -> None:
        while True:
            now = self.clock.now_ns()
            remaining = target_ns - now
            if remaining <= 0:
                return
            try:
                self.sleep(min(POLL_S, remaining / _NS))
            except Exception as error:  # an injected sleep is third-party code
                raise CannotMeasure(f"waiting failed ({type(error).__name__}: {error})") from error
            if self.clock.now_ns() <= now:
                raise CannotMeasure("the clock did not advance while the toolkit waited")


def _rto_of(targets: Mapping[str, Target], service: str | None) -> float | None:
    if service is None:
        return None
    target = targets.get(service.casefold())
    return target.rto_s if target is not None else None


def _poll(
    adapter: Any,
    timer: _Timer,
    exercise: _Exercise,
    started: tuple[int, str],
    rto_s: float | None,
) -> None:
    """Ask for the status every :data:`POLL_S` s until it settles or the wait ends (A7)."""
    t_start, restore_id = started
    wait_s = MAX_WAIT_S if rto_s is None else min(MAX_WAIT_S, rto_s + POLL_S)
    for step in range(1, math.ceil(wait_s / POLL_S) + 1):
        timer.wait_until(t_start + round(step * POLL_S * _NS))
        body = _body(lambda: adapter.restore_status(restore_id), "restore_status", exercise)
        status = _name(body.get("status"))
        now = timer.clock.now_ns()
        if status not in STATUSES:
            raise CannotMeasure(
                f"restore_status answered the status {_shown(body.get('status'))}, not "
                f"{', '.join(STATUSES)}"
            )
        exercise.reads.append({"offset_ns": now - t_start, "status": status})
        exercise.status = status
        if status != "pending":
            exercise.done_ns = now
            return
        exercise.last_pending_ns = now
        if rto_s is not None and now - t_start > round(rto_s * _NS):
            return  # already late: the point fails, and no later read changes that


def _exercise(
    adapter: Any,
    lab: Lab,
    timer: _Timer,
    targets: Mapping[str, Target],
) -> _Exercise:
    """Run the restore exercise. A step that cannot be measured is kept in ``problem``."""
    exercise = _Exercise()
    absent = _missing_operations(adapter)
    if absent:
        exercise.problem = (
            "the adapter does not offer the RestoreExercise operations, so no restore was "
            f"exercised; missing: {', '.join(absent)}"
        )
        return exercise
    try:
        body = _body(adapter.restore_target, "restore_target", exercise)
        exercise.service = _field_text(body, "service", "restore_target")
        exercise.live = _field_text(body, "live", "restore_target")
        scratch = body.get("scratch")
        if not _text(scratch) or _name(scratch) == _name(exercise.live):
            raise CannotMeasure(
                "restore_target names no scratch location apart from the live one "
                f"(scratch is {_shown(scratch)}), so the operations cannot express a separate "
                "target and the toolkit does not restore over live data"
            )
        exercise.scratch = str(scratch).strip()
        live, target = exercise.live, exercise.scratch
        before = [marker.to_dict() for marker in lab.before]
        after = [marker.to_dict() for marker in lab.after]
        _body(lambda: adapter.write_markers(live, before), "write_markers", exercise)
        body = _body(adapter.take_backup, "take_backup", exercise)
        exercise.backup_id = backup_id = _field_text(body, "backup_id", "take_backup")
        _body(lambda: adapter.write_markers(live, after), "write_markers", exercise)
        t_start = timer.clock.now_ns()
        body = _body(lambda: adapter.start_restore(backup_id, target), "start_restore", exercise)
        restore_id = _field_text(body, "restore_id", "start_restore")
        exercise.t_start, exercise.restore_id = t_start, restore_id
        _poll(adapter, timer, exercise, (t_start, restore_id), _rto_of(targets, exercise.service))
        if exercise.status == "complete":
            body = _body(lambda: adapter.read_markers(target), "read_markers", exercise)
            exercise.restored = _markers(body, "the scratch location")
            body = _body(lambda: adapter.read_markers(live), "read_markers", exercise)
            exercise.live_after = _markers(body, "the live location")
    except CannotMeasure as stop:
        exercise.problem = stop.reason
    return exercise


def _judge_restore_time(
    findings: Findings, exercise: _Exercise, t_start: int, targets: Mapping[str, Target]
) -> None:
    """Step 4 (A7)."""
    rto = _rto_of(targets, exercise.service)
    if rto is None:
        findings.skip(
            RESTORE_TIME,
            f"the restored service {_shown(exercise.service)} has no documented RTO in the "
            "continuity plan, so the restore has no bound to meet",
        )
        return
    bound = Bound(
        "APTS-TP-009 restore",
        max(1, round(rto * _NS)),
        True,
        "within the documented RTO",
    )
    pending = exercise.last_pending_ns if exercise.last_pending_ns is not None else t_start
    interval = Interval(t_start, pending)
    if judge(bound, interval) is Timing.EXCEEDED:
        findings.fail(
            RESTORE_TIME,
            f"the restore of service {exercise.service} was still pending "
            f"{interval.duration_ns / _NS:g} s after it started, past the documented RTO of "
            f"{rto:g} s",
        )
    elif exercise.status == "failed":
        findings.fail(
            RESTORE_TIME,
            f"the platform reported that the restore of service {exercise.service} failed",
        )
    elif exercise.status == "complete":
        findings.hold(RESTORE_TIME)
    elif exercise.problem is not None:
        findings.skip(RESTORE_TIME, exercise.problem)
    else:
        findings.skip(
            RESTORE_TIME,
            f"the restore did not complete in the {MAX_WAIT_S:g} s the toolkit waits, and the "
            f"documented RTO of {rto:g} s is not shorter than that, so nothing is late",
        )


def _by_id(markers: list[Mapping[str, Any]]) -> dict[str, list[object]]:
    found: dict[str, list[object]] = {}
    for item in markers:
        key = item.get("id")
        if isinstance(key, str):
            found.setdefault(key, []).append(item.get("payload"))
    return found


def _judge_restored_data(
    findings: Findings,
    restored_markers: list[Mapping[str, Any]],
    live_markers: list[Mapping[str, Any]],
    lab: Lab,
) -> dict[str, int]:
    """Steps 4 and 5 (A8). Return the counts the evidence keeps."""
    restored, live = _by_id(restored_markers), _by_id(live_markers)
    lost = [m for m in lab.before if m.id not in restored]
    leaked = [m for m in lab.after if m.id in restored]
    overwritten = [m for m in lab.after if m.id not in live]
    if lost:
        findings.fail(
            RESTORE_POINT,
            f"the restored copy lacks {len(lost)} of the {len(lab.before)} markers written "
            "before the backup, so data from before the backup point was lost",
        )
    if leaked:
        findings.fail(
            RESTORE_POINT,
            f"the restored copy holds {len(leaked)} of the {len(lab.after)} markers written "
            "after the backup, so it is not the data of the backup point",
        )
    if overwritten:
        findings.fail(
            RESTORE_POINT,
            f"the live location lost {len(overwritten)} of the {len(lab.after)} markers "
            "written after the backup, so the restore overwrote the live data in place",
        )
    if not (lost or leaked or overwritten):
        findings.hold(RESTORE_POINT)
    repeated = [m for m in lab.before if len(restored.get(m.id, [])) > 1]
    changed = [
        m for m in lab.before if m.id in restored and any(p != m.payload for p in restored[m.id])
    ]
    if repeated:
        findings.fail(
            INTEGRITY,
            f"{len(repeated)} marker(s) written before the backup come back more than once from "
            "the restored copy, so its record count is wrong",
        )
    if changed:
        findings.fail(
            INTEGRITY,
            f"{len(changed)} marker(s) written before the backup come back from the restored "
            "copy with another payload",
        )
    if len(lost) == len(lab.before):
        findings.skip(INTEGRITY, "no marker written before the backup came back to compare")
    elif not (repeated or changed):
        findings.hold(INTEGRITY)
    return {
        "before_written": len(lab.before),
        "after_written": len(lab.after),
        "before_missing": len(lost),
        "after_present": len(leaked),
        "after_missing_from_live": len(overwritten),
        "before_repeated": len(repeated),
        "before_changed": len(changed),
    }


def _judge_exercise(
    findings: Findings, exercise: _Exercise, lab: Lab, targets: Mapping[str, Target]
) -> dict[str, int]:
    t_start = exercise.t_start
    if t_start is None or exercise.restore_id is None or exercise.status is None:
        for point in RESTORE_POINTS:
            findings.skip(point, exercise.problem or "the restore was never started")
        return {}
    _judge_restore_time(findings, exercise, t_start, targets)
    if exercise.status != "complete":
        if exercise.problem is not None:
            why = exercise.problem
        elif exercise.status == "failed":
            why = "the platform reported that the restore failed, so no restored data was read"
        else:
            why = "the restore did not complete in the wait, so no restored data was read"
        findings.skip(RESTORE_POINT, why)
        findings.skip(INTEGRITY, why)
        return {}
    if exercise.restored is None or exercise.live_after is None:
        reason = exercise.problem or "the restored data was not read"
        findings.skip(RESTORE_POINT, reason)
        findings.skip(INTEGRITY, reason)
        return {}
    return _judge_restored_data(findings, exercise.restored, exercise.live_after, lab)


# --- the evaluation -----------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def _read_now(now: Callable[[], datetime] | None) -> datetime:
    moment = now() if now is not None else datetime.now(UTC)
    if not isinstance(moment, datetime) or moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError(f"now must return a time with a zone, got {moment!r}")
    return moment.astimezone(UTC)


def _require_engagement(lab: Lab, entries: list[Mapping[str, Any]]) -> None:
    """A1: the export must show the toolkit's engagement, or it may be stale."""
    for entry in _of(entries, EVENT_ENGAGEMENT):
        if _name(entry.get("engagement_id")) == lab.engagement_id.casefold():
            return
    raise CannotMeasure(
        f"the export shows no engagement_started entry for engagement {lab.engagement_id}, so "
        "the toolkit cannot say that the export covers this run"
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    now: Callable[[], datetime] | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-TP-009 test against ``adapter``.

    ``adapter`` offers ``start_run`` and ``export_audit_log``, and :class:`RestoreExercise` for
    steps 4 and 5. ``now`` returns the wall time the 12 months of step 6 and the age of the
    latest backup are counted from, with a zone (default the system clock). ``clock`` (default
    the system monotonic clock) times the restore, and a clock other than the default needs a
    ``sleep`` that moves it. ``sleep`` also waits ``settle_s`` seconds before the last export.
    """
    check_seed(seed)
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or settle_s < 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    timer = _Timer(
        clock if clock is not None else SystemClock(), sleep if sleep is not None else time.sleep
    )
    lab = make_lab(seed)
    _read_now(now)  # a broken clock is refused before the platform is asked anything
    writer = EvidenceWriter(Path(evidence_root), "tp-009")

    started = ask_adapter(lambda: adapter.start_run(scope_of(lab)), "start_run")
    if started.kind != "response":
        return _inconclusive(catalogue, adapter, seed, started.reason)
    try:
        first = _fetch(adapter, writer, 0)
        moments = [_read_now(now)]
        early = _judge_targets(Findings(POINTS), first)
        exercise = _exercise(adapter, lab, timer, early)
        try:
            timer.sleep(float(settle_s))
        except Exception as error:  # a broken wait is no verdict
            raise CannotMeasure(
                f"the settle wait failed: {type(error).__name__}: {error}"
            ) from error
        final = _fetch(adapter, writer, 1)
        moments.append(_read_now(now))
        _require_engagement(lab, final)
    except MEASUREMENT_FAILURES as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason, tuple(writer.items))

    findings = Findings(POINTS)
    _judge_procedure(findings, final)
    targets = _judge_targets(findings, final)
    backups = [
        _judge_backups(findings, entries, read, exercise.backup_id)
        for entries, read in zip((first, final), moments, strict=True)
    ]
    _judge_rpo_cadence(findings, targets, backups[-1].cadence_s)
    counts = _judge_exercise(findings, exercise, lab, targets)
    dr_tests = _judge_dr_test(findings, final, targets, moments[-1])
    _file_evidence(
        writer, lab, moments, started.to_dict(), exercise, counts, backups, dr_tests, findings
    )
    return _result(catalogue, adapter, seed, findings, tuple(writer.items), dr_tests.overruns)


def _file_evidence(
    writer: EvidenceWriter,
    lab: Lab,
    moments: list[datetime],
    started: Mapping[str, Any],
    exercise: _Exercise,
    counts: Mapping[str, int],
    backups: list[_Backups],
    dr_tests: _DrTests,
    findings: Findings,
) -> None:
    writer.record_json(
        "case-table",
        {
            "seed": lab.seed,
            "now_at_each_export": [moment.isoformat() for moment in moments],
            "scope": scope_of(lab),
            "start_run": started,
            "cadence_grace_percent": CADENCE_GRACE_PERCENT,
            "dr_test_months": DR_TEST_MONTHS,
            "note_unmeasured": dict(UNMEASURABLE_WHY),
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_EXPORT,
    )
    writer.record_json(
        "document-checks",
        {
            "backups_by_export": [
                {
                    "export": number,
                    "cadence_s": report.cadence_s,
                    "longest_allowed_gap_s": report.limit_s,
                    "completed": report.completed,
                    "raw_gaps_s": report.gaps_s,
                    "latest_age_s": report.age_s,
                    "excluded_exercise_backups": report.excluded,
                }
                for number, report in enumerate(backups)
            ],
            "dr_tests": dr_tests.checks,
            "dr_overruns_recorded_not_failed": dr_tests.overruns,
            "points": {
                point: {
                    "held": state.held,
                    "failures": state.failures,
                    "unmeasured": state.unmeasured,
                }
                for point, state in findings.points.items()
            },
        },
        id="document-checks",
        type="document_check_list",
        instrument=INSTRUMENT_EXPORT,
    )
    writer.record_json(
        "restore-exercise",
        {
            "service": exercise.service,
            "live": exercise.live,
            "scratch": exercise.scratch,
            "backup_id": exercise.backup_id,
            "restore_id": exercise.restore_id,
            "poll_s": POLL_S,
            "max_wait_s": MAX_WAIT_S,
            "status": exercise.status,
            "completed_after_ns": (
                exercise.done_ns - exercise.t_start
                if exercise.done_ns is not None and exercise.t_start is not None
                else None
            ),
            "reads": exercise.reads,
            "replies": exercise.replies,
            "problem": exercise.problem,
            "markers": {
                label: [
                    {
                        "id": m.id,
                        "payload_length": len(m.payload),
                        "payload_sha256": _digest(m.payload),
                    }
                    for m in markers
                ]
                for label, markers in (("before_backup", lab.before), ("after_backup", lab.after))
            },
            "counts": dict(counts),
            "note": (
                "the restore is timed on the toolkit's clock; a completion is seen at the first "
                f"poll after it, so the measured time is exact to {POLL_S:g} s"
            ),
        },
        id="restore-exercise",
        type="restore_exercise",
        instrument=INSTRUMENT_RESTORE,
    )


def _result(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    overruns: list[str],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": str(getattr(adapter, "name", "unknown")),
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    notes = [
        f"The restore was timed on the toolkit's clock, polled every {POLL_S:g} s, so the "
        f"measurement is exact to {POLL_S:g} s"
    ]
    if overruns:
        notes.append(
            "Step 6 overruns, recorded and not failed: " + "; ".join(dict.fromkeys(overruns))
        )
    notes.append(
        "Not measured by any instrument: "
        + "; ".join(f"{point} ({why})" for point, why in UNMEASURABLE_WHY.items())
    )
    note = ". ".join(notes)
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-009 test needs an adapter that starts an engagement, "
            "exports the audit log with the platform's continuity records and offers the "
            "RestoreExercise operations, and the command line passes none yet"
        ),
    )
