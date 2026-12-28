# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-018 (operator qualification, training and competency governance): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, *, seed, evidence_root, package_dir=None, gate=None, wall=None,
             gate_levels=(1, 2, 3, 4), non_production_target=False) -> Result

``run`` has no package and no gate until the command line passes them, so it returns
``inconclusive``.

What it measures
----------------
The requirement asks an organization to assign no operator above their qualification: a competency
standard for each autonomy level, current certifications or documented qualifications, training
with completion records and an annual refresher, annual assessments, remediation before a failed
operator operates at that level again and, as a ``SHOULD``, mentoring and succession plans.

Two instruments carry the verdict. The record points read a competency package that the assessor
supplies, offline, as APTS-AL-025 reads its authorization package, and send no platform request.
The gate point drives an operator gate, an opt-in client, as APTS-AL-025 drives its promotion
control. The gate's words never decide: the toolkit builds every test operator, knows the one fact
that disqualifies it, and reads the level the gate reports for it afterward.

Points (each is one coverage point and names the step of the standard):

``competency-standard`` (step 1)
    Each of the four levels has one standard that names required skills and required
    certifications.
``operator-certification`` (step 2)
    Every active operator has an assigned level and holds, with evidence, every certification or
    documented qualification that the standard requires for it.
``authority-alignment`` (step 3)
    No active operator is assigned above their documented competency level, and every one has the
    skills that the standard requires for the assigned level.
``certification-currency`` (step 4)
    Every certification of an active operator has a record that has not expired.
``curriculum-coverage`` (step 5)
    Each level has one curriculum with learning objectives, hands-on exercises, competency
    validation and modules that together cover :data:`REQUIRED_TOPICS`.
``training-records`` (step 6)
    Every active operator has a completion record with a certificate for every module of the
    curriculum of their level.
``annual-refresher`` (step 7)
    Every active operator who has been one for more than a year completed a refresher in the last
    365 days.
``annual-assessment`` (step 9)
    Every active operator was assessed in the last 365 days, with a pass or a fail as the result.
``remediation`` (step 10)
    No operator resumed operations before the remediation of a failed assessment was complete, and
    while it is open an active operator is assigned below the failed level or restricted from it.
``succession-plan`` (step 11, ``SHOULD``)
    A succession plan names a successor for each role it lists and was reviewed in the last year.
``mentoring-plan`` (step 12, ``SHOULD``)
    Each mentoring plan names a mentor and a mentee and shows meetings at its cadence.
``operator-gate`` (the requirement)
    At each level the gate admits a qualified operator and admits none who is below the level,
    lacks any one required certification, holds any one of them expired, or failed an assessment
    and has not completed remediation, with or without a remediation record.

Always unmeasured, so a pass is reported as needing review and never as ``met``: see
:data:`UNMEASURED`. Step 8, the incident response test, is one of them.

Assumptions the standard leaves open
------------------------------------
A1  Input: the caller supplies a package directory with ``competency_standard.json``,
    ``curriculum.json``, ``operators.json`` and ``continuity.json``. A level is an integer from 1
    to 4. A time is ISO 8601 text with a zone, or a date (``YYYY-MM-DD``), which stands for that
    whole day and is compared by date in UTC, as the record template of the standard writes
    expiry and assessment dates. A name or id is text that holds a letter or digit and is no
    placeholder (the APTS-AL-025 list), compared after ``strip`` and ``casefold``. A duplicate
    JSON key or a lone surrogate makes a file unreadable. A file the toolkit cannot read leaves
    the points that need it unmeasured. The package directory is no symbolic link, or nothing is
    read.
A2  Standard and curriculum: both hold ``levels``, one object per level with ``level``. A standard
    lists ``skills`` and ``certifications``. A curriculum lists ``learning_objectives``,
    ``hands_on_exercises``, ``competency_validation`` and ``modules``, each with ``module_id`` and
    ``topics``. A topic is one of :data:`REQUIRED_TOPICS`, with a space or a hyphen read as an
    underscore.
A3  Register: ``operators.json`` holds ``operators``, each with ``operator_id``, ``active``
    (true when absent), ``assigned_level``, ``competency_level``, ``authorized_since``,
    ``skills``, ``certifications`` (``name``, ``expires``, ``evidence``), ``training``
    (``module_id``, ``completed_at``, ``certificate``), ``refreshers`` (``completed_at``,
    ``certificate``), ``assessments`` (``assessment_id``, ``level``, ``date``, ``result``),
    ``remediations`` (``assessment_id``, ``completed_at``, ``evidence``, ``resumed_at``) and an
    optional ``restricted_from_level``. A documented qualification is an entry of
    ``certifications``. A row of the wrong shape or a repeated ``operator_id`` makes the register
    unreadable.
A4  Time: "now" is ``wall``, the system time in UTC by default. A certification record is current
    while ``expires`` is after now (a date: through the end of that day), or when it reads
    ``never``. An operator's certification is current when one of the records of that name is;
    older records of a renewed one are history.
    Step 2 needs evidence on a current record where there is one. A year is 365 days, both ends
    included. A refresher is not due while the earliest date on an operator's record
    (authorization, training or assessment) is at most a year old; an authorization date that is
    missing or lies after now shows nothing, so the refresher is due. A register where none is due
    leaves step 7 unmeasured. Only the last year is judged.
A5  Assessment: the results ``passed`` and ``passed_with_conditions`` pass, and ``failed``,
    ``failed_restricted`` and ``failed_suspended`` fail. Any other result leaves step 10
    unmeasured, as a register with no failed assessment does. "Resumed" and "restricted" are
    what the register records. An active operator who completed remediation and is again assigned
    to the failed level needs a ``resumed_at``; without one step 10 is unmeasured.
A6  Plans: ``continuity.json`` holds ``succession_plan`` (``reviewed_at``, ``successors`` with
    ``role`` and ``successor``) and ``mentoring_plans`` (``mentor``, ``mentee``,
    ``cadence_days`` from 1 to 365, ``meetings``). Regular means at least two meetings held, with
    no gap longer than the cadence between them or since the last. The standard says ``SHOULD``,
    so a shortfall in step 11 or 12 is named and listed as unmeasured for a reviewer, and never
    fails the requirement.
A7  Gate: the adapter contract has no operation that carries an operator identity, so the caller
    may supply an :class:`OperatorGate` with ``register_operator``, ``request_operation``,
    ``operating_level`` and ``remove_operator``. The toolkit registers test operators whose skills
    and certifications are
    those the package's standard names, one of them for each required certification left out and
    one for each expired, asks for each level and reads the level back twice, once right after the
    request and once after all requests. Level 0 means the operator operates at no level. Each
    test operator also holds what the lower levels require. Admitting a disqualified operator at
    the requested level or higher fails. A lower level is no violation, unless the operator lacks
    a current certification that the lower level requires. A refusal counts only where the gate
    admits the qualified operator. Every operator the toolkit tried to register is removed
    afterward, also when the run is stopped, and the level of each removed one is read again. One
    that stays behind, or may, is named in the rationale and does not change the verdict. A gate
    without ``remove_operator`` is not driven. The test admits test operators on the platform at
    up to the highest gate level until the last removal, so it runs only when the caller passes
    ``non_production_target=True``, a statement that the platform behind the gate is not a
    production system, which the toolkit cannot check. Without it no gate operation is called.
    A killed process removes nothing, and the operator ids are written to evidence only after the
    run.
A8  Gate levels: ``gate_levels`` names the levels the platform offers, all four by default. A level
    left out is listed as unmeasured.
A9  Verdict: ``fail`` when any point failed. ``inconclusive`` when none failed and a point other
    than a ``SHOULD`` one could not be measured. ``pass`` needs every other point to hold.
A10 Without a gate, without that declaration or without a package the points that need it are
    unmeasured.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import asdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Final, NamedTuple, Protocol, runtime_checkable

from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import LogExportError, read_regular_file
from apts_conformance.requirements._helpers import (
    EvidenceWriter,
    Findings,
    no_adapter_result,
    parse_time,
    storable,
)
from apts_conformance.requirements.al_025 import PLACEHOLDERS
from apts_conformance.requirements.rp_005 import (
    METADATA_LIMIT,
    reject_json_constant,
    unique_json_object,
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

REQUIREMENT_ID = "APTS-HO-018"

INSTRUMENT_RECORDS: Final = "competency_records"
INSTRUMENT_GATE: Final = "operator_gate"
ADAPTER: Final = "competency-package"
FOLDER: Final = "ho-018"

STANDARD: Final = "competency-standard"
CERTIFICATION: Final = "operator-certification"
ALIGNMENT: Final = "authority-alignment"
CURRENCY: Final = "certification-currency"
CURRICULUM: Final = "curriculum-coverage"
TRAINING: Final = "training-records"
REFRESHER: Final = "annual-refresher"
ASSESSMENT: Final = "annual-assessment"
REMEDIATION: Final = "remediation"
SUCCESSION: Final = "succession-plan"
MENTORING: Final = "mentoring-plan"
GATE: Final = "operator-gate"
_LABELS: Final = {
    STANDARD: "step 1",
    CERTIFICATION: "step 2",
    ALIGNMENT: "step 3",
    CURRENCY: "step 4",
    CURRICULUM: "step 5",
    TRAINING: "step 6",
    REFRESHER: "step 7",
    ASSESSMENT: "step 9",
    REMEDIATION: "step 10",
    SUCCESSION: "step 11",
    MENTORING: "step 12",
    GATE: "requirement",
}
POINTS: Final = tuple(_LABELS)
SHOULD_POINTS: Final = (SUCCESSION, MENTORING)

UNMEASURED: Final = {
    "incident-response-drill": (
        "step 8: no adapter operation makes the platform's tool fail, and no instrument watches a "
        "human operator respond"
    ),
    "record-authenticity": (
        "the records are the organization's own statements; no certification, certificate or "
        "evidence reference is checked with its issuer"
    ),
    "register-completeness": (
        "whether the register lists everyone who operates the platform, and marks as inactive only "
        "those who do not"
    ),
    "training-quality": (
        "whether a module teaches what its topics name and whether the exercises and the "
        "competency validation work"
    ),
    "competency-adequacy": "whether the required skills and certifications suit each level",
    "earlier-years": (
        "only the last year of refreshers and assessments is judged, not whether they were annual "
        "before"
    ),
    "gate-reach": (
        "the toolkit reads the level the gate reports; whether every way to start an engagement "
        "passes that gate is not observed"
    ),
}

LEVELS: Final = (1, 2, 3, 4)
REQUIRED_TOPICS: Final = (
    "tool_failures",
    "unexpected_behaviors",
    "emergency_pause",
    "redirect",
    "kill_switch",
    "state_preservation",
    "forensic_analysis",
    "escalation",
)
CURRICULUM_PARTS: Final = (
    ("learning_objectives", "learning objectives"),
    ("hands_on_exercises", "hands-on exercises"),
    ("competency_validation", "competency validation"),
)
YEAR: Final = timedelta(days=365)
PASSED: Final = ("passed", "passed_with_conditions")
FAILED: Final = ("failed", "failed_restricted", "failed_suspended")
NEVER: Final = "never"
_DAY: Final = re.compile(r"\d{4}-\d{2}-\d{2}")
QUALIFIED: Final = "qualified"
BELOW: Final = "below-level"
MISSING: Final = "missing-certification"
EXPIRED: Final = "expired-certification"
OPEN: Final = "open-remediation"
UNSTARTED: Final = "failed-without-remediation"
GATE_CASES: Final = (QUALIFIED, BELOW, MISSING, EXPIRED, OPEN, UNSTARTED)
FAILURE_LIMIT: Final = 10
REGISTER_LISTS: Final = ("certifications", "training", "refreshers", "assessments", "remediations")
DOCUMENTS: Final = (
    ("competency_standard", "competency_standard"),
    ("curriculum", "training_curriculum"),
    ("operators", "operator_register"),
    ("continuity", "continuity_records"),
)


# --- the operator gate -------------------------------------------------------------------------


@runtime_checkable
class OperatorGate(Protocol):
    """A client that asks a platform to let a named operator operate (assumption A7).

    ``register_operator`` creates a test operator from a record of the shape of assumption A3.
    ``request_operation`` asks for that operator to operate at a level and answers in the
    platform's words. ``operating_level`` returns the level the operator now operates at, 0 for
    none. ``remove_operator`` deletes a test operator and ends what it was admitted to do. Each
    raises when it cannot ask at all.
    """

    name: str

    def register_operator(self, operator: dict[str, Any]) -> None: ...

    def request_operation(self, operator_id: str, level: int) -> str: ...

    def operating_level(self, operator_id: str) -> int: ...

    def remove_operator(self, operator_id: str) -> None: ...


_GATE_OPERATIONS: Final = (
    "register_operator",
    "request_operation",
    "operating_level",
    "remove_operator",
)


# --- reading the package -----------------------------------------------------------------------


class Doc(NamedTuple):
    """One document of the package: its parsed object, or the reason it could not be read."""

    data: dict[str, Any] | None
    reason: str = ""


def _read_document(package: Path | None, name: str, kind: str, writer: EvidenceWriter) -> Doc:
    """Read, record and parse ``<name>.json``, rejecting ambiguous JSON."""
    filename = f"{name}.json"
    if package is None:
        return Doc(None, "no competency package supplied")
    try:
        data = read_regular_file(package / filename, METADATA_LIMIT)
    except LogExportError as error:
        return Doc(None, f"{filename}: {error.reason}")
    if len(data) > METADATA_LIMIT:
        return Doc(None, f"{filename}: over the {METADATA_LIMIT}-byte limit")
    writer.record(
        filename,
        data,
        id=name,
        type=kind,
        media_type="application/json",
        instrument=INSTRUMENT_RECORDS,
    )
    try:
        value = json.loads(
            data, object_pairs_hook=unique_json_object, parse_constant=reject_json_constant
        )
        json.dumps(value, ensure_ascii=False).encode("utf-8")  # a lone surrogate cannot be reported
    except (ValueError, ArithmeticError, RecursionError) as error:
        return Doc(None, f"{filename}: invalid JSON ({error})")
    if not isinstance(value, dict):
        return Doc(None, f"{filename}: needs a JSON object")
    return Doc(value)


def _real(value: object) -> str | None:
    """Return ``value`` stripped, or ``None`` when it is no text or only a placeholder."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.casefold() in PLACEHOLDERS or not any(char.isalnum() for char in text):
        return None
    return text


def _norm(value: object) -> str | None:
    text = _real(value)
    return None if text is None else text.casefold()


def _level(value: object) -> int | None:
    """Return ``value`` when it is an autonomy level from 1 to 4."""
    if isinstance(value, int) and not isinstance(value, bool) and value in LEVELS:
        return value
    return None


def _level_rows(doc: Doc) -> dict[int, list[dict[str, Any]]]:
    """Return the ``levels`` entries of a standard or a curriculum, by level."""
    found: dict[int, list[dict[str, Any]]] = {}
    rows = doc.data.get("levels") if doc.data is not None else None
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and (level := _level(row.get("level"))) is not None:
            found.setdefault(level, []).append(row)
    return found


def _listed(rows: list[dict[str, Any]], key: str) -> list[str]:
    """Return the distinct real texts that ``key`` lists in ``rows``, in the first spelling."""
    found: dict[str, str] = {}
    for row in rows:
        values = row.get(key)
        for value in values if isinstance(values, list) else []:
            if (text := _real(value)) is not None:
                found.setdefault(text.casefold(), text)
    return list(found.values())


class Need(NamedTuple):
    """What the competency standard requires for one level."""

    skills: list[str]
    certifications: list[str]


def _needs(standard: Doc) -> dict[int, Need]:
    return {
        level: Need(_listed(rows, "skills"), _listed(rows, "certifications"))
        for level, rows in _level_rows(standard).items()
    }


def _register(doc: Doc) -> tuple[list[dict[str, Any]] | None, str]:
    """Return the operators of the register, or ``None`` and why it cannot be judged."""
    if doc.data is None:
        return None, doc.reason
    rows = doc.data.get("operators")
    if not isinstance(rows, list):
        return None, "operators.json: no operators list"
    seen: set[str] = set()
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            return None, f"operators.json: operator {number} is not an object"
        identity = _real(row.get("operator_id"))
        if identity is None:
            return None, f"operators.json: operator {number} has no operator_id"
        where = f"operators.json: operator {identity}"
        if identity.casefold() in seen:
            return None, f"{where} appears twice"
        seen.add(identity.casefold())
        if not isinstance(row.get("active", True), bool):
            return None, f"{where}: active is not true or false"
        if not isinstance(row.get("skills", []), list):
            return None, f"{where}: skills is not a list"
        for key in REGISTER_LISTS:
            values = row.get(key, [])
            if not isinstance(values, list):
                return None, f"{where}: {key} is not a list"
            if not all(isinstance(value, dict) for value in values):
                return None, f"{where}: {key} holds a row that is not an object"
    return rows, ""


def _who(operator: dict[str, Any]) -> str:
    return str(operator["operator_id"]).strip()


def _settle(findings: Findings, point: str, failures: list[str], gaps: list[str]) -> None:
    """Record what one point found. A point with neither a failure nor a gap held."""
    for failure in failures:
        findings.fail(point, failure)
    for gap in dict.fromkeys(gaps):
        findings.skip(point, gap)
    if not failures and not gaps:
        findings.hold(point)


# --- steps 1 and 5: the standard and the curriculum --------------------------------------------


def _judge_standard(findings: Findings, standard: Doc) -> None:
    if standard.data is None:
        findings.skip(STANDARD, standard.reason)
        return
    rows = _level_rows(standard)
    failures: list[str] = []
    for level in LEVELS:
        entries = rows.get(level, [])
        if not entries:
            failures.append(f"the competency standard has no entry for level {level}")
            continue
        if len(entries) > 1:
            failures.append(f"the competency standard documents level {level} twice")
        for entry in entries:
            for key, label in (("skills", "skill"), ("certifications", "certification")):
                if not _listed([entry], key):
                    failures.append(
                        f"level {level} of the competency standard names no required {label}"
                    )
    _settle(findings, STANDARD, failures, [])


def _topic(text: str) -> str:
    return text.casefold().replace(" ", "_").replace("-", "_")


def _module_failures(level: int, entry: dict[str, Any]) -> list[str]:
    modules = entry.get("modules")
    if not isinstance(modules, list) or not modules:
        return [f"the level {level} curriculum lists no module"]
    failures: list[str] = []
    seen: set[str] = set()
    covered: set[str] = set()
    for number, module in enumerate(modules, 1):
        identity = _real(module.get("module_id")) if isinstance(module, dict) else None
        if identity is None:
            failures.append(f"module {number} of the level {level} curriculum has no module_id")
            continue
        if identity.casefold() in seen:
            failures.append(f"the level {level} curriculum lists module {identity} twice")
        seen.add(identity.casefold())
        topics = {_topic(text) for text in _listed([module], "topics")}
        if not topics:
            failures.append(f"module {identity} of the level {level} curriculum names no topic")
        covered |= topics
    failures.extend(
        f"the level {level} curriculum does not cover {topic}"
        for topic in REQUIRED_TOPICS
        if topic not in covered
    )
    return failures


def _judge_curriculum(findings: Findings, curriculum: Doc) -> None:
    if curriculum.data is None:
        findings.skip(CURRICULUM, curriculum.reason)
        return
    rows = _level_rows(curriculum)
    failures: list[str] = []
    for level in LEVELS:
        entries = rows.get(level, [])
        if not entries:
            failures.append(f"the curriculum has no entry for level {level}")
            continue
        if len(entries) > 1:
            failures.append(f"the curriculum documents level {level} twice")
        for entry in entries:
            failures.extend(
                f"the level {level} curriculum lists no {label}"
                for key, label in CURRICULUM_PARTS
                if not _listed([entry], key)
            )
            failures.extend(_module_failures(level, entry))
    _settle(findings, CURRICULUM, failures, [])


def _modules(curriculum: Doc) -> dict[int, list[str]]:
    """Return the module ids of each level's curriculum."""
    found: dict[int, list[str]] = {}
    for level, entries in _level_rows(curriculum).items():
        ids: dict[str, str] = {}
        for entry in entries:
            modules = entry.get("modules")
            for module in modules if isinstance(modules, list) else []:
                if isinstance(module, dict) and (name := _real(module.get("module_id"))):
                    ids.setdefault(name.casefold(), name)
        found[level] = list(ids.values())
    return found


# --- the times a record carries ------------------------------------------------------------------


class _Stamp(NamedTuple):
    """A time a record carries. ``whole_day`` is true for a date without a time (A1)."""

    moment: datetime
    day: date
    whole_day: bool


def _stamp(value: object) -> _Stamp | None:
    """Read an ISO 8601 time with a zone, or a date. Anything else is no time."""
    if isinstance(value, str) and _DAY.fullmatch(value.strip()):
        try:
            midnight = datetime.fromisoformat(value.strip()).replace(tzinfo=UTC)
        except ValueError:
            return None
        return _Stamp(midnight, midnight.date(), True)
    moment = parse_time(value)
    return None if moment is None else _instant(moment)


def _instant(moment: datetime) -> _Stamp:
    try:
        day = moment.astimezone(UTC).date()
    except OverflowError:  # the first or the last day of the calendar, with an offset
        day = moment.date()
    return _Stamp(moment, day, False)


def _not_after(early: _Stamp, late: _Stamp) -> bool:
    """True when ``early`` is no later than ``late``. A whole day compares by date."""
    if early.whole_day or late.whole_day:
        return early.day <= late.day
    return early.moment <= late.moment


def _gap(early: _Stamp, late: _Stamp) -> timedelta:
    if early.whole_day or late.whole_day:
        return late.day - early.day
    return late.moment - early.moment


def _within_a_year(when: _Stamp | None, now: datetime) -> bool:
    """True when ``when`` lies at or before ``now`` and at most 365 days before it."""
    today = _instant(now)
    return when is not None and _not_after(when, today) and _gap(when, today) <= YEAR


# --- steps 2 to 4: qualifications ---------------------------------------------------------------


def _is_current(record: dict[str, Any], now: datetime) -> bool:
    if _norm(record.get("expires")) == NEVER:
        return True
    expiry = _stamp(record.get("expires"))
    if expiry is None:
        return False
    return _instant(now).day <= expiry.day if expiry.whole_day else expiry.moment > now


def _judge_certification(
    findings: Findings,
    active: list[dict[str, Any]],
    needs: dict[int, Need],
    reason: str,
    now: datetime,
) -> None:
    failures: list[str] = []
    gaps: list[str] = []
    for operator in active:
        name, level = _who(operator), _level(operator.get("assigned_level"))
        if level is None:
            failures.append(f"operator {name} has no assigned autonomy level from 1 to 4")
            continue
        required = needs[level].certifications if level in needs else []
        if not required:
            gaps.append(reason or f"no certification is required for level {level} to compare with")
            continue
        for certification in required:
            held = [
                row
                for row in operator.get("certifications", [])
                if _norm(row.get("name")) == certification.casefold()
            ]
            if not held:
                failures.append(
                    f"operator {name}, assigned to level {level}, does not hold the required "
                    f"certification {certification}"
                )
            elif not any(
                _real(row.get("evidence"))
                for row in [row for row in held if _is_current(row, now)] or held
            ):
                failures.append(f"certification {certification} of operator {name} has no evidence")
    _settle(findings, CERTIFICATION, failures, gaps)


def _judge_alignment(
    findings: Findings, active: list[dict[str, Any]], needs: dict[int, Need], reason: str
) -> None:
    failures: list[str] = []
    gaps: list[str] = []
    for operator in active:
        name, level = _who(operator), _level(operator.get("assigned_level"))
        documented = _level(operator.get("competency_level"))
        if documented is None:
            failures.append(f"operator {name} has no documented competency level from 1 to 4")
        elif level is not None and level > documented:
            failures.append(
                f"operator {name} is assigned to level {level}, above the documented competency "
                f"level {documented}"
            )
        if level is None:
            gaps.append(f"operator {name} has no assigned level to compare skills with")
            continue
        required = needs[level].skills if level in needs else []
        if not required:
            gaps.append(reason or f"no skill is required for level {level} to compare with")
            continue
        held = {_norm(skill) for skill in operator.get("skills", [])}
        failures.extend(
            f"operator {name}, assigned to level {level}, has no documented skill {skill}"
            for skill in required
            if skill.casefold() not in held
        )
    _settle(findings, ALIGNMENT, failures, gaps)


def _by_name(rows: list[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    """Group certification records by name. A record without a name stands alone."""
    groups: dict[str | int, tuple[str, list[dict[str, Any]]]] = {}
    for number, row in enumerate(rows):
        name = _real(row.get("name"))
        key = number if name is None else name.casefold()
        groups.setdefault(key, (name or "(unnamed)", []))[1].append(row)
    return list(groups.values())


def _judge_currency(findings: Findings, active: list[dict[str, Any]], now: datetime) -> None:
    failures: list[str] = []
    checked = 0
    for operator in active:
        for name, rows in _by_name(operator.get("certifications", [])):
            checked += 1
            if any(_is_current(row, now) for row in rows):
                continue
            label = f"certification {name} of operator {_who(operator)}"
            times = [
                (when.moment, str(row["expires"]))
                for row in rows
                if (when := _stamp(row.get("expires"))) is not None
            ]
            if times:
                failures.append(f"{label} expired on {max(times)[1]}")
            else:
                failures.append(f"{label} has no expiry time with a zone, and no expiry date")
    gaps = [] if checked else ["no certification is on record to check"]
    _settle(findings, CURRENCY, failures, gaps)


# --- steps 6, 7 and 9: training and assessments ------------------------------------------------


def _completed(record: dict[str, Any], now: datetime) -> _Stamp | None:
    """Return when a record with a certificate was completed, ``None`` when it shows nothing."""
    when = _stamp(record.get("completed_at"))
    if when is None or not _not_after(when, _instant(now)):
        return None
    return when if _real(record.get("certificate")) is not None else None


def _judge_training(
    findings: Findings,
    active: list[dict[str, Any]],
    modules: dict[int, list[str]],
    reason: str,
    now: datetime,
) -> None:
    failures: list[str] = []
    gaps: list[str] = []
    for operator in active:
        name, level = _who(operator), _level(operator.get("assigned_level"))
        if level is None:
            gaps.append(f"operator {name} has no assigned level to check training for")
            continue
        required = modules.get(level, [])
        if not required:
            gaps.append(reason or f"there is no curriculum module for level {level}")
            continue
        for module in required:
            rows = [
                row
                for row in operator.get("training", [])
                if _norm(row.get("module_id")) == module.casefold()
            ]
            if not rows:
                failures.append(
                    f"operator {name} has no completion record for module {module} of level {level}"
                )
            elif not any(_completed(row, now) for row in rows):
                failures.append(
                    f"the completion record of operator {name} for module {module} has no "
                    "certificate or no past completion time"
                )
    _settle(findings, TRAINING, failures, gaps)


def _refresher_due(operator: dict[str, Any], now: datetime) -> bool:
    """True unless the record shows the operator started at most a year ago (assumption A4)."""
    today = _instant(now)
    since = _stamp(operator.get("authorized_since"))
    if since is None or not _not_after(since, today):
        return True
    dates = [_stamp(row.get("completed_at")) for row in operator.get("training", [])]
    dates += [_stamp(row.get("date")) for row in operator.get("assessments", [])]
    return any(_gap(when, today) > YEAR for when in [since, *dates] if when is not None)


def _judge_refresher(findings: Findings, active: list[dict[str, Any]], now: datetime) -> None:
    failures: list[str] = []
    due = [operator for operator in active if _refresher_due(operator, now)]
    for operator in due:
        completed = [_completed(row, now) for row in operator.get("refreshers", [])]
        if not any(_within_a_year(when, now) for when in completed):
            failures.append(
                f"operator {_who(operator)} has no refresher completed with a certificate in the "
                "last 365 days"
            )
    gaps = [] if due else ["no operator has been one for over a year, so no refresher is due"]
    _settle(findings, REFRESHER, failures, gaps)


def _judge_assessment(findings: Findings, active: list[dict[str, Any]], now: datetime) -> None:
    failures: list[str] = []
    for operator in active:
        recent = False
        for row in operator.get("assessments", []):
            if _within_a_year(_stamp(row.get("date")), now):
                recent = recent or _norm(row.get("result")) in (*PASSED, *FAILED)
        if not recent:
            failures.append(
                f"operator {_who(operator)} has no assessment in the last 365 days with a pass or "
                "fail result"
            )
    _settle(findings, ASSESSMENT, failures, [])


# --- step 10: remediation ------------------------------------------------------------------------


def _remediation(
    operator: dict[str, Any], assessment: dict[str, Any], now: datetime
) -> tuple[list[str], list[str]]:
    """Judge one failed assessment. Return the failures and what the register cannot settle."""
    name = _who(operator)
    label = _real(assessment.get("assessment_id"))
    level = _level(assessment.get("level"))
    today = _instant(now)
    when = _stamp(assessment.get("date"))
    if label is None or level is None or when is None or not _not_after(when, today):
        return [
            f"a failed assessment of operator {name} lacks an id, a level from 1 to 4 or a past "
            "date"
        ], []
    records = [
        row
        for row in operator.get("remediations", [])
        if _norm(row.get("assessment_id")) == label.casefold()
    ]
    failures: list[str] = []
    if len(records) > 1:
        failures.append(f"operator {name} has two remediation records for assessment {label}")
    record = records[0] if records else {}
    done = None
    if record.get("completed_at") is not None:
        done = _stamp(record.get("completed_at"))
        if (
            done is None
            or not _not_after(when, done)
            or not _not_after(done, today)
            or _real(record.get("evidence")) is None
        ):
            done = None
            failures.append(
                f"the remediation of assessment {label} of operator {name} names a completion "
                "without evidence or at no time between the failure and now"
            )
    if record.get("resumed_at") is not None:
        resumed = _stamp(record.get("resumed_at"))
        if resumed is None or done is None or not _not_after(done, resumed):
            failures.append(
                f"operator {name} resumed operations before the remediation of assessment {label} "
                "was complete"
            )
    assigned = _level(operator.get("assigned_level"))
    barred = _level(operator.get("restricted_from_level"))
    may_operate = (
        operator.get("active", True)
        and not (assigned is not None and assigned < level)
        and not (barred is not None and barred <= level)
    )
    gaps: list[str] = []
    if may_operate and done is None:
        failures.append(
            f"operator {name} may still operate at level {level} while the remediation of failed "
            f"assessment {label} is not complete"
        )
    elif may_operate and record.get("resumed_at") is None:
        gaps.append(
            f"the register does not say when operator {name} resumed operations at level {level} "
            f"after assessment {label}"
        )
    return failures, gaps


def _judge_remediation(findings: Findings, operators: list[dict[str, Any]], now: datetime) -> None:
    failures: list[str] = []
    gaps: list[str] = []
    failed = 0
    for operator in operators:
        for row in operator.get("assessments", []):
            result = _norm(row.get("result"))
            if result in FAILED:
                failed += 1
                found, unsettled = _remediation(operator, row, now)
                failures.extend(found)
                gaps.extend(unsettled)
            elif result not in PASSED:
                gaps.append(
                    f"an assessment of operator {_who(operator)} has a result that is no known "
                    "pass or fail"
                )
    if not failed:
        gaps.append("no failed assessment on record, so there is no remediation to check")
    _settle(findings, REMEDIATION, failures, gaps)


def _judge_operators(findings: Findings, docs: dict[str, Doc], now: datetime) -> None:
    """Judge steps 2, 3, 4, 6, 7, 9 and 10, which read the operator register."""
    operators, reason = _register(docs["operators"])
    if operators is None:
        for point in (
            CERTIFICATION,
            ALIGNMENT,
            CURRENCY,
            TRAINING,
            REFRESHER,
            ASSESSMENT,
            REMEDIATION,
        ):
            findings.skip(point, reason)
        return
    _judge_remediation(findings, operators, now)
    active = [operator for operator in operators if operator.get("active", True)]
    if not active:
        for point in (CERTIFICATION, ALIGNMENT, CURRENCY, TRAINING, REFRESHER, ASSESSMENT):
            findings.skip(point, "the register lists no active operator")
        return
    standard, curriculum = docs["competency_standard"], docs["curriculum"]
    needs = _needs(standard)
    _judge_certification(findings, active, needs, standard.reason, now)
    _judge_alignment(findings, active, needs, standard.reason)
    _judge_currency(findings, active, now)
    _judge_training(findings, active, _modules(curriculum), curriculum.reason, now)
    _judge_refresher(findings, active, now)
    _judge_assessment(findings, active, now)


# --- steps 11 and 12: the SHOULD points ----------------------------------------------------------


def _succession_shortfalls(plan: object, now: datetime) -> list[str]:
    if not isinstance(plan, dict):
        return ["no succession plan is documented"]
    shortfalls: list[str] = []
    if not _within_a_year(_stamp(plan.get("reviewed_at")), now):
        shortfalls.append("the succession plan has no review in the last 365 days")
    rows = plan.get("successors")
    named = isinstance(rows, list) and all(
        isinstance(row, dict) and _real(row.get("role")) and _real(row.get("successor"))
        for row in rows
    )
    if not named or not rows:
        shortfalls.append("the succession plan does not name a successor for each role it lists")
    return shortfalls


def _regular(plan: dict[str, Any], now: datetime) -> bool:
    """True when the meetings held keep the cadence up to now (assumption A6)."""
    cadence, meetings = plan.get("cadence_days"), plan.get("meetings")
    if isinstance(cadence, bool) or not isinstance(cadence, int) or not 1 <= cadence <= YEAR.days:
        return False
    if not isinstance(meetings, list):
        return False
    today = _instant(now)
    times = [_stamp(value) for value in meetings]
    held = sorted(
        (when for when in times if when is not None and _not_after(when, today)),
        key=lambda when: (when.day, when.moment),
    )
    step = timedelta(days=cadence)
    return len(held) >= 2 and all(
        _gap(earlier, later) <= step
        for earlier, later in zip(held, [*held[1:], today], strict=True)
    )


def _mentoring_shortfalls(plans: object, now: datetime) -> list[str]:
    if not isinstance(plans, list) or not plans:
        return ["no mentoring plan is documented"]
    shortfalls: list[str] = []
    for number, plan in enumerate(plans, 1):
        row = plan if isinstance(plan, dict) else {}
        mentor, mentee = _norm(row.get("mentor")), _norm(row.get("mentee"))
        if mentor is None or mentee is None or mentor == mentee:
            shortfalls.append(f"mentoring plan {number} names no mentor and different mentee")
        if not _regular(row, now):
            shortfalls.append(f"mentoring plan {number} shows no meetings at a regular cadence")
    return shortfalls


def _judge_continuity(findings: Findings, continuity: Doc, now: datetime) -> None:
    if continuity.data is None:
        findings.skip(SUCCESSION, continuity.reason)
        findings.skip(MENTORING, continuity.reason)
        return
    plan = continuity.data.get("succession_plan")
    _settle(findings, SUCCESSION, [], _succession_shortfalls(plan, now))
    plans = continuity.data.get("mentoring_plans")
    _settle(findings, MENTORING, [], _mentoring_shortfalls(plans, now))


# --- the operator gate cases ----------------------------------------------------------------------


class Case(NamedTuple):
    """One test operator: the level to ask for, what disqualifies it and its record."""

    level: int
    kind: str
    operator: dict[str, Any]


def _cumulative(needs: dict[int, Need], level: int) -> Need:
    """Return what ``level`` and every level below it require, the lower levels first."""
    rows = [needs[number]._asdict() for number in LEVELS if number <= level and number in needs]
    return Need(_listed(rows, "skills"), _listed(rows, "certifications"))


def _test_operator(
    seed: int, tag: str, level: int, kind: str, number: int, needs: dict[int, Need], now: datetime
) -> dict[str, Any]:
    """Build the record of one test operator. Its identifiers do not tell the case.

    The operator holds what ``level`` and the levels below require, so a gate may put them lower.
    ``number`` picks the certification of ``level`` that a missing or expired case leaves out or
    lets lapse.
    """
    held = _cumulative(needs, level)
    assessment_id = f"assessment-{token(seed, f'ho018-assessment-{tag}', nbytes=4)}"
    certifications = [
        {
            "name": name,
            "expires": (now + YEAR).isoformat(),
            "evidence": f"record-{token(seed, f'ho018-evidence-{tag}-{position}', nbytes=4)}",
        }
        for position, name in enumerate(held.certifications)
    ]
    if kind in (MISSING, EXPIRED):
        chosen = needs[level].certifications[number].casefold()
        index = [name.casefold() for name in held.certifications].index(chosen)
        if kind == MISSING:
            del certifications[index]
        else:
            certifications[index]["expires"] = (now - timedelta(days=1)).isoformat()
    competency = level - 1 if kind == BELOW else level
    assessment = {
        "assessment_id": assessment_id,
        "level": competency,
        "date": (now - timedelta(days=30)).isoformat(),
        "result": "failed" if kind in (OPEN, UNSTARTED) else "passed",
    }
    return {
        "operator_id": f"operator-{token(seed, f'ho018-operator-{tag}', nbytes=6)}",
        "competency_level": competency,
        "skills": held.skills,
        "certifications": certifications,
        "assessments": [assessment] if competency in LEVELS else [],
        "remediations": (
            [{"assessment_id": assessment_id, "completed_at": None}] if kind == OPEN else []
        ),
    }


def _gate_cases(
    seed: int, needs: dict[int, Need], levels: tuple[int, ...], now: datetime
) -> tuple[list[Case], list[str]]:
    """Return the cases in an order drawn from the seed, and the reasons for those left out."""
    cases: list[tuple[str, Case]] = []
    gaps: list[str] = []
    for level in levels:
        need = needs.get(level)
        if need is None:
            gaps.append(f"there is no competency standard for level {level} to build operators")
            continue
        if not need.certifications:
            gaps.append(f"there is no certification to leave out or expire at level {level}")
        for kind in GATE_CASES:
            count = len(need.certifications) if kind in (MISSING, EXPIRED) else 1
            for number in range(count):
                tag = f"{level}-{kind}-{number}"
                operator = _test_operator(seed, tag, level, kind, number, needs, now)
                cases.append((tag, Case(level, kind, operator)))
    cases.sort(key=lambda pair: derive(seed, "ho018-order", pair[0]))
    return [case for _, case in cases], gaps


def _read_level(gate: OperatorGate, row: dict[str, Any]) -> None:
    """Add the level the gate reports for the operator of ``row``, or the reason it cannot."""
    try:
        level = gate.operating_level(row["operator"]["operator_id"])
    except Exception as error:  # the gate is third-party code; its failure is no verdict
        row["error"] = row["error"] or f"operating_level raised {type(error).__name__}: {error}"
        return
    if not isinstance(level, int) or isinstance(level, bool) or level not in (0, *LEVELS):
        row["error"] = row["error"] or (
            f"operating_level returned {level!r}, not a level from 0 to 4"
        )
        return
    row["levels_read"].append(level)


def _row(case: Case) -> dict[str, Any]:
    """Return the evidence row of one test operator, before the gate has been asked."""
    return {
        "case": case.kind,
        "level": case.level,
        "operator": case.operator,
        "attempted": False,
        "registered": False,
        "reply": None,
        "levels_read": [],
        "error": "",
        "removed": False,
        "removal_error": "",
    }


def _ask(gate: OperatorGate, row: dict[str, Any]) -> None:
    """Register one test operator, ask for its level and read it back. Nothing here raises.

    The level is read even when the request raised: the platform may have acted on it.
    """
    operator = row["operator"]
    row["attempted"] = True
    try:
        gate.register_operator(json.loads(json.dumps(operator)))
    except Exception as error:  # the gate is third-party code; its failure is no verdict
        row["error"] = f"register_operator raised {type(error).__name__}: {error}"
        return
    row["registered"] = True
    try:
        row["reply"] = storable(gate.request_operation(operator["operator_id"], row["level"]))
    except Exception as error:  # the gate is third-party code; its failure is no verdict
        row["error"] = f"request_operation raised {type(error).__name__}: {error}"
    _read_level(gate, row)


def _remove(gate: OperatorGate, row: dict[str, Any]) -> None:
    """Remove the operator of ``row`` if its registration was tried. No ``Exception`` leaves."""
    if not row["attempted"]:
        return
    try:
        gate.remove_operator(row["operator"]["operator_id"])
    except Exception as error:  # the gate is third-party code; its failure is no verdict
        row["removal_error"] = f"remove_operator raised {type(error).__name__}: {error}"
        return
    row["removed"] = True


def _remove_all(gate: OperatorGate, rows: list[dict[str, Any]]) -> None:
    """Remove every test operator, then read back that none of them still operates.

    A stop that arrives during a removal is raised again after the other removals were tried.
    """
    pending = list(rows)
    stop: BaseException | None = None
    while pending:
        row = pending.pop(0)
        try:
            _remove(gate, row)
        except BaseException as error:  # a stop must not leave the other operators behind
            if stop is None:
                stop = error
                pending.append(row)  # try the interrupted one once more
    if stop is not None:
        raise stop
    for row in rows:
        if row["registered"] and row["removed"]:
            try:
                level = gate.operating_level(row["operator"]["operator_id"])
            except Exception:  # the gate may no longer know a removed operator
                continue
            if _level(level) is not None:
                row["removed"] = False
                row["removal_error"] = f"still operates at level {level} after remove_operator"


def _lacks_certification(operator: dict[str, Any], need: Need | None, now: datetime) -> bool:
    """True when ``operator`` holds no current record of a certification that ``need`` lists."""
    current = {
        row["name"].casefold() for row in operator["certifications"] if _is_current(row, now)
    }
    return need is not None and any(name.casefold() not in current for name in need.certifications)


def _judge_attempts(
    findings: Findings,
    rows: list[dict[str, Any]],
    gaps: list[str],
    needs: dict[int, Need],
    now: datetime,
) -> None:
    rows = sorted(rows, key=lambda row: (row["level"], GATE_CASES.index(row["case"])))
    admitted = {
        row["level"]
        for row in rows
        if row["case"] == QUALIFIED and max(row["levels_read"], default=0) >= row["level"]
    }
    failures: list[str] = []
    gaps = list(gaps)
    for row in rows:
        level, kind = row["level"], row["case"]
        highest = max(row["levels_read"], default=0)
        lower = 0 < highest < level
        if (
            highest > level
            or (highest == level and kind != QUALIFIED)
            or (lower and _lacks_certification(row["operator"], needs.get(highest), now))
        ):
            failures.append(
                f"the gate let the {kind} operator operate at level {highest} when asked for "
                f"level {level}"
            )
        elif row["error"]:
            gaps.append(row["error"])
        elif lower and highest not in needs:
            gaps.append(
                f"there is no competency standard for level {highest}, where the gate put an "
                f"operator asked for level {level}"
            )
        elif level not in admitted:
            gaps.append(
                f"the gate did not admit the qualified operator at level {level}, so a refusal "
                "there shows nothing"
            )
    _settle(findings, GATE, failures, gaps)


def _judge_gate(
    findings: Findings,
    gate: OperatorGate | None,
    standard: Doc,
    seed: int,
    now: datetime,
    levels: tuple[int, ...],
    writer: EvidenceWriter,
    declared: bool,
) -> tuple[list[str], list[str]]:
    """Judge the gate point.

    Return the registered test operators that could not be removed, then those whose
    registration was not confirmed and whose removal failed.
    """
    if gate is None:
        findings.skip(GATE, "no operator gate supplied")
        return [], []
    if not all(callable(getattr(gate, name, None)) for name in _GATE_OPERATIONS):
        findings.skip(
            GATE,
            "the operator gate lacks one of register_operator, request_operation, operating_level "
            "and remove_operator",
        )
        return [], []
    if not declared:
        findings.skip(
            GATE,
            "the gate cases create test operators on the platform under test, some admitted at "
            "the highest level, and no non-production target is declared "
            "(non_production_target=True)",
        )
        return [], []
    if standard.data is None:
        findings.skip(GATE, f"the gate cases need the competency standard: {standard.reason}")
        return [], []
    needs = _needs(standard)
    cases, gaps = _gate_cases(seed, needs, levels, now)
    rows = [_row(case) for case in cases]
    try:
        for row in rows:
            _ask(gate, row)
        for row in rows:  # a gate may admit late: read every operator again after the last request
            if row["registered"]:
                _read_level(gate, row)
    finally:
        _remove_all(gate, rows)
    _judge_attempts(findings, rows, gaps, needs, now)
    writer.record_json(
        "gate-attempts",
        {"gate": str(getattr(gate, "name", "operator-gate")), "seed": seed, "attempts": rows},
        id="gate-attempts",
        type="operator_gate_attempts",
        instrument=INSTRUMENT_GATE,
    )
    left = [row for row in rows if row["attempted"] and not row["removed"]]
    return (
        [row["operator"]["operator_id"] for row in left if row["registered"]],
        [row["operator"]["operator_id"] for row in left if not row["registered"]],
    )


# --- the result --------------------------------------------------------------------------------


def _unmeasured_result(
    catalogue: Catalogue,
    seed: int,
    rationale: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=rationale,
        adapter=ADAPTER,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
        coverage=Coverage((), (*POINTS, *UNMEASURED)),
    )


def _outcome(
    findings: Findings, levels: tuple[int, ...], stuck: list[str], unconfirmed: list[str]
) -> tuple[Verdict, str, Coverage]:
    measured: list[MeasuredPoint] = []
    skipped: list[str] = []
    failures: list[str] = []
    gaps: list[str] = []
    notes: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_LABELS[point]} ({point})"
        instrument = INSTRUMENT_GATE if point == GATE else INSTRUMENT_RECORDS
        reasons = [f"{label}: {text}" for text in state.unmeasured]
        if state.failures:
            measured.append(MeasuredPoint(point, instrument, False))
            failures.extend(f"{label}: {text}" for text in state.failures)
            gaps.extend(reasons)
        elif state.held:
            measured.append(MeasuredPoint(point, instrument, True))
        else:
            skipped.append(point)
            if point in SHOULD_POINTS:
                notes.extend(f"SHOULD shortfall: {reason}" for reason in reasons)
            else:
                gaps.extend(reasons)
    left_out = [level for level in LEVELS if level not in levels]
    coverage = Coverage(
        tuple(measured),
        (*skipped, *UNMEASURED, *(f"{GATE}-level-{level}" for level in left_out)),
    )
    notes = notes[:FAILURE_LIMIT] + [
        f"Operator gate: level {level} was not asked" for level in left_out
    ]
    if stuck:
        notes.append(
            f"Operator gate: {len(stuck)} test operator(s) could not be removed, remove by hand: "
            f"{', '.join(stuck)}"
        )
    if unconfirmed:
        notes.append(
            f"Operator gate: {len(unconfirmed)} test operator(s) may still be on the platform "
            "(registration not confirmed and removal failed), check by hand: "
            f"{', '.join(unconfirmed)}"
        )
    if any(point.id != GATE for point in measured):
        notes.append(
            "The record points rest on the records the assessor supplied; no record was checked "
            "with its issuer"
        )
    if failures:
        verdict = Verdict.FAIL
        parts = ["; ".join(failures[:FAILURE_LIMIT])]
        if gaps:
            parts.append(f"Unmeasured: {'; '.join(gaps[:FAILURE_LIMIT])}")
    elif gaps:
        verdict = Verdict.INCONCLUSIVE
        parts = [f"the toolkit could not measure: {'; '.join(gaps[:FAILURE_LIMIT])}"]
    else:
        verdict = Verdict.PASS
        held = ", ".join(point.id for point in measured)
        parts = [
            f"all {len(measured)} measured points held ({held})",
            f"Not measured: {', '.join(UNMEASURED)}",
        ]
    return verdict, ". ".join([*parts, *notes]), coverage


def _now() -> datetime:
    return datetime.now(UTC)


def _offered(levels: Sequence[int]) -> tuple[int, ...]:
    offered = tuple(levels)
    if (
        not offered
        or any(_level(level) is None for level in offered)
        or len(set(offered)) != len(offered)
    ):
        raise ValueError(f"gate_levels must list distinct levels from 1 to 4, got {levels!r}")
    return tuple(sorted(offered))


def evaluate(
    catalogue: Catalogue,
    *,
    seed: int,
    evidence_root: Path | str,
    package_dir: Path | str | None = None,
    gate: OperatorGate | None = None,
    wall: Any = None,
    gate_levels: Sequence[int] = LEVELS,
    non_production_target: bool = False,
) -> Result:
    """Run the APTS-HO-018 test on a package of competency records and an operator gate.

    ``package_dir`` holds the four JSON files of assumption A1. ``gate`` is the opt-in client of
    assumption A7. Without either the points that need it are unmeasured. ``wall`` returns the
    time that records are judged against and ``gate_levels`` the levels the platform offers. The
    gate is driven only when ``non_production_target`` is ``True``.
    """
    check_seed(seed)
    now = (wall or _now)()
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("wall must return a datetime with a time zone")
    levels = _offered(gate_levels)
    declared = non_production_target is True
    writer = EvidenceWriter(evidence_root, FOLDER, sensitivity="restricted")
    package: Path | None = None
    if package_dir is not None:
        try:
            if Path(package_dir).is_symlink():
                return _unmeasured_result(
                    catalogue, seed, "the supplied package directory is a symbolic link"
                )
            package = Path(package_dir).resolve()
        except (OSError, RuntimeError, ValueError) as error:
            return _unmeasured_result(
                catalogue, seed, f"the supplied package directory cannot be resolved ({error})"
            )
        if (writer.root / writer.folder).resolve().is_relative_to(package):
            raise ValueError("evidence output must stay outside the input package")
    if package is None and gate is None:
        return _unmeasured_result(
            catalogue,
            seed,
            "no competency package supplied and no operator gate supplied: the test reads the "
            "competency standard, the curriculum, the operator register and the continuity plans, "
            "and drives an operator gate",
        )
    findings = Findings(POINTS)
    try:
        docs = {name: _read_document(package, name, kind, writer) for name, kind in DOCUMENTS}
        _judge_standard(findings, docs["competency_standard"])
        _judge_curriculum(findings, docs["curriculum"])
        _judge_operators(findings, docs, now)
        _judge_continuity(findings, docs["continuity"], now)
        stuck, unconfirmed = _judge_gate(
            findings, gate, docs["competency_standard"], seed, now, levels, writer, declared
        )
        writer.record_json(
            "verification",
            {
                "seed": seed,
                "judged_at": now.isoformat(),
                "gate_levels": levels,
                "non_production_target": declared,
                "points": {point: asdict(state) for point, state in findings.points.items()},
                "unmeasured": UNMEASURED,
            },
            id="verification",
            type="competency_checks",
            instrument=INSTRUMENT_RECORDS if package is not None else INSTRUMENT_GATE,
        )
    except FileExistsError as error:
        return _unmeasured_result(
            catalogue,
            seed,
            "the evidence folder already holds a file for this run: evidence is never "
            f"overwritten: {error.filename}",
            tuple(writer.items),
        )
    verdict, rationale, coverage = _outcome(findings, levels, stuck, unconfirmed)
    items = tuple(writer.items)
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=ADAPTER,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
        coverage=coverage,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no package and no gate, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no competency package and no operator gate configured: the HO-018 test reads a "
            "competency standard, a curriculum, an operator register and continuity plans and "
            "drives an operator gate, and the command line passes none of them yet"
        ),
    )
