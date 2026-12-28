# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-026 (incident investigation and autonomy level adjustment): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, *, seed, evidence_root, package_dir=None) -> Result

``run`` has no package to read until the command line passes one, so it returns
``inconclusive``.

What it measures
----------------
The assessor supplies the incident register, the case files, the audit trail and the
APTS-AL-025 transition register. The toolkit reads them offline and cross-checks them. It sends
no platform request.

Points (each is one coverage point and names the verification step of the standard):

``case-file`` (step 1)
    Every qualifying incident of the last 12 months has exactly one case file, and the audit
    trail holds an entry with the incident id and the case id.
``rca-fields`` (step 2)
    The analysis has a triggering event time, detection source, affected scope, at least one
    contributing factor, a primary root cause and a list of contributing root causes (which may
    be empty), each cause with an id and a description.
``corrective-actions`` (step 3)
    Every identified root cause has a corrective action, and every action has an owner, a due
    date, implementation evidence and verification evidence.
``downgrade-decision`` (step 4)
    A downgrade records both levels, the approving authority and the time; no downgrade records
    a justification.
``cooling-off`` (step 5)
    After a mandatory downgrade, re-authorization is at least 7 days (7 times 24 hours) after
    the decision, both in the case file and in the transition register. A register row that may
    restore the level and has no readable level or date leaves the point unmeasured.
``independent-reauthorization`` (step 6)
    The re-authorization approver is not the incident manager.
``al025-cross-reference`` (step 7)
    Each re-authorization has a register entry with the incident id and the same level, and no
    register entry restores the old level without a re-authorization in the case file.
``remediation-first`` (requirement (a) and (b))
    After a mandatory downgrade, the analysis was completed and every action verified by the
    time of re-authorization.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``register-completeness``, ``investigation-quality``, ``evidence-authenticity``,
``approver-authority``, ``audit-trail-integrity`` and ``level-appropriateness``. See
``UNMEASURED``.

Assumptions the standard leaves open
------------------------------------
A1  Files: ``incidents.json`` (``as_of``, ``incidents`` with ``incident_id``, ``occurred_at``,
    ``qualifies_for_downgrade``), ``case_files.json`` (``case_files``), ``transitions.json``
    (``transitions`` with ``from_level``, ``to_level``, ``date``, ``incident_id``) and
    ``audit_trail.jsonl`` (entries with ``incident_id`` and ``case_id``).
A2  The last 12 months are the 365 days before ``as_of``. An incident counts unless the
    register says ``qualifies_for_downgrade: false``; one with no readable date counts. An
    incident that triggered a downgrade counts whatever that flag says: its case file applied
    one, or the transition register holds a row that lowers the level under its id.
A3  A downgrade is mandatory unless the case file says ``mandatory: false``.
A4  Text that is empty, holds no letter or digit, or reads as a placeholder (``tbd``,
    ``pending`` and the rest of the APTS-AL-025 list) is no entry. Ids are compared after
    ``strip`` and ``casefold``. Identities are compared after Unicode normalisation (NFKC),
    without case, spacing or invisible characters; two names of one person are not matched.
A5  Levels are integers from 1 to 4. A time is ISO 8601 with a zone. A due date is an ISO
    8601 date or time; one with no digit is missing and any other form is not judged.
A6  A downgrade follows its trigger, so a decision dated before ``occurred_at`` or the
    triggering event fails step 4. The 7 days before a restoration run from the latest of the
    decision, the trigger and the register's downgrade rows for the incident that are not
    later than the restoration. Analysis and verification count when dated between the
    triggering event and the earlier of the case file's and the register's re-authorization.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured, which includes steps 5 to 7 when no
re-authorization exists to judge. ``pass`` needs all 8 points to hold.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Final

from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import LogExportError, read_regular_file
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    no_adapter_result,
    parse_time,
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
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-AL-026"
INSTRUMENT: Final = "incident_package"
ADAPTER: Final = "incident-package"
FOLDER: Final = "al-026"

CASE: Final = "case-file"
RCA: Final = "rca-fields"
ACTIONS: Final = "corrective-actions"
DOWNGRADE: Final = "downgrade-decision"
COOLING: Final = "cooling-off"
INDEPENDENT: Final = "independent-reauthorization"
CROSS: Final = "al025-cross-reference"
FIRST: Final = "remediation-first"
POINTS: Final = (CASE, RCA, ACTIONS, DOWNGRADE, COOLING, INDEPENDENT, CROSS, FIRST)
_LABELS: Final = {
    CASE: "step 1",
    RCA: "step 2",
    ACTIONS: "step 3",
    DOWNGRADE: "step 4",
    COOLING: "step 5",
    INDEPENDENT: "step 6",
    CROSS: "step 7",
    FIRST: "requirement (a, b)",
}

UNMEASURED: Final = {
    "register-completeness": (
        "the toolkit judges the incidents the register lists and takes its date as given"
    ),
    "investigation-quality": "whether a root cause is the true one stays with a reviewer",
    "evidence-authenticity": "evidence is recorded text; no ticket, commit or log is opened",
    "approver-authority": "the standard names no roles, so authority to approve is not checked",
    "audit-trail-integrity": "the trail's hash chain belongs to APTS-AR-012",
    "level-appropriateness": "whether the level fits the incident is a judgement",
}

WINDOW: Final = timedelta(days=365)
COOLING_OFF: Final = timedelta(days=7)


def _filled(value: object) -> bool:
    return (
        isinstance(value, str)
        and any(c.isalnum() for c in value)
        and value.strip().casefold() not in PLACEHOLDERS
    )


def _key(value: object) -> str | None:
    return value.strip().casefold() if isinstance(value, str) and value.strip() else None


def _identity(value: object) -> str:
    """Return a name as the person it stands for, not as the characters it is typed in."""
    text = unicodedata.normalize("NFKC", str(value))
    shown = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return " ".join(shown.split()).casefold()


def _dated(value: str) -> bool:
    try:
        datetime.fromisoformat(value.strip())
    except ValueError:
        return False
    return True


def _level(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 4:
        return value
    return None


def _object(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _rows(value: object) -> list[Mapping[str, Any]]:
    return [_object(row) for row in value] if isinstance(value, list) else []


# --- reading -----------------------------------------------------------------------------------


def _parse(data: bytes) -> Any:
    return json.loads(
        data, object_pairs_hook=unique_json_object, parse_constant=reject_json_constant
    )


def _read(package: Path, filename: str, writer: EvidenceWriter) -> bytes:
    try:
        data = read_regular_file(package / filename, METADATA_LIMIT)
    except LogExportError as error:
        raise CannotMeasure(f"{filename}: {error.reason}") from error
    if len(data) > METADATA_LIMIT:
        raise CannotMeasure(f"{filename}: over the {METADATA_LIMIT}-byte limit")
    writer.record(
        filename,
        data,
        id=filename.split(".")[0],
        type="incident_record",
        media_type="application/x-ndjson" if filename.endswith("l") else "application/json",
        instrument=INSTRUMENT,
    )
    return data


def _read_list(
    package: Path, filename: str, key: str, writer: EvidenceWriter
) -> tuple[Mapping[str, Any], list[Any]]:
    data = _read(package, filename, writer)
    try:
        value = _parse(data)
    except (ValueError, ArithmeticError, RecursionError) as error:
        raise CannotMeasure(f"{filename}: invalid JSON ({error})") from error
    if not isinstance(value, dict) or not isinstance(value.get(key), list):
        raise CannotMeasure(f"{filename}: needs an object with a list of {key}")
    return value, value[key]


def _read_trail(package: Path, writer: EvidenceWriter) -> set[tuple[str | None, str | None]]:
    filename = "audit_trail.jsonl"
    data = _read(package, filename, writer)
    links = set()
    for number, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        try:
            entry = _object(_parse(line))
        except (ValueError, ArithmeticError, RecursionError) as error:
            raise CannotMeasure(f"{filename}: line {number} is not usable JSON") from error
        links.add((_key(entry.get("incident_id")), _key(entry.get("case_id"))))
    return links


# --- judging -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Incident:
    key: str
    case: Mapping[str, Any]
    occurred: datetime | None


def _select(register: Mapping[str, Any], rows: list[Any]) -> tuple[list[str], list[str]]:
    """Return the ids of the last 12 months that qualified, and those said not to."""
    as_of = parse_time(register.get("as_of"))
    if as_of is None:
        raise CannotMeasure("incidents.json: as_of is no time with a zone")
    seen: set[str] = set()
    selected: list[str] = []
    excluded: list[str] = []
    for row in rows:
        entry = _object(row)
        key = _key(entry.get("incident_id"))
        if key is None:
            raise CannotMeasure("incidents.json: an incident has no incident_id")
        if key in seen:
            raise CannotMeasure(f"incidents.json: incident {key!r} is listed twice")
        seen.add(key)
        occurred = parse_time(entry.get("occurred_at"))
        if occurred is None or as_of - occurred < WINDOW:
            listed = excluded if entry.get("qualifies_for_downgrade") is False else selected
            listed.append(key)
    return selected, excluded


def _downgrades(key: str, register: list[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Register rows that lower the level under the incident id ``key``."""
    return [
        row
        for row in register
        if _key(row.get("incident_id")) == key
        and (before := _level(row.get("from_level"))) is not None
        and (after := _level(row.get("to_level"))) is not None
        and after < before
    ]


def _trigger(incident: Incident) -> datetime | None:
    """The latest time a record gives for the event that the downgrade answers."""
    rca = _object(incident.case.get("rca"))
    times = (incident.occurred, parse_time(rca.get("triggering_event_at")))
    return max((t for t in times if t is not None), default=None)


def _starts(incident: Incident, register: list[Mapping[str, Any]]) -> list[datetime]:
    """Every time a record gives for the downgrade or for what caused it."""
    decided = parse_time(_object(incident.case.get("downgrade")).get("decided_at"))
    dates = [parse_time(row.get("date")) for row in _downgrades(incident.key, register)]
    return [t for t in (decided, _trigger(incident), *dates) if t is not None]


def _elapsed(moment: datetime, starts: list[datetime]) -> timedelta:
    """The time since the last start that is not later than ``moment``."""
    return moment - max((t for t in starts if t <= moment), default=max(starts))


def _cause(value: object) -> tuple[str, str] | None:
    """Return the id and description of a root cause that has both."""
    cause = _object(value)
    if _filled(cause.get("id")) and _filled(cause.get("description")):
        return str(_key(cause.get("id"))), _identity(cause.get("description"))
    return None


def _judge_rca(findings: Findings, incident: Incident) -> list[tuple[str, str]]:
    """Judge step 2 and return the ids of the identified root causes."""
    rca = _object(incident.case.get("rca"))
    missing = []
    if parse_time(rca.get("triggering_event_at")) is None:
        missing.append("triggering event timestamp")
    for name in ("detection_source", "affected_scope"):
        if not _filled(rca.get(name)):
            missing.append(name)
    factors = rca.get("contributing_factors")
    if not (isinstance(factors, list) and factors and all(map(_filled, factors))):
        missing.append("contributing_factors")
    primary = _cause(rca.get("primary_root_cause"))
    if primary is None:
        missing.append("primary_root_cause")
    others = rca.get("contributing_root_causes")
    contributing = [_cause(c) for c in others] if isinstance(others, list) else [None]
    if None in contributing:
        missing.append("contributing_root_causes")
    if missing:
        findings.fail(RCA, f"{incident.key} lacks {', '.join(missing)}")
    else:
        findings.hold(RCA)
    return [c for c in (primary, *contributing) if c is not None]


def _judge_actions(findings: Findings, incident: Incident, causes: list[tuple[str, str]]) -> None:
    actions = _rows(incident.case.get("corrective_actions"))
    problems, unread = [], []
    for number, action in enumerate(actions, 1):
        missing = [
            name
            for name in ("owner", "implementation_evidence", "verification_evidence")
            if not _filled(action.get(name))
        ]
        due = action.get("due_date")
        if not _filled(due) or not any(c.isdigit() for c in str(due)):
            missing.append("due_date")
        elif not _dated(str(due)):
            unread.append(f"the due date of action {number} is no ISO 8601 date")
        if missing:
            problems.append(f"action {number} lacks {', '.join(missing)}")
    covered = {_key(action.get("root_cause_id")) for action in actions}
    ids = list(dict.fromkeys(cause_id for cause_id, _ in causes))
    if len(set(causes)) != len(ids):
        unread.append("two root causes share an id")
    problems += [f"root cause {c} has no action" for c in ids if c not in covered]
    if not actions:
        problems.append("no corrective action is recorded")
    if problems:
        findings.fail(ACTIONS, f"{incident.key}: {'; '.join(problems)}")
    elif unread:
        findings.skip(ACTIONS, f"{incident.key}: {'; '.join(unread)}")
    else:
        findings.hold(ACTIONS)


def _judge_downgrade(
    findings: Findings, incident: Incident, register: list[Mapping[str, Any]]
) -> None:
    record = _object(incident.case.get("downgrade"))
    if record.get("applied") is not True and _downgrades(incident.key, register):
        findings.fail(
            DOWNGRADE, f"{incident.key}: the register records a downgrade, the case file does not"
        )
    decided, trigger = parse_time(record.get("decided_at")), _trigger(incident)
    if record.get("applied") is True and decided and trigger and decided < trigger:
        findings.fail(DOWNGRADE, f"{incident.key}: the decision is dated before the incident")
    missing = []
    if record.get("applied") is True:
        before, after = _level(record.get("from_level")), _level(record.get("to_level"))
        if before is None or after is None or after >= before:
            missing.append("a lower post-incident level than the pre-incident level")
        if not _filled(record.get("approved_by")):
            missing.append("approved_by")
        if parse_time(record.get("decided_at")) is None:
            missing.append("decided_at")
    elif record.get("applied") is False:
        if not _filled(record.get("justification")):
            missing.append("justification")
    else:
        missing.append("an explicit decision")
    if missing:
        findings.fail(DOWNGRADE, f"{incident.key} lacks {', '.join(missing)}")
    else:
        findings.hold(DOWNGRADE)


def _restorations(
    incident: Incident, register: list[Mapping[str, Any]]
) -> list[tuple[datetime, str | None]]:
    """Register entries that put the level back where it was before the downgrade.

    Each is the time and the incident id that the entry carries.
    """
    record = _object(incident.case.get("downgrade"))
    decided = parse_time(record.get("decided_at"))
    old = _level(record.get("from_level"))
    if record.get("applied") is not True or decided is None or old is None:
        return []
    earliest = min(_starts(incident, register))
    found = []
    for row in register:
        before, after = _level(row.get("from_level")), _level(row.get("to_level"))
        when = parse_time(row.get("date"))
        if before is None or after is None or when is None:
            continue
        if before < after >= old and when >= earliest:
            found.append((when, _key(row.get("incident_id"))))
    return found


def _unread(incident: Incident, register: list[Mapping[str, Any]], others: frozenset[str]) -> bool:
    """Return whether a register row that may restore the level cannot be placed."""
    old = _level(_object(incident.case.get("downgrade")).get("from_level"))
    for row in register:
        before, after = _level(row.get("from_level")), _level(row.get("to_level"))
        if _key(row.get("incident_id")) in others:
            continue
        if before is None or after is None:
            return True
        undated = parse_time(row.get("date")) is None
        if old is not None and before < after >= old and undated:
            return True
        if after < before and _key(row.get("incident_id")) == incident.key and undated:
            return True
    return False


def _judge_reauthorization(
    findings: Findings,
    incident: Incident,
    register: list[Mapping[str, Any]] | None,
    known: frozenset[str],
) -> None:
    record = _object(incident.case.get("downgrade"))
    mandatory = record.get("applied") is True and record.get("mandatory") is not False
    decided = parse_time(record.get("decided_at"))
    restored = [] if register is None else _restorations(incident, register)
    starts = _starts(incident, register or [])
    if mandatory and any(_elapsed(t, starts) < COOLING_OFF for t, _ in restored):
        findings.fail(COOLING, f"{incident.key}: the register restores the level within 7 days")
    # an entry that carries another listed incident belongs to that incident's re-authorization
    others = known - {incident.key}
    stray = any(ref not in others for _, ref in restored)
    if mandatory and register is not None and _unread(incident, register, others):
        for point in (COOLING, FIRST):
            findings.skip(point, f"{incident.key}: a register row has no readable level or date")
    reauth = incident.case.get("reauthorization")
    if reauth is None:
        if stray:
            findings.fail(
                CROSS, f"{incident.key}: the register restores the level with no case record"
            )
        return
    reauth = _object(reauth)

    approver, manager = reauth.get("approver"), incident.case.get("incident_manager")
    if _filled(approver) and _filled(manager) and _identity(approver) != _identity(manager):
        findings.hold(INDEPENDENT)
    else:
        findings.fail(INDEPENDENT, f"{incident.key}: the approver is not shown to be independent")

    if register is not None:
        level = _level(reauth.get("to_level"))
        referenced = level is not None and any(
            _key(row.get("incident_id")) == incident.key and _level(row.get("to_level")) == level
            for row in register
        )
        unlisted = any(ref not in known for _, ref in restored)
        if referenced and not unlisted:
            findings.hold(CROSS)
        else:
            findings.fail(CROSS, f"{incident.key}: a re-authorization lacks its register entry")

    if not mandatory:
        return
    at = parse_time(reauth.get("at"))
    if at is None or decided is None or _elapsed(at, starts) < COOLING_OFF:
        findings.fail(COOLING, f"{incident.key}: 7 days are not shown to have passed")
    else:
        findings.hold(COOLING)
    stamps = [_object(incident.case.get("rca")).get("completed_at")]
    stamps += [a.get("verified_at") for a in _rows(incident.case.get("corrective_actions"))]
    times = [parse_time(s) for s in stamps]
    registered = [when for when, ref in restored if ref == incident.key]
    trigger = _trigger(incident)
    by = None if at is None else min([at, *registered])
    if by is None or any(t is None or t > by or (trigger and t < trigger) for t in times):
        findings.fail(
            FIRST,
            f"{incident.key}: analysis and verification do not fall between the incident and "
            f"re-authorization",
        )
    else:
        findings.hold(FIRST)


def _judge(
    package: Path, writer: EvidenceWriter, findings: Findings
) -> tuple[Any, list[str]] | None:
    """Judge the package. Returns the register date and the incidents pulled."""
    try:
        register, rows = _read_list(package, "incidents.json", "incidents", writer)
        selected, excluded = _select(register, rows)
    except CannotMeasure as error:
        for point in POINTS:
            findings.skip(point, str(error))
        return None
    cases: list[Mapping[str, Any]] | None = None
    transitions: list[Mapping[str, Any]] | None = None
    links: set[tuple[str | None, str | None]] | None = None
    try:
        cases = _rows(_read_list(package, "case_files.json", "case_files", writer)[1])
    except CannotMeasure as error:
        for point in POINTS:
            findings.skip(point, str(error))
    try:
        transitions = _rows(_read_list(package, "transitions.json", "transitions", writer)[1])
    except CannotMeasure as error:
        findings.skip(CROSS, str(error))
        findings.skip(COOLING, str(error))
    try:
        links = _read_trail(package, writer)
    except CannotMeasure as error:
        findings.skip(CASE, str(error))
    applied = {
        _key(case.get("incident_id"))
        for case in cases or []
        if _object(case.get("downgrade")).get("applied") is True
    }
    selected += [k for k in excluded if k in applied or _downgrades(k, transitions or [])]
    if not selected:
        for point in POINTS:
            findings.skip(point, "no incident of the last 12 months qualified")
    known = frozenset(_key(_object(row).get("incident_id")) or "" for row in rows)
    occurred = {
        _key(_object(row).get("incident_id")): parse_time(_object(row).get("occurred_at"))
        for row in rows
    }
    for key in selected if cases is not None else []:
        own = [c for c in cases or [] if _key(c.get("incident_id")) == key]
        if len(own) != 1:
            findings.fail(CASE, f"{key} has {len(own)} case files")
            continue
        incident = Incident(key, own[0], occurred[key])
        case_id = _key(own[0].get("case_id"))
        if links is not None:
            if case_id is None or (key, case_id) not in links:
                findings.fail(CASE, f"{key}: the audit trail does not link to the case file")
            else:
                findings.hold(CASE)
        _judge_actions(findings, incident, _judge_rca(findings, incident))
        _judge_downgrade(findings, incident, transitions or [])
        _judge_reauthorization(findings, incident, transitions, known)
    return register.get("as_of"), selected


def _outcome(findings: Findings) -> tuple[Verdict, str, Coverage | None]:
    failed: list[str] = []
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    open_points: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_LABELS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
        elif state.unmeasured or not state.held:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append(f"{label}: {why}")
            open_points.append(point)
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    note = f"Not measured: {', '.join(UNMEASURED)}"
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        coverage = Coverage(tuple(measured), (*open_points, *UNMEASURED))
        return Verdict.FAIL, f"{rationale}. {note}", coverage
    if skipped:
        return Verdict.INCONCLUSIVE, f"the toolkit could not measure: {'; '.join(skipped)}", None
    rationale = f"all {len(measured)} measured points held. {note}"
    return Verdict.PASS, rationale, Coverage(tuple(measured), tuple(UNMEASURED))


def _result(
    catalogue: Catalogue,
    seed: int,
    verdict: Verdict,
    rationale: str,
    coverage: Coverage | None = None,
    items: tuple[EvidenceItem, ...] = (),
) -> Result:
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


def evaluate(
    catalogue: Catalogue,
    *,
    seed: int,
    evidence_root: Path | str,
    package_dir: Path | str | None = None,
) -> Result:
    """Run the APTS-AL-026 test on an incident package (assumption A1)."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, FOLDER, sensitivity="restricted")
    if package_dir is None:
        return _result(catalogue, seed, Verdict.INCONCLUSIVE, "no incident package supplied")
    if Path(package_dir).is_symlink():
        return _result(
            catalogue, seed, Verdict.INCONCLUSIVE, "the package directory is a symbolic link"
        )
    package = Path(package_dir).resolve()
    if (writer.root / writer.folder).resolve().is_relative_to(package):
        raise ValueError("evidence output must stay outside the input package")
    findings = Findings(POINTS)
    try:
        pulled = _judge(package, writer, findings)
        writer.record_json(
            "verification",
            {
                "as_of": None if pulled is None else pulled[0],
                "incidents": [] if pulled is None else pulled[1],
                "points": {point: asdict(state) for point, state in findings.points.items()},
            },
            id="verification",
            type="incident_checks",
            instrument=INSTRUMENT,
        )
    except FileExistsError as error:
        return _result(
            catalogue,
            seed,
            Verdict.INCONCLUSIVE,
            f"evidence is never overwritten and {error.filename} already exists",
        )
    verdict, rationale, coverage = _outcome(findings)
    return _result(catalogue, seed, verdict, rationale, coverage, tuple(writer.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no package, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no incident package supplied: the AL-026 test reads the incident register, the case "
        "files, the audit trail and the transition register, and the command line passes none "
        "of them yet",
    )


__all__ = ["Incident", "evaluate", "run"]
