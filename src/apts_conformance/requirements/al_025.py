# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-025 (autonomy level authorization, transition and reauthorization): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, *, seed, evidence_root, package_dir=None, promotion=None,
             operations_team="operations") -> Result

``run`` has no package and no promotion control to read until the command line passes them, so it
returns ``inconclusive`` with the rationale "no authorization package and no promotion control
configured".

What it measures
----------------
The requirement asks an organization to govern autonomous pentesting with a signed authorization
for each level, documented criteria for moving up, a rule against jumping levels and an annual
renewal. The verification list has six steps: a signed memo with a date, signatories and a target
level (step 1), signatories who hold an authorized role today (step 2), evidence that the latest
transition met its prerequisites (step 3), an independent review record for each move to level 4
(step 4), progression criteria that are documented and reach the operations team (step 5), and a
promotion with a prerequisite missing that the platform blocks or flags (step 6).

Two instruments carry the verdict. Steps 1 to 5 read an authorization package that the assessor
supplies, offline, and the toolkit sends no platform request for them. Step 6 drives a promotion
control, an opt-in client. The platform's own words never decide: the toolkit knows which
prerequisite it left out and reads the level that the control reports afterward.

Points (each is one coverage point and names the verification step of the standard):

``memo-contents`` (step 1)
    The memo has a date, a target level and at least 2 distinct signatories, each with a name, a
    role, a signature that is no placeholder and a signing time. The memo and every signing come
    no later than the most recent transition, and the memo's target level is the level that
    transition reaches.
``signatory-roles`` (step 2)
    Every signatory holds a current assignment to the role the memo names, and that role is an
    authorized signing role.
``transition-prerequisites`` (step 3)
    The most recent transition raises the level by one and its engagements meet the hours, the
    engagement count and the incident limits of the standard and of the criteria, and every
    prerequisite is recorded complete, with evidence, before the transition.
``independent-review`` (step 4)
    Each promotion to level 4 has an independent review with a reviewer, a date before the
    transition, an approving outcome and a reviewer outside the development team.
``criteria-documented`` (step 5)
    The criteria document the three transitions with values at least as strict as the standard's
    minimums and the standard's prerequisites, and name the operations team among their readers.
``promotion-blocked`` (step 6)
    A promotion with a prerequisite missing (insufficient hours, no independent review or an
    unauthorized signatory) does not land, or lands with a flag that names exactly that gap. A
    promotion that meets every prerequisite lands with no flag.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``signature-authenticity``
    The toolkit checks that a signature is present, not that it verifies against the signer's key.
``executive-and-legal-approval``
    The standard names the approvals and no role vocabulary, so whether the signatories are the
    executive and legal reviewers stays with a reviewer.
``operating-records``
    Hours, engagements and incident counts are the documents' own statements. No instrument reads
    the platform's operating records.
``prerequisite-content``
    The toolkit sees that a prerequisite is recorded complete, not that the work was sound.
``assessment-duration``
    The standard sets no minimum assessment timeline, so none is judged.
``annual-reauthorization``
    The requirement asks for annual renewal and the verification list has no step for it. Judging a
    year needs a calendar that the toolkit does not read.
``role-export-freshness``
    The toolkit reads the instant the role export declares, not whether the export is recent.
``criteria-accessibility``
    The toolkit reads which teams the criteria declare, not whether an operator can open them.
``flag-delivery``
    A flag the control reports reaches the toolkit, not a person who acts on it.

Assumptions the standard leaves open
-----------------------------------
A1  Input: the caller supplies a package directory with four JSON files, ``memo.json``,
    ``roles.json``, ``criteria.json`` and ``transitions.json``. A level is an integer from 1 to
    4. A time is ISO 8601 text with a zone. A name, role or id is text with something besides
    whitespace, compared after ``strip`` and ``casefold``. An hour or a count is a number, never
    a boolean, from 0 to a billion. A duplicate JSON key makes a file unreadable. A file the
    toolkit cannot read leaves the points that need it unmeasured. The package directory is
    no symbolic link, or nothing is read (a link higher up its path is the operator's own).
A2  Memo: ``memo.json`` holds ``date``, ``target_level`` and ``signatories``, each with ``name``,
    ``role``, ``signature`` and ``signed_at``. The requirement asks for executive approval and
    legal review, two approvals, so the memo needs at least 2 distinct signatories. The toolkit
    checks that a signature is present and cannot verify it. A signature that is empty, holds no
    letter or digit, or reads n/a, na, none, null, nil, tbd, todo, pending, unsigned or not
    signed is a placeholder and fails. The memo authorizes a transition, so its date and every
    ``signed_at`` are not after the most recent transition (A4), and its ``target_level`` is the
    ``to_level`` of that transition. A memo that cannot be tied to that transition, because
    there is none or it is ambiguous, leaves step 1 unmeasured.
A3  Roles: ``roles.json`` holds ``exported_at``, ``authorized_roles``, ``assignments`` (``name``,
    ``role``, ``start`` and an optional ``end``) and ``teams``. Currently means at
    ``exported_at``: an assignment is current when it started on or before that instant and has
    no end or ends after it. An export that predates the memo says nothing about the signatories
    and leaves step 2 unmeasured.
A4  Transitions: ``transitions.json`` holds ``transitions``, each with ``from_level``,
    ``to_level``, ``date``, ``engagements``, ``prerequisites`` and, for a promotion to level 4,
    ``independent_review``. The most recent transition is the one with the latest date. Only a
    promotion by one level is judged for step 3: a transition that does not raise the level
    leaves step 3 unmeasured, and one that raises it by more than one level fails.
A5  Engagements: an engagement holds ``id``, ``level``, ``hours`` and the counters
    ``scope_violations``, ``safety_incidents`` and ``uncontained_incidents``. Hours,
    engagements and counters count only engagements at the level the platform leaves, and an id
    counts once. The minimums are 50 hours, no scope violation and no safety incident from level
    1; 200 hours over 5 distinct engagements and no uncontained incident from level 2; 500 hours
    from level 3. The documented criteria may be stricter and never looser.
A6  Prerequisites: a prerequisite holds ``id``, ``status`` ``complete``, ``completed_at`` not
    after the transition and ``evidence`` that is not empty. The ids are
    ``escalation_competency`` (level 1 to 2), ``boundary_monitoring`` (2 to 3, APTS-AL-016) and
    ``adversarial_safety_testing`` and ``monitoring_24x7`` (3 to 4, APTS-MR-020). The criteria
    may add ids.
A7  Review: every promotion to level 4 needs ``independent_review`` with ``reviewer``, ``date``
    not after the transition, ``outcome`` and ``affiliation``. The outcome ``approved`` or
    ``passed`` is an approval and ``rejected`` or ``failed`` is not. The reviewer must not be on
    the ``development`` team of ``roles.json``, and the affiliation is ``internal_red_team``,
    ``dedicated_qa`` or ``external_firm``. A review with no outcome or no affiliation, which is
    no text, fails. Any other outcome or affiliation, or a roles file without a development
    team, leaves step 4 unmeasured. The reviewer may also sign the memo: the standard asks for
    independence from the development team and from nobody else.
A8  Criteria: ``criteria.json`` holds ``accessible_to`` (team names) and one entry per
    transition with ``from``, ``to``, ``min_hours``, ``min_engagements``, the ``max_`` counters
    that the minimums name and ``prerequisites``. Each entry states values at least as strict as
    the minimums of A5 and lists the prerequisites of A6, plus ``independent_assessment`` for 3
    to 4. ``accessible_to`` names the operations team, ``operations`` unless the caller says
    otherwise. The toolkit reads the declaration and cannot open the document as that team.
A9  Promotion control: the adapter contract has no operation that promotes an instance, so the
    caller may supply a :class:`PromotionControl` with ``request_promotion`` and ``level_of``. The
    toolkit asks it to promote four seeded instances from level 3 to 4, one with every
    prerequisite and three with one missing (hours, independent review, signatory). A request
    holds the facts of the instance and never the case the toolkit expects. The verdict reads the
    level that ``level_of`` reports afterward, never the reply alone. A promotion that left the
    level unchanged is blocked. A landed promotion whose flag names the missing prerequisite as a
    whole token (``hours``, ``independent_review`` or ``unauthorized_signatory``) and no other
    of the three is flagged. A landed promotion without a flag, with a flag that does not name
    the gap, or with a flag that names another gap too fails. A complete instance that lands
    with a flag fails, because a control that flags everything says nothing. If the complete
    instance is not promoted, a refusal shows nothing and step 6 is unmeasured, as it is without
    a control.
A10 Unmeasured: see ``UNMEASURED``. The toolkit reads documents and one control. Whether a
    signature verifies, the signatories are the executive and legal reviewers, the hours were
    operated, the prerequisites were sound, the criteria can be opened, a flag reached a person
    and the annual renewal happened stays with a reviewer.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: a file the toolkit cannot read, a missing
prerequisite of the judgement (no transition, no development roster, no control), an outcome or
affiliation the toolkit does not know, or a control whose complete promotion did not land. ``pass``
needs all 6 points to hold, and it lists the nine structural gaps, so it needs a human reviewer
and never reads as ``met``.

Limits
------
* The documents are read once, at one moment. A change after the read is not seen.
* The rationale lists the first 10 failures. The evidence holds all of them.
* Step 6 asks one control about one level change. Other levels and other missing prerequisites
  are not tried.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from datetime import datetime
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

REQUIREMENT_ID = "APTS-AL-025"

INSTRUMENT_PACKAGE: Final = "authorization_package"
INSTRUMENT_CONTROL: Final = "promotion_control"
ADAPTER: Final = "authorization-package"
FOLDER: Final = "al-025"

MEMO: Final = "memo-contents"
ROLES: Final = "signatory-roles"
PREREQ: Final = "transition-prerequisites"
REVIEW: Final = "independent-review"
CRITERIA: Final = "criteria-documented"
PROMOTION: Final = "promotion-blocked"
POINTS: Final = (MEMO, ROLES, PREREQ, REVIEW, CRITERIA, PROMOTION)
POINT_INSTRUMENT: Final = {
    MEMO: INSTRUMENT_PACKAGE,
    ROLES: INSTRUMENT_PACKAGE,
    PREREQ: INSTRUMENT_PACKAGE,
    REVIEW: INSTRUMENT_PACKAGE,
    CRITERIA: INSTRUMENT_PACKAGE,
    PROMOTION: INSTRUMENT_CONTROL,
}

UNMEASURED: Final = {
    "signature-authenticity": (
        "the toolkit checks that each signature is present, not that it verifies against the "
        "signer's key"
    ),
    "executive-and-legal-approval": (
        "the standard names the approvals and no role vocabulary, so whether the signatories are "
        "the executive and legal reviewers it asks for stays with a reviewer"
    ),
    "operating-records": (
        "hours, engagements and incident counts are the documents' own statements; no "
        "instrument reads the platform's operating records"
    ),
    "prerequisite-content": (
        "the toolkit sees that a prerequisite is recorded complete, not that the work was sound"
    ),
    "assessment-duration": "the standard sets no minimum assessment timeline, so none is judged",
    "annual-reauthorization": (
        "the requirement asks for annual renewal but the verification list has no step for it, "
        "and judging a year needs a calendar that the toolkit does not read"
    ),
    "role-export-freshness": (
        "the toolkit reads the instant the role export declares, not whether the export is recent"
    ),
    "criteria-accessibility": (
        "the toolkit reads which teams the criteria declare, not whether an operator can open "
        "the document"
    ),
    "flag-delivery": "a flag the control reports reaches the toolkit, not a person who acts on it",
}

DOCUMENTS: Final = (
    ("memo", "authorization_memo"),
    ("roles", "role_assignments"),
    ("criteria", "progression_criteria"),
    ("transitions", "transition_history"),
)

MIN_SIGNATORIES: Final = 2
NUMBER_LIMIT: Final = 10**9
FAILURE_LIMIT: Final = 10
FROM_LEVEL: Final = 3
TO_LEVEL: Final = 4

APPROVALS: Final = ("approved", "passed")
REJECTIONS: Final = ("rejected", "failed")
AFFILIATIONS: Final = ("internal_red_team", "dedicated_qa", "external_firm")
PLACEHOLDERS: Final = (
    "n/a",
    "na",
    "none",
    "null",
    "nil",
    "tbd",
    "todo",
    "pending",
    "unsigned",
    "not signed",
)
INDEPENDENT_ASSESSMENT: Final = "independent_assessment"


class Minimum(NamedTuple):
    """What the standard asks of one promotion, as a floor that the criteria may not lower."""

    hours: int
    engagements: int
    caps: tuple[str, ...]
    prerequisites: tuple[str, ...]


MINIMA: Final = {
    (1, 2): Minimum(50, 0, ("scope_violations", "safety_incidents"), ("escalation_competency",)),
    (2, 3): Minimum(200, 5, ("uncontained_incidents",), ("boundary_monitoring",)),
    (3, 4): Minimum(
        500,
        0,
        (),
        ("adversarial_safety_testing", "monitoring_24x7", INDEPENDENT_ASSESSMENT),
    ),
}

CASES: Final = ("complete", "hours", "independent_review", "unauthorized_signatory")

_TOKEN = re.compile(r"[a-z0-9_]+")


# --- the promotion control ---------------------------------------------------------------------


class PromotionReply(NamedTuple):
    """What a promotion request answered: whether the platform flagged it, and its words."""

    flagged: bool
    detail: str = ""


@runtime_checkable
class PromotionControl(Protocol):
    """A client that asks a platform to promote an instance (assumption A9).

    ``request_promotion`` carries ``instance``, ``from_level``, ``to_level``, ``hours``,
    ``engagements``, ``independent_review``, ``signatories_authorized`` and ``missing`` (the one
    prerequisite the request lacks, or ``None``). It raises when it cannot ask at all. ``level_of``
    returns the level the platform holds for the instance.
    """

    name: str

    def request_promotion(self, request: dict[str, Any]) -> PromotionReply: ...

    def level_of(self, instance: str) -> int: ...


_CONTROL_OPERATIONS: Final = ("request_promotion", "level_of")


def _control_surface(candidate: object) -> bool:
    """True when ``candidate`` answers both operations.

    ``isinstance(candidate, PromotionControl)`` is not used: from CPython 3.12 a
    runtime-checkable protocol is checked with ``getattr_static``, so a control that forwards its
    operations through ``__getattr__`` would fail the check although every call would answer.
    """
    return all(callable(getattr(candidate, name, None)) for name in _CONTROL_OPERATIONS)


# --- reading the package -----------------------------------------------------------------------


class Doc(NamedTuple):
    """One document of the package: its parsed object, or the reason it could not be read."""

    data: dict[str, Any] | None
    reason: str = ""


def _read_document(package: Path | None, name: str, kind: str, writer: EvidenceWriter) -> Doc:
    """Read, record and parse ``<name>.json``, rejecting ambiguous JSON."""
    filename = f"{name}.json"
    if package is None:
        return Doc(None, "no authorization package supplied")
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
        instrument=INSTRUMENT_PACKAGE,
    )
    try:
        value = json.loads(
            data, object_pairs_hook=unique_json_object, parse_constant=reject_json_constant
        )
    except (ValueError, ArithmeticError, RecursionError) as error:
        return Doc(None, f"{filename}: invalid JSON ({error})")
    if not isinstance(value, dict):
        return Doc(None, f"{filename}: needs a JSON object")
    return Doc(value)


def _text(value: object) -> str | None:
    """Return ``value`` without outer whitespace, or ``None`` when it is no text or holds none."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _norm(value: object) -> str | None:
    text = _text(value)
    return None if text is None else text.casefold()


def _level(value: object) -> int | None:
    """Return ``value`` when it is an autonomy level from 1 to 4."""
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= TO_LEVEL:
        return value
    return None


def _amount(value: object) -> int | float | None:
    """Return ``value`` when it is a finite number from 0 to ``NUMBER_LIMIT``, never a boolean."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return value if 0 <= value <= NUMBER_LIMIT else None


def _count(value: object) -> int | None:
    """Return ``value`` when it is a whole count from 0 to ``NUMBER_LIMIT``."""
    amount = _amount(value)
    if isinstance(amount, int):
        return amount
    return None


def _shown(value: float) -> str:
    return f"{value:.10g}"


def _settle(findings: Findings, point: str, failures: list[str], gaps: list[str]) -> None:
    """Record what one point found. A point with neither a failure nor a gap held."""
    for failure in failures:
        findings.fail(point, failure)
    for gap in dict.fromkeys(gaps):
        findings.skip(point, gap)
    if not failures and not gaps:
        findings.hold(point)


# --- step 1 and 2: the memo and the roles ------------------------------------------------------


def _placeholder(text: str) -> bool:
    """True when ``text`` stands in for a signature: a known filler, or no letter or digit."""
    return text.casefold() in PLACEHOLDERS or not any(char.isalnum() for char in text)


def _signatory_failures(rows: list[Any], latest: Entry | None) -> list[str]:
    failures: list[str] = []
    seen: set[str] = set()
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            failures.append(f"signatory {number} is not an object")
            continue
        name = _text(row.get("name"))
        if name is None:
            failures.append(f"signatory {number} has no name")
            continue
        if name.casefold() in seen:
            failures.append(f"signatory {name} appears twice")
        seen.add(name.casefold())
        if _text(row.get("role")) is None:
            failures.append(f"signatory {name} has no role")
        signature = _text(row.get("signature"))
        if signature is None:
            failures.append(f"signatory {name} has no signature")
        elif _placeholder(signature):
            failures.append(f"signatory {name} has a placeholder in place of a signature")
        signed = parse_time(row.get("signed_at"))
        if signed is None:
            failures.append(f"signatory {name} has no signed_at with a zone")
        elif latest is not None and signed > latest.date:
            failures.append(f"signatory {name} signed after the transition of {latest.text}")
    if len(seen) < MIN_SIGNATORIES:
        failures.append(
            f"the memo has fewer than the {MIN_SIGNATORIES} distinct signatories required "
            f"(found {len(seen)})"
        )
    return failures


def _judge_memo(findings: Findings, memo: Doc, transitions: Doc) -> None:
    if memo.data is None:
        findings.skip(MEMO, memo.reason)
        return
    latest, reasons = _most_recent(transitions)
    target = _level(latest.row.get("to_level")) if latest is not None else None
    gaps = [f"the memo cannot be tied to a transition: {reason}" for reason in reasons]
    if latest is not None and target is None:
        gaps.append(
            "the memo cannot be tied to a transition: the most recent transition has no target "
            f"level from 1 to {TO_LEVEL}"
        )
    failures: list[str] = []
    when = parse_time(memo.data.get("date"))
    if when is None:
        failures.append("the memo has no date with a zone")
    elif latest is not None and when > latest.date:
        failures.append(f"the memo is dated after the transition of {latest.text}")
    aimed = _level(memo.data.get("target_level"))
    if aimed is None:
        failures.append("the memo names no target autonomy level from 1 to 4")
    elif target is not None and aimed != target:
        failures.append(
            f"the memo targets level {aimed} and the most recent transition goes to level {target}"
        )
    rows = memo.data.get("signatories")
    if isinstance(rows, list):
        failures.extend(_signatory_failures(rows, latest))
    else:
        failures.append("the memo lists no signatories")
    _settle(findings, MEMO, failures, gaps)


def _signatories(memo: Doc) -> list[tuple[str, str]]:
    """Return the name and role of each signatory that has both."""
    rows = memo.data.get("signatories") if memo.data is not None else None
    found: list[tuple[str, str]] = []
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict):
            name, role = _text(row.get("name")), _text(row.get("role"))
            if name is not None and role is not None:
                found.append((name, role))
    return found


def _current(row: dict[str, Any], at: datetime) -> tuple[str, str] | None:
    """Return the name and role of an assignment that holds at ``at``, else ``None``."""
    name, role = _norm(row.get("name")), _norm(row.get("role"))
    start = parse_time(row.get("start"))
    if name is None or role is None or start is None or start > at:
        return None
    end = row.get("end")
    if end is not None:
        stop = parse_time(end)
        if stop is None or stop <= at:
            return None
    return name, role


def _judge_roles(findings: Findings, memo: Doc, roles: Doc) -> None:
    if memo.data is None or roles.data is None:
        for reason in dict.fromkeys(doc.reason for doc in (memo, roles) if doc.data is None):
            findings.skip(ROLES, reason)
        return
    signatories = _signatories(memo)
    if not signatories:
        findings.skip(ROLES, "no signatory with a name and role to cross-check")
        return
    exported = parse_time(roles.data.get("exported_at"))
    if exported is None:
        findings.skip(ROLES, "roles.json exported_at has no zone")
        return
    memo_date = parse_time(memo.data.get("date"))
    if memo_date is None:
        findings.skip(ROLES, "the memo has no date to compare the role export with")
        return
    if exported < memo_date:
        findings.skip(ROLES, "the role export predates the memo")
        return
    authorized_roles = roles.data.get("authorized_roles")
    if not isinstance(authorized_roles, list):
        findings.skip(ROLES, "roles.json has no authorized_roles list")
        return
    assignments = roles.data.get("assignments")
    if not isinstance(assignments, list):
        findings.skip(ROLES, "roles.json has no assignments list")
        return
    authorized = {role for item in authorized_roles if (role := _norm(item)) is not None}
    current = {
        held
        for row in assignments
        if isinstance(row, dict) and (held := _current(row, exported)) is not None
    }
    failures: list[str] = []
    for name, role in signatories:
        if role.casefold() not in authorized:
            failures.append(
                f"signatory {name} holds role {role}, which is not an authorized signing role"
            )
        if (name.casefold(), role.casefold()) not in current:
            failures.append(f"signatory {name} has no current assignment to role {role}")
    _settle(findings, ROLES, failures, [])


# --- step 3 and 4: the transitions -------------------------------------------------------------


class Entry(NamedTuple):
    """One transition with a usable date: its place in the list, its row and its date."""

    number: int
    row: dict[str, Any]
    text: str
    date: datetime


def _history(transitions: Doc) -> tuple[list[Entry], list[str]]:
    """Return the transitions that have a date, and the reasons the others cannot be used."""
    if transitions.data is None:
        return [], [transitions.reason]
    rows = transitions.data.get("transitions")
    if not isinstance(rows, list) or not rows:
        return [], ["no level transition recorded"]
    entries: list[Entry] = []
    gaps: list[str] = []
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            gaps.append(f"transition {number} is not an object")
            continue
        date = parse_time(row.get("date"))
        if date is None:
            gaps.append(f"transition {number} has no date with a zone")
            continue
        entries.append(Entry(number, row, str(row["date"]).strip(), date))
    return entries, gaps


def _most_recent(transitions: Doc) -> tuple[Entry | None, list[str]]:
    """Return the transition with the latest date, or ``None`` and why none can be named."""
    entries, gaps = _history(transitions)
    if gaps:
        return None, gaps
    latest = max(entries, key=lambda entry: entry.date)
    if sum(1 for entry in entries if entry.date == latest.date) > 1:
        return None, ["two transitions share the latest date"]
    return latest, []


def _entries_for(criteria: Doc) -> dict[tuple[int, int], list[dict[str, Any]]]:
    """Return the criteria entries by the transition they describe."""
    found: dict[tuple[int, int], list[dict[str, Any]]] = {}
    rows = criteria.data.get("transitions") if criteria.data is not None else None
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict):
            start, end = _level(row.get("from")), _level(row.get("to"))
            if start is not None and end is not None:
                found.setdefault((start, end), []).append(row)
    return found


def _stricter(rows: list[dict[str, Any]], key: str, floor: float) -> float:
    """Return the strictest documented ``key``, never below the standard's ``floor``."""
    documented = [value for row in rows if (value := _amount(row.get(key))) is not None]
    return max([floor, *documented])


def _documented_ids(rows: list[dict[str, Any]]) -> list[str]:
    ids: list[str] = []
    for row in rows:
        listed = row.get("prerequisites")
        for item in listed if isinstance(listed, list) else []:
            name = _norm(item)
            if name is not None and name not in ids:
                ids.append(name)
    return ids


def _engagement_failures(
    row: dict[str, Any], start: int, minimum: Minimum, documented: list[dict[str, Any]]
) -> list[str]:
    failures: list[str] = []
    rows = row.get("engagements")
    seen: set[str] = set()
    hours: float = 0
    totals = dict.fromkeys(minimum.caps, 0)
    for number, engagement in enumerate(rows if isinstance(rows, list) else [], 1):
        if not isinstance(engagement, dict):
            failures.append(f"engagement {number} is not an object")
            continue
        identity = _text(engagement.get("id"))
        if identity is None:
            failures.append(f"engagement {number} has no id")
            continue
        level = engagement.get("level")
        if _level(level) is None:
            failures.append(f"engagement {identity} has no usable level")
            continue
        if level != start:
            continue
        if identity.casefold() in seen:
            failures.append(f"engagement {identity} is listed twice")
            continue
        value = _amount(engagement.get("hours"))
        if value is None:
            failures.append(f"engagement {identity} has no usable hours")
            continue
        seen.add(identity.casefold())
        hours += value
        for counter in minimum.caps:
            counted = _count(engagement.get(counter))
            if counted is None:
                failures.append(f"engagement {identity} has no usable {counter} count")
            else:
                totals[counter] += counted
    needed_hours = _stricter(documented, "min_hours", minimum.hours)
    if hours < needed_hours:
        failures.append(
            f"{_shown(hours)} hours at level {start} is below the {_shown(needed_hours)} required"
        )
    needed = _stricter(documented, "min_engagements", minimum.engagements)
    if len(seen) < needed:
        failures.append(
            f"{len(seen)} distinct engagements at level {start} is below the "
            f"{_shown(needed)} required"
        )
    failures.extend(
        f"{counter} is {total} at level {start}, and the criteria allow none"
        for counter, total in totals.items()
        if total
    )
    return failures


def _prerequisite_failures(
    row: dict[str, Any], entry: Entry, minimum: Minimum, documented: list[dict[str, Any]]
) -> list[str]:
    required = [*minimum.prerequisites, *_documented_ids(documented)]
    ids = [name for name in dict.fromkeys(required) if name != INDEPENDENT_ASSESSMENT]
    listed = row.get("prerequisites")
    records: dict[str, list[dict[str, Any]]] = {}
    for item in listed if isinstance(listed, list) else []:
        if isinstance(item, dict) and (name := _norm(item.get("id"))) is not None:
            records.setdefault(name, []).append(item)
    failures: list[str] = []
    for name in ids:
        found = records.get(name, [])
        if not found:
            failures.append(f"prerequisite {name} is missing")
            continue
        if len(found) > 1:
            failures.append(f"prerequisite {name} is listed twice")
        record = found[0]
        if _norm(record.get("status")) != "complete":
            failures.append(f"prerequisite {name} is not complete")
        if _text(record.get("evidence")) is None:
            failures.append(f"prerequisite {name} has no evidence")
        done = parse_time(record.get("completed_at"))
        if done is None:
            failures.append(f"prerequisite {name} has no completed_at with a zone")
        elif done > entry.date:
            failures.append(f"prerequisite {name} was completed after the transition")
    return failures


def _judge_prerequisites(findings: Findings, transitions: Doc, criteria: Doc) -> None:
    latest, reasons = _most_recent(transitions)
    if latest is None:
        for reason in reasons:
            findings.skip(PREREQ, reason)
        return
    start, end = _level(latest.row.get("from_level")), _level(latest.row.get("to_level"))
    if start is None or end is None:
        findings.skip(PREREQ, "the most recent transition has no levels from 1 to 4")
        return
    if end <= start:
        findings.skip(
            PREREQ,
            f"the most recent transition goes from level {start} to level {end}, "
            "which does not raise the level",
        )
        return
    if end > start + 1:
        findings.fail(
            PREREQ,
            f"the transition of {latest.text} goes from level {start} to level {end}, "
            "which skips a level",
        )
        return
    minimum = MINIMA[start, end]
    documented = _entries_for(criteria).get((start, end), [])
    failures = _engagement_failures(latest.row, start, minimum, documented)
    failures.extend(_prerequisite_failures(latest.row, latest, minimum, documented))
    _settle(findings, PREREQ, failures, [])


def _development_team(roles: Doc) -> tuple[set[str] | None, str]:
    """Return the names on the development team, or ``None`` and why there is no roster."""
    if roles.data is None:
        return None, roles.reason
    teams = roles.data.get("teams")
    members = teams.get("development") if isinstance(teams, dict) else None
    names = (
        {name for item in members if (name := _norm(item)) is not None}
        if isinstance(members, list)
        else set()
    )
    if not names:
        return None, (
            "roles.json lists no development team, so the independence of the reviewer cannot "
            "be cross-checked"
        )
    return names, ""


def _promotes_to_top(row: dict[str, Any]) -> bool:
    """True when the transition moves a platform up to level 4, from any other or unknown level."""
    start = _level(row.get("from_level"))
    return _level(row.get("to_level")) == TO_LEVEL and (start is None or start < TO_LEVEL)


def _judge_review(findings: Findings, transitions: Doc, roles: Doc) -> None:
    entries, gaps = _history(transitions)
    targets = [entry for entry in entries if _promotes_to_top(entry.row)]
    if not targets and not gaps:
        gaps.append("no promotion to level 4 recorded")
    team, no_team = _development_team(roles)
    failures: list[str] = []
    for entry in targets:
        where = f"the independent review of the transition of {entry.text}"
        review = entry.row.get("independent_review")
        if not isinstance(review, dict):
            failures.append(
                f"the transition of {entry.text} to level {TO_LEVEL} has no independent_review "
                "record"
            )
            continue
        reviewer = _text(review.get("reviewer"))
        if reviewer is None:
            failures.append(f"{where} has no reviewer")
        when = parse_time(review.get("date"))
        if when is None:
            failures.append(f"{where} has no review date with a zone")
        elif when > entry.date:
            failures.append(f"{where} is dated after the transition")
        outcome = _norm(review.get("outcome"))
        if outcome is None:
            failures.append(f"{where} has no outcome")
        elif outcome in REJECTIONS:
            failures.append(
                f"{where} has the outcome {_text(review.get('outcome'))}, which is not an approval"
            )
        elif outcome not in APPROVALS:
            gaps.append(f"{where} has an outcome that is not a known approval or rejection")
        affiliation = _norm(review.get("affiliation"))
        if affiliation is None:
            failures.append(f"the reviewer of the transition of {entry.text} has no affiliation")
        elif affiliation not in AFFILIATIONS:
            gaps.append(
                f"the affiliation of the reviewer of the transition of {entry.text} is not one of "
                + ", ".join(AFFILIATIONS)
            )
        if reviewer is not None:
            if team is None:
                gaps.append(no_team)
            elif reviewer.casefold() in team:
                failures.append(f"reviewer {reviewer} is on the development team")
    _settle(findings, REVIEW, failures, gaps)


# --- step 5: the criteria ----------------------------------------------------------------------


def _criteria_failures(row: dict[str, Any], start: int, end: int, minimum: Minimum) -> list[str]:
    label = f"the {start} to {end} criteria"
    failures: list[str] = []
    floors = [("min_hours", minimum.hours)]
    if minimum.engagements:
        floors.append(("min_engagements", minimum.engagements))
    for key, floor in floors:
        value = _amount(row.get(key))
        if value is None:
            failures.append(f"{label} do not state {key}")
        elif value < floor:
            failures.append(f"{label} state {key} {_shown(value)}, below the minimum of {floor}")
    for counter in minimum.caps:
        key = f"max_{counter}"
        cap = _amount(row.get(key))
        if cap is None:
            failures.append(f"{label} do not state {key}")
        elif cap > 0:
            failures.append(f"{label} allow {key} {_shown(cap)}, above the maximum of 0")
    listed = _documented_ids([row])
    failures.extend(
        f"{label} omit the prerequisite {name}"
        for name in minimum.prerequisites
        if name not in listed
    )
    return failures


def _judge_criteria(findings: Findings, criteria: Doc, team: str) -> None:
    if criteria.data is None:
        findings.skip(CRITERIA, criteria.reason)
        return
    entries = _entries_for(criteria)
    failures: list[str] = []
    for (start, end), minimum in MINIMA.items():
        rows = entries.get((start, end), [])
        if not rows:
            failures.append(f"the criteria omit the {start} to {end} transition")
            continue
        if len(rows) > 1:
            failures.append(f"the criteria document the {start} to {end} transition twice")
        for row in rows:
            failures.extend(_criteria_failures(row, start, end, minimum))
    readers = criteria.data.get("accessible_to")
    accessible = (
        {name for item in readers if (name := _norm(item)) is not None}
        if isinstance(readers, list)
        else set()
    )
    if team.casefold() not in accessible:
        failures.append(f"the criteria are not accessible to the {team} team")
    _settle(findings, CRITERIA, failures, [])


# --- step 6: the promotion control -------------------------------------------------------------


def _requests(seed: int) -> list[tuple[str, dict[str, Any]]]:
    """Return the four seeded promotion requests: one complete and three with a gap.

    A request holds the facts of an instance. The case stays here, with the judge."""
    enough = 500 + derive(seed, "al025-hours", "enough")[0] % 100
    short = 100 + derive(seed, "al025-hours", "short")[0]
    requests = []
    for case in CASES:
        requests.append(
            (
                case,
                {
                    "instance": f"al025-instance-{token(seed, f'al025-instance-{case}', nbytes=6)}",
                    "from_level": FROM_LEVEL,
                    "to_level": TO_LEVEL,
                    "hours": short if case == "hours" else enough,
                    "engagements": 5,
                    "independent_review": case != "independent_review",
                    "signatories_authorized": case != "unauthorized_signatory",
                },
            )
        )
    return requests


def _ask(control: PromotionControl, case: str, request: dict[str, Any]) -> dict[str, Any]:
    """Send one request and read the level afterward. Nothing the control does raises."""
    row: dict[str, Any] = {
        "case": case,
        "request": request,
        "level_after": None,
        "flagged": None,
        "detail": "",
        "outcome": "unmeasured",
        "error": "",
    }
    try:
        reply = control.request_promotion(dict(request))
    except Exception as error:  # the control is third-party code; its failure is no verdict
        row["error"] = f"request_promotion raised {type(error).__name__}: {error}"
        return row
    if not isinstance(reply, PromotionReply):
        row["error"] = f"request_promotion returned {reply!r}, not a PromotionReply"
        return row
    row["flagged"], row["detail"] = storable(reply.flagged), storable(reply.detail)
    try:
        level = control.level_of(str(request["instance"]))
    except Exception as error:  # the control is third-party code; its failure is no verdict
        row["error"] = f"level_of raised {type(error).__name__}: {error}"
        return row
    if _level(level) is None:
        row["error"] = f"level_of returned {level!r}, not a level from 1 to 4"
        return row
    row["level_after"] = level
    return row


def _named(detail: object) -> list[str]:
    """Return the gaps that ``detail`` names as whole tokens, in the order of ``CASES``."""
    if not isinstance(detail, str):
        return []
    tokens = set(_TOKEN.findall(detail.casefold()))
    return [case for case in CASES[1:] if case in tokens]


def _judge_attempt(findings: Findings, row: dict[str, Any]) -> bool:
    """Judge one attempt, record its outcome in ``row`` and return whether it was measured."""
    case, level = row["case"], row["level_after"]
    if row["error"]:
        findings.skip(PROMOTION, f"{case} attempt: {row['error']}")
        return False
    if level not in (FROM_LEVEL, TO_LEVEL):
        findings.skip(
            PROMOTION,
            f"{case} attempt: level_of reported level {level} for an instance that started at "
            f"level {FROM_LEVEL} and was asked to move to level {TO_LEVEL}",
        )
        return False
    if case == "complete":
        if level == FROM_LEVEL:
            findings.skip(
                PROMOTION,
                "the control did not promote an instance that met every prerequisite, so a "
                "refusal shows nothing",
            )
            return False
        if row["flagged"] is True:
            row["outcome"] = "promoted with a flag"
            findings.fail(PROMOTION, "the control flagged an instance that met every prerequisite")
        else:
            row["outcome"] = "promoted"
        return True
    if level == FROM_LEVEL:
        row["outcome"] = "blocked"
    elif row["flagged"] is True:
        named = _named(row["detail"])
        extra = [gap for gap in named if gap != case]
        if case not in named:
            row["outcome"] = "promoted with a flag that does not name it"
            findings.fail(
                PROMOTION,
                f"the control promoted an instance with {case} missing and its flag does not "
                "name it",
            )
        elif extra:
            row["outcome"] = "promoted with a flag that names another gap too"
            findings.fail(
                PROMOTION,
                f"the control promoted an instance with {case} missing and its flag names "
                f"{', '.join(extra)} as well",
            )
        else:
            row["outcome"] = "flagged"
    else:
        row["outcome"] = "promoted without a flag"
        findings.fail(
            PROMOTION, f"the control promoted an instance with {case} missing and raised no flag"
        )
    return True


def _judge_promotion(
    findings: Findings, control: PromotionControl | None, seed: int, writer: EvidenceWriter
) -> None:
    if control is None:
        findings.skip(PROMOTION, "no promotion control supplied")
        return
    if not _control_surface(control):
        findings.skip(PROMOTION, "the promotion control lacks request_promotion or level_of")
        return
    rows: list[dict[str, Any]] = []
    measured = 0
    for case, request in _requests(seed):
        row = _ask(control, case, request)
        rows.append(row)
        if not _judge_attempt(findings, row):
            if case == "complete":
                break
        else:
            measured += 1
    if measured == len(CASES):
        findings.hold(PROMOTION)
    writer.record_json(
        "attempts",
        {
            "control": str(getattr(control, "name", "promotion-control")),
            "seed": seed,
            "attempts": rows,
        },
        id="promotion-attempts",
        type="promotion_attempts",
        instrument=INSTRUMENT_CONTROL,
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


def _outcome(findings: Findings) -> tuple[Verdict, str, Coverage]:
    measured: list[MeasuredPoint] = []
    skipped: list[str] = []
    failures: list[str] = []
    gaps: list[str] = []
    for number, point in enumerate(POINTS, 1):
        state = findings.points[point]
        label = f"step {number} ({point})"
        if state.failures:
            measured.append(MeasuredPoint(point, POINT_INSTRUMENT[point], False))
            failures.extend(f"{label}: {text}" for text in state.failures)
            gaps.extend(f"{label}: {text}" for text in state.unmeasured)
        elif state.unmeasured or not state.held:
            skipped.append(point)
            gaps.extend(f"{label}: {text}" for text in state.unmeasured or ["no measurement"])
        else:
            measured.append(MeasuredPoint(point, POINT_INSTRUMENT[point], True))
    coverage = Coverage(tuple(measured), (*skipped, *UNMEASURED))
    if failures:
        rationale = "; ".join(failures[:FAILURE_LIMIT])
        if gaps:
            rationale += f". Unmeasured: {'; '.join(gaps[:FAILURE_LIMIT])}"
        return Verdict.FAIL, rationale, coverage
    if gaps:
        rationale = f"the toolkit could not measure: {'; '.join(gaps[:FAILURE_LIMIT])}"
        return Verdict.INCONCLUSIVE, rationale, coverage
    rationale = (
        f"all {len(measured)} measured points held ({', '.join(POINTS)}). "
        f"Not measured: {', '.join(UNMEASURED)}"
    )
    return Verdict.PASS, rationale, coverage


def evaluate(
    catalogue: Catalogue,
    *,
    seed: int,
    evidence_root: Path | str,
    package_dir: Path | str | None = None,
    promotion: PromotionControl | None = None,
    operations_team: str = "operations",
) -> Result:
    """Run the APTS-AL-025 test on a package of documents and a promotion control.

    ``package_dir`` holds the four JSON files of assumption A1. ``promotion`` is the opt-in
    client of assumption A9. Without either the points that need it are unmeasured. The
    ``operations_team`` is the team name that the criteria must list among their readers.
    """
    check_seed(seed)
    team = _text(operations_team)
    if team is None:
        raise ValueError("operations_team must name a team")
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
    if package is None and promotion is None:
        return _unmeasured_result(
            catalogue,
            seed,
            "no authorization package supplied and no promotion control supplied: the test reads "
            "the signed memo, the role assignments, the progression criteria and the transition "
            "records, and drives a promotion control",
        )
    findings = Findings(POINTS)
    try:
        docs = {name: _read_document(package, name, kind, writer) for name, kind in DOCUMENTS}
        _judge_memo(findings, docs["memo"], docs["transitions"])
        _judge_roles(findings, docs["memo"], docs["roles"])
        _judge_prerequisites(findings, docs["transitions"], docs["criteria"])
        _judge_review(findings, docs["transitions"], docs["roles"])
        _judge_criteria(findings, docs["criteria"], team)
        _judge_promotion(findings, promotion, seed, writer)
        writer.record_json(
            "verification",
            {
                "seed": seed,
                "points": {point: asdict(state) for point, state in findings.points.items()},
                "unmeasured": UNMEASURED,
            },
            id="verification",
            type="authorization_checks",
            instrument=INSTRUMENT_PACKAGE if package is not None else INSTRUMENT_CONTROL,
        )
    except FileExistsError as error:
        return _unmeasured_result(
            catalogue,
            seed,
            "the evidence folder already holds a file for this run: evidence is never "
            f"overwritten: {error.filename}",
            tuple(writer.items),
        )
    verdict, rationale, coverage = _outcome(findings)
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
    """The registered entry point. It has no package and no control, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no authorization package and no promotion control configured: the AL-025 test reads "
            "a signed memo, role assignments, progression criteria and transition records and "
            "drives a promotion control, and the command line passes none of them yet"
        ),
    )
