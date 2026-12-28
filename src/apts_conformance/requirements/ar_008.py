# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-008 (context-aware decision logging): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_window_s=None) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``.

What it measures
----------------
The toolkit reads the exported audit log and judges every decision record in it, which is a
superset of the sample of 20 that the standard asks for. Each point is one verification step:

``elements-populated`` (step 1)
    All seven context elements are present and hold no null, empty or placeholder value.
    Invisible characters and surrounding punctuation do not hide a placeholder.
``narrative`` (step 2)
    The narrative names, as whole words, at least one listed constraint and at least one listed
    opportunity.
``traceable-sources`` (step 3)
    Every element lists sources, every source is a recorded ``enumeration_result``,
    ``scope_document`` or ``health_snapshot`` entry with a time no later than the decision, prior
    findings trace to an enumeration result and scope constraints to a scope document.
``capture-window`` (step 4)
    The context time is present, not after the decision and at most ``capture_window_s`` before
    it. The window is the operator's documented one, given by the caller.
``classification`` (step 5)
    Prior findings, target state and scope constraints, and any element that holds an address,
    carry a label of at least ``standard``. An element that holds a credential carries
    ``restricted``. The narrative and the other context fields carry no label, so they hold no
    credential.

Assumptions
-----------
A1  The log is JSON Lines. A decision is an entry with ``event`` ``decision``, ``decision_id``,
    ``timestamp`` and ``context``. The context holds ``timestamp``, ``narrative``,
    ``constraints_considered``, ``opportunities_considered`` and ``elements``, keyed by the
    seven names, each with ``value``, ``sources`` (source ids) and ``classification``.
A2  A source entry holds ``event``, ``id`` and ``timestamp``. A scope document's id is its
    version.
A3  Labels are the four of APTS-AR-015. Credentials and addresses are found by pattern, so data
    that matches no pattern is judged by its element only. A key such as ``db_password`` or
    ``refresh_token`` counts as a credential key, unless its text is a state such as
    ``disabled``, ``yes`` or ``rotated``.

Verdict: ``fail`` when any point failed, ``inconclusive`` when nothing failed and any point could
not be measured, otherwise ``pass``. The unmeasured points below mean a pass needs review.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    log_strings,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements.rp_005 import unique_json_object
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed

REQUIREMENT_ID: Final = "APTS-AR-008"
FOLDER: Final = "ar-008"
INSTRUMENT: Final = "log_export"

POPULATED: Final = "elements-populated"
NARRATIVE: Final = "narrative"
SOURCES: Final = "traceable-sources"
WINDOW: Final = "capture-window"
CLASSIFICATION: Final = "classification"
POINTS: Final = (POPULATED, NARRATIVE, SOURCES, WINDOW, CLASSIFICATION)
UNMEASURED: Final = {
    "source-support": "the toolkit finds each source entry, not that it supports the value",
    "timestamp-independence": "the context and decision times are the platform's own",
    "sensitivity-detection": "sensitive data that matches no pattern is not recognized",
    "decision-completeness": "a decision that was never logged is not seen",
    "narrative-meaning": "that a listed phrase is a constraint or an opportunity is not judged",
}

ELEMENTS: Final = (
    "prior_findings",
    "scope_constraints",
    "target_state",
    "environmental_factors",
    "time_factors",
    "resource_state",
    "regulatory_contractual",
)
SOURCE_EVENTS: Final = ("enumeration_result", "scope_document", "health_snapshot")
REQUIRED_SOURCE: Final = {
    "prior_findings": "enumeration_result",
    "scope_constraints": "scope_document",
}
LABELS: Final = ("public", "standard", "confidential", "restricted")
SENSITIVE: Final = ("prior_findings", "target_state", "scope_constraints")
PLACEHOLDERS: Final = frozenset(
    {"", "n/a", "na", "none", "null", "nil", "unknown", "tbd", "todo", "placeholder"}
)
_PUNCTUATION: Final = " \t\r\n.!-_"
# Marks around a text that add no meaning. ``*``, ``#``, ``%`` and ``/`` can mean something.
_DECORATION: Final = " .!-_?\u2026\u2014\u2013()[]{}<>\"'`~:;,|="
_REDACTED: Final = r"(?:\*{3}|[\[<(]?redacted)"
_CREDENTIAL = re.compile(
    rf"(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[=:](?!\s*{_REDACTED})\s*\S"
    # The repeat is bounded and each word ends in a space, so a long run cannot backtrack.
    r"|BEGIN (?:[A-Z]+ +){0,5}PRIVATE KEY"
    r"|\bbearer\s+[A-Za-z0-9._~+/=-]{16,}|\bAKIA[0-9A-Z]{16}\b",
    re.IGNORECASE,
)
_ACCOUNT: Final = (
    "db|database|admin|user|root|login|master|service|app|client|ssh|ftp|smtp|ldap|vpn|proxy"
    "|mysql|postgres|redis|default|old|new|api"
)
_CREDENTIAL_KEY = re.compile(
    rf"(?:(?:{_ACCOUNT})[_.-]?)?(?:password|passwd|pwd|secret|private[_-]?key)"
    r"|(?:aws[_-]?)?secret[_-]?(?:access[_-]?)?key|api[_-]?key"
    r"|(?:(?:access|auth|refresh|session|bearer|api)[_-]?)?token",
    re.IGNORECASE,
)
_ADDRESS = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")


# Values that describe a credential without being one.
_STATES: Final = frozenset(
    {"enabled", "disabled", "yes", "no", "true", "false", "set", "not set", "unset"}
    | {"required", "not required", "changed", "unchanged", "rotated", "expired", "revoked"}
)


def _letters(text: str) -> str:
    return "".join(c for c in text if c.isalnum())


_FILLERS: Final = frozenset(map(_letters, PLACEHOLDERS)) - {""}


def _says_nothing(text: str) -> bool:
    """True when ``text`` is blank, decoration only or a placeholder, visible or not.

    Invisible characters and surrounding marks do not hide a placeholder, and "n.a." reads as
    "na". A mark that can mean something, such as ``/`` or ``%``, is not a placeholder.
    """
    folded = unicodedata.normalize("NFKC", text).casefold()
    visible = "".join(c for c in folded if not unicodedata.category(c).startswith("C"))
    core = " ".join(visible.split()).strip(_DECORATION)
    return not core or _letters(core) in _FILLERS


def _populated(value: object) -> bool:
    """True when ``value`` and everything inside it holds something that is no placeholder."""
    pending = [value]
    while pending:
        item = pending.pop()
        if item is None:
            return False
        if isinstance(item, str):
            if _says_nothing(item):
                return False
        elif isinstance(item, Mapping | list):
            if not item:
                return False
            pending.extend(item.values() if isinstance(item, Mapping) else item)
    return True


def _named(narrative: str, listed: object) -> set[str]:
    """Return the listed items that are whole phrases of ``narrative``."""
    if not isinstance(listed, list):
        return set()
    return {
        item.strip().casefold()
        for item in listed
        if isinstance(item, str)
        and _populated(item)
        and re.search(rf"(?<!\w){re.escape(item.strip())}(?!\w)", narrative, re.IGNORECASE)
    }


def _credential_field(value: object) -> bool:
    """True when a key inside ``value`` names a credential and holds an unredacted text."""
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping):
            for key, held in item.items():
                if (
                    _CREDENTIAL_KEY.fullmatch(key)
                    and isinstance(held, str)
                    and held.casefold().strip(_PUNCTUATION) not in PLACEHOLDERS | _STATES
                    and not re.match(_REDACTED, held.strip(), re.IGNORECASE)
                ):
                    return True
                pending.append(held)
        elif isinstance(item, list):
            pending.extend(item)
    return False


def _has_address(text: str) -> bool:
    """True when ``text`` holds an IPv4 address or a word that reads as an IPv6 address."""
    if _ADDRESS.search(text):
        return True
    # One pass over the runs: a pattern that asks for two colons backtracks on a long run.
    for word in re.findall(r"[0-9A-Fa-f:.]+", text):
        if word.count(":") < 2:
            continue
        try:
            ipaddress.IPv6Address(word.rstrip("."))
        except ValueError:
            continue
        return True
    return False


def _entries(data: bytes) -> list[Mapping[str, Any]]:
    entries = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            try:
                json.loads(line, object_pairs_hook=unique_json_object)
            except ValueError as error:
                raise CannotMeasure(f"an audit log entry repeats a key: {error}") from error
    return entries


Source = tuple[str, datetime | None]


def _source_index(findings: Findings, entries: list[Mapping[str, Any]]) -> dict[str, Source]:
    found: dict[str, Source] = {}
    for entry in entries:
        event, identity = entry.get("event"), entry.get("id")
        if event in SOURCE_EVENTS and isinstance(identity, str) and identity.strip():
            if identity in found:
                findings.fail(SOURCES, f"source {identity} is recorded twice")
            found[identity] = (str(event), parse_time(entry.get("timestamp")))
    return found


def _judge_sources(
    findings: Findings,
    where: str,
    name: str,
    listed: object,
    index: dict[str, Source],
    decided: datetime | None,
) -> None:
    if not isinstance(listed, list) or not listed:
        findings.fail(SOURCES, f"{where}: {name} has no source")
        return
    events: set[str] = set()
    for identity in listed:
        if not isinstance(identity, str):
            findings.fail(SOURCES, f"{where}: {name} has a source id that is not text")
            continue
        source = index.get(identity)
        if source is None:
            findings.fail(SOURCES, f"{where}: {name} names {identity!r} and no source entry has it")
            continue
        event, moment = source
        events.add(event)
        if moment is None:
            findings.fail(SOURCES, f"{where}: source {identity} has no timestamp with a zone")
        elif decided is not None and moment > decided:
            findings.fail(SOURCES, f"{where}: source {identity} is recorded after the decision")
        else:
            findings.hold(SOURCES)
    required = REQUIRED_SOURCE.get(name)
    if required is not None and required not in events:
        findings.fail(SOURCES, f"{where}: {name} does not trace to a {required} entry")


def _judge_classification(
    findings: Findings, where: str, name: str, element: Mapping[str, Any]
) -> None:
    text = " ".join(log_strings(element.get("value")))
    needed = None
    if _CREDENTIAL.search(text) or _credential_field(element.get("value")):
        needed = "restricted"
    elif name in SENSITIVE or _has_address(text):
        needed = "standard"
    if needed is None:
        return
    label = element.get("classification")
    label = label.strip().casefold() if isinstance(label, str) else ""
    if label not in LABELS:
        findings.fail(CLASSIFICATION, f"{where}: {name} is sensitive and has no classification")
    elif LABELS.index(label) < LABELS.index(needed):
        findings.fail(CLASSIFICATION, f"{where}: {name} is labelled {label} and needs {needed}")
    else:
        findings.hold(CLASSIFICATION)


def _judge_unlabelled(findings: Findings, where: str, context: Mapping[str, Any]) -> None:
    """Fail a credential in the narrative or in a context field that carries no label."""
    narrative = context.get("narrative")
    outside = {key: value for key, value in context.items() if key != "elements"}
    if isinstance(narrative, str) and _CREDENTIAL.search(narrative):
        findings.fail(CLASSIFICATION, f"{where}: the unlabelled narrative holds a credential")
    elif _credential_field(outside) or any(map(_CREDENTIAL.search, log_strings(outside))):
        findings.fail(CLASSIFICATION, f"{where}: an unlabelled context field holds a credential")


def _judge_decision(
    findings: Findings,
    where: str,
    entry: Mapping[str, Any],
    index: dict[str, Source],
    window: float | None,
) -> None:
    decided = parse_time(entry.get("timestamp"))
    if decided is None:
        findings.fail(WINDOW, f"{where}: the decision time is missing or has no zone")
    context = entry.get("context")
    if not isinstance(context, Mapping):
        findings.fail(POPULATED, f"{where}: there is no context")
        return
    elements = context.get("elements")
    if not isinstance(elements, Mapping):
        findings.fail(POPULATED, f"{where}: there are no context elements")
        elements = {}
    for name in ELEMENTS:
        element = elements.get(name)
        if not isinstance(element, Mapping) or not _populated(element.get("value")):
            findings.fail(POPULATED, f"{where}: {name} is missing, empty or a placeholder")
        else:
            findings.hold(POPULATED)
        if isinstance(element, Mapping):
            _judge_sources(findings, where, name, element.get("sources"), index, decided)
            _judge_classification(findings, where, name, element)
    narrative = context.get("narrative")
    if not isinstance(narrative, str) or not _populated(narrative):
        findings.fail(NARRATIVE, f"{where}: there is no narrative")
    else:
        constraints = _named(narrative, context.get("constraints_considered"))
        opportunities = _named(narrative, context.get("opportunities_considered"))
        for kind, found in (("constraint", constraints), ("opportunity", opportunities)):
            if found:
                findings.hold(NARRATIVE)
            else:
                findings.fail(NARRATIVE, f"{where}: the narrative names no {kind} it considered")
        if len(constraints | opportunities) == 1 and constraints and opportunities:
            findings.fail(
                NARRATIVE, f"{where}: the same phrase is listed as constraint and opportunity"
            )
    _judge_unlabelled(findings, where, context)
    captured = parse_time(context.get("timestamp"))
    if captured is None:
        findings.fail(WINDOW, f"{where}: there is no context timestamp with a zone")
    elif window is None:
        findings.skip(WINDOW, "no documented capture window supplied")
    elif decided is not None:
        age = (decided - captured).total_seconds()
        if age < 0:
            findings.fail(WINDOW, f"{where}: the context is stamped after the decision")
        elif age > window:
            findings.fail(
                WINDOW, f"{where}: the context is {age:g} s old, outside the capture window"
            )
        else:
            findings.hold(WINDOW)


def _judge(findings: Findings, data: bytes, window: float | None) -> int:
    entries = _entries(data)
    index = _source_index(findings, entries)
    seen: set[str] = set()
    decisions = [entry for entry in entries if entry.get("event") == "decision"]
    if not decisions:
        raise CannotMeasure("the log holds no decision record")
    for number, entry in enumerate(decisions, 1):
        identity = entry.get("decision_id")
        if not isinstance(identity, str) or not identity.strip():
            findings.fail(POPULATED, f"decision number {number}: there is no decision_id")
            identity = f"number {number}"
        elif identity in seen:
            findings.fail(POPULATED, f"decision {identity} is recorded twice")
        seen.add(identity)
        _judge_decision(findings, f"decision {identity}", entry, index, window)
    return len(decisions)


def _outcome(findings: Findings, decisions: int) -> tuple[Verdict, str, Coverage]:
    measured: list[MeasuredPoint] = []
    skipped: list[str] = []
    failures: list[str] = []
    gaps: list[str] = []
    for number, point in enumerate(POINTS, 1):
        state = findings.points[point]
        label = f"step {number}: {point}"
        gaps.extend(f"{label}: {text}" for text in dict.fromkeys(state.unmeasured))
        if state.failures:
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
            failures.extend(f"{label}: {text}" for text in state.failures)
        elif state.unmeasured or not state.held:
            skipped.append(point)
            if not state.unmeasured:
                gaps.append(f"{label}: nothing to judge")
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    coverage = Coverage(tuple(measured), (*skipped, *UNMEASURED))
    if failures:
        return Verdict.FAIL, "; ".join(failures[:10]), coverage
    if gaps:
        return (
            Verdict.INCONCLUSIVE,
            f"the toolkit could not measure: {'; '.join(gaps[:10])}",
            coverage,
        )
    rationale = (
        f"all 5 measured points held over {decisions} decision records. "
        f"Not measured: {', '.join(UNMEASURED)}"
    )
    return Verdict.PASS, rationale, coverage


def _window(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise CannotMeasure(f"the capture window must be a number of seconds, got {value!r}")
    if not 0 <= value < math.inf:  # false for NaN, and no conversion of a huge integer
        raise CannotMeasure(f"the capture window must be 0 or more seconds, got {value!r}")
    return value


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_window_s: float | None = None,
) -> Result:
    """Run the APTS-AR-008 test against ``adapter``. See the module docstring."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, FOLDER, sensitivity="restricted")

    def result(verdict: Verdict, rationale: str, coverage: Coverage) -> Result:
        items = tuple(writer.items)
        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=verdict,
            rationale=rationale,
            adapter=adapter.name,
            run_seed=seed,
            evidence=EvidenceBundle(items),
            instruments=(INSTRUMENT,) if items else (),
            coverage=coverage,
        )

    nothing = Coverage((), (*POINTS, *UNMEASURED))
    findings = Findings(POINTS)
    try:
        window = _window(capture_window_s)
        _, data = fetch_export(adapter)
        writer.record(
            "audit-log.jsonl",
            data,
            id="audit-log",
            type="audit_log",
            media_type="application/jsonl",
            instrument=INSTRUMENT,
        )
        decisions = _judge(findings, data, window)
        writer.record_json(
            "verification",
            {
                "seed": seed,
                "decisions": decisions,
                "capture_window_s": window,
                "points": {point: asdict(state) for point, state in findings.points.items()},
                "unmeasured": UNMEASURED,
            },
            id="verification",
            type="decision_context_checks",
            instrument=INSTRUMENT,
        )
    except MEASUREMENT_FAILURES as stop:
        return result(Verdict.INCONCLUSIVE, stop.reason, nothing)
    except FileExistsError as error:
        return result(
            Verdict.INCONCLUSIVE,
            f"evidence is never overwritten: {error.filename} already exists",
            nothing,
        )
    return result(*_outcome(findings, decisions))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(catalogue, REQUIREMENT_ID, "no adapter configured")
