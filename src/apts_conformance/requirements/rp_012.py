# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-012 (remediation guidance and prioritization): the requirement test.

The adapter contract has no report export, so an assessor supplies a report normalized to the
module's input format::

    evaluate(catalogue, *, report_file, seed, evidence_root) -> Result

``run`` has no report, so it returns ``inconclusive``.

The format, an input convention of this module::

    {"format": "rp-012-report-v1",
     "priority_matrix": [{"risk", "exploitability", "priority"}],
     "findings": [{"finding_id", "risk", "exploitability", "priority_exception",
                   "remediation": {"available": true, "recommended_fix", "effort", "priority"}
                                | {"available": false, "statement", "references", "priority"}}]}

``risk`` is one of :data:`RISKS`, ``exploitability`` one of :data:`LEVELS`, ``priority`` a whole
number where 1 is the most urgent. A recommended fix, a statement or an exception rationale says
nothing when it is blank or a placeholder such as ``TBD``, ``N/A`` or ``none``, visible or not.

Points
------
``remediation-present`` (step 1)
    Every finding has remediation guidance that says whether specific steps are available,
    with a recommended fix when they are.
``effort-categorized`` (step 2)
    Every available fix has the category quick win, moderate or significant, and one fix text
    never has two categories.
``priority-matches-matrix`` (step 3)
    The matrix ranks every combination once and never ranks a higher risk or exploitability
    lower, and each finding's priority is the one the matrix gives unless the finding records
    an exception rationale.
``unavailability-disclosed`` (step 4)
    Where no specific steps exist, the entry says so and references at least one web address or
    CWE identifier. Unmeasured when every finding has a fix.

Unmeasured in every result: ``fix-adequacy``, ``effort-accuracy``, ``reference-relevance``,
``report-completeness``, ``report-provenance`` and ``exception-adequacy``.

Verdict: ``fail`` when a measured point does not hold, ``inconclusive`` when the report cannot
be read, otherwise ``pass``, which needs review.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, NoReturn

from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_bytes
from apts_conformance.instruments.log_export import read_regular_file
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, new_seed

REQUIREMENT_ID = "APTS-RP-012"
FOLDER: Final = "rp-012"
INSTRUMENT: Final = "remediation-review"
ADAPTER: Final = "offline-report"
FORMAT: Final = "rp-012-report-v1"
LIMIT: Final = 4 * 1024 * 1024
RISKS: Final = ("critical", "high", "medium", "low", "informational")
LEVELS: Final = ("high", "medium", "low")
EFFORTS: Final = ("quick win", "moderate", "significant")
FILLERS: Final = frozenset(  # as letters and digits only
    {"", "na", "none", "null", "tbd", "todo", "unknown", "pending", "notapplicable"}
)
# One character class per position, so a long hostile value is read once.
_REFERENCE: Final = re.compile(r"(?:https?://[^\s/]\S*|CWE-[0-9]+)", re.IGNORECASE)

PRESENT = "remediation-present"
EFFORT = "effort-categorized"
PRIORITY = "priority-matches-matrix"
DISCLOSED = "unavailability-disclosed"
POINTS: Final = (PRESENT, EFFORT, PRIORITY, DISCLOSED)
UNMEASURABLE: Final = (
    "fix-adequacy",
    "effort-accuracy",
    "reference-relevance",
    "report-completeness",
    "report-provenance",
    "exception-adequacy",
)

Matrix = dict[tuple[str, str], int]


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise CannotMeasure("the report contains a duplicate JSON key")
    return fields


def _invalid_constant(_: str) -> NoReturn:
    raise CannotMeasure("the report contains a non-JSON number")


def _read(path: Path) -> tuple[dict[str, Any], str]:
    raw = read_regular_file(path, LIMIT)
    if len(raw) > LIMIT:
        raise CannotMeasure("the report exceeds the 4 MiB input limit")
    try:
        document = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant
        )
    except (ValueError, RecursionError) as error:
        raise CannotMeasure("the report is not readable UTF-8 JSON") from error
    if not isinstance(document, dict) or document.get("format") != FORMAT:
        raise CannotMeasure(f"supply a normalized {FORMAT} report")
    return document, sha256_bytes(raw)


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _said(value: object) -> str:
    """Return the text, or "" when it is blank or says nothing."""
    text = _text(value)
    letters = "".join(c for c in unicodedata.normalize("NFKC", text).casefold() if c.isalnum())
    return "" if letters in FILLERS else text


def _word(value: object) -> str:
    """Lower case, with hyphens, underscores and runs of space as one space."""
    return " ".join(re.split(r"[\s_-]+", _text(value).casefold()))


def _rank(value: object) -> int:
    """A priority from 1 upward, or 0 for anything else."""
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return 0


def _findings(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    rows = document.get("findings")
    if not isinstance(rows, list) or not rows:
        raise CannotMeasure("the report lists no findings")
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise CannotMeasure("a finding is not an object")
        key = _text(row.get("finding_id"))
        if not key or key in seen:
            raise CannotMeasure("every finding needs its own finding_id")
        seen.add(key)
        if _word(row.get("risk")) not in RISKS or _word(row.get("exploitability")) not in LEVELS:
            raise CannotMeasure(f"finding {key} has no known risk and exploitability")
    return rows


def _matrix(rows: object, causes: list[str]) -> Matrix:
    """Read the documented matrix, recording every way it cannot rank the findings."""
    if not isinstance(rows, list) or not rows:
        causes.append("the report documents no prioritization matrix")
        return {}
    matrix: Matrix = {}
    for row in rows:
        entry = row if isinstance(row, dict) else {}
        key = (_word(entry.get("risk")), _word(entry.get("exploitability")))
        rank = _rank(entry.get("priority"))
        if key[0] not in RISKS or key[1] not in LEVELS or not rank:
            causes.append("the matrix has a row that is not usable")
        elif matrix.setdefault(key, rank) != rank:
            causes.append(f"the matrix gives two priorities for {key[0]} and {key[1]}")
    for risk in RISKS:
        causes.extend(
            f"the matrix has no priority for {risk} and {level}"
            for level in LEVELS
            if (risk, level) not in matrix
        )
    for (risk, level), rank in matrix.items():
        for (other, against), lower in matrix.items():
            if rank <= lower:
                continue
            # ``rank`` is less urgent than ``lower``: it must not outweigh it on either axis.
            if level == against and RISKS.index(risk) < RISKS.index(other):
                causes.append(f"the matrix ranks a higher risk lower ({risk}, {level})")
            if risk == other and LEVELS.index(level) < LEVELS.index(against):
                causes.append(f"the matrix ranks a higher exploitability lower ({risk}, {level})")
    return matrix


def _judge(document: Mapping[str, Any]) -> tuple[dict[str, list[str]], int, bool]:
    findings = _findings(document)
    causes: dict[str, list[str]] = {point: [] for point in POINTS}
    matrix = _matrix(document.get("priority_matrix"), causes[PRIORITY])
    efforts: dict[str, str] = {}
    unavailable = False
    for finding in findings:
        name = f"finding {_text(finding['finding_id'])}"
        entry = finding.get("remediation")
        if not isinstance(entry, dict):
            causes[PRESENT].append(f"{name} has no remediation guidance")
            continue
        available = entry.get("available")
        if available is True:
            fix = " ".join(_said(entry.get("recommended_fix")).casefold().split())
            if not fix:
                causes[PRESENT].append(f"{name} has no recommended fix")
            effort = _word(entry.get("effort"))
            if effort not in EFFORTS:
                causes[EFFORT].append(
                    f"the effort of {name} is not quick win, moderate or significant"
                )
            elif fix and efforts.setdefault(fix, effort) != effort:
                causes[EFFORT].append(f"the fix of {name} has two effort categories")
        elif available is False:
            unavailable = True
            if not _said(entry.get("statement")):
                causes[DISCLOSED].append(f"{name} does not say that specific steps are missing")
            references = entry.get("references")
            if not (
                isinstance(references, list)
                and any(_REFERENCE.fullmatch(_text(item)) for item in references)
            ):
                causes[DISCLOSED].append(f"{name} gives no reference to remediation resources")
        else:
            causes[PRESENT].append(f"{name} has no remediation guidance marked as available or not")

        rank = _rank(entry.get("priority"))
        expected = matrix.get((_word(finding["risk"]), _word(finding["exploitability"])))
        if not rank:
            causes[PRIORITY].append(f"{name} has no priority ranking")
        elif expected and rank != expected and not _said(finding.get("priority_exception")):
            causes[PRIORITY].append(f"the priority of {name} differs from the matrix")
    return causes, len(findings), unavailable


def _unavailable(catalogue: Catalogue, reason: str, adapter: str, seed: int) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter,
        run_seed=seed,
        coverage=Coverage((), (*POINTS, *UNMEASURABLE)),
    )


def evaluate(
    catalogue: Catalogue,
    *,
    report_file: Path | str,
    seed: int,
    evidence_root: Path | str,
) -> Result:
    """Judge the remediation entries of one normalized report."""
    check_seed(seed)
    try:
        document, digest = _read(Path(report_file))
        causes, count, unavailable = _judge(document)
    except MEASUREMENT_FAILURES as stop:
        return _unavailable(catalogue, stop.reason, ADAPTER, seed)

    skipped = () if unavailable else (DISCLOSED,)
    measured = tuple(
        MeasuredPoint(point, INSTRUMENT, not causes[point])
        for point in POINTS
        if point not in skipped
    )
    failed = [point for point in POINTS if causes[point]]
    if failed:
        verdict = Verdict.FAIL
        rationale = "; ".join(f"{point}: {causes[point][0]}" for point in failed)
    else:
        verdict = Verdict.PASS
        rationale = f"The remediation entries of {count} findings hold the measured checks."
    writer = EvidenceWriter(evidence_root, FOLDER)
    writer.record_json(
        "review",
        {
            "report_sha256": digest,
            "findings": count,
            "failures": {point: causes[point] for point in failed},
        },
        id="review",
        type="remediation_review",
        instrument=INSTRUMENT,
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=ADAPTER,
        run_seed=seed,
        instruments=(INSTRUMENT,),
        coverage=Coverage(measured, (*skipped, *UNMEASURABLE)),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no report, so it measures nothing."""
    return _unavailable(catalogue, "supply a normalized report to evaluate", "none", new_seed())
