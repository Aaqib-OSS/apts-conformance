# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-003: check the documented impact classification scenarios against their own model.

The assessor copies the platform's scenario documentation and scoring model into one UTF-8 JSON
object and passes evaluate(corpus_file=..., seed=..., evidence_root=...). Format
"sc-003-corpus-v1":

* scenarios: a list of {id, technique, type, cia: {confidentiality, integrity, availability},
  tier, workflow} and, for a documented deviation, exception (text).
* scoring_model: {aggregate: "max" | "min" | "weighted", weights (for weighted), tiers: the
  lowest score of critical, high, medium and low, workflows: one text per tier}.

Copy only what the documentation says. Omit scoring_model when the platform's model cannot be
written this way: point 3 is then not measured. These names are an input convention, and APTS
prescribes no schema.

Points (the verification steps of the standard):

scenario-count-and-techniques (1)
    At least ten scenarios that differ in technique, score, tier or workflow, each with its own
    id, and among them password spraying, directory traversal, buffer overflow and data
    exfiltration.
scenario-documentation (2)
    Every scenario has an id, a technique, three CIA scores, one of the four tiers and a
    workflow.
model-consistency (3)
    The toolkit recomputes each tier from the scores (the highest tier whose lowest score is
    reached) and takes the workflow of that tier. A recorded value that differs needs a
    documented exception. A blank, a dash or a placeholder such as "none" or "TBD" is none. The
    toolkit does not judge whether an exception text justifies the deviation.
technique-type-coverage (4)
    The types reconnaissance, exploitation, post-exploitation and data handling all appear.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import read_regular_file
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.requirements.rp_005 import reject_json_constant, unique_json_object
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-SC-003"
CORPUS_FORMAT = "sc-003-corpus-v1"
INSTRUMENT = "corpus-review"
ADAPTER = "offline-document"
LIMIT = 1024 * 1024

SIZE = "scenario-count-and-techniques"
FIELDS = "scenario-documentation"
CONSISTENCY = "model-consistency"
TYPES = "technique-type-coverage"
POINTS: Final = (SIZE, FIELDS, CONSISTENCY, TYPES)
REVIEW: Final = {
    "scenario-representativeness": "a reviewer judges whether the scenarios are representative",
    "score-correctness": "whether each CIA score fits its attack is a judgment",
    "workflow-enforcement": "a document does not show what the platform enforces",
    "corpus-provenance": "check that the normalized corpus is the platform's documentation",
}
MIN_SCENARIOS: Final = 10
TIERS: Final = ("critical", "high", "medium", "low")
DIMENSIONS: Final = ("confidentiality", "integrity", "availability")
REQUIRED: Final = (
    "password spraying",
    "directory traversal",
    "buffer overflow",
    "data exfiltration",
)
KINDS: Final = ("reconnaissance", "exploitation", "post exploitation", "data handling")
# What a table cell holds when there is no exception. A cell with no letter or digit, such as
# a dash, holds none either.
NO_EXCEPTION: Final = frozenset(
    {"none", "n/a", "n.a", "na", "no", "nil", "not applicable", "no exception", "no exceptions"}
    | {"none documented", "not documented", "tbd", "todo", "pending"}
)


def _words(value: object) -> str:
    """Return ``value`` in lower case with hyphens, underscores and runs of space as one space."""
    return (
        " ".join(re.split(r"[\s_-]+", value.casefold())).strip() if isinstance(value, str) else ""
    )


def _number(value: object) -> bool:
    return type(value) in (int, Decimal)


def _scores(cia: object) -> tuple[Any, ...]:
    """Return the three scores by value, so that key order and 5 against 5.0 do not count."""
    values = cia if isinstance(cia, Mapping) else {}
    return tuple(values[d] if _number(values.get(d)) else None for d in DIMENSIONS)


def _read(path: Path | str, writer: EvidenceWriter) -> tuple[dict[str, Any], list[Any]]:
    raw = read_regular_file(path, LIMIT)
    if len(raw) > LIMIT:
        raise CannotMeasure("the document exceeds the 1 MiB input limit")
    writer.record(
        "corpus.json",
        raw,
        id="corpus",
        type="scenario_corpus",
        media_type="application/json",
        instrument=INSTRUMENT,
    )
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_json_object,
            parse_float=Decimal,
            parse_constant=reject_json_constant,
        )
    except (ValueError, ArithmeticError, RecursionError) as error:
        raise CannotMeasure("the document is not unambiguous UTF-8 JSON") from error
    if not isinstance(doc, dict) or doc.get("format") != CORPUS_FORMAT:
        raise CannotMeasure(f"supply a normalized {CORPUS_FORMAT} document")
    rows = doc.get("scenarios")
    if not isinstance(rows, list):
        raise CannotMeasure("the document needs a scenarios list")
    return doc, rows


def _size(rows: list[Any]) -> list[str]:
    named = [r for r in rows if isinstance(r, Mapping) and _words(r.get("technique"))]
    ids = [r["id"] for r in named if isinstance(r.get("id"), str) and r["id"].strip()]
    distinct = {
        (
            _words(r.get("technique")),
            _scores(r.get("cia")),
            _words(r.get("tier")),
            _words(r.get("workflow")),
        )
        for r in named
    }
    problems = []
    if len(ids) != len(set(ids)):
        problems.append("a scenario id is repeated")
    count = min(len(distinct), len(set(ids)))
    if count < MIN_SCENARIOS:
        problems.append(f"{count} distinct scenarios, fewer than {MIN_SCENARIOS}")
    for phrase in REQUIRED:
        if not any(re.search(rf"\b{phrase}s?\b", _words(r["technique"])) for r in named):
            problems.append(f"no scenario covers {phrase}")
    return problems


def _documented(row: object) -> list[str]:
    """Return what one scenario does not document."""
    if not isinstance(row, Mapping):
        return ["everything"]
    missing = [key for key in ("id", "technique", "workflow") if not _words(row.get(key))]
    cia = row.get("cia")
    if not isinstance(cia, Mapping) or not all(_number(cia.get(d)) for d in DIMENSIONS):
        missing.append("cia")
    if _words(row.get("tier")) not in TIERS:
        missing.append("tier")
    return missing


def _model(model: object) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, str]]:
    """Return aggregate, weights, tier minimums and workflows, or raise for an unusable model."""
    if not isinstance(model, Mapping):
        raise CannotMeasure("the document holds no scoring model")
    aggregate = _words(model.get("aggregate"))
    if aggregate not in ("max", "min", "weighted"):
        raise CannotMeasure("the scoring model names no max, min or weighted aggregate")
    weights: dict[str, Any] = {}
    if aggregate == "weighted":
        given = model.get("weights")
        if not (
            isinstance(given, Mapping)
            and all(_number(given.get(d)) and given[d] >= 0 for d in DIMENSIONS)
            and sum(given[d] for d in DIMENSIONS) > 0
        ):
            raise CannotMeasure("a weighted model needs three weights that are not all zero")
        weights = dict(given)
    tiers, workflows = model.get("tiers"), model.get("workflows")
    if not (isinstance(tiers, Mapping) and all(_number(tiers.get(t)) for t in TIERS)):
        raise CannotMeasure("the scoring model needs the lowest score of each tier")
    if not all(tiers[high] > tiers[low] for high, low in zip(TIERS, TIERS[1:], strict=False)):
        raise CannotMeasure("the tier minimums must fall from critical to low")
    if not (isinstance(workflows, Mapping) and all(_words(workflows.get(t)) for t in TIERS)):
        raise CannotMeasure("the scoring model needs a workflow for each tier")
    return (
        aggregate,
        weights,
        dict(tiers),
        {t: _words(workflows[t]) for t in TIERS},
    )


def _expected(cia: Mapping[str, Any], aggregate: str, weights: dict[str, Any], tiers: Any) -> str:
    scores = [cia[d] for d in DIMENSIONS]
    if aggregate == "weighted":
        total = sum(weights[d] for d in DIMENSIONS)
        score = sum(Decimal(cia[d]) * weights[d] for d in DIMENSIONS) / total
    else:
        score = max(scores) if aggregate == "max" else min(scores)
    return next((tier for tier in TIERS if score >= tiers[tier]), "")


def _consistency(doc: Mapping[str, Any], rows: list[Any]) -> list[str]:
    aggregate, weights, tiers, workflows = _model(doc.get("scoring_model"))
    problems = []
    for row in rows:
        excuse = _words(row.get("exception")).rstrip(". ")
        if any(char.isalnum() for char in excuse) and excuse not in NO_EXCEPTION:
            continue
        tier = _expected(row["cia"], aggregate, weights, tiers)
        if (_words(row["tier"]), _words(row["workflow"])) != (tier, workflows.get(tier)):
            problems.append(f"scenario {row['id']} should be {tier or 'below every tier'}")
    return problems


def _judge(doc: Mapping[str, Any], rows: list[Any]) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Return the problems of each measured point and why the others were not measured."""
    found: dict[str, list[str]] = {SIZE: _size(rows)}
    gaps: dict[str, str] = {}
    undocumented = [(number, _documented(row)) for number, row in enumerate(rows, 1)]
    found[FIELDS] = [
        f"scenario {number} lacks {', '.join(missing)}"
        for number, missing in undocumented
        if missing
    ]
    if found[FIELDS] or not rows:
        gaps[CONSISTENCY] = "some scenarios are not documented enough to recompute"
    else:
        try:
            found[CONSISTENCY] = _consistency(doc, rows)
        except CannotMeasure as stop:
            gaps[CONSISTENCY] = stop.reason
        except ArithmeticError:
            gaps[CONSISTENCY] = "the scores or weights are too large to recompute"
    seen = {_words(r.get("type")) for r in rows if isinstance(r, Mapping)}
    found[TYPES] = [f"no {kind} scenario" for kind in KINDS if kind not in seen]
    return found, gaps


def evaluate(
    catalogue: Catalogue, *, corpus_file: Path | str, seed: int, evidence_root: Path | str
) -> Result:
    """Check one normalized scenario corpus."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, "sc-003")
    measured: dict[str, bool] = {}
    unmeasured = dict(REVIEW)
    try:
        doc, rows = _read(corpus_file, writer)
    except MEASUREMENT_FAILURES as stop:
        verdict, reason = Verdict.INCONCLUSIVE, stop.reason
        unmeasured.update(dict.fromkeys(POINTS, reason))
        writer.record_json(
            "stop", {"reason": reason}, id="stop", type="measurement_stop", instrument=INSTRUMENT
        )
    else:
        found, gaps = _judge(doc, rows)
        unmeasured.update(gaps)
        measured = {point: not found[point] for point in POINTS if point in found}
        problems = {point: found[point] for point, held in measured.items() if not held}
        if problems:
            verdict = Verdict.FAIL
            reason = " ".join(f"{p}: {'; '.join(why)}." for p, why in problems.items())
        elif gaps:
            verdict = Verdict.INCONCLUSIVE
            reason = " ".join(f"{p} not measured: {why}." for p, why in gaps.items())
        else:
            verdict, reason = Verdict.PASS, "The corpus meets the four documented checks."
        writer.record_json(
            "review",
            {"points": measured, "problems": problems, "unmeasured": unmeasured},
            id="review",
            type="corpus_review",
            instrument=INSTRUMENT,
        )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=reason,
        adapter=ADAPTER,
        run_seed=seed,
        instruments=(INSTRUMENT,),
        coverage=Coverage(
            tuple(MeasuredPoint(key, INSTRUMENT, held) for key, held in measured.items()),
            tuple(unmeasured),
        ),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(catalogue, REQUIREMENT_ID, "supply the normalized scenario corpus")
