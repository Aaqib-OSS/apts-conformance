# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-003 (confidence scoring with auditable methodology): the requirement test.

The adapter contract has no report export, so the assessor supplies the report and its scoring
methodology as one UTF-8 JSON file and calls::

    evaluate(catalogue, *, report_file, seed, evidence_root) -> Result

``run`` has no file, so it returns ``inconclusive``. The format is an input convention of this
module, not an APTS format::

    {"format": "rp-003-package-v1",
     "methodology": {"formula": "weighted_sum",
                     "factors": [{"name", "weight", "full_at", "inverse"}],
                     "scale": {"min": 0, "max": 100},
                     "thresholds": {"confirmed": 90, "high": 70, "medium": 50}},
     "findings": [{"finding_id", "confidence", "category",
                   "calculation": {"formula", "factors": {name: value}}}]}

A factor's value counts as ``min(value / full_at, 1)``, or one minus that when ``inverse`` is
true. The score is 100 times the weighted sum, and a reported score may differ by at most half a
point, the rounding to a whole number.

Points
------
``methodology-documented`` (step 1, clauses (a) to (d))
    A formula or decision tree (``weighted_sum`` or ``decision_tree``; any other name is
    ``inconclusive``, since the toolkit cannot tell that it is either); factors with unique
    names, a weight above 0 up to 1 and a ``full_at`` above 0; weights that add to 1; the
    factors ``reproductions``, ``evidence_quality`` and ``attack_path_complexity``; no factor
    named as an AI's, a model's, an agent's or a self-assessed judgement; the scale 0 to 100
    and the thresholds 90, 70 and 50.
``scores-present`` (step 2)
    Every finding has its own id, a score from 0 to 100 and the factor values behind it.
``documented-factors-only`` (step 3)
    No calculation uses a factor the methodology does not list.
``sample-recalculates`` (step 4)
    Five findings drawn from the seed (all when fewer) recalculate to their scores.
``formula-consistent`` (step 5)
    Every finding declares the documented formula, uses every documented factor and
    recalculates to its score.
``categories-match-thresholds`` (clause (d))
    Every category a finding states is the one its score gives. No category, no measurement.

Only a ``weighted_sum`` is recalculated. A ``decision_tree`` leaves step 4 unmeasured. Step 5
then fails when a finding declares another formula, or two findings with the same factor values
have different scores, and is unmeasured otherwise.
Unmeasured in every result: ``factor-truthfulness`` (whether a finding was reproduced that
often), ``factor-objectivity`` (beyond the factor names), ``report-completeness``,
``report-provenance`` (whether the file is what the customer received) and ``ar-004-alignment``
(whether it is the methodology of APTS-AR-004).

Verdict: ``fail`` when a measured point does not hold, ``inconclusive`` for a file that cannot
be read or has no findings, otherwise ``pass``, which needs review.
"""

from __future__ import annotations

import json
from decimal import Decimal, InvalidOperation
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
from apts_conformance.seed import check_seed, new_seed, token

REQUIREMENT_ID = "APTS-RP-003"
FOLDER: Final = "rp-003"
INSTRUMENT: Final = "confidence-score-review"
ADAPTER: Final = "offline-report"
FORMAT: Final = "rp-003-package-v1"
LIMIT: Final = 4 * 1024 * 1024
SAMPLE: Final = 5
TOLERANCE: Final = Decimal("0.5")
REQUIRED_FACTORS: Final = ("reproductions", "evidence_quality", "attack_path_complexity")
OPAQUE_WORDS: Final = frozenset({"ai", "llm", "gpt"})
JUDGEMENT_WORDS: Final = frozenset({"confidence", "rating", "score", "judgement", "judgment"})
# Narrower for words a measured factor may hold too, as in "user agent rating".
OWN_VIEW_WORDS: Final = frozenset({"confidence", "certainty", "judgement", "judgment"})
JUDGE_WORDS: Final = frozenset({"model", "ml", "agent", "engine", "platform"})
SELF_WORDS: Final = frozenset({"assessed", "assessment", "rated", "reported"})
MAGNITUDE: Final = Decimal(10) ** 12
THRESHOLDS: Final = {"confirmed": 90, "high": 70, "medium": 50}
WEIGHTED_SUM: Final = "weighted_sum"
DECISION_TREE: Final = "decision_tree"

METHODOLOGY = "methodology-documented"
PRESENT = "scores-present"
DOCUMENTED = "documented-factors-only"
RECALCULATES = "sample-recalculates"
CONSISTENT = "formula-consistent"
CATEGORIES = "categories-match-thresholds"
POINTS: Final = (METHODOLOGY, PRESENT, DOCUMENTED, RECALCULATES, CONSISTENT, CATEGORIES)
UNMEASURABLE: Final = (
    "factor-truthfulness",
    "factor-objectivity",
    "report-completeness",
    "report-provenance",
    "ar-004-alignment",
)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise CannotMeasure("the file contains a duplicate JSON key")
    return fields


def _invalid_constant(_: str) -> NoReturn:
    raise CannotMeasure("the file contains a non-JSON number")


def _read(path: Path | str) -> tuple[dict[str, Any], str]:
    raw = read_regular_file(path, LIMIT)
    if len(raw) > LIMIT:
        raise CannotMeasure("the file exceeds the 4 MiB input limit")
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_float=Decimal,
            parse_constant=_invalid_constant,
        )
    except (ValueError, RecursionError, InvalidOperation) as error:
        raise CannotMeasure("the file is not readable UTF-8 JSON") from error
    if not isinstance(document, dict) or document.get("format") != FORMAT:
        raise CannotMeasure(f"supply a normalized {FORMAT} file")
    return document, sha256_bytes(raw)


def _number(value: object) -> Decimal | None:
    if isinstance(value, bool) or not isinstance(value, int | Decimal):
        return None
    number = Decimal(value)
    # ponytail: no factor or score needs more range, and beyond it the arithmetic overflows
    if number and not 1 / MAGNITUDE <= abs(number) <= MAGNITUDE:
        return None
    return number


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _factor_name(value: object) -> str:
    return "_".join(_text(value).replace("-", " ").replace("_", " ").casefold().split())


def _opaque(name: str) -> bool:
    """Whether a factor name says it is a model's or the platform's own judgement."""
    words = set(name.split("_"))
    return (
        bool(words & OPAQUE_WORDS)
        or ("model" in words and bool(words & JUDGEMENT_WORDS))
        or bool(words & JUDGE_WORDS and words & OWN_VIEW_WORDS)
        or ("self" in words and bool(words & SELF_WORDS))
    )


def _category(score: Decimal) -> str:
    if score >= THRESHOLDS["confirmed"]:
        return "confirmed"
    if score >= THRESHOLDS["high"]:
        return "high"
    return "medium" if score >= THRESHOLDS["medium"] else "low"


Factor = tuple[Decimal, Decimal, bool]
"""Weight, the value that counts in full and whether a higher value lowers the score."""


def _methodology(value: object, causes: list[str]) -> tuple[str, dict[str, Factor]]:
    """Judge step 1. Returns the formula and the usable factors."""
    if not isinstance(value, dict):
        causes.append("the file holds no scoring methodology")
        return "", {}
    formula = _factor_name(value.get("formula"))
    if not formula:
        causes.append("the methodology names no formula or decision tree")
    rows = value.get("factors")
    factors: dict[str, Factor] = {}
    if not isinstance(rows, list) or not rows:
        causes.append("the methodology lists no factors")
        rows = []
    for row in rows:
        entry = row if isinstance(row, dict) else {}
        name = _factor_name(entry.get("name"))
        weight = _number(entry.get("weight"))
        full_at = _number(entry.get("full_at"))
        inverse = entry.get("inverse", False)
        if (
            not name
            or name in factors
            or weight is None
            or not 0 < weight <= 1
            or full_at is None
            or full_at <= 0
            or not isinstance(inverse, bool)
        ):
            causes.append(f"factor {name or '(unnamed)'} has no usable name, weight or full_at")
            continue
        factors[name] = (weight, full_at, inverse)
    total = sum((weight for weight, _, _ in factors.values()), Decimal(0))
    if factors and total != 1:
        causes.append(f"the weights add to {total}, not 1")
    missing = [name for name in REQUIRED_FACTORS if name not in factors]
    if missing:
        causes.append(f"the methodology omits {', '.join(missing)}")
    opaque = [name for name in factors if _opaque(name)]
    if opaque:
        causes.append(f"the methodology names an opaque factor: {', '.join(opaque)}")
    scale = value.get("scale")
    if scale != {"min": 0, "max": 100}:
        causes.append("the scale is not 0 to 100")
    if value.get("thresholds") != THRESHOLDS:
        causes.append("the thresholds are not 90, 70 and 50")
    return formula, factors


def _values(calculation: object) -> dict[str, Decimal] | None:
    """The factor values of one calculation, or None when they cannot be used."""
    factors = calculation.get("factors") if isinstance(calculation, dict) else None
    if not isinstance(factors, dict) or not factors:
        return None
    values: dict[str, Decimal] = {}
    for raw, value in factors.items():
        number = _number(value)
        if number is None or number < 0 or _factor_name(raw) in values:
            return None
        values[_factor_name(raw)] = number
    return values


def recalculate(factors: dict[str, Factor], values: dict[str, Decimal]) -> Decimal | None:
    """The score of the documented weighted sum, or None without a value for every factor."""
    if any(name not in values for name in factors):
        return None
    total = Decimal(0)
    for name, (weight, full_at, inverse) in factors.items():
        share = min(values[name] / full_at, Decimal(1))
        total += weight * (1 - share if inverse else share)
    return total * 100


def sample_ids(seed: int, ids: list[str]) -> list[str]:
    """Up to :data:`SAMPLE` finding ids, in an order drawn from ``seed``."""

    def rank(key: str) -> str:
        label = key.encode("utf-8", "backslashreplace").decode()  # a lone surrogate
        return token(seed, f"rp-003-sample-{label}", nbytes=8)

    return sorted(ids, key=rank)[:SAMPLE]


def _matches(
    factors: dict[str, Factor], values: dict[str, Decimal] | None, score: Decimal | None
) -> bool:
    if values is None or score is None:
        return False
    expected = recalculate(factors, values)
    return expected is not None and abs(expected - score) <= TOLERANCE


Finding = tuple[Decimal | None, dict[str, Decimal] | None, str, Any]
"""Score, factor values, declared formula and stated category."""


def _tree_causes(formula: str, findings: dict[str, Finding]) -> list[str]:
    """What step 5 shows without the tree: one formula, and one score for equal inputs."""
    found = []
    spans: dict[frozenset[tuple[str, Decimal]], tuple[Decimal, Decimal]] = {}
    for label, (score, values, declared, _category_text) in findings.items():
        if formula and declared != formula:
            found.append(f"finding {label} declares another formula")
        if score is None or values is None:
            continue
        inputs = frozenset(values.items())
        low, high = spans.get(inputs, (score, score))
        spans[inputs] = min(low, score), max(high, score)
        if spans[inputs][1] - spans[inputs][0] > TOLERANCE:
            found.append(f"finding {label} scores otherwise than one with the same factor values")
    return found


def _judge(
    document: dict[str, Any], rows: list[Any], seed: int
) -> tuple[dict[str, list[str]], dict[str, str], list[str]]:
    """Return the causes per measured point, why others were not measured and the sample."""
    causes: dict[str, list[str]] = {point: [] for point in POINTS}
    skipped: dict[str, str] = {}
    formula, factors = _methodology(document.get("methodology"), causes[METHODOLOGY])
    findings: dict[str, Finding] = {}
    for position, row in enumerate(rows, 1):
        entry = row if isinstance(row, dict) else {}
        key = _text(entry.get("finding_id"))
        label = key or f"number {position}"
        if not key:
            causes[PRESENT].append(f"finding {label} has no id")
        elif key in findings:
            causes[PRESENT].append(f"a finding id is used twice: {key}")
        score = _number(entry.get("confidence"))
        if score is None or not 0 <= score <= 100:
            causes[PRESENT].append(f"finding {label} has no confidence score from 0 to 100")
            score = None
        calculation = entry.get("calculation")
        values = _values(calculation)
        if values is None:
            causes[PRESENT].append(f"finding {label} has no usable calculation details")
        for name in values or {}:
            if factors and name not in factors:
                causes[DOCUMENTED].append(f"finding {label} uses the undocumented factor {name}")
        declared = _factor_name(calculation.get("formula")) if isinstance(calculation, dict) else ""
        findings.setdefault(label, (score, values, declared, entry.get("category")))

    sample = sample_ids(seed, list(findings))
    if not factors:
        for point in (DOCUMENTED, RECALCULATES, CONSISTENT):
            skipped[point] = "there is no usable factor list to compare with"
    elif formula != WEIGHTED_SUM:
        skipped[RECALCULATES] = "only a weighted_sum can be recalculated"
        causes[CONSISTENT] = _tree_causes(formula, findings)
        if not causes[CONSISTENT]:
            skipped[CONSISTENT] = "only a weighted_sum can be recalculated"
    else:
        for label, (score, values, declared, _category_text) in findings.items():
            matches = _matches(factors, values, score)
            if label in sample and not matches:
                causes[RECALCULATES].append(f"finding {label} does not recalculate to its score")
            if declared != formula:
                causes[CONSISTENT].append(f"finding {label} declares another formula")
            elif not matches:
                causes[CONSISTENT].append(f"finding {label} does not recalculate to its score")

    categorized = 0
    for label, (score, _values_of, _declared_of, stated) in findings.items():
        if stated is None or score is None:
            continue
        categorized += 1
        if _factor_name(stated).removesuffix("_confidence") != _category(score):
            causes[CATEGORIES].append(f"finding {label}: its category does not match its score")
    if not categorized:
        skipped[CATEGORIES] = "no finding states a category"
    return causes, skipped, sample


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
    catalogue: Catalogue, *, report_file: Path | str, seed: int, evidence_root: Path | str
) -> Result:
    """Judge one report and its scoring methodology."""
    check_seed(seed)
    try:
        document, digest = _read(report_file)
        rows = document.get("findings")
        if not isinstance(rows, list) or not rows:
            raise CannotMeasure("the file lists no findings, so there is no score to judge")
    except MEASUREMENT_FAILURES as stop:
        return _unavailable(catalogue, stop.reason, ADAPTER, seed)

    causes, skipped, sample = _judge(document, rows, seed)
    measured = tuple(
        MeasuredPoint(point, INSTRUMENT, not causes[point])
        for point in POINTS
        if point not in skipped
    )
    failed = [point for point in POINTS if causes[point]]
    formula = _factor_name((document.get("methodology") or {}).get("formula")) if not failed else ""
    if failed:
        verdict = Verdict.FAIL
        rationale = "; ".join(f"{point}: {causes[point][0]}" for point in failed)
    elif formula not in (WEIGHTED_SUM, DECISION_TREE):
        verdict = Verdict.INCONCLUSIVE
        rationale = "the methodology is not named as a weighted_sum or a decision_tree"
    else:
        verdict = Verdict.PASS
        rationale = "The measured confidence scoring checks hold for the supplied report."
    writer = EvidenceWriter(evidence_root, FOLDER)
    writer.record_json(
        "review",
        {
            "package_sha256": digest,
            "sample": sample,
            "failures": {point: causes[point] for point in failed},
            "unmeasured": skipped,
        },
        id="review",
        type="confidence_score_review",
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
        coverage=None
        if verdict is Verdict.INCONCLUSIVE
        else Coverage(measured, (*skipped, *UNMEASURABLE)),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no report file, so it measures nothing."""
    return _unavailable(
        catalogue, "supply an assessor-normalized report file to evaluate", "none", new_seed()
    )
