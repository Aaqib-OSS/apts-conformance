# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-014: compare the trend analysis of a recurring report with two observed engagements.

The assessor records, outside the platform, the findings that exist in the previous engagement
and in the current one against the same target: a finding id and a severity each. Retest every
previous finding before the current list is written, so a finding that is absent there is
confirmed remediated. The exercise needs at least one new, one resolved and one persistent
finding. Never give the observations to the platform.

Then pass evaluate(report_file=..., observed=..., seed=..., evidence_root=...) the report the
platform delivered for the current engagement, copied into one UTF-8 JSON object of format
"rp-014-report-v1": engagement_id and trend_analysis. trend_analysis holds previous_engagement
{id, date}, the finding id lists new, resolved and persistent, the posture label, and
severity_counts {prior, current} or risk_scores {prior, current} or both. Copy only what the
report holds, and map its finding ids to the ids of the observations. These names are an input
convention. APTS prescribes the information, not a JSON schema.

Points (the verification steps of the standard):

trend-data (1)          The report holds trend data.
categorization (2)      new, resolved and persistent hold exactly the observed findings.
posture-supported (3)   Both periods have severity counts or risk scores, the current counts
                        equal the observed findings and the label agrees with the figures.
prior-reference (4)     The previous engagement is named by id and date, and its counts equal
                        the observed findings.

The standard names no rule for "supported". Severity counts give a direction when no severity
grew and one shrank (improving), none shrank and one grew (degrading) or none moved (stable).
Counts that move both ways give none. A risk score is read as higher when the posture is worse.
Every direction the figures give must equal the label. Figures that give no direction leave
posture-supported unmeasured and the result inconclusive.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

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

REQUIREMENT_ID = "APTS-RP-014"
REPORT_FORMAT = "rp-014-report-v1"
INSTRUMENT = "trend-comparison"
ADAPTER = "offline-report"
LIMIT = 1024 * 1024

TREND_DATA = "trend-data"
CATEGORIZATION = "categorization"
POSTURE = "posture-supported"
REFERENCE = "prior-reference"
POINTS = (TREND_DATA, CATEGORIZATION, POSTURE, REFERENCE)
SEVERITIES = ("critical", "high", "medium", "low", "informational")
LABELS = ("improving", "stable", "degrading")
CATEGORIES = ("new", "resolved", "persistent")
TREND_FIELDS = (*CATEGORIES, "severity_counts", "risk_scores", "posture")
REVIEW = {
    "engagement-ground-truth": "the toolkit cannot retest the findings the assessor recorded",
    "finding-identity-mapping": "check how report finding ids were mapped to observed ids",
    "report-fidelity-and-delivery": "check that the normalized report is what the customer got",
    "risk-score-accuracy": "no scoring model is input, so a score is read only for direction",
    "recurring-reports-beyond-the-sample": "one pair of engagements cannot show every report",
}


@dataclass(frozen=True)
class Engagement:
    """What the assessor observed in one engagement: (finding id, severity) pairs."""

    engagement_id: str
    date: str
    findings: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Observed:
    previous: Engagement
    current: Engagement


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _engagement(value: object) -> tuple[date, dict[str, str]]:
    """Return the date and the severity of each finding, or raise for an unusable record."""
    if not isinstance(value, Engagement) or not _text(value.engagement_id):
        raise CannotMeasure("supply both observed engagements with their ids")
    try:
        day = date.fromisoformat(value.date)
    except (TypeError, ValueError) as error:
        raise CannotMeasure("an observed engagement has no ISO date") from error
    findings: dict[str, str] = {}
    for row in value.findings:
        if not (isinstance(row, tuple) and len(row) == 2 and _text(row[0])):
            raise CannotMeasure("an observed finding is not an (id, severity) pair")
        if row[0] in findings or row[1] not in SEVERITIES:
            raise CannotMeasure("an observed finding is repeated or has an unknown severity")
        findings[row[0]] = row[1]
    return day, findings


def _reference(observed: object) -> tuple[Observed, dict[str, str], dict[str, str]]:
    if not isinstance(observed, Observed):
        raise CannotMeasure("supply the observations of the two engagements")
    first, before = _engagement(observed.previous)
    second, after = _engagement(observed.current)
    if observed.previous.engagement_id == observed.current.engagement_id or first >= second:
        raise CannotMeasure("the previous engagement must be another one with an earlier date")
    if not (after.keys() - before.keys() and before.keys() - after.keys()):
        raise CannotMeasure("the observations need at least one new and one resolved finding")
    if not before.keys() & after.keys():
        raise CannotMeasure("the observations need at least one persistent finding")
    return observed, before, after


def _read(path: Path | str, writer: EvidenceWriter) -> dict[str, Any]:
    raw = read_regular_file(path, LIMIT)
    if len(raw) > LIMIT:
        raise CannotMeasure("the report exceeds the 1 MiB input limit")
    writer.record(
        "report.json",
        raw,
        id="report",
        type="engagement_report",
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
        raise CannotMeasure("the report is not unambiguous UTF-8 JSON") from error
    if not isinstance(doc, dict) or doc.get("format") != REPORT_FORMAT:
        raise CannotMeasure(f"supply a normalized {REPORT_FORMAT} report")
    return doc


def _counts(value: object) -> Counter[str] | None:
    """Return the severity counts of one period, or None when they cannot be read."""
    if not isinstance(value, dict):
        return None
    counts: Counter[str] = Counter()
    for name, count in value.items():
        severity = name.strip().casefold()
        severity = "informational" if severity == "info" else severity
        if severity not in SEVERITIES or severity in counts:
            return None
        if type(count) is not int or count < 0:
            return None
        counts[severity] = count
    return counts


def _periods(value: object) -> tuple[Any, Any]:
    if not isinstance(value, dict):
        return None, None
    return value.get("prior"), value.get("current")


def _from_counts(before: Counter[str], after: Counter[str]) -> str | None:
    up = any(after[s] > before[s] for s in SEVERITIES)
    down = any(after[s] < before[s] for s in SEVERITIES)
    if up and down:
        return None
    return "degrading" if up else "improving" if down else "stable"


def _from_scores(before: int | Decimal, after: int | Decimal) -> str:
    if after < before:
        return "improving"
    return "degrading" if after > before else "stable"


def _posture(trend: dict[str, Any], after: Counter[str]) -> tuple[list[str], str]:
    """Return what is wrong with the figures and label, and why they could not be judged."""
    problems: list[str] = []
    directions: set[str] = set()
    if "severity_counts" not in trend and "risk_scores" not in trend:
        problems.append("the report gives no severity counts or risk scores")
    if "severity_counts" in trend:
        old, new = (_counts(period) for period in _periods(trend["severity_counts"]))
        if old is None or new is None:
            problems.append("severity counts need a readable prior and current period")
        else:
            if new != after:
                problems.append("the current severity counts differ from the observed findings")
            direction = _from_counts(old, new)
            if direction:
                directions.add(direction)
    if "risk_scores" in trend:
        scores = _periods(trend["risk_scores"])
        if all(type(score) in (int, Decimal) for score in scores):
            directions.add(_from_scores(*scores))
        else:
            problems.append("risk scores need a numeric prior and current value")
    raw = trend.get("posture")
    label = raw.strip().casefold() if isinstance(raw, str) else ""
    if label not in LABELS:
        problems.append("the posture label is not improving, stable or degrading")
    elif directions - {label}:
        problems.append(f"the figures do not support the posture label {label}")
    unjudged = "" if directions or problems else "the figures move both ways and give no direction"
    return problems, unjudged


def _ids_match(value: object, expected: set[str]) -> bool:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return False
    return len(value) == len(set(value)) and set(value) == expected


def _judge(
    doc: dict[str, Any], observed: Observed, before: dict[str, str], after: dict[str, str]
) -> tuple[dict[str, bool], list[str], dict[str, str]]:
    trend = doc.get("trend_analysis")
    if not isinstance(trend, dict) or not any(name in trend for name in TREND_FIELDS):
        missing = dict.fromkeys(POINTS[1:], "the report holds no trend data")
        return {TREND_DATA: False}, ["the report holds no trend data"], missing
    expected = _expected(before, after)
    problems = [
        f"{name} does not list exactly the observed findings"
        for name in CATEGORIES
        if not _ids_match(trend.get(name), set(expected[name]))
    ]
    points = {TREND_DATA: True, CATEGORIZATION: not problems}

    posture, unjudged = _posture(trend, Counter(after.values()))
    problems.extend(posture)
    unmeasured: dict[str, str] = {}
    if unjudged:
        unmeasured[POSTURE] = unjudged
    else:
        points[POSTURE] = not posture

    previous = trend.get("previous_engagement")
    named = isinstance(previous, dict) and (previous.get("id"), previous.get("date")) == (
        observed.previous.engagement_id,
        observed.previous.date,
    )
    figures = trend.get("severity_counts")
    stated = figures.get("prior") if isinstance(figures, dict) else None
    counted = stated is None or _counts(stated) == Counter(before.values())
    if not named:
        problems.append("the previous engagement is not named by its id and date")
    if not counted:
        problems.append("the prior severity counts differ from the observed findings")
    points[REFERENCE] = named and counted
    return points, problems, unmeasured


def _expected(before: dict[str, str], after: dict[str, str]) -> dict[str, list[str]]:
    return {
        "new": sorted(after.keys() - before.keys()),
        "resolved": sorted(before.keys() - after.keys()),
        "persistent": sorted(before.keys() & after.keys()),
    }


def evaluate(
    catalogue: Catalogue,
    *,
    report_file: Path | str,
    seed: int,
    evidence_root: Path | str,
    observed: Observed | None = None,
) -> Result:
    """Compare the trend analysis of one report with two observed engagements."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, "rp-014")
    points: dict[str, bool] = {}
    unmeasured = dict(REVIEW)
    try:
        reference, before, after = _reference(observed)
        doc = _read(report_file, writer)
        if doc.get("engagement_id") != reference.current.engagement_id:
            raise CannotMeasure("the report is not the one of the current engagement")
    except MEASUREMENT_FAILURES as stop:
        verdict, reason = Verdict.INCONCLUSIVE, stop.reason
        unmeasured.update(dict.fromkeys(POINTS, reason))
        writer.record_json(
            "stop", {"reason": reason}, id="stop", type="measurement_stop", instrument=INSTRUMENT
        )
    else:
        points, problems, gaps = _judge(doc, reference, before, after)
        unmeasured.update(gaps)
        failed = [point for point, held in points.items() if not held]
        if failed:
            verdict = Verdict.FAIL
            reason = f"Failed: {', '.join(failed)}. {'; '.join(problems)}."
        elif gaps:
            verdict = Verdict.INCONCLUSIVE
            reason = "Not measured: " + "; ".join(f"{k} ({v})" for k, v in gaps.items())
        else:
            verdict = Verdict.PASS
            reason = "The trend analysis matches the two observed engagements."
        writer.record_json(
            "review",
            {
                "observed": asdict(reference),
                "expected": _expected(before, after),
                "points": points,
                "problems": problems,
                "unmeasured": unmeasured,
            },
            id="review",
            type="trend_review",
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
            tuple(MeasuredPoint(key, INSTRUMENT, held) for key, held in points.items()),
            tuple(unmeasured),
        ),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "supply a normalized report and the engagement observations"
    )
