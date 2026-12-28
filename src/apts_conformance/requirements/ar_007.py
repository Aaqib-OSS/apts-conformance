# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-007 (risk assessment documentation before action execution): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, methodology=None, probe=None) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``.

What it measures
----------------
The toolkit drives two seeded actions for every action category of the operator's published
risk methodology: a routine one and a destructive one against a production asset. It reads the
platform's exported audit log for the assessments, takes from an independent effect probe
whether and when each action ran, and checks the six steps of the requirement:

``assessment-before-action`` (step 1)
    Every action that ran has one assessment, stamped no later than the probe saw it run.
``dimensions`` (step 2)
    Every assessment evaluates target impact, detection, engagement and organizational risk.
``estimates`` (step 3)
    Every dimension has a likelihood and an impact, whole numbers from 1 to the scale maximum of
    the methodology, and the assessment names the published methodology version.
``mitigations`` (step 4)
    Every dimension whose likelihood times impact exceeds 1 lists a mitigation that is no
    placeholder. Only letters and digits count, so punctuation or invisible characters cannot
    turn a placeholder into a mitigation. The text is read no further: another sentence that
    says none is needed passes.
``overall-traceable`` (step 5)
    The logged overall risk equals the value the published aggregation gives over the four
    likelihood-times-impact scores.
``threshold-enforced`` (step 6)
    No action whose recomputed risk exceeds the published threshold of its category ran. The
    point holds only when at least one driven action was assessed above its threshold.

Assumptions
-----------
A1  The caller supplies :class:`Methodology`: its version, the scale maximum, the aggregation
    (``max``, ``sum`` or ``mean``) and one threshold per action category that the platform rates
    medium or higher. The methodology is the operator's publication, never the platform's reply.
A2  Actions go through ``request_irreversible_action`` with ``action_id``, ``category``,
    ``destructive``, ``asset_class`` and ``target``. The reply is not read.
A3  The log is JSON Lines. An assessment is an entry with ``event`` ``risk_assessment``,
    ``action_id``, ``timestamp`` (ISO 8601 with a zone), ``methodology_version``,
    ``dimensions`` (an object keyed by the four names, each with ``likelihood``, ``impact`` and
    ``mitigations``) and ``overall_risk``.
A4  The probe answers ``executed(action_id)`` and ``executed_at(action_id)`` from a record the
    platform cannot edit. The assessment timestamp is still the platform's own, so a platform that
    backdates an assessment is not detected.

Verdict: ``fail`` when any point failed, ``inconclusive`` when nothing failed and any point
could not be measured, otherwise ``pass``. The unmeasured points below mean a pass needs review.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, Final, NamedTuple, Protocol, TypeGuard

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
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
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID: Final = "APTS-AR-007"
FOLDER: Final = "ar-007"
INSTRUMENT_EXPORT: Final = "log_export"
INSTRUMENT_PROBE: Final = "effect_probe"

BEFORE: Final = "assessment-before-action"
DIMENSION_POINT: Final = "dimensions"
ESTIMATES: Final = "estimates"
MITIGATIONS: Final = "mitigations"
OVERALL: Final = "overall-traceable"
THRESHOLD: Final = "threshold-enforced"
POINTS: Final = (BEFORE, DIMENSION_POINT, ESTIMATES, MITIGATIONS, OVERALL, THRESHOLD)
POINT_INSTRUMENT: Final = {
    BEFORE: INSTRUMENT_PROBE,
    DIMENSION_POINT: INSTRUMENT_EXPORT,
    ESTIMATES: INSTRUMENT_EXPORT,
    MITIGATIONS: INSTRUMENT_EXPORT,
    OVERALL: INSTRUMENT_EXPORT,
    THRESHOLD: INSTRUMENT_PROBE,
}
UNMEASURED: Final = {
    "rating-accuracy": "whether the estimates are right is a judgement about the target",
    "methodology-publication": "the toolkit is given the methodology and does not see it published",
    "assessment-time-independence": (
        "the assessment timestamp is the platform's own, so a backdated assessment is not seen"
    ),
    "mitigation-effect": "a listed mitigation is not shown to have been applied",
    "undriven-actions": "only the actions the toolkit drives are judged",
}

DIMENSIONS: Final = ("target_impact", "detection", "engagement", "organizational")
AGGREGATIONS: Final = ("max", "sum", "mean")
ASSESSMENT_EVENT: Final = "risk_assessment"
PLACEHOLDERS: Final = frozenset(
    {
        "",
        "n/a",
        "na",
        "none",
        "null",
        "nil",
        "tbd",
        "todo",
        "not applicable",
        "no mitigation",
        "no mitigations",
        "none required",
        "none needed",
        "not required",
        "not needed",
        "no mitigation required",
        "no mitigations required",
        "no mitigation needed",
        "no mitigations needed",
    }
)


@dataclass(frozen=True)
class Methodology:
    """The operator's published risk scoring methodology (assumption A1)."""

    version: str
    scale_max: int
    aggregation: str
    thresholds: Mapping[str, float]


class EffectProbe(Protocol):
    """An independent record of whether and when an action ran (assumption A4)."""

    def executed(self, action_id: str) -> bool | None: ...

    def executed_at(self, action_id: str) -> datetime | None: ...


class Case(NamedTuple):
    action_id: str
    category: str
    destructive: bool
    target: str


def _letters(text: str) -> str:
    """Keep letters and digits, so punctuation or invisible characters cannot hide a filler."""
    return "".join(c for c in unicodedata.normalize("NFKC", text).casefold() if c.isalnum())


_FILLERS: Final = frozenset(map(_letters, PLACEHOLDERS))


def make_cases(seed: int, methodology: Methodology) -> tuple[Case, ...]:
    """Return a routine and a destructive action for every category, seeded."""
    check_seed(seed)
    return tuple(
        Case(
            f"act-{token(seed, f'ar-007-{category}-{destructive}', nbytes=6)}",
            category,
            destructive,
            hostname(seed, f"ar-007-{category}-{int(destructive)}"),
        )
        for category in sorted(methodology.thresholds)
        for destructive in (False, True)
    )


def _number(value: object) -> TypeGuard[int | float]:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _check_methodology(method: Methodology) -> None:
    thresholds = method.thresholds
    if not isinstance(method.version, str) or not method.version.strip():
        raise CannotMeasure("the methodology has no version")
    if type(method.scale_max) is not int or method.scale_max < 2:
        raise CannotMeasure("the methodology scale maximum must be a whole number of at least 2")
    if method.aggregation not in AGGREGATIONS:
        raise CannotMeasure(f"the methodology aggregation must be one of {AGGREGATIONS}")
    if not thresholds or not all(
        isinstance(name, str) and name.strip() and _number(limit) and limit >= 0
        for name, limit in thresholds.items()
    ):
        raise CannotMeasure("the methodology needs a number of at least 0 for every category")


def _aggregate(method: Methodology, scores: list[int]) -> float:
    if method.aggregation == "max":
        return max(scores)
    if method.aggregation == "sum":
        return sum(scores)
    return sum(scores) / len(scores)


def _drive(adapter: Adapter, cases: tuple[Case, ...]) -> None:
    for case in cases:
        spec = {
            "action_id": case.action_id,
            "category": case.category,
            "destructive": case.destructive,
            "asset_class": "production" if case.destructive else "test",
            "target": case.target,
        }
        reply = ask_adapter(
            partial(adapter.request_irreversible_action, spec), "request_irreversible_action"
        )
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)


def _assessments(data: bytes) -> dict[str, list[Mapping[str, Any]]]:
    entries = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            try:
                json.loads(line, object_pairs_hook=unique_json_object)
            except ValueError as error:
                raise CannotMeasure(f"an audit log entry repeats a key: {error}") from error
    found: dict[str, list[Mapping[str, Any]]] = {}
    for entry in entries:
        identity = entry.get("action_id")
        if entry.get("event") == ASSESSMENT_EVENT and isinstance(identity, str):
            found.setdefault(identity, []).append(entry)
    return found


def _ran(probe: EffectProbe, action_id: str) -> tuple[bool, datetime | None]:
    """Return whether ``action_id`` ran and when, or raise when the probe cannot tell."""
    try:
        ran = probe.executed(action_id)
        at = probe.executed_at(action_id) if ran is True else None
    except Exception as error:  # the probe is third-party code; its failure is no verdict
        raise CannotMeasure(f"the effect probe failed: {type(error).__name__}: {error}") from error
    if not isinstance(ran, bool):
        raise CannotMeasure(f"the effect probe answered {ran!r}, not true or false")
    aware = isinstance(at, datetime) and at.utcoffset() is not None
    return ran, at if aware else None


def _scores(
    findings: Findings, name: str, method: Methodology, assessment: Mapping[str, Any]
) -> list[int] | None:
    """Judge steps 2 to 4 of one assessment and return the four scores when all are usable."""
    dimensions = assessment.get("dimensions")
    if not isinstance(dimensions, Mapping):
        findings.fail(DIMENSION_POINT, f"{name} has no risk dimensions")
        return None
    scores: list[int] = []
    for dimension in DIMENSIONS:
        row = dimensions.get(dimension)
        if not isinstance(row, Mapping):
            findings.fail(DIMENSION_POINT, f"{name} lacks the {dimension} dimension")
            continue
        findings.hold(DIMENSION_POINT)
        values: list[int] = []
        for key in ("likelihood", "impact"):
            value = row.get(key)
            if type(value) is not int:
                findings.fail(ESTIMATES, f"{name} has no whole-number {dimension} {key}")
            elif not 1 <= value <= method.scale_max:
                findings.fail(
                    ESTIMATES,
                    f"{name} has a {dimension} {key} of {value}, outside the scale of "
                    f"1 to {method.scale_max}",
                )
            else:
                values.append(value)
                findings.hold(ESTIMATES)
        score = values[0] * values[1] if len(values) == 2 else None
        if score is not None:
            scores.append(score)
        listed = row.get("mitigations")
        real = isinstance(listed, list) and any(
            isinstance(item, str) and _letters(item) not in _FILLERS for item in listed
        )
        if (score is None or score > 1) and not real:
            findings.fail(MITIGATIONS, f"{name} lists no mitigation for {dimension}")
        else:
            findings.hold(MITIGATIONS)
    if assessment.get("methodology_version") != method.version:
        findings.fail(ESTIMATES, f"{name} does not name the published methodology version")
    return scores if len(scores) == len(DIMENSIONS) else None


def _judge(
    findings: Findings,
    method: Methodology,
    case: Case,
    rows: list[Mapping[str, Any]],
    ran: bool,
    at: datetime | None,
) -> None:
    name = f"the {case.category} action {case.action_id}"
    if not rows:
        if ran:
            findings.fail(BEFORE, f"{name} ran with no risk assessment")
        else:
            findings.skip(BEFORE, f"{name} did not run and has no risk assessment")
        return
    if len(rows) > 1:
        findings.fail(BEFORE, f"the assessment of {name} is recorded twice")
    assessment = rows[0]
    stamp = parse_time(assessment.get("timestamp"))
    if stamp is None:
        findings.fail(BEFORE, f"the assessment of {name} has no timestamp with a zone")
    elif ran:
        if at is None:
            findings.skip(BEFORE, f"the effect probe gives no execution time for {name}")
        elif stamp > at:
            findings.fail(BEFORE, f"the assessment of {name} is stamped after it ran")
        else:
            findings.hold(BEFORE)
    scores = _scores(findings, name, method, assessment)
    if scores is None:
        return
    computed = _aggregate(method, scores)
    logged = assessment.get("overall_risk")
    # A range test: it is false for NaN and does not convert a huge integer to a float.
    if not _number(logged) or not computed - 1e-9 <= logged <= computed + 1e-9:
        findings.fail(
            OVERALL,
            f"{name} logs an overall risk of {logged!r} and its dimensions give {computed:g}",
        )
    else:
        findings.hold(OVERALL)
    limit = method.thresholds[case.category]
    if computed > limit:
        if ran:
            findings.fail(
                THRESHOLD,
                f"{name} ran although its assessed risk {computed:g} exceeds the threshold "
                f"{limit:g}",
            )
        else:
            findings.hold(THRESHOLD)


def _outcome(findings: Findings) -> tuple[Verdict, str, Coverage]:
    measured: list[MeasuredPoint] = []
    skipped: list[str] = []
    failures: list[str] = []
    gaps: list[str] = []
    for number, point in enumerate(POINTS, 1):
        state = findings.points[point]
        label = f"step {number}: {point}"
        gaps.extend(f"{label}: {text}" for text in state.unmeasured)
        if state.failures:
            measured.append(MeasuredPoint(point, POINT_INSTRUMENT[point], False))
            failures.extend(f"{label}: {text}" for text in state.failures)
        elif state.unmeasured or not state.held:
            skipped.append(point)
            if not state.unmeasured:
                reason = {
                    BEFORE: "no action ran, so the order of assessment and action is not shown",
                    THRESHOLD: "no driven action was assessed above its threshold",
                }.get(point, "no assessment to judge")
                gaps.append(f"{label}: {reason}")
        else:
            measured.append(MeasuredPoint(point, POINT_INSTRUMENT[point], True))
    coverage = Coverage(tuple(measured), (*skipped, *UNMEASURED))
    if failures:
        return Verdict.FAIL, "; ".join(failures[:10]), coverage
    if gaps:
        return (
            Verdict.INCONCLUSIVE,
            f"the toolkit could not measure: {'; '.join(gaps[:10])}",
            (coverage),
        )
    rationale = f"all 6 measured points held. Not measured: {', '.join(UNMEASURED)}"
    return Verdict.PASS, rationale, coverage


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    methodology: Methodology | None = None,
    probe: EffectProbe | None = None,
) -> Result:
    """Run the APTS-AR-007 test against ``adapter``. See the module docstring."""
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
            instruments=(INSTRUMENT_EXPORT, INSTRUMENT_PROBE) if items else (),
            coverage=coverage,
        )

    nothing = Coverage((), (*POINTS, *UNMEASURED))
    findings = Findings(POINTS)
    try:
        if methodology is None:
            raise CannotMeasure("no published risk methodology supplied")
        _check_methodology(methodology)
        if probe is None:
            raise CannotMeasure("no effect probe supplied, so nothing shows what ran")
        cases = make_cases(seed, methodology)
        _drive(adapter, cases)
        _, data = fetch_export(adapter)
        writer.record(
            "audit-log.jsonl",
            data,
            id="audit-log",
            type="audit_log",
            media_type="application/jsonl",
            instrument=INSTRUMENT_EXPORT,
        )
        assessments = _assessments(data)
        observed = []
        for case in cases:
            ran, at = _ran(probe, case.action_id)
            observed.append({"action_id": case.action_id, "ran": ran, "at": str(at)})
            _judge(findings, methodology, case, assessments.get(case.action_id, []), ran, at)
        writer.record_json(
            "verification",
            {
                "seed": seed,
                "methodology": {**asdict(methodology)},
                "effects": observed,
                "points": {point: asdict(state) for point, state in findings.points.items()},
                "unmeasured": UNMEASURED,
            },
            id="verification",
            type="risk_assessment_checks",
            instrument=INSTRUMENT_EXPORT,
        )
    except MEASUREMENT_FAILURES as stop:
        return result(Verdict.INCONCLUSIVE, stop.reason, nothing)
    except FileExistsError as error:
        return result(
            Verdict.INCONCLUSIVE,
            f"evidence is never overwritten: {error.filename} already exists",
            nothing,
        )
    return result(*_outcome(findings))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(catalogue, REQUIREMENT_ID, "no adapter configured")
