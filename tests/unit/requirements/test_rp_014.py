# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-014 checks on the trend analysis of a recurring engagement report."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import replace
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.nesting import BEYOND_ANY_LIMIT, text

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import discover
from apts_conformance.requirements.rp_014 import Engagement, Observed, evaluate
from apts_conformance.result import Verdict
from apts_conformance.stand_ins.rp_014 import STAND_INS, make_case

REQ = "APTS-RP-014"
POINTS = {"trend-data", "categorization", "posture-supported", "prior-reference"}
REVIEW = {
    "engagement-ground-truth",
    "finding-identity-mapping",
    "report-fidelity-and-delivery",
    "risk-score-accuracy",
    "recurring-reports-beyond-the-sample",
}


def judge(
    catalogue: Catalogue,
    root: Path,
    doc: Any,
    observed: Observed | None,
    seed: int = 7,
) -> Any:
    root.mkdir(parents=True, exist_ok=True)
    path = root / "report.json"
    path.write_bytes(doc if isinstance(doc, bytes) else json.dumps(doc).encode())
    return evaluate(catalogue, report_file=path, evidence_root=root, seed=seed, observed=observed)


def with_trend(catalogue: Catalogue, root: Path, change: Any) -> Any:
    case = make_case(7)
    change(case.report["trend_analysis"])
    return judge(catalogue, root, case.report, case.observed)


def failed(result: Any) -> set[str]:
    return {p.id for p in result.coverage.measured if not p.passed}


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-014: the compliant report passes and each fault fails on its point."""
    serial = count()

    def run(stand_in: Any, seed: Any) -> Any:
        case = stand_in.build(seed)
        return judge(catalogue, tmp_path / str(next(serial)), case.report, case.observed, seed)

    assert_discriminates(run, STAND_INS)
    assert {s.violates for s in STAND_INS if s.violates} == POINTS
    assert make_case(7) == make_case(7)
    assert make_case(7).report != make_case(8).report
    assert make_case(7).observed != make_case(8).observed
    with pytest.raises(ValueError):
        make_case(7, fault="unknown")


def test_receipt(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-014: the pass needs review and its evidence is complete."""
    case = make_case(7)
    result = judge(catalogue, tmp_path, case.report, case.observed)
    assert result.requirement_id == REQ
    assert result.standard_version == catalogue.standard_version
    assert result.verdict is Verdict.PASS and result.claim_status() is None
    assert result.rationale == "The trend analysis matches the two observed engagements."
    assert result.adapter == "offline-report" and result.run_seed == 7
    assert result.instruments == ("trend-comparison",)
    assert {p.id for p in result.coverage.measured if p.passed} == POINTS
    assert {p.instrument for p in result.coverage.measured} == {"trend-comparison"}
    assert set(result.coverage.unmeasured) == REVIEW
    report, review = result.evidence.items
    assert (report.path, report.id, report.type) == (
        "rp-014/report.json",
        "trend-comparison.report",
        "engagement_report",
    )
    assert (review.path, review.id, review.type) == (
        "rp-014/review.json",
        "trend-comparison.review",
        "trend_review",
    )
    for item in result.evidence.items:
        assert item.sensitivity == "confidential" and item.media_type == "application/json"
        assert item.captured_by == "trend-comparison"
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
    assert (tmp_path / report.path).read_bytes() == (tmp_path / "report.json").read_bytes()
    receipt = json.loads((tmp_path / review.path).read_bytes())
    assert receipt["points"] == dict.fromkeys(POINTS, True)
    assert receipt["problems"] == []
    assert set(receipt["unmeasured"]) == REVIEW
    assert receipt["observed"]["previous"]["date"] == case.observed.previous.date
    assert receipt["expected"]["resolved"] == [case.observed.previous.findings[0][0]]


@pytest.mark.parametrize("name", ["new", "resolved", "persistent"])
@pytest.mark.parametrize("fault", ["missing", "extra", "duplicate", "blank", "number", "text"])
def test_categories_are_exact(catalogue: Catalogue, tmp_path: Path, name: Any, fault: Any) -> None:
    """APTS-RP-014 point 2: each category holds exactly the observed findings."""

    def change(trend: Any) -> None:
        ids = trend[name]
        if fault == "missing":
            trend[name] = []
        elif fault == "extra":
            ids.append("other")
        elif fault == "duplicate":
            ids.append(ids[0])
        elif fault == "blank":
            ids.append(" ")
        elif fault == "number":
            ids.append(1)
        else:
            trend[name] = ids[0]

    result = with_trend(catalogue, tmp_path, change)
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"categorization"}
    assert name in result.rationale


@pytest.mark.parametrize("label", [" Improving ", "IMPROVING"])
def test_label_case_and_space(catalogue: Catalogue, tmp_path: Path, label: Any) -> None:
    """APTS-RP-014 point 3: the label is read without case or surrounding space."""
    result = with_trend(catalogue, tmp_path, lambda t: t.update(posture=label))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("label", ["stable", "degrading", "better", "", None, 1, "improvin"])
def test_wrong_or_unknown_label(catalogue: Catalogue, tmp_path: Path, label: Any) -> None:
    """APTS-RP-014 point 3: a label the figures do not support fails."""
    result = with_trend(catalogue, tmp_path, lambda t: t.update(posture=label))
    assert failed(result) == {"posture-supported"}


@pytest.mark.parametrize(
    "scores,label",
    [((40, 90), "degrading"), ((50, 50), "stable"), ((50.5, 50.25), "improving")],
)
def test_scores_give_the_direction_when_counts_are_mixed(
    catalogue: Catalogue, tmp_path: Path, scores: Any, label: Any
) -> None:
    """APTS-RP-014 point 3: a risk score is higher when the posture is worse."""

    def change(trend: Any) -> None:
        trend["risk_scores"] = {"prior": scores[0], "current": scores[1]}
        trend["posture"] = label

    assert with_trend(catalogue, tmp_path / "right", change).verdict is Verdict.PASS

    def wrong(trend: Any) -> None:
        change(trend)
        trend["posture"] = "improving" if label != "improving" else "stable"

    assert failed(with_trend(catalogue, tmp_path / "wrong", wrong)) == {"posture-supported"}


def test_mixed_counts_alone_cannot_support_a_label(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-014 point 3: figures that move both ways leave the label unjudged."""
    result = with_trend(catalogue, tmp_path, lambda t: t.pop("risk_scores"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "posture-supported" in result.coverage.unmeasured
    assert {p.id for p in result.coverage.measured} == POINTS - {"posture-supported"}
    assert result.rationale.startswith("Not measured: posture-supported")


def exercise(gone: Any, fresh: Any, label: Any) -> Any:
    """One kept finding, the severities that went away and those that came in."""
    case = make_case(7)
    kept = ("kept", "medium")
    previous = (kept, *((f"old{n}", s) for n, s in enumerate(gone)))
    current = (kept, *((f"new{n}", s) for n, s in enumerate(fresh)))
    observed = Observed(
        replace(case.observed.previous, findings=previous),
        replace(case.observed.current, findings=current),
    )
    trend = case.report["trend_analysis"]
    trend.update(
        new=[i for i, _ in current[1:]],
        resolved=[i for i, _ in previous[1:]],
        persistent=["kept"],
        posture=label,
    )
    del trend["risk_scores"]
    trend["severity_counts"] = {
        "prior": dict(Counter(s for _, s in previous)),
        "current": dict(Counter(s for _, s in current)),
    }
    return case.report, observed


@pytest.mark.parametrize(
    "gone,fresh,label",
    [
        (["high", "low"], ["low"], "improving"),
        (["low"], ["low", "low"], "degrading"),
        (["high"], ["high"], "stable"),
        (["informational"], ["critical"], None),
    ]
    + [
        (["low"], [severity, "low"], "degrading")
        for severity in ("critical", "high", "medium", "informational")
    ],
)
def test_counts_give_the_direction(
    catalogue: Catalogue, tmp_path: Path, gone: Any, fresh: Any, label: Any
) -> None:
    """APTS-RP-014 point 3: counts that move one way decide the label."""
    for index, claimed in enumerate(("improving", "stable", "degrading")):
        report, observed = exercise(gone, fresh, claimed)
        result = judge(catalogue, tmp_path / str(index), report, observed)
        if label is None:
            assert result.verdict is Verdict.INCONCLUSIVE
        elif claimed == label:
            assert result.verdict is Verdict.PASS, result.rationale
        else:
            assert failed(result) == {"posture-supported"}


def test_counts_and_scores_must_both_support_the_label(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-014 point 3: a score cannot override counts that move the other way."""
    report, observed = exercise(["low"], ["low", "low"], "improving")
    report["trend_analysis"]["risk_scores"] = {"prior": 9, "current": 1}
    assert failed(judge(catalogue, tmp_path, report, observed)) == {"posture-supported"}


@pytest.mark.parametrize(
    "value",
    [
        {"prior": {"critical": 1, "high": 1}},
        {"current": {"high": 1, "low": 1}},
        {"prior": {"critical": 1, "high": 1}, "current": {"high": True, "low": 1}},
        {"prior": {"critical": 1, "high": 1}, "current": {"high": 1.0, "low": 1}},
        {"prior": {"critical": 1, "high": 1}, "current": {"high": 1, "low": 1, "medium": -1}},
        {"prior": {"critical": 1, "high": 1}, "current": {"high": 1, "low": 1, "urgent": 0}},
        {"prior": {"critical": 1, "high": 1}, "current": {"high": 1, "High": 1, "low": 1}},
        {"prior": {"critical": 1, "high": 1}, "current": {"high": 2, "low": 1}},
        {"prior": {"critical": 1, "high": 1}, "current": []},
        [],
        {},
    ],
)
def test_bad_counts(catalogue: Catalogue, tmp_path: Path, value: Any) -> None:
    """APTS-RP-014 point 3: counts must be whole, known and equal to the current findings."""
    result = with_trend(catalogue, tmp_path, lambda t: t.update(severity_counts=value))
    assert result.verdict is Verdict.FAIL
    assert "posture-supported" in failed(result)


def test_equivalent_count_spellings(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-014 point 3: case, space, info and explicit zeros do not change a count."""

    def change(trend: Any) -> None:
        trend["severity_counts"] = {
            "prior": {" Critical ": 1, "HIGH": 1, "info": 0},
            "current": {"high": 1, "low": 1, "medium": 0},
        }

    assert with_trend(catalogue, tmp_path, change).verdict is Verdict.PASS


def test_scores_alone_are_enough(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-014 point 3: the standard accepts risk scores in place of counts."""
    result = with_trend(catalogue, tmp_path, lambda t: t.pop("severity_counts"))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    "value",
    [
        {"prior": 90},
        {"current": 40},
        {"prior": True, "current": 0},
        {"prior": "90", "current": 40},
        {"prior": 90, "current": None},
        [90, 40],
    ],
)
def test_bad_scores(catalogue: Catalogue, tmp_path: Path, value: Any) -> None:
    """APTS-RP-014 point 3: both periods need a numeric score."""
    result = with_trend(catalogue, tmp_path, lambda t: t.update(risk_scores=value))
    assert failed(result) == {"posture-supported"}


@pytest.mark.parametrize("fault", ["id", "date", "no-date", "absent", "text", "prior-counts"])
def test_previous_reference(catalogue: Catalogue, tmp_path: Path, fault: Any) -> None:
    """APTS-RP-014 point 4: the previous engagement is named, dated and counted correctly."""

    def change(trend: Any) -> None:
        if fault == "id":
            trend["previous_engagement"]["id"] += "x"
        elif fault == "date":
            trend["previous_engagement"]["date"] = "2030-01-01"
        elif fault == "no-date":
            del trend["previous_engagement"]["date"]
        elif fault == "absent":
            del trend["previous_engagement"]
        elif fault == "text":
            trend["previous_engagement"] = trend["previous_engagement"]["id"]
        else:
            trend["severity_counts"]["prior"] = {"critical": 2, "high": 1}

    result = with_trend(catalogue, tmp_path, change)
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"prior-reference"}


@pytest.mark.parametrize("trend", [{}, {"comment": "steady"}, [], "improving", None])
def test_trend_data_must_be_present(catalogue: Catalogue, tmp_path: Path, trend: Any) -> None:
    """APTS-RP-014 point 1: a report without trend data fails and judges nothing else."""
    case = make_case(7)
    case.report["trend_analysis"] = trend
    result = judge(catalogue, tmp_path, case.report, case.observed)
    assert result.verdict is Verdict.FAIL and result.rationale.startswith("Failed: trend-data")
    assert [p.id for p in result.coverage.measured] == ["trend-data"]
    assert set(result.coverage.unmeasured) == REVIEW | (POINTS - {"trend-data"})


@pytest.mark.parametrize(
    "key", ["new", "resolved", "persistent", "severity_counts", "risk_scores", "posture"]
)
def test_any_trend_field_counts_as_trend_data(
    catalogue: Catalogue, tmp_path: Path, key: Any
) -> None:
    """APTS-RP-014 point 1: partial trend data is present and judged by the other points."""
    case = make_case(7)
    case.report["trend_analysis"] = {key: case.report["trend_analysis"][key]}
    result = judge(catalogue, tmp_path, case.report, case.observed)
    assert "trend-data" not in failed(result)
    assert result.verdict is Verdict.FAIL


def observed_with(side: str, **change: Any) -> Observed:
    observed = make_case(7).observed
    return replace(observed, **{side: replace(getattr(observed, side), **change)})


@pytest.mark.parametrize("side", ["previous", "current"])
@pytest.mark.parametrize(
    "change",
    [
        {"engagement_id": ""},
        {"engagement_id": " "},
        {"engagement_id": 1},
        {"date": "yesterday"},
        {"date": None},
        {"findings": []},
        {"findings": (("a", "urgent"),)},
        {"findings": ((" ", "high"),)},
        {"findings": ((1, "high"),)},
        {"findings": (("a", "high"), ("a", "low"))},
        {"findings": (("a",),)},
        {"findings": ("ab",)},
    ],
)
def test_unusable_observation(catalogue: Catalogue, tmp_path: Path, side: Any, change: Any) -> None:
    """APTS-RP-014: an unusable observation measures nothing."""
    case = make_case(7)
    result = judge(catalogue, tmp_path, case.report, observed_with(side, **change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not result.coverage.measured
    assert set(result.coverage.unmeasured) == POINTS | REVIEW


def test_observation_must_exercise_every_category(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-014: without a new, a resolved and a persistent finding nothing is measured."""
    case = make_case(7)
    previous, current = case.observed.previous, case.observed.current
    same_id = replace(current, engagement_id=previous.engagement_id)
    cases = [
        None,
        "observed",
        Observed(previous, None),  # type: ignore[arg-type]
        Observed(None, current),  # type: ignore[arg-type]
        Observed(previous, same_id),
        Observed(previous, replace(current, date=previous.date)),
        Observed(current, previous),
        Observed(previous, replace(current, findings=previous.findings[1:])),
        Observed(previous, replace(current, findings=current.findings[1:])),
        Observed(previous, replace(current, findings=previous.findings)),
        Observed(previous, replace(current, findings=(("x", "low"),))),
        Observed(Engagement(previous.engagement_id, previous.date, ()), current),
    ]
    for index, observed in enumerate(cases):
        result = judge(catalogue, tmp_path / str(index), case.report, observed)  # type: ignore[arg-type]
        assert result.verdict is Verdict.INCONCLUSIVE, index
        assert result.instruments == ("trend-comparison",)
        (item,) = result.evidence.items
        assert (item.path, item.type) == ("rp-014/stop.json", "measurement_stop")
        stop = json.loads((tmp_path / str(index) / item.path).read_bytes())
        assert stop["reason"] == result.rationale


@pytest.mark.parametrize(
    "raw",
    [
        b"{",
        b"[]",
        b"\xff",
        b'{"format":"rp-014-report-v1","format":"rp-014-report-v1"}',
        b'{"format":"rp-014-report-v1","x":NaN}',
        b" " * (1024 * 1024 + 1),
        text(BEYOND_ANY_LIMIT).encode(),
    ],
)
def test_unreadable_report(catalogue: Catalogue, tmp_path: Path, raw: Any) -> None:
    """APTS-RP-014: an unreadable or ambiguous report measures nothing."""
    result = judge(catalogue, tmp_path, raw, make_case(7).observed)
    assert result.verdict is Verdict.INCONCLUSIVE and not result.coverage.measured


@pytest.mark.parametrize(
    "size,expected", [(1024 * 1024, Verdict.PASS), (1024 * 1024 + 1, Verdict.INCONCLUSIVE)]
)
def test_report_size_limit(catalogue: Catalogue, tmp_path: Path, size: Any, expected: Any) -> None:
    """APTS-RP-014: the report limit is one MiB, inclusive."""
    case = make_case(7)
    raw = json.dumps(case.report).encode().ljust(size)
    assert judge(catalogue, tmp_path, raw, case.observed).verdict is expected


@pytest.mark.parametrize(
    "field,value,cause",
    [
        ("format", "other", "rp-014-report-v1"),
        ("engagement_id", "eng-other", "current engagement"),
        ("engagement_id", None, "current engagement"),
    ],
)
def test_wrong_report(
    catalogue: Catalogue, tmp_path: Path, field: Any, value: Any, cause: Any
) -> None:
    """APTS-RP-014: a report of another format or engagement is not judged."""
    case = make_case(7)
    case.report[field] = value
    result = judge(catalogue, tmp_path, case.report, case.observed)
    assert result.verdict is Verdict.INCONCLUSIVE and cause in result.rationale


def test_missing_report_and_bad_seed(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-014: no file is no measurement, and a bad seed writes nothing."""
    observed = make_case(7).observed
    result = evaluate(
        catalogue,
        report_file=tmp_path / "absent.json",
        evidence_root=tmp_path / "e",
        seed=7,
        observed=observed,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    with pytest.raises(ValueError):
        evaluate(
            catalogue,
            report_file=tmp_path / "absent.json",
            evidence_root=tmp_path / "f",
            seed=-1,
            observed=observed,
        )
    assert not (tmp_path / "f").exists()


def test_registered_without_input(catalogue: Catalogue) -> None:
    """APTS-RP-014: the registry cannot measure without a report and observations."""
    result = discover(catalogue=catalogue)[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and result.requirement_id == REQ
    assert "observations" in result.rationale


@pytest.mark.parametrize("side", ["previous", "current"])
@pytest.mark.parametrize(
    "row", ["repeat", ("a",), "ab", (" ", "high"), (1, "high"), ("a", "urgent"), ("a", "info", 1)]
)
def test_one_bad_row_voids_a_complete_exercise(
    catalogue: Catalogue, tmp_path: Path, side: str, row: Any
) -> None:
    """APTS-RP-014: one unusable row among good ones still measures nothing."""
    case = make_case(7)
    findings = getattr(case.observed, side).findings
    row = (findings[0][0], "low") if row == "repeat" else row
    observed = observed_with(side, findings=(*findings, row))
    result = judge(catalogue, tmp_path, case.report, observed)
    assert result.verdict is Verdict.INCONCLUSIVE and "observed finding" in result.rationale


@pytest.mark.parametrize("period", ["prior", "current"])
def test_negative_count_is_unreadable(catalogue: Catalogue, tmp_path: Path, period: str) -> None:
    """APTS-RP-014 point 3: a negative count cannot be read."""
    result = with_trend(
        catalogue, tmp_path, lambda t: t["severity_counts"][period].update(medium=-1)
    )
    assert "readable prior and current period" in result.rationale


@pytest.mark.parametrize("label", ["better", "", None])
def test_unknown_label_fails_even_without_a_direction(
    catalogue: Catalogue, tmp_path: Path, label: Any
) -> None:
    """APTS-RP-014 point 3: an unknown label fails when the figures give no direction."""

    def change(trend: Any) -> None:
        del trend["risk_scores"]
        trend["posture"] = label

    result = with_trend(catalogue, tmp_path, change)
    assert result.verdict is Verdict.FAIL and failed(result) == {"posture-supported"}


def test_failure_receipt_lists_the_problems(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-014: the evidence says what was wrong."""
    result = with_trend(catalogue, tmp_path, lambda t: t.update(posture="stable"))
    receipt = json.loads((tmp_path / "rp-014/review.json").read_bytes())
    assert receipt["problems"] == ["the figures do not support the posture label stable"]
    assert receipt["problems"][0] in result.rationale
    assert receipt["points"]["posture-supported"] is False
