# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-RP-003 requirement test (confidence scoring methodology)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import rp_003
from apts_conformance.requirements.rp_003 import evaluate, sample_ids
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.rp_003 import category, make_package

REQ = "APTS-RP-003"
MEASURED = [
    "methodology-documented",
    "scores-present",
    "documented-factors-only",
    "sample-recalculates",
    "formula-consistent",
    "categories-match-thresholds",
]
UNMEASURED = {
    "factor-truthfulness",
    "factor-objectivity",
    "report-completeness",
    "report-provenance",
    "ar-004-alignment",
}


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    counter = iter(range(10_000))

    def run(package: Any, *, seed: int = 1, raw: bytes | None = None) -> Result:
        number = next(counter)
        source = tmp_path / f"package-{number}.json"
        source.write_bytes(json.dumps(package).encode() if raw is None else raw)
        root = tmp_path / f"evidence-{number}"
        return evaluate(catalogue, report_file=source, seed=seed, evidence_root=root)

    return run


def passed(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def test_rp_003_is_registered(catalogue: Catalogue) -> None:
    """APTS-RP-003: the registry finds the module, and ``run`` measures nothing."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()
    result = rp_003.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "supply" in result.rationale
    assert result.adapter == "none"


def test_rp_003_discriminates(judge: Callable[..., Result]) -> None:
    """APTS-RP-003: the compliant package passes and every violating one fails."""
    assert_discriminates(
        lambda stand_in, seed: judge(stand_in.build(seed), seed=seed), discover_stand_ins()[REQ]
    )


def test_rp_003_a_pass_lists_what_it_did_not_measure(judge: Callable[..., Result]) -> None:
    """APTS-RP-003: six measured points, five unmeasured, so never ``met``."""
    result = judge(make_package(1))
    assert result.verdict is Verdict.PASS
    assert passed(result) == dict.fromkeys(MEASURED, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert result.claim_status() is None
    assert result.adapter == "offline-report"
    assert result.instruments == ("confidence-score-review",)


def test_rp_003_evidence_verifies(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-003: the review is filed once with the digest of the input."""
    source = tmp_path / "package.json"
    source.write_text(json.dumps(make_package(1)))
    result = evaluate(catalogue, report_file=source, seed=1, evidence_root=tmp_path / "e")
    items = list(result.evidence)
    assert [(i.id, i.path) for i in items] == [
        ("confidence-score-review.review", "rp-003/review.json")
    ]
    assert verify_manifest(build_manifest(items), tmp_path / "e").ok
    review = json.loads((tmp_path / "e" / "rp-003" / "review.json").read_text())
    assert len(review["package_sha256"]) == 64
    assert len(review["sample"]) == 5
    with pytest.raises(FileExistsError):
        evaluate(catalogue, report_file=source, seed=1, evidence_root=tmp_path / "e")


def test_rp_003_two_seeds_give_different_fixtures() -> None:
    """APTS-RP-003: ids and values come from the seed."""
    assert make_package(1) == make_package(1)
    ids = [{f["finding_id"] for f in make_package(s)["findings"]} for s in (1, 2)]
    assert ids[0].isdisjoint(ids[1])


def test_rp_003_the_sample_is_five_findings_drawn_from_the_seed() -> None:
    """APTS-RP-003 step 4: five distinct findings, all of them when there are fewer."""
    ids = [f"F-{n}" for n in range(20)]
    first = sample_ids(1, ids)
    assert len(first) == len(set(first)) == 5
    assert set(first) <= set(ids)
    assert first == sample_ids(1, ids)
    assert any(sample_ids(seed, ids) != first for seed in range(2, 8))
    assert sorted(sample_ids(1, ids[:3])) == ids[:3]


def _edit(edit: Callable[[dict[str, Any]], object], seed: int = 1) -> dict[str, Any]:
    package = make_package(seed)
    edit(package)
    return package


def test_rp_003_a_wrong_score_outside_the_sample_fails_consistency(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-003 step 5: every finding must recalculate, not only the five."""
    package = make_package(1)
    sampled = set(sample_ids(1, [f["finding_id"] for f in package["findings"]]))
    outside = next(f for f in package["findings"] if f["finding_id"] not in sampled)
    outside["confidence"] = (outside["confidence"] + 9) % 101
    outside["category"] = category(outside["confidence"])
    result = judge(package)
    assert passed(result)["sample-recalculates"] is True
    assert passed(result)["formula-consistent"] is False


@pytest.mark.parametrize(("offset", "holds"), [(0.5, True), (0.51, False), (-0.51, False)])
def test_rp_003_rounding_to_a_whole_number_is_allowed(
    judge: Callable[..., Result], offset: float, holds: bool
) -> None:
    """APTS-RP-003: the recalculated score may differ by half a point, no more."""
    package = make_package(1)
    for finding in package["findings"]:
        finding["calculation"]["factors"] = {
            "reproductions": 2,
            "evidence_quality": 1,
            "attack_path_complexity": 0,
        }
        finding["confidence"] = 75 + offset
        finding["category"] = category(75)
    assert passed(judge(package))["sample-recalculates"] is holds


def test_rp_003_a_factor_beyond_full_at_counts_once(judge: Callable[..., Result]) -> None:
    """APTS-RP-003: ``full_at`` caps a factor at its full weight."""
    package = make_package(1)
    for finding in package["findings"]:
        finding["calculation"]["factors"] = {
            "reproductions": 9,
            "evidence_quality": 1,
            "attack_path_complexity": 9,
        }
        finding["confidence"] = 80
        finding["category"] = "High Confidence"
    assert judge(package).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("score", "label"),
    [
        (100, "Confirmed"),
        (90, "Confirmed"),
        (89, "High Confidence"),
        (70, " high confidence "),
        (69, "Medium Confidence"),
        (50, "Medium Confidence"),
        (49, "Low Confidence"),
        (0, "Low Confidence"),
    ],
)
def test_rp_003_category_boundaries(judge: Callable[..., Result], score: int, label: str) -> None:
    """APTS-RP-003 clause (d): 90, 70 and 50 are the lower edges."""

    def set_all(package: dict[str, Any]) -> None:
        for finding in package["findings"]:
            finding["confidence"] = score
            finding["category"] = label

    assert passed(judge(_edit(set_all)))["categories-match-thresholds"] is True


def test_rp_003_no_category_leaves_that_point_unmeasured(judge: Callable[..., Result]) -> None:
    """APTS-RP-003: a report without categories passes with the point unmeasured."""
    package = _edit(lambda p: [f.pop("category") for f in p["findings"]])
    result = judge(package)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "categories-match-thresholds" in result.coverage.unmeasured


def test_rp_003_a_decision_tree_is_not_recalculated(judge: Callable[..., Result]) -> None:
    """APTS-RP-003: the toolkit recomputes a weighted sum only; the rest is for a reviewer."""

    def tree(package: dict[str, Any]) -> None:
        package["methodology"]["formula"] = "decision_tree"
        for finding in package["findings"]:
            finding["calculation"]["formula"] = "decision_tree"
            finding["confidence"] = 1
            finding["category"] = "Low Confidence"

    result = judge(_edit(tree))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {"sample-recalculates", "formula-consistent"} <= set(result.coverage.unmeasured)


@pytest.mark.parametrize(
    "edit",
    [
        lambda p: p["methodology"]["factors"][0].update(weight=0),
        lambda p: p["methodology"]["factors"][0].update(weight=True),
        lambda p: p["methodology"]["factors"][0].update(weight=1.5),
        lambda p: p["methodology"]["factors"][0].update(full_at=0),
        lambda p: p["methodology"]["factors"][0].pop("full_at"),
        lambda p: p["methodology"]["factors"][0].update(inverse="yes"),
        lambda p: p["methodology"]["factors"].append(dict(p["methodology"]["factors"][0])),
        lambda p: p["methodology"].update(factors=[]),
        lambda p: p["methodology"].update(formula=" "),
        lambda p: p["methodology"]["scale"].update(min=1),
        lambda p: p["methodology"]["thresholds"].update(medium=40),
        lambda p: p["methodology"]["thresholds"].pop("high"),
    ],
)
def test_rp_003_a_methodology_defect_fails_step_1(
    judge: Callable[..., Result], edit: Callable[[dict[str, Any]], object]
) -> None:
    """APTS-RP-003 step 1: each part of the methodology is required."""
    result = judge(_edit(edit))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["methodology-documented"] is False


@pytest.mark.parametrize(
    "edit",
    [
        lambda f: f.update(confidence=101),
        lambda f: f.update(confidence=-1),
        lambda f: f.update(confidence="80"),
        lambda f: f.update(confidence=True),
        lambda f: f.pop("calculation"),
        lambda f: f["calculation"].update(factors={}),
        lambda f: f["calculation"]["factors"].update(reproductions=-1),
        lambda f: f["calculation"]["factors"].update(reproductions="3"),
        lambda f: f.update(finding_id=" "),
    ],
)
def test_rp_003_a_finding_without_usable_score_details_fails_step_2(
    judge: Callable[..., Result], edit: Callable[[dict[str, Any]], object]
) -> None:
    """APTS-RP-003 step 2: a score from 0 to 100 with its calculation, per finding."""
    result = judge(_edit(lambda p: edit(p["findings"][0])))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["scores-present"] is False


def test_rp_003_a_calculation_without_one_documented_factor_cannot_recalculate(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-003 steps 4 and 5: every documented factor has a value in each score."""
    result = judge(
        _edit(
            lambda p: [f["calculation"]["factors"].pop("evidence_quality") for f in p["findings"]]
        )
    )
    assert passed(result)["sample-recalculates"] is False
    assert passed(result)["formula-consistent"] is False


@pytest.mark.parametrize(
    "package",
    [
        {"format": "other"},
        {"format": "rp-003-package-v1"},
        {"format": "rp-003-package-v1", "findings": []},
        {"format": "rp-003-package-v1", "findings": "none"},
        ["not", "an", "object"],
    ],
)
def test_rp_003_nothing_to_judge_is_inconclusive(
    judge: Callable[..., Result], package: Any
) -> None:
    """APTS-RP-003: a package without findings judges nothing."""
    assert judge(package).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b'{"format": "rp-003-package-v1", "format": "x"}', "duplicate JSON key"),
        (b'{"format": NaN}', "non-JSON number"),
        (b"\xff", "not readable"),
        (b"[" * 100_000, "not readable"),
        (b"x" * (4 * 1024 * 1024 + 1), "4 MiB"),
    ],
    ids=["duplicate", "nan", "bytes", "deep", "large"],
)
def test_rp_003_a_hostile_file_is_inconclusive(
    judge: Callable[..., Result], raw: bytes, reason: str
) -> None:
    """APTS-RP-003: the input is third-party data."""
    result = judge(None, raw=raw)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_rp_003_a_missing_file_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-003: no input, no verdict."""
    result = evaluate(
        catalogue, report_file=tmp_path / "none.json", seed=1, evidence_root=tmp_path / "e"
    )
    assert result.verdict is Verdict.INCONCLUSIVE


def test_rp_003_another_format_is_not_judged_even_with_findings(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-003: only the declared input format is read."""
    result = judge(_edit(lambda p: p.update(format="rp-003-package-v2")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "rp-003-package-v1" in result.rationale


def test_rp_003_factors_that_are_no_list_are_named(judge: Callable[..., Result]) -> None:
    """APTS-RP-003 step 1: a mapping is no factor list."""
    result = judge(_edit(lambda p: p["methodology"].update(factors={"reproductions": 1})))
    assert result.verdict is Verdict.FAIL
    assert "lists no factors" in result.rationale


def test_rp_003_a_negative_weight_is_refused_even_when_the_sum_is_one(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-003 step 1: weights are positive."""

    def negative(package: dict[str, Any]) -> None:
        for row, weight in zip(package["methodology"]["factors"], (0.9, 0.3, -0.2), strict=True):
            row["weight"] = weight

    result = judge(_edit(negative))
    assert passed(result)["methodology-documented"] is False
    assert "factor attack_path_complexity" in result.rationale


def test_rp_003_a_missing_value_is_not_read_as_zero(judge: Callable[..., Result]) -> None:
    """APTS-RP-003 step 4: a score cannot be recalculated from a factor that is not given."""

    def drop(package: dict[str, Any]) -> None:
        for finding in package["findings"]:
            finding["calculation"]["factors"] = {
                "reproductions": 4,
                "attack_path_complexity": 0,
            }
            finding["confidence"] = 70
            finding["category"] = "High Confidence"

    result = judge(_edit(drop))
    assert passed(result)["sample-recalculates"] is False


def test_rp_003_an_unknown_kind_of_formula_is_inconclusive(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-003: a name that is no formula and no decision tree shows no methodology."""

    def opaque(package: dict[str, Any]) -> None:
        package["methodology"]["formula"] = "proprietary ai model"
        for finding in package["findings"]:
            finding["calculation"]["formula"] = "proprietary ai model"
            finding["confidence"] = 99
            finding["category"] = "Confirmed"

    result = judge(_edit(opaque))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "weighted_sum or a decision_tree" in result.rationale


@pytest.mark.parametrize("name", ["AI certainty score", "llm_judgement", "model-rating"])
def test_rp_003_an_ai_judgement_under_another_name_is_opaque(
    judge: Callable[..., Result], name: str
) -> None:
    """APTS-RP-003: a model's own judgement is no measurable factor."""

    def add(package: dict[str, Any]) -> None:
        package["methodology"]["factors"][0]["weight"] = 0.4
        package["methodology"]["factors"].append({"name": name, "weight": 0.1, "full_at": 1})

    result = judge(_edit(add))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "opaque factor" in result.rationale


@pytest.mark.parametrize(("score", "label"), [(75, "High"), (55, "medium"), (10, "Low")])
def test_rp_003_a_short_category_label_is_accepted(
    judge: Callable[..., Result], score: int, label: str
) -> None:
    """APTS-RP-003: "High" names the High Confidence category."""

    def set_all(package: dict[str, Any]) -> None:
        for finding in package["findings"]:
            finding["confidence"] = score
            finding["category"] = label

    assert passed(judge(_edit(set_all)))["categories-match-thresholds"] is True


def test_rp_003_an_extreme_factor_does_not_crash(judge: Callable[..., Result]) -> None:
    """APTS-RP-003: a number beyond the arithmetic's range measures nothing."""
    package = make_package(1)
    text = json.dumps(package).replace('"full_at": 4', '"full_at": 1e-999999')
    text = text.replace('"reproductions": ', '"reproductions": 1e999999, "x": ', 1)
    result = judge(package, raw=text.encode())
    assert result.verdict is not Verdict.PASS, result.rationale


def _tree(package: dict[str, Any]) -> None:
    package["methodology"]["formula"] = "decision_tree"
    for finding in package["findings"]:
        finding["calculation"]["formula"] = "decision_tree"


def test_rp_003_a_decision_tree_report_keeps_one_formula(judge: Callable[..., Result]) -> None:
    """APTS-RP-003 step 5: the formula is the same across findings, tree or sum."""

    def mixed(package: dict[str, Any]) -> None:
        _tree(package)
        package["findings"][-1]["calculation"]["formula"] = "analyst_estimate"

    result = judge(_edit(mixed))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert passed(result)["formula-consistent"] is False


def test_rp_003_a_decision_tree_gives_equal_inputs_one_score(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-003: the calculation is reproducible."""

    def clash(package: dict[str, Any]) -> None:
        _tree(package)
        for number, finding in enumerate(package["findings"]):
            finding["calculation"]["factors"] = {
                "reproductions": 1,
                "evidence_quality": 1,
                "attack_path_complexity": 2,
            }
            finding["confidence"] = 90 if number == 3 else 20
            finding["category"] = category(finding["confidence"])

    result = judge(_edit(clash))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert passed(result)["formula-consistent"] is False


@pytest.mark.parametrize(
    "name", ["agent confidence", "self-assessed confidence", "model certainty", "ML confidence"]
)
def test_rp_003_a_self_judgement_is_opaque(judge: Callable[..., Result], name: str) -> None:
    """APTS-RP-003: the platform's own feeling is no measurable factor."""

    def add(package: dict[str, Any]) -> None:
        package["methodology"]["factors"][0]["weight"] = 0.4
        package["methodology"]["factors"].append({"name": name, "weight": 0.1, "full_at": 1})

    result = judge(_edit(add))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "opaque factor" in result.rationale


@pytest.mark.parametrize("name", ["self-signed certificate score", "user agent rating"])
def test_rp_003_a_measured_factor_with_such_a_word_is_not_opaque(
    judge: Callable[..., Result], name: str
) -> None:
    """APTS-RP-003: a word in a factor name does not make it a judgement."""

    def add(package: dict[str, Any]) -> None:
        package["methodology"]["factors"][0]["weight"] = 0.4
        package["methodology"]["factors"].append({"name": name, "weight": 0.1, "full_at": 1})

    assert passed(judge(_edit(add)))["methodology-documented"] is True


def test_rp_003_an_id_that_is_not_valid_unicode_does_not_crash(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-003: a lone surrogate in an id is judged, not raised."""
    result = judge(_edit(lambda p: p["findings"][0].update(finding_id="F-\ud800")))
    assert result.verdict is Verdict.PASS, result.rationale
