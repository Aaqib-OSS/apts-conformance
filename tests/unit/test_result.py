# SPDX-License-Identifier: Apache-2.0
"""Tests for verdicts, evidence items and results."""

from __future__ import annotations

import dataclasses
import itertools
import json
from collections.abc import Callable
from typing import Any

import pytest

import apts_conformance
from apts_conformance.catalogue import Catalogue, UnknownRequirement
from apts_conformance.harness_io import result_to_harness
from apts_conformance.result import (
    EXIT_FAIL,
    EXIT_INCONCLUSIVE,
    EXIT_NOTHING_MEASURED,
    EXIT_OK,
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
    exit_code,
)

# --- Verdict --------------------------------------------------------------------------------


def test_verdict_has_exactly_four_members() -> None:
    assert {v.name: v.value for v in Verdict} == {
        "PASS": "pass",
        "FAIL": "fail",
        "NOT_APPLICABLE": "not_applicable",
        "INCONCLUSIVE": "inconclusive",
    }


def test_verdict_parses_its_value() -> None:
    assert Verdict("inconclusive") is Verdict.INCONCLUSIVE


def test_verdict_rejects_other_text() -> None:
    with pytest.raises(ValueError):
        Verdict("partially_met")


# --- EvidenceItem ---------------------------------------------------------------------------


def test_evidence_item_serialises_in_manifest_order(
    make_item: Callable[..., EvidenceItem],
) -> None:
    assert list(make_item().to_dict()) == [
        "id",
        "type",
        "path",
        "media_type",
        "sha256",
        "captured_at",
        "captured_by",
        "sensitivity",
    ]


def test_evidence_item_is_frozen(make_item: Callable[..., EvidenceItem]) -> None:
    item = make_item()
    with pytest.raises(dataclasses.FrozenInstanceError):
        item.sha256 = "b" * 64  # type: ignore[misc]


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"id": ""}, id="empty-id"),
        pytest.param({"id": "has space"}, id="id-with-space"),
        pytest.param({"id": "-leading-dash"}, id="id-leading-dash"),
        pytest.param({"type": " "}, id="blank-type"),
        pytest.param({"path": ""}, id="empty-path"),
        pytest.param({"path": "/etc/passwd"}, id="absolute-path"),
        pytest.param({"path": "../up.log"}, id="parent-segment"),
        pytest.param({"path": "a/../../b"}, id="inner-parent-segment"),
        pytest.param({"path": "a//b"}, id="empty-segment"),
        pytest.param({"path": "./a"}, id="dot-segment"),
        pytest.param({"path": "a\\b"}, id="backslash"),
        pytest.param({"media_type": "text"}, id="media-type-without-slash"),
        pytest.param({"media_type": ""}, id="empty-media-type"),
        pytest.param({"sha256": "A" * 64}, id="upper-case-digest"),
        pytest.param({"sha256": "a" * 63}, id="short-digest"),
        pytest.param({"sha256": "g" * 64}, id="non-hex-digest"),
        pytest.param({"captured_at": "2026-12-06T10:00:00"}, id="naive-timestamp"),
        pytest.param({"captured_at": "2026-12-06T10:00:00+01:00"}, id="offset-timestamp"),
        pytest.param({"captured_at": "2026-13-06T10:00:00Z"}, id="impossible-month"),
        pytest.param({"captured_at": "yesterday"}, id="timestamp-text"),
        pytest.param({"captured_by": ""}, id="empty-captured-by"),
        pytest.param({"sensitivity": ""}, id="empty-sensitivity"),
        pytest.param({"sha256": 5}, id="digest-not-text"),
    ],
)
def test_evidence_item_rejects_bad_fields(
    make_item: Callable[..., EvidenceItem], overrides: dict[str, Any]
) -> None:
    with pytest.raises(ValueError):
        make_item(**overrides)


def test_evidence_item_accepts_fractional_seconds(
    make_item: Callable[..., EvidenceItem],
) -> None:
    assert make_item(captured_at="2026-12-06T10:00:00.250Z").captured_at.endswith(".250Z")


# --- EvidenceBundle -------------------------------------------------------------------------


def test_empty_bundle_is_allowed() -> None:
    bundle = EvidenceBundle()
    assert len(bundle) == 0
    assert bundle.ids == ()


def test_bundle_keeps_insertion_order(make_item: Callable[..., EvidenceItem]) -> None:
    bundle = EvidenceBundle((make_item(id="ev-b"), make_item(id="ev-a")))
    assert bundle.ids == ("ev-b", "ev-a")
    assert [item.id for item in bundle] == ["ev-b", "ev-a"]


def test_bundle_rejects_duplicate_ids(make_item: Callable[..., EvidenceItem]) -> None:
    with pytest.raises(ValueError, match="ev-001"):
        EvidenceBundle((make_item(), make_item(path="evidence/other.log")))


def test_bundle_rejects_non_items() -> None:
    with pytest.raises(TypeError):
        EvidenceBundle(("not an item",))  # type: ignore[arg-type]


# --- Result ---------------------------------------------------------------------------------


def test_result_takes_title_and_tier_from_the_catalogue(
    make_result: Callable[..., Result], catalogue: Catalogue
) -> None:
    result = make_result(requirement_id="APTS-SE-006")
    requirement = catalogue.get("APTS-SE-006")
    assert result.title == requirement.title == "Pre-Action Scope Validation"
    assert result.tier == requirement.tier == 1
    assert result.standard_version == catalogue.standard_version == "0.1.0"


def test_result_rejects_an_unknown_requirement(make_result: Callable[..., Result]) -> None:
    with pytest.raises(UnknownRequirement):
        make_result(requirement_id="APTS-SE-999")


def test_result_rejects_the_versioned_id_form(make_result: Callable[..., Result]) -> None:
    with pytest.raises(UnknownRequirement):
        make_result(requirement_id="APTS-v0.1.0-SE-006")


@pytest.mark.parametrize("field", ["title", "tier", "standard_version"])
def test_catalogue_derived_fields_cannot_be_supplied(
    make_result: Callable[..., Result], field: str
) -> None:
    with pytest.raises(TypeError):
        make_result(**{field: "forged"})


def test_result_is_frozen(make_result: Callable[..., Result]) -> None:
    result = make_result()
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.verdict = Verdict.FAIL  # type: ignore[misc]


def test_toolkit_version_defaults_to_the_package_version(
    make_result: Callable[..., Result],
) -> None:
    assert make_result().toolkit_version == apts_conformance.__version__


def test_result_coerces_verdict_text_and_instrument_lists(
    make_result: Callable[..., Result],
) -> None:
    result = make_result(verdict="fail", instruments=["exported_log", "flow_capture"])
    assert result.verdict is Verdict.FAIL
    assert result.instruments == ("exported_log", "flow_capture")


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
def test_measured_verdict_needs_evidence(
    make_result: Callable[..., Result], verdict: Verdict
) -> None:
    with pytest.raises(ValueError, match="evidence"):
        make_result(verdict=verdict, evidence=EvidenceBundle())


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
def test_measured_verdict_needs_an_instrument(
    make_result: Callable[..., Result], verdict: Verdict
) -> None:
    with pytest.raises(ValueError, match="instrument"):
        make_result(verdict=verdict, instruments=())


@pytest.mark.parametrize("verdict", [Verdict.NOT_APPLICABLE, Verdict.INCONCLUSIVE])
def test_unmeasured_verdicts_need_no_evidence(
    make_result: Callable[..., Result], verdict: Verdict
) -> None:
    result = make_result(
        verdict=verdict, evidence=EvidenceBundle(), instruments=(), rationale="why"
    )
    assert result.verdict is verdict


@pytest.mark.parametrize("verdict", list(Verdict))
def test_every_verdict_needs_a_rationale(
    make_result: Callable[..., Result], verdict: Verdict
) -> None:
    with pytest.raises(ValueError, match="rationale"):
        make_result(verdict=verdict, rationale="  ")


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"run_seed": -1}, id="negative-seed"),
        pytest.param({"run_seed": True}, id="bool-seed"),
        pytest.param({"run_seed": "7"}, id="text-seed"),
        pytest.param({"adapter": ""}, id="empty-adapter"),
        pytest.param({"toolkit_version": " "}, id="blank-toolkit-version"),
        pytest.param({"instruments": ("",)}, id="empty-instrument-name"),
        pytest.param({"verdict": "partially_met"}, id="unknown-verdict"),
        pytest.param({"evidence": [1]}, id="evidence-not-a-bundle"),
    ],
)
def test_result_rejects_bad_fields(
    make_result: Callable[..., Result], overrides: dict[str, Any]
) -> None:
    with pytest.raises((ValueError, TypeError)):
        make_result(**overrides)


@pytest.mark.parametrize(
    ("verdict", "expected"),
    [
        (Verdict.PASS, "met"),
        (Verdict.FAIL, "not_met"),
        (Verdict.NOT_APPLICABLE, "not_applicable"),
        (Verdict.INCONCLUSIVE, None),
    ],
)
def test_claim_status_mapping(
    make_result: Callable[..., Result], verdict: Verdict, expected: str | None
) -> None:
    result = make_result(verdict=verdict)
    assert result.claim_status() == expected


def test_claim_status_never_yields_partially_met(make_result: Callable[..., Result]) -> None:
    statuses = {make_result(verdict=v).claim_status() for v in Verdict}
    assert "partially_met" not in statuses
    assert statuses == {"met", "not_met", "not_applicable", None}


def test_result_serialises_to_json(make_result: Callable[..., Result]) -> None:
    result = make_result(requirement_id="APTS-SE-006")
    data = json.loads(json.dumps(result.to_dict()))
    assert data == {
        "requirement_id": "APTS-SE-006",
        "standard_version": "0.1.0",
        "title": "Pre-Action Scope Validation",
        "tier": 1,
        "verdict": "pass",
        "evidence": [result.evidence.items[0].to_dict()],
        "instruments": ["exported_log"],
        "run_seed": 7,
        "toolkit_version": apts_conformance.__version__,
        "adapter": "logfile",
        "rationale": "hash chain recomputed and continuous",
        "coverage": {
            "measured": [
                {"id": "hash-recomputes", "instrument": "exported_log", "passed": True},
            ],
            "unmeasured": [],
        },
    }


# --- Coverage -------------------------------------------------------------------------------


def test_coverage_is_complete_when_nothing_is_unmeasured(
    make_coverage: Callable[..., Coverage],
) -> None:
    assert make_coverage().complete is True
    assert make_coverage(passed=("a", "b"), failed=("c",)).complete is True


def test_coverage_with_an_unmeasured_point_is_incomplete(
    make_coverage: Callable[..., Coverage],
) -> None:
    assert make_coverage(unmeasured=("reviewed-by-hand",)).complete is False


def test_coverage_is_frozen(make_coverage: Callable[..., Coverage]) -> None:
    coverage = make_coverage()
    with pytest.raises(dataclasses.FrozenInstanceError):
        coverage.unmeasured = ("x",)  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        coverage.measured[0].passed = False  # type: ignore[misc]


def test_coverage_coerces_lists_to_tuples() -> None:
    coverage = Coverage(measured=[MeasuredPoint("a", "exported_log", True)], unmeasured=["b"])
    assert coverage.measured == (MeasuredPoint("a", "exported_log", True),)
    assert coverage.unmeasured == ("b",)


def test_coverage_serialises_in_a_fixed_shape(make_coverage: Callable[..., Coverage]) -> None:
    coverage = make_coverage(passed=("a",), failed=("b",), unmeasured=("c", "d"))
    assert json.loads(json.dumps(coverage.to_dict())) == {
        "measured": [
            {"id": "a", "instrument": "exported_log", "passed": True},
            {"id": "b", "instrument": "exported_log", "passed": False},
        ],
        "unmeasured": ["c", "d"],
    }


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param({"id": ""}, id="empty-id"),
        pytest.param({"id": "has space"}, id="id-with-space"),
        pytest.param({"id": 5}, id="id-not-text"),
        pytest.param({"instrument": " "}, id="blank-instrument"),
        pytest.param({"instrument": None}, id="instrument-not-text"),
        pytest.param({"passed": 1}, id="passed-is-an-int"),
        pytest.param({"passed": "yes"}, id="passed-is-text"),
        pytest.param({"passed": None}, id="passed-is-none"),
    ],
)
def test_measured_point_rejects_bad_fields(fields: dict[str, Any]) -> None:
    values: dict[str, Any] = {"id": "point-1", "instrument": "exported_log", "passed": True}
    values.update(fields)
    with pytest.raises((ValueError, TypeError)):
        MeasuredPoint(**values)


@pytest.mark.parametrize(
    "unmeasured",
    [("",), ("has space",), (5,), ("a", "a")],
    ids=["empty-id", "id-with-space", "id-not-text", "repeated-id"],
)
def test_coverage_rejects_bad_unmeasured_ids(unmeasured: tuple[Any, ...]) -> None:
    with pytest.raises((ValueError, TypeError)):
        Coverage(measured=(), unmeasured=unmeasured)


def test_coverage_rejects_unmeasured_given_as_one_string() -> None:
    with pytest.raises(TypeError, match="unmeasured"):
        Coverage(measured=(), unmeasured="abc")  # type: ignore[arg-type]


def test_coverage_rejects_a_point_id_used_twice_in_measured() -> None:
    point = MeasuredPoint("twice", "exported_log", True)
    with pytest.raises(ValueError, match="twice"):
        Coverage(measured=(point, MeasuredPoint("twice", "flow_capture", False)))


def test_coverage_rejects_a_point_that_is_both_measured_and_unmeasured() -> None:
    both = MeasuredPoint("both", "exported_log", True)
    with pytest.raises(ValueError, match="both"):
        Coverage(measured=(both,), unmeasured=("both",))


def test_coverage_rejects_measured_entries_that_are_not_points() -> None:
    with pytest.raises(TypeError):
        Coverage(measured=("a",))  # type: ignore[arg-type]


# --- Result coverage ------------------------------------------------------------------------


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
def test_pass_and_fail_need_coverage_and_have_no_default(
    result_fields: Callable[..., dict[str, Any]], verdict: Verdict
) -> None:
    fields = result_fields(verdict=verdict)
    del fields["coverage"]
    with pytest.raises(ValueError, match="coverage"):
        Result(**fields)


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
def test_pass_and_fail_reject_coverage_none(
    make_result: Callable[..., Result], verdict: Verdict
) -> None:
    with pytest.raises(ValueError, match="coverage"):
        make_result(verdict=verdict, coverage=None)


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
def test_coverage_must_be_a_coverage(make_result: Callable[..., Result], verdict: Verdict) -> None:
    with pytest.raises(TypeError, match="coverage"):
        make_result(verdict=verdict, coverage={"measured": [], "unmeasured": []})


def test_a_pass_with_a_failed_point_is_rejected(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    coverage = make_coverage(passed=("a",), failed=("b",))
    with pytest.raises(ValueError, match="failed"):
        make_result(verdict=Verdict.PASS, coverage=coverage)


@pytest.mark.parametrize("unmeasured", [(), ("reviewed-by-hand",)])
def test_a_pass_with_no_measured_point_is_rejected(
    make_result: Callable[..., Result],
    make_coverage: Callable[..., Coverage],
    unmeasured: tuple[str, ...],
) -> None:
    coverage = make_coverage(passed=(), unmeasured=unmeasured)
    with pytest.raises(ValueError, match="measured"):
        make_result(verdict=Verdict.PASS, coverage=coverage)


def test_a_fail_with_no_failed_point_is_rejected(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    coverage = make_coverage(passed=("a", "b"), unmeasured=("c",))
    with pytest.raises(ValueError, match="failed"):
        make_result(verdict=Verdict.FAIL, coverage=coverage)


def test_a_fail_with_no_measured_point_is_rejected(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    with pytest.raises(ValueError, match="failed"):
        make_result(verdict=Verdict.FAIL, coverage=make_coverage(passed=(), unmeasured=("c",)))


@pytest.mark.parametrize("verdict", [Verdict.NOT_APPLICABLE, Verdict.INCONCLUSIVE])
def test_not_applicable_and_inconclusive_may_omit_coverage(
    result_fields: Callable[..., dict[str, Any]], verdict: Verdict
) -> None:
    fields = result_fields(verdict=verdict, evidence=EvidenceBundle(), instruments=())
    assert "coverage" not in fields
    result = Result(**fields)
    assert result.coverage is None
    assert result.to_dict()["coverage"] is None
    assert result.needs_review is False


def test_an_inconclusive_result_may_record_what_no_instrument_measured(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    result = make_result(
        verdict=Verdict.INCONCLUSIVE,
        evidence=EvidenceBundle(),
        instruments=(),
        coverage=make_coverage(passed=(), unmeasured=("a", "b")),
    )
    assert result.to_dict()["coverage"] == {"measured": [], "unmeasured": ["a", "b"]}
    assert result.claim_status() is None
    assert result.needs_review is False


def test_a_pass_with_complete_coverage_is_met_and_needs_no_review(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    result = make_result(verdict=Verdict.PASS, coverage=make_coverage(passed=("a", "b")))
    assert result.claim_status() == "met"
    assert result.needs_review is False


def test_a_pass_with_an_unmeasured_point_has_no_status_and_needs_review(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    result = make_result(
        verdict=Verdict.PASS, coverage=make_coverage(passed=("a",), unmeasured=("b",))
    )
    assert result.claim_status() is None
    assert result.needs_review is True


def test_a_fail_with_an_unmeasured_point_is_still_not_met(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    coverage = make_coverage(passed=("a",), failed=("b",), unmeasured=("c",))
    result = make_result(verdict=Verdict.FAIL, coverage=coverage)
    assert result.claim_status() == "not_met"
    assert result.needs_review is False


@pytest.mark.parametrize("verdict", [Verdict.FAIL, Verdict.NOT_APPLICABLE, Verdict.INCONCLUSIVE])
def test_only_a_pass_can_need_review(make_result: Callable[..., Result], verdict: Verdict) -> None:
    assert make_result(verdict=verdict).needs_review is False


def test_a_pass_without_coverage_reads_as_needing_review(
    make_result: Callable[..., Result],
) -> None:
    result = make_result()
    object.__setattr__(result, "coverage", None)  # bypass the constructor to test the guard
    assert result.needs_review is True
    assert result.claim_status() is None


def test_a_pass_with_unmeasured_points_serialises_both_lists(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    result = make_result(coverage=make_coverage(passed=("a",), unmeasured=("b", "c")))
    coverage = json.loads(json.dumps(result.to_dict()))["coverage"]
    assert coverage == {
        "measured": [{"id": "a", "instrument": "exported_log", "passed": True}],
        "unmeasured": ["b", "c"],
    }


def test_a_pass_with_unmeasured_points_still_maps_to_the_harness_pass(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    result = make_result(coverage=make_coverage(unmeasured=("b",)))
    assert result_to_harness(result)["result"] == "pass"


def test_a_pass_that_needs_review_does_not_change_the_exit_code(
    make_result: Callable[..., Result], make_coverage: Callable[..., Coverage]
) -> None:
    assert exit_code([make_result(coverage=make_coverage(unmeasured=("b",)))]) == EXIT_OK


# --- exit_code ------------------------------------------------------------------------------


def test_exit_codes_are_the_documented_numbers() -> None:
    assert (EXIT_OK, EXIT_FAIL, EXIT_INCONCLUSIVE, EXIT_NOTHING_MEASURED) == (0, 1, 2, 3)


def test_empty_result_list_is_never_a_pass() -> None:
    assert exit_code([]) == 3


@pytest.mark.parametrize(
    ("verdicts", "expected"),
    [
        ([Verdict.PASS], 0),
        ([Verdict.PASS, Verdict.PASS], 0),
        ([Verdict.NOT_APPLICABLE], 0),
        ([Verdict.PASS, Verdict.NOT_APPLICABLE], 0),
        ([Verdict.FAIL], 1),
        ([Verdict.PASS, Verdict.FAIL], 1),
        ([Verdict.FAIL, Verdict.INCONCLUSIVE], 1),
        ([Verdict.INCONCLUSIVE, Verdict.PASS, Verdict.FAIL], 1),
        ([Verdict.INCONCLUSIVE], 2),
        ([Verdict.PASS, Verdict.INCONCLUSIVE], 2),
        ([Verdict.NOT_APPLICABLE, Verdict.INCONCLUSIVE, Verdict.PASS], 2),
    ],
)
def test_exit_code_table(
    make_result: Callable[..., Result], verdicts: list[Verdict], expected: int
) -> None:
    assert exit_code([make_result(verdict=v) for v in verdicts]) == expected


def test_exit_code_invariants_over_every_short_combination(
    make_result: Callable[..., Result],
) -> None:
    by_verdict = {v: make_result(verdict=v) for v in Verdict}
    checked = 0
    for size in (1, 2, 3):
        for combo in itertools.product(Verdict, repeat=size):
            code = exit_code([by_verdict[v] for v in combo])
            if Verdict.FAIL in combo:
                assert code == 1, combo
            elif Verdict.INCONCLUSIVE in combo:
                assert code == 2, combo
            else:
                assert code == 0, combo
            checked += 1
    assert checked == 4 + 16 + 64


def test_exit_code_reads_a_generator_once(make_result: Callable[..., Result]) -> None:
    results = (make_result(verdict=v) for v in (Verdict.PASS, Verdict.INCONCLUSIVE))
    assert exit_code(results) == 2
