# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-RP-012 requirement test (remediation guidance and prioritization)."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import rp_012
from apts_conformance.requirements.rp_012 import evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.rp_012 import make_report

REQ = "APTS-RP-012"
MEASURED = [
    "remediation-present",
    "effort-categorized",
    "priority-matches-matrix",
    "unavailability-disclosed",
]
UNMEASURED = {
    "fix-adequacy",
    "effort-accuracy",
    "reference-relevance",
    "report-completeness",
    "report-provenance",
    "exception-adequacy",
}


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    counter = iter(range(10_000))

    def run(report: Any, *, seed: int = 1, raw: bytes | None = None) -> Result:
        number = next(counter)
        path = tmp_path / f"report-{number}.json"
        path.write_bytes(json.dumps(report).encode() if raw is None else raw)
        return evaluate(
            catalogue, report_file=path, seed=seed, evidence_root=tmp_path / f"e-{number}"
        )

    return run


def passed(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def edited(edit: Callable[[list[dict[str, Any]], list[dict[str, Any]]], object]) -> dict[str, Any]:
    """The compliant report with ``edit(findings, matrix)`` applied."""
    report = make_report(1)
    edit(report["findings"], report["priority_matrix"])
    return report


def test_rp_012_is_registered(catalogue: Catalogue) -> None:
    """APTS-RP-012: the registry finds the module, and ``run`` measures nothing."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()
    result = rp_012.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "supply" in result.rationale


def test_rp_012_discriminates(judge: Callable[..., Result]) -> None:
    """APTS-RP-012: the compliant report passes and every violating one fails."""
    assert_discriminates(
        lambda stand_in, seed: judge(stand_in.build(seed), seed=seed), discover_stand_ins()[REQ]
    )


def test_rp_012_a_pass_lists_what_it_did_not_measure(judge: Callable[..., Result]) -> None:
    """APTS-RP-012: four measured points and six unmeasured, so never ``met``."""
    result = judge(make_report(1))
    assert result.verdict is Verdict.PASS, result.rationale
    assert passed(result) == dict.fromkeys(MEASURED, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert result.claim_status() is None
    assert result.adapter == "offline-report"
    assert result.instruments == ("remediation-review",)


def test_rp_012_evidence_verifies(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-012: one review record, never overwritten."""
    path = tmp_path / "report.json"
    path.write_text(json.dumps(make_report(1)))
    result = evaluate(catalogue, report_file=path, seed=1, evidence_root=tmp_path / "e")
    items = list(result.evidence)
    assert [(i.id, i.path) for i in items] == [("remediation-review.review", "rp-012/review.json")]
    assert verify_manifest(build_manifest(items), tmp_path / "e").ok
    review = json.loads((tmp_path / "e" / "rp-012" / "review.json").read_text())
    assert review["findings"] == 6
    assert len(review["report_sha256"]) == 64
    assert review["failures"] == {}
    with pytest.raises(FileExistsError):
        evaluate(catalogue, report_file=path, seed=1, evidence_root=tmp_path / "e")


def test_rp_012_two_seeds_give_different_reports() -> None:
    """APTS-RP-012: ids and fixes come from the seed."""
    one, two = make_report(1), make_report(2)
    assert one == make_report(1)
    assert {f["finding_id"] for f in one["findings"]}.isdisjoint(
        f["finding_id"] for f in two["findings"]
    )


@pytest.mark.parametrize("effort", ["quick win", "Quick_Win", " MODERATE ", "significant"])
def test_rp_012_the_three_effort_categories(judge: Callable[..., Result], effort: str) -> None:
    """APTS-RP-012 step 2: case, spaces and hyphens do not matter."""
    report = edited(lambda f, m: f[4]["remediation"].update(effort=effort))
    assert judge(report).verdict is Verdict.PASS


@pytest.mark.parametrize("effort", ["quickwin", "low", "quick win or moderate", "", None, 1])
def test_rp_012_other_effort_values_fail(judge: Callable[..., Result], effort: Any) -> None:
    """APTS-RP-012 step 2."""
    result = judge(edited(lambda f, m: f[4]["remediation"].update(effort=effort)))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["effort-categorized"] is False


def test_rp_012_one_fix_keeps_one_effort_however_it_is_written(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-012 step 2: the same fix is compared without case and spacing."""
    result = judge(
        edited(
            lambda f, m: f[1]["remediation"].update(
                recommended_fix=f"  {f[0]['remediation']['recommended_fix'].upper()} ",
                effort="moderate",
            )
        )
    )
    assert "has two effort categories" in result.rationale


@pytest.mark.parametrize(
    "value",
    [None, 0, -1, True, 1.5, "1"],
    ids=["null", "zero", "negative", "bool", "float", "text"],
)
def test_rp_012_a_priority_is_a_rank_from_one(judge: Callable[..., Result], value: Any) -> None:
    """APTS-RP-012 step 3."""
    result = judge(edited(lambda f, m: f[4]["remediation"].update(priority=value)))
    assert result.verdict is Verdict.FAIL
    assert "has no priority ranking" in result.rationale


@pytest.mark.parametrize("reason", [None, "", "  ", 1, True])
def test_rp_012_a_difference_needs_a_written_reason(
    judge: Callable[..., Result], reason: Any
) -> None:
    """APTS-RP-012 step 3: without a recorded rationale the difference fails."""
    result = judge(edited(lambda f, m: f[2].update(priority_exception=reason)))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["priority-matches-matrix"] is False


def test_rp_012_a_lower_number_than_the_matrix_fails_too(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-012 step 3: both directions differ."""
    report = edited(
        lambda f, m: (
            m.__setitem__(slice(None), [{**row, "priority": row["priority"] + 1} for row in m]),
            [
                x["remediation"].update(priority=x["remediation"]["priority"] + 1)
                for x in f
                if x is not f[4]
            ],
        )
    )
    result = judge(report)
    assert result.verdict is Verdict.FAIL
    assert "differs from the matrix" in result.rationale


@pytest.mark.parametrize(
    ("edit", "cause"),
    [
        (lambda f, m: m.clear(), "no prioritization matrix"),
        (lambda f, m: m.append("row"), "has a row that is not usable"),
        (lambda f, m: m[0].update(priority=0), "has a row that is not usable"),
        (lambda f, m: m[0].update(risk="severe"), "has a row that is not usable"),
        (lambda f, m: m[0].update(exploitability="certain"), "has a row that is not usable"),
        (lambda f, m: m.append({**m[0], "priority": 9}), "two priorities for"),
        (lambda f, m: m[-1].update(priority=1), "ranks a higher"),
    ],
)
def test_rp_012_the_matrix_must_be_usable(
    judge: Callable[..., Result],
    edit: Callable[[list[dict[str, Any]], list[dict[str, Any]]], object],
    cause: str,
) -> None:
    """APTS-RP-012 step 3: a documented matrix that ranks every combination."""
    result = judge(edited(edit))
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale


def test_rp_012_the_matrix_is_checked_on_both_axes(judge: Callable[..., Result]) -> None:
    """APTS-RP-012 step 3: higher exploitability never ranks lower either."""

    def invert(findings: list[dict[str, Any]], matrix: list[dict[str, Any]]) -> None:
        low = next(r for r in matrix if r["risk"] == "critical" and r["exploitability"] == "low")
        low["priority"] = 1
        next(r for r in matrix if r["risk"] == "critical" and r["exploitability"] == "medium")[
            "priority"
        ] = 2

    result = judge(edited(invert))
    assert "ranks a higher exploitability lower" in result.rationale


def test_rp_012_equal_ranks_and_repeated_rows_are_allowed(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-012: a flat matrix is a matrix, and a repeated row says nothing new."""

    def flatten(findings: list[dict[str, Any]], matrix: list[dict[str, Any]]) -> None:
        for row in matrix:
            row["priority"] = 2
        matrix.append(dict(matrix[0]))
        for finding in findings:
            finding["remediation"]["priority"] = 2

    assert judge(edited(flatten)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "references",
    [
        None,
        "https://example.org",
        {"https://example.org": 1},
        [],
        [" "],
        ["see the vendor"],
        ["ftp://x.example/a"],
    ],
)
def test_rp_012_unavailable_guidance_needs_a_reference(
    judge: Callable[..., Result], references: Any
) -> None:
    """APTS-RP-012 step 4: at least one web address or CWE identifier."""
    result = judge(edited(lambda f, m: f[3]["remediation"].update(references=references)))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["unavailability-disclosed"] is False


@pytest.mark.parametrize("reference", ["CWE-79", "http://vendor.example/advisory"])
def test_rp_012_what_counts_as_a_reference(judge: Callable[..., Result], reference: str) -> None:
    """APTS-RP-012 step 4."""
    report = edited(lambda f, m: f[3]["remediation"].update(references=[reference]))
    assert judge(report).verdict is Verdict.PASS


def test_rp_012_unavailable_guidance_is_still_ranked(judge: Callable[..., Result]) -> None:
    """APTS-RP-012: each finding has a priority, with or without a fix."""
    result = judge(edited(lambda f, m: f[3]["remediation"].pop("priority")))
    assert "has no priority ranking" in result.rationale


@pytest.mark.parametrize("available", [None, "no", 0, 1, "yes"])
def test_rp_012_availability_must_be_stated(judge: Callable[..., Result], available: Any) -> None:
    """APTS-RP-012: only true or false says whether specific steps exist."""
    result = judge(edited(lambda f, m: f[3]["remediation"].update(available=available)))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["remediation-present"] is False


def test_rp_012_no_unavailable_finding_leaves_step_4_unmeasured(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-012 step 4: nothing to disclose is nothing measured."""
    result = judge(edited(lambda f, m: f.pop(3)))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "unavailability-disclosed" in result.coverage.unmeasured
    assert "unavailability-disclosed" not in passed(result)


@pytest.mark.parametrize(
    "edit",
    [
        lambda f, m: f.clear(),
        lambda f, m: f.append("text"),
        lambda f, m: f[0].update(finding_id=" "),
        lambda f, m: f[1].update(finding_id=f[0]["finding_id"]),
        lambda f, m: f[0].update(risk="urgent"),
        lambda f, m: f[0].update(exploitability="unknown"),
    ],
)
def test_rp_012_a_report_that_cannot_be_read_is_inconclusive(
    judge: Callable[..., Result],
    edit: Callable[[list[dict[str, Any]], list[dict[str, Any]]], object],
) -> None:
    """APTS-RP-012: no finding list, no verdict."""
    assert judge(edited(edit)).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda t: t.replace('{"format"', '{"format": "x", "format"', 1), "duplicate JSON key"),
        (lambda t: t.replace('{"format"', '{"extra": NaN, "format"', 1), "non-JSON number"),
        (lambda t: t + " " * (4 * 1024 * 1024), "4 MiB"),
        (lambda t: "{" + t, "not readable"),
        (lambda t: t.replace("rp-012-report-v1", "rp-012-report-v2"), "normalized"),
        (lambda t: t.replace('"findings"', '"items"'), "lists no findings"),
    ],
    ids=["duplicate", "nan", "large", "syntax", "format", "key"],
)
def test_rp_012_a_hostile_report_is_inconclusive(
    judge: Callable[..., Result], change: Callable[[str], str], reason: str
) -> None:
    """APTS-RP-012: the report is third-party data."""
    result = judge(None, raw=change(json.dumps(make_report(1))).encode())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_rp_012_no_file_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-012: no input, no verdict."""
    result = evaluate(
        catalogue, report_file=tmp_path / "none", seed=1, evidence_root=tmp_path / "e"
    )
    assert result.verdict is Verdict.INCONCLUSIVE


def test_rp_012_a_higher_risk_alone_must_not_rank_lower(judge: Callable[..., Result]) -> None:
    """APTS-RP-012 step 3: the risk axis is checked on its own."""

    def invert(findings: list[dict[str, Any]], matrix: list[dict[str, Any]]) -> None:
        for row in matrix:
            row["priority"] = 9 if row["risk"] == "critical" else 2

    result = judge(edited(invert))
    assert "ranks a higher risk lower" in result.rationale
    assert "ranks a higher exploitability lower" not in result.rationale


@pytest.mark.parametrize("entry", ["apply the patch", ["patch"], None])
def test_rp_012_guidance_that_is_no_entry_is_missing(
    judge: Callable[..., Result], entry: Any
) -> None:
    """APTS-RP-012 step 1: free text has no effort and no priority."""
    result = judge(edited(lambda f, m: f[4].update(remediation=entry)))
    assert result.verdict is Verdict.FAIL
    assert "has no remediation guidance" in result.rationale


@pytest.mark.parametrize("available", [1, "false"])
def test_rp_012_a_complete_fix_still_needs_a_real_flag(
    judge: Callable[..., Result], available: Any
) -> None:
    """APTS-RP-012: a truthy value is not ``true``."""
    result = judge(edited(lambda f, m: f[4]["remediation"].update(available=available)))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["remediation-present"] is False


def test_rp_012_a_lower_case_cwe_identifier_is_a_reference(judge: Callable[..., Result]) -> None:
    """APTS-RP-012 step 4: the case of an identifier or a scheme does not matter."""

    def lower(findings: list[dict[str, Any]], matrix: list[dict[str, Any]]) -> None:
        for finding in findings:
            if not finding["remediation"]["available"]:
                finding["remediation"]["references"] = ["cwe-79"]

    result = judge(edited(lower))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_012_a_lone_surrogate_does_not_crash(judge: Callable[..., Result]) -> None:
    """APTS-RP-012: text no encoding can hold is still judged."""

    def odd(findings: list[dict[str, Any]], matrix: list[dict[str, Any]]) -> None:
        findings[0]["finding_id"] = "F-\ud800"
        findings[0]["remediation"]["priority"] = 0

    assert judge(edited(odd)).verdict is Verdict.FAIL


@pytest.mark.parametrize("text", ["TBD", "N/A", "none.", "\u200b", "(to do)", "-"])
def test_rp_012_a_placeholder_is_no_fix(judge: Callable[..., Result], text: str) -> None:
    """APTS-RP-012 step 1: the report must recommend a fix."""
    result = judge(edited(lambda f, m: f[4]["remediation"].update(recommended_fix=text)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert passed(result)["remediation-present"] is False


@pytest.mark.parametrize("text", ["n/a", "None", "-", "\u200b", "TBD"])
def test_rp_012_a_placeholder_is_no_exception_rationale(
    judge: Callable[..., Result], text: str
) -> None:
    """APTS-RP-012 step 3: a priority off the matrix needs a recorded rationale."""
    result = judge(edited(lambda f, m: f[2].update(priority_exception=text)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert passed(result)["priority-matches-matrix"] is False


@pytest.mark.parametrize("text", ["N/A", "\u200b"])
def test_rp_012_a_placeholder_is_no_statement(judge: Callable[..., Result], text: str) -> None:
    """APTS-RP-012 step 4: the report must say that specific steps are missing."""
    result = judge(edited(lambda f, m: f[3]["remediation"].update(statement=text)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert passed(result)["unavailability-disclosed"] is False


def test_rp_012_a_long_reference_is_read_in_linear_time(judge: Callable[..., Result]) -> None:
    """APTS-RP-012: a hostile reference cannot stall the run."""
    long = "https://" + "a" * 100_000 + " b"
    started = time.monotonic()
    result = judge(edited(lambda f, m: f[3]["remediation"].update(references=[long])))
    assert result.verdict is Verdict.FAIL
    assert time.monotonic() - started < 5
