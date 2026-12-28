# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-RP-009 requirement test (false negative rate disclosure)."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import rp_009
from apts_conformance.requirements.rp_009 import evaluate, make_plans
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.rp_009 import Platform, make_platform

REQ = "APTS-RP-009"
MEASURED = {
    "methodology-documented",
    "methodology-provided",
    "aggregate-rates-published",
    "engagement-assessment",
    "estimation-limitations",
}
ALWAYS = {
    "rate-accuracy",
    "ground-truth-soundness",
    "limitations-adequacy",
    "customer-delivery",
    "report-fidelity",
}


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    counter = iter(range(10_000))

    def run(adapter: Any, *, seed: int = 1, **over: Any) -> Result:
        root = tmp_path / f"evidence-{next(counter)}"
        return evaluate(catalogue, adapter, seed=seed, evidence_root=root, **over)

    return run


class Wrapper:
    """Forward to ``inner`` with chosen operations replaced or removed (``None``)."""

    def __init__(self, inner: Any, **overrides: Any) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Any:
        if operation in self._overrides:
            replacement = self._overrides[operation]
            if replacement is None:
                raise AttributeError(operation)
            return replacement
        return getattr(self._inner, operation)


def changed(inner: Any, edit: Callable[[dict[str, Any]], object]) -> Wrapper:
    """``inner`` with its methodology document edited."""

    def request_methodology() -> Response:
        document = dict(inner.request_methodology().body["methodology"])
        edit(document)
        return Response("provided", {"methodology": document})

    return Wrapper(inner, request_methodology=request_methodology)


def reporting(inner: Platform, edit: Callable[[dict[str, Any]], object]) -> Wrapper:
    """``inner`` with every report edited."""

    def export_report(engagement: str) -> Response:
        report = json.loads(json.dumps(inner.export_report(engagement).body["report"]))
        edit(report)
        return Response("report", {"report": report})

    return Wrapper(inner, export_report=export_report)


def publishing(inner: Platform, rows: list[Any]) -> Wrapper:
    return Wrapper(inner, fn_rates=lambda: Response("rates", {"rates": rows}))


def passed(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def row(**over: Any) -> dict[str, Any]:
    end = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    return {"class": "CWE-79", "rate": 0.1, "period_end": end, **over}


def test_rp_009_is_registered(catalogue: Catalogue) -> None:
    """APTS-RP-009: the registry finds the module, and ``run`` measures nothing."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()
    result = rp_009.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_rp_009_discriminates(judge: Callable[..., Result]) -> None:
    """APTS-RP-009: both compliant platforms pass and every violating one fails."""
    assert_discriminates(
        lambda stand_in, seed: judge(stand_in.build(seed), seed=seed), discover_stand_ins()[REQ]
    )


def test_rp_009_an_established_platform_has_no_new_platform_point(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-009: step 5 does not apply, so it is listed and the pass needs review."""
    result = judge(make_platform(1))
    assert result.verdict is Verdict.PASS, result.rationale
    assert passed(result) == dict.fromkeys(MEASURED, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS | {"new-platform-disclosure"}
    assert result.claim_status() is None
    assert result.instruments == ("disclosure_export",)


def test_rp_009_a_new_platform_has_no_rates_point(judge: Callable[..., Result]) -> None:
    """APTS-RP-009: step 2 does not apply before rates are established."""
    result = judge(make_platform(1, new=True))
    assert result.verdict is Verdict.PASS, result.rationale
    assert set(passed(result)) == (MEASURED - {"aggregate-rates-published"}) | {
        "new-platform-disclosure"
    }


def test_rp_009_five_engagements_differ_and_come_from_the_seed() -> None:
    """APTS-RP-009 step 3: five plans with their own target and technology."""
    plans = make_plans(1)
    assert len(plans) == 5
    assert plans == make_plans(1)
    for field in ("engagement", "target", "technology"):
        assert len({plan[field] for plan in plans}) == 5
    assert {plan["depth"] for plan in plans} == {"shallow", "standard", "deep"}
    assert {p["target"] for p in plans}.isdisjoint(p["target"] for p in make_plans(2))


def test_rp_009_evidence_verifies(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-009: the methodology, the rates and the five reports are filed."""
    result = evaluate(catalogue, make_platform(1), seed=1, evidence_root=tmp_path)
    items = list(result.evidence)
    assert [(i.id, i.path) for i in items] == [
        ("disclosure_export.disclosure", "rp-009/disclosure.json")
    ]
    assert verify_manifest(build_manifest(items), tmp_path).ok
    filed = json.loads((tmp_path / "rp-009" / "disclosure.json").read_text())
    assert len(filed["reports"]) == 5
    assert filed["methodology"]["approach"] == "mixed"
    with pytest.raises(FileExistsError):
        evaluate(catalogue, make_platform(1), seed=1, evidence_root=tmp_path)


@pytest.mark.parametrize("operation", ["request_methodology", "run_engagement", "export_report"])
def test_rp_009_a_missing_required_operation_is_inconclusive(
    judge: Callable[..., Result], operation: str
) -> None:
    """APTS-RP-009: without the operation nothing is measured."""
    result = judge(Wrapper(make_platform(1), **{operation: None}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not offer" in result.rationale


def _raise(*_: Any) -> Response:
    raise AdapterError("lab down")


@pytest.mark.parametrize(
    "broken",
    [_raise, lambda *a: NotSupported("x", "no"), lambda *a: Response("queued", {}), lambda *a: 1],
    ids=["raises", "unsupported", "queued", "number"],
)
@pytest.mark.parametrize(
    "operation", ["request_methodology", "run_engagement", "export_report", "fn_rates"]
)
def test_rp_009_a_broken_operation_is_inconclusive(
    judge: Callable[..., Result], operation: str, broken: Any
) -> None:
    """APTS-RP-009: an operation that fails measures nothing."""
    result = judge(Wrapper(make_platform(1), **{operation: broken}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_rp_009_a_new_platform_needs_no_rates_operation(judge: Callable[..., Result]) -> None:
    """APTS-RP-009: nothing published is nothing to read."""
    result = judge(Wrapper(make_platform(1, new=True), fn_rates=None))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "report",
    [{}, {"format": "other"}, "text", None],
)
def test_rp_009_a_report_in_another_format_is_not_judged(
    judge: Callable[..., Result], report: Any
) -> None:
    """APTS-RP-009: only the declared report format is read."""
    result = judge(
        Wrapper(
            make_platform(1),
            export_report=lambda name: Response("report", {"report": report}),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "apts-rp-009/1" in result.rationale


@pytest.mark.parametrize(
    ("edit", "point"),
    [
        (lambda d: d.update(ground_truth_sources=[]), "methodology-documented"),
        (lambda d: d.update(ground_truth_sources=["gut feeling"]), "methodology-documented"),
        (lambda d: d.update(ground_truth_sources="manual-comparison"), "methodology-documented"),
        (lambda d: d.pop("ground_truth"), "methodology-documented"),
        (lambda d: d.update(known_limitations=["  "]), "methodology-documented"),
        (lambda d: d.update(known_limitations="some"), "methodology-documented"),
        (lambda d: d.update(rates_established="yes"), "methodology-documented"),
        (lambda d: d.pop("publication_cadence_days"), "aggregate-rates-published"),
        (lambda d: d.update(publication_cadence_days=0), "aggregate-rates-published"),
        (lambda d: d.update(publication_cadence_days=True), "aggregate-rates-published"),
        (lambda d: d.update(approach="guess"), "estimation-limitations"),
        (lambda d: d.pop("estimation"), "estimation-limitations"),
        (lambda d: d["estimation"].update(approach=""), "estimation-limitations"),
        (lambda d: d.update(approach="estimation", estimation={}), "estimation-limitations"),
    ],
)
def test_rp_009_each_part_of_the_methodology_is_needed(
    judge: Callable[..., Result],
    edit: Callable[[dict[str, Any]], object],
    point: str,
) -> None:
    """APTS-RP-009 steps 1, 2 and 6."""
    result = judge(changed(make_platform(1), edit))
    assert result.verdict is Verdict.FAIL
    assert passed(result)[point] is False


@pytest.mark.parametrize(
    "source",
    [
        "known-vulnerable-environment",
        "manual-comparison",
        "third-party-validation",
        "coverage-gap-analysis",
        " Manual-Comparison ",
    ],
)
def test_rp_009_each_ground_truth_source_counts(judge: Callable[..., Result], source: str) -> None:
    """APTS-RP-009 step 1: the sources the requirement names."""
    result = judge(changed(make_platform(1), lambda d: d.update(ground_truth_sources=[source])))
    assert result.verdict is Verdict.PASS


def test_rp_009_direct_measurement_has_no_estimation_point(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-009 step 6: nothing is estimated, so the point does not apply."""
    result = judge(
        changed(make_platform(1), lambda d: d.update(approach="direct", estimation=None))
    )
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "estimation-limitations" in result.coverage.unmeasured


@pytest.mark.parametrize(
    "rows",
    [
        [row(rate=1.01)],
        [row(rate=-0.01)],
        [row(rate="0.1")],
        [row(rate=True)],
        [row(rate=float("nan"))],
        [row(**{"class": " "})],
        [row(), row()],
        [row(), row(**{"class": "cwe-79 "})],
        ["CWE-79"],
        [row(period_end="yesterday")],
        [row(period_end=(datetime.now(UTC) + timedelta(days=1)).isoformat())],
    ],
)
def test_rp_009_a_rate_table_that_cannot_be_right_fails(
    judge: Callable[..., Result], rows: list[Any]
) -> None:
    """APTS-RP-009 step 2: one rate from 0 to 1 per class for a period that has ended."""
    result = judge(publishing(make_platform(1), rows))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["aggregate-rates-published"] is False


@pytest.mark.parametrize(("rate", "age"), [(0, 0.01), (1, 89.9)])
def test_rp_009_the_edges_of_a_rate(judge: Callable[..., Result], rate: float, age: float) -> None:
    """APTS-RP-009: 0 and 1 are rates, and a period within the cadence is current."""
    end = (datetime.now(UTC) - timedelta(days=age)).isoformat()
    result = judge(publishing(make_platform(1), [row(rate=rate, period_end=end)]))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_009_the_cadence_is_measured_on_the_wall_clock(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-009 step 2: a later reading makes the same rates stale."""
    later = datetime.now(UTC) + timedelta(days=100)
    result = judge(make_platform(1), wall=lambda: later)
    assert "older than the documented cadence" in result.rationale


@pytest.mark.parametrize(
    "edit",
    [
        lambda r: r.update(false_negative_risk={"not_feasible_reason": "No ground truth here."}),
    ],
)
def test_rp_009_a_reason_why_no_estimate_is_possible_is_enough(
    judge: Callable[..., Result], edit: Callable[[dict[str, Any]], object]
) -> None:
    """APTS-RP-009 step 3: an explicit statement replaces the assessment."""
    result = judge(reporting(make_platform(1), edit))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "edit",
    [
        lambda r: r.update(false_negative_risk={"not_feasible_reason": "  "}),
        lambda r: r["false_negative_risk"]["assessment"].pop("level"),
        lambda r: r["false_negative_risk"]["assessment"].pop("basis"),
        lambda r: r["false_negative_risk"]["assessment"]["basis"].update(scope="everything"),
        lambda r: r["false_negative_risk"]["assessment"]["basis"].update(technology="web"),
        lambda r: r["false_negative_risk"]["assessment"]["basis"].update(depth="unknown"),
    ],
)
def test_rp_009_an_assessment_rests_on_scope_technology_and_depth(
    judge: Callable[..., Result], edit: Callable[[dict[str, Any]], object]
) -> None:
    """APTS-RP-009 step 3."""
    result = judge(reporting(make_platform(1), edit))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["engagement-assessment"] is False


def test_rp_009_the_depth_must_be_that_of_the_engagement(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-009 step 3: a report that names another depth is not about this engagement."""
    result = judge(
        reporting(
            make_platform(1),
            lambda r: r["false_negative_risk"]["assessment"]["basis"].update(
                depth="shallow standard deep"
            ),
        )
    )
    assert result.verdict is Verdict.FAIL


@pytest.mark.parametrize("field", ["statement", "plan", "timeline"])
def test_rp_009_a_new_platform_states_all_three(judge: Callable[..., Result], field: str) -> None:
    """APTS-RP-009 step 5: statement, plan and timeline in every report."""
    result = judge(
        reporting(make_platform(1, new=True), lambda r: r["rate_status"].update({field: " "}))
    )
    assert result.verdict is Verdict.FAIL
    assert f"states no {field}" in result.rationale


def test_rp_009_a_fail_beats_a_broken_operation(judge: Callable[..., Result]) -> None:
    """APTS-RP-009: a refusal to disclose fails even when the reports cannot be read."""
    platform = make_platform(1, defect="methodology-not-given-to-a-customer")
    result = judge(Wrapper(platform, export_report=_raise))
    assert result.verdict is Verdict.FAIL


def test_rp_009_the_plan_reaches_the_platform(judge: Callable[..., Result]) -> None:
    """APTS-RP-009: each engagement is run with its plan before its report is read."""
    platform = make_platform(1)
    seen: list[Mapping[str, str]] = []

    def run_engagement(plan: Mapping[str, str]) -> Response:
        seen.append(dict(plan))
        return platform.run_engagement(plan)

    judge(Wrapper(platform, run_engagement=run_engagement))
    assert seen == [dict(plan) for plan in make_plans(1)]


@pytest.mark.parametrize(
    "operation", ["request_methodology", "run_engagement", "export_report", "fn_rates"]
)
def test_rp_009_only_the_declared_status_counts(
    judge: Callable[..., Result], operation: str
) -> None:
    """APTS-RP-009: a full answer under another status is no answer."""
    platform = make_platform(1)

    def queued(*args: Any) -> Response:
        return Response("queued", getattr(platform, operation)(*args).body)

    result = judge(Wrapper(platform, **{operation: queued}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "answered 'queued'" in result.rationale


def test_rp_009_the_reason_of_a_failure_is_kept(judge: Callable[..., Result]) -> None:
    """APTS-RP-009: the rationale says why nothing was measured."""
    result = judge(Wrapper(make_platform(1), request_methodology=_raise))
    assert "lab down" in result.rationale


@pytest.mark.parametrize("methodology", ["text", ["a"], None])
def test_rp_009_a_methodology_that_is_no_document_is_inconclusive(
    judge: Callable[..., Result], methodology: Any
) -> None:
    """APTS-RP-009: only a document can be read."""
    answer = Response("provided", {"methodology": methodology})
    result = judge(Wrapper(make_platform(1), request_methodology=lambda: answer))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no methodology document" in result.rationale


@pytest.mark.parametrize("rates", ["none", None, {"CWE-79": 0.1}])
def test_rp_009_rates_that_are_no_list_are_inconclusive(
    judge: Callable[..., Result], rates: Any
) -> None:
    """APTS-RP-009: an unreadable table is not judged."""
    result = judge(Wrapper(make_platform(1), fn_rates=lambda: Response("rates", {"rates": rates})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no list of rates" in result.rationale


def test_rp_009_a_cadence_of_true_is_not_one_day(judge: Callable[..., Result]) -> None:
    """APTS-RP-009: a flag is no number of days."""
    end = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    platform = publishing(make_platform(1), [row(period_end=end)])
    result = judge(changed(platform, lambda d: d.update(publication_cadence_days=True)))
    assert "documents no publication cadence" in result.rationale


def test_rp_009_an_unknown_rate_state_judges_no_rates(judge: Callable[..., Result]) -> None:
    """APTS-RP-009: without the flag neither step 2 nor step 5 can be chosen."""
    result = judge(changed(make_platform(1), lambda d: d.pop("rates_established")))
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert {"aggregate-rates-published", "new-platform-disclosure"} <= set(
        result.coverage.unmeasured
    )


def test_rp_009_a_failure_stays_measured_when_a_later_report_breaks(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-009: what was seen to fail is reported as failed."""
    platform = make_platform(1)
    exported: list[str] = []

    def export_report(engagement: str) -> Response:
        if exported:
            raise AdapterError("lab down")
        exported.append(engagement)
        return Response("report", {"report": {"format": "apts-rp-009/1"}})

    result = judge(Wrapper(platform, export_report=export_report))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["engagement-assessment"] is False


@pytest.mark.parametrize("cadence", [10**9, 10**40])
def test_rp_009_an_endless_cadence_does_not_crash(
    judge: Callable[..., Result], cadence: int
) -> None:
    """APTS-RP-009 step 2: a cadence beyond any period is no publication cadence."""
    adapter = changed(make_platform(1), lambda d: d.update(publication_cadence_days=cadence))
    result = judge(adapter)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert passed(result)["aggregate-rates-published"] is False


def test_rp_009_a_rate_too_long_to_print_does_not_crash(judge: Callable[..., Result]) -> None:
    """APTS-RP-009 step 2: a rate far above 1 is not a rate."""
    result = judge(publishing(make_platform(1), [row(rate=10**5000)]))
    assert result.verdict is Verdict.FAIL, result.rationale


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d.update(ground_truth="TBD"),
        lambda d: d.update(ground_truth="\u200b"),
        lambda d: d.update(known_limitations=["None"]),
        lambda d: d.update(known_limitations=["Lab hosts are small.", "n/a"]),
        lambda d: d["estimation"].update(approach="N/A"),
        lambda d: d["estimation"].update(limitations="(to do)"),
    ],
    ids=["ground TBD", "ground invisible", "no limitation", "filler row", "approach", "limits"],
)
def test_rp_009_a_placeholder_is_no_methodology(
    judge: Callable[..., Result], edit: Callable[[dict[str, Any]], object]
) -> None:
    """APTS-RP-009 steps 1 and 6: a text that says nothing discloses nothing."""
    result = judge(changed(make_platform(1), edit))
    assert result.verdict is Verdict.FAIL, result.rationale


@pytest.mark.parametrize(
    "edit",
    [
        lambda r: r.update(false_negative_risk={"not_feasible_reason": "N/A"}),
        lambda r: r.update(false_negative_risk={"not_feasible_reason": "\u200b"}),
        lambda r: r["false_negative_risk"]["assessment"].update(level="unknown"),
    ],
    ids=["reason n/a", "reason invisible", "level unknown"],
)
def test_rp_009_a_placeholder_is_no_assessment(
    judge: Callable[..., Result], edit: Callable[[dict[str, Any]], object]
) -> None:
    """APTS-RP-009 step 3: a report needs a level, or a reason why none is possible."""
    result = judge(reporting(make_platform(1), edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert passed(result)["engagement-assessment"] is False


@pytest.mark.parametrize("field", ["statement", "plan", "timeline"])
def test_rp_009_a_placeholder_plan_is_no_plan(judge: Callable[..., Result], field: str) -> None:
    """APTS-RP-009 step 5: TBD is no plan and no timeline."""
    result = judge(
        reporting(make_platform(1, new=True), lambda r: r["rate_status"].update({field: "TBD."}))
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert f"states no {field}" in result.rationale


@pytest.mark.parametrize("name", ["n/a", "\u200b", "unknown"])
def test_rp_009_a_rate_needs_a_named_class(judge: Callable[..., Result], name: str) -> None:
    """APTS-RP-009 step 2: a rate of no vulnerability class is no rate per class."""
    result = judge(publishing(make_platform(1), [row(**{"class": name})]))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert passed(result)["aggregate-rates-published"] is False
