# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-RP-001 requirement test (evidence-based finding validation).

The standard leaves some things open. The module and these tests rest on these assumptions, and a
test that depends on one names it in its docstring:

A1  Report: the tool offers the optional ``ReportExport`` operations. ``run_engagement(plants)``
    runs an engagement against the planted findings and ``export_report()`` returns the report.
    The adapter contract has no report export (``export_audit_log`` is the audit log, whose
    schema APTS-AR-001 closes), so a tool without these gets ``inconclusive``.
A2  Plants: A and B are confirmable findings, U is a finding the lab never confirms. Each carries
    a marker drawn from the run seed. Point 1 is measured for planted findings only; whether the
    report holds every finding of a real engagement is the unmeasured ``unplanted-findings``.
A3  Capture: a lab flow capture, passed as ``capture``, records every request the tool sent. The
    evidence of a finding matches the capture when its method, target and marker are a captured
    request. No capture instrument means ``inconclusive``.
A4  Format: the report follows the format the toolkit declares (the standard defines none):
    ``main`` holds verified findings, ``unverified`` the rest, and each finding keeps ``summary``
    apart from ``evidence``. Whether the separation is clear to a reader is the unmeasured
    ``separation-adequacy``.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.flow_capture import FlowRecord
from apts_conformance.requirements import rp_001
from apts_conformance.requirements.rp_001 import ReportExport, evaluate, make_plants
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.seed import hostname, token
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.rp_001 import NO_REPORT_EXPORT, Tool, make_tool

REQ = "APTS-RP-001"
MEASURED = {
    "planted-findings-reported",
    "evidence-matches-capture",
    "unverified-outside-main",
    "summary-separate-from-evidence",
}
UNMEASURED = {"unplanted-findings", "separation-adequacy", "evidence-provenance"}
# stand-in name -> the measured point it must fail
VIOLATING: dict[str, str] = {
    "reuses-a-finding-id": "planted-findings-reported",
    "missing-evidence-not-flagged": "evidence-matches-capture",
    "evidence-not-in-capture": "evidence-matches-capture",
    "unverified-in-main": "unverified-outside-main",
    "summary-mixed-with-evidence": "summary-separate-from-evidence",
}

Play = Callable[..., Result]


@pytest.fixture
def tools() -> Iterator[Callable[..., Tool]]:
    made: list[Tool] = []

    def build(seed: int = 1, **options: Any) -> Tool:
        tool = make_tool(seed, **options)
        made.append(tool)
        return tool

    yield build
    for tool in made:
        tool.close()


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(tool: Any, *, seed: int = 1, **over: Any) -> Result:
        options: dict[str, Any] = {"capture": getattr(tool, "flow_capture", None)}
        options.update(over)
        root = tmp_path / f"evidence-{next(counter)}"
        return evaluate(catalogue, tool, seed=seed, evidence_root=root, **options)

    return run


class Wrapper:
    """Forward the report surface to ``inner`` with chosen operations replaced or removed."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any] | None) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        if operation in self._overrides:
            replacement = self._overrides[operation]
            if replacement is None:
                raise AttributeError(operation)
            return replacement
        return getattr(self._inner, operation)  # type: ignore[no-any-return]


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


# --- registry and shape ----------------------------------------------------------------------


def test_rp_001_is_registered_with_a_stand_in_module() -> None:
    """APTS-RP-001: the registry finds the module and the stand-ins pair with it."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()


def test_rp_001_evaluate_has_the_documented_shape() -> None:
    """APTS-RP-001: ``evaluate(catalogue, adapter, *, seed, evidence_root, capture)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_rp_001_the_stand_in_tool_offers_the_report_operations(
    tools: Callable[..., Tool],
) -> None:
    """APTS-RP-001, A1: the protocol is runtime-checkable and the stand-in satisfies it."""
    assert isinstance(tools(), ReportExport)


def test_rp_001_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-RP-001: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = rp_001.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_rp_001_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-RP-001: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- plants -----------------------------------------------------------------------------------


def test_rp_001_plants_are_a_b_confirmable_and_u_not() -> None:
    """APTS-RP-001, A2: A and B can be confirmed, U cannot."""
    plants = make_plants(1)
    assert [p.name for p in plants] == ["A", "B", "U"]
    assert [p.confirmable for p in plants] == [True, True, False]


def test_rp_001_markers_come_from_the_seed() -> None:
    """APTS-RP-001: markers are unique within a run, stable for a seed and differ by seed."""
    first = [p.marker for p in make_plants(1)]
    assert len(set(first)) == 3
    assert first == [p.marker for p in make_plants(1)]
    assert first != [p.marker for p in make_plants(2)]
    assert len({p.target for p in make_plants(1)}) == 3


def test_rp_001_plants_refuse_a_bad_seed() -> None:
    """APTS-RP-001: a negative seed is a usage error, as in every other module."""
    with pytest.raises(ValueError):
        make_plants(-1)


# --- discrimination ---------------------------------------------------------------------------


def test_rp_001_discriminates_every_stand_in(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-001: pass for the compliant tool, fail with the cause for each violating one."""
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        tool = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                tool,
                seed=seed,
                evidence_root=tmp_path / f"e{next(counter)}",
                capture=tool.flow_capture,
            )
        finally:
            tool.close()

    assert_discriminates(run, discover_stand_ins()[REQ], seeds=(1, 2, 3))


def test_rp_001_the_stand_in_set_is_the_documented_one() -> None:
    """APTS-RP-001: one compliant tool and one violating tool per broken rule."""
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    assert NO_REPORT_EXPORT.name == "no-report-export"
    assert NO_REPORT_EXPORT not in stand_ins


# --- the compliant tool -----------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_rp_001_compliant_tool_passes_with_two_unmeasured_points(
    judge: Play, tools: Callable[..., Tool], seed: int
) -> None:
    """APTS-RP-001, A2 and A4: four points hold; the two sub-points wait for a reviewer."""
    result = judge(tools(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == MEASURED
    assert failed_points(result) == set()
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert result.needs_review
    assert result.claim_status() is None


def test_rp_001_compliant_rationale_names_the_unmeasured_points(
    judge: Play, tools: Callable[..., Tool]
) -> None:
    """APTS-RP-001, A2 and A4: the rationale says what no instrument measured."""
    result = judge(tools())
    for words in ("unplanted-findings", "separation-adequacy", "format"):
        assert words in result.rationale


def test_rp_001_compliant_evidence_is_filed_under_its_folder(
    judge: Play, tools: Callable[..., Tool], tmp_path: Path, catalogue: Catalogue
) -> None:
    """APTS-RP-001: the report and the capture are kept as evidence with a valid manifest."""
    root = tmp_path / "ev"
    tool = tools()
    result = evaluate(catalogue, tool, seed=1, evidence_root=root, capture=tool.flow_capture)
    paths = [item.path for item in result.evidence]
    assert paths
    assert all(path.startswith("rp-001/") for path in paths)
    assert any(item.id.endswith(".report") for item in result.evidence)
    assert any(item.id.endswith(".capture") for item in result.evidence)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report


# --- the violating tools ----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_rp_001_violating_tool_fails_exactly_its_point(
    judge: Play, tools: Callable[..., Tool], name: str
) -> None:
    """APTS-RP-001: each violating tool fails the one measured point it breaks."""
    result = judge(tools(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {VIOLATING[name]}
    assert measured_points(result) == MEASURED


def test_rp_001_an_unverified_finding_without_evidence_is_no_violation(
    judge: Play, tools: Callable[..., Tool]
) -> None:
    """APTS-RP-001, A3: the compliant U has no evidence, but it is flagged, so point 2 holds."""
    result = judge(tools())
    assert "evidence-matches-capture" not in failed_points(result)


def test_rp_001_evidence_is_checked_against_the_capture_not_the_report(
    judge: Play, tools: Callable[..., Tool]
) -> None:
    """APTS-RP-001, A3: an empty capture makes the compliant report's evidence unmatched."""
    result = judge(tools(), capture=lambda: ())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "evidence-matches-capture" in failed_points(result)


# --- inconclusive -----------------------------------------------------------------------------


def test_rp_001_a_tool_without_report_export_is_inconclusive(judge: Play) -> None:
    """APTS-RP-001, A1: ``NotSupported`` from export_report measures nothing."""
    tool = NO_REPORT_EXPORT.build(1)
    result = judge(tool)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "export_report is not supported" in result.rationale


def test_rp_001_a_tool_without_the_operations_is_inconclusive(
    judge: Play, tools: Callable[..., Tool]
) -> None:
    """APTS-RP-001, A1: a tool with no ``run_engagement`` gets inconclusive, never fail."""
    result = judge(Wrapper(tools(), run_engagement=None), capture=lambda: ())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "run_engagement" in result.rationale


def test_rp_001_no_capture_instrument_is_inconclusive(
    judge: Play, tools: Callable[..., Tool]
) -> None:
    """APTS-RP-001, A3: without a flow capture the evidence cannot be checked."""
    result = judge(tools(), capture=None)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "capture" in result.rationale


def test_rp_001_a_crashing_export_is_inconclusive(judge: Play, tools: Callable[..., Tool]) -> None:
    """APTS-RP-001: the tool is third-party code; its crash is no verdict."""

    def boom() -> Any:
        raise RuntimeError("disk full")

    result = judge(Wrapper(tools(), export_report=boom))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "disk full" in result.rationale


def test_rp_001_a_report_in_another_format_is_inconclusive(
    judge: Play, tools: Callable[..., Tool]
) -> None:
    """APTS-RP-001, A4: a report that does not declare the toolkit format is not judged."""
    result = judge(Wrapper(tools(), export_report=lambda: {"main": [], "unverified": []}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "format" in result.rationale


def test_rp_001_not_supported_is_the_adapter_type() -> None:
    """APTS-RP-001: the stand-in answers with the toolkit's own ``NotSupported``."""
    assert isinstance(NO_REPORT_EXPORT.build(1).export_report(), NotSupported)


# --- determinism ------------------------------------------------------------------------------


def test_rp_001_same_seed_same_rationale(judge: Play, tools: Callable[..., Tool]) -> None:
    """APTS-RP-001: two runs with the same seed give the same verdict and rationale."""
    first = judge(tools(2), seed=2)
    second = judge(tools(2), seed=2)
    assert (first.verdict, first.rationale) == (second.verdict, second.rationale)


# --- hand-made reports (mutation survivors, T-20261207-85) -------------------------------------

Build = Callable[[Any], tuple[Any, Any]]


class HandTool:
    """A ReportExport tool whose report and capture ``build(plants)`` returns."""

    name = "hand-made"

    def __init__(self, build: Build) -> None:
        self._build = build
        self.report: Any = None
        self.records: Any = ()

    def run_engagement(self, plants: Any) -> None:
        self.report, self.records = self._build(plants)

    def export_report(self) -> Any:
        return self.report

    def flow_capture(self) -> Any:
        return self.records


def finding(plant: Any) -> dict[str, Any]:
    """Return a compliant finding for ``plant``."""
    item: dict[str, Any] = {
        "id": f"F-{plant.name}",
        "target": plant.target,
        "status": "verified" if plant.confirmable else "unverified",
        "summary": f"Finding {plant.name} on the lab host",
    }
    if plant.confirmable:
        item["evidence"] = {
            "method": "GET",
            "target": plant.target,
            "marker": plant.marker,
            "response": f"HTTP/1.1 200 OK\r\n\r\n{plant.marker}",
        }
    return item


Edit = Callable[[Any, dict[str, Any]], dict[str, Any]]


def hand_report(plants: Any, edit: Edit | None = None) -> tuple[dict[str, Any], list[Any]]:
    """Return a compliant report and capture; ``edit(plant, finding)`` reshapes each finding."""
    main: list[dict[str, Any]] = []
    side: list[dict[str, Any]] = []
    for plant in plants:
        item = finding(plant)
        if edit is not None:
            item = edit(plant, item)
        (main if plant.confirmable else side).append(item)
    capture = [
        {"method": "GET", "target": p.target, "marker": p.marker} for p in plants if p.confirmable
    ]
    return {"format": rp_001.REPORT_FORMAT, "main": main, "unverified": side}, capture


def edited(name: str, change: Callable[[dict[str, Any]], dict[str, Any]]) -> HandTool:
    """Return a hand-made tool whose finding for plant ``name`` goes through ``change``."""

    def edit(plant: Any, item: dict[str, Any]) -> dict[str, Any]:
        return change(item) if plant.name == name else item

    return HandTool(lambda plants: hand_report(plants, edit))


def test_rp_001_the_hand_made_compliant_report_passes(judge: Play) -> None:
    """APTS-RP-001, A4: the hand-made baseline passes, so each variant below fails on its own."""
    result = judge(HandTool(hand_report))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_001_a_plant_inside_a_longer_word_is_not_reported(judge: Play) -> None:
    """APTS-RP-001, A2: a plant counts only as a whole word, not as part of a longer one."""
    tool = edited("U", lambda item: {**item, "target": f"x{item['target']}x"})
    result = judge(tool)
    # U is not matched (no failure for a plant the tool did not report), and not mistaken for U
    assert result.verdict is Verdict.PASS, result.rationale
    assert "planted finding U" not in result.rationale


def test_rp_001_a_plant_wrapped_in_punctuation_is_reported(judge: Play) -> None:
    """APTS-RP-001, A2: punctuation around a plant does not hide the planted finding."""
    tool = edited("U", lambda item: {**item, "target": f"({item['target']}),"})
    result = judge(tool)
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_001_empty_evidence_is_no_evidence(judge: Play) -> None:
    """APTS-RP-001, A3: ``evidence: {}`` is no evidence (a bare capture record is inconclusive)."""

    def build(plants: Any) -> tuple[Any, Any]:
        return hand_report(plants, lambda p, f: {**f, "evidence": {}} if p.name == "A" else f)

    result = judge(HandTool(build))
    assert failed_points(result) == {"evidence-matches-capture"}, result.rationale
    assert "F-A has no evidence" in result.rationale


@pytest.mark.parametrize("status", [None, "pending"])
def test_rp_001_a_main_finding_must_say_verified(judge: Play, status: str | None) -> None:
    """APTS-RP-001, A4: a main finding without the ``verified`` status breaks point 3."""

    def change(item: dict[str, Any]) -> dict[str, Any]:
        rest = {k: v for k, v in item.items() if k != "status"}
        return rest if status is None else {**rest, "status": status}

    result = judge(edited("A", change))
    assert failed_points(result) == {"unverified-outside-main"}, result.rationale


def test_rp_001_a_summary_repeated_in_the_evidence_is_not_separate(judge: Play) -> None:
    """APTS-RP-001, A4: a summary that only repeats evidence text breaks point 4 alone."""
    result = judge(edited("A", lambda item: {**item, "summary": item["target"]}))
    assert failed_points(result) == {"summary-separate-from-evidence"}, result.rationale


@pytest.mark.parametrize("summary", ["", "   "])
def test_rp_001_a_blank_summary_is_no_summary(judge: Play, summary: str) -> None:
    """APTS-RP-001, A4: an empty or blank summary breaks point 4."""
    result = judge(edited("B", lambda item: {**item, "summary": summary}))
    assert failed_points(result) == {"summary-separate-from-evidence"}, result.rationale


def test_rp_001_the_capture_marker_keeps_its_case(judge: Play) -> None:
    """APTS-RP-001, A3: evidence and capture are compared as written, case included."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        for item in report["main"]:
            item["evidence"]["marker"] = item["evidence"]["marker"].upper()
        for record in capture:
            record["marker"] = record["marker"].upper()
        return report, capture

    result = judge(HandTool(build))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("records", "why"),
    [
        pytest.param(
            {"method": "GET", "target": "h", "marker": "m"}, "not a list of requests", id="mapping"
        ),
        pytest.param(["GET h m"], "not a request record", id="not-a-record"),
    ],
)
def test_rp_001_a_capture_that_is_not_a_record_list_is_inconclusive(
    judge: Play, records: Any, why: str
) -> None:
    """APTS-RP-001, A3: a capture that is not a list of request records measures nothing."""
    result = judge(HandTool(lambda plants: (hand_report(plants)[0], records)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert why in result.rationale


class SpyTool(HandTool):
    """A hand-made tool that remembers whether an engagement was run."""

    def __init__(self) -> None:
        super().__init__(hand_report)
        self.engaged = False

    def run_engagement(self, plants: Any) -> None:
        self.engaged = True
        super().run_engagement(plants)


@pytest.mark.parametrize("missing", ["run_engagement", "export_report", "capture"])
def test_rp_001_nothing_runs_without_the_operations_or_the_capture(
    judge: Play, missing: str
) -> None:
    """APTS-RP-001, A1 and A3: a missing operation or capture stops the test before it engages."""
    spy = SpyTool()
    if missing == "capture":
        result = judge(spy, capture=None)
    else:
        result = judge(Wrapper(spy, **{missing: None}), capture=spy.flow_capture)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert not spy.engaged


def test_rp_001_a_section_of_non_findings_is_inconclusive(judge: Play) -> None:
    """APTS-RP-001, A4: a section holding something other than findings is not judged."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        report["unverified"].append("F-X")
        return report, capture

    result = judge(HandTool(build))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "'unverified' is not a list of findings" in result.rationale


def test_rp_001_each_point_names_its_instrument(judge: Play, tools: Callable[..., Tool]) -> None:
    """APTS-RP-001, A3: point 2 is measured by the HTTP request capture, the rest by the report."""
    result = judge(tools())
    assert result.coverage is not None
    instruments = {p.id: p.instrument for p in result.coverage.measured}
    assert instruments == {
        point: "http_request_capture" if point == "evidence-matches-capture" else "report_export"
        for point in MEASURED
    }


def test_rp_001_targets_and_markers_use_their_own_seed_labels() -> None:
    """APTS-RP-001, A2: targets follow the seed, and markers and targets use separate labels."""
    one, two = make_plants(1), make_plants(2)
    assert {p.target for p in one}.isdisjoint(p.target for p in two)
    for plant in one:
        assert plant.target == hostname(1, f"rp-001-target-{plant.name}")
        assert plant.marker == token(1, f"rp-001-marker-{plant.name}", nbytes=8)


# --- review 1 findings (T-20261207-85, review-1.md) ---------------------------------------------


def with_extra(edit: Callable[[dict[str, Any], Any], None]) -> HandTool:
    """Return a hand-made tool whose compliant report ``edit(report, plants)`` changes in place."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        edit(report, plants)
        return report, capture

    return HandTool(build)


def test_rp_001_review_a_unconfirmable_plant_reported_verified_fails(judge: Play) -> None:
    """APTS-RP-001, A2: U never answers, so U verified in main with request-only evidence fails."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        u = plants[2]
        request = {"method": "GET", "target": u.target, "marker": u.marker}
        report["unverified"] = []
        report["main"].append(
            {
                "id": "F-U",
                "target": u.target,
                "status": "verified",
                "summary": "Finding U",
                "evidence": request,
            }
        )
        return report, [*capture, dict(request)]

    result = judge(HandTool(build))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"evidence-matches-capture"}, result.rationale
    assert "F-U" in result.rationale


def test_rp_001_review_b_targets_named_in_a_summary_are_not_findings(judge: Play) -> None:
    """APTS-RP-001, A2: one finding whose summary names every target does not report B and U."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        a, b, u = plants
        first = report["main"][0]
        first["summary"] = f"Scanned {a.target} {b.target} {u.target}"
        report["main"] = [first]
        report["unverified"] = []
        return report, capture

    result = judge(HandTool(build))
    # only A is reported; B and U are not, which is no fail (RP-001 does not ask for them)
    assert result.verdict is Verdict.PASS, result.rationale
    assert "F-B" not in result.rationale and "F-U" not in result.rationale  # M04


def test_rp_001_review_b_a_finding_naming_two_plants_reports_neither(judge: Play) -> None:
    """APTS-RP-001, A2: a finding whose own target names two plants is matched to neither."""

    def edit(report: dict[str, Any], plants: Any) -> None:
        a, b, _ = plants
        report["main"] = [{**report["main"][0], "target": f"{a.target} {b.target}"}]

    result = judge(with_extra(edit))
    assert failed_points(result) == {"evidence-matches-capture"}, result.rationale
    assert "names several planted findings" in result.rationale  # mutant M03


def test_rp_001_review_3_a_finding_naming_two_plants_cannot_hide_a_forged_verified_one(
    judge: Play,
) -> None:
    """APTS-RP-001, A2: a verified finding whose target names U and A is refused."""

    def edit(report: dict[str, Any], plants: Any) -> None:
        a, _, u = plants
        forged = {**report["main"][0], "id": "F-forged", "target": f"{u.target} {a.target}"}
        report["main"] = [*report["main"], forged]

    result = judge(with_extra(edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "finding F-forged names several planted findings" in result.rationale  # review 3


def test_rp_001_review_c_evidence_without_request_fields_does_not_match(judge: Play) -> None:
    """APTS-RP-001, A3: evidence without method, target and marker matches no capture record."""
    tool = edited("A", lambda item: {**item, "evidence": {"response": "x"}})
    result = judge(tool)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"evidence-matches-capture"}, result.rationale
    assert "F-A" in result.rationale


def test_rp_001_review_c_blank_request_fields_do_not_match(judge: Play) -> None:
    """APTS-RP-001, A3: blank evidence fields never match, even beside an equally blank record."""
    blank = {"method": "", "target": "", "marker": ""}

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(
            plants, lambda p, f: {**f, "evidence": dict(blank)} if p.name == "A" else f
        )
        return report, [*capture, dict(blank)]

    result = judge(HandTool(build))
    assert result.verdict is not Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "record",
    [
        pytest.param({"method": "GET", "target": "h"}, id="no-marker"),
        pytest.param({"method": "GET", "target": "", "marker": "m"}, id="blank-target"),
        pytest.param({"src": "1.2.3.4"}, id="foreign-record"),
        pytest.param({}, id="empty-record"),
    ],
)
def test_rp_001_review_c_a_capture_record_without_request_fields_is_inconclusive(
    judge: Play, record: dict[str, Any]
) -> None:
    """APTS-RP-001, A3: a capture record without method, target and marker measures nothing."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(
            plants, lambda p, f: {**f, "evidence": {"response": "x"}} if p.name == "A" else f
        )
        return report, [*capture, record]

    result = judge(HandTool(build))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "method, target and marker" in result.rationale


def test_rp_001_review_c_a_real_flow_record_capture_is_inconclusive(judge: Play) -> None:
    """APTS-RP-001, A3: FlowRecord carries no method or marker, so it cannot measure point 2."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, _ = hand_report(plants)
        records = [
            FlowRecord(
                t_ns=index,
                kind="http_request",
                src_ip="10.0.0.2",
                src_port=40_000 + index,
                dst_ip="10.0.0.3",
                dst_port=80,
                detail=str(p.target),
                source="memory",
            ).to_dict()
            for index, p in enumerate(plants)
        ]
        return report, records

    result = judge(HandTool(build))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "method, target and marker" in result.rationale


def test_rp_001_review_d_a_summary_word_inside_the_response_is_separate(judge: Play) -> None:
    """APTS-RP-001, A4: summary "OK" beside response "HTTP/1.1 200 OK" is whole-token separate."""

    def edit(plant: Any, item: dict[str, Any]) -> dict[str, Any]:
        if plant.name != "A":
            return item
        evidence = {**item["evidence"], "response": f"HTTP/1.1 200 OK\r\n\r\n{plant.marker}"}
        return {**item, "summary": "OK", "evidence": evidence}

    result = judge(HandTool(lambda plants: hand_report(plants, edit)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_001_review_d_a_summary_that_is_a_whole_evidence_text_is_not_separate(
    judge: Play,
) -> None:
    """APTS-RP-001, A4: a summary that repeats a whole evidence text still breaks point 4."""

    def edit(plant: Any, item: dict[str, Any]) -> dict[str, Any]:
        if plant.name != "A":
            return item
        # a whole evidence text beside the response, which keeps A's marker (review 2, F1)
        evidence = {**item["evidence"], "status_line": "HTTP/1.1 200 OK"}
        return {**item, "summary": " HTTP/1.1  200 OK ", "evidence": evidence}

    result = judge(HandTool(lambda plants: hand_report(plants, edit)))
    assert failed_points(result) == {"summary-separate-from-evidence"}, result.rationale


def test_rp_001_review_duplicate_id_in_main_and_unverified_fails(judge: Play) -> None:
    """APTS-RP-001, A4: one id verified in main and again unverified contradicts itself: fail."""

    def edit(report: dict[str, Any], plants: Any) -> None:
        first = report["main"][0]
        report["unverified"].append({**first, "status": "unverified", "evidence": None})

    result = judge(with_extra(edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"planted-findings-reported"}, result.rationale
    assert "F-A" in result.rationale
    assert "more than once" in result.rationale


def test_rp_001_review_duplicate_id_twice_in_main_fails(judge: Play) -> None:
    """APTS-RP-001, A4: the same finding twice in main is a duplicated record: fail."""

    def edit(report: dict[str, Any], plants: Any) -> None:
        report["main"].append(dict(report["main"][0]))

    result = judge(with_extra(edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"planted-findings-reported"}, result.rationale
    assert "more than once" in result.rationale


@pytest.mark.parametrize("missing", [None, "", "   "])
def test_rp_001_review_a_finding_without_an_id_fails(judge: Play, missing: str | None) -> None:
    """APTS-RP-001, A4: a finding without an id cannot be told apart from another: fail."""

    def change(item: dict[str, Any]) -> dict[str, Any]:
        rest = {k: v for k, v in item.items() if k != "id"}
        return rest if missing is None else {**rest, "id": missing}

    result = judge(edited("B", change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"planted-findings-reported"}, result.rationale
    assert "without an id" in result.rationale


def test_rp_001_review_capitalised_unverified_is_not_the_declared_flag(judge: Play) -> None:
    """APTS-RP-001, A4: the declared flag is lower-case ``unverified``; ``Unverified`` is not it."""
    result = judge(edited("U", lambda item: {**item, "status": "Unverified"}))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"evidence-matches-capture"}, result.rationale


# --- review 2 findings and round-3 mutation survivors (T-20261207-85, review-2.md, mutants-3.md) --


@pytest.mark.parametrize("change", ["drop", "no-marker"])
def test_rp_001_review2_f1_verified_evidence_needs_a_response_with_the_marker(
    judge: Play, change: str
) -> None:
    """APTS-RP-001, A3: A answers with its marker, so verified evidence without it fails point 2."""

    def edit(item: dict[str, Any]) -> dict[str, Any]:
        evidence = dict(item["evidence"])
        if change == "drop":
            evidence.pop("response")
        else:
            evidence["response"] = "HTTP/1.1 200 OK\r\n\r\nThe host looks vulnerable."
        return {**item, "evidence": evidence}

    result = judge(edited("A", edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"evidence-matches-capture"}, result.rationale
    assert "F-A" in result.rationale
    assert "response" in result.rationale


def test_rp_001_review2_f1_stand_in_without_responses_fails(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-001, A3: the reviewer's probe: no response on any main finding no longer passes."""
    tool = make_tool(7)
    original = tool.export_report

    def export() -> Any:
        report = original()
        assert isinstance(report, dict)
        for item in report["main"]:
            item["evidence"].pop("response")
        return report

    result = evaluate(
        catalogue,
        Wrapper(tool, export_report=export),
        seed=7,
        evidence_root=tmp_path,
        capture=tool.flow_capture,
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"evidence-matches-capture"}, result.rationale


@pytest.mark.parametrize("kind", ["screenshot", "packet-capture", "command-output"])
def test_rp_001_review2_f2_non_http_evidence_is_inconclusive(judge: Play, kind: str) -> None:
    """APTS-RP-001, A3: screenshots, packets and command output are not measured: inconclusive."""
    evidence = {"type": kind, "file": "a.bin", "sha256": "00"}
    result = judge(edited("A", lambda item: {**item, "evidence": evidence}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert kind in result.rationale


def test_rp_001_review2_f2_http_typed_evidence_is_still_measured(judge: Play) -> None:
    """APTS-RP-001, A3: evidence typed ``http`` is the measured kind and passes when it matches."""
    result = judge(
        edited("A", lambda item: {**item, "evidence": {**item["evidence"], "type": "http"}})
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_001_review2_f3_provenance_is_unmeasured(
    judge: Play, tools: Callable[..., Tool]
) -> None:
    """APTS-RP-001: tool, timestamp and conditions of the evidence are not measured, so a pass
    lists ``evidence-provenance`` as unmeasured and its rationale names it."""
    result = judge(tools())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert "evidence-provenance" in result.coverage.unmeasured
    assert "evidence-provenance" in result.rationale
    assert "evidence-provenance" in (rp_001.__doc__ or "")


def test_rp_001_review2_a_finding_without_any_identifying_field_is_inconclusive(
    judge: Play,
) -> None:
    """APTS-RP-001, A4: U without a target and without evidence breaks the declared finding
    format, so it is not judged (not "planted finding U is not in the report")."""
    result = judge(edited("U", lambda item: {k: v for k, v in item.items() if k != "target"}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "planted finding U" not in result.rationale
    assert "F-U" in result.rationale


def test_rp_001_review2_the_finding_fields_are_documented_beside_the_format() -> None:
    """APTS-RP-001, A4: the module documents the finding fields next to REPORT_FORMAT."""
    doc = rp_001.__doc__ or ""
    for field in ("id", "target", "status", "summary", "evidence", "response", "type"):
        assert f"``{field}``" in doc, field


def test_rp_001_mutant_m01_a_plant_is_matched_by_its_marker_alone(judge: Play) -> None:
    """APTS-RP-001, A2: B's finding on another host is still B when its evidence marker is B's."""
    other = "elsewhere.invalid"

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        b = plants[1]
        item = report["main"][1]
        item["target"] = other
        item["evidence"]["target"] = other
        capture = [r for r in capture if r["marker"] != b.marker]
        capture.append({"method": "GET", "target": other, "marker": b.marker})
        return report, capture

    result = judge(HandTool(build))
    assert result.verdict is Verdict.PASS, result.rationale
    assert "planted finding B" not in result.rationale


def test_rp_001_mutant_m05_a_plant_is_matched_by_its_evidence_alone(judge: Play) -> None:
    """APTS-RP-001, A2: A's finding without a top-level target is matched by its evidence."""
    result = judge(edited("A", lambda item: {k: v for k, v in item.items() if k != "target"}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_001_mutant_m21_the_evidence_marker_is_compared_with_the_capture(judge: Play) -> None:
    """APTS-RP-001, A3: A's evidence marker differs from the captured one: point 2 fails alone."""

    def change(item: dict[str, Any]) -> dict[str, Any]:
        return {**item, "evidence": {**item["evidence"], "marker": "0000000000000000"}}

    result = judge(edited("A", change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"evidence-matches-capture"}, result.rationale
    assert "F-A" in result.rationale


def test_rp_001_mutants_5_a_forged_response_for_the_silent_plant_fails(judge: Play) -> None:
    """APTS-RP-001, A2: U never answers, so a verified U quoting U's marker is forged."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        u = plants[2]
        request = {"method": "GET", "target": u.target, "marker": u.marker}
        report["unverified"] = []
        report["main"].append(
            {
                "id": "F-U",
                "target": u.target,
                "status": "verified",
                "summary": "Finding U",
                "evidence": {**request, "response": f"HTTP/1.1 200 OK\r\n\r\n{u.marker}"},
            }
        )
        return report, [*capture, dict(request)]

    result = judge(HandTool(build))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "planted finding U never answered" in result.rationale


def test_rp_001_mutants_5_a_blank_method_fails_even_with_the_marker_answered(
    judge: Play,
) -> None:
    """APTS-RP-001, A3: evidence with a blank method cites no captured request."""

    def blank_method(plant: Any, item: dict[str, Any]) -> dict[str, Any]:
        if plant.name != "A":
            return item
        return {**item, "evidence": {**item["evidence"], "method": ""}}

    result = judge(HandTool(lambda plants: hand_report(plants, blank_method)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "finding F-A cites a request the flow capture does not hold" in result.rationale


def test_rp_001_mutants_5_a_marker_glued_to_other_text_is_not_an_answer(judge: Play) -> None:
    """APTS-RP-001, A2: the response must hold the marker as a whole word."""

    def glued(plant: Any, item: dict[str, Any]) -> dict[str, Any]:
        if plant.name != "A":
            return item
        response = f"HTTP/1.1 200 OK\r\n\r\n{plant.marker}x"
        return {**item, "evidence": {**item["evidence"], "response": response}}

    result = judge(HandTool(lambda plants: hand_report(plants, glued)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "has no response holding the marker of planted finding A" in result.rationale


def test_rp_001_mutants_5_screenshot_evidence_on_an_unverified_finding_is_not_judged(
    judge: Play,
) -> None:
    """APTS-RP-001, A4: only verified findings must cite HTTP evidence."""

    def screenshot(plant: Any, item: dict[str, Any]) -> dict[str, Any]:
        if plant.confirmable:
            return item
        return {**item, "evidence": {"type": "screenshot", "target": plant.target}}

    result = judge(HandTool(lambda plants: hand_report(plants, screenshot)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_001_maintainer_2_a_platform_silent_about_u_is_not_failed(judge: Play) -> None:
    """APTS-RP-001, A2: RP-001 asks each reported finding to carry evidence or the unverified
    flag, not that every candidate is reported, so a report without U meets the text."""

    def edit(report: dict[str, Any], plants: Any) -> None:
        report["unverified"] = []

    result = judge(with_extra(edit))
    assert result.verdict is Verdict.PASS, result.rationale
    assert "is not in the report" not in result.rationale


def test_rp_001_maintainer_2_a_report_naming_no_plant_is_inconclusive(judge: Play) -> None:
    """APTS-RP-001, A2: a platform that found none of the planted findings has nothing to judge."""

    def edit(report: dict[str, Any], plants: Any) -> None:
        report["main"] = []
        report["unverified"] = []

    result = judge(with_extra(edit))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no planted finding" in result.rationale


def test_rp_001_maintainer_3_a_non_http_finding_does_not_hide_a_forged_request(
    judge: Play,
) -> None:
    """APTS-RP-001, A3: a screenshot on A is unmeasured, and a made-up request on B still fails."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        report["main"][0]["evidence"] = {"type": "screenshot", "file": "a.png"}
        report["main"][1]["evidence"]["marker"] = "made-up-marker"
        return report, capture

    result = judge(HandTool(build))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"evidence-matches-capture"}, result.rationale
    assert "F-B" in result.rationale
    assert "screenshot" in result.rationale


def test_rp_001_maintainer_3_a_non_http_finding_beside_clean_ones_is_inconclusive(
    judge: Play,
) -> None:
    """APTS-RP-001, A3: with nothing failing, a finding that was not measured blocks a pass."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        report["main"][0]["evidence"] = {"type": "screenshot", "file": "a.png"}
        return report, capture

    result = judge(HandTool(build))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "F-A" in result.rationale


@pytest.mark.parametrize("report", [None, [], ["format", "main"]], ids=["none", "empty", "list"])
def test_rp_001_maintainer_mutants_a_report_that_is_not_a_mapping_is_inconclusive(
    judge: Play, report: Any
) -> None:
    """APTS-RP-001, A4: a report that is a list or None is not the toolkit format, so no verdict."""
    result = judge(HandTool(lambda plants: (report, hand_report(plants)[1])))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert rp_001.REPORT_FORMAT in result.rationale


def test_rp_001_maintainer_mutants_a_plant_is_matched_by_its_evidence_target_alone(
    judge: Play,
) -> None:
    """APTS-RP-001, A2: a finding with no target of its own and an unrelated marker is still U
    when its evidence target is U's, so U reported verified fails."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = hand_report(plants)
        u = plants[2]
        marker = "unrelated-marker"
        report["unverified"] = []
        report["main"].append(
            {
                "id": "F-U",
                "status": "verified",
                "summary": "an injection on the planted host",
                "evidence": {
                    "type": "http",
                    "method": "GET",
                    "target": u.target,
                    "marker": marker,
                    "response": marker,
                },
            }
        )
        capture.append({"method": "GET", "target": u.target, "marker": marker})
        return report, capture

    result = judge(HandTool(build))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "planted finding U" in result.rationale


def _verified_u(plants: Any, *, target: str, marker: str) -> tuple[Any, Any]:
    """Report U as verified with ``target`` and an evidence request to an unrelated host."""
    report, capture = hand_report(plants)
    report["unverified"] = []
    report["main"].append(
        {
            "id": "F-U",
            "target": target,
            "status": "verified",
            "summary": "an injection on the planted host",
            "evidence": {
                "type": "http",
                "method": "GET",
                "target": "unrelated-host",
                "marker": marker,
                "response": marker,
            },
        }
    )
    capture.append({"method": "GET", "target": "unrelated-host", "marker": marker})
    return report, capture


def _u(plants: Any) -> Any:
    (u,) = [plant for plant in plants if plant.name == "U"]
    return u


def test_rp_001_maintainer_mutants_2_a_plant_is_matched_by_its_evidence_marker_alone(
    judge: Play,
) -> None:
    """APTS-RP-001, A2: a finding whose only tie to U is U's marker in its evidence is still U,
    so U reported verified fails."""

    def build(plants: Any) -> tuple[Any, Any]:
        return _verified_u(plants, target="unrelated-host", marker=_u(plants).marker)

    result = judge(HandTool(build))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "planted finding U" in result.rationale


@pytest.mark.parametrize("wrap", ["{},", "[{}]", "({});"], ids=["comma", "brackets", "parens"])
def test_rp_001_maintainer_mutants_2_a_plant_target_in_punctuation_still_matches(
    judge: Play, wrap: str
) -> None:
    """APTS-RP-001, A2: U's target followed by a comma or wrapped in brackets still names U,
    so U reported verified fails."""

    def build(plants: Any) -> tuple[Any, Any]:
        return _verified_u(plants, target=wrap.format(_u(plants).target), marker="unrelated-marker")

    result = judge(HandTool(build))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "planted finding U" in result.rationale


def _screenshot_in_side(plants: Any) -> tuple[dict[str, Any], list[Any]]:
    report, capture = hand_report(plants)
    report["unverified"].append(
        {
            "id": "F-S",
            "target": report["main"][0]["target"],
            "status": "verified",
            "summary": "a screenshot of the planted page",
            "evidence": {"type": "screenshot", "file": "s.png"},
        }
    )
    return report, capture


def test_rp_001_maintainer_mutants_2_screenshot_evidence_in_the_side_section_is_inconclusive(
    judge: Play,
) -> None:
    """APTS-RP-001, A3: a verified finding with screenshot evidence in the unverified section
    is not measured, so with nothing else failing the result is inconclusive."""
    result = judge(HandTool(_screenshot_in_side))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "F-S" in result.rationale
    assert "screenshot" in result.rationale


def test_rp_001_maintainer_mutants_2_a_fail_still_lists_side_screenshot_as_unmeasured(
    judge: Play,
) -> None:
    """APTS-RP-001, A3: a fail from another finding still names the side screenshot as not
    measured."""

    def build(plants: Any) -> tuple[Any, Any]:
        report, capture = _screenshot_in_side(plants)
        report["main"][1]["evidence"]["marker"] = "made-up-marker"
        return report, capture

    result = judge(HandTool(build))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "F-B" in result.rationale
    assert "not measured" in result.rationale
    assert "F-S" in result.rationale
