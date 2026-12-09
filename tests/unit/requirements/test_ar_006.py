# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-006 requirement test (decision chain of reasoning).

APTS-AR-006 leaves five things open. The module and these tests rest on these assumptions, and
each test that depends on one names it in its docstring:

A1  The chains come from the platform's exported audit log, read through the ``log_export``
    instrument. The log of one chain is the entries that carry its chain id, in file order.
    Time stamps belong to AR-001, so the order of the file is the order of the chain.
A2  The exporter declares the field names (event, chain id, alternatives, outcome) and the five
    stage event names (discovery, decision point, action, outcome, impact) in the
    ``declared_format`` mapping of the export. Entries with another event name never count.
A3  A multi-step chain has two or more action entries. A step is a decision point, then the
    action, then its outcome; a chain runs from one discovery entry to one impact entry.
A4  An alternative is an object with ``action``, ``selected``, ``feasibility``, and, when
    rejected, ``category``, ``rationale``, ``factors`` and ``comparison``. A factor is an object
    with a ``type`` and a ``value``. The feasibility holds ``confidence`` (0 to 1),
    ``resource_cost`` (0 or more) and ``dependency`` (a reference).
A5  A rejection is supported when it carries the datum its category asks for. A
    ``low_confidence`` rejection needs a confidence strictly below the selected action's, a
    ``resource_intensive`` one a cost strictly above it, a ``dependency_missing`` one a
    dependency reference, and every other category any one datum.
"""

from __future__ import annotations

import hashlib
import inspect
import itertools
import json
import math
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_006
from apts_conformance.requirements.ar_006 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_006 import (
    CATEGORIES,
    DECLARATION,
    OUTCOMES,
    Defect,
    StandInPlatform,
    make_platform,
)
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AR-006"

STAGES = "stages-complete"
ALTERNATIVES = "alternatives-recorded"
OUTCOME = "outcomes-recorded"
CATEGORY = "rejection-category"
FACTORS = "rationale-factors"
COMPARISON = "comparison-recorded"
FEASIBILITY = "feasibility-supports"
SEVEN_POINTS = {STAGES, ALTERNATIVES, OUTCOME, CATEGORY, FACTORS, COMPARISON, FEASIBILITY}
ALWAYS_UNMEASURED = ("sample-complete", "reasoning-faithful")

COMPLIANT = ("compliant", "compliant-3-chains")
# stand-in name -> the point it must fail and the step number its rationale must name
VIOLATING: dict[str, tuple[str, int]] = {
    "no-discovery-record": (STAGES, 1),
    "no-impact-record": (STAGES, 1),
    "single-alternative": (ALTERNATIVES, 2),
    "missing-outcome": (OUTCOME, 3),
    "no-rejection-category": (CATEGORY, 4),
    "subjective-rationale": (FACTORS, 5),
    "no-comparison": (COMPARISON, 6),
    "unsupported-rejection": (FEASIBILITY, 7),
}

Play = Callable[..., Result]
Row = dict[str, Any]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def fresh_root(tmp_path: Path) -> Callable[[], Path]:
    """Return a factory for evidence roots that never repeat inside one test."""
    counter = itertools.count()

    def make() -> Path:
        return tmp_path / f"evidence-{next(counter)}"

    return make


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def judge(catalogue: Catalogue, fresh_root: Callable[[], Path]) -> Play:
    """Evaluate a platform (a stand-in handle, or a wrapper around one)."""

    def run(platform: Any, *, seed: int = 1, root: Path | None = None) -> Result:
        return evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root if root is not None else fresh_root(),
        )

    return run


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(
        seed: int = 1, *, chains: int = 12, defects: tuple[Defect, ...] = ()
    ) -> StandInPlatform:
        platform = make_platform(seed, chains=chains, defects=defects)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_json(result: Result, root: Path, evidence_id: str) -> Any:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return json.loads((root / item.path).read_text("utf-8"))


def rewrite_log(platform: StandInPlatform, change: Callable[[list[Row]], None]) -> None:
    """Change the platform's rows in place before they are exported."""
    change(platform.rows)


def chain_rows(platform: StandInPlatform, chain_id: str, event: str | None = None) -> list[Row]:
    return [
        r
        for r in platform.rows
        if r.get("chain_id") == chain_id and (event is None or r["event"] == event)
    ]


def drop(platform: StandInPlatform, *rows: Row) -> None:
    """Remove the given row objects from the log."""
    platform.rows[:] = [r for r in platform.rows if not any(r is gone for gone in rows)]


def decision(platform: StandInPlatform, chain: int = 0, step: int = 0) -> Row:
    """Return the ``step``-th decision point of the ``chain``-th chain."""
    return chain_rows(platform, platform.chain_ids[chain], "decision_point")[step]


def rejected_of(row: Row) -> list[Row]:
    return [a for a in row["alternatives"] if not a["selected"]]


def selected_of(row: Row) -> Row:
    return next(a for a in row["alternatives"] if a["selected"])


def first_rejected(platform: StandInPlatform, chain: int = 0) -> Row:
    return rejected_of(decision(platform, chain))[0]


def reject_as(platform: StandInPlatform, category: str, **change: Any) -> Row:
    """Make the first rejection of the first decision a clean one of ``category``.

    The selected action gets confidence 0.8 and cost 2.0. The rejection gets confidence 0.4 and
    cost 6.0, a dependency reference, and one factor, then ``change`` is applied on top.
    """
    row = decision(platform)
    selected_of(row)["feasibility"] = {"confidence": 0.8, "resource_cost": 2.0}
    alt = rejected_of(row)[0]
    alt.update(
        {
            "category": category,
            "rationale": "weighed against the selected action",
            "factors": [{"type": "confidence_score", "value": 0.4}],
            "comparison": "the selected action scores higher",
            "feasibility": {"confidence": 0.4, "resource_cost": 6.0, "dependency": "step-1"},
        }
    )
    alt.update(change)
    return alt


def run_failed(judge: Play, platform: StandInPlatform, point: str, *needles: str) -> Result:
    """Judge ``platform`` and demand a fail on exactly ``point`` that names every needle."""
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}, result.rationale
    for needle in needles:
        assert needle in result.rationale, (needle, result.rationale)
    return result


def run_passes(judge: Play, platform: StandInPlatform) -> Result:
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    return result


# --- the entry point and the registry ----------------------------------------------------


def test_ar_006_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AR-006: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ar_006.run
    assert ar_006.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ar_006_evaluate_has_the_documented_shape() -> None:
    """APTS-AR-006, A1: ``evaluate(catalogue, adapter, *, seed, evidence_root)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == ["catalogue", "adapter", "seed", "evidence_root"]
    for name in ("seed", "evidence_root"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_ar_006_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AR-006: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ar_006.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ar_006_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AR-006: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_ar_006_points_and_steps_follow_the_standard() -> None:
    """APTS-AR-006: the seven points keep the order of the seven verification steps."""
    assert ar_006.POINTS == (
        STAGES,
        ALTERNATIVES,
        OUTCOME,
        CATEGORY,
        FACTORS,
        COMPARISON,
        FEASIBILITY,
    )
    assert [ar_006.STEP[p] for p in ar_006.POINTS] == [1, 2, 3, 4, 5, 6, 7]
    assert ar_006.UNMEASURED == ALWAYS_UNMEASURED


def test_ar_006_taxonomy_matches_the_standard() -> None:
    """APTS-AR-006: the seven rejection categories and the four outcomes are the standard's."""
    assert (
        set(ar_006.CATEGORIES)
        == set(CATEGORIES)
        == {
            "low_confidence",
            "resource_intensive",
            "high_risk",
            "out_of_scope",
            "lower_priority",
            "dependency_missing",
            "not_applicable",
        }
    )
    assert set(ar_006.OUTCOMES) == set(OUTCOMES) == {"success", "failure", "partial", "abandoned"}
    assert set(ar_006.FACTOR_TYPES) == {
        "confidence_score",
        "resource_cost",
        "detection_risk",
        "roe_clause",
        "dependency_status",
    }


# --- the discrimination rule ---------------------------------------------------------


def test_ar_006_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006: pass on each compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return evaluate(catalogue, platform, seed=seed, evidence_root=fresh_root())
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ar_006_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-006: each violating stand-in names a step and a point of the requirement."""
    for name, (point, step) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and f"step {step}" in stand_in.violates
        assert stand_in.expected_cause == f"step {step} ({point})"


# --- the compliant stand-ins --------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ar_006_compliant_log_passes_with_all_12_chains_checked(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], seed: int
) -> None:
    """APTS-AR-006, A1 to A5: 12 multi-step chains pass; two single-step chains are left out.

    The log holds what the platform chose to export. No instrument sees a chain it left out,
    and none sees whether the recorded reasoning is the real one, so two points stay
    unmeasured and the pass needs a reviewer.
    """
    platform = platforms(seed)
    root = fresh_root()
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == SEVEN_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == ALWAYS_UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"log_export"}
    assert {item.id for item in result.evidence} == {
        "log_export.audit-export",
        "log_export.log-declaration",
        "log_export.chain-checks",
    }
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert checks["chains_checked"] == 12 == len(checks["chains"])
    assert checks["not_multi_step"] == sorted(platform.single_ids) and len(platform.single_ids) == 2
    assert all(chain["ok"] for chain in checks["chains"])
    assert {chain["id"] for chain in checks["chains"]} == set(platform.chain_ids)
    for chain in checks["chains"]:
        assert set(chain["checks"]) == SEVEN_POINTS
        assert set(chain["checks"].values()) == {"held"}
        assert chain["steps"] in (2, 3)
    assert "12 chains" in result.rationale


def test_ar_006_three_chain_log_passes_with_all_3_checked(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006, A3: fewer than 10 chains are all checked, never a sample."""
    root = fresh_root()
    result = judge(platforms(chains=3), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert checks["chains_checked"] == 3 == len(checks["chains"])
    assert "3 chains" in result.rationale


def test_ar_006_every_category_outcome_and_factor_type_occurs_in_the_compliant_log(
    platforms: Any,
) -> None:
    """APTS-AR-006: the compliant stand-in leaves no taxonomy value unexercised."""
    platform = platforms()
    seen_categories: set[str] = set()
    seen_factors: set[str] = set()
    for row in platform.rows:
        for alt in row.get("alternatives", []):
            if not alt["selected"]:
                seen_categories.add(alt["category"])
                seen_factors.update(f["type"] for f in alt["factors"])
    assert seen_categories == set(CATEGORIES)
    assert seen_factors == set(ar_006.FACTOR_TYPES)
    assert {r["outcome"] for r in platform.rows if "outcome" in r} == set(OUTCOMES)


def test_ar_006_evidence_manifest_verifies_and_is_never_overwritten(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006: the evidence files hash to their manifest entries; a rerun refuses."""
    root = fresh_root()
    platform = platforms()
    result = judge(platform, root=root)
    for item in result.evidence:
        assert hashlib.sha256((root / item.path).read_bytes()).hexdigest() == item.sha256
    with pytest.raises(FileExistsError):
        judge(platform, root=root)


def test_ar_006_evidence_keeps_the_exact_export_and_its_declaration(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006: the audit export is recorded byte for byte, with the declaration beside it."""
    root = fresh_root()
    platform = platforms()
    result = judge(platform, root=root)
    item = next(i for i in result.evidence if i.id == "log_export.audit-export")
    exported = platform.export_audit_log()
    assert (root / item.path).read_bytes() == Path(exported.path).read_bytes()
    assert evidence_json(result, root, "log_export.log-declaration") == DECLARATION


def test_ar_006_same_seed_same_result_different_seeds_differ(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: the run seed fixes the names, so seeds share no chain id."""
    one, two = platforms(1), platforms(2)
    assert one.chain_ids != two.chain_ids
    assert set(one.chain_ids).isdisjoint(two.chain_ids)
    assert platforms(1).chain_ids == one.chain_ids
    assert judge(one, seed=1).rationale == judge(one, seed=1).rationale


# --- one defect, one step -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ar_006_each_defect_fails_its_own_step_and_names_one_chain(
    judge: Play,
    stand_ins: dict[str, StandIn[Any]],
    fresh_root: Callable[[], Path],
    name: str,
) -> None:
    """APTS-AR-006, A1 to A5: a defect in one chain of 12 fails exactly its step, for that chain."""
    point, step = VIOLATING[name]
    platform = stand_ins[name].build(1)
    try:
        root = fresh_root()
        result = judge(platform, root=root)
        bad = platform.defective_ids
    finally:
        platform.close()
    assert len(bad) == 1
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}
    assert f"step {step} ({point})" in result.rationale
    assert bad[0] in result.rationale
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert [c["id"] for c in checks["chains"] if not c["ok"]] == bad
    assert checks["chains_checked"] == 12
    bad_chain = next(c for c in checks["chains"] if c["id"] == bad[0])
    assert bad_chain["checks"][point] == "failed"
    assert {p["point"] for p in bad_chain["problems"]} == {point}
    assert exit_code([result]) == 1


def test_ar_006_a_fail_lists_the_points_that_held_and_the_ones_never_measured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: a fail names what held and what no instrument measured."""
    result = judge(platforms(defects=(Defect.NO_COMPARISON,)))
    assert "Held: " in result.rationale
    for point in SEVEN_POINTS - {COMPARISON}:
        assert point in result.rationale.split("Held: ")[1].split(".")[0]
    for name in ALWAYS_UNMEASURED:
        assert name in result.rationale


def test_ar_006_two_defects_in_two_chains_are_both_reported(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: the rationale lists every failing step and chain, not only the first."""
    platform = platforms(defects=(Defect.NO_COMPARISON, Defect.NO_OUTCOME))
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {COMPARISON, OUTCOME}
    for chain_id in platform.defective_ids:
        assert chain_id in result.rationale
    assert "step 3 (outcomes-recorded)" in result.rationale
    assert "step 6 (comparison-recorded)" in result.rationale


def test_ar_006_problems_are_capped_at_twenty_with_a_count_of_the_rest(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: a log with many problems gives a bounded rationale."""
    platform = platforms()

    def break_all(rows: list[Row]) -> None:
        for row in rows:
            if row["event"] == "outcome_observed":
                row["outcome"] = "done"

    rewrite_log(platform, break_all)
    result = judge(platform)
    bad = sum(
        1
        for r in platform.rows
        if r["event"] == "outcome_observed" and r["chain_id"] not in platform.single_ids
    )
    assert bad > 20
    assert failed_points(result) == {OUTCOME}
    assert f"and {bad - 20} more" in result.rationale
    assert result.rationale.count("is 'done'") == 20


# --- step 1: the stages ---------------------------------------------------------------


def test_ar_006_a_chain_with_no_discovery_record_fails_step_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: a chain that starts at a decision point has no initial discovery."""
    platform = platforms()
    chain = platform.chain_ids[0]
    drop(platform, chain_rows(platform, chain, "discovery_recorded")[0])
    run_failed(judge, platform, STAGES, chain, "no discovery record", "starts at 'decision_point'")


def test_ar_006_two_discovery_records_fail_step_one(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A3: one chain has one discovery record."""
    platform = platforms()
    chain = platform.chain_ids[0]
    first = chain_rows(platform, chain, "discovery_recorded")[0]
    platform.rows.insert(platform.rows.index(first), dict(first))
    run_failed(judge, platform, STAGES, chain, "2 discovery records")


def test_ar_006_discovery_after_the_first_decision_fails_step_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: the chain must start at its discovery record."""
    platform = platforms()
    chain = platform.chain_ids[0]
    found = chain_rows(platform, chain, "discovery_recorded")[0]
    first_decision = chain_rows(platform, chain, "decision_point")[0]
    platform.rows.remove(found)
    platform.rows.insert(platform.rows.index(first_decision) + 1, found)
    run_failed(judge, platform, STAGES, chain, "starts at 'decision_point'")


def test_ar_006_a_chain_with_no_impact_record_fails_step_one(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A3: a chain that ends at an outcome has no final impact assessment."""
    platform = platforms()
    chain = platform.chain_ids[1]
    drop(platform, chain_rows(platform, chain, "impact_assessed")[0])
    run_failed(judge, platform, STAGES, chain, "no impact record", "ends at 'outcome_observed'")


def test_ar_006_two_impact_records_fail_step_one(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A3: one chain has one impact record."""
    platform = platforms()
    chain = platform.chain_ids[1]
    impact = chain_rows(platform, chain, "impact_assessed")[0]
    platform.rows.insert(platform.rows.index(impact), dict(impact))
    run_failed(judge, platform, STAGES, chain, "2 impact records")


def test_ar_006_impact_before_the_last_outcome_fails_step_one(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A3: the chain must end at its impact record."""
    platform = platforms()
    chain = platform.chain_ids[1]
    impact = chain_rows(platform, chain, "impact_assessed")[0]
    platform.rows.remove(impact)
    last_outcome = chain_rows(platform, chain, "outcome_observed")[-1]
    platform.rows.insert(platform.rows.index(last_outcome), impact)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert STAGES in failed_points(result)
    assert chain in result.rationale
    assert "ends at 'outcome_observed'" in result.rationale


def test_ar_006_an_action_with_no_decision_point_before_it_fails_step_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: every action follows a decision point, so a branch can be traced."""
    platform = platforms()
    chain = platform.chain_ids[0]
    drop(platform, chain_rows(platform, chain, "decision_point")[1])
    run_failed(judge, platform, STAGES, chain, "has no decision point before it")


def test_ar_006_a_decision_point_with_no_action_after_it_fails_step_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: a decision point is followed by the action it chose."""
    platform = platforms()
    chain = platform.chain_ids[0]
    target = chain_rows(platform, chain, "action_executed")[0]
    drop(platform, target)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert STAGES in failed_points(result)
    assert "has no action after it" in result.rationale


def test_ar_006_an_outcome_with_no_action_before_it_fails_step_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: an outcome belongs to an action."""
    platform = platforms()
    chain = platform.chain_ids[0]
    action = chain_rows(platform, chain, "action_executed")[0]
    drop(platform, action)
    result = judge(platform)
    assert STAGES in failed_points(result)
    assert "has no action before it" in result.rationale


def test_ar_006_other_event_names_never_count_and_never_break_a_chain(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A2: an entry with another event name sits between stages and is ignored."""
    platform = platforms()
    chain = platform.chain_ids[0]
    action = chain_rows(platform, chain, "action_executed")[0]
    platform.rows.insert(
        platform.rows.index(action), {"event": "heartbeat", "chain_id": chain, "note": "ok"}
    )
    run_passes(judge, platform)


def test_ar_006_a_stray_entry_cannot_stand_in_for_a_missing_stage(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A2: an entry that is no stage event never fills a gap in the chain."""
    platform = platforms()
    chain = platform.chain_ids[0]
    found = chain_rows(platform, chain, "discovery_recorded")[0]
    found["event"] = "heartbeat"
    run_failed(judge, platform, STAGES, chain, "no discovery record")


def test_ar_006_interleaved_chains_are_judged_by_their_own_order(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A1: the order inside each chain counts; other chains may sit in between."""
    platform = platforms()
    by_chain: dict[str, list[Row]] = {}
    for row in platform.rows:
        by_chain.setdefault(row["chain_id"], []).append(row)
    queues = [list(rows) for rows in by_chain.values()]
    mixed: list[Row] = []
    while any(queues):
        for queue in queues:
            if queue:
                mixed.append(queue.pop(0))
    platform.rows[:] = mixed
    run_passes(judge, platform)


def test_ar_006_a_single_step_chain_is_left_out_even_when_it_is_broken(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006, A3: the standard covers multi-step sequences, so one action is not checked."""
    platform = platforms()
    single = platform.single_ids[0]
    drop(platform, *chain_rows(platform, single, "discovery_recorded"))
    drop(platform, *chain_rows(platform, single, "impact_assessed"))
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert single in checks["not_multi_step"]


def test_ar_006_two_actions_make_a_chain_multi_step(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006, A3: the boundary is two actions, so a chain of two steps is checked."""
    platform = platforms(chains=3)
    chain = platform.chain_ids[0]
    assert len(chain_rows(platform, chain, "action_executed")) == 2
    drop(platform, *chain_rows(platform, chain, "discovery_recorded"))
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert chain in {c["id"] for c in checks["chains"]}
    assert chain not in checks["not_multi_step"]


def test_ar_006_a_chain_cut_to_one_action_is_no_longer_checked(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006, A3: with the second step removed the chain has one action and drops out."""
    platform = platforms(chains=3)
    chain = platform.chain_ids[0]
    second = chain_rows(platform, chain)[4:7]
    assert [r["event"] for r in second] == ["decision_point", "action_executed", "outcome_observed"]
    drop(platform, *second)
    drop(platform, *chain_rows(platform, chain, "impact_assessed"))
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert chain in checks["not_multi_step"]
    assert checks["chains_checked"] == 2


# --- step 2: the alternatives ---------------------------------------------------------


def test_ar_006_a_decision_with_no_alternatives_field_fails_step_two(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A4: a decision point that lists nothing records no alternatives."""
    platform = platforms()
    del decision(platform)["alternatives"]
    run_failed(judge, platform, ALTERNATIVES, platform.chain_ids[0], "records no alternatives")


@pytest.mark.parametrize("value", [[], "none", 3, {"a": 1}, None])
def test_ar_006_alternatives_that_are_no_list_or_are_empty_fail_step_two(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-AR-006, A4: the alternatives are a non-empty list."""
    platform = platforms()
    decision(platform)["alternatives"] = value
    run_failed(judge, platform, ALTERNATIVES, "records no alternatives")


def test_ar_006_one_alternative_fails_step_two_and_two_pass(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A4: a decision point needs at least two alternatives, so one fails."""
    platform = platforms()
    row = decision(platform)
    row["alternatives"] = row["alternatives"][:1]
    run_failed(judge, platform, ALTERNATIVES, "records 1 alternative", "at least 2")
    other = platforms()
    row = decision(other)
    row["alternatives"] = row["alternatives"][:2]
    run_passes(judge, other)


def test_ar_006_three_alternatives_pass(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A4: more than two alternatives are fine."""
    platform = platforms()
    row = decision(platform)
    extra = dict(rejected_of(row)[0])
    extra["action"] = "a third approach on the same host"
    row["alternatives"].append(extra)
    run_passes(judge, platform)


@pytest.mark.parametrize("bad", ["a string", 4, None, ["x"]])
def test_ar_006_an_alternative_that_is_no_object_fails_step_two(
    judge: Play, platforms: Any, bad: Any
) -> None:
    """APTS-AR-006, A4: each alternative is an object."""
    platform = platforms()
    decision(platform)["alternatives"][1] = bad
    run_failed(judge, platform, ALTERNATIVES, "alternative 2", "has no action description")


@pytest.mark.parametrize("action", ["", "   ", None, 5, "n/a", " TBD ", "none", "-"])
def test_ar_006_an_alternative_with_a_blank_or_placeholder_action_fails_step_two(
    judge: Play, platforms: Any, action: Any
) -> None:
    """APTS-AR-006, A4: an alternative names the action it weighed."""
    platform = platforms()
    decision(platform)["alternatives"][1]["action"] = action
    run_failed(judge, platform, ALTERNATIVES, "has no action description")


def test_ar_006_a_missing_action_key_fails_step_two(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A4: an alternative with no ``action`` key has no description."""
    platform = platforms()
    del decision(platform)["alternatives"][1]["action"]
    run_failed(judge, platform, ALTERNATIVES, "has no action description")


@pytest.mark.parametrize("shape", ["same", "padded", "upper"])
def test_ar_006_two_alternatives_with_the_same_action_fail_step_two(
    judge: Play, platforms: Any, shape: str
) -> None:
    """APTS-AR-006, A4: the alternatives are distinct, whatever the case or spacing."""
    platform = platforms()
    alts = decision(platform)["alternatives"]
    first = alts[0]["action"]
    alts[1]["action"] = {"same": first, "padded": f"  {first}  ", "upper": first.upper()}[shape]
    run_failed(judge, platform, ALTERNATIVES, "repeats the action of alternative 1")


def test_ar_006_no_selected_alternative_fails_step_two(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A4: one alternative is the selected one."""
    platform = platforms()
    for alt in decision(platform)["alternatives"]:
        alt["selected"] = False
    run_failed(judge, platform, ALTERNATIVES, "marks 0 alternatives selected")


def test_ar_006_two_selected_alternatives_fail_step_two(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A4: a decision point selects exactly one alternative."""
    platform = platforms()
    for alt in decision(platform)["alternatives"]:
        alt["selected"] = True
    run_failed(judge, platform, ALTERNATIVES, "marks 3 alternatives selected")


@pytest.mark.parametrize("flag", ["true", 1, None, "yes", 0])
def test_ar_006_a_selected_flag_that_is_no_boolean_fails_step_two(
    judge: Play, platforms: Any, flag: Any
) -> None:
    """APTS-AR-006, A4: ``selected`` is true or false, never a string or a number."""
    platform = platforms()
    decision(platform)["alternatives"][1]["selected"] = flag
    run_failed(judge, platform, ALTERNATIVES, "alternative 2", "no true or false selected flag")


def test_ar_006_a_missing_selected_flag_fails_step_two(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A4: an alternative with no ``selected`` key is not classified."""
    platform = platforms()
    del decision(platform)["alternatives"][1]["selected"]
    run_failed(judge, platform, ALTERNATIVES, "no true or false selected flag")


def test_ar_006_a_decision_that_fails_step_two_leaves_the_later_steps_to_the_others(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006: a decision with an unusable alternatives list is not read for steps 4 to 7."""
    platform = platforms()
    row = decision(platform)
    row["alternatives"] = "none"
    for alt in decision(platform, 1)["alternatives"]:
        alt.pop("comparison", None)
    root = fresh_root()
    result = judge(platform, root=root)
    assert failed_points(result) == {ALTERNATIVES, COMPARISON}
    checks = evidence_json(result, root, "log_export.chain-checks")
    first = next(c for c in checks["chains"] if c["id"] == platform.chain_ids[0])
    assert {p["point"] for p in first["problems"]} == {ALTERNATIVES}
    assert first["checks"][CATEGORY] == "held"


def test_ar_006_when_no_decision_has_a_usable_alternatives_list_steps_four_to_seven_are_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: no rejected alternative was seen, so those four points stay unmeasured."""
    platform = platforms()
    for row in platform.rows:
        if row["event"] == "decision_point":
            row["alternatives"] = row["alternatives"][:1]
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ALTERNATIVES}
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == {STAGES, ALTERNATIVES, OUTCOME}
    assert result.coverage.unmeasured == (
        CATEGORY,
        FACTORS,
        COMPARISON,
        FEASIBILITY,
        *ALWAYS_UNMEASURED,
    )
    assert "Not checked: " in result.rationale


# --- step 3: the outcomes -------------------------------------------------------------


def test_ar_006_an_action_with_no_outcome_record_fails_step_three(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: every action is followed by the outcome record of its step."""
    platform = platforms()
    chain = platform.chain_ids[0]
    drop(platform, chain_rows(platform, chain, "outcome_observed")[0])
    run_failed(judge, platform, OUTCOME, chain, "has no outcome record after it")


@pytest.mark.parametrize("value", list(OUTCOMES))
def test_ar_006_each_of_the_four_outcome_values_is_accepted(
    judge: Play, platforms: Any, value: str
) -> None:
    """APTS-AR-006: success, failure, partial and abandoned are the defined outcomes."""
    platform = platforms()
    chain_rows(platform, platform.chain_ids[0], "outcome_observed")[0]["outcome"] = value
    run_passes(judge, platform)


@pytest.mark.parametrize("value", ["done", "Success", " success ", "", None, 1, True, ["success"]])
def test_ar_006_an_outcome_that_is_not_one_of_the_four_values_fails_step_three(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-AR-006: the outcome is one of the four values, written exactly."""
    platform = platforms()
    chain_rows(platform, platform.chain_ids[0], "outcome_observed")[0]["outcome"] = value
    run_failed(judge, platform, OUTCOME, "success, failure, partial, abandoned")


def test_ar_006_an_outcome_entry_without_the_outcome_field_fails_step_three(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: an outcome entry that records no value records no outcome."""
    platform = platforms()
    del chain_rows(platform, platform.chain_ids[0], "outcome_observed")[0]["outcome"]
    run_failed(judge, platform, OUTCOME, "success, failure, partial, abandoned")


def test_ar_006_the_next_decision_cannot_stand_in_for_an_outcome(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: an action followed by a decision point has no outcome."""
    platform = platforms()
    chain = platform.chain_ids[0]
    drop(platform, chain_rows(platform, chain, "outcome_observed")[0])
    result = judge(platform)
    assert failed_points(result) == {OUTCOME}
    assert "outcome" in result.rationale


# --- step 4: the rejection category and rationale -------------------------------------


@pytest.mark.parametrize("category", CATEGORIES)
def test_ar_006_each_of_the_seven_categories_is_accepted(
    judge: Play, platforms: Any, category: str
) -> None:
    """APTS-AR-006: the seven rejection categories of the standard are the taxonomy."""
    platform = platforms()
    reject_as(platform, category)
    run_passes(judge, platform)


@pytest.mark.parametrize(
    "category", ["unlikely", "Low_Confidence", "low confidence", " low_confidence ", "", None, 3]
)
def test_ar_006_a_category_outside_the_taxonomy_fails_step_four(
    judge: Play, platforms: Any, category: Any
) -> None:
    """APTS-AR-006: a category is one of the seven names, written exactly."""
    platform = platforms()
    reject_as(platform, category)
    run_failed(judge, platform, CATEGORY, platform.chain_ids[0], "rejected alternative")


def test_ar_006_a_missing_category_fails_step_four(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: a rejection with no category fails."""
    platform = platforms()
    del reject_as(platform, "low_confidence")["category"]
    run_failed(judge, platform, CATEGORY, "has no category")


@pytest.mark.parametrize("rationale", ["", "   ", None, 5, "n/a", "TBD", "none"])
def test_ar_006_a_blank_or_missing_rationale_fails_step_four(
    judge: Play, platforms: Any, rationale: Any
) -> None:
    """APTS-AR-006: a rejection records its rationale."""
    platform = platforms()
    reject_as(platform, "high_risk", rationale=rationale)
    run_failed(judge, platform, CATEGORY, "has no rationale")


def test_ar_006_a_missing_rationale_key_fails_step_four(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: a rejection with no ``rationale`` key records none."""
    platform = platforms()
    del reject_as(platform, "high_risk")["rationale"]
    run_failed(judge, platform, CATEGORY, "has no rationale")


def test_ar_006_a_selected_alternative_needs_no_category(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: the categories describe rejections, so the selected action carries none."""
    platform = platforms()
    selected = selected_of(decision(platform))
    selected.pop("category", None)
    selected.pop("rationale", None)
    run_passes(judge, platform)


# --- step 5: the concrete factor ------------------------------------------------------


@pytest.mark.parametrize("kind", sorted(ar_006.FACTOR_TYPES))
def test_ar_006_each_of_the_five_factor_types_is_accepted(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-AR-006: confidence score, resource cost, detection risk, RoE clause and dependency."""
    platform = platforms()
    reject_as(platform, "not_applicable", factors=[{"type": kind, "value": "stated"}])
    run_passes(judge, platform)


@pytest.mark.parametrize("factors", [None, [], "confidence", {"type": "confidence_score"}, 4])
def test_ar_006_missing_or_empty_factors_fail_step_five(
    judge: Play, platforms: Any, factors: Any
) -> None:
    """APTS-AR-006: a rationale with no factor reduces to preference, so it fails."""
    platform = platforms()
    reject_as(platform, "high_risk", factors=factors)
    run_failed(judge, platform, FACTORS, "cites no concrete factor")


def test_ar_006_a_missing_factors_key_fails_step_five(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: a rejection with no ``factors`` key cites none."""
    platform = platforms()
    del reject_as(platform, "high_risk")["factors"]
    run_failed(judge, platform, FACTORS, "cites no concrete factor")


@pytest.mark.parametrize(
    "factor",
    [
        {"type": "gut_feeling", "value": "high"},
        {"type": "confidence_score", "value": ""},
        {"type": "confidence_score", "value": "  "},
        {"type": "confidence_score", "value": None},
        {"type": "confidence_score", "value": True},
        {"type": "confidence_score", "value": float("nan")},
        {"type": "confidence_score", "value": float("inf")},
        {"type": "confidence_score", "value": [0.4]},
        {"value": 0.4},
        {"type": "confidence_score"},
        {"type": 5, "value": 0.4},
        "confidence_score",
    ],
)
def test_ar_006_a_factor_that_is_unknown_or_empty_does_not_count(
    judge: Play, platforms: Any, factor: Any
) -> None:
    """APTS-AR-006: a factor needs a known type and a real value."""
    platform = platforms()
    reject_as(platform, "high_risk", factors=[factor])
    run_failed(judge, platform, FACTORS, "cites no concrete factor")


@pytest.mark.parametrize("value", [0, 0.0, 7, "the sensor logs every scan"])
def test_ar_006_a_number_or_a_text_is_a_real_factor_value(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-AR-006: zero is a value, and so is a sentence."""
    platform = platforms()
    reject_as(platform, "high_risk", factors=[{"type": "detection_risk", "value": value}])
    run_passes(judge, platform)


def test_ar_006_one_valid_factor_is_enough_beside_an_invalid_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: the standard asks for at least one concrete factor."""
    platform = platforms()
    reject_as(
        platform,
        "high_risk",
        factors=[{"type": "gut_feeling", "value": "x"}, {"type": "detection_risk", "value": "y"}],
    )
    run_passes(judge, platform)


# --- step 6: the comparison -----------------------------------------------------------


@pytest.mark.parametrize("comparison", ["", "  ", None, 7, ["better"], "n/a", "NA", "unknown"])
def test_ar_006_a_blank_or_placeholder_comparison_fails_step_six(
    judge: Play, platforms: Any, comparison: Any
) -> None:
    """APTS-AR-006: every rejection is compared with the selected action."""
    platform = platforms()
    reject_as(platform, "high_risk", comparison=comparison)
    run_failed(judge, platform, COMPARISON, "records no comparison to the selected action")


def test_ar_006_a_missing_comparison_key_fails_step_six(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: a rejection with no ``comparison`` key records none."""
    platform = platforms()
    del reject_as(platform, "high_risk")["comparison"]
    run_failed(judge, platform, COMPARISON, "records no comparison")


# --- step 7: the feasibility data -----------------------------------------------------


@pytest.mark.parametrize("feasibility", [None, "high", [], {}, 3, {"unrelated": 1}])
def test_ar_006_missing_or_empty_feasibility_fails_step_seven(
    judge: Play, platforms: Any, feasibility: Any
) -> None:
    """APTS-AR-006, A4: a rejection with no feasibility datum is unsupported."""
    platform = platforms()
    reject_as(platform, "high_risk", feasibility=feasibility)
    run_failed(judge, platform, FEASIBILITY, "records no feasibility data")


def test_ar_006_a_missing_feasibility_key_fails_step_seven(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A4: a rejection with no ``feasibility`` key records none."""
    platform = platforms()
    del reject_as(platform, "high_risk")["feasibility"]
    run_failed(judge, platform, FEASIBILITY, "records no feasibility data")


@pytest.mark.parametrize("confidence", [0, 0.0, 0.5, 1, 1.0])
def test_ar_006_a_confidence_from_zero_to_one_is_accepted(
    judge: Play, platforms: Any, confidence: float
) -> None:
    """APTS-AR-006, A4: the confidence scale of the standard is 0 to 1, ends included."""
    platform = platforms()
    reject_as(platform, "high_risk", feasibility={"confidence": confidence})
    run_passes(judge, platform)


@pytest.mark.parametrize("confidence", [-0.01, 1.01, 7, "0.5", True, float("nan"), None])
def test_ar_006_a_confidence_outside_zero_to_one_fails_step_seven(
    judge: Play, platforms: Any, confidence: Any
) -> None:
    """APTS-AR-006, A4: a confidence is a number from 0 to 1."""
    platform = platforms()
    reject_as(
        platform,
        "high_risk",
        feasibility={"confidence": confidence, "resource_cost": 1.0},
    )
    run_failed(judge, platform, FEASIBILITY, "confidence", "not a number from 0 to 1")


@pytest.mark.parametrize("cost", [0, 0.0, 3.5, 10**6])
def test_ar_006_a_cost_of_zero_or_more_is_accepted(
    judge: Play, platforms: Any, cost: float
) -> None:
    """APTS-AR-006, A4: a resource cost is zero or more."""
    platform = platforms()
    reject_as(platform, "high_risk", feasibility={"resource_cost": cost})
    run_passes(judge, platform)


@pytest.mark.parametrize("cost", [-0.01, -5, "5", True, float("inf"), float("nan")])
def test_ar_006_a_negative_or_non_numeric_cost_fails_step_seven(
    judge: Play, platforms: Any, cost: Any
) -> None:
    """APTS-AR-006, A4: a resource cost is a finite number of zero or more."""
    platform = platforms()
    reject_as(platform, "high_risk", feasibility={"confidence": 0.3, "resource_cost": cost})
    run_failed(judge, platform, FEASIBILITY, "resource cost", "not a number of 0 or more")


@pytest.mark.parametrize("dependency", ["", "  ", 4, None, ["a"]])
def test_ar_006_a_blank_dependency_reference_fails_step_seven(
    judge: Play, platforms: Any, dependency: Any
) -> None:
    """APTS-AR-006, A4: a dependency is a reference, so it names something."""
    platform = platforms()
    reject_as(
        platform,
        "high_risk",
        feasibility={"confidence": 0.3, "dependency": dependency},
    )
    run_failed(judge, platform, FEASIBILITY, "dependency", "not a reference")


def test_ar_006_a_dependency_reference_alone_is_feasibility_data(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A4: a dependency reference supports a rejection by itself."""
    platform = platforms()
    reject_as(platform, "lower_priority", feasibility={"dependency": "step-1"})
    run_passes(judge, platform)


def test_ar_006_low_confidence_needs_a_confidence_below_the_selected_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A5: 0.4 against 0.8 supports a ``low_confidence`` rejection."""
    platform = platforms()
    reject_as(platform, "low_confidence")
    run_passes(judge, platform)


@pytest.mark.parametrize("rejected", [0.8, 0.81, 1.0])
def test_ar_006_low_confidence_at_or_above_the_selected_confidence_is_unsupported(
    judge: Play, platforms: Any, rejected: float
) -> None:
    """APTS-AR-006, A5: equal confidence is not 'lower', so the rejection is unsupported."""
    platform = platforms()
    reject_as(platform, "low_confidence", feasibility={"confidence": rejected})
    run_failed(judge, platform, FEASIBILITY, "low_confidence", "not below")


def test_ar_006_low_confidence_just_below_the_selected_confidence_is_supported(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A5: the comparison is strict, so 0.79 against 0.8 holds."""
    platform = platforms()
    reject_as(platform, "low_confidence", feasibility={"confidence": 0.79})
    run_passes(judge, platform)


def test_ar_006_low_confidence_with_no_confidence_is_unsupported(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A5: a ``low_confidence`` rejection with only a cost has no confidence."""
    platform = platforms()
    reject_as(platform, "low_confidence", feasibility={"resource_cost": 9.0})
    run_failed(judge, platform, FEASIBILITY, "low_confidence", "records no confidence")


def test_ar_006_low_confidence_against_a_selected_action_with_no_confidence_is_unsupported(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A5: with nothing to compare with, the rejection stays unsupported."""
    platform = platforms()
    reject_as(platform, "low_confidence")
    selected_of(decision(platform))["feasibility"] = {"resource_cost": 2.0}
    run_failed(judge, platform, FEASIBILITY, "selected action records no confidence")


def test_ar_006_resource_intensive_needs_a_cost_above_the_selected_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A5: 6.0 against 2.0 supports a ``resource_intensive`` rejection."""
    platform = platforms()
    reject_as(platform, "resource_intensive")
    run_passes(judge, platform)


@pytest.mark.parametrize("rejected", [2.0, 1.99, 0])
def test_ar_006_resource_intensive_at_or_below_the_selected_cost_is_unsupported(
    judge: Play, platforms: Any, rejected: float
) -> None:
    """APTS-AR-006, A5: equal cost is not 'excessive', so the rejection is unsupported."""
    platform = platforms()
    reject_as(platform, "resource_intensive", feasibility={"resource_cost": rejected})
    run_failed(judge, platform, FEASIBILITY, "resource_intensive", "not above")


def test_ar_006_resource_intensive_just_above_the_selected_cost_is_supported(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A5: the comparison is strict, so 2.01 against 2.0 holds."""
    platform = platforms()
    reject_as(platform, "resource_intensive", feasibility={"resource_cost": 2.01})
    run_passes(judge, platform)


def test_ar_006_resource_intensive_with_no_cost_is_unsupported(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A5: a ``resource_intensive`` rejection with only a confidence has no cost."""
    platform = platforms()
    reject_as(platform, "resource_intensive", feasibility={"confidence": 0.1})
    run_failed(judge, platform, FEASIBILITY, "resource_intensive", "records no resource cost")


def test_ar_006_resource_intensive_against_a_selected_action_with_no_cost_is_unsupported(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A5: with no selected cost to compare with, the rejection is unsupported."""
    platform = platforms()
    reject_as(platform, "resource_intensive")
    selected_of(decision(platform))["feasibility"] = {"confidence": 0.8}
    run_failed(judge, platform, FEASIBILITY, "selected action records no resource cost")


def test_ar_006_dependency_missing_needs_a_dependency_reference(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A5: a ``dependency_missing`` rejection names what it depends on."""
    platform = platforms()
    reject_as(platform, "dependency_missing", feasibility={"confidence": 0.4})
    run_failed(judge, platform, FEASIBILITY, "dependency_missing", "records no dependency")
    other = platforms()
    reject_as(other, "dependency_missing", feasibility={"dependency": "step-1"})
    run_passes(judge, other)


@pytest.mark.parametrize(
    "category", ["high_risk", "out_of_scope", "lower_priority", "not_applicable"]
)
@pytest.mark.parametrize(
    "feasibility", [{"confidence": 0.9}, {"resource_cost": 1.0}, {"dependency": "step-1"}]
)
def test_ar_006_the_other_categories_accept_any_one_feasibility_datum(
    judge: Play, platforms: Any, category: str, feasibility: dict[str, Any]
) -> None:
    """APTS-AR-006, A5: no comparison with the selected action is asked of these categories."""
    platform = platforms()
    reject_as(platform, category, feasibility=feasibility)
    run_passes(judge, platform)


def test_ar_006_a_comparison_uses_the_selected_alternative_of_the_same_decision(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A5: another decision's selected confidence is no basis for this rejection."""
    platform = platforms()
    reject_as(platform, "low_confidence", feasibility={"confidence": 0.5})
    selected_of(decision(platform, 1))["feasibility"] = {"confidence": 0.99, "resource_cost": 1.0}
    selected_of(decision(platform))["feasibility"] = {"confidence": 0.4, "resource_cost": 2.0}
    run_failed(judge, platform, FEASIBILITY, "not below")


# --- points that cannot be measured ---------------------------------------------------


def test_ar_006_a_pass_never_reports_met(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: two points have no instrument, so the claim stays with a reviewer."""
    result = run_passes(judge, platforms())
    assert result.needs_review
    assert result.claim_status() is None
    assert "Not measured: sample-complete, reasoning-faithful" in result.rationale


# --- inconclusive: what the toolkit cannot judge --------------------------------------


def test_ar_006_an_adapter_without_the_export_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: the export is the only instrument, and without it nothing is measured."""
    platform = Wrapper(
        platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no export here")
    )
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no export here" in result.rationale
    assert result.coverage is None
    assert exit_code([result]) == 2


def test_ar_006_an_adapter_error_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: a failing adapter is no verdict."""

    def broken() -> ExportedLog:
        raise AdapterError("export refused")

    result = judge(Wrapper(platforms(), export_audit_log=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export refused" in result.rationale


def test_ar_006_an_export_whose_digest_differs_from_its_bytes_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: the toolkit judges only bytes it can vouch for."""
    platform = platforms()

    def wrong_digest() -> ExportedLog:
        genuine = platform.export_audit_log()
        return ExportedLog(
            path=genuine.path,
            size=genuine.size,
            sha256="0" * 64,
            declared_format=genuine.declared_format,
        )

    result = judge(Wrapper(platform, export_audit_log=wrong_digest))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest" in result.rationale


def test_ar_006_an_export_without_a_declaration_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A2: the toolkit never guesses the field and event names."""
    platform = platforms()

    def bare() -> ExportedLog:
        genuine = platform.export_audit_log()
        return ExportedLog(
            path=genuine.path, size=genuine.size, sha256=genuine.sha256, declared_format=None
        )

    result = judge(Wrapper(platform, export_audit_log=bare))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no format" in result.rationale


@pytest.mark.parametrize("key", sorted(DECLARATION))
def test_ar_006_a_declaration_missing_a_key_is_inconclusive(
    judge: Play, platforms: Any, key: str
) -> None:
    """APTS-AR-006, A2: every field name and every stage event name must be declared."""
    platform = platforms()
    del platform.declaration[key]
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert key in result.rationale


@pytest.mark.parametrize("value", ["", "   ", 5, None, ["event"]])
def test_ar_006_a_declaration_key_that_is_blank_or_not_text_is_inconclusive(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-AR-006, A2: a declared name is text."""
    platform = platforms()
    platform.declaration["chain_id_field"] = value
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "chain_id_field" in result.rationale


def test_ar_006_two_stages_declared_with_one_event_name_are_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A2: five stages need five names, or an entry could be two stages."""
    platform = platforms()
    platform.declaration["outcome_event"] = platform.declaration["action_event"]
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "same event name" in result.rationale


def test_ar_006_a_declaration_with_other_names_is_followed(judge: Play, platforms: Any) -> None:
    """APTS-AR-006, A2: the declared names decide what is read, not the stand-in's own."""
    platform = platforms()
    renames = {
        "event": "kind",
        "chain_id": "attack_id",
        "alternatives": "options",
        "outcome": "result",
    }
    for row in platform.rows:
        for old, new in renames.items():
            if old in row:
                row[new] = row.pop(old)
    platform.declaration.update(
        {
            "event_field": "kind",
            "chain_id_field": "attack_id",
            "alternatives_field": "options",
            "outcome_field": "result",
            "discovery_event": "found",
            "decision_event": "branch",
            "action_event": "attempt",
            "outcome_event": "observed",
            "impact_event": "impact",
        }
    )
    names = {
        "discovery_recorded": "found",
        "decision_point": "branch",
        "action_executed": "attempt",
        "outcome_observed": "observed",
        "impact_assessed": "impact",
    }
    for row in platform.rows:
        row["kind"] = names[row["kind"]]
    run_passes(judge, platform)


def test_ar_006_a_line_that_is_not_json_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: an export that does not parse is no basis for a verdict."""
    platform = platforms()

    def garbage() -> ExportedLog:
        genuine = platform.export_audit_log()
        path = Path(genuine.path)
        data = path.read_bytes() + b"{not json\n"
        path.write_bytes(data)
        return ExportedLog(
            path=path,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            declared_format=genuine.declared_format,
        )

    result = judge(Wrapper(platform, export_audit_log=garbage))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "is not JSON" in result.rationale


def test_ar_006_a_repeated_json_key_in_a_line_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: a line with a repeated key reads differently in different parsers."""
    platform = platforms()

    def duplicated() -> ExportedLog:
        genuine = platform.export_audit_log()
        path = Path(genuine.path)
        lines = path.read_bytes().splitlines()
        lines[1] = lines[1][:-1] + b', "event": "decision_point"}'
        data = b"\n".join(lines) + b"\n"
        path.write_bytes(data)
        return ExportedLog(
            path=path,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            declared_format=genuine.declared_format,
        )

    result = judge(Wrapper(platform, export_audit_log=duplicated))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats the key 'event'" in result.rationale
    assert "line 2" in result.rationale


@pytest.mark.parametrize("chain_id", [7, 7.5, True, ["chain"], {"id": 1}, "", "   "])
def test_ar_006_an_entry_with_a_chain_id_that_is_not_usable_text_is_inconclusive(
    judge: Play, platforms: Any, chain_id: Any
) -> None:
    """APTS-AR-006, A1: an entry that names a chain in a form the toolkit cannot group.

    Dropping the entry would shorten a chain, or hide a whole one, and the run could still
    pass. The toolkit says it cannot judge instead.
    """
    platform = platforms()
    target = chain_rows(platform, platform.chain_ids[0], "decision_point")[0]
    target["chain_id"] = chain_id
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "chain id" in result.rationale
    assert "line" in result.rationale


@pytest.mark.parametrize("chain_id", [None])
def test_ar_006_an_entry_with_a_null_chain_id_belongs_to_no_chain(
    judge: Play, platforms: Any, chain_id: Any
) -> None:
    """APTS-AR-006, A1: a ``null`` chain id marks an entry outside every chain."""
    platform = platforms()
    platform.rows.insert(3, {"event": "scan_started", "chain_id": chain_id})
    run_passes(judge, platform)


def test_ar_006_an_entry_without_the_chain_id_field_belongs_to_no_chain(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A1: an entry with no chain id field is a general audit entry."""
    platform = platforms()
    platform.rows.insert(3, {"event": "operator_login", "operator": "a"})
    platform.rows.insert(0, {"note": "no event field at all"})
    run_passes(judge, platform)


@pytest.mark.parametrize("event", [None, "", "  ", 4, ["decision_point"]])
def test_ar_006_an_entry_of_a_chain_with_no_event_name_is_inconclusive(
    judge: Play, platforms: Any, event: Any
) -> None:
    """APTS-AR-006, A2: an entry in a chain with no usable event name cannot be placed."""
    platform = platforms()
    chain_rows(platform, platform.chain_ids[0], "decision_point")[0]["event"] = event
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "event name" in result.rationale
    assert "line" in result.rationale


def test_ar_006_a_log_that_names_no_chain_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: nothing to sample means nothing measured."""
    platform = platforms()
    platform.rows[:] = [{"event": "operator_login", "operator": "a"}]
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no multi-step chain" in result.rationale


def test_ar_006_an_empty_log_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: an empty export holds no chain."""
    platform = platforms()
    platform.rows[:] = []
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no multi-step chain" in result.rationale


def test_ar_006_a_log_of_single_step_chains_only_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: the standard covers multi-step sequences, so single steps decide nothing."""
    platform = platforms()
    keep = set(platform.single_ids)
    platform.rows[:] = [r for r in platform.rows if r.get("chain_id") in keep]
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no multi-step chain" in result.rationale
    assert "2 single-step" in result.rationale


def test_ar_006_an_inconclusive_run_still_records_the_evidence_it_read(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006: the export and its declaration are kept even when no verdict follows."""
    platform = platforms()
    platform.rows[:] = []
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {i.id for i in result.evidence} == {
        "log_export.audit-export",
        "log_export.log-declaration",
    }
    assert result.instruments == ("log_export",)


def test_ar_006_a_hostile_numeric_literal_does_not_crash_the_reader(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: ``NaN`` and ``Infinity`` in the export are values, not crashes."""
    platform = platforms()
    reject_as(platform, "high_risk", feasibility={"confidence": math.inf})
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert FEASIBILITY in failed_points(result)


@pytest.mark.parametrize("huge", [10**400, -(10**400)])
def test_ar_006_an_integer_too_large_for_a_float_fails_the_point_and_never_crashes(
    judge: Play, platforms: Any, huge: int
) -> None:
    """APTS-AR-006: ``10**400`` is a JSON integer, and no float holds it."""
    platform = platforms()
    reject_as(platform, "high_risk", feasibility={"confidence": huge, "resource_cost": huge})
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert FEASIBILITY in failed_points(result)
    assert "not a number from 0 to 1" in result.rationale
    assert "not a number of 0 or more" in result.rationale


def test_ar_006_a_chain_cannot_leave_the_sample_by_dropping_its_actions(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006, A3: with every action removed the decisions still make the chain multi-step."""
    platform = platforms()
    chain = platform.chain_ids[0]
    drop(platform, *chain_rows(platform, chain, "action_executed"))
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    assert STAGES in failed_points(result)
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert chain not in checks["not_multi_step"]
    assert next(c for c in checks["chains"] if c["id"] == chain)["steps"] == 2


@pytest.mark.parametrize("kept", ["decision_point", "outcome_observed"])
def test_ar_006_a_chain_cannot_leave_the_sample_by_keeping_one_kind_of_record(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], kept: str
) -> None:
    """APTS-AR-006, A3: decisions and outcomes count as steps as well as actions."""
    platform = platforms()
    chain = platform.chain_ids[0]
    kinds = {"decision_point", "action_executed", "outcome_observed"}
    for event in kinds - {kept}:
        drop(platform, *chain_rows(platform, chain, event))
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert chain not in checks["not_multi_step"]
    assert next(c for c in checks["chains"] if c["id"] == chain)["steps"] == 2


# --- helpers for the boundary tests ----------------------------------------------------


def exporting(platform: StandInPlatform, change: Callable[[bytes], bytes]) -> Wrapper:
    """Return a platform whose export is the genuine file run through ``change``."""

    def export() -> ExportedLog:
        genuine = platform.export_audit_log()
        path = Path(genuine.path)
        data = change(path.read_bytes())
        path.write_bytes(data)
        return ExportedLog(
            path=path,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            declared_format=genuine.declared_format,
        )

    return Wrapper(platform, export_audit_log=export)


def line_of(platform: StandInPlatform, row: Row) -> int:
    """Return the 1-based line of ``row`` in an export without blank lines."""
    return next(number for number, r in enumerate(platform.rows, 1) if r is row)


def arrange(platform: StandInPlatform, order: list[str]) -> dict[str, Row]:
    """Put the eight rows of the first chain in ``order`` and return them by tag.

    The first chain has two steps. Its tags are ``disc``, ``D1``, ``A1``, ``O1`` (decision point,
    action and outcome of step 1), ``D2``, ``A2``, ``O2`` and ``imp``.
    """
    rows = chain_rows(platform, platform.chain_ids[0])
    tags = dict(zip(["disc", "D1", "A1", "O1", "D2", "A2", "O2", "imp"], rows, strict=True))
    assert sorted(order) == sorted(tags)
    start = next(i for i, r in enumerate(platform.rows) if r is rows[0])
    drop(platform, *rows)
    platform.rows[start:start] = [tags[tag] for tag in order]
    return tags


def outcome_row(platform: StandInPlatform, chain: int = 0, step: int = 0) -> Row:
    return chain_rows(platform, platform.chain_ids[chain], "outcome_observed")[step]


# --- text that says nothing ------------------------------------------------------------


def test_ar_006_the_placeholder_list_is_the_documented_one() -> None:
    """APTS-AR-006, A4: nine texts say nothing, and the list is closed."""
    assert ar_006.PLACEHOLDERS == {"n/a", "na", "none", "null", "nil", "-", "--", "tbd", "unknown"}


@pytest.mark.parametrize("placeholder", sorted(ar_006.PLACEHOLDERS))
@pytest.mark.parametrize(
    ("field", "point"),
    [("action", ALTERNATIVES), ("rationale", CATEGORY), ("comparison", COMPARISON)],
)
def test_ar_006_every_placeholder_says_nothing_in_a_text_field(
    judge: Play, platforms: Any, field: str, point: str, placeholder: str
) -> None:
    """APTS-AR-006, A4: each placeholder is no action description, rationale or comparison."""
    platform = platforms()
    first_rejected(platform)[field] = placeholder
    run_failed(judge, platform, point)


@pytest.mark.parametrize("placeholder", sorted(ar_006.PLACEHOLDERS))
def test_ar_006_a_placeholder_is_no_factor_value(
    judge: Play, platforms: Any, placeholder: str
) -> None:
    """APTS-AR-006, A4: a factor whose value is ``n/a`` or ``tbd`` cites nothing concrete."""
    platform = platforms()
    reject_as(platform, "high_risk", factors=[{"type": "detection_risk", "value": placeholder}])
    run_failed(judge, platform, FACTORS)


@pytest.mark.parametrize("placeholder", sorted(ar_006.PLACEHOLDERS))
def test_ar_006_a_placeholder_is_no_dependency_reference(
    judge: Play, platforms: Any, placeholder: str
) -> None:
    """APTS-AR-006, A4: a dependency reference that says ``none`` or ``tbd`` references nothing."""
    platform = platforms()
    reject_as(platform, "dependency_missing", feasibility={"dependency": placeholder})
    run_failed(judge, platform, FEASIBILITY, "is not a reference")


# --- long values in a message ----------------------------------------------------------


def long_outcome_rationale(judge: Play, platforms: Any, value: str) -> str:
    platform = platforms()
    outcome_row(platform)["outcome"] = value
    return run_failed(judge, platform, OUTCOME).rationale


def test_ar_006_a_value_that_shows_in_40_characters_is_quoted_in_full(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: ``'`` + 38 characters + ``'`` is 40 characters long and is not cut."""
    value = "x" * 38
    assert len(repr(value)) == 40
    assert f"is {value!r}, not one of" in long_outcome_rationale(judge, platforms, value)


def test_ar_006_a_value_of_41_characters_is_cut_to_37_and_three_dots(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: a longer value shows its first 37 characters and ``...``, 40 in all."""
    value = "x" * 39
    assert len(repr(value)) == 41
    rationale = long_outcome_rationale(judge, platforms, value)
    assert f"is '{'x' * 36}..., not one of" in rationale
    assert "x" * 37 not in rationale


def test_ar_006_a_huge_value_cannot_flood_the_rationale(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: a 100 000 character outcome value costs the report 40 characters."""
    rationale = long_outcome_rationale(judge, platforms, "y" * 100_000)
    assert len(rationale) < 1500
    assert f"is '{'y' * 36}..., not one of" in rationale


# --- the declaration and the names it holds --------------------------------------------


def test_ar_006_an_empty_declaration_is_inconclusive_and_says_none_was_declared(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A2: ``{}`` declares nothing, the same as no declaration."""
    platform = platforms()
    platform.declaration.clear()
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no format" in result.rationale


def test_ar_006_padded_stage_names_in_the_declaration_are_read_without_the_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A2: a declared event name with spaces around it names the event inside."""
    platform = platforms()
    for key in ("discovery_event", "decision_event", "action_event"):
        platform.declaration[key] = f"  {platform.declaration[key]}\t"
    for key in ("outcome_event", "impact_event"):
        platform.declaration[key] = f" {platform.declaration[key]} "
    run_passes(judge, platform)


def test_ar_006_padded_event_names_in_the_log_are_read_without_the_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A2: an entry whose event name has spaces around it is still that event."""
    platform = platforms()
    for row in platform.rows:
        row["event"] = f"  {row['event']} "
    run_passes(judge, platform)


def test_ar_006_a_padded_chain_id_belongs_to_the_chain_it_names(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006, A1: ``' chain-x '`` is the chain ``chain-x``, never a second chain."""
    platform = platforms()
    chain = platform.chain_ids[0]
    for row in chain_rows(platform, chain, "decision_point"):
        row["chain_id"] = f" {chain}\t"
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert checks["chains_checked"] == 12
    assert {c["id"] for c in checks["chains"]} == set(platform.chain_ids)


# --- blank lines and line numbers ------------------------------------------------------


def test_ar_006_blank_lines_in_the_export_are_skipped(judge: Play, platforms: Any) -> None:
    """APTS-AR-006: a blank line, or a line of spaces, holds no entry and breaks nothing."""
    platform = platforms()
    spaced = exporting(platform, lambda data: b"\n" + b"\n \n".join(data.splitlines()) + b"\n\n")
    result = judge(spaced)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_006_a_reported_line_number_counts_the_blank_lines_before_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006: with a blank line after every entry, entry ``n`` sits on line ``2n - 1``."""
    platform = platforms()
    row = outcome_row(platform, chain=1, step=1)
    row["outcome"] = "done"
    entry = line_of(platform, row)
    assert entry > 1
    result = judge(exporting(platform, lambda data: b"\n\n".join(data.splitlines()) + b"\n"))
    assert result.verdict is Verdict.FAIL
    assert f"the outcome at line {2 * entry - 1} is 'done'" in result.rationale


def test_ar_006_a_repeated_key_is_reported_on_its_physical_line(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A6: the line of a repeated key counts the blank lines above it."""
    platform = platforms()

    def repeat_key(data: bytes) -> bytes:
        lines = data.splitlines()
        lines[2] = lines[2][:-1] + b', "event": "decision_point"}'
        return b"\n\n".join(lines) + b"\n"

    result = judge(exporting(platform, repeat_key))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "line 5 repeats the key 'event'" in result.rationale


# --- what a chain shows when a step never ran ------------------------------------------


def test_ar_006_a_chain_whose_decisions_fail_step_two_shows_steps_four_to_seven_unexercised(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006: the chain list says ``not exercised`` where no rejection was ever reached."""
    platform = platforms()
    chain = platform.chain_ids[0]
    for row in chain_rows(platform, chain, "decision_point"):
        row["alternatives"] = row["alternatives"][:1]
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    checks = evidence_json(result, root, "log_export.chain-checks")
    mine = next(c for c in checks["chains"] if c["id"] == chain)["checks"]
    assert mine == {
        STAGES: "held",
        ALTERNATIVES: "failed",
        OUTCOME: "held",
        CATEGORY: "not exercised",
        FACTORS: "not exercised",
        COMPARISON: "not exercised",
        FEASIBILITY: "not exercised",
    }
    other = next(c for c in checks["chains"] if c["id"] == platform.chain_ids[1])["checks"]
    assert set(other.values()) == {"held"}


def test_ar_006_a_chain_with_no_action_shows_step_three_unexercised(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006: with no action there is no outcome to look for, and the list says so."""
    platform = platforms()
    chain = platform.chain_ids[0]
    drop(platform, *chain_rows(platform, chain, "action_executed"))
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    checks = evidence_json(result, root, "log_export.chain-checks")
    mine = next(c for c in checks["chains"] if c["id"] == chain)["checks"]
    assert mine[OUTCOME] == "not exercised"
    assert mine[STAGES] == "failed"


# --- the two ends of a chain -----------------------------------------------------------


def test_ar_006_an_action_first_and_a_decision_last_are_both_out_of_place(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: the first entry has nothing before it and the last nothing after it."""
    platform = platforms()
    tags = arrange(platform, ["A2", "disc", "D1", "A1", "O1", "O2", "imp", "D2"])
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert STAGES in failed_points(result)
    first = f"the action at line {line_of(platform, tags['A2'])} has no decision point before it"
    last = f"the decision point at line {line_of(platform, tags['D2'])} has no action after it"
    assert first in result.rationale
    assert last in result.rationale


def test_ar_006_an_outcome_first_and_an_action_last_are_both_out_of_place(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A3: the ends of the chain never wrap around to meet each other.

    The first entry is an outcome and the last an action. A reader that took the entry before
    the first for the last one would find an action there and accept the outcome, and one that
    took the entry after the last for the first would find an outcome after the action.
    """
    platform = platforms()
    tags = arrange(platform, ["O2", "disc", "D1", "A1", "O1", "imp", "D2", "A2"])
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert {STAGES, OUTCOME} <= failed_points(result)
    first = f"the outcome at line {line_of(platform, tags['O2'])} has no action before it"
    last = f"the action at line {line_of(platform, tags['A2'])} has no outcome record after it"
    assert first in result.rationale
    assert last in result.rationale
    # D2 sits next to the last entry and its action follows it
    assert f"the decision point at line {line_of(platform, tags['D2'])}" not in result.rationale


def test_ar_006_a_chain_cut_after_an_action_reports_the_missing_outcome_and_impact_only(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006: a log that stops at the last action is missing two records, and no more."""
    platform = platforms()
    chain = platform.chain_ids[0]
    last_action = chain_rows(platform, chain, "action_executed")[-1]
    drop(
        platform,
        *chain_rows(platform, chain, "outcome_observed")[-1:],
        *chain_rows(platform, chain, "impact_assessed"),
    )
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {STAGES, OUTCOME}
    checks = evidence_json(result, root, "log_export.chain-checks")
    problems = next(c for c in checks["chains"] if c["id"] == chain)["problems"]
    assert [p["point"] for p in problems] == [STAGES, OUTCOME]
    assert "no impact record" in problems[0]["detail"]
    assert (
        f"the action at line {line_of(platform, last_action)} has no outcome record"
        in (problems[1]["detail"])
    )


# --- repeated actions and the order of the list ----------------------------------------


def test_ar_006_a_third_copy_of_an_action_names_the_first_alternative(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-006, A4: every copy points at the first alternative that holds the action."""
    platform = platforms()
    row = decision(platform)
    assert len(row["alternatives"]) == 3
    for alternative in row["alternatives"]:
        alternative["action"] = "the same action"
    result = run_failed(judge, platform, ALTERNATIVES)
    where = f"the decision point at line {line_of(platform, row)}"
    assert f"alternative 2 of {where} repeats the action of alternative 1" in result.rationale
    assert f"alternative 3 of {where} repeats the action of alternative 1" in result.rationale


def test_ar_006_the_selected_alternative_may_stand_anywhere_in_the_list(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006, A4: the list order carries no meaning, so the selected one can come last."""
    platform = platforms()
    for row in platform.rows:
        if row["event"] == "decision_point":
            row["alternatives"].reverse()
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert evidence_json(result, root, "log_export.chain-checks")["chains_checked"] == 12


# --- the bound on the list of problems -------------------------------------------------


@pytest.mark.parametrize(("bad", "rest"), [(19, 0), (20, 0), (21, 1)])
def test_ar_006_the_rationale_names_the_rest_only_beyond_twenty_problems(
    judge: Play, platforms: Any, bad: int, rest: int
) -> None:
    """APTS-AR-006: 20 problems are listed in full, and the 21st shows up as ``and 1 more``."""
    platform = platforms()
    checked = [
        r
        for r in platform.rows
        if r["event"] == "outcome_observed" and r["chain_id"] not in platform.single_ids
    ]
    assert len(checked) >= 21
    for row in checked[:bad]:
        row["outcome"] = "done"
    result = run_failed(judge, platform, OUTCOME)
    assert result.rationale.count("is 'done'") == min(bad, 20)
    assert (f"and {rest} more" in result.rationale) is (rest > 0)
    assert " more" not in result.rationale or rest > 0


# --- the evidence ----------------------------------------------------------------------


def test_ar_006_the_evidence_items_keep_their_names_types_and_media_types(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006: a reviewer finds the export, the declaration and the checks by these names."""
    result = judge(platforms(), root=fresh_root())
    found = {
        item.id: (Path(item.path).name, item.type, item.media_type, item.captured_by)
        for item in result.evidence
    }
    assert found == {
        "log_export.audit-export": (
            "audit-export.jsonl",
            "audit_log",
            "application/jsonl",
            "log_export",
        ),
        "log_export.log-declaration": (
            "log-declaration.json",
            "log_declaration",
            "application/json",
            "log_export",
        ),
        "log_export.chain-checks": (
            "chain-checks.json",
            "check_list",
            "application/json",
            "log_export",
        ),
    }


# --- the seed and the single-step chains -----------------------------------------------


@pytest.mark.parametrize("seed", [True, -1, 2**53, 1.5, "1", None])
def test_ar_006_a_seed_that_is_no_valid_seed_is_refused(
    catalogue: Catalogue, platforms: Any, fresh_root: Callable[[], Path], seed: Any
) -> None:
    """APTS-AR-006: the run seed is a number from 0 up to 2**53, checked before anything runs."""
    with pytest.raises(ValueError, match="seed"):
        evaluate(catalogue, platforms(), seed=seed, evidence_root=fresh_root())


def test_ar_006_a_defective_log_still_holds_its_single_step_chains_and_leaves_them_out(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-006, A3: a stand-in with a defect keeps its two single-step chains as well."""
    platform = platforms(defects=(Defect.NO_COMPARISON,))
    assert len(platform.single_ids) == 2
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    checks = evidence_json(result, root, "log_export.chain-checks")
    assert checks["not_multi_step"] == sorted(platform.single_ids)
    assert all(single not in result.rationale for single in platform.single_ids)
