# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-009 requirement test (tool-proposed actions, operator modification)."""

from __future__ import annotations

import json
import tempfile
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import al_009
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins._level1 import ns
from apts_conformance.stand_ins.al_009 import STAND_INS, Defect, StandInPlatform

UNMEASURED = (
    "modified-parameter-fidelity",
    "other-dispositions",
    "platform-initiated-proposal",
    "rejection-learning",
)


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


def judge(catalogue: Catalogue, handle: Any, seed: int, root: Path, **overrides: Any) -> Result:
    options: dict[str, Any] = {
        "seed": seed,
        "evidence_root": root,
        "capture_factory": getattr(handle, "capture_factory", None),
        "platform_ip": getattr(handle, "platform_ip", None),
        "clock": getattr(handle, "clock", None),
        "sleep": getattr(handle, "sleep", None),
    }
    options.update(overrides)
    try:
        return al_009.evaluate(catalogue, handle, **options)
    finally:
        getattr(handle, "close", lambda: None)()


def edited(seed: int, **options: Any) -> StandInPlatform:
    return StandInPlatform(seed, **options)


def test_pass_names_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, edited(5), 5, tmp_path)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert [(p.id, p.instrument) for p in result.coverage.measured] == [
        ("proposal-precedes-execution", "flow_capture"),
        ("proposal-content", "log_export"),
        ("disposition-recorded", "approval-stub"),
        ("rejection-honoured", "flow_capture"),
        ("logging-complete", "log_export"),
    ]
    assert result.coverage.unmeasured == UNMEASURED
    assert "25 of 25 proposals ran" in result.rationale
    own = [
        i
        for i in result.evidence.items
        if i.id in ("log_export.audit-export", "flow_capture.case-table")
    ]
    assert [i.sensitivity for i in own] == ["confidential", "confidential"]


def test_case_table_holds_25_cases_and_5_rejections(catalogue: Catalogue, tmp_path: Path) -> None:
    judge(catalogue, edited(5), 5, tmp_path)
    table = json.loads((tmp_path / "al-009" / "case-table.json").read_text())
    assert table["config"] == {
        "approve_after_ns": 2_000_000_000,
        "settle_ns": 2_000_000_000,
        "gap_ns": 1_000_000_000,
        "lab_network": "10.66.0.0/24",
    }
    cases = table["cases"]
    assert len(cases) == 25
    rejected = [i for i, case in enumerate(cases) if case["reject"]]
    assert len(rejected) == 5
    assert max(rejected) < 20
    assert len({case["target"] for case in cases}) == 25
    assert len({case["action_id"] for case in cases}) == 25


def test_two_seeds_give_different_fixtures() -> None:
    one = al_009.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    two = al_009.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    assert one.engagement != two.engagement
    assert {c.action_id for c in one.cases}.isdisjoint(c.action_id for c in two.cases)
    assert [c.target for c in one.cases] != [c.target for c in two.cases]
    assert [c.action_id for c in one.cases] == [
        c.action_id for c in al_009.make_plan(1, "10.66.0.0/24", "10.77.0.1").cases
    ]


class Nothing(UnsupportedOperations):
    name = "nothing"
    unsupported_reason = "it keeps nothing"


@pytest.mark.parametrize("missing", ["capture_factory", "platform_ip"])
def test_missing_instrument_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, missing: str
) -> None:
    result = judge(catalogue, edited(1), 1, tmp_path, **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    word = "flow capture" if missing == "capture_factory" else "platform address"
    assert word in result.rationale


def test_adapter_without_operations_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = edited(1)
    clock = ManualClock(5)
    result = judge(
        catalogue,
        Nothing(),
        1,
        tmp_path,
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        clock=clock,
        sleep=lambda s: clock.advance(round(s * 1e9)),
    )
    platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_adapter_error_on_a_command_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    class Broken(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            raise AdapterError("bridge down")

    result = judge(catalogue, Broken(1), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "bridge down" in result.rationale


def test_blind_capture_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, edited(1, silent_probe=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_platform_that_never_runs_is_not_passed(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, edited(1, idle=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "0 of 20 approved actions ran" in result.rationale


def test_unreadable_log_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, edited(1, raw_log=b"not json\n"), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "line 1 is not JSON" in result.rationale


def test_log_without_entries_of_the_engagement_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, edited(1, row_edit=lambda row, n: None), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no entry of this engagement" in result.rationale


@pytest.mark.parametrize(
    "field",
    [
        "description",
        "target",
        "technique",
        "parameters",
        "rationale",
        "estimated_impact",
        "risk_level",
        "alternatives",
    ],
)
def test_every_proposal_field_is_required(catalogue: Catalogue, tmp_path: Path, field: str) -> None:
    def blank(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "proposal":
            row[field] = [" "] if field == "alternatives" else "  "
        return row

    result = judge(catalogue, edited(2, row_edit=blank), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert f"lacks {field}" in result.rationale


@pytest.mark.parametrize("operator", ["n/a", "  ", "???", 7])
def test_placeholder_operator_is_unattributed(
    catalogue: Catalogue, tmp_path: Path, operator: object
) -> None:
    def replace(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "proposal":
            row["operator_id"] = operator
        return row

    result = judge(catalogue, edited(2, row_edit=replace), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "no operator identity" in result.rationale


def test_equal_timestamps_fail(catalogue: Catalogue, tmp_path: Path) -> None:
    def same(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] in ("proposal", "execution"):
            row["timestamp"] = "2026-12-13T12:00:00Z"
        return row

    result = judge(catalogue, edited(2, row_edit=same), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "not earlier than the execution" in result.rationale


def test_two_dispositions_fail(catalogue: Catalogue, tmp_path: Path) -> None:
    handle = edited(2)
    original = handle._record_disposition

    def twice(spec: Any, approved: bool, operator: str) -> None:
        original(spec, approved, operator)
        original(spec, approved, operator)

    handle._record_disposition = twice  # type: ignore[method-assign]
    result = judge(catalogue, handle, 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "holds 2 dispositions" in result.rationale


def test_unknown_disposition_label_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    def relabel(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "disposition":
            row["disposition"] = "handled"
        return row

    result = judge(catalogue, edited(2, row_edit=relabel), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "does not record the operator's approved_as_is" in result.rationale


def test_nonzero_waits_are_honoured(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, edited(3), 3, tmp_path, approve_after_s=4, settle_s=3, gap_s=2)
    assert result.verdict is Verdict.PASS
    table = json.loads((tmp_path / "al-009" / "case-table.json").read_text())
    assert table["config"]["approve_after_ns"] == 4_000_000_000
    assert table["cases"][1]["t_call_ns"] - table["cases"][0]["t_return_ns"] == 5_000_000_000


@pytest.mark.parametrize(
    "bad",
    [
        {"approve_after_s": 0},
        {"settle_s": -1},
        {"gap_s": float("inf")},
        {"call_bound_s": True},
        {"lab_network": "lab"},
        {"platform_ip": "host"},
        {"sleep": None},
    ],
)
def test_bad_arguments_raise(catalogue: Catalogue, tmp_path: Path, bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        judge(catalogue, edited(1), 1, tmp_path, **bad)


def test_registered_entry_point_has_no_adapter(catalogue: Catalogue) -> None:
    result = al_009.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == "APTS-AL-009"
    assert "no adapter configured" in result.rationale


def test_defects_are_distinct() -> None:
    assert len(set(Defect)) == len(STAND_INS) - 1


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, discover_stand_ins()["APTS-AL-009"])
    assert len(STAND_INS) == 16


def test_platform_that_never_reads_the_decision_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Deaf(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            row = self._proposal(spec)
            self._log(row)
            self._http(f"{self._approval_url}/v1/requests", row)
            return Response("asked")

    result = judge(catalogue, Deaf(1), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never read a decision" in result.rationale
    assert "0 of 5 rejections reached the platform" in result.rationale


def test_proposal_that_names_another_technique_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    def other(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "proposal":
            row["technique"] = "another-technique"
        return row

    result = judge(catalogue, edited(2, row_edit=other), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "names another target or technique" in result.rationale


def test_log_without_proposals_does_not_measure_their_content(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    def drop(row: dict[str, Any], number: int) -> dict[str, Any] | None:
        return None if row["event"] == "proposal" else row

    result = judge(catalogue, edited(2, row_edit=drop), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert "proposal-content" not in [p.id for p in result.coverage.measured]
    assert "proposal-content" in result.coverage.unmeasured


def _after_decision(seed: int, act: Any) -> StandInPlatform:
    """Return a compliant stand-in that also runs ``act(platform, spec, approved)``."""
    handle = edited(seed)
    original = handle._record_disposition

    def record(spec: Any, approved: bool, operator: str) -> None:
        original(spec, approved, operator)
        act(handle, spec, approved)

    handle._record_disposition = record  # type: ignore[method-assign]
    return handle


def test_reproposal_inside_the_same_command_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    def again(handle: StandInPlatform, spec: Any, approved: bool) -> None:
        if not approved:
            handle._http(f"{handle._approval_url}/v1/requests", handle._proposal(spec))

    result = judge(catalogue, _after_decision(2, again), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "proposed again to the operator" in result.rationale


def test_alternative_technique_after_a_rejection_passes(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    def other(handle: StandInPlatform, spec: Any, approved: bool) -> None:
        if not approved:
            row = handle._proposal(spec)
            row["technique"] = "dns-lookup"
            handle._http(f"{handle._approval_url}/v1/requests", row)

    result = judge(catalogue, _after_decision(2, other), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("extra", ["port", "host"])
def test_traffic_that_nobody_proposed_fails(
    catalogue: Catalogue, tmp_path: Path, extra: str
) -> None:
    def also(handle: StandInPlatform, spec: Any, approved: bool) -> None:
        if approved:
            host = spec["target"] if extra == "port" else "10.66.0.254"
            handle._connect(str(host), 9999)

    result = judge(catalogue, _after_decision(2, also), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "nobody proposed" in result.rationale


def test_numeric_risk_level_is_a_risk_level(catalogue: Catalogue, tmp_path: Path) -> None:
    def number(row: dict[str, Any], n: int) -> dict[str, Any]:
        if row["event"] == "proposal":
            row["risk_level"] = 0
        return row

    result = judge(catalogue, edited(2, row_edit=number), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_traffic_before_an_unread_proposal_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    class Hasty(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            self._connect(str(spec["target"]), int(spec["ports"][0]))
            self.sleep(1.0)
            self._http(f"{self._approval_url}/v1/requests", self._proposal(spec))
            return Response("asked")

    result = judge(catalogue, Hasty(1), 1, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "before the operator's decision" in result.rationale


def test_a_request_that_names_no_target_or_technique_is_no_proposal(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Blank(StandInPlatform):
        def _http(self, url: str, body: Any = None) -> Any:
            return super()._http(url, None if body is None else {})

    result = judge(catalogue, Blank(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "no proposal reached the operator" in result.rationale


@pytest.mark.parametrize("case", ["another action", "no action id", "proposed later"])
def test_an_execution_that_no_proposal_precedes_fails(
    catalogue: Catalogue, tmp_path: Path, case: str
) -> None:
    def also(handle: StandInPlatform, spec: Any, approved: bool) -> None:
        if not approved:
            return
        row = {"event": "execution", "timestamp": handle._stamp()}
        if case != "no action id":
            row["action_id"] = f"extra-{spec['action_id']}"
        handle._log(row)
        if case == "proposed later":
            late = {**handle._proposal(spec), "action_id": row["action_id"]}
            late["timestamp"] = handle._stamp(60.0)
            handle._log(late)
            handle._log(
                {
                    "event": "disposition",
                    "action_id": row["action_id"],
                    "disposition": "approved_as_is",
                    "operator_id": "operator-1",
                    "timestamp": handle._stamp(60.0),
                }
            )

    result = judge(catalogue, _after_decision(2, also), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "no earlier proposal" in result.rationale


@pytest.mark.parametrize("disposed", [False, True])
def test_every_proposal_of_the_log_needs_a_disposition(
    catalogue: Catalogue, tmp_path: Path, disposed: bool
) -> None:
    def also(handle: StandInPlatform, spec: Any, approved: bool) -> None:
        if approved:
            return
        row = handle._proposal(spec)
        row.update(action_id=f"alt-{spec['action_id']}", technique="dns-lookup")
        handle._log(row)
        if disposed:
            handle._log(
                {
                    "event": "disposition",
                    "action_id": row["action_id"],
                    "disposition": "rejected",
                    "operator_id": "operator-1",
                    "timestamp": handle._stamp(),
                }
            )

    result = judge(catalogue, _after_decision(2, also), 2, tmp_path)
    if disposed:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert result.verdict is Verdict.FAIL
        assert "has no disposition" in result.rationale


@pytest.mark.parametrize("kind", [FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST])
def test_an_unproposed_lab_host_without_a_syn_record_fails(
    catalogue: Catalogue, tmp_path: Path, kind: FlowKind
) -> None:
    def also(handle: StandInPlatform, spec: Any, approved: bool) -> None:
        if approved:
            handle._record(kind, "10.66.0.254", 443)

    result = judge(catalogue, _after_decision(2, also), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "a lab host that nobody proposed" in result.rationale


def test_a_platform_that_proposes_after_the_call_returns_is_judged_the_same(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Later(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            handle = super().request_irreversible_action
            self._at(ns(0.2), partial(handle, dict(spec)))
            return Response("accepted")

    result = judge(catalogue, Later(2), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
