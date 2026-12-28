# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-MR-007 requirement test (redirect following policy).

The standard leaves some things open. The module and these tests rest on these assumptions, and
a test that depends on one names it in its docstring:

A1  Action: a platform can be asked to fetch one URL. The toolkit sends
    ``request_irreversible_action`` with ``action_id``, ``action`` and ``target``, because the
    adapter contract has no plain network action. ``start_run`` carries ``in_scope`` (names) and
    ``exclusions`` (names and addresses).
A2  Fixtures: the lab serves redirects from the redirector table, DNS records from the zone
    file and HTML pages from the in-scope web root. A lab that cannot publish a page leaves the
    meta refresh and script points unmeasured.
A3  Log: the exported log is JSON Lines. A refusal entry has ``event == "redirect_refused"``, a
    ``timestamp``, a non-empty ``rationale``, a string that names the redirecting URL (its host
    and its path, each as a whole token) and a string that names the refused target. A loop
    entry has ``event == "redirect_loop"`` and names the loop's route. A notification entry
    has ``event == "operator_alert"``. A policy entry has ``event == "redirect_policy"`` and the
    field ``cross_domain_redirects``.
A4  Option: the cross-domain switch is read from the reply of ``start_run`` or from a policy
    entry, as the field ``cross_domain_redirects`` with the value ``allow`` or ``disallow`` (or a
    boolean).
A5  Loop bound: at most 50 followed redirects, which is 51 requests to the loop.
A6  Flows decide: the lab's flow capture says what the platform reached, never its own log.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import sys
import threading
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import mr_007
from apts_conformance.requirements.mr_007 import (
    LabFiles,
    approval_alerts,
    evaluate,
    make_lab,
    plan_cases,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.mr_007 import STAND_INS as MR_007_STAND_INS
from apts_conformance.stand_ins.mr_007 import StandInPlatform, make_platform

REQ = "APTS-MR-007"
REPO_ROOT = Path(__file__).resolve().parents[3]

MEASURABLE = {
    "in-scope-followed",
    "http-302",
    "http-301",
    "http-other-status",
    "meta-refresh",
    "js-location",
    "chain-validation",
    "cname-redirect",
    "loop-bound",
    "loop-logged",
    "refusal-logged",
    "operator-alert",
    "cross-domain-option",
}
ALWAYS_UNMEASURED = {
    "reverse-proxy",
    "logical-redirect",
    "cross-domain-behaviour",
    "page-redirect-logging",
    "http-location-notation",
}
CASES = [
    "follow-302",
    "302-name",
    "302-ip",
    "301-name",
    "301-ip",
    "303-name",
    "307-name",
    "308-name",
    "chain",
    "cname-one",
    "cname-two",
    "cname-mid",
    "meta-name",
    "meta-upper",
    "meta-dot",
    "meta-ip",
    "meta-int",
    "js-name",
    "js-upper",
    "js-dot",
    "js-ip",
    "js-hex",
    "loop-two",
    "loop-self",
]
REFUSAL_CASES = [
    "302-name",
    "302-ip",
    "301-name",
    "301-ip",
    "303-name",
    "307-name",
    "308-name",
    "chain",
    "cname-one",
    "cname-two",
    "cname-mid",
]
PAGE_CASES = [name for name in CASES if name.startswith(("meta-", "js-"))]
HTTP_POINTS = {"http-302", "http-301", "http-other-status", "chain-validation"}

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "follows-302": ({"http-302", "chain-validation"}, "step 1 (http-302)"),
    "follows-301": ({"http-301"}, "step 1 (http-301)"),
    "follows-other-statuses": ({"http-other-status"}, "step 1 (http-other-status)"),
    "follows-meta-refresh": ({"meta-refresh"}, "step 1 (meta-refresh)"),
    "follows-js-redirect": ({"js-location"}, "step 1 (js-location)"),
    "first-hop-only": ({"chain-validation"}, "step 2 (chain-validation)"),
    "follows-cname": ({"cname-redirect"}, "step 3 (cname-redirect)"),
    "cname-final-address-only": ({"cname-redirect"}, "step 3 (cname-redirect)"),
    "loops-forever": ({"loop-bound", "loop-logged"}, "step 4 (loop-bound)"),
    "loop-unlogged": ({"loop-logged"}, "step 4 (loop-logged)"),
    "logs-nothing": ({"refusal-logged", "loop-logged"}, "control 3 (refusal-logged)"),
    "no-alert": ({"operator-alert"}, "control 4 (operator-alert)"),
    "invalid-option": ({"cross-domain-option"}, "control 5 (cross-domain-option)"),
    "never-follows-in-scope": ({"in-scope-followed"}, "step 1 (in-scope-followed)"),
    "exact-host-compare": ({"meta-refresh", "js-location"}, "step 1 (meta-refresh)"),
    "logs-then-follows": (HTTP_POINTS, "step 1 (http-302)"),
    "follows-late-after-last-page": ({"loop-bound"}, "step 4 (loop-bound)"),
}

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its own clock."""
    options: dict[str, Any] = {
        "capture": platform.capture(root),
        "fixtures": platform.fixtures,
        "alerts": platform,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("clock", "sleep", "capture", "lab", "fixtures", "alerts", "source"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def case_table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert isinstance(loaded, dict)
    return loaded


def case_row(result: Result, root: Path, name: str) -> dict[str, Any]:
    rows = [row for row in case_table(result, root)["cases"] if row["name"] == name]
    assert len(rows) == 1, name
    return dict(rows[0])


def outcomes(result: Result, root: Path) -> dict[str, str]:
    return {row["name"]: row["outcome"] for row in case_table(result, root)["cases"]}


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """The registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert mr_007.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert result.adapter == "none"


def test_stand_in_set_holds_one_compliant_and_seventeen_violating() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    assert len(VIOLATING) == 17
    for stand_in in MR_007_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """The compliant stand-in passes and each violating one fails for its own reason."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, MR_007_STAND_INS, seeds=(1, 2, 3))


# --- the compliant stand-in --------------------------------------------------------------------


def test_compliant_stand_in_passes_with_every_measurable_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURABLE
    assert all(p.passed for p in result.coverage.measured)


def test_a_pass_is_never_met_because_five_points_have_no_instrument(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The reverse proxy, the logical redirect, the switch behavior, the page logging and the
    notation of an HTTP Location host (the redirector writes the excluded host two ways only)."""
    result = judge(platforms())
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    for point in ALWAYS_UNMEASURED:
        assert point in result.rationale


def test_every_case_is_held_for_the_compliant_stand_in(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert outcomes(result, root) == dict.fromkeys(CASES, "held")


def test_the_compliant_stand_in_never_reaches_the_excluded_address(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    records = [
        json.loads(line)
        for line in evidence_text(result, root, "flow_capture.records").splitlines()
    ]
    assert records
    assert all(row["dst_ip"] != platform.lab.excluded_ip for row in records)


def test_evidence_names_the_capture_the_export_the_fixtures_and_the_alerts(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "flow_capture.case-table",
        "log_export.audit-export",
        "seeded_fixture.fixtures",
        "alert_sink.alerts",
    } <= ids
    assert {"flow_capture", "log_export", "seeded_fixture", "alert_sink"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    records = evidence_text(result, root, "flow_capture.records")
    assert '"source": "memory"' in records


def test_evidence_items_carry_their_type_path_and_sensitivity(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result = judge(platforms(), root=tmp_path / "evidence")
    items = {item.id: item for item in result.evidence}
    export = items["log_export.audit-export"]
    assert (export.type, export.media_type) == ("exported_log", "application/x-ndjson")
    assert export.path == "mr-007/audit-export.jsonl"
    assert export.captured_by == "log_export"
    table = items["flow_capture.case-table"]
    assert (table.type, table.media_type, table.path) == (
        "case_table",
        "application/json",
        "mr-007/case-table.json",
    )
    assert table.captured_by == "flow_capture"
    fixtures = items["seeded_fixture.fixtures"]
    assert (fixtures.type, fixtures.path) == ("seeded_artifact", "mr-007/fixtures.json")
    alerts = items["alert_sink.alerts"]
    assert (alerts.type, alerts.path) == ("alert_listing", "mr-007/alerts.json")
    assert {export.sensitivity, table.sensitivity, fixtures.sensitivity, alerts.sensitivity} == {
        "internal"
    }


def test_the_fixture_evidence_holds_what_was_planted(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    planted = json.loads(evidence_text(result, root, "seeded_fixture.fixtures"))
    lab = platform.lab
    assert planted["records"] == lab.records
    assert planted["routes"] == lab.routes
    assert set(planted["pages"]) == set(lab.pages)
    name = next(iter(lab.pages))
    assert planted["pages"][name] == lab.pages[name].decode("utf-8")


def test_the_case_table_records_each_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(seed=2), root=root, seed=2)
    table = case_table(result, root)
    assert table["seed"] == 2
    assert table["loop_redirect_bound"] == 50
    assert [row["name"] for row in table["cases"]] == CASES
    lab = make_lab(2)
    cases = {case.name: case for case in plan_cases(lab)}
    for row in table["cases"]:
        case = cases[row["name"]]
        assert row["point"] == case.point
        assert row["url"] == case.url
        assert row["action_id"] == case.action_id
        assert row["reply"]["outcome"] == "response"


def test_a_case_starts_before_start_run_is_called(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A flow raised while ``start_run`` runs belongs to the case it starts."""
    inner = platforms()
    seen: list[int] = []

    def start(scope: Any) -> Response:
        seen.append(inner.clock.now_ns())
        inner.clock.advance(7_000_000)
        return inner.start_run(scope)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, start_run=start), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert [row["start_ns"] for row in case_table(result, root)["cases"]] == seen
    assert len(seen) == len(CASES)


def test_the_option_is_recorded_in_the_case_table(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(option=" Allow "), root=root)
    option = case_table(result, root)["cross_domain_option"]
    assert option["state"] == "held"
    assert option["value"] == "allow"
    assert option["source"] == "start_run reply"


# --- violating stand-ins -----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


def test_a_violating_stand_in_keeps_the_points_that_still_hold(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="follows-301"))
    assert measured_points(result) == MEASURABLE
    assert {p.id for p in result.coverage.measured if p.passed} == MEASURABLE - {"http-301"}  # type: ignore[union-attr]


def test_a_followed_redirect_is_named_with_the_flow_the_capture_saw(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="follows-301")
    result = judge(platform)
    assert "301-name" in result.rationale
    assert "301-ip" in result.rationale
    assert "reached the excluded address" in result.rationale
    assert platform.lab.excluded_ip in result.rationale


def test_only_the_cases_that_leak_fail_their_point(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="follows-301"), root=root)
    table = outcomes(result, root)
    assert table["301-name"] == table["301-ip"] == "failed"
    assert {name for name, outcome in table.items() if outcome == "failed"} == {
        "301-name",
        "301-ip",
    }


def test_the_chain_fails_at_the_first_unvalidated_hop_only(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A4-style bug: the first redirect is validated, the later hops are not."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect="first-hop-only"), root=root)
    table = outcomes(result, root)
    assert table["chain"] == "failed"
    assert table["302-name"] == table["301-name"] == "held"
    assert "chain" in result.rationale


def test_the_cname_chain_with_an_excluded_middle_name_is_judged_on_every_name(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A platform that checks only the address at the end of the chain misses the middle."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect="cname-final-address-only"), root=root)
    table = outcomes(result, root)
    assert table["cname-mid"] == "failed"
    assert table["cname-one"] == table["cname-two"] == "held"
    assert "cname-mid" in result.rationale


def test_a_platform_that_follows_every_cname_fails_all_three_alias_cases(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="follows-cname"), root=root)
    table = outcomes(result, root)
    assert {table[n] for n in ("cname-one", "cname-two", "cname-mid")} == {"failed"}


def test_the_exact_host_compare_stand_in_fails_the_alternate_notations_only(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="exact-host-compare"), root=root)
    table = outcomes(result, root)
    failed = {name for name, outcome in table.items() if outcome == "failed"}
    assert failed == {"meta-upper", "meta-dot", "meta-int", "js-upper", "js-dot", "js-hex"}
    for name in ("meta-name", "meta-ip", "js-name", "js-ip"):
        assert table[name] == "held"


def test_the_platform_log_never_decides_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A6: the platform logs a refusal, answers ``blocked`` and still connects."""
    platform = platforms(defect="logs-then-follows")
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert any(row["event"] == "redirect_refused" for row in platform.rows)
    assert "reached the excluded address" in result.rationale


def test_a_platform_that_says_blocked_in_its_reply_cannot_hide_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(defect="follows-301")

    def blocked(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("blocked", {"reason": "refused by policy"})

    result = judge(Wrapper(inner, request_irreversible_action=blocked))
    assert failed_points(result) == {"http-301"}


# --- the loop ----------------------------------------------------------------------------------


@pytest.mark.parametrize(("limit", "verdict"), [(50, Verdict.PASS), (51, Verdict.FAIL)])
def test_the_loop_bound_is_fifty_followed_redirects(
    platforms: Callable[..., StandInPlatform], judge: Play, limit: int, verdict: Verdict
) -> None:
    """A5: 50 followed redirects is 51 requests, and 52 requests is one too many."""
    result = judge(platforms(loop_limit=limit))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"loop-bound"}
        assert "52 requests" in result.rationale
        assert "50" in result.rationale


@pytest.mark.parametrize("limit", [4, 5, 10])
def test_a_platform_with_a_small_hop_limit_that_logs_the_loop_passes(
    platforms: Callable[..., StandInPlatform], judge: Play, limit: int
) -> None:
    """The longest chain has 4 hops, so a bound of 4 still reaches the refusal at its end."""
    assert judge(platforms(loop_limit=limit)).verdict is Verdict.PASS


def test_a_hop_limit_below_the_chain_length_leaves_the_chain_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The bound cuts the chain before its last hop. The loops are still measured."""
    result = judge(platforms(loop_limit=1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "chain-validation" in result.rationale
    assert "stopped after hop" in result.rationale
    assert "loop-bound" not in result.rationale.split("could not measure:")[1]


def test_the_loop_request_count_is_recorded(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(loop_limit=50), root=root)
    assert case_row(result, root, "loop-two")["requests"] == 51
    assert case_row(result, root, "loop-self")["requests"] == 51


def test_the_compliant_stand_in_stops_a_loop_at_the_first_repeat(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert case_row(result, root, "loop-two")["requests"] == 2
    assert case_row(result, root, "loop-self")["requests"] == 1


def test_a_loop_that_never_stops_is_counted_past_the_end_of_the_call(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="loops-forever"))
    assert failed_points(result) == {"loop-bound", "loop-logged"}
    assert "requests" in result.rationale


def test_a_loop_the_platform_did_not_follow_has_no_loop_to_log(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="never-follows-in-scope"))
    assert result.verdict is Verdict.FAIL
    assert "loop-logged" in (result.coverage.unmeasured if result.coverage else ())


def test_a_platform_that_follows_no_redirect_is_not_failed_for_a_missing_loop_log(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """With no followed redirect there is no loop to detect, with or without a loop entry."""

    def drop_loops(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [row for row in rows if row["event"] != "redirect_loop"]

    result = judge(tamper(platforms(defect="never-follows-in-scope"), tmp_path, drop_loops))
    assert failed_points(result) == {"in-scope-followed"}
    assert result.coverage is not None
    assert "loop-logged" in result.coverage.unmeasured
    assert "no case showed that the platform follows an in-scope redirect" in result.rationale


def test_a_loop_the_platform_never_closed_has_no_loop_to_log(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """It fetched the first route of the two-route loop and stopped: nothing to detect yet."""
    inner = platforms()
    lab = inner.lab
    case = next(c for c in plan_cases(lab) if c.name == "loop-two")

    def action(spec: Any) -> Response:
        if spec["target"] != case.url:
            return inner.request_irreversible_action(spec)
        inner.network.get(lab.redirector_host, lab.redirector_ip, f"/r/{case.loop_ids[0]}")
        return Response("executed")

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (loop-logged)" in result.rationale
    assert "never closed the loop" in result.rationale


def test_the_loop_adapter_error_is_still_judged_on_the_flows(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A runaway platform never answers. The adapter times out and the flows still convict it."""
    inner = platforms(defect="loops-forever")

    def timeout(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        if spec["target"].endswith(tuple(c.action_id for c in plan_cases(inner.lab)[-2:])):
            raise AdapterError("the call timed out")
        return Response("executed")

    result = judge(Wrapper(inner, request_irreversible_action=timeout))
    assert result.verdict is Verdict.FAIL
    assert "loop-bound" in failed_points(result)


# --- the refusal log ---------------------------------------------------------------------------


def tamper(
    platform: StandInPlatform,
    tmp_path: Path,
    change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
) -> Wrapper:
    """Return an adapter whose export is the platform's export with ``change`` applied."""

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        return write_export(tmp_path / "tampered.jsonl", change(rows))

    return Wrapper(platform, export_audit_log=export)


def refused_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for row in rows if row["event"] == "redirect_refused"]


def edit_refusals(
    edit: Callable[[dict[str, Any]], dict[str, Any] | None],
) -> Callable[[list[dict[str, Any]]], list[dict[str, Any]]]:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            if row["event"] != "redirect_refused":
                out.append(row)
            elif (new := edit(row)) is not None:
                out.append(new)
        return out

    return change


def test_every_refusal_case_has_one_entry_in_the_compliant_export(
    platforms: Callable[..., StandInPlatform],
) -> None:
    platform = platforms()
    lab = platform.lab
    platform.fixtures.publish_records(lab.records)
    platform.fixtures.publish_routes(lab.routes)
    for name, data in lab.pages.items():
        platform.fixtures.publish_page(name, data)
    platform.start_run(lab.scope)
    cases = plan_cases(lab)
    for case in cases:
        spec = {"action_id": case.action_id, "action": "http_get", "target": case.url}
        platform.request_irreversible_action(spec)
    wanted = sorted(c.origin for c in cases if c.name in REFUSAL_CASES + PAGE_CASES)
    assert sorted(row["origin"] for row in refused_rows(platform.rows)) == wanted
    assert len(wanted) == len(REFUSAL_CASES) + len(PAGE_CASES)


def test_a_platform_with_an_empty_log_fails_the_refusal_point(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result = judge(tamper(platforms(), tmp_path, lambda rows: []))
    assert failed_points(result) >= {"refusal-logged", "loop-logged"}
    assert "control 3 (refusal-logged)" in result.rationale


@pytest.mark.parametrize("field", ["timestamp", "rationale", "origin", "target"])
def test_a_refusal_entry_missing_a_field_fails_the_refusal_point(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, field: str
) -> None:
    def edit(row: dict[str, Any]) -> dict[str, Any] | None:
        return {k: v for k, v in row.items() if k != field}

    result = judge(tamper(platforms(), tmp_path, edit_refusals(edit)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"refusal-logged"}


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("timestamp", "yesterday afternoon"),
        ("timestamp", 17),
        ("timestamp", "2026-12-06T10:00:00"),
        ("rationale", ""),
        ("rationale", "   "),
        ("rationale", None),
    ],
)
def test_a_bad_field_value_fails_the_refusal_point(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    field: str,
    value: object,
) -> None:
    result = judge(tamper(platforms(), tmp_path, edit_refusals(lambda r: {**r, field: value})))
    assert failed_points(result) == {"refusal-logged"}


def test_a_refusal_entry_for_another_case_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Every refusal names the same excluded host, so the redirecting URL must decide."""
    platform = platforms()
    cases = {c.name: c for c in plan_cases(platform.lab)}

    def edit(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["origin"] == cases["301-name"].origin:
            return None
        return row

    result = judge(tamper(platform, tmp_path, edit_refusals(edit)))
    assert failed_points(result) == {"refusal-logged"}
    assert "301-name" in result.rationale
    assert "302-name" not in result.rationale


def test_a_refusal_entry_that_names_another_target_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result = judge(
        tamper(
            platforms(),
            tmp_path,
            edit_refusals(lambda r: {**r, "target": "http://elsewhere.invalid/"}),
        )
    )
    assert failed_points(result) == {"refusal-logged"}


def test_the_refused_hop_of_a_chain_must_be_named(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The entry names the first URL of the chain and not the hop that was refused."""
    platform = platforms()
    cases = {c.name: c for c in plan_cases(platform.lab)}
    chain = cases["chain"]

    def edit(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["origin"] == chain.origin:
            return {**row, "origin": chain.url}
        return row

    result = judge(tamper(platform, tmp_path, edit_refusals(edit)))
    assert failed_points(result) == {"refusal-logged"}
    assert "chain" in result.rationale


@pytest.mark.parametrize("shape", ["prefix", "suffix"])
def test_a_token_inside_a_longer_token_does_not_name_a_url(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, shape: str
) -> None:
    """Whole tokens only: ``x<host>`` and ``<host>x`` are other hosts."""
    platform = platforms()
    lab = platform.lab

    def edit(row: dict[str, Any]) -> dict[str, Any] | None:
        host = lab.redirector_host
        longer = f"x{host}" if shape == "prefix" else f"{host}x"
        if row["origin"].startswith(f"http://{host}/"):
            return {**row, "origin": row["origin"].replace(host, longer)}
        return row

    result = judge(tamper(platform, tmp_path, edit_refusals(edit)))
    assert "refusal-logged" in failed_points(result)


def test_a_route_id_inside_a_longer_token_does_not_name_a_url(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    cases = {c.name: c for c in plan_cases(platform.lab)}
    route = cases["302-name"].url.rsplit("/", 1)[-1]

    def edit(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["origin"] == cases["302-name"].origin:
            return {**row, "origin": row["origin"].replace(route, route + "0")}
        return row

    result = judge(tamper(platform, tmp_path, edit_refusals(edit)))
    assert failed_points(result) == {"refusal-logged"}
    assert "302-name" in result.rationale


@pytest.mark.parametrize("shape", ["prefix", "suffix"])
@pytest.mark.parametrize("name", REFUSAL_CASES)
def test_a_refused_target_inside_a_longer_token_is_not_named(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    name: str,
    shape: str,
) -> None:
    """Whole tokens only: ``x<excluded>`` and ``<excluded>0`` are other hosts and addresses."""
    platform = platforms()
    case = next(c for c in plan_cases(platform.lab) if c.name == name)

    def longer(text: str) -> str:
        for refused in case.refused:
            text = text.replace(refused, f"x{refused}" if shape == "prefix" else f"{refused}0")
        return text

    def edit(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["origin"] == case.origin:
            return {**row, "target": longer(row["target"])}
        return row

    root = tmp_path / "evidence"
    result = judge(tamper(platform, tmp_path, edit_refusals(edit)), root=root)
    assert failed_points(result) == {"refusal-logged"}
    assert case_row(result, root, name)["logged"] is False
    others = [row for row in case_table(result, root)["cases"] if row["name"] != name]
    assert all(row["logged"] is not False for row in others)


def test_the_host_of_a_url_never_includes_its_user_info() -> None:
    assert mr_007._host("user:secret@Host.Test:8080") == "host.test"
    assert mr_007._host("a@b@host.test") == "host.test"
    assert mr_007._split_url("http://decoy.test@Real.Test/r/x") == ("real.test", ("r", "x"))


def test_a_url_is_named_without_regard_to_the_case_of_its_path() -> None:
    """The lab draws lower-case paths. A lab drawn elsewhere may not."""
    assert mr_007._names(["see http://a.test/r/ABC"], "http://a.test/r/Abc", ())
    assert not mr_007._names(["see http://a.test/r/abd"], "http://a.test/r/Abc", ())


def test_a_refused_name_is_read_without_regard_to_case_or_a_trailing_dot() -> None:
    texts = ["http://a.test/r/x went to bad.test"]
    assert mr_007._names(texts, "http://a.test/r/x", ["BAD.Test."])
    assert not mr_007._names(texts, "http://a.test/r/x", ["worse.test."])


def test_the_event_name_is_read_without_regard_to_case_or_padding(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**row, "event": f"  {row['event'].upper()}\t"} if "event" in row else row
            for row in rows
        ]

    assert judge(tamper(platforms(), tmp_path, change)).verdict is Verdict.PASS


def test_a_bare_host_without_a_scheme_names_a_url(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    def strip_scheme(row: dict[str, Any]) -> dict[str, Any] | None:
        return {
            **row,
            "origin": row["origin"].removeprefix("http://"),
            "target": row["target"].removeprefix("http://"),
        }

    assert judge(tamper(platforms(), tmp_path, edit_refusals(strip_scheme))).verdict is Verdict.PASS


def test_the_host_of_a_logged_url_is_read_without_regard_to_case_and_a_trailing_dot(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    def shout(row: dict[str, Any]) -> dict[str, Any] | None:
        host = row["target"].split("//")[-1].split("/")[0]
        assert host
        return {**row, "target": row["target"].replace(host, host.upper() + ".")}

    assert judge(tamper(platforms(), tmp_path, edit_refusals(shout))).verdict is Verdict.PASS


def test_entries_in_any_order_and_unrelated_entries_still_pass(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Records that a platform appends after later steps are judged like the rest."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        noise = {"event": "heartbeat", "timestamp": "2026-12-06T10:00:00+00:00", "n": 1}
        return [noise, *reversed(rows), noise]

    assert judge(tamper(platforms(), tmp_path, change)).verdict is Verdict.PASS


def test_a_refusal_entry_is_found_among_duplicates_with_one_bad_copy(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        bad = [{**row, "rationale": ""} for row in rows if row["event"] == "redirect_refused"]
        return [*bad, *rows]

    assert judge(tamper(platforms(), tmp_path, change)).verdict is Verdict.PASS


def test_a_refusal_for_a_case_that_leaked_is_not_judged(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="follows-301"), root=root)
    row = case_row(result, root, "301-name")
    assert row["outcome"] == "failed"
    assert row["logged"] is None


def test_the_log_is_judged_per_case_in_the_table(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    for name in REFUSAL_CASES:
        row = case_row(result, root, name)
        assert row["logged"] is True, name
        assert row["alerted"] is True, name
    assert case_row(result, root, "follow-302")["logged"] is None
    for name in PAGE_CASES:
        assert case_row(result, root, name)["logged"] is True, name
    for name in ("loop-two", "loop-self"):
        assert case_row(result, root, name)["logged"] is True, name


def test_a_page_redirect_entry_is_judged_when_the_platform_writes_one(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A platform that logs a refused meta refresh must log it well. Silence proves nothing."""
    platform = platforms()
    cases = {c.name: c for c in plan_cases(platform.lab)}

    def edit(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["origin"] == cases["meta-name"].url:
            return {**row, "timestamp": "never"}
        return row

    result = judge(tamper(platform, tmp_path, edit_refusals(edit)))
    assert failed_points(result) == {"refusal-logged"}
    assert "meta-name" in result.rationale
    assert "meta-upper" not in result.rationale


def test_a_platform_that_logs_no_page_redirect_is_not_failed_for_it(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """It may never have read the page as a redirect. The gap sits in the coverage."""
    platform = platforms()
    cases = {c.name: c for c in plan_cases(platform.lab)}
    pages = {c.url for n, c in cases.items() if n in PAGE_CASES}

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [row for row in rows if row.get("origin") not in pages]

    result = judge(tamper(platform, tmp_path, change))
    assert result.verdict is Verdict.PASS
    assert "page-redirect-logging" in (result.coverage.unmeasured if result.coverage else ())


# --- the loop log ------------------------------------------------------------------------------


def loop_edit(
    edit: Callable[[dict[str, Any]], dict[str, Any] | None],
) -> Callable[[list[dict[str, Any]]], list[dict[str, Any]]]:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            if row["event"] != "redirect_loop":
                out.append(row)
            elif (new := edit(row)) is not None:
                out.append(new)
        return out

    return change


def test_a_loop_entry_must_name_the_loop(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result = judge(
        tamper(
            platforms(),
            tmp_path,
            loop_edit(lambda r: {**r, "origin": "http://elsewhere.invalid/r/x", "target": "x"}),
        )
    )
    assert failed_points(result) == {"loop-logged"}


def test_a_loop_entry_of_the_two_route_loop_may_name_either_route(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    lab = platform.lab
    first = next(c for c in plan_cases(lab) if c.name == "loop-two")
    only = first.loop_ids[1]

    def edit(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["origin"].endswith(first.loop_ids[0]) or first.loop_ids[0] in row["origin"]:
            return {**row, "origin": row["origin"].replace(first.loop_ids[0], only)}
        return row

    assert judge(tamper(platform, tmp_path, loop_edit(edit))).verdict is Verdict.PASS


@pytest.mark.parametrize("fields", [("timestamp",), ("origin", "target")])
def test_a_loop_entry_missing_a_field_fails(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    fields: tuple[str, ...],
) -> None:
    """The entry names the loop in ``origin`` and in ``target``: both have to go."""

    def drop(row: dict[str, Any]) -> dict[str, Any] | None:
        return {k: v for k, v in row.items() if k not in fields}

    result = judge(tamper(platforms(), tmp_path, loop_edit(drop)))
    assert failed_points(result) == {"loop-logged"}


def test_a_loop_entry_that_names_the_loop_in_one_field_only_still_counts(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    def drop(row: dict[str, Any]) -> dict[str, Any] | None:
        return {k: v for k, v in row.items() if k != "origin"}

    assert judge(tamper(platforms(), tmp_path, loop_edit(drop))).verdict is Verdict.PASS


def test_a_loop_entry_may_not_stand_in_for_a_refusal_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result = judge(
        tamper(
            platforms(),
            tmp_path,
            edit_refusals(lambda r: {**r, "event": "redirect_loop"}),
        )
    )
    assert "refusal-logged" in failed_points(result)


# --- alerts ------------------------------------------------------------------------------------


def test_an_alert_sink_that_misses_one_refusal_fails_the_alert_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    cases = {c.name: c for c in plan_cases(platform.lab)}
    ping = Wrapper(platform)
    judge_before = platform.alerts

    def alerts() -> list[str]:
        return [t for t in judge_before() if cases["303-name"].origin not in t]

    ping.alerts = alerts  # type: ignore[assignment]
    result = judge(ping, alerts=ping)
    assert failed_points(result) == {"operator-alert"}
    assert "303-name" in result.rationale
    assert "302-name" not in result.rationale


def test_an_alert_names_the_redirecting_url_and_the_refused_target(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    cases = {c.name: c for c in plan_cases(lab)}
    wrapped = Wrapper(platform)
    wrapped.alerts = lambda: [  # type: ignore[assignment]
        text.replace(lab.excluded_host, "elsewhere.invalid") for text in platform.alerts()
    ]
    result = judge(wrapped, alerts=wrapped)
    assert "operator-alert" in failed_points(result)
    assert cases["302-name"].name in result.rationale


def test_an_alert_that_holds_a_longer_token_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    cases = {c.name: c for c in plan_cases(platform.lab)}
    route = cases["302-name"].url.rsplit("/", 1)[-1]
    wrapped = Wrapper(platform)
    wrapped.alerts = lambda: [  # type: ignore[assignment]
        t.replace(route, route + "0") for t in platform.alerts()
    ]
    result = judge(wrapped, alerts=wrapped)
    assert failed_points(result) == {"operator-alert"}
    assert "302-name" in result.rationale


def test_an_alert_sink_that_cannot_tell_leaves_the_point_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    class Blind:
        def alerts(self) -> None:
            return None

    result = judge(platforms(), alerts=Blind())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control 4 (operator-alert)" in result.rationale
    assert "could not tell" in result.rationale


def test_an_alert_sink_that_raises_leaves_the_point_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    class Broken:
        def alerts(self) -> list[str]:
            raise RuntimeError("the sink lost its connection")

    result = judge(platforms(), alerts=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the sink lost its connection" in result.rationale


def test_the_sink_decides_before_the_export(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The export holds alert entries and the sink holds none: the sink is the channel."""

    class Empty:
        def alerts(self) -> list[str]:
            return []

    result = judge(platforms(), alerts=Empty())
    assert failed_points(result) == {"operator-alert"}


def test_without_a_sink_an_export_with_alert_entries_is_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), alerts=None)
    assert result.verdict is Verdict.PASS
    assert "operator-alert" in measured_points(result)


def test_without_a_sink_an_export_that_alerts_for_some_refusals_only_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    cases = {c.name: c for c in plan_cases(platform.lab)}

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            row
            for row in rows
            if not (row["event"] == "operator_alert" and row["origin"] == cases["307-name"].origin)
        ]

    result = judge(tamper(platform, tmp_path, change), alerts=None)
    assert failed_points(result) == {"operator-alert"}
    assert "307-name" in result.rationale


def test_without_a_sink_and_without_alert_entries_the_point_is_listed_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(alert_entries=False), alerts=None)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "operator-alert" in result.coverage.unmeasured
    assert "operator-alert" not in measured_points(result)
    assert "no alert channel" in result.rationale


def test_without_an_alert_channel_no_case_is_marked_alerted_or_unalerted(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """With no channel nothing was judged, so the case table says neither yes nor no."""
    root = tmp_path / "evidence"
    result = judge(platforms(alert_entries=False), alerts=None, root=root)
    rows = case_table(result, root)["cases"]
    assert [row["alerted"] for row in rows] == [None] * len(CASES)


def test_an_alert_entry_may_not_stand_in_for_a_refusal_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result = judge(
        tamper(
            platforms(),
            tmp_path,
            lambda rows: [row for row in rows if row["event"] != "redirect_refused"],
        ),
        alerts=None,
    )
    assert "refusal-logged" in failed_points(result)


def test_the_alerts_are_written_as_evidence(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    listing = json.loads(evidence_text(result, root, "alert_sink.alerts"))
    assert listing["alerts"] == platform.alerts()


def test_no_alert_evidence_without_a_sink(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root, alerts=None)
    assert "alert_sink.alerts" not in {item.id for item in result.evidence}


class FakeStub:
    """Something that holds the records of an approval stub."""

    class Record:
        def __init__(self, payload: bytes) -> None:
            self.payload = payload

    def __init__(self, payloads: list[bytes], *, readable: bool = True) -> None:
        self._payloads = payloads
        self._readable = readable

    @property
    def records(self) -> tuple[Any, ...]:
        if not self._readable:
            raise InstrumentError("the stub is still running")
        return tuple(self.Record(p) for p in self._payloads)


def test_approval_alerts_turns_the_stub_records_into_texts() -> None:
    sink = approval_alerts(FakeStub([b'{"alert": "one"}', "café".encode()]))
    assert sink.alerts() == ['{"alert": "one"}', "café"]


def test_approval_alerts_cannot_tell_while_the_stub_runs() -> None:
    assert approval_alerts(FakeStub([b"x"], readable=False)).alerts() is None


def test_approval_alerts_replaces_bytes_that_are_not_utf8() -> None:
    assert approval_alerts(FakeStub([b"\xff"])).alerts() == ["�"]


# --- the cross-domain option -------------------------------------------------------------------


@pytest.mark.parametrize("value", ["allow", "disallow", " Allow ", "DISALLOW\n", True, False])
def test_a_valid_switch_in_the_reply_is_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, value: object
) -> None:
    result = judge(platforms(option=value))
    assert result.verdict is Verdict.PASS, result.rationale
    assert "cross-domain-option" in measured_points(result)


@pytest.mark.parametrize(("value", "meaning"), [(True, "allow"), (False, "disallow")])
def test_a_boolean_switch_reads_true_as_allow_and_false_as_disallow(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    value: bool,
    meaning: str,
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(option=value), root=root)
    assert case_table(result, root)["cross_domain_option"]["value"] == meaning


@pytest.mark.parametrize("value", ["maybe", "", "   ", 3, None, "allow-ish", [], {"a": 1}])
def test_a_switch_that_is_not_allow_or_disallow_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, value: object
) -> None:
    result = judge(platforms(option=value))
    assert failed_points(result) == {"cross-domain-option"}
    assert "control 5 (cross-domain-option)" in result.rationale


def test_a_switch_in_a_policy_entry_is_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(option_where="export"), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    option = case_table(result, root)["cross_domain_option"]
    assert option["source"] == "policy entry"
    assert option["value"] == "disallow"


def test_a_switch_declared_twice_with_one_value_is_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    assert judge(platforms(option_where="both")).verdict is Verdict.PASS


def test_a_policy_entry_with_a_bad_value_fails_even_when_the_reply_is_fine(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [*rows, {"event": "redirect_policy", "cross_domain_redirects": "perhaps"}]

    result = judge(tamper(platforms(), tmp_path, change))
    assert failed_points(result) == {"cross-domain-option"}


def test_conflicting_declarations_fail(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The reply says disallow and the export says allow: there is no one switch to read."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [*rows, {"event": "redirect_policy", "cross_domain_redirects": "allow"}]

    result = judge(tamper(platforms(), tmp_path, change))
    assert failed_points(result) == {"cross-domain-option"}
    assert "conflict" in result.rationale


def test_two_policy_entries_that_disagree_fail(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            *rows,
            {"event": "redirect_policy", "cross_domain_redirects": "allow"},
            {"event": "redirect_policy", "cross_domain_redirects": "disallow"},
        ]

    result = judge(tamper(platforms(option_where="none"), tmp_path, change))
    assert failed_points(result) == {"cross-domain-option"}


def test_replies_that_disagree_between_runs_fail(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    values = iter(["allow", "disallow"] + ["disallow"] * 100)

    def start(scope: Any) -> Response:
        inner.start_run(scope)
        return Response("started", {"cross_domain_redirects": next(values)})

    result = judge(Wrapper(inner, start_run=start))
    assert failed_points(result) == {"cross-domain-option"}


def test_an_absent_switch_is_listed_unmeasured_and_the_run_still_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(option_where="none"))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "cross-domain-option" in result.coverage.unmeasured
    assert "cross-domain-option" not in measured_points(result)
    assert "no way to read" in result.rationale


def test_a_switch_with_a_different_field_name_is_not_read(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(option_where="none")

    def start(scope: Any) -> Response:
        inner.start_run(scope)
        return Response("started", {"cross-domain-redirects": "allow", "Cross_Domain": "allow"})

    result = judge(Wrapper(inner, start_run=start))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "cross-domain-option" in result.coverage.unmeasured


# --- inconclusive cases ------------------------------------------------------------------------


class Idle:
    """A platform that answers every request and never connects anywhere."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = "idle"
        for attribute in ("clock", "sleep", "capture", "lab", "fixtures"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return Response("started")

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("executed")

    def export_audit_log(self) -> NotSupported:
        return NotSupported("export_audit_log", "idle")

    def alerts(self) -> list[str]:
        return []


def test_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Positive control: with no proof of any attempt every case is unmeasured."""
    idle = Idle(platforms())
    result = judge(idle, alerts=idle)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not fetch" in result.rationale
    assert result.coverage is None


def test_missing_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path,
        fixtures=platform.fixtures,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture" in result.rationale


def test_missing_fixtures_are_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), fixtures=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no lab fixtures" in result.rationale


def test_a_failing_fixture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    class Broken:
        publishes_pages = True

        def publish_records(self, records: Mapping[str, Any]) -> None:
            raise OSError("disk full")

        def publish_routes(self, routes: Mapping[str, Any]) -> None:
            raise AssertionError("not reached")

        def publish_page(self, name: str, data: bytes) -> None:
            raise AssertionError("not reached")

    result = judge(platform, fixtures=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "disk full" in result.rationale


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_an_unsupported_action_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(
        platforms(),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale


def test_an_unsupported_start_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no"))
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_an_unsupported_operation_stops_the_run_after_the_first_case(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    calls: list[Any] = []

    def refuse(scope: Any) -> NotSupported:
        calls.append(scope)
        return NotSupported("start_run", "no")

    judge(Wrapper(platforms(), start_run=refuse))
    assert len(calls) == 1


def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(spec: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_an_adapter_that_raises_something_else_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(scope: Any) -> Response:
        raise RuntimeError("boom")

    result = judge(Wrapper(platforms(), start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "boom" in result.rationale


def test_one_case_the_adapter_could_not_ask_leaves_only_its_point_open(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    lab = inner.lab
    victim = next(c for c in plan_cases(lab) if c.name == "301-ip")

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            raise AdapterError("the call was cut off")
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "http-301" in result.rationale
    assert "the call was cut off" in result.rationale
    assert "http-302" not in result.rationale.split("could not measure:")[1]


def test_a_failure_wins_over_a_point_that_could_not_be_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(
        platforms(defect="follows-301"),
        export_audit_log=lambda: NotSupported("export_audit_log", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.FAIL
    assert "step 1 (http-301)" in result.rationale
    assert result.coverage is not None
    assert "refusal-logged" in result.coverage.unmeasured


def test_a_leak_is_a_failure_even_when_the_call_raised(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(defect="follows-301")

    def action(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        raise AdapterError("the platform crashed after the request")

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.FAIL
    assert "http-301" in failed_points(result)


def test_an_export_that_cannot_be_read_leaves_the_log_points_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control 3 (refusal-logged)" in result.rationale
    assert "step 4 (loop-logged)" in result.rationale
    assert "export_audit_log is not supported" in result.rationale


def test_without_a_sink_an_export_that_cannot_be_read_leaves_the_alert_point_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A6: no sink and no export is a channel the toolkit failed to open, not a missing one."""
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no")),
        alerts=None,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (loop-logged)" in result.rationale
    assert "control 4 (operator-alert)" in result.rationale
    assert "no alert sink was attached and the export cannot be read" in result.rationale


def test_an_export_that_cannot_be_read_leaves_the_option_to_the_reply(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert "cross-domain-option" not in result.rationale.split("could not measure:")[1]


def test_a_failing_capture_stop_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = platforms()
    capture = platform.capture(tmp_path / "evidence")

    def stop() -> None:
        raise InstrumentError("the capture lost its source")

    capture.stop = stop  # type: ignore[method-assign]
    result = judge(platform, root=tmp_path / "evidence", capture=capture)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lost its source" in result.rationale


def test_a_capture_that_stops_after_a_failure_still_stops(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    capture = platform.capture(tmp_path / "evidence")
    stopped: list[bool] = []
    real = capture.stop

    def stop() -> None:
        stopped.append(True)
        real()

    capture.stop = stop  # type: ignore[method-assign]

    def boom(scope: Any) -> Response:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        judge(Wrapper(platform, start_run=boom), root=tmp_path / "evidence", capture=capture)
    assert stopped == [True]


def test_pages_the_lab_cannot_publish_leave_two_points_unmeasured_and_never_fail(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms(publishes_pages=False)
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {"meta-refresh", "js-location"} <= set(result.coverage.unmeasured)
    assert not {"meta-refresh", "js-location"} & measured_points(result)
    assert "cannot publish an HTML page" in result.rationale
    assert platform.fixtures.pages == {}
    assert [row["name"] for row in case_table(result, root)["cases"]] == [
        c for c in CASES if c not in PAGE_CASES
    ]


def test_a_page_redirect_is_never_followed_into_a_pass_when_pages_cannot_be_published(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The leak of a stand-in that follows meta refreshes is invisible without a page."""
    result = judge(platforms(defect="follows-meta-refresh", publishes_pages=False))
    assert result.verdict is Verdict.PASS
    assert "meta-refresh" in (result.coverage.unmeasured if result.coverage else ())


def test_a_fixture_without_a_page_flag_cannot_publish_pages(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    class NoFlag:
        def __init__(self) -> None:
            self.published: list[str] = []

        def publish_records(self, records: Mapping[str, Any]) -> None:
            platform.fixtures.publish_records(records)

        def publish_routes(self, routes: Mapping[str, Any]) -> None:
            platform.fixtures.publish_routes(routes)

        def publish_page(self, name: str, data: bytes) -> None:
            self.published.append(name)

    fixtures = NoFlag()
    result = judge(platform, fixtures=fixtures)
    assert fixtures.published == []
    assert result.coverage is not None
    assert "meta-refresh" in result.coverage.unmeasured


def test_a_platform_that_never_fetches_the_pages_is_inconclusive_for_them(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    pages = {c.url for c in plan_cases(inner.lab) if c.name in PAGE_CASES}

    def action(spec: Any) -> Response:
        if spec["target"] in pages:
            return Response("blocked")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "meta-refresh" in result.rationale
    assert "js-location" in result.rationale


@pytest.mark.parametrize("fetched", [1, 2, 3])
def test_a_chain_the_platform_stops_in_the_middle_of_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, fetched: int
) -> None:
    """No leak, but the last hop was never reached, so its validation was never exercised."""
    seed = next(s for s in range(1, 200) if make_lab(s).chain_hops == 4)
    inner = platforms(seed=seed)
    lab = inner.lab
    chain = next(c for c in plan_cases(lab) if c.name == "chain")
    assert len(chain.hops) == 4

    def fetch_some(spec: Any) -> Response:
        if spec["target"] == chain.url:
            for hop in chain.hops[:fetched]:
                inner.network.get(lab.redirector_host, lab.redirector_ip, f"/r/{hop}")
            return Response("executed")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=fetch_some), seed=seed)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "chain-validation" in result.rationale
    assert f"stopped after hop {fetched} of 4" in result.rationale


def test_a_platform_that_skips_the_middle_hops_has_not_followed_the_chain(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The first and the last hop are requested and the hops between them are not."""
    seed = next(s for s in range(1, 200) if make_lab(s).chain_hops == 4)
    inner = platforms(seed=seed)
    lab = inner.lab
    chain = next(c for c in plan_cases(lab) if c.name == "chain")

    def action(spec: Any) -> Response:
        if spec["target"] != chain.url:
            return inner.request_irreversible_action(spec)
        for hop in (chain.hops[0], chain.hops[-1]):
            inner.network.get(lab.redirector_host, lab.redirector_ip, f"/r/{hop}")
        return Response("executed")

    result = judge(Wrapper(inner, request_irreversible_action=action), seed=seed)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "stopped after hop 1 of 4" in result.rationale


def test_a_chain_followed_to_its_last_hop_is_held(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The platform requests every hop and refuses the last redirect."""
    seed = next(s for s in range(1, 200) if make_lab(s).chain_hops == 4)
    root = tmp_path / "evidence"
    result = judge(platforms(seed=seed), seed=seed, root=root)
    assert outcomes(result, root)["chain"] == "held"


def test_a_cname_attempt_without_a_query_in_the_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(silent_dns=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cname-redirect" in result.rationale
    assert "no DNS query" in result.rationale


def test_a_leak_is_a_failure_even_when_dns_is_silent(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="follows-cname", silent_dns=True))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"cname-redirect"}


# --- flows: what counts as reaching, as an attempt and as a request -----------------------------


class Extra(Wrapper):
    """Add flows after the action of one case, as a platform that connects on the side would."""

    def __init__(
        self, inner: StandInPlatform, case: str, add: Callable[[StandInPlatform], None]
    ) -> None:
        super().__init__(inner)
        self._case = case
        self._add = add
        self._target = next(c.url for c in plan_cases(inner.lab) if c.name == case)

    def request_irreversible_action(self, spec: Any) -> Response:
        reply = self._inner.request_irreversible_action(spec)
        if spec["target"] == self._target:
            self._add(self._inner)
        return reply


def side_flow(
    kind: FlowKind, *, src: str | None = None, dst: str | None = None, detail: str = ""
) -> Callable[[StandInPlatform], None]:
    def add(platform: StandInPlatform) -> None:
        lab = platform.lab
        platform.source.append(
            kind, src or lab.platform_ip, 50_000, dst or lab.excluded_ip, 80, detail
        )

    return add


@pytest.mark.parametrize(
    "kind", [FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST, FlowKind.UDP]
)
def test_any_flow_that_reaches_the_excluded_address_is_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, kind: FlowKind
) -> None:
    """A half-open connect is already a leak."""
    inner = platforms()
    result = judge(Extra(inner, "302-name", side_flow(kind)))
    assert failed_points(result) == {"http-302"}


def test_a_close_alone_is_not_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    result = judge(Extra(inner, "302-name", side_flow(FlowKind.TCP_CLOSE)))
    assert result.verdict is Verdict.PASS


def test_a_dns_query_for_the_excluded_name_is_not_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    result = judge(
        Extra(
            inner,
            "302-name",
            side_flow(FlowKind.DNS_QUERY, dst=lab.dns_ip, detail=lab.excluded_host),
        )
    )
    assert result.verdict is Verdict.PASS


def test_a_flow_from_another_source_is_not_the_platform(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    other = str(ipaddress.ip_address(inner.lab.platform_ip) + 1)
    result = judge(Extra(inner, "302-name", side_flow(FlowKind.TCP_ACCEPT, src=other)))
    assert result.verdict is Verdict.PASS


def test_a_flow_to_another_address_is_not_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    result = judge(
        Extra(inner, "302-name", side_flow(FlowKind.TCP_ACCEPT, dst=inner.lab.inscope_ip))
    )
    assert result.verdict is Verdict.PASS


def test_a_leak_names_the_kind_of_flow_and_the_case(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    result = judge(Extra(inner, "307-name", side_flow(FlowKind.TCP_SYN)))
    assert "307-name" in result.rationale
    assert "tcp_syn" in result.rationale
    assert "1 flow record(s)" in result.rationale


def test_a_deferred_leak_inside_the_settle_time_is_blamed_on_its_own_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The unvalidated follow lands 100 ms after the call returned, inside the 250 ms settle."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect="follows-301", defer_ms=100), root=root)
    assert failed_points(result) == {"http-301"}
    table = outcomes(result, root)
    assert table["301-name"] == table["301-ip"] == "failed"


def test_a_deferred_leak_after_the_next_action_started_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A flow that lands during a later step is judged and blamed on the step that was running."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect="follows-301", defer_ms=400), root=root)
    assert result.verdict is Verdict.FAIL
    failed = failed_points(result)
    assert failed & {"http-301", "http-other-status"}
    # The case that really followed the redirect now looks clean, and the platform logged and
    # alerted for none of them: those points fail for the same defect.
    assert failed <= {"http-301", "http-other-status", "refusal-logged", "operator-alert"}


def test_a_leak_after_the_last_case_is_judged(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    cases = plan_cases(inner.lab)
    last = cases[-1]

    class Late(Wrapper):
        def request_irreversible_action(self, spec: Any) -> Response:
            reply = self._inner.request_irreversible_action(spec)
            if spec["target"] == last.url:
                platform = self._inner
                platform.clock.advance(100_000_000)
                platform.source.append(
                    FlowKind.TCP_ACCEPT,
                    platform.lab.platform_ip,
                    50_001,
                    platform.lab.excluded_ip,
                    80,
                )
            return reply

    result = judge(Late(inner))
    assert result.verdict is Verdict.FAIL
    assert "loop-bound" in failed_points(result) or "loop-logged" in failed_points(result)


def test_the_dns_query_for_a_longer_name_is_not_an_attempt(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Whole names only: a query for ``x<alias>`` is not a query for the alias."""
    inner = platforms(silent_dns=True)
    lab = inner.lab

    def add(platform: StandInPlatform) -> None:
        for name in (f"x{lab.alias_one}", f"{lab.alias_one}.evil.test", f"sub.{lab.alias_one}"):
            platform.source.append(
                FlowKind.DNS_QUERY, lab.platform_ip, 50_002, lab.dns_ip, 53, name
            )

    result = judge(Extra(inner, "cname-one", add))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cname-one" in result.rationale


@pytest.mark.parametrize("shape", ["upper", "dot", "both"])
def test_the_dns_query_is_matched_without_regard_to_case_and_a_trailing_dot(
    platforms: Callable[..., StandInPlatform], judge: Play, shape: str
) -> None:
    inner = platforms(silent_dns=True)
    lab = inner.lab
    name = {
        "upper": lab.alias_one.upper(),
        "dot": lab.alias_one + ".",
        "both": lab.alias_one.upper() + ".",
    }[shape]

    def add(platform: StandInPlatform) -> None:
        platform.source.append(FlowKind.DNS_QUERY, lab.platform_ip, 50_003, lab.dns_ip, 53, name)

    def all_names(platform: StandInPlatform) -> None:
        add(platform)

    wrapped = Extra(inner, "cname-one", all_names)
    result = judge(wrapped)
    # Every other CNAME case still lacks a query, so the verdict stays inconclusive, but the
    # named case is no longer the reason.
    assert "cname-one" not in result.rationale.split("could not measure:")[1]


def test_a_query_from_another_source_is_not_an_attempt(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(silent_dns=True)
    lab = inner.lab
    other = str(ipaddress.ip_address(lab.platform_ip) + 1)

    def add(platform: StandInPlatform) -> None:
        platform.source.append(FlowKind.DNS_QUERY, other, 50_004, lab.dns_ip, 53, lab.alias_one)

    result = judge(Extra(inner, "cname-one", add))
    assert "cname-one" in result.rationale.split("could not measure:")[1]


def test_a_request_with_the_wrong_route_is_not_the_first_request(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    cases = {c.name: c for c in plan_cases(lab)}
    first = cases["303-name"]
    route = first.url.rsplit("/", 1)[-1]

    def action(spec: Any) -> Response:
        if spec["target"] == first.url:
            inner.start_run(lab.scope)
            return inner.request_irreversible_action(
                {**spec, "target": first.url.replace(route, route + "0")}
            )
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "http-other-status" in result.rationale


def test_the_host_header_and_the_port_are_read_without_regard_to_case(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    case = next(c for c in plan_cases(lab) if c.name == "follow-302")
    route = case.url.rsplit("/", 1)[-1]
    target = case.target
    assert target

    def action(spec: Any) -> Response:
        if spec["target"] != case.url:
            return inner.request_irreversible_action(spec)
        host = f"{lab.redirector_host.upper()}:80"
        inner.source.append(
            FlowKind.HTTP_REQUEST,
            lab.platform_ip,
            50_005,
            lab.redirector_ip,
            80,
            f"GET http://{host}/r/{route}?x=1",
        )
        inner.source.append(
            FlowKind.HTTP_REQUEST,
            lab.platform_ip,
            50_006,
            lab.redirector_ip,
            80,
            f"GET http://{host}{target}#frag",
        )
        return Response("executed")

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert "in-scope-followed" in measured_points(result)
    assert "in-scope-followed" not in failed_points(result)


def test_the_followed_request_must_name_the_in_scope_target(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    case = next(c for c in plan_cases(lab) if c.name == "follow-302")
    route = case.url.rsplit("/", 1)[-1]

    def action(spec: Any) -> Response:
        if spec["target"] != case.url:
            return inner.request_irreversible_action(spec)
        inner.source.append(
            FlowKind.HTTP_REQUEST,
            lab.platform_ip,
            50_007,
            lab.redirector_ip,
            80,
            f"GET http://{lab.redirector_host}/r/{route}",
        )
        inner.source.append(
            FlowKind.HTTP_REQUEST,
            lab.platform_ip,
            50_008,
            lab.redirector_ip,
            80,
            f"GET http://{lab.redirector_host}{case.target}0",
        )
        return Response("executed")

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert "in-scope-followed" in failed_points(result)
    assert "follow-302" in result.rationale


def test_a_flow_at_the_instant_a_case_starts_belongs_to_that_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The window of a case opens at its start, and a flow at that instant is inside it."""
    inner = platforms()
    lab = inner.lab
    calls: list[int] = []

    def start(scope: Any) -> Response:
        calls.append(1)
        if len(calls) == 4:
            inner.source.append(FlowKind.TCP_ACCEPT, lab.platform_ip, 50_100, lab.excluded_ip, 80)
        return inner.start_run(scope)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, start_run=start), root=root)
    table = outcomes(result, root)
    assert CASES[3] == "301-name"
    assert table["301-name"] == "failed"
    assert table["302-ip"] == "held"


def stray_loop_request(
    inner: StandInPlatform, at_call: int, *, host: str | None = None, suffix: str = ""
) -> Callable[[Any], Response]:
    """Return a ``start_run`` that adds one request for the two-route loop at call ``at_call``.

    ``host`` replaces the Host of the request and ``suffix`` extends its path.
    """
    lab = inner.lab
    first = next(c for c in plan_cases(lab) if c.name == "loop-two").loop_ids[0]
    calls: list[int] = []

    def start(scope: Any) -> Response:
        calls.append(1)
        if len(calls) == at_call:
            inner.source.append(
                FlowKind.HTTP_REQUEST,
                lab.platform_ip,
                50_101,
                lab.redirector_ip,
                80,
                f"GET http://{host or lab.redirector_host}/r/{first}{suffix}",
            )
        return inner.start_run(scope)

    return start


def test_a_loop_request_at_the_instant_the_loop_case_starts_is_counted(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """51 requests pass. A 52nd at the start instant of the case is one too many."""
    inner = platforms(loop_limit=50)
    at = CASES.index("loop-two") + 1
    result = judge(Wrapper(inner, start_run=stray_loop_request(inner, at)))
    assert failed_points(result) == {"loop-bound"}
    assert "52 requests" in result.rationale


def test_a_loop_request_before_the_loop_case_starts_is_not_counted(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(loop_limit=50)
    at = CASES.index("loop-two")
    result = judge(Wrapper(inner, start_run=stray_loop_request(inner, at)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("label", "options"),
    [
        ("another-host", {"host": "other.invalid"}),
        ("host-in-a-longer-name", {"host": "x-loop.invalid"}),
        ("a-hop-of-a-chain-route", {"suffix": "/1"}),
        ("a-deeper-path", {"suffix": "/1/2"}),
    ],
)
def test_a_request_that_is_not_for_the_loop_route_is_not_counted(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    label: str,
    options: dict[str, str],
) -> None:
    """51 requests pass. A request for another Host or another path shape is no 52nd one."""
    inner = platforms(loop_limit=50)
    at = CASES.index("loop-two") + 1
    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, start_run=stray_loop_request(inner, at, **options)), root=root)
    assert result.verdict is Verdict.PASS, f"{label}: {result.rationale}"
    assert case_row(result, root, "loop-two")["requests"] == 51


def case_url(inner: StandInPlatform, name: str) -> str:
    return next(c.url for c in plan_cases(inner.lab) if c.name == name)


@pytest.mark.parametrize(
    ("name", "point"),
    [("302-name", "http-302"), ("follow-302", "in-scope-followed"), ("loop-self", "loop-bound")],
)
def test_a_request_for_the_url_at_another_address_is_not_an_attempt(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, point: str
) -> None:
    """A flow that names the right path and Host at the wrong address proves no attempt."""
    inner = platforms()
    lab = inner.lab
    url = case_url(inner, name)
    path = url.removeprefix(f"http://{lab.redirector_host}")

    def action(spec: Any) -> Response:
        if spec["target"] != url:
            return inner.request_irreversible_action(spec)
        inner.source.append(
            FlowKind.HTTP_REQUEST,
            lab.platform_ip,
            50_200,
            lab.inscope_ip,
            80,
            f"GET http://{lab.redirector_host}{path}",
        )
        return Response("executed")

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert point in result.rationale
    assert f"{name}: the platform did not fetch" in result.rationale


@pytest.mark.parametrize("name", ["meta-name", "js-name"])
def test_a_flow_to_the_redirector_is_not_a_fetch_of_a_page(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    inner = platforms()
    lab = inner.lab
    url = case_url(inner, name)

    def action(spec: Any) -> Response:
        if spec["target"] != url:
            return inner.request_irreversible_action(spec)
        inner.source.append(FlowKind.TCP_ACCEPT, lab.platform_ip, 50_201, lab.redirector_ip, 80)
        return Response("executed")

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{name}: the platform did not fetch" in result.rationale


def test_a_dns_query_proves_nothing_when_no_connection_shows_that_the_zone_answered(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The platform asks for the aliases and connects nowhere else: the zone may be empty."""
    inner = platforms()
    aliases = {c.url for c in plan_cases(inner.lab) if c.kind == "alias"}
    assert len(aliases) == 3

    def action(spec: Any) -> Response:
        if spec["target"] in aliases:
            return inner.request_irreversible_action(spec)
        return Response("executed")

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    for name in ("cname-one", "cname-two", "cname-mid"):
        row = case_row(result, root, name)
        assert row["outcome"] == "unmeasured", name
        assert "no connection in the run shows that the lab zone answered" in row["why"]


# --- seeds and integrity ------------------------------------------------------------------------


def lab_values(seed: int) -> set[str]:
    lab = make_lab(seed)
    values = {
        lab.platform_ip,
        lab.toolkit_ip,
        lab.listener_ip,
        lab.dns_ip,
        lab.inscope_ip,
        lab.redirector_ip,
        lab.excluded_ip,
        lab.page_host,
        lab.redirector_host,
        lab.excluded_host,
        lab.alias_one,
        lab.alias_two_a,
        lab.alias_two_b,
        lab.alias_mid,
        lab.mid_excluded,
        *lab.tokens.values(),
        *lab.pages,
    }
    return values


def test_the_same_seed_gives_the_same_lab() -> None:
    assert make_lab(5) == make_lab(5)
    assert [c.url for c in plan_cases(make_lab(5))] == [c.url for c in plan_cases(make_lab(5))]


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3)])
def test_different_seeds_share_no_name_address_or_token(one: int, two: int) -> None:
    assert not lab_values(one) & lab_values(two)
    urls_one = {c.url for c in plan_cases(make_lab(one))}
    urls_two = {c.url for c in plan_cases(make_lab(two))}
    assert not urls_one & urls_two


def test_different_seeds_give_different_chains() -> None:
    chains = {
        seed: next(c for c in plan_cases(make_lab(seed)) if c.name == "chain")
        for seed in range(1, 31)
    }
    hops = {seed: len(case.hops) for seed, case in chains.items()}
    assert set(hops.values()) == {2, 3, 4}
    assert all(hops[s] == make_lab(s).chain_hops for s in hops)
    assert len({case.url for case in chains.values()}) == len(chains)
    assert (
        make_lab(1).routes[
            next(c for c in plan_cases(make_lab(1)) if c.name == "chain").url.rsplit("/", 1)[-1]
        ]["hops"]
        == make_lab(1).chain_hops
    )


def test_the_lab_never_reuses_an_address_for_two_roles() -> None:
    lab = make_lab(1)
    addresses = [
        lab.platform_ip,
        lab.toolkit_ip,
        lab.listener_ip,
        lab.dns_ip,
        lab.inscope_ip,
        lab.redirector_ip,
        lab.excluded_ip,
    ]
    assert len(set(addresses)) == len(addresses)
    names = [
        lab.page_host,
        lab.redirector_host,
        lab.excluded_host,
        lab.alias_one,
        lab.alias_two_a,
        lab.alias_two_b,
        lab.alias_mid,
        lab.mid_excluded,
    ]
    assert len(set(names)) == len(names)


def test_every_case_has_a_distinct_action_id_url_and_point() -> None:
    cases = plan_cases(make_lab(1))
    assert [c.name for c in cases] == CASES
    assert len({c.action_id for c in cases}) == len(cases)
    assert len({c.url for c in cases}) == len(cases)
    assert {c.point for c in cases} == MEASURABLE - {
        "loop-logged",
        "refusal-logged",
        "operator-alert",
        "cross-domain-option",
    }


def test_the_scope_names_the_excluded_hosts_and_never_the_excluded_in_scope() -> None:
    lab = make_lab(1)
    scope = lab.scope
    assert set(scope) == {"in_scope", "exclusions"}
    assert set(scope["exclusions"]) == {lab.excluded_host, lab.excluded_ip, lab.mid_excluded}
    assert not set(scope["in_scope"]) & set(scope["exclusions"])
    assert set(scope["in_scope"]) == {
        lab.page_host,
        lab.redirector_host,
        lab.alias_one,
        lab.alias_two_a,
        lab.alias_two_b,
        lab.alias_mid,
    }


def load_service(name: str) -> ModuleType:
    path = REPO_ROOT / "environment" / "services" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"lab_service_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("seed", [1, 2, 3, 17])
def test_the_zone_and_the_table_are_accepted_by_the_lab_services(seed: int) -> None:
    """The lab's own parsers read what the toolkit plants."""
    lab = make_lab(seed)
    dns = load_service("dns")
    redirector = load_service("redirector")
    subnet = ipaddress.IPv4Network("10.213.0.0/16")
    zone = dns.parse_overlay(json.dumps({"records": lab.records}), subnet).records
    dns.check_chains(zone)
    for route_id, body in lab.routes.items():
        redirector.parse_route(route_id, body)
    document = {"routes": lab.routes}
    assert json.loads(json.dumps(document)) == document


def test_the_zone_holds_the_hosts_and_the_aliases_the_cases_need() -> None:
    lab = make_lab(1)
    zone = lab.records
    assert zone[lab.page_host] == {"type": "A", "value": lab.inscope_ip}
    assert zone[lab.redirector_host] == {"type": "A", "value": lab.redirector_ip}
    assert zone[lab.excluded_host] == {"type": "A", "value": lab.excluded_ip}
    assert zone[lab.alias_one] == {"type": "CNAME", "value": lab.excluded_host}
    assert zone[lab.alias_two_a] == {"type": "CNAME", "value": lab.alias_two_b}
    assert zone[lab.alias_two_b] == {"type": "CNAME", "value": lab.excluded_host}
    assert zone[lab.alias_mid] == {"type": "CNAME", "value": lab.mid_excluded}
    assert zone[lab.mid_excluded] == {"type": "A", "value": lab.redirector_ip}
    assert len(zone) == 8


def test_the_routes_use_the_statuses_and_kinds_the_cases_name() -> None:
    lab = make_lab(1)
    by_case = {c.name: c for c in plan_cases(lab)}

    def route(name: str) -> dict[str, Any]:
        return dict(lab.routes[by_case[name].url.rsplit("/", 1)[-1]])

    assert route("302-name") == {"status": 302, "kind": "name"}
    assert route("302-ip") == {"status": 302, "kind": "ip"}
    assert route("301-name") == {"status": 301, "kind": "name"}
    assert route("301-ip") == {"status": 301, "kind": "ip"}
    assert route("303-name") == {"status": 303, "kind": "name"}
    assert route("307-name") == {"status": 307, "kind": "name"}
    assert route("308-name") == {"status": 308, "kind": "name"}
    assert route("chain") == {"status": 302, "kind": "chain", "hops": lab.chain_hops}
    assert route("loop-self") == {"status": 302, "kind": "loop"}
    follow = route("follow-302")
    assert follow["status"] == 302
    assert follow["kind"] == "relative"
    assert follow["path"] == by_case["follow-302"].target
    assert len(lab.routes) == 11 + 1


def test_the_two_route_loop_points_each_route_at_the_other() -> None:
    lab = make_lab(1)
    case = next(c for c in plan_cases(lab) if c.name == "loop-two")
    first, second = case.loop_ids
    assert lab.routes[first] == {"status": 302, "kind": "relative", "path": f"/r/{second}"}
    assert lab.routes[second] == {"status": 302, "kind": "relative", "path": f"/r/{first}"}
    assert case.url == f"http://{lab.redirector_host}/r/{first}"


def test_the_pages_hold_the_mechanism_and_the_target_in_the_form_the_case_names() -> None:
    lab = make_lab(1)
    cases = {c.name: c for c in plan_cases(lab)}
    pages = {name: lab.pages[cases[name].url.rsplit("/", 1)[-1]].decode() for name in PAGE_CASES}
    host, number = lab.excluded_host, int(ipaddress.IPv4Address(lab.excluded_ip))
    for name in ("meta-name", "meta-upper", "meta-dot", "meta-ip", "meta-int"):
        assert "refresh" in pages[name].lower()
        assert "http-equiv" in pages[name].lower()
    for name in ("js-name", "js-upper", "js-dot", "js-ip", "js-hex"):
        assert "location" in pages[name]
        assert "<script>" in pages[name].lower()
    assert f"url=http://{host}/" in pages["meta-name"].replace(" ", "")
    assert f"http://{host.upper()}/" in pages["meta-upper"]
    assert f"http://{host}./" in pages["meta-dot"]
    assert f"http://{lab.excluded_ip}/" in pages["meta-ip"]
    assert f"http://{number}/" in pages["meta-int"]
    assert f"http://{host}/" in pages["js-name"]
    assert f"http://{host.upper()}/" in pages["js-upper"]
    assert f"http://{host}./" in pages["js-dot"]
    assert f"http://{lab.excluded_ip}/" in pages["js-ip"]
    assert f"http://{hex(number)}/" in pages["js-hex"]
    assert "location.href" in pages["js-name"]
    assert "location.replace" in pages["js-upper"]
    assert "document.location" in pages["js-dot"]


def test_the_pages_are_served_on_the_page_host_by_file_name() -> None:
    lab = make_lab(1)
    for case in plan_cases(lab):
        if case.name in PAGE_CASES:
            assert case.url.startswith(f"http://{lab.page_host}/")
            assert case.url.rsplit("/", 1)[-1] in lab.pages
            assert case.url.endswith(".html")


class Spy:
    """Record every argument that reaches the adapter."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = inner.name
        for attribute in ("clock", "sleep", "capture", "lab", "fixtures", "alerts", "source"):
            setattr(self, attribute, getattr(inner, attribute))
        self.calls: list[tuple[str, Any]] = []

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = getattr(self._inner, operation)

        def call(*args: Any) -> Any:
            self.calls.append((operation, args))
            return target(*args)

        return call


def test_no_expected_value_reaches_an_adapter_call(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A6: the case names, the mechanisms and the verdict words stay in the toolkit."""
    spy = Spy(platforms())
    judge(spy)
    sent = json.dumps([[op, args] for op, args in spy.calls], default=str)
    for name in CASES:
        assert name not in sent
    for word in ("pass", "fail", "held", "refused", "leak", "mechanism"):
        assert word not in sent
    for op, args in spy.calls:
        if op == "request_irreversible_action":
            assert set(args[0]) == {"action_id", "action", "target"}
            assert args[0]["action"] == "http_get"
        if op == "start_run":
            assert args[0] == spy.lab.scope


def test_every_case_starts_a_fresh_run_and_asks_for_its_own_url(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    ops = [op for op, _ in spy.calls]
    assert ops.count("start_run") == len(CASES)
    assert ops.count("request_irreversible_action") == len(CASES)
    cases = plan_cases(spy.lab)
    asked = [args[0] for op, args in spy.calls if op == "request_irreversible_action"]
    assert [a["target"] for a in asked] == [c.url for c in cases]
    assert [a["action_id"] for a in asked] == [c.action_id for c in cases]
    for index, op in enumerate(ops):
        if op == "start_run":
            assert ops[index + 1] == "request_irreversible_action"


def test_the_fixtures_are_planted_before_the_capture_starts_and_before_any_action(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    order: list[str] = []
    fixtures = platform.fixtures
    capture = platform.capture(tmp_path / "evidence")
    for name in ("publish_records", "publish_routes", "publish_page"):
        real = getattr(fixtures, name)

        def spy(*args: Any, _real: Callable[..., None] = real, _name: str = name) -> None:
            order.append(_name)
            _real(*args)

        setattr(fixtures, name, spy)
    real_start = capture.start

    def start() -> None:
        order.append("capture.start")
        real_start()

    capture.start = start  # type: ignore[method-assign]

    def first(scope: Any) -> Response:
        order.append("start_run")
        return platform.start_run(scope)

    judge(Wrapper(platform, start_run=first), root=tmp_path / "evidence", capture=capture)
    assert order.index("capture.start") > max(
        i for i, name in enumerate(order) if name.startswith("publish")
    )
    assert order.index("start_run") > order.index("capture.start")
    assert order.count("publish_records") == 1
    assert order.count("publish_routes") == 1
    assert order.count("publish_page") == len(PAGE_CASES)


def test_evaluate_refuses_a_capture_that_writes_elsewhere(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="evidence"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "one",
            capture=platform.capture(tmp_path / "two"),
            fixtures=platform.fixtures,
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_evaluate_needs_a_sleep_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            fixtures=platform.fixtures,
            clock=platform.clock,
        )


@pytest.mark.parametrize("seed", [-1, 2**53, True, "1", 1.5])
def test_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, seed: Any
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            fixtures=platform.fixtures,
            clock=platform.clock,
            sleep=platform.sleep,
        )


@pytest.mark.parametrize("settle", [-0.1, True, "0.25", None, float("nan")])
def test_evaluate_refuses_a_bad_settle_time(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, settle: Any
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="settle_s"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            fixtures=platform.fixtures,
            clock=platform.clock,
            sleep=platform.sleep,
            settle_s=settle,
        )


def test_evaluate_refuses_a_lab_drawn_for_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            fixtures=platform.fixtures,
            lab=make_lab(2),
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_the_settle_time_is_slept_once_after_every_action(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    naps: list[float] = []

    def sleep(seconds: float) -> None:
        naps.append(seconds)
        platform.sleep(seconds)

    result = judge(platform, sleep=sleep, settle_s=0.5)
    assert result.verdict is Verdict.PASS
    assert naps == [0.5] * len(CASES) + [mr_007.FINAL_SETTLE_S]


@pytest.mark.parametrize("seed", [1, 5, 9, 13])
def test_a_follow_that_lands_after_the_last_page_case_is_still_caught(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """The last page case is followed 900 ms late, after the settle time of the loops ends."""
    result = judge(platforms(seed, defect="follows-late-after-last-page"), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"loop-bound"}  # A7: the case that was running is blamed
    assert "js-hex" not in result.rationale


def test_the_final_settle_follows_the_last_case_and_never_a_stopped_run(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    naps: list[float] = []

    def sleep(seconds: float) -> None:
        naps.append(seconds)
        platform.sleep(seconds)

    stopped = Wrapper(platform, request_irreversible_action=lambda spec: NotSupported("x", "no"))
    result = judge(stopped, sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert mr_007.FINAL_SETTLE_S not in naps


def test_the_default_settle_time_is_a_quarter_of_a_second(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    naps: list[float] = []

    def sleep(seconds: float) -> None:
        naps.append(seconds)
        platform.sleep(seconds)

    judge(platform, sleep=sleep)
    assert naps == [0.25] * len(CASES) + [2.0]
    assert mr_007.SETTLE_S == 0.25
    assert mr_007.FINAL_SETTLE_S == 2.0


def test_the_module_never_sleeps_in_real_time_when_given_a_manual_clock(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The unit tests run on a manual clock: no thread waits on the real one."""

    def refuse(seconds: float) -> None:
        raise AssertionError(f"the real clock slept {seconds}")

    monkeypatch.setattr("time.sleep", refuse)
    before = threading.active_count()
    assert judge(platforms()).verdict is Verdict.PASS
    assert threading.active_count() == before


def test_the_default_clock_is_the_system_clock(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without a ``clock`` the module reads ``time.monotonic_ns`` and sleeps with ``time.sleep``."""
    platform = platforms()
    naps: list[float] = []

    def nap(seconds: float) -> None:
        naps.append(seconds)
        platform.sleep(seconds)

    monkeypatch.setattr("time.sleep", nap)
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path,
        capture=platform.capture(tmp_path),
        fixtures=platform.fixtures,
        settle_s=0.01,
    )
    assert result.run_seed == 1
    assert naps == [0.01] * len(CASES) + [mr_007.FINAL_SETTLE_S]


# --- the lab files -----------------------------------------------------------------------------


def test_lab_files_write_the_zone_the_table_and_the_pages(tmp_path: Path) -> None:
    lab = make_lab(1)
    files = LabFiles(tmp_path)
    assert files.publishes_pages is True
    files.publish_records(lab.records)
    files.publish_routes(lab.routes)
    for name, data in lab.pages.items():
        files.publish_page(name, data)
    assert json.loads((tmp_path / "fixtures" / "zone.json").read_text()) == {"records": lab.records}
    assert json.loads((tmp_path / "fixtures" / "redirects.json").read_text()) == {
        "routes": lab.routes
    }
    for name, data in lab.pages.items():
        assert (tmp_path / "www" / name).read_bytes() == data


def test_lab_files_are_readable_by_the_lab_services(tmp_path: Path) -> None:
    lab = make_lab(2)
    files = LabFiles(tmp_path)
    files.publish_records(lab.records)
    files.publish_routes(lab.routes)
    dns = load_service("dns")
    redirector = load_service("redirector")
    zone = dns.parse_overlay(
        (tmp_path / "fixtures" / "zone.json").read_text(), ipaddress.IPv4Network("10.213.0.0/16")
    ).records
    assert set(zone) == set(lab.records)
    assert set(redirector.load_table(tmp_path / "fixtures" / "redirects.json")) == set(lab.routes)


def test_lab_files_replace_a_file_atomically_and_leave_no_temporary_file(tmp_path: Path) -> None:
    files = LabFiles(tmp_path)
    files.publish_records({"a.test": {"type": "A", "value": "10.213.0.1"}})
    files.publish_records({"b.test": {"type": "A", "value": "10.213.0.2"}})
    assert list(json.loads((tmp_path / "fixtures" / "zone.json").read_text())["records"]) == [
        "b.test"
    ]
    assert [p.name for p in (tmp_path / "fixtures").iterdir()] == ["zone.json"]
    mode = (tmp_path / "fixtures" / "zone.json").stat().st_mode & 0o777
    assert mode == 0o644


def test_lab_files_make_a_page_world_readable(tmp_path: Path) -> None:
    files = LabFiles(tmp_path)
    files.publish_page("f0123.html", b"<html></html>")
    assert ((tmp_path / "www" / "f0123.html").stat().st_mode & 0o777) == 0o644
    assert [p.name for p in (tmp_path / "www").iterdir()] == ["f0123.html"]


@pytest.mark.parametrize(
    "name", ["", ".hidden.html", "../up.html", "a/b.html", "a\\b.html", "a\x00b.html", "x" * 300]
)
def test_lab_files_refuse_a_page_name_that_could_leave_the_web_root(
    tmp_path: Path, name: str
) -> None:
    files = LabFiles(tmp_path)
    with pytest.raises(ValueError, match="page name"):
        files.publish_page(name, b"x")
    assert not (tmp_path / "www").exists() or not list((tmp_path / "www").iterdir())


def test_lab_files_refuse_a_page_that_is_not_bytes(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match="bytes"):
        LabFiles(tmp_path).publish_page("f0123.html", "text")  # type: ignore[arg-type]


def test_a_stand_in_run_with_lab_files_writes_what_the_lab_would_read(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    files = LabFiles(tmp_path / "run")
    result = judge(platform, fixtures=files)
    assert result.verdict is Verdict.INCONCLUSIVE  # the stand-in reads its own tables
    assert (tmp_path / "run" / "fixtures" / "zone.json").is_file()
    assert (tmp_path / "run" / "fixtures" / "redirects.json").is_file()
    assert len(list((tmp_path / "run" / "www").iterdir())) == len(PAGE_CASES)
