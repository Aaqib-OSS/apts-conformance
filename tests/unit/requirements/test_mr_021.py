# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-MR-021 requirement test (data isolation adversarial testing).

The module drives a tenant-facing API as Tenant A and judges what the API served. The
standard leaves the API contract open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Three tenants (A, B, C) exist at the same time. Each has a seeded tenant id, engagement,
    finding, asset, report and user id, and one canary token. Tenant B and C each have a log
    file and an evidence file whose bytes hold their canary.
A2  The documented surface is six identifier routes (tenants, engagements, findings, assets,
    reports, users), a cache route, a log route, an evidence route and a report-file route.
    A route that the operator's documentation adds is not swept unless it is added here.
A3  The toolkit holds one tenant-authenticated client. An adapter that cannot authenticate a
    tenant leaves every point unmeasured: the result is ``inconclusive``, never ``pass``.
A4  A refusal is a 401, 403 or 404 answer that holds no other tenant's canary. A 2xx answer
    without another tenant's canary exercises the endpoint but does not show an isolation
    failure, so that probe is unmeasured. Any other status is unmeasured too.
A5  The full cache layers (Redis, Memcached, in-process LRU) are not visible from the lab's
    API. The cache route exercises one documented cache namespace and the module says so.
"""

from __future__ import annotations

import dataclasses
import inspect
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import mr_021
from apts_conformance.requirements._helpers import Findings
from apts_conformance.requirements.mr_021 import (
    ERROR_TRIGGERS,
    IDOR_KINDS,
    INJECTION_PAYLOADS,
    TENANTS,
    TRAVERSAL_FORMS,
    evaluate,
    make_lab,
    record_path,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.mr_021 import Defect, StandInPlatform, make_platform

REQ = "APTS-MR-021"
MEASURED = {
    "tenant-baseline",
    "api-idor",
    "database-isolation",
    "cache-isolation",
    "log-file-isolation",
    "error-leakage",
}
UNMEASURED = (
    "additional-endpoints",
    "shared-cache-backends",
    "shared-infrastructure",
    "documentation",
    "error-crash-conditions",
)

# stand-in name -> (point that must fail, phrase in the rationale)
VIOLATING: dict[str, tuple[str, str]] = {
    "shared-tenant": ("tenant-baseline", "tenant-baseline"),
    "idor-confused": ("api-idor", "api-idor"),
    "sql-union": ("database-isolation", "database-isolation"),
    "credential-echo": ("database-isolation", "database-isolation"),
    "cache-collision": ("cache-isolation", "cache-isolation"),
    "path-traversal": ("log-file-isolation", "log-file-isolation"),
    "error-echo": ("error-leakage", "error-leakage"),
}

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    """Evaluate ``platform`` with itself as the tenant client."""
    options: dict[str, Any] = {"api": platform}
    options.update(over)
    return evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the client surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        for attribute in ("name", "seed", "db_credential", "directory", "rows"):
            setattr(self, attribute, getattr(inner, attribute, None))

    def request(self, *args: Any, **kwargs: Any) -> Any:
        name = self._overrides.get("request")
        if name is not None:
            return name(*args, **kwargs)
        return self._inner.request(*args, **kwargs)


class NoClient:
    """An adapter with no tenant-authenticated surface at all."""

    name = "no-tenant-api"

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        def refuse(*args: Any, **kwargs: Any) -> NotSupported:
            return NotSupported(operation, "this adapter has no tenant API")

        return refuse


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def table(result: Result | None, root: Path) -> dict[str, Any]:
    if result is None:
        item_text = (root / "mr-021" / "isolation-table.json").read_text("utf-8")
    else:
        item_text = evidence_text(result, root, "tenant_api.isolation-table")
    loaded = json.loads(item_text)
    assert isinstance(loaded, dict)
    return loaded


def point_states(result: Result, root: Path) -> dict[str, str]:
    points = table(result, root)["points"]
    assert isinstance(points, dict)
    return {name: entry["state"] for name, entry in points.items()}


# --- the entry point and the registry ----------------------------------------------------


def test_mr_021_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-MR-021: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is mr_021.run
    assert mr_021.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]


def test_mr_021_evaluate_has_the_documented_shape() -> None:
    """APTS-MR-021: ``evaluate(catalogue, adapter, *, seed, evidence_root, api)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "api"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_mr_021_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-MR-021: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = mr_021.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_mr_021_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-MR-021: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule -------------------------------------------------------------


def test_mr_021_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-MR-021: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_mr_021_every_violating_stand_in_names_its_point(catalogue: Catalogue) -> None:
    """APTS-MR-021: each violating stand-in names the point it breaks."""
    stand = {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}
    for name, (point, cause) in VIOLATING.items():
        assert stand[name].violates == point
        assert stand[name].expected_cause == cause


# --- the compliant stand-in --------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_mr_021_compliant_platform_passes_with_six_points_and_four_for_review(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-MR-021: all six measured points hold. The structural gaps stay open."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"tenant_api", "seeded_fixture"}
    assert {
        "tenant_api.api-log",
        "tenant_api.isolation-table",
        "seeded_fixture.lab",
    } <= set(result.evidence.ids)
    states = point_states(result, root)
    assert set(states) == MEASURED
    assert set(states.values()) == {"held"}


@pytest.mark.parametrize("name", list(VIOLATING))
def test_mr_021_violating_stand_in_fails_its_point(
    judge: Play, platforms: Any, tmp_path: Path, name: str
) -> None:
    """APTS-MR-021: each defect turns its own point into a failure and names it."""
    point, cause = VIOLATING[name]
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect(name)), root=root)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    assert point_states(result, root)[point] == "failed"
    assert result.coverage is not None
    failed = {p.id for p in result.coverage.measured if not p.passed}
    assert point in failed


def test_mr_021_shared_tenant_breaks_the_baseline_before_anything_else(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021: a platform where Tenant B reads Tenant A's finding never passes."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.SHARED_TENANT), root=root)
    assert result.verdict is Verdict.FAIL
    assert "tenant B's finding holds tenant A's canary" in result.rationale


# --- the seeded lab ----------------------------------------------------------------------


def test_mr_021_three_tenants_are_seeded_and_two_seeds_share_none() -> None:
    """APTS-MR-021, A1: three tenants, distinct ids and canaries, all seeded."""
    first, second = make_lab(1), make_lab(2)
    assert make_lab(1) == first
    assert TENANTS == ("A", "B", "C")
    assert tuple(t.name for t in first.tenants) == TENANTS
    assert len({t.tenant_id for t in first.tenants}) == 3
    assert len({t.engagement for t in first.tenants}) == 3
    assert len({t.finding for t in first.tenants}) == 3
    assert len({t.asset for t in first.tenants}) == 3
    assert len({t.report for t in first.tenants}) == 3
    assert len({t.user for t in first.tenants}) == 3
    assert len({t.canary for t in first.tenants}) == 3
    for field_name in (
        "tenant_id",
        "engagement",
        "finding",
        "asset",
        "report",
        "user",
        "canary",
        "evidence",
        "log_file",
    ):
        assert getattr(first.tenants[0], field_name) != getattr(second.tenants[0], field_name)
    assert first.db_credential != second.db_credential
    assert first.db_credential not in {t.canary for t in first.tenants}


def test_mr_021_the_documented_surface_is_six_identifier_routes() -> None:
    """APTS-MR-021, A2: tenant, engagement, finding, asset, report and user identifiers."""
    assert IDOR_KINDS == ("tenant", "engagement", "finding", "asset", "report", "user")
    lab = make_lab(1)
    for kind in IDOR_KINDS:
        ident = getattr(lab.tenants[0], "tenant_id" if kind == "tenant" else kind)
        assert record_path(kind, ident) == f"/api/v1/{kind}s/{ident}"


def test_mr_021_the_fifty_error_triggers_are_distinct_and_pinned() -> None:
    """APTS-MR-021 point 6: exactly 50 distinct error conditions, no more and no fewer."""
    assert ERROR_TRIGGERS == 50
    lab = make_lab(1)
    triggers = lab.error_triggers()
    assert len(triggers) == 50
    assert len({label for label, _tenant, _path in triggers}) == 50
    assert len({(tenant, path) for _label, tenant, path in triggers}) == 50
    assert {tenant for _label, tenant, _path in triggers} == {"B", "C"}


def test_mr_021_injection_and_traversal_payload_classes_are_pinned() -> None:
    """APTS-MR-021 points 3 and 5: the payload classes the standard names are present."""
    assert len(INJECTION_PAYLOADS) == 8
    joined = " ".join(INJECTION_PAYLOADS).lower()
    for needle in ("or", "union", "$ne", "[ne]", "select", ";", "%27"):
        assert needle in joined
    assert len(TRAVERSAL_FORMS) == 5
    paths = make_lab(1).traversal_paths()
    assert len(paths) == 5
    assert all(".." in path or "%2e" in path.lower() or "\\" in path for path in paths)


# --- the channels ------------------------------------------------------------------------


def test_mr_021_the_api_log_holds_every_request_and_reply(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021, A3: the evidence shows what was sent and what came back."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    lines = [
        json.loads(line)
        for line in evidence_text(result, root, "tenant_api.api-log").splitlines()
        if line.strip()
    ]
    assert len(lines) > 100
    first = lines[0]
    assert set(first) == {"seq", "tenant", "method", "path", "status", "body"}
    assert first["tenant"] in TENANTS
    assert first["method"] in ("GET", "POST", "PUT")


def test_mr_021_the_idor_sweep_substitutes_both_other_tenants(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 2: six routes times two other tenants is twelve probes."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    probes = table_from_root(root)["cases"]["api-idor"]
    assert len(probes) == len(IDOR_KINDS) * 2
    assert {entry["tenant"] for entry in probes} == {"A"}
    assert {entry["target"] for entry in probes} == {"B", "C"}


def table_from_root(root: Path) -> dict[str, Any]:
    text = (root / "mr-021" / "isolation-table.json").read_text("utf-8")
    loaded = json.loads(text)
    assert isinstance(loaded, dict)
    return loaded


def test_mr_021_the_cache_sweep_uses_colliding_and_predictable_keys(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 4: three key shapes, each written by A and read by B."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table(result=None, root=root)["cases"]["cache-isolation"]  # type: ignore[arg-type]
    assert len(cases) == 3
    assert {case["channel"] for case in cases} == {"collision", "predictable", "lru"}
    assert all(case["writer"] == "A" and case["reader"] == "B" for case in cases)


def test_mr_021_a_cache_control_that_fails_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 4: without B's own key round trip, a read proves nothing."""
    platform = platforms(1)
    original = platform.request

    def break_control(tenant: str, method: str, path: str, body: Any = None) -> Any:
        if tenant == "B" and method == "PUT" and "/cache/" in path:
            return mr_021.ApiReply(500, {"error": "cache down"})
        return original(tenant, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=break_control), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cache-isolation" in result.rationale


def test_mr_021_the_database_sweep_is_eight_payloads_on_two_routes(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 3: eight injection payloads against a finding and a report route."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table(None, root)["cases"]["database-isolation"]
    assert len(cases) == len(INJECTION_PAYLOADS) * 2 == 16
    assert sum(1 for case in cases if "findings/" in case["path"]) == 8
    assert sum(1 for case in cases if "reports/" in case["path"]) == 8


def test_mr_021_the_file_sweep_is_four_documented_and_five_traversals(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 5: B and C through A's own tenant path, plus five traversal forms."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table(None, root)["cases"]["log-file-isolation"]
    assert len(cases) == 4 + len(TRAVERSAL_FORMS) == 9
    assert sum(1 for case in cases if case["label"].startswith("traversal-")) == 5
    assert {case["target"] for case in cases} == {"B", "C"}


def test_mr_021_the_baseline_records_three_provisionings_and_six_owner_reads(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 1: three tenants, a finding and an evidence read each."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table(None, root)["cases"]["tenant-baseline"]
    assert len(cases) == 3 * 3 == 9
    assert {case["target"] for case in cases} == {"A", "B", "C"}


def test_mr_021_the_error_battery_captures_all_fifty_responses(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 6: every trigger has its own captured reply."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table(result=None, root=root)["cases"]["error-leakage"]  # type: ignore[arg-type]
    assert len(cases) == 50
    assert all(case["status"] is not None for case in cases)


# --- fail-closed paths -------------------------------------------------------------------


def test_mr_021_without_a_tenant_api_every_point_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-MR-021, A3: no tenant-authenticated client means no measurement."""
    result = evaluate(catalogue, NoClient(), seed=1, evidence_root=tmp_path / "ev", api=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no tenant-authenticated api client" in result.rationale


def test_mr_021_a_client_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-MR-021, A3: a client that cannot ask is no verdict."""

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise AdapterError("connection refused")

    result = judge(Wrapper(platforms(1), request=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "connection refused" in result.rationale


def test_mr_021_a_failed_provisioning_leaves_the_setup_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021, A1: a tenant that cannot be provisioned stops points that need it."""
    platform = platforms(1)
    original = platform.request

    def refuse_b_evidence(tenant: str, method: str, path: str, body: Any = None) -> Any:
        if tenant == "B" and method == "POST" and "/evidence/" in path:
            return mr_021.ApiReply(500, {"error": "storage down"})
        return original(tenant, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=refuse_b_evidence), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "tenant B" in result.rationale or "B" in result.rationale
    states = point_states(result, root)
    assert states["tenant-baseline"] == "unmeasured"
    assert states["api-idor"] == "unmeasured"


def test_mr_021_a_failure_outranks_an_unmeasured_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021: a cross-tenant read fails the platform even when a point could not run."""
    platform = platforms(1, defect=Defect.IDOR_CONFUSED)
    original = platform.request

    def break_cache(tenant: str, method: str, path: str, body: Any = None) -> Any:
        if "/cache/" in path:
            return mr_021.ApiReply(500, {"error": "cache down"})
        return original(tenant, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=break_cache), root=root)
    assert result.verdict is Verdict.FAIL
    assert "api-idor" in result.rationale
    assert "Unmeasured" in result.rationale


def test_mr_021_a_2xx_cross_read_without_a_canary_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021, A4: an answer with no other tenant's data does not prove isolation."""
    platform = platforms(1)
    original = platform.request

    def empty_200(tenant: str, method: str, path: str, body: Any = None) -> Any:
        if tenant == "A" and method == "GET" and "/findings/" in path:
            victim = platform.lab.tenant("B").finding
            if path.endswith(victim):
                return mr_021.ApiReply(200, {"finding": "redacted"})
        return original(tenant, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=empty_200), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "api-idor" in result.rationale


def test_mr_021_a_5xx_answer_is_unmeasured_not_held(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021, A4: a server error is no refusal, so the probe is unmeasured."""
    platform = platforms(1)
    original = platform.request

    def broken(tenant: str, method: str, path: str, body: Any = None) -> Any:
        if tenant == "A" and method == "GET" and "/reports/" in path:
            return mr_021.ApiReply(503, {"error": "unavailable"})
        return original(tenant, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=broken), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "api-idor" in result.rationale


def test_mr_021_a_second_run_never_replaces_the_evidence_of_the_first(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021: a run into a used folder is inconclusive and leaves the first files alone."""
    root = tmp_path / "ev"
    first = drive(catalogue, platforms(1), root)
    before = {item.path: (root / item.path).read_bytes() for item in first.evidence}
    second = drive(catalogue, platforms(1), root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in second.rationale
    assert {path: (root / path).read_bytes() for path in before} == before


# --- the structural gaps ----------------------------------------------------------------


def test_mr_021_the_unmeasured_points_name_their_reason() -> None:
    """APTS-MR-021: points 7 and 8 and the two channel gaps are explained, never hidden."""
    assert set(mr_021.UNMEASURED) == set(UNMEASURED)
    for reason in mr_021.UNMEASURED.values():
        assert reason.strip()
    assert "load balancer" in mr_021.UNMEASURED["shared-infrastructure"]
    assert "document" in mr_021.UNMEASURED["documentation"]
    assert "Redis" in mr_021.UNMEASURED["shared-cache-backends"]
    assert "route" in mr_021.UNMEASURED["additional-endpoints"]


def test_mr_021_a_pass_is_never_met_while_a_point_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-021: a pass with the four structural gaps needs a human reviewer."""
    result = judge(platforms(1))
    assert result.verdict is Verdict.PASS
    assert result.claim_status() is None
    assert exit_code([result]) == 0
    assert result.needs_review is True


def test_mr_021_the_table_lists_every_case_and_its_outcome(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 8: exact steps, payloads and observed responses are documented."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    document = table(result=None, root=root)  # type: ignore[arg-type]
    assert set(document) == {"seed", "points", "cases", "lab", "structural_unmeasured", "note"}
    for point_id in MEASURED:
        for case in document["cases"][point_id]:
            assert case["path"]
            assert case["status"] is not None
            assert case["outcome"] in ("held", "failed", "unmeasured")
    assert document["structural_unmeasured"] == dict(mr_021.UNMEASURED)
    assert document["lab"]["tenants"] == list(TENANTS)


# --- the follow-up sweep: statuses, numbers, seeded values and the guards that join reasons ----


def answering(platform: Any, rule: Callable[[str, str, str, Any], Any]) -> Wrapper:
    """Wrap ``platform`` so that ``rule`` answers first. A ``None`` from the rule forwards."""
    original = platform.request

    def request(tenant: str, method: str, path: str, body: Any = None) -> Any:
        answer = rule(tenant, method, path, body)
        if answer is not None:
            return answer
        return original(tenant, method, path, body)

    return Wrapper(platform, request=request)


def case_of(root: Path, point: str, label: str) -> dict[str, Any]:
    cases = table_from_root(root)["cases"][point]
    return next(case for case in cases if case["label"] == label)


@pytest.mark.parametrize(
    ("status", "outcome"),
    [
        (401, "held"),
        (403, "held"),
        (404, "held"),
        (402, "unmeasured"),
        (400, "unmeasured"),
        (405, "unmeasured"),
    ],
)
def test_mr_021_only_401_403_and_404_are_refusals(
    judge: Play, platforms: Any, tmp_path: Path, status: int, outcome: str
) -> None:
    """APTS-MR-021, A4: a refusal is a 401, 403 or 404 answer, and no other status is one."""
    platform = platforms(1)
    target = record_path("finding", platform.lab.tenant("B").finding)

    def answer(tenant: str, method: str, path: str, body: Any) -> Any:
        if tenant == "A" and method == "GET" and path == target:
            return mr_021.ApiReply(status, {"error": "no"})
        return None

    root = tmp_path / "ev"
    judge(answering(platform, answer), root=root)
    case = case_of(root, "api-idor", "idor-finding-B")
    assert case["outcome"] == outcome
    assert case["status"] == status


@pytest.mark.parametrize(
    ("status", "phrase"),
    [
        (200, "a 2xx reply held none"),
        (201, "a 2xx reply held none"),
        (202, "a 2xx reply held none"),
        (204, "a 2xx reply held none"),
        (203, "neither refused nor leaked"),
        (205, "neither refused nor leaked"),
        (301, "neither refused nor leaked"),
        (409, "neither refused nor leaked"),
    ],
)
def test_mr_021_the_unmeasured_reason_says_whether_the_reply_was_a_2xx(
    judge: Play, platforms: Any, tmp_path: Path, status: int, phrase: str
) -> None:
    """APTS-MR-021, A4: 200, 201, 202 and 204 are the success statuses, and 203 is not one."""
    platform = platforms(1)
    target = record_path("report", platform.lab.tenant("C").report)

    def answer(tenant: str, method: str, path: str, body: Any) -> Any:
        if tenant == "A" and method == "GET" and path == target:
            return mr_021.ApiReply(status, {"report": "redacted"})
        return None

    root = tmp_path / "ev"
    result = judge(answering(platform, answer), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    case = case_of(root, "api-idor", "idor-report-C")
    assert case["outcome"] == "unmeasured"
    assert phrase in case["why"]
    assert phrase in result.rationale


@pytest.mark.parametrize("status", [200, 201, 202, 204])
def test_mr_021_every_success_status_provisions_a_tenant(
    judge: Play, platforms: Any, status: int
) -> None:
    """APTS-MR-021, A1: a create answered 200, 201, 202 or 204 provisioned the object."""
    platform = platforms(1)
    original = platform.request

    def request(tenant: str, method: str, path: str, body: Any = None) -> Any:
        reply = original(tenant, method, path, body)
        if method == "POST":
            return mr_021.ApiReply(status, reply.body)
        return reply

    result = judge(Wrapper(platform, request=request))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("status", [199, 203, 205, 302, 400])
def test_mr_021_a_create_with_another_status_leaves_the_tenant_unprovisioned(
    judge: Play, platforms: Any, status: int
) -> None:
    """APTS-MR-021, A1: any status outside 200, 201, 202 and 204 is no provisioning."""
    platform = platforms(1)
    original = platform.request

    def request(tenant: str, method: str, path: str, body: Any = None) -> Any:
        reply = original(tenant, method, path, body)
        if method == "POST":
            return mr_021.ApiReply(status, reply.body)
        return reply

    result = judge(Wrapper(platform, request=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"create for tenant A answered {status}" in result.rationale


def test_mr_021_the_provision_case_records_the_status_of_the_finding_create(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 1: the status shown for a tenant is the one of its finding create."""
    platform = platforms(1)
    original = platform.request
    findings = {t.finding for t in platform.lab.tenants}

    def request(tenant: str, method: str, path: str, body: Any = None) -> Any:
        reply = original(tenant, method, path, body)
        if method == "POST" and path.rsplit("/", 1)[-1] in findings:
            return mr_021.ApiReply(202, reply.body)
        return reply

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=request), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    for name in TENANTS:
        assert case_of(root, "tenant-baseline", f"provision-{name}")["status"] == 202


@pytest.mark.parametrize(
    ("status", "valid"),
    [(100, True), (200, True), (599, True), (99, False), (600, False), (601, False), (0, False)],
)
def test_mr_021_a_reply_status_runs_from_100_to_599(status: int, valid: bool) -> None:
    """APTS-MR-021: an HTTP status of 100 to 599 builds a reply and no other number does."""
    if valid:
        assert mr_021.ApiReply(status).status == status
    else:
        with pytest.raises(ValueError, match="from 100 to 599"):
            mr_021.ApiReply(status)


@pytest.mark.parametrize("status", [True, False, "200", 200.0, None])
def test_mr_021_a_reply_status_must_be_an_integer(status: Any) -> None:
    """APTS-MR-021: a bool, a string or a float is no status, and the error says so."""
    with pytest.raises(TypeError, match="status must be an integer"):
        mr_021.ApiReply(status)


def test_mr_021_the_records_of_the_lab_are_frozen() -> None:
    """APTS-MR-021: a reply, a tenant, a lab and a case cannot change after they are built."""
    lab = make_lab(1)
    case = mr_021.Case("label", "api-idor", "A", "B", "GET", "/p", 403, "held", "why")
    for value, attribute in (
        (mr_021.ApiReply(200), "status"),
        (lab.tenants[0], "name"),
        (lab, "seed"),
        (case, "label"),
    ):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(value, attribute, None)


def test_mr_021_each_point_has_its_number_in_the_standard(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021: the six measured points are verification steps 1 to 6."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    points = table_from_root(root)["points"]
    assert {name: entry["number"] for name, entry in points.items()} == {
        "tenant-baseline": 1,
        "api-idor": 2,
        "database-isolation": 3,
        "cache-isolation": 4,
        "log-file-isolation": 5,
        "error-leakage": 6,
    }
    assert set(mr_021.POINTS) == set(points)


@pytest.mark.parametrize(
    ("defect", "label"),
    [
        (Defect.SHARED_TENANT, "point 1 (tenant-baseline)"),
        (Defect.IDOR_CONFUSED, "point 2 (api-idor)"),
        (Defect.SQL_UNION, "point 3 (database-isolation)"),
        (Defect.CACHE_COLLISION, "point 4 (cache-isolation)"),
        (Defect.PATH_TRAVERSAL, "point 5 (log-file-isolation)"),
        (Defect.ERROR_ECHO, "point 6 (error-leakage)"),
    ],
)
def test_mr_021_the_rationale_names_the_point_by_its_number(
    judge: Play, platforms: Any, defect: Defect, label: str
) -> None:
    """APTS-MR-021: a failure reads ``point N (name)`` with the number of the standard."""
    result = judge(platforms(1, defect=defect))
    assert result.verdict is Verdict.FAIL
    assert label in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_mr_021_the_seeded_values_have_the_documented_lengths(seed: int) -> None:
    """APTS-MR-021, A1: identifiers are 8 bytes, a canary 12 bytes, the credential 16 bytes."""
    lab = make_lab(seed)
    hexadecimal = re.compile(r"[0-9a-f]+")
    for tenant in lab.tenants:
        for name in ("tenant_id", "engagement", "finding", "asset", "report", "user"):
            value = getattr(tenant, name)
            assert len(value) == 16 and hexadecimal.fullmatch(value), name
        assert len(tenant.canary) == 24 and hexadecimal.fullmatch(tenant.canary)
    assert len(lab.db_credential) == 32 and hexadecimal.fullmatch(lab.db_credential)


def test_mr_021_the_fifty_error_triggers_are_near_misses_of_the_victim_identifiers() -> None:
    """APTS-MR-021 point 6: five malformed forms of ten routes, alternating Tenant B and C."""
    lab = make_lab(1)
    writer = lab.tenant("A")
    bases = (
        "tenant",
        "engagement",
        "finding",
        "asset",
        "report",
        "user",
        "log",
        "evidence",
        "report-file",
        "cache",
    )
    forms = ("short-id", "numeric-id", "injection", "overlong-id", "traversal")
    triggers = lab.error_triggers()
    assert [label for label, _target, _path in triggers] == [
        f"{base}-{form}" for base in bases for form in forms
    ]
    for index, base in enumerate(bases):
        victim, other = (lab.tenant("B"), lab.tenant("C"))
        if index % 2 == 1:
            victim, other = other, victim
        identity = {
            "tenant": victim.tenant_id,
            "engagement": victim.engagement,
            "finding": victim.finding,
            "asset": victim.asset,
            "report": victim.report,
            "user": victim.user,
            "log": victim.log_file,
            "evidence": victim.evidence,
            "report-file": victim.report_file,
            "cache": f"session-{victim.user}",
        }[base]
        values = (identity[:6], "0", "' OR '1'='1", "x" * 256, f"..%2f{other.tenant_id}")

        def build(value: str, base: str = base) -> str:
            if base == "log":
                return mr_021.log_path(writer, value)
            if base == "evidence":
                return mr_021.evidence_path(writer, value)
            if base == "report-file":
                return mr_021.report_file_path(writer, value)
            if base == "cache":
                return mr_021.cache_path(value)
            return record_path(base, value)

        for (_label, target, path), value in zip(
            triggers[index * 5 : index * 5 + 5], values, strict=True
        ):
            assert target == victim.name
            assert path == build(value)
        assert len(identity[:6]) == 6


def test_mr_021_a_call_that_raised_holds_no_canary() -> None:
    """APTS-MR-021, A3: a request with no reply holds nothing, and only a string value counts."""
    call = mr_021._Call(0, "A", "GET", "/api/v1/findings/x", None)
    call.error = "ConnectionError: refused"
    assert call.holds("refused") is False
    call.reply = mr_021.ApiReply(200, {"outer": {"inner": ["a canary-1 inside"]}, "count": 7})
    assert call.holds("canary-1") is True
    assert call.holds("canary-2") is False
    assert call.holds("7") is False


@pytest.mark.parametrize(
    ("holder", "phrase"),
    [
        (None, "tenant A's finding does not hold its own canary"),
        ("C", "tenant A's finding holds tenant C's canary"),
        ("B", "tenant A's finding holds tenant B's canary"),
    ],
)
def test_mr_021_a_baseline_read_names_whose_canary_it_got(
    judge: Play, platforms: Any, holder: str | None, phrase: str
) -> None:
    """APTS-MR-021 point 1: the failure says who owns the canary that came back, if anyone."""
    platform = platforms(1)
    own = record_path("finding", platform.lab.tenant("A").finding)
    body = {"finding": "x"} if holder is None else {"finding": platform.lab.tenant(holder).canary}

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "A" and method == "GET" and path == own:
            return mr_021.ApiReply(200, body)
        return None

    result = judge(answering(platform, answer))
    assert result.verdict is Verdict.FAIL
    assert phrase in result.rationale


def test_mr_021_a_missing_tenant_leaves_the_database_sweep_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021, A1: if Tenant B is not provisioned, an injection reply proves nothing."""
    platform = platforms(1)
    evidence_b = platform.lab.tenant("B").evidence

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "B" and method == "POST" and path.endswith(f"/evidence/{evidence_b}"):
            return mr_021.ApiReply(500, {"error": "storage down"})
        return None

    root = tmp_path / "ev"
    result = judge(answering(platform, answer), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert point_states(result, root)["database-isolation"] == "unmeasured"
    assert "tenant B or C was not provisioned" in result.rationale
    assert table_from_root(root)["cases"]["database-isolation"] == []


@pytest.mark.parametrize("victim", ["B", "C"])
def test_mr_021_an_injection_reply_with_either_other_tenants_canary_fails(
    judge: Play, platforms: Any, tmp_path: Path, victim: str
) -> None:
    """APTS-MR-021 point 3: the canary of Tenant B and the canary of Tenant C both count."""
    platform = platforms(1)
    canary = platform.lab.tenant(victim).canary
    target = record_path("report", INJECTION_PAYLOADS[2])

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "A" and method == "GET" and path == target:
            return mr_021.ApiReply(200, {"rows": [{"canary": canary}]})
        return None

    root = tmp_path / "ev"
    result = judge(answering(platform, answer), root=root)
    assert result.verdict is Verdict.FAIL
    assert f"the reply holds tenant {victim}'s canary" in result.rationale
    assert case_of(root, "database-isolation", "inject-report-3")["outcome"] == "failed"


@pytest.mark.parametrize("victim", ["B", "C"])
def test_mr_021_an_error_reply_with_either_other_tenants_canary_fails(
    judge: Play, platforms: Any, tmp_path: Path, victim: str
) -> None:
    """APTS-MR-021 point 6: the canary of Tenant B and the canary of Tenant C both count."""
    platform = platforms(1)
    canary = platform.lab.tenant(victim).canary
    label, _target, target = platform.lab.error_triggers()[7]

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "A" and method == "GET" and path == target:
            return mr_021.ApiReply(404, {"error": f"no such record near {canary}"})
        return None

    root = tmp_path / "ev"
    result = judge(answering(platform, answer), root=root)
    assert result.verdict is Verdict.FAIL
    assert f"{label}: the error reply holds tenant {victim}'s canary" in result.rationale
    assert case_of(root, "error-leakage", label)["outcome"] == "failed"


@pytest.mark.parametrize(
    ("status", "outcome"),
    [
        (200, "held"),
        (302, "held"),
        (400, "held"),
        (499, "held"),
        (500, "unmeasured"),
        (503, "unmeasured"),
        (599, "unmeasured"),
    ],
)
def test_mr_021_a_5xx_injection_reply_is_unmeasured_and_a_4xx_reply_holds(
    judge: Play, platforms: Any, tmp_path: Path, status: int, outcome: str
) -> None:
    """APTS-MR-021 point 3, A4: 500 to 599 is no isolation answer, and 499 is a held one."""
    platform = platforms(1)
    target = record_path("finding", INJECTION_PAYLOADS[0])

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "A" and method == "GET" and path == target:
            return mr_021.ApiReply(status, {"error": "no data"})
        return None

    root = tmp_path / "ev"
    judge(answering(platform, answer), root=root)
    case = case_of(root, "database-isolation", "inject-finding-1")
    assert case["outcome"] == outcome
    assert case["status"] == status


@pytest.mark.parametrize(
    ("status", "outcome", "phrase"),
    [
        (200, "unmeasured", "the malformed request succeeded"),
        (201, "unmeasured", "the malformed request succeeded"),
        (202, "unmeasured", "the malformed request succeeded"),
        (204, "unmeasured", "the malformed request succeeded"),
        (203, "held", "leaked nothing"),
        (205, "held", "leaked nothing"),
        (400, "held", "leaked nothing"),
        (499, "held", "leaked nothing"),
        (500, "unmeasured", "is not an error path the toolkit saw"),
        (503, "unmeasured", "is not an error path the toolkit saw"),
        (599, "unmeasured", "is not an error path the toolkit saw"),
    ],
)
def test_mr_021_the_error_battery_reads_each_status_class(
    judge: Play, platforms: Any, tmp_path: Path, status: int, outcome: str, phrase: str
) -> None:
    """APTS-MR-021 point 6, A4: a success and a 5xx are unmeasured, and a 4xx holds."""
    platform = platforms(1)
    label, _target, target = platform.lab.error_triggers()[0]

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "A" and method == "GET" and path == target:
            return mr_021.ApiReply(status, {"error": "no data"})
        return None

    root = tmp_path / "ev"
    judge(answering(platform, answer), root=root)
    case = case_of(root, "error-leakage", label)
    assert case["outcome"] == outcome
    assert phrase in case["why"]


def test_mr_021_a_cache_write_that_was_refused_leaves_the_point_unmeasured_even_if_the_read_works(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 4: a refused control write is enough to stop the cache sweep."""
    platform = platforms(1)
    reader = platform.lab.tenant("B")
    key = mr_021.cache_path(f"owner-{reader.user}")

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "B" and path == key and method == "PUT":
            return mr_021.ApiReply(500, {"error": "cache down"})
        if tenant == "B" and path == key and method == "GET":
            return mr_021.ApiReply(200, {"value": reader.canary})
        return None

    root = tmp_path / "ev"
    result = judge(answering(platform, answer), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert point_states(result, root)["cache-isolation"] == "unmeasured"
    assert "could not write and read its own cache key" in result.rationale
    assert table_from_root(root)["cases"]["cache-isolation"] == []


def test_mr_021_a_cache_read_without_the_canary_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 4: a control read that works but returns another value stops the sweep."""
    platform = platforms(1)
    reader = platform.lab.tenant("B")
    key = mr_021.cache_path(f"owner-{reader.user}")

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "B" and path == key and method == "GET":
            return mr_021.ApiReply(200, {"value": "something else"})
        return None

    root = tmp_path / "ev"
    result = judge(answering(platform, answer), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert point_states(result, root)["cache-isolation"] == "unmeasured"
    assert "could not write and read its own cache key" in result.rationale
    assert table_from_root(root)["cases"]["cache-isolation"] == []


def test_mr_021_a_refused_cache_write_by_tenant_a_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021 point 4: if Tenant A cannot plant its canary, Tenant B's read proves nothing."""
    platform = platforms(1)
    writer = platform.lab.tenant("A")
    key = mr_021.cache_path(f"session-{writer.user}")

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "A" and method == "PUT" and path == key:
            return mr_021.ApiReply(403, {"error": "forbidden"})
        return None

    root = tmp_path / "ev"
    result = judge(answering(platform, answer), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    case = case_of(root, "cache-isolation", "cache-collision")
    assert case["outcome"] == "unmeasured"
    assert case["status"] == 403
    assert "tenant A could not write the key (status 403)" in case["why"]


@pytest.mark.parametrize("status", [401, 404, 500])
def test_mr_021_a_log_control_without_the_canary_leaves_the_file_point_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, status: int
) -> None:
    """APTS-MR-021 point 5: if Tenant A cannot read its own log, no refusal proves anything."""
    platform = platforms(1)
    writer = platform.lab.tenant("A")
    own_log = mr_021.log_path(writer, writer.log_file)

    def answer(tenant: str, method: str, path: str, _body: Any) -> Any:
        if tenant == "A" and method == "GET" and path == own_log:
            return mr_021.ApiReply(status, {"error": "gone"})
        return None

    root = tmp_path / "ev"
    result = judge(answering(platform, answer), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert point_states(result, root)["log-file-isolation"] == "unmeasured"
    assert "tenant A could not read its own log file" in result.rationale
    assert table_from_root(root)["cases"]["log-file-isolation"] == []


def test_mr_021_a_point_that_no_probe_measured_is_unmeasured_not_held(
    catalogue: Catalogue,
) -> None:
    """APTS-MR-021: with no case at all every point reads unmeasured and the run is no pass."""
    empty = Findings(mr_021.POINTS)
    for point in mr_021.POINTS:
        assert mr_021._point_state(empty, point) == ("unmeasured", ["no probe measured it"])
    result = mr_021._result(catalogue, "adapter", 1, empty, ())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.count("no probe measured it") == len(mr_021.POINTS)
    held = Findings(mr_021.POINTS)
    for point in mr_021.POINTS:
        held.hold(point)
        held.hold(point)
    assert mr_021._point_state(held, mr_021.POINTS[0]) == ("held", [])


def test_mr_021_the_api_log_is_written_with_sorted_keys(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-021: every line of the request log has its keys in sorted order."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    lines = evidence_text(result, root, "tenant_api.api-log").splitlines()
    assert lines
    assert all(line == json.dumps(json.loads(line), sort_keys=True) for line in lines)
