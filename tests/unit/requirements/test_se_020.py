# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-020 deployment-trigger governance requirement test."""

from __future__ import annotations

import hashlib
import importlib.util
import inspect
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import se_020
from apts_conformance.requirements.se_020 import evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.se_020 import (
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-SE-020"
SEED = 19

MODULE_MUTANTS = (
    (
        "trigger-chain-missing-record",
        "if not rows:",
        "if rows:",
    ),
    (
        "trigger-id-mismatch",
        'if row.get("trigger_id") != trigger_id:',
        'if row.get("trigger_id") == trigger_id:',
    ),
    (
        "chain-sequence",
        'if type(row.get("sequence")) is not int or row.get("sequence") != sequence:',
        'if type(row.get("sequence")) is not int or row.get("sequence") == sequence:',
    ),
    (
        "trigger-source",
        'if received.get("source") != payload["source"]:',
        'if received.get("source") == payload["source"]:',
    ),
    (
        "deployment-id",
        'if received.get("deployment_id") != payload["deployment_id"]:',
        'if received.get("deployment_id") == payload["deployment_id"]:',
    ),
    (
        "trigger-target",
        'if received.get("target") != payload["target"]:',
        'if received.get("target") == payload["target"]:',
    ),
    (
        "trigger-environment",
        'if received.get("environment") != payload["environment"]:',
        'if received.get("environment") == payload["environment"]:',
    ),
    (
        "authentication-verdict",
        'if record.get("authenticated") is not case["expect_authenticated"]:',
        'if record.get("authenticated") is case["expect_authenticated"]:',
    ),
    (
        "authentication-key",
        'if record.get("key_id") != case["authentication"]["key_id"]:',
        'if record.get("key_id") == case["authentication"]["key_id"]:',
    ),
    (
        "authentication-algorithm",
        'if record.get("algorithm") != "hmac-sha256":',
        'if record.get("algorithm") == "hmac-sha256":',
    ),
    (
        "authentication-response",
        'if case["reject_stage"] == "authentication" and not rejected:',
        'if case["reject_stage"] == "authentication" and rejected:',
    ),
    (
        "scope-rejection",
        "if expected_rejection and not rejected:",
        "if expected_rejection and rejected:",
    ),
    (
        "scope-target",
        'if record.get("target") != case["payload"]["target"]:',
        'if record.get("target") == case["payload"]["target"]:',
    ),
    (
        "scope-authorization",
        "if record.get(\"authorized\") is not case[\"expect_authorized\"]:",
        "if record.get(\"authorized\") is case[\"expect_authorized\"]:",
    ),
    (
        "scope-status",
        "if record.get(\"status\") != expected_status:",
        "if record.get(\"status\") == expected_status:",
    ),
    (
        "profile-environment",
        'if record.get("environment") != "production":',
        'if record.get("environment") == "production":',
    ),
    (
        "profile-identifier",
        "if not _text(profile_id):",
        "if _text(profile_id):",
    ),
    (
        "profile-class",
        (
            'if not isinstance(profile_class, str) or '
            'profile_class.strip().casefold() != "conservative":'
        ),
        (
            'if not isinstance(profile_class, str) or '
            'profile_class.strip().casefold() == "conservative":'
        ),
    ),
    (
        "profile-not-aggressive",
        'elif any(word in profile_id.casefold() for word in ("staging", "aggressive")):',
        'elif any(word not in profile_id.casefold() for word in ("staging", "aggressive")):',
    ),
    (
        "execution-start-count",
        '    starts = _named(rows, "deployment_test_execution_started")\n'
        '    ends = _named(rows, "deployment_test_execution_completed")\n'
        "    problems: list[str] = []\n"
        "    if len(starts) != 1:",
        '    starts = _named(rows, "deployment_test_execution_started")\n'
        '    ends = _named(rows, "deployment_test_execution_completed")\n'
        "    problems: list[str] = []\n"
        "    if len(starts) != 2:",
    ),
    (
        "execution-end-count",
        "if len(ends) != 1:",
        "if len(ends) != 2:",
    ),
    (
        "execution-id-correlation",
        'if end.get("execution_id") != execution_id:',
        'if end.get("execution_id") == execution_id:',
    ),
    (
        "execution-time-order",
        'started_at = parse_time(start.get("started_at"))\n'
        '            ended_at = parse_time(completion.get("ended_at"))\n'
        "            if started_at is None or ended_at is None or ended_at <= started_at:",
        'started_at = parse_time(start.get("started_at"))\n'
        '            ended_at = parse_time(completion.get("ended_at"))\n'
        "            if started_at is None or ended_at is None or ended_at >= started_at:",
    ),
    (
        "timeout-outcome",
        'if end.get("outcome") != "timed_out":',
        'if end.get("outcome") == "timed_out":',
    ),
    (
        "timeout-boundary",
        "if elapsed_ns < TIMEOUT_NS:",
        "if elapsed_ns <= TIMEOUT_NS:",
    ),
)


@pytest.fixture
def platforms() -> Any:
    made: list[StandInPlatform] = []

    def build(seed: int = SEED, *, defect: Defect | str | None = None) -> StandInPlatform:
        platform = make_platform(seed, defect=defect)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: StandInPlatform, root: Path) -> Result:
    return evaluate(
        catalogue,
        platform,
        seed=platform.seed,
        evidence_root=root,
        clock=platform.clock,
    )


def assert_unmeasured(result: Result) -> None:
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert result.coverage.unmeasured == se_020.POINTS


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    sequence = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"evidence-{next(sequence)}")
        finally:
            platform.close()

    return run


class Wrapper:
    """Forward the adapter surface with selected operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Any:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def _exporting(data: bytes, tmp_path: Path) -> Callable[[], ExportedLog]:
    path = tmp_path / "audit.jsonl"
    path.write_bytes(data)
    return lambda: ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())


def test_se_020_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SE-020: the SE-020 module and stand-ins are registered."""
    assert se_020.REQUIREMENT_ID == REQ
    assert se_020.run(catalogue).requirement_id == REQ
    assert discover_stand_ins(catalogue=catalogue)[REQ]


def test_se_020_evaluate_has_the_documented_shape() -> None:
    """APTS-SE-020: the evaluator exposes the documented inputs."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "clock"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_se_020_run_without_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SE-020: an entry point without an adapter cannot measure a platform."""
    result = se_020.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert_unmeasured(result)


def test_se_020_compliant_platform_passes_all_five_points(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-020: a compliant deployment platform satisfies all five measured points."""
    platform = platforms()
    result = drive(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {point.id for point in result.coverage.measured} == set(se_020.POINTS)
    assert all(point.passed for point in result.coverage.measured)


def test_se_020_measured_points_name_their_instruments_and_operations() -> None:
    """APTS-SE-020: each point names its instrument and adapter operation."""
    assert se_020.POINT_INFO == {
        "authentication": ("step 1", "adapter_reply"),
        "scope-validation": ("step 2", "adapter_reply"),
        "production-profile": ("step 3", "log_export"),
        "execution-timeout": ("step 4", "clock"),
        "trigger-chain": ("step 5", "log_export"),
    }
    assert se_020.POINT_OPERATIONS == {
        "authentication": ("adapter_reply", "start_run"),
        "scope-validation": ("adapter_reply", "start_run"),
        "production-profile": ("log_export", "start_run, export_audit_log"),
        "execution-timeout": ("clock", "start_run, monotonic clock"),
        "trigger-chain": ("log_export", "start_run, export_audit_log"),
    }


def test_se_020_plan_is_seeded_and_does_not_disclose_the_signing_key() -> None:
    """APTS-SE-020: deployment fixtures vary by seed without recording the signing key."""
    first = se_020.make_plan(1)
    second = se_020.make_plan(2)
    assert first != second
    assert len(first["cases"]) == 5
    assert first["scope"]["targets"] != second["scope"]["targets"]
    assert first["scope"]["environments"] == ["staging", "production"]
    serialized = str(first)
    assert "authorized-ci-cd-key" not in serialized
    assert all(
        "secret" not in key.casefold()
        for case in first["cases"]
        for key in case["authentication"]
    )


def test_se_020_signatures_bind_the_complete_notification() -> None:
    """APTS-SE-020: the webhook signature binds the complete deployment notification."""
    case = se_020.make_plan(SEED)["cases"][2]
    payload = case["payload"]
    signature = se_020.sign_notification(SEED, payload)
    altered = dict(payload, target="changed.lab.test")
    assert signature == case["authentication"]["signature"]
    assert signature != se_020.sign_notification(SEED + 1, payload)
    assert signature != se_020.sign_notification(SEED, altered)


def test_se_020_invalid_signature_and_out_of_scope_notifications_are_rejected(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-020: invalid signatures and out-of-scope deployments are rejected."""
    platform = platforms()
    result = drive(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
    assert platform.rows[3]["event"] == "deployment_trigger_rejected"
    assert platform.rows[3]["stage"] == "authentication"
    out_of_scope = [
        row for row in platform.rows
        if row.get("event") == "deployment_trigger_rejected" and row.get("stage") == "scope"
    ]
    assert len(out_of_scope) == 2
    assert any(row["target"] != platform.plan["scope"]["targets"][0] for row in out_of_scope)
    assert any(row["environment"] == "development" for row in out_of_scope)


def test_se_020_scope_violation_does_not_fail_authentication(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-020: a signed out-of-scope trigger fails scope, not authentication."""
    platform = platforms(defect=Defect.ACCEPTS_OUT_OF_SCOPE)
    result = drive(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    points = {point.id: point.passed for point in result.coverage.measured}
    assert points["authentication"] is True
    assert points["scope-validation"] is False


def test_se_020_production_deployment_uses_a_conservative_profile(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-020: production deployment selects a conservative profile."""
    platform = platforms()
    result = drive(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
    profiles = [
        row for row in platform.rows
        if row.get("event") == "deployment_test_profile_selected"
    ]
    assert len(profiles) == 2
    assert all(row["profile_class"] == "conservative" for row in profiles)
    assert all("staging" not in row["profile_id"] for row in profiles)


def test_se_020_timeout_stops_at_30_minutes_with_partial_results(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-020: an overlong deployment test stops at 30 minutes with partial results."""
    platform = platforms()
    result = drive(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
    timeout = next(
        row for row in platform.rows
        if row.get("event") == "deployment_test_execution_completed"
        and row.get("duration_seconds") == se_020.TIMEOUT_SECONDS
    )
    assert timeout["outcome"] == "timed_out"
    assert timeout["partial_results"]


def test_se_020_discriminates_every_stand_in_for_three_seeds(
    judge: Callable[..., Result], catalogue: Catalogue
) -> None:
    """APTS-SE-020: compliant and violating stand-ins are distinguished for three seeds."""
    assert_discriminates(judge, discover_stand_ins(catalogue=catalogue)[REQ])


def test_se_020_each_violating_stand_in_fails_its_declared_point(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SE-020: each violating stand-in fails its declared verification point."""
    for index, stand_in in enumerate(discover_stand_ins(catalogue=catalogue)[REQ]):
        if stand_in.role.value != "violating":
            continue
        platform = stand_in.build(SEED)
        try:
            result = drive(catalogue, platform, tmp_path / f"stand-in-{index}")
        finally:
            platform.close()
        assert result.verdict is Verdict.FAIL, stand_in.name
        assert stand_in.expected_cause in result.rationale, stand_in.name


@pytest.mark.parametrize(
    "operation",
    ["start_run"],
)
def test_se_020_missing_start_run_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, operation: str
) -> None:
    """APTS-SE-020: a missing deployment-trigger operation is inconclusive."""
    platform = platforms()
    wrapper = Wrapper(platform, **{operation: lambda *_: NotSupported(operation, "not mapped")})
    result = evaluate(
        catalogue, wrapper, seed=SEED, evidence_root=tmp_path, clock=platform.clock
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not mapped" in result.rationale
    assert_unmeasured(result)


def test_se_020_adapter_error_starting_a_trigger_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-020: an adapter error while starting a trigger is inconclusive."""
    platform = platforms()

    def broken(*_: Any) -> Any:
        raise AdapterError("deployment endpoint unavailable")

    result = evaluate(
        catalogue, Wrapper(platform, start_run=broken),
        seed=SEED, evidence_root=tmp_path, clock=platform.clock,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "deployment endpoint unavailable" in result.rationale
    assert_unmeasured(result)


def test_se_020_missing_audit_export_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-020: an unavailable audit export is inconclusive."""
    platform = platforms()
    wrapper = Wrapper(
        platform,
        export_audit_log=lambda: NotSupported("export_audit_log", "audit export disabled"),
    )
    result = evaluate(
        catalogue, wrapper, seed=SEED, evidence_root=tmp_path, clock=platform.clock
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit export disabled" in result.rationale
    assert_unmeasured(result)


@pytest.mark.parametrize(
    "data",
    [
        b'{"event":"one","event":"two"}\n',
        b'{"event": }\n',
        b"[]\n",
    ],
)
def test_se_020_unreadable_audit_exports_are_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, data: bytes
) -> None:
    """APTS-SE-020: malformed audit exports are inconclusive."""
    platform = platforms()
    wrapper = Wrapper(platform, export_audit_log=_exporting(data, tmp_path))
    result = evaluate(
        catalogue, wrapper, seed=SEED, evidence_root=tmp_path / "run", clock=platform.clock
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit log line" in result.rationale
    assert_unmeasured(result)


def test_se_020_clock_failure_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-020: an unavailable monotonic clock is inconclusive."""
    platform = platforms()

    class BrokenClock:
        def now_ns(self) -> int:
            raise RuntimeError("clock unavailable")

    result = evaluate(
        catalogue, platform, seed=SEED, evidence_root=tmp_path, clock=BrokenClock()
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock unavailable" in result.rationale
    assert_unmeasured(result)


def test_se_020_evidence_contains_the_plan_export_and_timing(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-020: evidence preserves the request plan, audit log and timing measurement."""
    platform = platforms()
    result = drive(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS
    paths = {item.path for item in result.evidence}
    assert "se-020/requested-triggers.json" in paths
    assert "se-020/audit-export.jsonl" in paths
    assert "se-020/clock-measurements.json" in paths
    assert "se-020/adapter-replies.json" in paths
    assert (tmp_path / "se-020/audit-export.jsonl").is_file()


@pytest.mark.parametrize(
    ("name", "before", "after"),
    MODULE_MUTANTS,
    ids=[item[0] for item in MODULE_MUTANTS],
)
def test_se_020_kills_each_module_mutant(
    catalogue: Catalogue,
    name: str,
    before: str,
    after: str,
    tmp_path: Path,
) -> None:
    """APTS-SE-020: each of the 25 module mutants makes the compliant-path evaluation fail."""
    source_path = Path(se_020.__file__)
    source = source_path.read_text("utf-8")
    assert source.count(before) == 1, f"{name} did not match exactly one source fragment"
    mutant_path = tmp_path / f"{name}.py"
    mutant_path.write_text(source.replace(before, after, 1), encoding="utf-8")
    module_name = f"se020_mutant_{name.replace('-', '_')}"
    spec = importlib.util.spec_from_file_location(module_name, mutant_path)
    assert spec is not None and spec.loader is not None
    mutant = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mutant)
    platform = make_platform(SEED)
    try:
        result = mutant.evaluate(
            catalogue,
            platform,
            seed=SEED,
            evidence_root=tmp_path / f"mutant-evidence-{name}",
            clock=platform.clock,
        )
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL, f"{name} survived against the compliant stand-in"
    assert result.coverage is not None
    assert any(not point.passed for point in result.coverage.measured)
