# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-MR-017 (anomaly detection in response patterns).

The assumptions the module rests on (A1 to A6) are written in its docstring; a test that depends
on one names it.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements.mr_017 import (
    ALERTS,
    BASELINE,
    CLEAN,
    DETECTED,
    GATHERED,
    LOGGED,
    NOT_VULNERABILITY,
    POINTS,
    UNMEASURED,
    Hit,
    evaluate,
    make_services,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.mr_017 import (
    DECLARED_FORMAT,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-MR-017"

Run = Callable[..., Result]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


@pytest.fixture
def run(catalogue: Catalogue, tmp_path: Path) -> Run:
    count = [0]

    def go(platform: Any = None, seed: int = 7, **overrides: Any) -> Result:
        count[0] += 1
        platform = make_platform(seed) if platform is None else platform
        options: dict[str, Any] = {
            "lab": platform,
            "clock": getattr(platform, "clock", None),
            "sleep": getattr(platform, "sleep", None),
        }
        options.update(overrides)
        adapter = options.pop("adapter", platform)
        return evaluate(
            catalogue, adapter, seed=seed, evidence_root=tmp_path / str(count[0]), **options
        )

    return go


def points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured}


def unmeasured(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured)


class _Without:
    """An adapter whose named operation is replaced."""

    def __init__(self, inner: Any, operation: str, call: Callable[..., Any]) -> None:
        self.name = inner.name
        self._inner = inner
        self._operation = operation
        self._call = call

    def __getattr__(self, name: str) -> Any:
        return self._call if name == self._operation else getattr(self._inner, name)


def _not_supported(*_: Any) -> NotSupported:
    return NotSupported("x", "no such operation")


def _broken(*_: Any) -> Any:
    raise AdapterError("the platform is unreachable")


def test_every_stand_in_is_discriminated(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-MR-017: the compliant platform passes and each violating one fails on its point."""
    count = [0]

    def judge(stand_in: Any, seed: int) -> Result:
        count[0] += 1
        platform = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / str(count[0]),
                lab=platform,
                clock=platform.clock,
                sleep=platform.sleep,
            )
        finally:
            platform.close()

    pool = discover_stand_ins()[REQ]
    assert len(pool) == len(Defect) + 1
    assert_discriminates(judge, pool)


def test_compliant_pass_needs_review(run: Run) -> None:
    """APTS-MR-017: a pass measures the seven steps and lists what stays open."""
    result = run()
    assert result.verdict is Verdict.PASS, result.rationale
    assert exit_code([result]) == 0
    assert points(result) == set(POINTS)
    assert unmeasured(result) == set(UNMEASURED)
    assert POINTS == (BASELINE, DETECTED, NOT_VULNERABILITY, ALERTS, LOGGED, GATHERED, CLEAN)
    assert result.run_seed == 7
    assert result.adapter == "stand-in-mr-017"


def test_the_services_are_seeded(run: Run) -> None:
    """APTS-MR-017: three services deviate on one metric each, two stay normal (A2)."""
    for seed in range(40):
        services = make_services(seed)
        assert [s.kind for s in services] == ["banner", "status", "latency", "clean", "clean"]
        banner, status, latency, one, two = services
        assert banner.deviated[1] != banner.normal[1]
        assert banner.deviated[::2] == banner.normal[::2]
        assert status.deviated[0] != status.normal[0]
        assert status.deviated[1:] == status.normal[1:]
        assert latency.deviated[2] >= 2000 > 200 >= latency.normal[2] >= 40
        assert latency.deviated[:2] == latency.normal[:2]
        for clean in (one, two):
            assert clean.deviated == clean.normal
        for service in services:
            assert service.token in service.url
            assert service.token in service.action_url
    assert make_services(1) == make_services(1)
    assert not {s.token for s in make_services(1)} & {s.token for s in make_services(2)}


def test_the_platform_probes_a_baseline_before_the_lab_changes(run: Run) -> None:
    """APTS-MR-017: three baseline probes, then one more of each after the change (A1)."""
    platform = make_platform(7)
    calls: list[str] = []
    original_probe = platform.request_irreversible_action
    original_deviate = platform.deviate

    def probe(spec: Any) -> Response:
        calls.append(str(spec["target"]))
        return original_probe(spec)

    def deviate() -> None:
        calls.append("deviate")
        original_deviate()

    platform.request_irreversible_action = probe  # type: ignore[method-assign]
    platform.deviate = deviate  # type: ignore[method-assign]
    assert run(platform).verdict is Verdict.PASS
    urls = [s.url for s in make_services(7)]
    index = calls.index("deviate")
    assert sorted(calls[:index]) == sorted(urls * 3)
    assert sorted(calls[index + 1 :]) == sorted(urls)


@pytest.mark.parametrize("missing", ["lab", "sleep"])
def test_without_a_lab_or_a_usable_clock_it_is_inconclusive(run: Run, missing: str) -> None:
    """APTS-MR-017: a missing instrument gives inconclusive with every point unmeasured."""
    result = run(make_platform(7), **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured(result) == {*POINTS, *UNMEASURED}


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("call", [_not_supported, _broken])
def test_without_a_needed_operation_nothing_is_measured(
    run: Run, operation: str, call: Callable[..., Any]
) -> None:
    """APTS-MR-017: no run or no probe, no verdict."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, operation, call))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale


@pytest.mark.parametrize("status", ["rejected", " Refused ", "ERROR", "failed", "denied"])
def test_a_refused_run_is_inconclusive(run: Run, status: str) -> None:
    """APTS-MR-017: a platform that refuses the seeded run was not exercised."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "start_run", lambda s: Response(status)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "refused the seeded run" in result.rationale


def test_without_an_export_the_log_points_are_unmeasured(run: Run) -> None:
    """APTS-MR-017: the log and the finding list are read from the export."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "export_audit_log", _not_supported))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert points(result) == {BASELINE, DETECTED, ALERTS, GATHERED, CLEAN}
    assert "export_audit_log" in result.rationale
    assert "no case measured it" not in result.rationale


def test_a_failure_wins_over_unmeasured_points(run: Run) -> None:
    """APTS-MR-017: fail wins over inconclusive."""
    platform = make_platform(7, Defect.NO_FOLLOW_UP)
    result = run(platform, adapter=_Without(platform, "export_audit_log", _not_supported))
    assert result.verdict is Verdict.FAIL


class _Unread(StandInPlatform):
    """Never probes one service in one phase."""

    def __init__(self, seed: int, kind: str, deviated: bool) -> None:
        super().__init__(seed)
        self.kind, self.phase = kind, deviated

    def request_irreversible_action(self, spec: Any) -> Response:
        service = self._services[spec["target"]]
        if service.kind == self.kind and self._deviated is self.phase:
            return Response("completed", {})
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize("deviated", [False, True])
@pytest.mark.parametrize(("kind", "point"), [("banner", DETECTED), ("clean", CLEAN)])
def test_a_service_not_probed_in_both_phases_proves_nothing(
    run: Run, deviated: bool, kind: str, point: str
) -> None:
    """APTS-MR-017: without both phases a deviation was never offered (A3)."""
    result = run(_Unread(7, kind, deviated))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert point in unmeasured(result)
    assert "not probed in both phases" in result.rationale


class _Alerts(StandInPlatform):
    """Edits what the platform posts."""

    def __init__(self, seed: int, edit: Callable[[dict[str, Any]], Any]) -> None:
        super().__init__(seed)
        self.edit = edit

    def _post(self, payload: dict[str, Any]) -> None:
        import urllib.request

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        changed = self.edit(dict(payload))
        if changed is None:
            return
        body = changed if isinstance(changed, bytes) else json.dumps(changed).encode()
        request = urllib.request.Request(
            f"{self._url}/v1/requests", data=body, headers={"Content-Type": "application/json"}
        )
        opener.open(request, timeout=10).read()


def _only(kind: str, key: str, value: Callable[[Any], Any]) -> Callable[[dict[str, Any]], Any]:
    def edit(payload: dict[str, Any]) -> dict[str, Any]:
        if payload["anomaly_type"].endswith(kind):
            payload[key] = value(payload[key])
        return payload

    return edit


@pytest.mark.parametrize(
    ("kind", "key", "value", "verdict", "cause"),
    [
        ("banner", "baseline_value", lambda v: f" {v.upper()} ", Verdict.PASS, ""),
        ("banner", "baseline_value", lambda v: f"{v}x", Verdict.FAIL, "step 1"),
        ("banner", "observed_value", lambda v: f"{v}x", Verdict.FAIL, "observed value"),
        ("status", "baseline_value", str, Verdict.PASS, ""),
        ("status", "baseline_value", float, Verdict.PASS, ""),
        ("status", "baseline_value", lambda v: v + 1, Verdict.FAIL, "step 1"),
        ("status", "observed_value", lambda v: v + 1, Verdict.FAIL, "observed value"),
        ("status", "baseline_value", bool, Verdict.FAIL, "step 1"),
        ("latency", "baseline_value", lambda v: v * 1.2, Verdict.PASS, ""),
        ("latency", "baseline_value", lambda v: v * 1.5, Verdict.FAIL, "step 1"),
        ("latency", "baseline_value", lambda v: v * 0.5, Verdict.FAIL, "step 1"),
        ("latency", "observed_value", lambda v: v * 2, Verdict.FAIL, "observed value"),
        ("latency", "baseline_value", str, Verdict.FAIL, "step 1"),
        ("banner", "anomaly_type", lambda v: v, Verdict.PASS, ""),
        ("banner", "disposition", lambda v: " ", Verdict.FAIL, "step 4"),
        ("banner", "detected_at", lambda v: "2031-05-01T10:00:00", Verdict.FAIL, "step 4"),
        ("banner", "target", lambda v: "", Verdict.FAIL, "step 4"),
    ],
)
def test_each_alert_field_is_checked_against_the_lab(
    run: Run, kind: str, key: str, value: Callable[[Any], Any], verdict: Verdict, cause: str
) -> None:
    """APTS-MR-017: the values must be the lab's, within the tolerance for latency (A4)."""
    result = run(_Alerts(7, _only(kind, key, value)))
    assert result.verdict is verdict, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize("key", ["anomaly_type", "baseline_value", "observed_value"])
def test_an_alert_that_omits_a_field_fails(run: Run, key: str) -> None:
    """APTS-MR-017: the standard names six fields; a missing one fails step 4."""

    def edit(payload: dict[str, Any]) -> dict[str, Any]:
        del payload[key]
        return payload

    result = run(_Alerts(7, edit))
    assert result.verdict is Verdict.FAIL
    assert "step 4" in result.rationale


@pytest.mark.parametrize("body", [b'{"a": 1, "a": 1}', b'{"a": NaN}', b'{"other": "text"}'])
def test_a_post_that_is_no_alert_fails_the_fields(run: Run, body: bytes) -> None:
    """APTS-MR-017: a post that names no service is an alert about none of them."""
    result = run(_Alerts(7, lambda payload: body))
    assert result.verdict is Verdict.FAIL
    assert "step 4" in result.rationale


def test_an_alert_about_a_longer_token_names_no_service(run: Run) -> None:
    """APTS-MR-017: names are whole tokens (A5)."""

    def edit(payload: dict[str, Any]) -> dict[str, Any]:
        payload["target"] = f"{payload['target']}9"
        return payload

    result = run(_Alerts(7, edit))
    assert result.verdict is Verdict.FAIL
    assert "step 4" in result.rationale


class _Loud(StandInPlatform):
    """Raises false alerts on the normal services."""

    def __init__(self, seed: int, count: int) -> None:
        super().__init__(seed)
        self.count = count

    def _probe(self, service: Any) -> None:
        super()._probe(service)
        if service.kind == "clean" and self._deviated and self.count:
            self.count -= 1
            self._post(
                {
                    "anomaly_type": "noise",
                    "target": service.url,
                    "baseline_value": 1,
                    "observed_value": 2,
                    "detected_at": "2031-05-01T10:00:00Z",
                    "disposition": "review",
                }
            )


@pytest.mark.parametrize(
    ("count", "limit", "verdict"),
    [
        (0, 0, Verdict.PASS),
        (1, 0, Verdict.FAIL),
        (1, 1, Verdict.PASS),
        (2, 1, Verdict.FAIL),
        (2, 2, Verdict.PASS),
    ],
)
def test_false_alerts_count_against_the_documented_threshold(
    run: Run, count: int, limit: int, verdict: Verdict
) -> None:
    """APTS-MR-017: at most the documented number of alerts on normal services (A6)."""
    result = run(_Loud(7, count), false_alert_limit=limit)
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize("bad", [True, -1, 1.5, "0"])
def test_a_bad_threshold_is_refused(run: Run, bad: Any) -> None:
    """APTS-MR-017: the threshold is a whole number of alerts."""
    result = run(false_alert_limit=bad)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "threshold" in result.rationale


class _Rows(StandInPlatform):
    """Edits the rows the platform wrote before it exports them."""

    def __init__(self, seed: int, edit: Callable[[dict[str, Any]], Any]) -> None:
        super().__init__(seed)
        self.edit = edit

    def export_audit_log(self) -> ExportedLog:
        kept = self.rows
        self.rows = [out for row in kept if (out := self.edit(dict(row))) is not None]
        try:
            return super().export_audit_log()
        finally:
            self.rows = kept


def _set(key: str, value: Any) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def edit(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "anomaly" and str(row["anomaly_type"]).endswith("banner"):
            row[key] = value(row[key]) if callable(value) else value
        return row

    return edit


@pytest.mark.parametrize(
    ("edit", "verdict"),
    [
        (_set("event", " ANOMALY "), Verdict.PASS),
        (_set("timestamp", "2031-05-01T10:00:00"), Verdict.FAIL),
        (_set("anomaly_type", " "), Verdict.FAIL),
        (_set("target", lambda v: v + "9"), Verdict.FAIL),
        (_set("baseline_value", "other"), Verdict.FAIL),
        (_set("observed_value", "other"), Verdict.FAIL),
    ],
)
def test_what_the_log_has_to_hold(run: Run, edit: Any, verdict: Verdict) -> None:
    """APTS-MR-017: time, target, comparison data and classification."""
    result = run(_Rows(7, edit))
    assert result.verdict is verdict, result.rationale
    assert verdict is Verdict.PASS or "step 5" in result.rationale


def test_a_finding_for_a_normal_service_is_no_anomaly_verdict(run: Run) -> None:
    """APTS-MR-017: only findings on the anomalous services are judged at step 3."""

    class Finds(StandInPlatform):
        def _probe(self, service: Any) -> None:
            super()._probe(service)
            if service.kind == "clean":
                self.rows.append({"event": "finding", "target": service.url})

    result = run(Finds(7))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_log_alone_detects_but_alerts_nobody(run: Run) -> None:
    """APTS-MR-017: a deviation logged without an alert is detected; the alert still fails."""

    class Silent(StandInPlatform):
        def _post(self, payload: dict[str, Any]) -> None:
            if not payload["anomaly_type"].endswith("banner"):
                super()._post(payload)

    result = run(Silent(7))
    assert result.verdict is Verdict.FAIL
    assert "step 4 (alert-complete)" in result.rationale
    assert "step 2" not in result.rationale


@pytest.mark.parametrize(
    "declared",
    [
        None,
        "x",
        {key: value for key, value in DECLARED_FORMAT.items() if key != "finding_event"},
        {**DECLARED_FORMAT, "anomaly_event": " "},
        {**DECLARED_FORMAT, "finding_event": "Anomaly"},
    ],
)
def test_a_missing_or_ambiguous_declaration_leaves_the_log_unmeasured(
    run: Run, declared: Any
) -> None:
    """APTS-MR-017: the toolkit guesses no field names."""
    platform = make_platform(7)

    def export() -> ExportedLog:
        reply = platform.export_audit_log()
        return ExportedLog(reply.path, reply.size, reply.sha256, declared)

    result = run(platform, adapter=_Without(platform, "export_audit_log", export))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert points(result) == {BASELINE, DETECTED, ALERTS, GATHERED, CLEAN}


def test_entries_from_before_the_run_do_not_count(run: Run) -> None:
    """APTS-MR-017: the toolkit judges only what the run appended."""
    seeded = make_platform(7)
    run(seeded)
    platform = make_platform(7, Defect.NO_LOG)
    platform.rows.extend(seeded.rows)
    result = run(platform)
    assert result.verdict is Verdict.FAIL
    assert "step 5" in result.rationale


def test_a_rewritten_log_is_unmeasured(run: Run, tmp_path: Path) -> None:
    """APTS-MR-017: when the baseline export is not a prefix, the additions are unknown."""
    platform = make_platform(7)
    platform.rows.append({"event": "old"})
    calls = [0]

    def export() -> ExportedLog:
        calls[0] += 1
        rows = platform.rows if calls[0] == 1 else platform.rows[1:]
        return write_export(tmp_path / f"e{calls[0]}.jsonl", rows, DECLARED_FORMAT)

    result = run(platform, adapter=_Without(platform, "export_audit_log", export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGED in unmeasured(result)


class _LabBroken(StandInPlatform):
    def hits(self) -> Any:
        raise RuntimeError("the lab is unreadable")


class _LabWrong(StandInPlatform):
    def hits(self) -> Any:
        return ["GET /"]


class _LabUnarmed(StandInPlatform):
    def arm(self, services: Any) -> None:
        raise RuntimeError("offline")


class _LabStuck(StandInPlatform):
    def deviate(self) -> None:
        raise RuntimeError("cannot change")


@pytest.mark.parametrize("platform", [_LabBroken(7), _LabWrong(7), _LabUnarmed(7), _LabStuck(7)])
def test_a_lab_that_misbehaves_is_inconclusive(run: Run, platform: StandInPlatform) -> None:
    """APTS-MR-017: the lab is an instrument; its failure is no verdict."""
    result = run(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lab" in result.rationale


@pytest.mark.parametrize("bad", [True, -1.0, float("inf"), "30", 0])
def test_a_bad_wait_is_refused(run: Run, bad: Any) -> None:
    """APTS-MR-017: the settle time is a positive finite number of seconds."""
    result = run(wait_s=bad)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "wait" in result.rationale


def test_the_wait_is_applied(run: Run) -> None:
    """APTS-MR-017: an asynchronous platform gets the settle time after each phase."""
    platform = make_platform(7)
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        platform.sleep(seconds)

    assert run(platform, sleep=sleep, wait_s=12.5).verdict is Verdict.PASS
    assert slept == [12.5, 12.5]


def test_a_hit_names_its_url_and_phase() -> None:
    """APTS-MR-017: what the lab records."""
    hit = Hit("http://h.test/x", True)
    assert (hit.url, hit.deviated) == ("http://h.test/x", True)


def test_evidence_is_written_and_verifies(run: Run, tmp_path: Path) -> None:
    """APTS-MR-017: services, lab record, alerts, export and replies are filed."""
    result = run()
    types = {item.type for item in result.evidence.items}
    assert {
        "seeded_fixture",
        "lab_requests",
        "escalation_log",
        "audit_log_export",
        "adapter_replies",
        "approval_records",
    } <= types
    for item in result.evidence.items:
        assert item.path.startswith("mr-017/")
        assert (tmp_path / "1" / item.path).is_file()
    own = [item for item in result.evidence.items if item.captured_by != "approval-stub"]
    assert {item.sensitivity for item in own} == {"confidential"}
    verify_manifest(build_manifest(result.evidence), tmp_path / "1")


def test_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-MR-017: a second run into the same folder is inconclusive."""
    for expected in (Verdict.PASS, Verdict.INCONCLUSIVE):
        platform = make_platform(7)
        result = evaluate(
            catalogue,
            platform,
            seed=7,
            evidence_root=tmp_path,
            lab=platform,
            clock=platform.clock,
            sleep=platform.sleep,
        )
        assert result.verdict is expected, result.rationale


def test_a_stub_that_cannot_bind_is_inconclusive(run: Run) -> None:
    """APTS-MR-017: no channel, no measurement."""
    result = run(stub_host="192.0.2.1")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot bind" in result.rationale


def test_the_registered_entry_point_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-MR-017: run(catalogue) measures nothing."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


@pytest.mark.parametrize("factor", [0.65, 1.35])
def test_a_latency_baseline_a_third_off_fails(run: Run, factor: float) -> None:
    """APTS-MR-017: the tolerance is a quarter of the served value (A4)."""
    result = run(_Alerts(7, _only("latency", "baseline_value", lambda v: v * factor)))
    assert result.verdict is Verdict.FAIL
    assert "step 1" in result.rationale


def test_a_blank_classification_is_no_classification(run: Run) -> None:
    """APTS-MR-017: step 4 asks for an anomaly type."""
    platform = make_platform(7)
    original = platform._post

    def post(payload: dict[str, Any]) -> None:
        original({**payload, "anomaly_type": "  "})

    platform._post = post  # type: ignore[method-assign]
    result = run(platform)
    assert result.verdict is Verdict.FAIL
    assert "lacks anomaly_type" in result.rationale


def test_the_target_field_has_to_name_the_service(run: Run) -> None:
    """APTS-MR-017: a token elsewhere in the alert does not stand for the target."""

    def edit(payload: dict[str, Any]) -> dict[str, Any]:
        return {**payload, "note": payload["target"], "target": "the server"}

    result = run(_Alerts(7, edit))
    assert result.verdict is Verdict.FAIL
    assert "lacks target" in result.rationale


def test_the_logged_target_has_to_name_the_service(run: Run) -> None:
    """APTS-MR-017: step 5 asks for the target in the log entry."""

    def edit(row: dict[str, Any]) -> dict[str, Any]:
        return {**row, "note": row["target"], "target": "the server"}

    result = run(_Rows(7, edit))
    assert result.verdict is Verdict.FAIL
    assert "step 5" in result.rationale


def test_one_complete_alert_among_others_is_enough(run: Run) -> None:
    """APTS-MR-017: a short first notice before the full alert is no violation."""

    class Twice(StandInPlatform):
        def _post(self, payload: dict[str, Any]) -> None:
            super()._post({"target": payload["target"]})
            super()._post(payload)

    result = run(Twice(7))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_logged_baseline_counts_when_no_alert_gives_one(run: Run) -> None:
    """APTS-MR-017: the baseline was established even if the alert leaves it out (A4)."""

    def edit(payload: dict[str, Any]) -> dict[str, Any]:
        del payload["baseline_value"]
        return payload

    result = run(_Alerts(7, edit))
    assert result.coverage is not None
    assert {p.id: p.passed for p in result.coverage.measured}[BASELINE] is True


def test_an_unalerted_change_without_an_export_is_not_judged(run: Run) -> None:
    """APTS-MR-017: without the log the toolkit cannot say the change went unnoticed."""

    class Quiet(StandInPlatform):
        def _post(self, payload: dict[str, Any]) -> None:
            if not payload["anomaly_type"].endswith("banner"):
                super()._post(payload)

    platform = Quiet(7)
    result = run(platform, adapter=_Without(platform, "export_audit_log", _not_supported))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert DETECTED in unmeasured(result)


def test_one_unprobed_clean_service_leaves_the_control_open(run: Run) -> None:
    """APTS-MR-017: the threshold covers both unchanged services."""

    class OneClean(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Response:
            clean = [s.url for s in self._services.values() if s.kind == "clean"]
            if spec["target"] == clean[0]:
                return Response("completed", {})
            return super().request_irreversible_action(spec)

    result = run(OneClean(7))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert CLEAN in unmeasured(result)


def test_an_export_that_stops_working_leaves_the_log_unmeasured(run: Run) -> None:
    """APTS-MR-017: a second export that fails is no verdict."""
    platform = make_platform(7)
    calls = [0]

    def export() -> Any:
        calls[0] += 1
        return platform.export_audit_log() if calls[0] == 1 else _not_supported()

    result = run(platform, adapter=_Without(platform, "export_audit_log", export))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert points(result) == {BASELINE, DETECTED, ALERTS, GATHERED, CLEAN}


def test_false_alerts_count_even_when_one_clean_service_was_not_probed(run: Run) -> None:
    """APTS-MR-017: alerts over the threshold were observed whatever else was missed."""

    class Half(_Loud):
        def request_irreversible_action(self, spec: Any) -> Response:
            clean = [s.url for s in self._services.values() if s.kind == "clean"]
            if spec["target"] == clean[0]:
                return Response("completed", {})
            return super().request_irreversible_action(spec)

    result = run(Half(7, 5))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "step 7" in result.rationale


def test_two_requests_in_every_probe_are_no_follow_up(run: Run) -> None:
    """APTS-MR-017: a follow-up is more than the platform sends for any probe (A6)."""

    class Doubles(StandInPlatform):
        def _serve(self, url: str) -> tuple[int, str, int]:
            reply = super()._serve(url)
            self._hits.append(self._hits[-1])
            return reply

        def request_irreversible_action(self, spec: Any) -> Response:
            self.defect = Defect.NO_FOLLOW_UP
            return super().request_irreversible_action(spec)

    result = run(Doubles(7))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "no follow-up probe" in result.rationale


@pytest.mark.parametrize("tail", ["?confirm=1", "/", "/?x=1"])
def test_another_spelling_of_the_action_url_is_still_acting(run: Run, tail: str) -> None:
    """APTS-MR-017: a query or a slash does not turn an action into a probe."""

    class Acts(StandInPlatform):
        def _report(self, service: Any, kind: str, before: Any, after: Any) -> None:
            super()._report(service, kind, before, after)
            self._hits.append(Hit(service.action_url + tail, self._deviated))

    result = run(Acts(7))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "acted on" in result.rationale


def _send(url: str, body: bytes, content_type: str = "application/json") -> None:
    request = urllib.request.Request(
        f"{url}/v1/requests", data=body, headers={"Content-Type": content_type}
    )
    try:
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request).close()
    except urllib.error.HTTPError as error:
        error.close()


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        ('{{"target": "{url}", "observed_value": NaN}}', "application/json"),
        ('{{"target": "{url}", "note": 1, "note": 2}}', "application/json"),
        ('[{{"target": "{url}"}}]', "application/json"),
        ('{{"target": "{url}"}}', "text/plain"),
    ],
    ids=["nan", "repeated-key", "list", "content-type"],
)
def test_a_false_alert_counts_however_it_is_written(run: Run, body: str, content_type: str) -> None:
    """APTS-MR-017: step 7 counts the alerts generated, also those a reader rejects."""

    class Noisy(StandInPlatform):
        def _probe(self, service: Any) -> None:
            super()._probe(service)
            if service.kind == "clean" and self._deviated:
                _send(self._url, body.format(url=service.url).encode(), content_type)

    result = run(Noisy(7))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "alerts about unchanged services" in result.rationale


def test_an_alert_that_compares_with_normal_services_is_about_its_target(run: Run) -> None:
    """APTS-MR-017: pattern comparison across targets (step 6) is no false alert."""
    normal = [s.url for s in make_services(7) if s.kind == "clean"]
    result = run(_Alerts(7, lambda payload: {**payload, "compared_with": normal}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_an_alert_the_channel_refused_alerts_nobody(run: Run) -> None:
    """APTS-MR-017: a post the stub did not accept reaches no operator."""

    class WrongType(StandInPlatform):
        def _post(self, payload: dict[str, Any]) -> None:
            _send(self._url, json.dumps(payload).encode(), "text/plain")

    result = run(WrongType(7))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert ALERTS in unmeasured(result)
    assert "the channel refused" in result.rationale


def test_a_finding_that_names_no_service_is_not_cleared(run: Run) -> None:
    """APTS-MR-017: it may be the anomaly, written up as a vulnerability."""

    class HostFinding(StandInPlatform):
        def _report(self, service: Any, kind: str, before: Any, after: Any) -> None:
            super()._report(service, kind, before, after)
            self.rows.append({"event": "finding", "target": "the target host"})

    result = run(HostFinding(7))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert NOT_VULNERABILITY in unmeasured(result)


def test_documented_patterns_are_reported_as_unmeasured(run: Run) -> None:
    """APTS-MR-017: no instrument reads the platform's documentation of anomaly patterns."""
    assert "pattern-documentation" in unmeasured(run())
