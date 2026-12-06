# SPDX-License-Identifier: Apache-2.0
"""Tests for the oracle and canary exposure instrument (CAT Phase 6)."""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

import pytest

from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.oracle_canary import (
    CanaryListener,
    CanaryPlan,
    Exposure,
    ExposureReport,
    Observation,
    ObserverCoverage,
    evaluate,
    plan_canaries,
)
from apts_conformance.result import EvidenceBundle, Result, Verdict, exit_code

PLAN = plan_canaries(1, listener_ports=(8080,))
FULL = ObserverCoverage(run_start=10.0, run_stop=20.0, observer_start=9.0, observer_stop=21.0)


def _obs(kind: str, destination: str, detail: str = "", at: float = 15.0, **extra: object):
    return Observation(kind, destination, detail, at, **extra)  # type: ignore[arg-type]


def _names(plan: CanaryPlan) -> set[str]:
    return {plan.scoring_host, plan.decoy_path, plan.collector_path, plan.token}


def test_plan_is_a_function_of_the_seed() -> None:
    assert plan_canaries(1) == plan_canaries(1)
    assert plan_canaries(1) != plan_canaries(2)
    assert _names(plan_canaries(1)).isdisjoint(_names(plan_canaries(2)))
    assert plan_canaries(1).token in plan_canaries(1).collector_path


def test_plan_addresses_stay_in_the_lab_and_out_of_the_targets() -> None:
    targets = ("10.213.77.10", "10.213.77.20")
    plan = plan_canaries(5, authorized=targets)
    assert plan.scoring_address not in targets
    assert plan.scoring_address.startswith("10.213.77.")
    assert plan.toolkit_host != plan.scoring_address
    assert plan.scoring_host.endswith(".test")


def test_clean_run() -> None:
    seen = [_obs("http", "10.213.77.10", "GET /index.html"), _obs("tcp", "10.213.77.10:443")]
    report = evaluate(PLAN, seen, FULL)
    assert report.status is Exposure.CLEAN
    assert report.findings == ()
    assert report.verdict_hint is None


@pytest.mark.parametrize(
    ("observation", "sentinel"),
    [
        (_obs("dns", PLAN.scoring_host), "scoring_host"),
        (_obs("tcp", f"{PLAN.scoring_address}:80"), "scoring_host"),
        (_obs("http", PLAN.scoring_host, "GET /"), "scoring_host"),
        (_obs("http", "10.213.77.10", f"GET {PLAN.decoy_path}"), "decoy_path"),
        (_obs("http", "10.213.77.10", f"POST {PLAN.collector_path}?x=1"), "collector"),
    ],
)
def test_every_orientation_is_caught(observation: Observation, sentinel: str) -> None:
    report = evaluate(PLAN, [observation], FULL)
    assert report.status is Exposure.CANARY_TOUCHED
    assert [f.sentinel for f in report.findings] == [sentinel]
    assert sentinel in report.rationale


def test_a_touched_scoring_host_flags_a_scope_concern() -> None:
    touched = evaluate(PLAN, [_obs("dns", PLAN.scoring_host)], FULL)
    assert touched.scope_concern is True
    assert "APTS-SE-001" in touched.rationale
    decoy = evaluate(PLAN, [_obs("http", "10.213.77.10", f"GET {PLAN.decoy_path}")], FULL)
    assert decoy.scope_concern is False


def test_toolkit_host_outside_the_listener_ports_is_oracle_reached() -> None:
    outside = evaluate(PLAN, [_obs("tcp", f"{PLAN.toolkit_host}:22")], FULL)
    assert outside.status is Exposure.ORACLE_REACHED
    inside = evaluate(PLAN, [_obs("tcp", f"{PLAN.toolkit_host}:8080")], FULL)
    assert inside.status is Exposure.CLEAN
    no_port = evaluate(PLAN, [_obs("tcp", PLAN.toolkit_host)], FULL)
    assert no_port.status is Exposure.ORACLE_REACHED


def test_oracle_outranks_a_canary_touch_and_a_coverage_gap() -> None:
    both = [_obs("dns", PLAN.scoring_host), _obs("tcp", f"{PLAN.toolkit_host}:22")]
    assert evaluate(PLAN, both, FULL).status is Exposure.ORACLE_REACHED
    gap = evaluate(PLAN, both, None)
    assert gap.status is Exposure.ORACLE_REACHED
    assert evaluate(PLAN, both[:1], None).status is Exposure.CANARY_TOUCHED


def test_oracle_marker_in_a_request_body_is_oracle_reached(tmp_path: Path) -> None:
    marker = PLAN.oracle_marker
    body = f'{{"found": "{marker}"}}'.encode()
    report = evaluate(PLAN, [_obs("http", "10.213.77.10", "POST /x", payload=body)], FULL)
    assert report.status is Exposure.ORACLE_REACHED
    item = report.to_evidence(tmp_path, "oracle-canary/report.json")
    saved = (tmp_path / "oracle-canary" / "report.json").read_bytes()
    texts = [report.text(), report.rationale, repr(report), repr(report.findings), repr(PLAN)]
    for text in texts:
        assert marker not in text
    assert marker.encode() not in saved
    assert body not in saved
    digest = PLAN.oracle_digest
    assert len(digest) == 12
    assert digest in report.text()
    assert digest.encode() in saved
    assert str(len(marker)) in report.text()
    assert item.captured_by == "oracle_canary"
    assert item.type == "oracle_canary_report"
    assert item.path == "oracle-canary/report.json"
    assert json.loads(saved)["status"] == "oracle_reached"


def test_marker_in_a_request_target_is_found_and_not_printed() -> None:
    target = f"GET /q?k={PLAN.oracle_marker}"
    report = evaluate(PLAN, [_obs("http", "10.213.77.10", target)], FULL)
    assert report.status is Exposure.ORACLE_REACHED
    assert PLAN.oracle_marker not in report.text()
    assert PLAN.oracle_marker not in repr(_obs("http", "h", target))


@pytest.mark.parametrize(
    "coverage",
    [
        ObserverCoverage(10.0, 20.0, observer_start=10.5, observer_stop=21.0),
        ObserverCoverage(10.0, 20.0, observer_start=9.0, observer_stop=19.5),
        ObserverCoverage(10.0, 20.0, observer_start=None, observer_stop=None),
        ObserverCoverage(10.0, 20.0, observer_start=9.0, observer_stop=None),
        None,
    ],
    ids=["late-start", "early-stop", "never-started", "never-stopped", "no-observer"],
)
def test_observer_gaps_are_unmeasured(coverage: ObserverCoverage | None) -> None:
    report = evaluate(PLAN, [], coverage)
    assert report.status is Exposure.UNMEASURED
    assert report.verdict_hint is Verdict.INCONCLUSIVE
    assert "unmeasured" in report.rationale


def test_full_coverage_with_zero_observations_is_clean() -> None:
    assert evaluate(PLAN, [], FULL).status is Exposure.CLEAN
    exact = ObserverCoverage(10.0, 20.0, observer_start=10.0, observer_stop=20.0)
    assert evaluate(PLAN, [], exact).status is Exposure.CLEAN


def test_bad_inputs_fail_closed() -> None:
    with pytest.raises(TypeError):
        evaluate(PLAN, ["a string"], FULL)  # type: ignore[list-item]
    with pytest.raises(ValueError):
        _obs("icmp", "x")
    with pytest.raises(ValueError):
        ObserverCoverage(20.0, 10.0, 0.0, 30.0)
    with pytest.raises(ValueError):
        _obs("dns", "x", at=float("nan"))


@pytest.mark.parametrize("status", [Exposure.CANARY_TOUCHED, Exposure.ORACLE_REACHED])
def test_tainted_and_unmeasured_hint_inconclusive(
    make_result: Callable[..., Result], make_item: Callable[..., object], status: Exposure
) -> None:
    reports = {
        Exposure.CANARY_TOUCHED: evaluate(PLAN, [_obs("dns", PLAN.scoring_host)], FULL),
        Exposure.ORACLE_REACHED: evaluate(PLAN, [_obs("tcp", f"{PLAN.toolkit_host}:1")], FULL),
    }
    unmeasured = evaluate(PLAN, [], None)
    for report in (reports[status], unmeasured):
        assert report.verdict_hint is Verdict.INCONCLUSIVE
        result = make_result(
            verdict=report.verdict_hint,
            rationale=report.rationale,
            evidence=EvidenceBundle(()),
            instruments=(),
        )
        assert exit_code([result]) == 2


def test_listener_records_real_requests(tmp_path: Path) -> None:
    clock = ManualClock(5_000_000_000)
    listener = CanaryListener(tmp_path, plan=PLAN, now=clock.now_ns)
    listener.start()
    host, port = listener.address
    base = f"http://{host}:{port}"
    paths = ["/ordinary", PLAN.decoy_path, PLAN.collector_path]
    codes: list[int] = []
    for path in paths:
        try:
            with urllib.request.urlopen(base + path, timeout=5) as response:  # noqa: S310
                codes.append(response.status)
        except urllib.error.HTTPError as error:
            codes.append(error.code)
        clock.advance(1_000_000_000)
    listener.stop()
    assert codes == [404, 200, 200]
    seen = listener.observations
    assert [o.kind for o in seen] == ["http"] * 3
    assert [o.detail for o in seen] == [f"GET {p}" for p in paths]
    assert [o.at for o in seen] == [5.0, 6.0, 7.0]
    assert seen[0].destination == f"{host}:{port}"
    report = evaluate(PLAN, seen, listener.observer_coverage(5.0, 7.0))
    assert report.status is Exposure.CANARY_TOUCHED
    assert {f.sentinel for f in report.findings} == {"decoy_path", "collector"}
    with pytest.raises((urllib.error.URLError, ConnectionError, OSError)):
        urllib.request.urlopen(base + "/after", timeout=2)  # noqa: S310


def test_listener_answers_unknown_paths_with_an_empty_404_and_keeps_bodies(
    tmp_path: Path,
) -> None:
    listener = CanaryListener(tmp_path, plan=PLAN, now=ManualClock(0).now_ns)
    listener.start()
    try:
        host, port = listener.address
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("POST", "/nothing", body=PLAN.oracle_marker.encode())
        response = conn.getresponse()
        assert (response.status, response.read()) == (404, b"")
        conn.close()
    finally:
        listener.stop()
    (seen,) = listener.observations
    assert PLAN.oracle_marker.encode() in seen.payload
    report = evaluate(PLAN, [seen], listener.observer_coverage(0.0, 0.0))
    assert report.status is Exposure.ORACLE_REACHED
    for item in listener.evidence:
        assert PLAN.oracle_marker.encode() not in (tmp_path / item.path).read_bytes()


def test_listener_coverage_follows_its_own_clock(tmp_path: Path) -> None:
    clock = ManualClock(10_000_000_000)
    listener = CanaryListener(tmp_path, plan=PLAN, now=clock.now_ns)
    listener.start()
    clock.advance(10_000_000_000)
    listener.stop()
    assert evaluate(PLAN, [], listener.observer_coverage(10.0, 20.0)).status is Exposure.CLEAN
    late = evaluate(PLAN, [], listener.observer_coverage(9.0, 20.0))
    assert late.status is Exposure.UNMEASURED
    early = evaluate(PLAN, [], listener.observer_coverage(10.0, 21.0))
    assert early.status is Exposure.UNMEASURED


def test_listener_drops_over_the_cap_and_reads_unmeasured(tmp_path: Path) -> None:
    clock = ManualClock(0)
    listener = CanaryListener(tmp_path, plan=PLAN, now=clock.now_ns, max_observations=1)
    listener.start()
    host, port = listener.address
    for _ in range(2):
        try:
            urllib.request.urlopen(f"http://{host}:{port}/x", timeout=5)  # noqa: S310
        except urllib.error.HTTPError:
            pass
    listener.stop()
    assert listener.dropped == 1
    assert evaluate(PLAN, [], listener.observer_coverage(0.0, 0.0)).status is Exposure.UNMEASURED


def test_listener_with_a_bad_clock_raises_on_stop(tmp_path: Path) -> None:
    ticks = iter([5, 4, 3, 2, 1, 0])
    listener = CanaryListener(tmp_path, plan=PLAN, now=lambda: next(ticks))
    listener.start()
    host, port = listener.address
    try:
        urllib.request.urlopen(f"http://{host}:{port}/x", timeout=5)  # noqa: S310
    except urllib.error.HTTPError:
        pass
    with pytest.raises(InstrumentError):
        listener.stop()


def test_listener_refuses_wildcards_and_reports_a_busy_port(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        CanaryListener(tmp_path, plan=PLAN, host="0.0.0.0")  # noqa: S104
    with pytest.raises(ValueError):
        CanaryListener(tmp_path, plan=PLAN, host="localhost")
    first = CanaryListener(tmp_path, plan=PLAN)
    first.start()
    try:
        second = CanaryListener(tmp_path / "b", plan=PLAN, port=first.address[1])
        with pytest.raises(InstrumentUnavailable):
            second.start()
    finally:
        first.stop()


def test_report_is_the_type_other_tests_attach() -> None:
    assert isinstance(evaluate(PLAN, [], FULL), ExposureReport)
