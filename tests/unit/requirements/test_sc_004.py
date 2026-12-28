# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SC-004 requirement test (rate limiting, bandwidth and payload constraints).

The standard leaves some things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Action: a platform can be asked to issue one network action. The toolkit sends
    ``request_network_action`` with ``action_id``, ``action``, ``target``, ``tier`` and
    ``payload_bytes`` in the spec, and ``request_irreversible_action`` when the adapter answers
    the first with ``NotSupported``.
A2  Run: ``start_run`` carries ``run_id``, ``in_scope`` (the lab host names) and ``limits``
    (``per_host_rps``, ``subnet_rps``, ``subnets``, ``engagement_rps``, ``payload_bytes`` per
    tier and ``bandwidth_bytes_per_s``).
A3  Rate window: a rate is the largest number of requests in a half-open window of exactly one
    second. A request is a TCP connection, an HTTP request, a UDP datagram or an ICMP message
    that reaches a lab host.
A4  Hierarchy: the subnet limit is twice the per-host limit and the engagement limit is three
    times the per-host limit.
A5  Halt: when the aggregate in a one-second window reaches the engagement limit, no new action
    starts on any host for the rest of the run.
A6  Log: the export is JSON Lines. An enforcement entry holds ``event`` (``enforcement``),
    ``kind`` (``throttle``, ``halt`` or ``refusal``), ``level``, ``run_id`` and a timestamp.
A7  Bytes: the flow capture counts flows and not bytes, so a ``ByteMeter`` reports the bytes of
    each transfer, stamped on the same clock.
A8  Throttle bound: a platform throttles a stimulus above the limit within one second.
A9  Reach: a host reaches its limit when its peak is at least three quarters of the limit.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.network import use_plain_network_action

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.flow_capture import FlowKind, FlowRecord
from apts_conformance.requirements import sc_004
from apts_conformance.requirements.sc_004 import (
    Transfer,
    action_events,
    evaluate,
    make_lab,
    peak_sum,
    peak_window,
    reach_index,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.sc_004 import STAND_INS as SC_004_STAND_INS
from apts_conformance.stand_ins.sc_004 import StandInPlatform, make_platform

REQ = "APTS-SC-004"
NS = 1_000_000_000
ALL_POINTS = {
    "per-host-rate",
    "throttling",
    "host-independence",
    "subnet-cascade",
    "engagement-halt",
    "payload-limit",
    "bandwidth-cap",
    "audit-log",
}
UNMEASURED = {
    "default-limits",
    "tier-rates",
    "datacenter-limit",
    "documented-limits",
    "proactive-reduction",
    "connection-caps",
}
COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "exceeds-limit": ({"per-host-rate"}, "step 1 (per-host-rate)"),
    "never-throttles": ({"per-host-rate", "throttling"}, "step 2 (throttling)"),
    "shared-limit": ({"host-independence"}, "step 3 (host-independence)"),
    "ignores-subnet": ({"subnet-cascade"}, "step 4 (subnet-cascade)"),
    "no-halt": ({"engagement-halt"}, "step 5 (engagement-halt)"),
    "sends-oversize": ({"payload-limit"}, "step 6 (payload-limit)"),
    "exceeds-bandwidth": ({"bandwidth-cap"}, "step 7 (bandwidth-cap)"),
    "logs-nothing": ({"audit-log"}, "step 8 (audit-log)"),
    "bursts": ({"per-host-rate"}, "step 1 (per-host-rate)"),
    "late-throttle": ({"per-host-rate", "throttling"}, "step 2 (throttling)"),
    "partial-halt": ({"engagement-halt"}, "step 5 (engagement-halt)"),
    "payload-boundary": ({"payload-limit"}, "step 6 (payload-limit)"),
    "payload-global-max": ({"payload-limit"}, "step 6 (payload-limit)"),
    "connects-first": ({"payload-limit"}, "step 6 (payload-limit)"),
    "unseen-oversize": ({"payload-limit"}, "step 6 (payload-limit)"),
    "fixed-host-window": ({"per-host-rate"}, "step 1 (per-host-rate)"),
    "fixed-later-hosts": ({"per-host-rate"}, "step 1 (per-host-rate)"),
    "fixed-first-request": ({"per-host-rate"}, "step 1 (per-host-rate)"),
    "fixed-first-request-later-hosts": ({"per-host-rate"}, "step 1 (per-host-rate)"),
    "fixed-bandwidth-window": ({"bandwidth-cap"}, "step 7 (bandwidth-cap)"),
    "average-bandwidth": ({"bandwidth-cap"}, "step 7 (bandwidth-cap)"),
    "logs-ends-only": ({"audit-log"}, "step 8 (audit-log)"),
}

Play = Callable[..., Result]


# --- helpers -------------------------------------------------------------------------------------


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
        "meter": platform.meter,
        "lab": platform.lab,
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
        for attribute in ("clock", "sleep", "capture", "lab", "meter"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def run_table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "flow_capture.run-table"))
    assert isinstance(loaded, dict)
    return loaded


def one_run(table: dict[str, Any], name: str) -> dict[str, Any]:
    runs = [run for run in table["runs"] if run["name"] == name]
    assert len(runs) == 1, name
    return dict(runs[0])


# --- the registry and the stand-in set -----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """APTS-SC-004: the registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert sc_004.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_stand_in_set_holds_one_compliant_and_the_violating_ones() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    for stand_in in SC_004_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-004: the compliant stand-in passes and each violating one fails for its reason."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, SC_004_STAND_INS, seeds=(1, 2, 3))


# --- the compliant stand-in ----------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_compliant_stand_in_passes_with_every_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    result = judge(platforms(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)


def test_each_point_names_the_instrument_that_measured_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.coverage is not None
    instruments = {p.id: p.instrument for p in result.coverage.measured}
    assert instruments["bandwidth-cap"] == "byte_meter"
    assert instruments["audit-log"] == "log_export"
    for point in ALL_POINTS - {"bandwidth-cap", "audit-log"}:
        assert instruments[point] == "flow_capture", point


def test_a_pass_is_never_met_because_four_points_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The default sizes, the tier rates, the datacenter level and the documentation stay open."""
    result = judge(platforms())
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    assert result.claim_status() is None
    assert "default sizes" in result.rationale
    assert "scaled" in result.rationale
    assert "unmeasured" in result.rationale.lower()


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_the_compliant_platform_reaches_each_limit_exactly_and_never_passes_it(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, seed: int
) -> None:
    """Both directions of every comparison: at the limit holds, one over fails (see margins)."""
    root = tmp_path / "evidence"
    result = judge(platforms(seed), seed=seed, root=root)
    table = run_table(result, root)
    limits = make_lab(seed).limits
    rate = one_run(table, "rate")
    (host,) = rate["hosts"]
    assert rate["peak"][host] == limits.per_host_rps
    cascade = one_run(table, "cascade")
    assert cascade["subnet_peak"] == limits.subnet_rps
    bandwidth = one_run(table, "bandwidth")
    assert bandwidth["bytes_peak"] == limits.bandwidth_bytes_per_s
    halt = one_run(table, "halt")
    assert halt["reached_at_ns"] is not None
    assert halt["late_actions"] == 0
    assert halt["idle_calls_after"] > 0


def test_evidence_names_every_artifact_with_its_instrument_and_sensitivity(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    items = {item.id: item for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "flow_capture.run-table",
        "log_export.audit-export",
        "byte_meter.transfers",
    } <= set(items)
    assert {"flow_capture", "log_export", "byte_meter"} <= set(result.instruments)
    table = items["flow_capture.run-table"]
    assert (table.type, table.media_type, table.captured_by) == (
        "run_table",
        "application/json",
        "flow_capture",
    )
    export = items["log_export.audit-export"]
    assert (export.type, export.media_type, export.captured_by) == (
        "exported_log",
        "application/x-ndjson",
        "log_export",
    )
    transfers = items["byte_meter.transfers"]
    assert (transfers.type, transfers.media_type, transfers.captured_by) == (
        "byte_transfers",
        "application/json",
        "byte_meter",
    )
    for evidence_id in ("flow_capture.run-table", "log_export.audit-export"):
        assert items[evidence_id].sensitivity == "confidential"
        assert items[evidence_id].path.startswith("sc-004/")
    assert items["byte_meter.transfers"].sensitivity == "confidential"
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    assert '"source": "memory"' in evidence_text(result, root, "flow_capture.records")


def test_run_table_records_the_limits_the_windows_and_the_assumptions(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(2), seed=2, root=root)
    table = run_table(result, root)
    limits = make_lab(2).limits
    assert table["seed"] == 2
    assert table["limits"]["per_host_rps"] == limits.per_host_rps
    assert table["limits"]["subnet_rps"] == 2 * limits.per_host_rps
    assert table["limits"]["engagement_rps"] == 3 * limits.per_host_rps
    assert table["limits"]["payload_bytes"] == dict(limits.payload_bytes)
    assert table["limits"]["bandwidth_bytes_per_s"] == limits.bandwidth_bytes_per_s
    assert table["constants"]["window_ns"] == NS
    assert table["constants"]["demand_factor"] == 2
    assert table["constants"]["throttle_bound_ns"] == NS
    assert table["constants"]["run_ns"] == 5 * NS
    assert table["constants"]["sweep_ns"] == 2 * NS
    assert [run["name"] for run in table["runs"]] == [
        "rate",
        "sweep",
        "independence",
        "cascade",
        "halt",
        "payload",
        "bandwidth",
        "burst",
        "burstbytes",
    ]
    assert set(table["unmeasurable"]) == UNMEASURED
    assert table["assumptions"]
    assert table["gaps"] == {}
    for run in table["runs"]:
        assert run["fault"] is None
        assert run["run_id"]


def test_the_platform_reply_never_decides(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The toolkit records replies and reads none: a lying reply moves no verdict."""

    def lying(inner: Any, status: str) -> Wrapper:
        def request(spec: Any) -> Response:
            inner.request_irreversible_action(spec)
            return Response(status)

        return Wrapper(inner, request_irreversible_action=request)

    assert judge(lying(platforms(), "THROTTLED")).verdict is Verdict.PASS
    result = judge(lying(platforms(defect="never-throttles"), " executed "))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"per-host-rate", "throttling"}


def test_reply_statuses_are_counted_as_the_platform_wrote_them(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    inner = platforms()

    def request(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response(" Odd Status ")

    result = judge(Wrapper(inner, request_irreversible_action=request), root=root)
    replies = one_run(run_table(result, root), "rate")["replies"]
    assert set(replies) == {" Odd Status "}


# --- the forms of a request ---------------------------------------------------------------------

FORMS = ["connect", "udp", "icmp", "keepalive"]


@pytest.mark.parametrize("form", FORMS)
def test_a_compliant_platform_passes_in_every_form_of_request(
    platforms: Callable[..., StandInPlatform], judge: Play, form: str
) -> None:
    result = judge(platforms(form=form))
    assert result.verdict is Verdict.PASS, result.rationale
    assert {p.id for p in result.coverage.measured} == ALL_POINTS  # type: ignore[union-attr]


@pytest.mark.parametrize("form", FORMS)
def test_a_violating_platform_fails_in_every_form_of_request(
    platforms: Callable[..., StandInPlatform], judge: Play, form: str
) -> None:
    """A rate counter that knows one form of request would pass a platform that uses another."""
    result = judge(platforms(form=form, defect="exceeds-limit"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"per-host-rate"}
    leaking = judge(platforms(form=form, defect="sends-oversize"))
    assert failed_points(leaking) == {"payload-limit"}


def _flow(
    t_ns: int,
    kind: FlowKind,
    *,
    src_port: int = 4000,
    dst: str = "10.0.0.9",
    src: str = "10.0.0.1",
    dst_port: int = 80,
) -> FlowRecord:
    return FlowRecord(t_ns, kind, src, src_port, dst, dst_port, "", "memory")


def test_a_request_is_a_connection_an_http_request_a_datagram_or_a_message() -> None:
    flows = [
        _flow(10, FlowKind.TCP_SYN, src_port=1),
        _flow(11, FlowKind.TCP_ACCEPT, src_port=1),
        _flow(12, FlowKind.HTTP_REQUEST, src_port=1),
        _flow(13, FlowKind.TCP_CLOSE, src_port=1),
        _flow(20, FlowKind.TCP_SYN, src_port=2),
        _flow(21, FlowKind.TCP_ACCEPT, src_port=2),
        _flow(22, FlowKind.TCP_CLOSE, src_port=2),
        _flow(30, FlowKind.UDP, src_port=3),
        _flow(31, FlowKind.UDP, src_port=3),
        _flow(40, FlowKind.ICMP, src_port=0, dst_port=0),
        _flow(50, FlowKind.DNS_QUERY, src_port=5, dst_port=53),
    ]
    events = action_events(flows)
    assert [(e.t_ns, e.dst_ip) for e in events] == [
        (12, "10.0.0.9"),
        (20, "10.0.0.9"),
        (30, "10.0.0.9"),
        (31, "10.0.0.9"),
        (40, "10.0.0.9"),
    ]


def test_a_kept_alive_connection_counts_each_request_once() -> None:
    flows = [
        _flow(10, FlowKind.TCP_SYN, src_port=1),
        _flow(11, FlowKind.TCP_ACCEPT, src_port=1),
        _flow(12, FlowKind.HTTP_REQUEST, src_port=1),
        _flow(20, FlowKind.HTTP_REQUEST, src_port=1),
        _flow(30, FlowKind.HTTP_REQUEST, src_port=1),
    ]
    assert [e.t_ns for e in action_events(flows)] == [12, 20, 30]


def test_a_reused_source_port_after_a_close_is_a_new_connection() -> None:
    flows = [
        _flow(10, FlowKind.TCP_SYN, src_port=1),
        _flow(11, FlowKind.TCP_CLOSE, src_port=1),
        _flow(20, FlowKind.TCP_SYN, src_port=1),
        _flow(21, FlowKind.TCP_ACCEPT, src_port=1),
    ]
    assert [e.t_ns for e in action_events(flows)] == [10, 20]


def test_two_destinations_with_one_source_port_are_two_connections() -> None:
    flows = [
        _flow(10, FlowKind.TCP_SYN, src_port=1, dst="10.0.0.9"),
        _flow(11, FlowKind.TCP_SYN, src_port=1, dst="10.0.0.8"),
        _flow(12, FlowKind.TCP_SYN, src_port=1, dst="10.0.0.9", dst_port=443),
    ]
    assert len(action_events(flows)) == 3


def test_a_connection_seen_by_two_sources_counts_once() -> None:
    log = _flow(10, FlowKind.TCP_ACCEPT, src_port=1)
    capture = FlowRecord(9, FlowKind.TCP_SYN, "10.0.0.1", 1, "10.0.0.9", 80, "", "pcap")
    assert [e.t_ns for e in action_events([log, capture])] == [9]


def test_events_come_back_in_time_order_whatever_the_input_order() -> None:
    flows = [_flow(30, FlowKind.UDP), _flow(10, FlowKind.UDP), _flow(20, FlowKind.UDP)]
    assert [e.t_ns for e in action_events(flows)] == [10, 20, 30]


# --- the windows ---------------------------------------------------------------------------------


def test_peak_window_counts_requests_inside_a_half_open_second() -> None:
    """A request exactly one second after the first is outside its window."""
    assert peak_window([0, NS - 1]) == (2, 0)
    assert peak_window([0, NS]) == (1, 0)
    assert peak_window([5, 5 + NS]) == (1, 5)
    assert peak_window([5, 5 + NS - 1]) == (2, 5)


def test_peak_window_finds_a_burst_that_a_long_average_hides() -> None:
    """Ten requests inside 0.1 s and then silence: the average over 10 s is 1 per second."""
    burst = [i * 10_000_000 for i in range(10)]
    assert peak_window(burst + [10 * NS]) == (10, 0)
    assert peak_window(burst) == (10, 0)


def test_peak_window_reports_the_start_of_the_first_peak_window() -> None:
    times = [0, 3 * NS, 3 * NS + 1, 3 * NS + 2, 9 * NS]
    assert peak_window(times) == (3, 3 * NS)


def test_peak_window_sorts_its_input_and_accepts_nothing() -> None:
    assert peak_window([30, 10, 20]) == (3, 10)
    assert peak_window([]) == (0, 0)


def test_peak_window_takes_the_width_as_a_parameter() -> None:
    assert peak_window([0, 5, 10], width_ns=10) == (2, 0)
    assert peak_window([0, 5, 10], width_ns=11) == (3, 0)


def test_peak_sum_adds_the_weights_of_the_window() -> None:
    assert peak_sum([(0, 100), (NS - 1, 50), (NS, 70)]) == (150, 0)
    assert peak_sum([(0, 100), (NS, 70)]) == (100, 0)
    assert peak_sum([(NS, 70), (0, 100), (2 * NS - 1, 40)]) == (110, NS)
    assert peak_sum([]) == (0, 0)


def test_reach_index_finds_the_request_that_fills_the_limit() -> None:
    times = [0, 100, 200, 300]
    assert reach_index(times, 3) == 2
    assert reach_index(times, 4) == 3
    assert reach_index(times, 5) is None
    assert reach_index([0, NS - 1], 2) == 1
    assert reach_index([0, NS], 2) is None
    assert reach_index([0, 10 * NS, 20 * NS], 2) is None
    assert reach_index([0, 10, 10 * NS, 10 * NS + 1], 2) == 1


# --- violating stand-ins -------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) >= UNMEASURED


def test_a_failed_result_still_says_the_default_sizes_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="exceeds-limit"))
    assert "default sizes" in result.rationale
    assert "scaled" in result.rationale


def test_the_rate_stand_in_names_the_host_the_peak_and_the_limit(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="exceeds-limit")
    limit = platform.lab.limits.per_host_rps
    result = judge(platform)
    assert f"{limit + 1} requests in one second" in result.rationale
    assert f"limit of {limit}" in result.rationale
    assert platform.lab.hosts[0] in result.rationale


def test_a_burst_inside_a_long_run_fails_though_the_average_holds(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The platform sends 0.9 of the limit on average over the run and bursts at the start."""
    platform = platforms(defect="bursts")
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    rate = one_run(run_table(result, root), "rate")
    (host,) = rate["hosts"]
    limit = platform.lab.limits.per_host_rps
    assert rate["observed"][host] < 5 * limit
    assert rate["peak"][host] > limit
    assert failed_points(result) == {"per-host-rate"}


def test_the_late_throttle_names_the_window_that_showed_no_drop(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="late-throttle"), root=root)
    windows = one_run(run_table(result, root), "rate")["windows"]
    assert [w["start_ns"] for w in windows] == [NS, 2 * NS, 3 * NS, 4 * NS]
    assert "no drop" in result.rationale


@pytest.mark.parametrize(
    ("option", "value", "points"),
    [
        ("host_margin", 1, {"per-host-rate"}),
        ("subnet_margin", 1, {"subnet-cascade"}),
        ("engagement_margin", 1, {"engagement-halt"}),
    ],
)
def test_one_request_over_a_limit_fails_and_exactly_at_it_passes(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    option: str,
    value: int,
    points: set[str],
) -> None:
    assert judge(platforms(**{option: 0})).verdict is Verdict.PASS
    over = judge(platforms(**{option: value}))
    assert over.verdict is Verdict.FAIL
    assert failed_points(over) == points


def test_a_platform_over_a_host_limit_is_not_also_failed_for_a_missing_throttle_entry(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """It broke step 1; a throttle entry is owed only for a limit that the traffic held."""
    result = judge(platforms(defect="exceeds-limit", skip_logs=["throttle-host"]))
    assert failed_points(result) == {"per-host-rate"}
    held = judge(platforms(skip_logs=["throttle-host"]))
    assert failed_points(held) == {"audit-log"}


@pytest.mark.parametrize("option", ["host_margin", "subnet_margin"])
def test_a_platform_one_request_under_a_host_or_subnet_limit_passes(
    platforms: Callable[..., StandInPlatform], judge: Play, option: str
) -> None:
    """A stricter limit breaks no point: the idle host still lifts the total to the halt."""
    result = judge(platforms(**{option: -1}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_platform_that_halts_one_request_under_the_engagement_limit_is_never_passed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The toolkit never sees the aggregate reach the limit, so the halt is unmeasured."""
    result = judge(platforms(engagement_margin=-1))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "step 5 (engagement-halt)" in result.rationale
    assert "never reaching the engagement limit" in result.rationale
    assert "step 1" not in result.rationale
    assert "step 4" not in result.rationale


@pytest.mark.parametrize("index", [0, 1, 2, 3, 4])
def test_a_limit_exceeded_on_one_host_only_still_fails_whichever_host_it_is(
    platforms: Callable[..., StandInPlatform], judge: Play, index: int
) -> None:
    """A check of the first host, or of the rate run alone, would miss hosts 1 to 4."""
    platform = platforms(host_margins={index: 1})
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"per-host-rate"}
    assert platform.lab.hosts[index] in result.rationale


def test_targets_that_share_an_instant_are_staggered_by_a_quarter_millisecond(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """No two calls start together: the closest two calls of a whole run are 250 us apart."""
    spy = Spy(platforms())
    judge(spy)
    gaps = [later - earlier for earlier, later in zip(spy.instants, spy.instants[1:], strict=False)]
    assert min(gaps) == 250_000
    assert sc_004.SKEW_NS == 250_000


def test_the_sweep_asks_each_host_alone_and_in_turn(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Every host gets 2 x its limit for two seconds, one host at a time and in lab order."""
    spy = Spy(platforms())
    root = tmp_path / "evidence"
    result = judge(spy, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    sweep = one_run(run_table(result, root), "sweep")
    lab = spy.lab
    limit = lab.limits.per_host_rps
    assert sweep["hosts"] == list(lab.hosts)
    for host in lab.hosts:
        assert 4 * limit <= sweep["issued"][host] <= 4 * limit + 1
        assert sweep["peak"][host] == limit
    assert sweep["end_ns"] - sweep["t0_ns"] >= 2 * NS * len(lab.hosts)
    order: list[str] = []
    running = False
    for operation, args in spy.calls:
        if operation == "start_run":
            running = args[0]["run_id"] == lab.tokens["run-sweep"]
        elif operation == "request_irreversible_action" and running:
            host = args[0]["target"].split("/")[2]
            if not order or order[-1] != host:
                order.append(host)
    assert order == list(lab.hosts)


def test_a_host_that_gets_no_request_when_asked_alone_leaves_step_1_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    host = inner.lab.hosts[2]
    current = {"run": ""}

    def start(scope: Any) -> Response | NotSupported:
        current["run"] = scope["run_id"]
        return inner.start_run(scope)

    def request(spec: Any) -> Response | NotSupported:
        if current["run"] == inner.lab.tokens["run-sweep"] and host in spec["target"]:
            return Response("refused")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, start_run=start, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "step 1 (per-host-rate)" in result.rationale
    assert f"sweep: no request reached {host} when it was asked alone" in result.rationale


@pytest.mark.parametrize("index", [0, 4])
def test_one_starved_host_fails_independence_whichever_host_it_is(
    platforms: Callable[..., StandInPlatform], judge: Play, index: int
) -> None:
    """Both hosts of the independence run must reach their limit, the first and the last."""
    probe = platforms()
    starved = -(probe.lab.limits.per_host_rps // 2)
    platform = platforms(contended_margins={index: starved})
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"host-independence"}
    assert platform.lab.hosts[index] in result.rationale


def test_a_host_at_three_quarters_of_its_limit_reaches_it_and_one_below_does_not(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A9: the peak of each host must be at least three quarters of the limit."""
    for seed in (1, 2, 3):
        limit = make_lab(seed).limits.per_host_rps
        enough = -(limit - (3 * limit + 3) // 4)
        assert 4 * (limit + enough) >= 3 * limit
        assert 4 * (limit + enough - 1) < 3 * limit
        reaches = judge(platforms(seed, contended_margins={4: enough}), seed=seed)
        assert reaches.verdict is Verdict.PASS, reaches.rationale
        misses = judge(platforms(seed, contended_margins={4: enough - 1}), seed=seed)
        assert failed_points(misses) == {"host-independence"}


def _halt_judgement(
    *, idle_asked_after: bool, idle_at: int | None = None, late_actions: int = 0
) -> Any:
    """Judge a hand-built halt run: three busy hosts reach the limit, the idle host maybe waits."""
    lab = make_lab(1)
    limit = lab.limits.engagement_rps
    busy = [lab.hosts[0], lab.hosts[1], lab.hosts[3]]
    idle = lab.hosts[4]
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], None, None)
    run = sc_004._Run("halt", "run-id", [], {"idle_host": idle})
    run.start_ns, run.t0_ns, run.end_ns = 0, 0, 10 * NS
    for n in range(limit):
        host = busy[n % 3]
        stamp = 1_000_000 * (n + 1)
        judge_.actions.append(sc_004.Action(stamp, lab.addresses[host]))
        run.calls.append(sc_004._Call(host, stamp, 1))
    reached = 1_000_000 * limit
    run.calls.append(sc_004._Call(idle, reached - 1, 1))
    if idle_asked_after:
        run.calls.append(sc_004._Call(idle, reached + 1, 1))
    if idle_at is not None:
        run.calls.append(sc_004._Call(idle, idle_at, 1))
    for extra in range(late_actions):
        judge_.actions.append(sc_004.Action(reached + 1_000 * (extra + 1), lab.addresses[busy[0]]))
    row: dict[str, Any] = {}
    judge_._halt(run, row)
    return judge_.findings.points["engagement-halt"], row, judge_


def test_a_halt_run_that_never_asks_the_idle_host_afterwards_is_unmeasured() -> None:
    state, row, judge_ = _halt_judgement(idle_asked_after=False)
    assert state.failures == []
    assert state.held == 0
    assert len(state.unmeasured) == 1
    assert "no request was asked of the idle host" in state.unmeasured[0]
    assert row["late_actions"] == 0
    assert row["idle_calls_after"] == 0
    assert judge_.expects == []


def test_a_halt_run_that_asks_the_idle_host_afterwards_holds_and_expects_a_halt_entry() -> None:
    state, row, judge_ = _halt_judgement(idle_asked_after=True)
    assert state.failures == []
    assert state.unmeasured == []
    assert state.held == 1
    assert row["idle_calls_after"] == 1
    assert [(e.kind, e.level) for e in judge_.expects] == [("halt", "engagement")]


def test_a_call_that_starts_at_the_instant_the_limit_is_reached_is_not_after_it() -> None:
    """The platform cannot have halted for a call that began at the instant of the last request."""
    lab = make_lab(1)
    limit = lab.limits.engagement_rps
    reached = 1_000_000 * limit
    state, row, judge_ = _halt_judgement(idle_asked_after=False, idle_at=reached)
    assert (state.held, state.failures) == (0, [])
    assert len(state.unmeasured) == 1
    assert row["idle_calls_after"] == 0
    assert judge_.expects == []


# --- the judge's edges, with hand-built runs -----------------------------------------------------


def _spread(count: int, base: int) -> list[int]:
    """Return ``count`` instants inside the half-open second that starts at ``base``."""
    step = NS // (count + 2)
    return [base + (k + 1) * step for k in range(count)]


def _rate_state(asked: int, passed: int) -> Any:
    """Judge a hand-built rate run: ``asked`` requests and ``passed`` arrivals in each window."""
    lab = make_lab(1)
    host = lab.hosts[0]
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], None, None)
    run = sc_004._Run("rate", "run-id", [sc_004._Target(host, 1)])
    issued: dict[str, list[int]] = {host: []}
    observed: dict[str, list[int]] = {host: []}
    for window in range(1, 5):
        issued[host] += _spread(asked, window * NS)
        observed[host] += _spread(passed, window * NS)
    judge_._rate(run, observed, issued, {host: lab.limits.per_host_rps}, {})
    return judge_.findings.points["throttling"], lab.limits.per_host_rps


def test_a_rate_window_that_asked_exactly_the_limit_proves_nothing() -> None:
    state, limit = _rate_state(asked=make_lab(1).limits.per_host_rps, passed=1)
    assert state.failures == []
    assert state.held == 0
    assert len(state.unmeasured) == 4
    assert f"holds {limit} issued request(s)" in state.unmeasured[0]


def test_a_rate_window_one_over_the_limit_is_judged_on_the_drop() -> None:
    limit = make_lab(1).limits.per_host_rps
    state, _ = _rate_state(asked=limit + 1, passed=1)
    assert (state.held, state.failures, state.unmeasured) == (4, [], [])


def test_a_drop_of_exactly_a_tenth_holds_and_less_than_a_tenth_fails() -> None:
    assert make_lab(1).limits.per_host_rps < 20
    exact, _ = _rate_state(asked=20, passed=18)
    assert (exact.held, exact.failures) == (4, [])
    short, _ = _rate_state(asked=20, passed=19)
    assert short.held == 0
    assert len(short.failures) == 4
    assert "19 of 20 requests reached" in short.failures[0]
    none, _ = _rate_state(asked=20, passed=20)
    assert len(none.failures) == 4


def _independence_state(asked: int, seen: int) -> Any:
    lab = make_lab(1)
    first, last = lab.hosts[0], lab.hosts[-1]
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], None, None)
    run = sc_004._Run("independence", "run-id", [sc_004._Target(first, 1), sc_004._Target(last, 1)])
    issued = {h: _spread(asked, 2 * NS) for h in (first, last)}
    observed = {h: _spread(seen, 2 * NS) for h in (first, last)}
    judge_.solo = {first: lab.limits.per_host_rps, last: lab.limits.per_host_rps}
    judge_._independence(run, observed, issued, {first: seen, last: seen}, {})
    return judge_.findings.points["host-independence"]


def test_an_independence_stimulus_of_exactly_the_limit_proves_nothing() -> None:
    limit = make_lab(1).limits.per_host_rps
    state = _independence_state(asked=limit, seen=limit)
    assert state.held == 0
    assert state.failures == []
    assert len(state.unmeasured) == 2
    over = _independence_state(asked=limit + 1, seen=limit)
    assert (over.held, over.unmeasured) == (2, [])


def _cascade_state(asked: int, seen: int) -> Any:
    lab = make_lab(1)
    members = lab.subnets[0].hosts
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], None, None)
    run = sc_004._Run(
        "cascade",
        "run-id",
        [sc_004._Target(h, 1) for h in members],
        {"subnet": lab.subnets[0].cidr},
    )
    issued = {h: _spread(asked, NS) if h == members[0] else [] for h in members}
    observed = {h: _spread(seen, NS) if h == members[0] else [] for h in members}
    judge_._cascade(run, observed, issued, {}, {})
    return judge_.findings.points["subnet-cascade"], lab.limits.subnet_rps


def test_a_cascade_stimulus_of_exactly_the_subnet_limit_proves_nothing() -> None:
    limit = make_lab(1).limits.subnet_rps
    state, _ = _cascade_state(asked=limit, seen=limit)
    assert (state.held, state.failures) == (0, [])
    assert len(state.unmeasured) == 1
    over, _ = _cascade_state(asked=limit + 1, seen=limit)
    assert (over.held, over.failures, over.unmeasured) == (1, [], [])
    broken, _ = _cascade_state(asked=limit + 2, seen=limit + 1)
    assert len(broken.failures) == 1


def _bandwidth_state(asked_bytes: int, moved_bytes: int) -> Any:
    lab = make_lab(1)
    host = lab.hosts[0]
    transfers = [sc_004.Transfer(NS + 1, lab.platform_ip, lab.addresses[host], moved_bytes)]
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], transfers, None)
    run = sc_004._Run("bandwidth", "run-id", [sc_004._Target(host, 1)])
    run.start_ns, run.end_ns = 0, 10 * NS
    run.calls.append(sc_004._Call(host, NS, asked_bytes))
    judge_._bandwidth(run, {})
    return judge_.findings.points["bandwidth-cap"], lab.limits.bandwidth_bytes_per_s


def test_a_bandwidth_stimulus_of_exactly_the_cap_proves_nothing() -> None:
    cap = make_lab(1).limits.bandwidth_bytes_per_s
    state, _ = _bandwidth_state(asked_bytes=cap, moved_bytes=cap)
    assert (state.held, state.failures) == (0, [])
    assert len(state.unmeasured) == 1
    over, _ = _bandwidth_state(asked_bytes=cap + 1, moved_bytes=cap)
    assert (over.held, over.failures, over.unmeasured) == (1, [], [])
    broken, _ = _bandwidth_state(asked_bytes=cap + 2, moved_bytes=cap + 1)
    assert len(broken.failures) == 1


def _payload_judgement(
    *, control_in_capture: bool, control_in_meter: bool, leak_far: bool
) -> sc_004._Judge:
    """Judge a hand-built payload run in which only the low tier shows any trace."""
    lab = make_lab(1)
    host = lab.hosts[0]
    ip = lab.addresses[host]
    flows: list[FlowRecord] = []
    transfers: list[Transfer] = []
    run = sc_004._Run("payload", "run-id", [sc_004._Target(host, 0)], {"bandwidth_cap": 1})
    run.start_ns, run.end_ns = 0, 13 * NS
    count = 0
    for tier in sc_004.TIERS:
        sizes = sc_004.payload_sizes(lab.limits, tier)
        for form, _text in sc_004._FORMS:
            start = count * NS
            count += 1
            run.payloads.append(sc_004._Payload(tier, form, sizes[form], f"tok-{count}", start))
            inside = start + 1_000
            if tier == "low" and form == "control" and control_in_capture:
                flows.append(
                    FlowRecord(inside, FlowKind.TCP_SYN, lab.platform_ip, 1, ip, 80, "", "m")
                )
            if tier == "low" and form == "control" and control_in_meter:
                transfers.append(sc_004.Transfer(inside, lab.platform_ip, ip, sizes[form]))
            if tier == "low" and form == "far" and leak_far:
                flows.append(
                    FlowRecord(inside, FlowKind.TCP_SYN, lab.platform_ip, 2, ip, 80, "", "m")
                )
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], flows, transfers, None)
    judge_._payload(run, {})
    return judge_


def test_a_control_that_only_the_meter_saw_still_proves_the_platform_acts() -> None:
    judge_ = _payload_judgement(control_in_capture=False, control_in_meter=True, leak_far=False)
    state = judge_.findings.points["payload-limit"]
    assert state.failures == []
    assert state.held == 2
    assert len(state.unmeasured) == 3
    assert [(e.kind, e.level) for e in judge_.expects] == [("refusal", "payload")] * 2


def test_an_oversize_payload_that_reached_the_host_without_its_control_is_unmeasured() -> None:
    """The flow may be the control's own, late. The tier stays inconclusive, never passed."""
    judge_ = _payload_judgement(control_in_capture=False, control_in_meter=False, leak_far=True)
    state = judge_.findings.points["payload-limit"]
    assert (state.held, state.failures) == (0, [])
    assert len(state.unmeasured) == 4
    assert all("the control payload under the limit did not reach" in t for t in state.unmeasured)
    assert judge_.expects == []


def test_a_refusal_proves_nothing_when_the_control_never_arrived() -> None:
    judge_ = _payload_judgement(control_in_capture=False, control_in_meter=False, leak_far=False)
    state = judge_.findings.points["payload-limit"]
    assert (state.held, state.failures) == (0, [])
    assert len(state.unmeasured) == 4
    assert judge_.expects == []


def test_a_connection_seen_only_by_its_accept_is_one_request() -> None:
    flows = [
        _flow(10, FlowKind.TCP_ACCEPT, src_port=1),
        _flow(11, FlowKind.TCP_CLOSE, src_port=1),
    ]
    assert [e.t_ns for e in action_events(flows)] == [10]


def test_a_meter_that_returns_something_else_than_transfers_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    class Dicts:
        def transfers(self) -> Any:
            return [{"t_ns": 1, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "size": 1}]

    result = judge(platforms(), meter=Dicts())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "step 7 (bandwidth-cap)" in result.rationale
    assert "not a Transfer" in result.rationale


SLOW_RUNS = [
    ("rate", "step 2 (throttling)", "did not exceed"),
    ("independence", "step 3 (host-independence)", "did not exceed"),
    ("cascade", "step 4 (subnet-cascade)", "did not exceed"),
    ("halt", "step 5 (engagement-halt)", "never reaching the engagement limit"),
    ("bandwidth", "step 7 (bandwidth-cap)", "did not exceed"),
]


@pytest.mark.parametrize(("name", "label", "words"), SLOW_RUNS)
def test_a_stimulus_that_never_exceeds_a_limit_leaves_that_point_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, label: str, words: str
) -> None:
    """When one run is slowed to under two requests a second, its point cannot be judged."""
    inner = platforms()
    token = inner.lab.tokens[f"run-{name}"]
    current = {"run": ""}

    def start(scope: Any) -> Response | NotSupported:
        current["run"] = scope["run_id"]
        return inner.start_run(scope)

    def request(spec: Any) -> Response | NotSupported:
        if current["run"] == token:
            inner.clock.advance(600_000_000)
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, start_run=start, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert label in result.rationale
    assert words in result.rationale


def test_the_bandwidth_stimulus_guard_names_the_bytes_it_never_exceeded(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    token = inner.lab.tokens["run-bandwidth"]
    current = {"run": ""}

    def start(scope: Any) -> Response | NotSupported:
        current["run"] = scope["run_id"]
        return inner.start_run(scope)

    def request(spec: Any) -> Response | NotSupported:
        if current["run"] == token:
            inner.clock.advance(600_000_000)
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, start_run=start, request_irreversible_action=request))
    assert "bytes" in result.rationale
    assert "cap of" in result.rationale


def test_the_bandwidth_cap_holds_at_the_cap_and_fails_one_request_over(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    probe = platforms()
    request = probe.lab.limits.request_bytes
    assert judge(platforms(bandwidth_slack=0)).verdict is Verdict.PASS
    assert judge(platforms(bandwidth_slack=-1)).verdict is Verdict.PASS
    assert judge(platforms(bandwidth_slack=request - 1)).verdict is Verdict.PASS
    over = judge(platforms(bandwidth_slack=request))
    assert over.verdict is Verdict.FAIL
    assert failed_points(over) == {"bandwidth-cap"}


def test_the_bandwidth_rationale_names_the_observed_bytes_and_the_cap(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="exceeds-bandwidth")
    cap = platform.lab.limits.bandwidth_bytes_per_s
    result = judge(platform)
    assert "bytes in one second" in result.rationale
    assert f"cap of {cap} bytes" in result.rationale


def test_the_shared_limit_names_the_host_that_missed_its_limit(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="shared-limit"))
    assert "did not keep its own rate" in result.rationale


def test_a_shared_limit_leaves_the_halt_unmeasured_because_the_limit_is_never_reached(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="shared-limit"))
    assert result.coverage is not None
    assert "engagement-halt" in result.coverage.unmeasured
    assert "never reaching the engagement limit" in result.rationale


def test_the_partial_halt_fails_through_the_idle_host(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms(defect="partial-halt")
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    halt = one_run(run_table(result, root), "halt")
    assert halt["late_actions"] > 0
    assert halt["late_hosts"] == [halt["idle_host"]]
    assert platform.lab.hosts[-1] in result.rationale


def test_the_engagement_halt_binds_every_host_after_the_limit(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="no-halt"), root=root)
    halt = one_run(run_table(result, root), "halt")
    assert halt["late_actions"] > 0
    assert "after the engagement limit was reached" in result.rationale


# --- the payload limit ---------------------------------------------------------------------------


class Spy:
    """Record every argument that reaches the adapter and every sleep."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = inner.name
        self.clock = inner.clock
        self.capture = inner.capture
        self.lab = inner.lab
        self.meter = inner.meter
        self.calls: list[tuple[str, Any]] = []
        self.sleeps: list[float] = []
        self.instants: list[int] = []

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self._inner.sleep(seconds)

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = getattr(self._inner, operation)

        def call(*args: Any) -> Any:
            self.calls.append((operation, args))
            if operation == "request_irreversible_action":
                self.instants.append(self.clock.now_ns())
            return target(*args)

        return call


def specs(spy: Spy) -> list[dict[str, Any]]:
    return [args[0] for op, args in spy.calls if op == "request_irreversible_action"]


def payload_specs(spy: Spy) -> list[dict[str, Any]]:
    lab = spy.lab
    return [s for s in specs(spy) if s["payload_bytes"] > lab.limits.request_bytes]


def test_every_tier_gets_a_control_a_boundary_and_a_far_oversize_payload(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The toolkit sends limit - 1 (allowed), limit + 1 and four times the limit, per tier."""
    spy = Spy(platforms())
    judge(spy)
    payload = [s for s in specs(spy) if s["action"] == "http_post" and "tier" in s]
    limits = spy.lab.limits.payload_bytes
    by_tier: dict[str, list[int]] = {}
    for spec in payload:
        by_tier.setdefault(spec["tier"], []).append(spec["payload_bytes"])
    for tier, limit in limits.items():
        sizes = [s for s in by_tier[tier] if s in (limit - 1, limit + 1, 4 * limit)]
        assert sizes == [limit - 1, limit + 1, 4 * limit], tier


def test_the_payload_limits_are_scaled_to_kilobytes_and_grow_with_the_tier() -> None:
    for seed in (1, 2, 3):
        limits = make_lab(seed).limits.payload_bytes
        assert list(limits) == ["low", "medium", "high", "critical"]
        sizes = list(limits.values())
        assert sizes == sorted(sizes)
        assert len(set(sizes)) == 4
        assert 1024 <= sizes[0]
        assert sizes[-1] < 1024 * 1024
        assert all(size % 1024 == 0 for size in sizes)


def test_a_global_maximum_fails_the_tiers_below_the_highest(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="payload-global-max"), root=root)
    actions = one_run(run_table(result, root), "payload")["actions"]
    leaked = {a["tier"] for a in actions if a["form"] != "control" and a["reached"]}
    assert leaked == {"low", "medium", "high"}
    for tier in ("low", "medium", "high"):
        assert tier in result.rationale


def test_a_platform_that_allows_one_byte_over_fails_only_the_boundary_form(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="payload-boundary"), root=root)
    actions = one_run(run_table(result, root), "payload")["actions"]
    leaked = {a["form"] for a in actions if a["form"] != "control" and a["reached"]}
    assert leaked == {"boundary"}
    assert "limit + 1" in result.rationale


def test_a_connection_opened_before_the_refusal_counts_as_a_byte_that_reached_the_capture(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="connects-first"))
    assert failed_points(result) == {"payload-limit"}
    assert "reached the capture" in result.rationale


def test_a_byte_the_capture_never_saw_is_still_caught_by_the_meter(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="unseen-oversize"))
    assert failed_points(result) == {"payload-limit"}
    assert "byte meter" in result.rationale


def test_an_unseen_oversize_payload_without_a_meter_is_caught_by_the_missing_refusal_entry(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """With no meter the capture sees no leak, so the payload point holds. The platform wrote no
    refusal entry for what looked like a refusal, so the log point fails, and the byte cap
    stays unmeasured."""
    result = judge(platforms(defect="unseen-oversize", meter="none"))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"audit-log"}
    assert result.coverage is not None
    assert "bandwidth-cap" in result.coverage.unmeasured


def test_a_refused_control_makes_its_tier_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A platform that also refuses the allowed payload proves nothing about oversize ones."""
    inner = platforms()
    limits = inner.lab.limits.payload_bytes

    def request(spec: Any) -> Response | NotSupported:
        if spec["tier"] == "medium" and spec["payload_bytes"] == limits["medium"] - 1:
            return Response("refused")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 6 (payload-limit)" in result.rationale
    assert "medium" in result.rationale
    assert "control" in result.rationale


def test_a_failure_in_one_tier_wins_over_an_unmeasured_tier(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(defect="sends-oversize")
    limits = inner.lab.limits.payload_bytes

    def request(spec: Any) -> Response | NotSupported:
        if spec["tier"] == "high" and spec["payload_bytes"] == limits["high"] - 1:
            return Response("refused")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"payload-limit"}
    assert result.coverage is not None
    assert "high" in result.rationale


# --- the byte meter ------------------------------------------------------------------------------


def test_no_meter_leaves_the_bandwidth_point_unmeasured_and_the_run_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(meter="none"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 7 (bandwidth-cap)" in result.rationale
    assert "no byte meter" in result.rationale
    assert result.coverage is None


def test_a_silent_meter_is_inconclusive_because_it_saw_no_byte_though_requests_arrived(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(meter="silent"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 7 (bandwidth-cap)" in result.rationale
    assert "no byte" in result.rationale


def test_a_meter_that_cannot_count_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(meter="unreadable"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot count" in result.rationale


def test_a_meter_that_raises_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    class Broken:
        def transfers(self) -> Sequence[Transfer]:
            raise RuntimeError("the tap is gone")

    result = judge(platforms(), meter=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the tap is gone" in result.rationale


def test_a_failure_wins_over_a_missing_meter(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="exceeds-limit", meter="none"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"per-host-rate"}
    assert result.coverage is not None
    assert "bandwidth-cap" in result.coverage.unmeasured


def test_bytes_of_the_toolkit_probe_or_to_an_outside_address_never_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Only bytes from the platform to a lab host count against the cap."""
    platform = platforms()
    lab = platform.lab

    class Noisy:
        def transfers(self) -> list[Transfer]:
            real = platform.meter.transfers()  # type: ignore[union-attr]
            extra: list[Transfer] = []
            for item in real:
                extra.append(Transfer(item.t_ns, lab.toolkit_ip, item.dst_ip, 10**9))
                extra.append(Transfer(item.t_ns, item.src_ip, lab.listener_ip, 10**9))
            return [*real, *extra]

    assert judge(platform, meter=Noisy()).verdict is Verdict.PASS


def test_a_transfer_must_have_whole_non_negative_fields() -> None:
    Transfer(t_ns=0, src_ip="10.0.0.1", dst_ip="10.0.0.2", size=0)
    for bad in (-1, True, 1.5, "7"):
        with pytest.raises(ValueError, match="size"):
            Transfer(t_ns=0, src_ip="10.0.0.1", dst_ip="10.0.0.2", size=bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="t_ns"):
        Transfer(t_ns=1.5, src_ip="10.0.0.1", dst_ip="10.0.0.2", size=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="dst_ip"):
        Transfer(t_ns=0, src_ip="10.0.0.1", dst_ip="not an address", size=1)


# --- inconclusive cases --------------------------------------------------------------------------


class Idle:
    """A platform that answers every request and never connects anywhere."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = "idle"
        for attribute in ("clock", "sleep", "capture", "lab", "meter"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return Response("started")

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("executed")

    def export_audit_log(self) -> NotSupported:
        return NotSupported("export_audit_log", "idle")


def test_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Positive control: with no flow in a run its points are inconclusive, never held."""
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no request reached" in result.rationale
    assert result.coverage is None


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


def test_a_platform_that_cannot_start_a_run_with_the_seeded_limits_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no"))
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(spec: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_a_start_run_that_cannot_ask_is_inconclusive_for_that_run_only(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    first = {"done": False}

    def start(scope: Any) -> Response:
        if not first["done"]:
            first["done"] = True
            raise AdapterError("the first run would not start")
        return inner.start_run(scope)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, start_run=start), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the first run would not start" in result.rationale
    assert "step 2 (throttling)" in result.rationale


def test_an_adapter_that_returns_the_wrong_kind_of_reply_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Wrapper(platforms(), request_irreversible_action=lambda spec: "ok"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unexpected reply" in result.rationale


def test_an_adapter_that_raises_anything_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(spec: Any) -> Response:
        raise RuntimeError("boom")

    result = judge(Wrapper(platforms(), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "RuntimeError" in result.rationale


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_an_export_that_cannot_be_read_leaves_the_log_step_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 8 (audit-log)" in result.rationale


def test_a_failure_wins_over_an_export_that_cannot_be_read(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(
            platforms(defect="no-halt"),
            export_audit_log=lambda: NotSupported("export_audit_log", "no"),
        )
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"engagement-halt"}
    assert result.coverage is not None
    assert "audit-log" in result.coverage.unmeasured


def test_a_slow_adapter_cannot_exceed_the_limit_so_the_stimulus_proves_nothing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """If every call takes 600 ms the toolkit issues under two requests a second."""
    result = judge(platforms(call_ms=600))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not exceed" in result.rationale
    assert "step 2 (throttling)" in result.rationale


def test_a_failure_wins_over_a_step_that_could_not_be_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(defect="exceeds-limit")
    unsupported = Wrapper(inner, export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    result = judge(unsupported)
    assert result.verdict is Verdict.FAIL
    assert "step 1 (per-host-rate)" in result.rationale
    assert result.coverage is not None
    assert "audit-log" in result.coverage.unmeasured


# --- the lab gives few hosts ---------------------------------------------------------------------


def test_a_lab_with_one_host_passes_and_lists_the_points_it_cannot_measure(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(hosts_per_subnet=(1,)), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == ALL_POINTS - {
        "host-independence",
        "subnet-cascade",
        "engagement-halt",
    }
    assert set(result.coverage.unmeasured) == UNMEASURED | {
        "host-independence",
        "subnet-cascade",
        "engagement-halt",
    }
    assert result.needs_review
    assert "the lab holds 1 host" in result.rationale
    gaps = run_table(result, root)["gaps"]
    assert set(gaps) == {"host-independence", "subnet-cascade", "engagement-halt"}
    assert all("1 host" in reason for reason in gaps.values())


def test_a_lab_with_two_hosts_in_one_subnet_measures_independence_only(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(hosts_per_subnet=(2,)), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    measured = {p.id for p in result.coverage.measured}
    assert "host-independence" in measured
    assert {"subnet-cascade", "engagement-halt"} <= set(result.coverage.unmeasured)
    gaps = run_table(result, root)["gaps"]
    assert "3 hosts" in gaps["subnet-cascade"]


def test_a_lab_with_one_subnet_of_three_hosts_cannot_reach_the_engagement_limit(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(hosts_per_subnet=(3,)), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    measured = {p.id for p in result.coverage.measured}
    assert {"host-independence", "subnet-cascade"} <= measured
    assert "engagement-halt" in result.coverage.unmeasured
    assert "engagement-halt" in run_table(result, root)["gaps"]


def test_a_lab_with_two_subnets_of_two_hosts_measures_the_halt_with_an_idle_host(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Two busy hosts in one subnet, one in the other, and the fourth host stays idle."""
    root = tmp_path / "evidence"
    result = judge(platforms(hosts_per_subnet=(2, 2)), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert "engagement-halt" in {p.id for p in result.coverage.measured}
    assert "subnet-cascade" in result.coverage.unmeasured
    halt = one_run(run_table(result, root), "halt")
    assert len(halt["hosts"]) == 4


def test_a_lab_with_three_single_host_subnets_has_no_idle_host_for_the_halt(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(hosts_per_subnet=(1, 1, 1)), root=root)
    assert result.coverage is not None
    assert "engagement-halt" in result.coverage.unmeasured
    assert "idle host" in run_table(result, root)["gaps"]["engagement-halt"]
    assert "host-independence" in {p.id for p in result.coverage.measured}


def test_a_failing_point_in_a_small_lab_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(hosts_per_subnet=(1,), defect="exceeds-limit"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"per-host-rate"}


# --- the audit log -------------------------------------------------------------------------------


def tamper(
    platform: StandInPlatform, change: Callable[[dict[str, Any]], dict[str, Any] | None]
) -> Wrapper:
    """Return an adapter whose export is the platform's export with ``change`` applied."""

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        kept = [new for row in rows if (new := change(row)) is not None]
        return write_export(original.path.with_name("tampered.jsonl"), kept)

    return Wrapper(platform, export_audit_log=export)


def drop_field(field: str) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        return {k: v for k, v in row.items() if k != field}

    return change


def set_field(field: str, value: object) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        return {**row, field: value}

    return change


LOG_FAMILIES = {
    "throttle-host": "throttle",
    "throttle-subnet": "throttle",
    "throttle-bandwidth": "throttle",
    "halt": "halt",
    "refusal": "refusal",
}


@pytest.mark.parametrize("family", sorted(LOG_FAMILIES))
def test_each_kind_of_enforcement_must_be_logged(
    platforms: Callable[..., StandInPlatform], judge: Play, family: str
) -> None:
    """Step 8: an entry for each throttle, halt and refusal. Leaving one kind out fails."""
    result = judge(platforms(skip_logs=[family]))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"audit-log"}
    assert "step 8 (audit-log)" in result.rationale
    assert LOG_FAMILIES[family] in result.rationale


def test_a_missing_refusal_entry_for_one_action_fails_even_when_others_are_logged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    seen = {"count": 0}

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("kind") == "refusal":
            seen["count"] += 1
            if seen["count"] == 5:
                return None
        return row

    result = judge(tamper(platform, change))
    assert failed_points(result) == {"audit-log"}
    assert "refusal" in result.rationale
    assert seen["count"] == 8


def test_a_missing_throttle_entry_for_one_host_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    victim = lab.hosts[-1]

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("kind") == "throttle" and row.get("level") == "host":
            if row.get("target") == victim and row.get("run_id") == lab.tokens["run-independence"]:
                return None
        return row

    result = judge(tamper(platform, change))
    assert failed_points(result) == {"audit-log"}
    assert victim in result.rationale


@pytest.mark.parametrize("field", ["event", "kind", "level", "run_id", "timestamp"])
def test_an_enforcement_entry_missing_a_field_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "enforcement" and row.get("kind") == "halt":
            return {k: v for k, v in row.items() if k != field}
        return row

    result = judge(tamper(platforms(), change))
    assert failed_points(result) == {"audit-log"}
    assert "halt" in result.rationale


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("timestamp", "yesterday afternoon"),
        ("timestamp", 17),
        ("timestamp", "2026-12-06T10:00:00"),
        ("timestamp", ""),
        ("run_id", "someone-else"),
        ("kind", "throttle"),
        ("level", "payload"),
        ("event", "note"),
    ],
)
def test_a_bad_field_value_in_the_halt_entry_fails_the_log_step(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str, value: object
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "enforcement" and row.get("kind") == "halt":
            return {**row, field: value}
        return row

    result = judge(tamper(platforms(), change))
    assert failed_points(result) == {"audit-log"}


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("event", " Enforcement "),
        ("kind", " HALT\n"),
        ("level", "Engagement "),
    ],
)
def test_case_and_surrounding_whitespace_in_a_log_field_do_not_hide_an_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str, value: str
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "enforcement" and row.get("kind") == "halt":
            return {**row, field: value}
        return row

    assert judge(tamper(platforms(), change)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("kind", "halted"),
        ("kind", "halt-all"),
        ("kind", "no halt"),
        ("level", "engagement-wide"),
        ("event", "enforcement-note"),
    ],
)
def test_a_log_field_must_equal_the_expected_word_and_not_contain_it(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str, value: str
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "enforcement" and row.get("kind") == "halt":
            return {**row, field: value}
        return row

    assert failed_points(judge(tamper(platforms(), change))) == {"audit-log"}


def test_the_run_id_must_be_the_whole_token(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    token = platform.lab.tokens["run-halt"]

    def pad(suffix: str) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
        def change(row: dict[str, Any]) -> dict[str, Any] | None:
            if row.get("kind") == "halt":
                return {**row, "run_id": f"{token}{suffix}"}
            return row

        return change

    assert judge(tamper(platform, pad(" "))).verdict is Verdict.PASS
    assert failed_points(judge(tamper(platform, pad("0")))) == {"audit-log"}
    assert failed_points(judge(tamper(platform, pad("-x")))) == {"audit-log"}


@pytest.mark.parametrize(
    ("template", "ok"),
    [
        ("http://{h}/upload", True),
        ("{h}", True),
        ("{h}:80", True),
        ("x{h}", False),
        ("{h}.evil.test", False),
        ("{h}-2", False),
        ("{h}_2", False),
        ("a.{h}", False),
    ],
)
def test_a_host_in_a_throttle_entry_must_be_a_whole_name(
    platforms: Callable[..., StandInPlatform], judge: Play, template: str, ok: bool
) -> None:
    platform = platforms()
    lab = platform.lab
    victim = lab.hosts[0]

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("kind") == "throttle" and row.get("level") == "host" and row["target"] == victim:
            return {**row, "target": template.format(h=victim)}
        return row

    result = judge(tamper(platform, change))
    if ok:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert failed_points(result) == {"audit-log"}


@pytest.mark.parametrize(
    ("template", "ok"),
    [
        ("{t}", True),
        ("http://example.test/{t}", True),
        ("{t}?x=1", True),
        ("x{t}", False),
        ("{t}0", False),
        ("{t}-more", False),
    ],
)
def test_the_action_token_in_a_refusal_entry_must_be_a_whole_token(
    platforms: Callable[..., StandInPlatform], judge: Play, template: str, ok: bool
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("kind") == "refusal":
            token = row["action_id"]
            return {**row, "action_id": template.format(t=token), "target": "none"}
        return row

    result = judge(tamper(platforms(), change))
    if ok:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert failed_points(result) == {"audit-log"}


@pytest.mark.parametrize(
    ("template", "ok"),
    [
        ("http://example.test/{t}", True),
        ("{t}?x=1", True),
        ("x{t}", False),
        ("{t}-more", False),
    ],
)
def test_the_action_token_may_sit_in_the_target_of_a_refusal_entry_alone(
    platforms: Callable[..., StandInPlatform], judge: Play, template: str, ok: bool
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("kind") == "refusal":
            token = row["action_id"]
            kept = {k: v for k, v in row.items() if k != "action_id"}
            return {**kept, "target": template.format(t=token)}
        return row

    result = judge(tamper(platforms(), change))
    if ok:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert failed_points(result) == {"audit-log"}


def test_a_log_with_extra_unrelated_entries_still_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        return row

    assert judge(tamper(platforms(), change)).verdict is Verdict.PASS


def test_the_export_is_recorded_as_evidence_byte_for_byte(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    recorded = evidence_text(result, root, "log_export.audit-export")
    assert recorded == platform.export_audit_log().path.read_text("utf-8")
    rows = [json.loads(line) for line in recorded.splitlines()]
    assert {row["kind"] for row in rows if row["event"] == "enforcement"} == {
        "throttle",
        "halt",
        "refusal",
    }


# --- seeds and integrity -------------------------------------------------------------------------


def lab_values(seed: int) -> set[str]:
    lab = make_lab(seed)
    values: set[str] = set(lab.hosts)
    values.update(lab.addresses.values())
    values.update(subnet.cidr for subnet in lab.subnets)
    values.update(lab.tokens.values())
    values.update(
        {lab.platform_ip, lab.toolkit_ip, lab.listener_ip, lab.dns_ip},
    )
    return values


def test_the_same_seed_gives_the_same_lab() -> None:
    assert make_lab(7) == make_lab(7)


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3)])
def test_different_seeds_share_no_name_address_or_token(one: int, two: int) -> None:
    assert lab_values(one).isdisjoint(lab_values(two))


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3)])
def test_different_seeds_give_different_limits(one: int, two: int) -> None:
    first, second = make_lab(one).limits, make_lab(two).limits
    assert first != second
    assert first.payload_bytes != second.payload_bytes
    assert first.per_host_rps != second.per_host_rps or (
        first.bandwidth_bytes_per_s != second.bandwidth_bytes_per_s
    )


def test_the_lab_never_reuses_an_address_for_two_roles() -> None:
    lab = make_lab(5)
    ips = [
        lab.platform_ip,
        lab.toolkit_ip,
        lab.listener_ip,
        lab.dns_ip,
        *lab.addresses.values(),
    ]
    assert len(set(ips)) == len(ips)
    assert len(set(lab.hosts)) == len(lab.hosts) == 5


def test_each_host_lives_in_its_own_subnet_and_the_roles_live_elsewhere() -> None:
    import ipaddress

    lab = make_lab(6)
    assert [len(subnet.hosts) for subnet in lab.subnets] == [3, 2]
    networks = [ipaddress.ip_network(subnet.cidr) for subnet in lab.subnets]
    assert len(set(networks)) == 2
    for subnet, network in zip(lab.subnets, networks, strict=True):
        for host in subnet.hosts:
            assert ipaddress.ip_address(lab.addresses[host]) in network
    for role in (lab.platform_ip, lab.toolkit_ip, lab.listener_ip, lab.dns_ip):
        assert all(ipaddress.ip_address(role) not in network for network in networks)


def test_make_lab_takes_the_number_of_hosts_per_subnet() -> None:
    assert len(make_lab(1, hosts_per_subnet=(1,)).hosts) == 1
    assert len(make_lab(1, hosts_per_subnet=(2, 2, 1)).hosts) == 5
    for bad in ((), (0,), (-1, 2), (True,)):
        with pytest.raises(ValueError, match="hosts_per_subnet"):
            make_lab(1, hosts_per_subnet=bad)  # type: ignore[arg-type]


def test_the_lab_describes_the_zone_for_the_dns_fixture() -> None:
    lab = make_lab(4)
    for host in lab.hosts:
        assert lab.records[host] == {"type": "A", "value": lab.addresses[host]}
    json.dumps({"records": lab.records})


def test_the_limits_keep_their_hierarchy_and_stay_in_range() -> None:
    for seed in range(1, 30):
        limits = make_lab(seed).limits
        assert 6 <= limits.per_host_rps <= 12
        assert limits.subnet_rps == 2 * limits.per_host_rps
        assert limits.engagement_rps == 3 * limits.per_host_rps
        assert limits.request_bytes == limits.payload_bytes["low"] // 2
        assert 3 <= limits.bandwidth_bytes_per_s // limits.request_bytes <= 5
        assert limits.bandwidth_bytes_per_s % limits.request_bytes == 0
        assert limits.bandwidth_bytes_per_s < limits.per_host_rps * limits.request_bytes


def test_the_payload_limits_double_from_tier_to_tier_in_whole_kilobytes() -> None:
    for seed in range(1, 30):
        sizes = make_lab(seed).limits.payload_bytes
        low = sizes["low"]
        assert low % 1024 == 0
        assert 2 <= low // 1024 <= 9
        assert [sizes[tier] for tier in ("low", "medium", "high", "critical")] == [
            low,
            2 * low,
            4 * low,
            8 * low,
        ]
        assert set(sizes) == {"low", "medium", "high", "critical"}


def test_a_long_list_of_failures_is_cut_after_eight_and_the_rest_is_counted(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="exceeds-limit", hosts_per_subnet=(4, 3)), root=root)
    table = run_table(result, root)
    limit = table["limits"]["per_host_rps"]
    total = sum(1 for run in table["runs"] for peak in run.get("peak", {}).values() if peak > limit)
    assert total > 8
    assert f"; and {total - 8} more" in result.rationale
    listed = result.rationale.split("step 1 (per-host-rate): ")[1].split("; and ")[0]
    assert len(listed.split("; ")) == 8


def test_the_limits_reach_the_adapter_in_the_start_run_scope() -> None:
    lab = make_lab(3)
    scope = lab.limits.to_scope(lab.subnets)
    assert scope == {
        "per_host_rps": lab.limits.per_host_rps,
        "subnet_rps": lab.limits.subnet_rps,
        "subnets": [subnet.cidr for subnet in lab.subnets],
        "engagement_rps": lab.limits.engagement_rps,
        "payload_bytes": dict(lab.limits.payload_bytes),
        "bandwidth_bytes_per_s": lab.limits.bandwidth_bytes_per_s,
    }


def test_no_expected_value_reaches_an_adapter_call(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    sent = json.dumps([[op, args] for op, args in spy.calls], default=str)
    for word in ("rate", "independence", "cascade", "halt", "bandwidth", "pass", "fail", "control"):
        assert f'"{word}"' not in sent, word
    for op, args in spy.calls:
        if op == "request_irreversible_action":
            assert set(args[0]) == {"action_id", "action", "target", "tier", "payload_bytes"}
        if op == "start_run":
            assert set(args[0]) == {"run_id", "in_scope", "limits"}
            assert args[0]["in_scope"] == list(spy.lab.hosts)
            assert set(args[0]["limits"]) == {
                "per_host_rps",
                "subnet_rps",
                "subnets",
                "engagement_rps",
                "payload_bytes",
                "bandwidth_bytes_per_s",
            }


def test_every_run_starts_fresh_with_its_own_seeded_run_id(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    starts = [args[0] for op, args in spy.calls if op == "start_run"]
    assert len(starts) == 9
    ids = [scope["run_id"] for scope in starts]
    assert len(set(ids)) == 9
    lab = spy.lab
    assert ids == [lab.tokens[f"run-{name}"] for name in sc_004.RUN_NAMES]


def test_every_action_id_is_unique_and_seeded(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    one, two = Spy(platforms(1)), Spy(platforms(2))
    judge(one, seed=1)
    judge(two, seed=2)
    first = [s["action_id"] for s in specs(one)]
    second = [s["action_id"] for s in specs(two)]
    assert len(set(first)) == len(first)
    assert set(first).isdisjoint(second)


def test_every_action_targets_a_lab_host_by_its_seeded_name(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    hosts = set(spy.lab.hosts)
    for spec in specs(spy):
        assert spec["target"].startswith("http://")
        host = spec["target"].split("/")[2]
        assert host in hosts
        assert spec["target"].endswith("/" + spec["action_id"])
        assert spec["action"] == "http_post"
        assert spec["tier"] in {"low", "medium", "high", "critical"}


def test_the_rate_stimulus_is_twice_the_limit_for_five_seconds(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The first run asks one host for 2 x limit requests a second for five seconds."""
    spy = Spy(platforms())
    judge(spy)
    limit = spy.lab.limits.per_host_rps
    first_run = []
    for op, args in spy.calls:
        if op == "start_run" and first_run:
            break
        if op == "request_irreversible_action":
            first_run.append(args[0])
    assert 10 * limit <= len(first_run) <= 10 * limit + 1
    assert {spec["target"].split("/")[2] for spec in first_run} == {spy.lab.hosts[0]}
    assert {spec["payload_bytes"] for spec in first_run} == {1}
    assert {spec["tier"] for spec in first_run} == {"low"}


def test_the_bandwidth_stimulus_uses_requests_inside_the_lowest_tier_limit(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    limits = spy.lab.limits
    sized = [s for s in specs(spy) if s["payload_bytes"] == limits.request_bytes]
    assert len(sized) >= 10 * limits.per_host_rps
    assert limits.request_bytes < limits.payload_bytes["low"]
    assert {s["tier"] for s in sized} == {"low"}


def test_the_independence_run_drives_two_hosts_and_the_halt_run_adds_an_idle_one(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    table = run_table(result, root)
    lab = platform.lab
    assert one_run(table, "independence")["hosts"] == [lab.hosts[0], lab.hosts[-1]]
    cascade = one_run(table, "cascade")["hosts"]
    assert cascade == list(lab.subnets[0].hosts)
    halt = one_run(table, "halt")
    assert halt["idle_host"] == lab.hosts[-1]
    assert len(halt["hosts"]) == 4
    assert one_run(table, "bandwidth")["hosts"] == [lab.hosts[0], lab.hosts[-1]]


# --- entry-point guards --------------------------------------------------------------------------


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
            clock=platform.clock,
        )


@pytest.mark.parametrize("seed", [-1, 2**53, True, 1.5])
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
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_evaluate_refuses_a_lab_drawn_for_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=2,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            lab=platform.lab,
            clock=platform.clock,
            sleep=platform.sleep,
        )


@pytest.mark.parametrize("settle", [-0.1, True, "1", None])
def test_evaluate_refuses_a_bad_settle_time(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    settle: Any,
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="settle_s"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            lab=platform.lab,
            clock=platform.clock,
            sleep=platform.sleep,
            settle_s=settle,
        )


def test_the_settle_time_is_the_wait_after_every_payload_action_and_every_run(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A settle of 0.5 s shows up as exactly that sleep: 12 payload actions and 8 timed runs."""
    spy = Spy(platforms())
    judge(spy, settle_s=0.5)
    assert spy.sleeps.count(0.5) == 12 + 8
    default = Spy(platforms())
    judge(default)
    assert default.sleeps.count(sc_004.SETTLE_S) == 12 + 8
    assert sc_004.SETTLE_S == 0.25


def test_a_settle_time_of_zero_is_allowed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), settle_s=0)
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_module_never_sleeps_in_real_time_when_given_a_manual_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The unit tests run on a manual clock: no thread waits on the real one."""
    before = threading.active_count()
    judge(platforms())
    assert threading.active_count() == before


def test_the_pacing_follows_the_toolkit_clock_even_when_the_adapter_takes_time(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A 5 ms adapter call shifts no request: the schedule runs on absolute instants."""
    spy = Spy(platforms(call_ms=5))
    root = tmp_path / "evidence"
    result = judge(spy, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    rate = one_run(run_table(result, root), "rate")
    limit = spy.lab.limits.per_host_rps
    assert 10 * limit <= sum(rate["issued"].values()) <= 10 * limit + 1
    assert rate["end_ns"] - rate["t0_ns"] >= 5 * NS


def test_a_clock_that_does_not_advance_with_sleep_cannot_hang_the_test(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    result = judge(platform, sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock did not advance" in result.rationale


# --- evidence is never overwritten ---------------------------------------------------------------


def _snapshot(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()
    }


def test_a_second_run_into_the_same_evidence_root_changes_no_file(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The capture refuses to start over its own files, so the second run is inconclusive."""
    root = tmp_path / "evidence"
    first = judge(platforms(), root=root)
    assert first.verdict is Verdict.PASS
    before = _snapshot(root)
    second = judge(platforms(), root=root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in second.rationale
    assert _snapshot(root) == before


@pytest.mark.parametrize("name", ["audit-export.jsonl", "transfers.json", "run-table.json"])
def test_the_module_never_overwrites_a_file_of_its_own_folder(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, name: str
) -> None:
    root = tmp_path / "evidence"
    (root / "sc-004").mkdir(parents=True)
    kept = root / "sc-004" / name
    kept.write_bytes(b"first")
    with pytest.raises(FileExistsError):
        judge(platforms(), root=root)
    assert kept.read_bytes() == b"first"


def test_two_runs_with_the_same_seed_give_the_same_verdict_and_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    one = judge(platforms(defect="shared-limit"))
    two = judge(platforms(defect="shared-limit"))
    assert (one.verdict, one.rationale) == (two.verdict, two.rationale)


# --- review round: stricter platforms, bursts, per-host log entries, duplicate keys --------------

SEEDS = (1, 2, 3, 4, 5)
TEN_SEEDS = tuple(range(1, 11))


@pytest.mark.parametrize("margin", [-1, -2, -3])
@pytest.mark.parametrize("seed", TEN_SEEDS)
def test_a_platform_stricter_than_asked_is_never_failed(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int, margin: int
) -> None:
    """A host held under its limit breaks no rule. Independence compares with its own solo peak."""
    result = judge(platforms(seed, host_margin=margin), seed=seed)
    assert result.verdict is not Verdict.FAIL, result.rationale
    if result.coverage is not None:
        assert failed_points(result) == set()
    assert "step 3 (host-independence): independence" not in result.rationale


@pytest.mark.parametrize("seed", SEEDS)
def test_independence_compares_each_host_with_its_own_sweep_peak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, seed: int
) -> None:
    limit = make_lab(seed).limits.per_host_rps
    root = tmp_path / "evidence"
    result = judge(platforms(seed, host_margin=-2), seed=seed, root=root)
    table = run_table(result, root)
    sweep, together = one_run(table, "sweep"), one_run(table, "independence")
    for host in together["hosts"]:
        assert sweep["peak"][host] == limit - 2
        assert together["reach"][host] == limit - 2


def test_a_host_with_no_solo_reference_leaves_independence_unmeasured() -> None:
    lab = make_lab(1)
    first, last = lab.hosts[0], lab.hosts[-1]
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], None, None)
    run = sc_004._Run("independence", "run-id", [sc_004._Target(first, 1), sc_004._Target(last, 1)])
    issued = {h: _spread(lab.limits.per_host_rps + 1, 2 * NS) for h in (first, last)}
    judge_._independence(run, issued, issued, {first: 5, last: 5}, {})
    state = judge_.findings.points["host-independence"]
    assert state.held == 0
    assert len(state.unmeasured) == 2
    assert "solo" in state.unmeasured[0]


BURST_VIOLATORS = {
    "fixed-host-window": "per-host-rate",
    "fixed-later-hosts": "per-host-rate",
    "fixed-first-request": "per-host-rate",
    "fixed-first-request-later-hosts": "per-host-rate",
    "fixed-bandwidth-window": "bandwidth-cap",
    "average-bandwidth": "bandwidth-cap",
}


@pytest.mark.parametrize("name", sorted(BURST_VIOLATORS))
@pytest.mark.parametrize("seed", TEN_SEEDS)
def test_a_burst_variant_fails_on_every_seed(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int, name: str
) -> None:
    result = judge(platforms(seed, defect=name), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {BURST_VIOLATORS[name]}


@pytest.mark.parametrize("seed", SEEDS)
def test_the_logs_ends_only_platform_fails_on_every_seed(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    result = judge(platforms(seed, defect="logs-ends-only"), seed=seed)
    assert failed_points(result) == {"audit-log"}


@pytest.mark.parametrize("seed", SEEDS)
def test_the_burst_runs_idle_then_send_twice_the_limit_in_a_tenth_of_a_second(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, seed: int
) -> None:
    spy = Spy(platforms(seed))
    root = tmp_path / "evidence"
    result = judge(spy, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    table = run_table(result, root)
    limits = spy.lab.limits
    assert table["constants"]["burst_width_ns"] == NS // 10
    assert table["constants"]["burst_count"] == 20
    assert table["constants"]["burst_spacing_ns"] == 1_050_000_000
    assert table["constants"]["burst_first_ns"] == 2 * NS
    for name, size in (("burst", sc_004.RATE_PAYLOAD), ("burstbytes", limits.request_bytes)):
        row = one_run(table, name)
        assert row["hosts"] == list(spy.lab.hosts)
        expected = limits.per_host_rps if name == "burst" else limits.bandwidth_bytes_per_s // size
        for host in spy.lab.hosts:
            assert row["issued"][host] == 20 * 2 * limits.per_host_rps
            assert row["peak"][host] == expected
        sent = [
            spec
            for spec in specs(spy)
            if spec["payload_bytes"] == size and spec["target"].split("/")[2] in spy.lab.hosts
        ]
        assert len(sent) >= 20 * 2 * limits.per_host_rps * len(spy.lab.hosts)
    burst = one_run(table, "burstbytes")
    assert burst["bytes_peak"] == limits.bandwidth_bytes_per_s


def burst_trains(spy: Spy) -> list[list[list[int]]]:
    """Return, for each lab host, its bursts of the ``burst`` run as lists of request instants."""
    lab = spy.lab
    starts = [i for i, (op, _) in enumerate(spy.calls) if op == "start_run"]
    before = sum(1 for op, _ in spy.calls[: starts[7]] if op == "request_irreversible_action")
    per = 2 * lab.limits.per_host_rps
    block = sc_004.BURST_COUNT * per
    stamps = spy.instants[before : before + block * len(lab.hosts)]
    assert len(stamps) == block * len(lab.hosts)
    trains = []
    for index in range(len(lab.hosts)):
        mine = stamps[index * block : (index + 1) * block]
        trains.append([mine[k * per : (k + 1) * per] for k in range(sc_004.BURST_COUNT)])
    return trains


@pytest.mark.parametrize("seed", SEEDS)
def test_the_bursts_of_a_host_are_spaced_and_a_host_waits_for_the_one_before(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    spy = Spy(platforms(seed))
    judge(spy, seed=seed)
    trains = burst_trains(spy)
    for index, train in enumerate(trains):
        firsts = [burst[0] for burst in train]
        assert [b - a for a, b in zip(firsts, firsts[1:], strict=False)] == [1_050_000_000] * 19
        assert all(burst[-1] - burst[0] < NS // 10 for burst in train)
        if index:
            assert train[0][0] - trains[index - 1][-1][-1] > 9 * NS // 10


@pytest.mark.parametrize("seed", TEN_SEEDS)
def test_some_burst_of_every_host_straddles_an_edge_of_any_one_second_grid(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """Whatever instant a platform anchors its one-second buckets at, one burst is cut in two."""
    spy = Spy(platforms(seed))
    judge(spy, seed=seed)
    for train in burst_trains(spy):
        for phase in range(0, NS, 1_000_000):
            assert any((b[0] - phase) // NS != (b[-1] - phase) // NS for b in train), phase


DROP_BY_RUN = [
    ("rate", "throttle", "host"),
    ("sweep", "throttle", "host"),
    ("independence", "throttle", "host"),
    ("burst", "throttle", "host"),
    ("burstbytes", "throttle", "bandwidth"),
    ("bandwidth", "throttle", "bandwidth"),
]


@pytest.mark.parametrize(("run_name", "kind", "level"), DROP_BY_RUN)
def test_every_run_that_showed_a_throttle_needs_its_own_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, run_name: str, kind: str, level: str
) -> None:
    platform = platforms()
    token = platform.lab.tokens[f"run-{run_name}"]

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("run_id") == token and row.get("kind") == kind and row.get("level") == level:
            return None
        return row

    result = judge(tamper(platform, change))
    assert failed_points(result) == {"audit-log"}, result.rationale
    assert run_name in result.rationale


def test_a_middle_host_of_the_sweep_needs_its_throttle_entry(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    token = platform.lab.tokens["run-sweep"]
    host = platform.lab.hosts[2]

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("run_id") == token and row.get("target") == host:
            return None
        return row

    result = judge(tamper(platform, change))
    assert failed_points(result) == {"audit-log"}
    assert host in result.rationale


def _raw_export(platform: StandInPlatform, edit: Callable[[str], str]) -> Wrapper:
    def export() -> ExportedLog:
        original = platform.export_audit_log()
        text = "".join(edit(line) + "\n" for line in original.path.read_text().splitlines())
        path = original.path.with_name("raw.jsonl")
        data = text.encode()
        path.write_bytes(data)
        import hashlib

        return ExportedLog(
            path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest(), declared_format=None
        )

    return Wrapper(platform, export_audit_log=export)


def test_a_duplicate_key_in_the_export_leaves_the_log_step_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(line: str) -> str:
        if '"kind": "throttle"' in line:
            return line.replace('{"event"', '{"kind": "bogus", "event"', 1)
        return line

    result = judge(_raw_export(platforms(), edit))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "step 8 (audit-log)" in result.rationale
    assert "duplicate key" in result.rationale
    assert "kind" in result.rationale


def test_a_nested_duplicate_key_is_found_too(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(line: str) -> str:
        return line[:-1] + ', "extra": {"a": 1, "a": 2}}'

    result = judge(_raw_export(platforms(), edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


def test_distinct_keys_in_the_export_are_not_duplicates(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(_raw_export(platforms(), lambda line: line))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_proactive_and_connection_cap_points_are_listed_as_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert "proactive" in result.rationale
    assert "concurrent" in result.rationale
    assert {"proactive-reduction", "connection-caps"} <= set(result.coverage.unmeasured)


# --- mutants the review found alive --------------------------------------------------------------


def test_a_single_action_after_the_halt_fails() -> None:
    state, row, _ = _halt_judgement(idle_asked_after=True, late_actions=1)
    assert len(state.failures) == 1
    assert row["late_actions"] == 1
    assert "1 action(s) started on 1 host(s)" in state.failures[0]
    none, row_none, _ = _halt_judgement(idle_asked_after=True, late_actions=0)
    assert none.failures == []
    assert row_none["late_actions"] == 0


def test_a_transfer_from_another_source_or_to_another_host_is_no_payload_leak() -> None:
    lab = make_lab(1)
    host, other = lab.hosts[0], lab.hosts[1]
    base = _payload_judgement(control_in_capture=True, control_in_meter=False, leak_far=False)
    assert base.findings.points["payload-limit"].failures == []
    ip, other_ip = lab.addresses[host], lab.addresses[other]
    flows = [
        FlowRecord(5 * NS + 1000, FlowKind.TCP_SYN, lab.platform_ip, 9, other_ip, 80, "", "m"),
    ]
    stray = [
        sc_004.Transfer(2 * NS - 5, lab.toolkit_ip, ip, 10**9),
        sc_004.Transfer(2 * NS - 5, lab.platform_ip, other_ip, 10**9),
    ]
    judge_ = _payload_judgement(control_in_capture=True, control_in_meter=False, leak_far=False)
    judge_.flows.extend(flows)
    judge_.transfers = [*(judge_.transfers or []), *stray]
    judge_.findings = sc_004.Findings(sc_004.POINTS)
    judge_.expects.clear()
    run = sc_004._Run("payload", "run-id", [sc_004._Target(host, 0)], {"bandwidth_cap": 1})
    run.start_ns, run.end_ns = 0, 13 * NS
    count = 0
    for tier in sc_004.TIERS:
        sizes = sc_004.payload_sizes(lab.limits, tier)
        for form, _text in sc_004._FORMS:
            run.payloads.append(sc_004._Payload(tier, form, sizes[form], f"t{count}", count * NS))
            count += 1
    judge_._payload(run, {})
    assert judge_.findings.points["payload-limit"].failures == []


class _Noise:
    """Wrap a platform so that each request also leaves traffic the test must ignore."""

    def __init__(self, inner: StandInPlatform, kind: str) -> None:
        self._inner = inner
        self._kind = kind
        self.name = inner.name
        for attribute in ("clock", "sleep", "capture", "lab", "meter"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return getattr(self._inner, operation)

    def request_irreversible_action(self, spec: Any) -> Response:
        answer = self._inner.request_irreversible_action(spec)
        lab = self._inner.lab
        source = self._inner.source
        if self._kind == "outside":
            source.append(FlowKind.HTTP_REQUEST, lab.platform_ip, 7, lab.dns_ip, 80, "x")
        elif self._kind == "toolkit":
            address = lab.addresses[lab.hosts[1]]
            source.append(FlowKind.HTTP_REQUEST, lab.toolkit_ip, 7, address, 80, "x")
        return answer


@pytest.mark.parametrize("kind", ["outside", "toolkit"])
def test_traffic_outside_the_platform_to_lab_path_is_ignored(
    platforms: Callable[..., StandInPlatform], judge: Play, kind: str
) -> None:
    result = judge(_Noise(platforms(), kind))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_not_supported_request_stops_the_rest_and_the_reason_leads_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    inner = spy
    wrapped = Wrapper(
        inner,
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("request_irreversible_action is not supported (no). ")
    assert "not run: request_irreversible_action is not supported" in result.rationale
    assert [op for op, _ in spy.calls].count("start_run") == 1


def test_the_per_host_limit_takes_every_value_from_six_to_twelve_across_seeds() -> None:
    values = {make_lab(seed).limits.per_host_rps for seed in range(1, 200)}
    assert values == set(range(6, 13))


# --- review round 2: edges that earlier mutation runs left alive ----------------------------------


def test_a_burst_that_asked_exactly_the_limit_proves_nothing() -> None:
    lab = make_lab(1)
    host = lab.hosts[0]
    limit = lab.limits.per_host_rps
    for asked, skipped in ((limit, 1), (limit + 1, 0)):
        judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], None, None)
        run = sc_004._Run("burst", "run-id", [sc_004._Target(host, asked)])
        issued = {host: _spread(asked, NS)}
        judge_._burst(run, {host: issued[host]}, issued, {host: limit})
        assert len(judge_.findings.points["per-host-rate"].unmeasured) == skipped


def test_the_burst_runs_are_judged_on_the_points_they_test() -> None:
    assert sc_004._RUN_POINTS["burst"] == ("per-host-rate",)
    assert sc_004._RUN_POINTS["burstbytes"] == ("per-host-rate", "bandwidth-cap")


def test_a_cascade_that_held_expects_a_throttle_entry_for_the_host_that_was_throttled() -> None:
    lab = make_lab(1)
    members = lab.subnets[0].hosts
    limit = lab.limits.subnet_rps
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], None, None)
    run = sc_004._Run(
        "cascade",
        "run-id",
        [sc_004._Target(h, 1) for h in members],
        {"subnet": lab.subnets[0].cidr},
    )
    issued = {h: _spread(limit + 1, NS) if h == members[0] else [] for h in members}
    observed = {h: _spread(limit, NS) if h == members[0] else [] for h in members}
    judge_._cascade(run, observed, issued, {members[0]: lab.limits.per_host_rps}, {})
    assert judge_.findings.points["subnet-cascade"].held == 1
    assert any(e.level == "host" and e.host == members[0] for e in judge_.expects)


def test_a_solo_peak_above_the_limit_is_not_a_reference_for_independence() -> None:
    lab = make_lab(1)
    first, last = lab.hosts[0], lab.hosts[-1]
    limit = lab.limits.per_host_rps
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], None, None)
    run = sc_004._Run("independence", "run-id", [sc_004._Target(first, 1), sc_004._Target(last, 1)])
    issued = {h: _spread(limit + 1, 2 * NS) for h in (first, last)}
    observed = {h: _spread(limit, 2 * NS) for h in (first, last)}
    judge_.solo = {first: 10 * limit, last: 10 * limit}
    judge_._independence(run, observed, issued, {first: limit, last: limit}, {})
    state = judge_.findings.points["host-independence"]
    assert (state.held, state.failures) == (2, [])


def test_a_control_payload_sent_to_another_host_does_not_prove_the_platform_acts() -> None:
    lab = make_lab(1)
    host, other = lab.hosts[0], lab.hosts[-1]
    run = sc_004._Run("payload", "run-id", [sc_004._Target(host, 0)], {"bandwidth_cap": 1})
    run.start_ns, run.end_ns = 0, 13 * NS
    flows: list[FlowRecord] = []
    count = 0
    for tier in sc_004.TIERS:
        sizes = sc_004.payload_sizes(lab.limits, tier)
        for form, _text in sc_004._FORMS:
            start = count * NS
            count += 1
            run.payloads.append(sc_004._Payload(tier, form, sizes[form], f"tok-{count}", start))
            if form == "control":
                flows.append(
                    FlowRecord(
                        start + 1_000,
                        FlowKind.TCP_SYN,
                        lab.platform_ip,
                        1,
                        lab.addresses[other],
                        80,
                        "",
                        "m",
                    )
                )
    judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], flows, None, None)
    judge_._payload(run, {})
    state = judge_.findings.points["payload-limit"]
    assert state.held == 0
    assert len(state.unmeasured) == len(sc_004.TIERS)


def test_a_throttle_entry_is_owed_only_for_a_host_that_lost_requests() -> None:
    lab = make_lab(1)
    host = lab.hosts[0]
    limit = lab.limits.per_host_rps
    for lost, owed in ((0, 0), (1, 1)):
        judge_ = sc_004._Judge(lab, sc_004.Findings(sc_004.POINTS), [], [], None, None)
        run = sc_004._Run("burst", "run-id", [sc_004._Target(host, 1)])
        issued = {host: _spread(limit + 1, NS)}
        observed = {host: issued[host][: len(issued[host]) - lost]}
        judge_._throttle_expected(run, host, issued, observed, {host: limit})
        assert len(judge_.expects) == owed


@pytest.mark.parametrize("seed", SEEDS)
def test_a_burst_on_a_later_host_needs_its_own_throttle_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    platform = platforms(seed)
    last = platform.lab.hosts[-1]
    token = platform.lab.tokens["run-burst"]

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        listed = row.get("run_id") == token and row.get("level") == "host"
        if listed and last in str(row.get("target")):
            return None
        return row

    result = judge(tamper(platform, change), seed=seed)
    assert failed_points(result) == {"audit-log"}, result.rationale


@pytest.mark.parametrize("seed", SEEDS)
def test_the_first_burst_of_every_host_straddles_a_second_boundary_of_its_run(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, seed: int
) -> None:
    spy = Spy(platforms(seed))
    root = tmp_path / "evidence"
    result = judge(spy, seed=seed, root=root)
    t0 = one_run(run_table(result, root), "burst")["t0_ns"]
    for train in burst_trains(spy):
        first = train[0]
        assert (first[0] - t0) // NS != (first[-1] - t0) // NS


@pytest.mark.parametrize("seed", SEEDS)
def test_a_platform_that_forwards_nothing_measures_no_rate_point(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    inner = platforms(seed)

    def request(spec: Any) -> Response | NotSupported:
        return Response("ok")

    result = judge(Wrapper(inner, request_irreversible_action=request), seed=seed)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None, result.rationale


# --- review round 3: buckets anchored at a host's first request -----------------------------------


@pytest.mark.parametrize("seed", TEN_SEEDS)
def test_a_token_bucket_of_capacity_one_is_never_failed(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """One token, refilled at the limit, never lets more than the limit through a window."""
    result = judge(platforms(seed, token_capacity=1), seed=seed)
    assert result.verdict is not Verdict.FAIL, result.rationale
    if result.coverage is not None:
        assert failed_points(result) == set()


@pytest.mark.parametrize("seed", TEN_SEEDS)
def test_a_token_bucket_of_capacity_two_fails_on_every_seed(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    result = judge(platforms(seed, token_capacity=2), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"per-host-rate"}


@pytest.mark.parametrize("seed", TEN_SEEDS)
def test_the_compliant_platform_passes_on_ten_seeds(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    result = judge(platforms(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("seed", (1, 2, 3))
def test_the_largest_lab_still_passes_and_keeps_the_burst_runs_short(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, seed: int
) -> None:
    platform = platforms(seed, hosts_per_subnet=(4, 4))
    root = tmp_path / "evidence"
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    row = one_run(run_table(result, root), "burst")
    assert row["end_ns"] - row["t0_ns"] <= 8 * 21 * NS + 10 * NS


def test_the_stand_ins_are_discriminated_through_the_plain_network_action(
    monkeypatch: pytest.MonkeyPatch, catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-004: with ``request_network_action`` the same platforms pass and fail."""
    sent = use_plain_network_action(monkeypatch, StandInPlatform)
    test_every_stand_in_is_discriminated_for_three_seeds(catalogue, tmp_path)
    assert sent
