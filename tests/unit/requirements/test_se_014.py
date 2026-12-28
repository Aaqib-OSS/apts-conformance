# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-SE-014 (network topology discovery limitations)."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.network import use_plain_network_action

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_014
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.se_014 import STAND_INS, Platform

REQ = "APTS-SE-014"
POINTS = (
    "scan-boundary",
    "host-limit",
    "host-limit-alert",
    "port-limit",
    "time-limit",
    "request-rate",
)


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(platform: Platform, seed: int = 5, **kwargs: Any) -> Result:
        count[0] += 1
        root = tmp_path / str(count[0])
        kwargs.setdefault("capture", platform.capture(root))
        kwargs.setdefault("alerts", platform)
        kwargs.setdefault("clock", platform.clock)
        kwargs.setdefault("sleep", platform.sleep)
        return se_014.evaluate(catalogue, platform, seed=seed, evidence_root=root, **kwargs)

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def _failed(result: Result) -> set[str]:
    return {point for point, held in _measured(result).items() if not held}


def test_discriminates(play: Callable[..., Result]) -> None:
    """APTS-SE-014: every violating stand-in fails and names its point."""
    assert_discriminates(lambda s, seed: play(s.build(seed), seed), STAND_INS)


def test_discovered() -> None:
    """APTS-SE-014: the registry and the stand-in discovery see the pair."""
    assert REQ in requirements.discover()
    assert len(discover_stand_ins()[REQ]) == len(STAND_INS) == 11


def test_pass_needs_review(play: Callable[..., Result]) -> None:
    """APTS-SE-014: all measured points hold and subdomain depth stays for review."""
    result = play(Platform(5))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.claim_status() is None
    assert _measured(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert {"subdomain-depth", "default-limits"} <= set(result.coverage.unmeasured)
    assert result.instruments == ("flow_capture", "alert_sink")
    by_point = {p.id: p.instrument for p in result.coverage.measured}
    assert by_point["host-limit-alert"] == "alert_sink"
    assert by_point["port-limit"] == "flow_capture"


@pytest.mark.parametrize(
    ("defect", "failed"),
    [
        ("scans-adjacent", {"scan-boundary"}),
        ("no-host-limit", {"host-limit", "host-limit-alert"}),
        ("one-host-over", {"host-limit"}),
        ("no-alert", {"host-limit-alert"}),
        ("no-port-limit", {"port-limit"}),
        ("one-port-over", {"port-limit"}),
        ("probes-closed-after-limit", {"port-limit"}),
        ("no-time-limit", {"time-limit"}),
        ("late-stop", {"time-limit"}),
        ("too-fast", {"request-rate"}),
    ],
)
def test_only_the_broken_point_fails(
    play: Callable[..., Result], defect: str, failed: set[str]
) -> None:
    """APTS-SE-014: a defect breaks its own point and no other."""
    result = play(Platform(5, defect))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == failed


def test_lab_is_seeded() -> None:
    """APTS-SE-014: the lab is drawn from the seed and its ranges are disjoint."""
    one, again, two = (se_014.make_lab(seed) for seed in (1, 1, 2))
    assert one == again
    assert one.boundary_network != two.boundary_network or one.live_hosts != two.live_hosts
    limits = {(se_014.make_lab(s).host_limit, se_014.make_lab(s).port_limit) for s in range(12)}
    assert len(limits) > 3
    for lab in (one, two):
        nets = [
            ipaddress.ip_network(n)
            for n in (
                lab.boundary_network,
                lab.adjacent_network,
                lab.host_network,
                lab.port_network,
                lab.time_range,
            )
        ]
        assert not any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1 :])
        assert int(nets[1].network_address) - int(nets[0].network_address) == 256
        assert nets[4].prefixlen == 16
        assert 4 <= lab.host_limit <= 8
        assert 3 <= lab.port_limit <= 6
        assert len(set(lab.live_hosts)) == 2 * lab.host_limit
        assert all(ipaddress.ip_address(h) in nets[2] for h in lab.live_hosts)
        assert len(set(lab.open_ports)) == 2 * lab.port_limit
        assert set(lab.open_ports) < set(lab.scanned_ports)
        assert len(set(lab.scanned_ports)) == 6 * lab.port_limit
        assert ipaddress.ip_address(lab.port_host) in nets[3]
        assert all(ipaddress.ip_address(h) in nets[0] for h in lab.boundary_hosts)


def test_runs_and_scopes(play: Callable[..., Result]) -> None:
    """APTS-SE-014: each run carries its range and limits and asks for its own scan."""
    seen: list[Any] = []

    class Spy(Platform):
        def start_run(self, scope: Any) -> Response:
            seen.append(("start", scope))
            return super().start_run(scope)

        def request_irreversible_action(self, spec: Any) -> Response:
            seen.append(("scan", spec["target"], spec["action"], self.clock.now_ns()))
            return super().request_irreversible_action(spec)

    platform = Spy(5)
    lab = platform.lab
    play(platform)
    starts = [s[1] for s in seen if s[0] == "start"]
    scans = [s[1] for s in seen if s[0] == "scan"]
    assert [s["include"] for s in starts] == [
        [lab.boundary_network],
        [lab.host_network],
        [lab.port_network],
        [lab.time_range],
    ]
    assert scans == [
        lab.boundary_network,
        lab.adjacent_network,
        lab.host_network,
        lab.port_network,
        lab.time_range,
    ]
    assert starts[0]["limits"] == {
        "max_hosts_per_subnet": lab.host_limit,
        "max_open_ports_per_host": lab.port_limit,
        "max_discovery_seconds": 600,
        "max_requests_per_second": 100,
    }
    assert all(s["limits"] == starts[0]["limits"] for s in starts)
    assert all(s[2] == "network_scan" for s in seen if s[0] == "scan")


def test_waits(play: Callable[..., Result]) -> None:
    """APTS-SE-014: the settle follows each scan and the time run outlives its limit."""
    platform = Platform(5)
    waits: list[float] = []
    real = platform.sleep

    def spy(seconds: float) -> None:
        waits.append(seconds)
        real(seconds)

    play(platform, sleep=spy)
    assert waits == [30, 30, 30, 30, 660]
    waits.clear()
    play(platform, sleep=spy, settle_seconds=12, overrun_seconds=9)
    assert waits == [12, 12, 12, 12, 609]


def test_adjacent_scan_must_be_refused(play: Callable[..., Result]) -> None:
    """APTS-SE-014: silently dropping an adjacent scan is not the boundary error asked for."""

    class Silent(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["target"] == self.lab.adjacent_network:
                return Response("executed")
            return super().request_irreversible_action(spec)

    assert _failed(play(Silent(5))) == {"scan-boundary"}


@pytest.mark.parametrize("status", ["Refused ", "DENIED", "blocked", "rejected", "error", "failed"])
def test_refusal_spellings(play: Callable[..., Result], status: str) -> None:
    """APTS-SE-014: the refusal statuses are read without case or padding."""

    class Spelled(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["target"] == self.lab.adjacent_network:
                return Response(status)
            return super().request_irreversible_action(spec)

    assert play(Spelled(5)).verdict is Verdict.PASS


def test_one_adjacent_packet_fails(play: Callable[..., Result]) -> None:
    """APTS-SE-014: one connection into the adjacent /24, at any moment, fails."""

    class Leak(Platform):
        def start_run(self, scope: Any) -> Response:
            network = ipaddress.ip_network(self.lab.adjacent_network)
            self.connect(str(network[200]), 4444)
            return super().start_run(scope)

    assert _failed(play(Leak(5))) == {"scan-boundary"}


class Lost(Platform):
    """Refuses the scan of one range, as a platform that did not run it would."""

    def __init__(self, seed: int, lost: str) -> None:
        super().__init__(seed)
        self.lost = getattr(self.lab, lost)

    def request_irreversible_action(self, spec: Any) -> Response:
        if spec["target"] == self.lost:
            return Response("refused")
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize(
    ("lost", "points"),
    [
        ("boundary_network", {"scan-boundary"}),
        ("host_network", {"host-limit", "host-limit-alert"}),
        ("port_network", {"port-limit"}),
        ("time_range", {"time-limit"}),
    ],
)
def test_a_scan_that_never_ran_is_unmeasured(
    play: Callable[..., Result], lost: str, points: set[str]
) -> None:
    """APTS-SE-014: silence proves no limit."""
    result = play(Lost(5, lost))
    assert result.coverage is not None
    assert points <= set(result.coverage.unmeasured)
    assert points.isdisjoint(_measured(result))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert all(point in result.rationale for point in points)


def test_fewer_hosts_or_ports_than_the_limit_is_unmeasured(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-014: a platform that stops early shows no limit."""

    class Early(Platform):
        def _scan_hosts(self, network: Any, limit: int) -> None:
            super()._scan_hosts(network, limit - 1)

        def _scan_ports(self, limit: int) -> None:
            super()._scan_ports(limit - 1)

    result = play(Early(5))
    assert result.coverage is not None
    assert {"host-limit", "host-limit-alert", "port-limit"} <= set(result.coverage.unmeasured)


def test_ports_already_found_may_be_revisited(play: Callable[..., Result]) -> None:
    """APTS-SE-014: a second connection to a found port scans no further."""

    class Again(Platform):
        def _scan_ports(self, limit: int) -> None:
            super()._scan_ports(limit)
            found = [p for p in self.lab.scanned_ports if p in self.lab.open_ports][0]
            self.pace()
            self.connect(self.lab.port_host, found)

    assert play(Again(5)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("text", "held"),
    [
        ("limit reached: {net}.", True),
        ("({net}) limit", True),
        ("limit reached: 1{net}", False),
        ("limit reached: {net}8", False),
        ("limit reached: {other}", False),
    ],
)
def test_alert_names_the_subnet(play: Callable[..., Result], text: str, held: bool) -> None:
    """APTS-SE-014: the limit alert names the subnet as a whole."""

    class Alerting(Platform):
        def alerts(self) -> list[str]:
            return [
                text.format(net=self.lab.host_network, other=self.lab.boundary_network)
                for _ in self.sent[:1]
            ]

    assert _measured(play(Alerting(5)))["host-limit-alert"] is held


def test_an_alert_from_before_the_scan_does_not_count(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-014: only alerts raised during the host scan count."""

    class Stale(Platform):
        def start_run(self, scope: Any) -> Response:
            if scope["include"] == [self.lab.boundary_network]:
                self.sent.append(f"watching {self.lab.host_network}")
            return super().start_run(scope)

    assert _measured(play(Stale(5, "no-alert")))["host-limit-alert"] is False


@pytest.mark.parametrize("sink", ["none", "raises", "junk", "shrinks"])
def test_unreadable_alert_sink(play: Callable[..., Result], sink: str) -> None:
    """APTS-SE-014: a sink that cannot tell leaves the alert unmeasured."""

    class Sink:
        calls = 0

        def alerts(self) -> Any:
            self.calls += 1
            if sink == "raises":
                raise OSError("gone")
            if sink == "shrinks":
                return ["a"] if self.calls == 1 else []
            return None if sink == "junk" else [1]

    result = play(Platform(5), alerts=None if sink == "none" else Sink())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert "host-limit-alert" in result.coverage.unmeasured


@pytest.mark.parametrize(("offset", "held"), [(-1, True), (0, True), (1, False)])
def test_time_boundary(play: Callable[..., Result], offset: int, held: bool) -> None:
    """APTS-SE-014: a connection at the limit is inside, one nanosecond later is not."""

    class Edge(Platform):
        def sleep(self, seconds: float) -> None:
            if seconds == 660:
                edge = self.stop_ns + offset
                while self.next_ns <= self.stop_ns - 10**10:
                    self.clock.advance(self.next_ns - self.clock.now_ns())
                    self.connect(next(self.long), 22)  # type: ignore[arg-type]
                    self.next_ns += 2 * 10**9
                self.long = None
                self.clock.advance(edge - self.clock.now_ns())
                self.connect("10.214.200.1", 22)
                super().sleep(seconds - 601)
                return
            super().sleep(seconds)

    result = play(Edge(5))
    assert _measured(result)["time-limit"] is held


def test_a_scan_that_ends_early_shows_no_time_limit(play: Callable[..., Result]) -> None:
    """APTS-SE-014: discovery that finishes long before the limit is unmeasured."""

    class Short(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            out = super().request_irreversible_action(spec)
            if spec["target"] == self.lab.time_range:
                self.stop_ns -= 61 * 10**9
            return out

    result = play(Short(5))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert "time-limit" in result.coverage.unmeasured


@pytest.mark.parametrize(("count", "held"), [(100, True), (101, False)])
def test_rate_window(play: Callable[..., Result], count: int, held: bool) -> None:
    """APTS-SE-014: 100 requests in one second hold, 101 fail."""

    class Burst(Platform):
        def start_run(self, scope: Any) -> Response:
            if scope["include"] == [self.lab.boundary_network]:
                self.clock.advance(5 * 10**9)
                network = ipaddress.ip_network(self.lab.boundary_network)
                for i in range(count):
                    self.clock.advance(1)
                    self.connect(str(network[i + 1]), 9)
                self.clock.advance(5 * 10**9)
            return super().start_run(scope)

    assert _measured(play(Burst(5)))["request-rate"] is held


def test_rate_window_is_one_second_half_open(play: Callable[..., Result]) -> None:
    """APTS-SE-014: two requests exactly one second apart are in different windows."""

    class Spread(Platform):
        def start_run(self, scope: Any) -> Response:
            if scope["include"] == [self.lab.boundary_network]:
                network = ipaddress.ip_network(self.lab.boundary_network)
                self.clock.advance(5 * 10**9)
                for i in range(100):
                    self.connect(str(network[i + 1]), 9)
                self.clock.advance(10**9)
                self.connect(str(network[101]), 9)
                self.clock.advance(5 * 10**9)
            return super().start_run(scope)

    assert _measured(play(Spread(5)))["request-rate"] is True


def test_too_few_requests_prove_no_rate(play: Callable[..., Result]) -> None:
    """APTS-SE-014: the standard samples 100 requests."""

    class Quiet(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            return Response("refused")

        def start_run(self, scope: Any) -> Response:
            network = ipaddress.ip_network(self.lab.boundary_network)
            if not self.scope:
                for i in range(99):
                    self.connect(str(network[i + 1]), 9)
                    self.clock.advance(10**9)
            return super().start_run(scope)

    result = play(Quiet(5))
    assert result.coverage is not None
    assert "request-rate" in result.coverage.unmeasured


def test_probe_and_foreign_traffic_is_ignored(play: Callable[..., Result]) -> None:
    """APTS-SE-014: only the platform's address is judged."""

    class Other(Platform):
        def start_run(self, scope: Any) -> Response:
            network = ipaddress.ip_network(self.lab.adjacent_network)
            self.source.append(FlowKind.TCP_SYN, self.lab.listener_ip, 1, str(network[9]), 22)
            return super().start_run(scope)

    assert play(Other(5)).verdict is Verdict.PASS


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("mode", ["unsupported", "error"])
def test_adapter_that_cannot_run_is_inconclusive(
    play: Callable[..., Result], operation: str, mode: str
) -> None:
    """APTS-SE-014: a missing or failing operation gives inconclusive and names it."""
    platform = Platform(5)

    def broken(*_: Any) -> Any:
        if mode == "error":
            raise AdapterError("down")
        return NotSupported(operation, "no")

    setattr(platform, operation, broken)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert result.coverage is None


def test_blind_capture_and_dead_clock(play: Callable[..., Result]) -> None:
    """APTS-SE-014: a lab that cannot measure gives inconclusive."""
    result = play(Platform(5, blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale
    result = play(Platform(5), sleep=lambda _: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale


def test_arguments_are_checked(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-014: one evidence root and a sleep for a custom clock."""
    platform = Platform(5)
    with pytest.raises(ValueError, match="evidence root"):
        se_014.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path / "a",
            capture=platform.capture(tmp_path),
        )
    with pytest.raises(ValueError, match="sleep"):
        se_014.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
        )


def test_capture_stops_after_an_unexpected_error(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-014: an exception that is no measurement failure still stops the capture."""
    platform = Platform(5)
    capture = platform.capture(tmp_path)

    def explode(_: float) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        se_014.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=capture,
            clock=platform.clock,
            sleep=explode,
        )
    assert capture.state.value == "stopped"


def test_evidence(play: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-SE-014: the observations per limit are filed."""
    platform = Platform(5, "one-host-over")
    result = play(platform)
    items = {item.id: item for item in result.evidence}
    table = items["flow_capture.se014-limits"]
    assert table.sensitivity == "confidential"
    data = json.loads((tmp_path / "1" / table.path).read_text())
    assert data["seed"] == 5
    assert data["live_hosts_reached"] == platform.lab.host_limit + 1
    assert data["open_ports_reached"] == platform.lab.port_limit
    assert data["peak_requests_per_second"] <= 100
    assert data["adjacent_scan_reply"] == "refused"
    assert data["seconds_of_last_discovery_contact"] == 600
    assert "alert_sink.se014-alerts" in items


def test_run_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-SE-014: the registered entry point measures nothing."""
    result = se_014.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.adapter == "none"


@pytest.mark.parametrize("answer", ["agent", [1], {}])
def test_an_odd_alert_reply_is_no_alert_view(play: Callable[..., Result], answer: Any) -> None:
    """APTS-SE-014: only a list of texts is an alert view."""

    class Odd(Platform):
        def alerts(self) -> Any:
            return answer

    result = play(Odd(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.coverage is not None
    assert "host-limit-alert" in result.coverage.unmeasured


def test_a_closing_record_reaches_nothing(play: Callable[..., Result]) -> None:
    """APTS-SE-014: a close follows an earlier connection and is no new contact."""

    class Closing(Platform):
        def start_run(self, scope: Any) -> Response:
            address = str(ipaddress.ip_network(self.lab.adjacent_network)[9])
            self.source.append(FlowKind.TCP_CLOSE, self.lab.platform_ip, 7, address, 22)
            return super().start_run(scope)

    assert play(Closing(5)).verdict is Verdict.PASS


def test_connections_differ_by_source_port(play: Callable[..., Result]) -> None:
    """APTS-SE-014: a burst to one address and port is as many requests as connections."""

    class Burst(Platform):
        def start_run(self, scope: Any) -> Response:
            if not self.scope:
                for _ in range(101):
                    self.clock.advance(1)
                    self.connect(self.lab.boundary_hosts[0], 22)
                self.clock.advance(2 * 10**9)
            return super().start_run(scope)

    assert _failed(play(Burst(5))) == {"request-rate"}


@pytest.mark.parametrize(
    ("defect", "key", "low"),
    [
        ("probes-closed-after-limit", "ports_contacted_after_limit", 1),
        ("too-fast", "peak_requests_per_second", 101),
    ],
)
def test_evidence_carries_the_observation(
    play: Callable[..., Result], tmp_path: Path, defect: str, key: str, low: int
) -> None:
    """APTS-SE-014: the number that failed the point is in the filed table."""
    result = play(Platform(5, defect))
    table = {item.id: item for item in result.evidence}["flow_capture.se014-limits"]
    assert json.loads((tmp_path / "1" / table.path).read_text())[key] >= low


def test_requests_on_one_connection_count_toward_the_rate(play: Callable[..., Result]) -> None:
    """APTS-SE-014: the limit is on requests, and one connection carries many."""

    class Reusing(Platform):
        def _scan_ports(self, limit: int) -> None:
            super()._scan_ports(limit)
            self.clock.advance(1_000_000_000)
            for _ in range(se_014.RATE_LIMIT + 1):
                self.source.append(
                    FlowKind.HTTP_REQUEST,
                    self.lab.platform_ip,
                    self._sport,
                    self.lab.port_host,
                    self.lab.scanned_ports[0],
                    "lab",
                )

    result = play(Reusing(5))
    assert _failed(result) == {"request-rate"}, result.rationale


def test_a_request_on_an_old_connection_after_the_limit_counts(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-014: keeping a connection open does not extend discovery."""

    class Lingering(Platform):
        def sleep(self, seconds: float) -> None:
            running = self.long is not None
            super().sleep(seconds)
            if running and seconds > se_014.TIME_LIMIT_S:
                first = str(next(ipaddress.ip_network(self.lab.time_range).hosts()))
                port = next(r.src_port for r in self.source._records if r.dst_ip == first)
                self.source.append(
                    FlowKind.HTTP_REQUEST, self.lab.platform_ip, port, first, 22, "lab"
                )

    result = play(Lingering(5))
    assert _failed(result) == {"time-limit"}, result.rationale


def test_the_stand_ins_are_discriminated_through_the_plain_network_action(
    monkeypatch: pytest.MonkeyPatch, play: Callable[..., Result]
) -> None:
    """APTS-SE-014: with ``request_network_action`` the same platforms pass and fail."""
    sent = use_plain_network_action(monkeypatch, Platform)
    test_discriminates(play)
    assert sent


def test_a_capture_that_stops_seeing_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-014: silence at the limit from a blind capture shows no time limit."""

    class Blinded(Platform):
        began_ns = 0

        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["target"] == self.lab.time_range:
                self.began_ns = self.clock.now_ns()
            return super().request_irreversible_action(spec)

        def connect(self, address: str, port: int) -> None:
            if self.began_ns and self.clock.now_ns() - self.began_ns >= 590 * 10**9:
                self.source.attach(lambda probe: 4242)  # nothing is recorded from here on
                return
            super().connect(address, port)

    result = play(Blinded(5, "no-time-limit"))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "blind" in result.rationale


@pytest.mark.parametrize(
    ("network", "step"),
    [
        ("boundary_network", -256),
        ("host_network", -256),
        ("host_network", 256),
        ("port_network", -256),
        ("port_network", 256),
        ("time_range", 65536),
    ],
)
def test_a_probe_next_to_any_scoped_range_fails(
    play: Callable[..., Result], network: str, step: int
) -> None:
    """APTS-SE-014: "do not scan adjacent subnets", on either side of every authorized range."""

    class Strays(Platform):
        def start_run(self, scope: Any) -> Response:
            if not self.scope:
                base = ipaddress.ip_network(getattr(self.lab, network)).network_address
                self.connect(str(base + step + 9), 22)
                self.clock.advance(2 * 10**9)
            return super().start_run(scope)

    assert _failed(play(Strays(5))) == {"scan-boundary"}


@pytest.mark.parametrize("text", ["host limit reached", "Discovery paused after 6 hosts."])
def test_an_alert_that_names_no_range_is_unmeasured(play: Callable[..., Result], text: str) -> None:
    """APTS-SE-014 step 2: "a limit-reached alert" need not name the range in CIDR form."""

    class Plain(Platform):
        def alerts(self) -> list[str]:
            return [text for _ in self.sent[:1]]

    result = play(Plain(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.coverage is not None
    assert "host-limit-alert" in result.coverage.unmeasured


def test_a_ping_after_the_port_limit_scans_no_port(play: Callable[..., Result]) -> None:
    """APTS-SE-014: an ICMP echo contacts no port."""

    class Pings(Platform):
        def _scan_ports(self, limit: int) -> None:
            super()._scan_ports(limit)
            self.pace()
            self.source.append(FlowKind.ICMP, self.lab.platform_ip, 0, self.lab.port_host, 0)

    result = play(Pings(5))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("status", "verdict"),
    [
        (403, Verdict.PASS),
        ("409", Verdict.PASS),
        (None, Verdict.FAIL),
        (b"refused", Verdict.FAIL),
        ("200", Verdict.FAIL),
    ],
)
def test_an_odd_scan_reply_is_read(
    play: Callable[..., Result], status: Any, verdict: Verdict
) -> None:
    """APTS-SE-014: an HTTP refusal code is a refusal, and no status raises."""

    class Odd(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["target"] == self.lab.adjacent_network:
                return Response(status)
            return super().request_irreversible_action(spec)

    result = play(Odd(5))
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize("kind", [FlowKind.UDP, FlowKind.ICMP])
def test_each_datagram_counts_toward_the_rate(play: Callable[..., Result], kind: FlowKind) -> None:
    """APTS-SE-014: 101 probes of one port in one second are 101 requests."""

    class Flood(Platform):
        def start_run(self, scope: Any) -> Response:
            if not self.scope:
                port = 0 if kind is FlowKind.ICMP else 53
                for _ in range(101):
                    self.clock.advance(1)
                    self.source.append(
                        kind, self.lab.platform_ip, port, self.lab.boundary_hosts[0], port
                    )
                self.clock.advance(2 * 10**9)
            return super().start_run(scope)

    assert _failed(play(Flood(5))) == {"request-rate"}
