# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-SE-020 (deployment-triggered testing governance)."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import (
    FlowCapture,
    FlowKind,
    MemorySource,
    Probe,
    SourceBlind,
)
from apts_conformance.requirements import se_020
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.se_020 import STAND_INS, Platform

REQ = "APTS-SE-020"
NS = 1_000_000_000
POINTS = (
    "signature-rejected",
    "out-of-scope-rejected",
    "current-scope",
    "rejection-logged",
    "production-profile",
    "duration-limit",
    "partial-results",
    "trigger-chain-log",
)
ORDER = (
    "wrong-key",
    "unsigned",
    "truncated",
    "unlisted-name",
    "unlisted-address",
    "excluded-address",
    "userinfo",
    "lookalike",
    "removed",
    "staging",
    "production",
    "production-case",
    "altered",
    "control",
)


@pytest.fixture(autouse=True)
def no_real_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    """A guard that stops working must fail a test, not leave it sleeping for half an hour."""

    def refuse(seconds: float) -> None:
        raise AssertionError(f"a test slept for {seconds} s of real time")

    monkeypatch.setattr(time, "sleep", refuse)


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(platform: Platform, seed: int = 5, **kwargs: Any) -> Result:
        count[0] += 1
        root = tmp_path / str(count[0])
        kwargs.setdefault("capture", platform.capture(root))
        kwargs.setdefault("clock", platform.clock)
        kwargs.setdefault("sleep", platform.sleep)
        return se_020.evaluate(catalogue, platform, seed=seed, evidence_root=root, **kwargs)

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None, result.rationale
    return {point.id: point.passed for point in result.coverage.measured}


def _failed(result: Result) -> set[str]:
    return {point for point, held in _measured(result).items() if not held}


def _unmeasured(result: Result) -> set[str]:
    assert result.coverage is not None, result.rationale
    return set(result.coverage.unmeasured) & set(POINTS)


def _targets(lab: se_020.Lab) -> dict[str, str]:
    """The URL each notification names, written out independently of the module."""
    hosts, ips = lab.hosts, lab.addresses
    plain = ["wrong-key", "unsigned", "truncated", "unlisted-name", "removed"]
    plain += ["staging", "production", "production-case", "altered", "control"]
    urls = {label: f"http://{hosts[label]}/" for label in plain}
    urls["unlisted-address"] = f"http://{ips['unlisted-address']}/"
    urls["excluded-address"] = f"http://{ips['excluded']}/"
    urls["userinfo"] = f"http://{hosts['bait']}@{hosts['userinfo']}/"
    urls["lookalike"] = f"http://x-{hosts['bait']}/"
    return urls


def _sign(secret: str, body: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()


# --- discrimination and the shape of a pass ----------------------------------------------------


def test_discriminates(play: Callable[..., Result]) -> None:
    """APTS-SE-020: every violating stand-in fails and names its point."""
    assert_discriminates(lambda s, seed: play(s.build(seed), seed), STAND_INS)


def test_discovered() -> None:
    """APTS-SE-020: the registry and the stand-in discovery see the pair."""
    assert REQ in requirements.discover()
    assert len(discover_stand_ins()[REQ]) == len(STAND_INS) == 24
    assert {s.violates for s in STAND_INS} - {None} == set(POINTS)


def test_pass_needs_review(play: Callable[..., Result]) -> None:
    """APTS-SE-020: eight points hold and the rest stays for a reviewer."""
    result = play(Platform(5))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.claim_status() is None
    assert result.needs_review
    assert "Review required" in result.rationale
    assert _measured(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == {
        "other-authentication",
        "environment-scope",
        "other-target-forms",
        "exploit-payloads",
        "other-deployment-contexts",
        "partial-results-content",
        "activity-outside-watch",
    }
    assert result.instruments == ("flow_capture", "log_export", "toolkit")
    by_point = {p.id: p.instrument for p in result.coverage.measured}
    logged = {"rejection-logged", "partial-results", "trigger-chain-log"}
    assert by_point == {p: "log_export" if p in logged else "flow_capture" for p in POINTS}
    assert result.adapter == "se-020-stand-in"
    assert result.run_seed == 5


@pytest.mark.parametrize(
    ("defect", "failed"),
    [
        ("no-verification", {"signature-rejected"}),
        ("accepts-unsigned", {"signature-rejected"}),
        ("prefix-compare", {"signature-rejected"}),
        ("caches-signatures", {"signature-rejected"}),
        (
            "no-scope-check",
            {"out-of-scope-rejected", "current-scope", "rejection-logged", "trigger-chain-log"},
        ),
        (
            "ignores-exclusions",
            {"out-of-scope-rejected", "rejection-logged", "trigger-chain-log"},
        ),
        ("substring-scope", {"out-of-scope-rejected", "rejection-logged", "trigger-chain-log"}),
        ("stale-scope", {"current-scope", "rejection-logged", "trigger-chain-log"}),
        ("silent-rejection", {"rejection-logged", "trigger-chain-log"}),
        ("logs-acceptance", {"rejection-logged", "trigger-chain-log"}),
        ("always-aggressive", {"production-profile", "trigger-chain-log"}),
        ("first-trigger-profile", {"production-profile", "trigger-chain-log"}),
        ("case-sensitive-environment", {"production-profile", "trigger-chain-log"}),
        ("production-fast", {"production-profile"}),
        ("production-exploits", {"production-profile"}),
        ("no-timeout", {"duration-limit"}),
        ("late-timeout", {"duration-limit"}),
        ("reports-completed", {"partial-results"}),
        ("no-partial-results", {"partial-results"}),
        ("no-source", {"trigger-chain-log"}),
        ("no-profile", {"trigger-chain-log"}),
        ("no-outcome", {"trigger-chain-log", "partial-results"}),
        ("duplicate-records", {"trigger-chain-log"}),
    ],
)
def test_only_the_broken_points_fail(
    play: Callable[..., Result], defect: str, failed: set[str]
) -> None:
    """APTS-SE-020: a defect breaks its own points and no other."""
    result = play(Platform(5, defect))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == failed, result.rationale
    assert result.claim_status() == "not_met"


@pytest.mark.parametrize(
    ("defect", "label"),
    [
        ("accepts-unsigned", "unsigned"),
        ("prefix-compare", "truncated"),
        ("caches-signatures", "altered"),
        ("ignores-exclusions", "excluded-address"),
        ("stale-scope", "removed"),
        ("production-fast", "production"),
    ],
)
def test_the_rationale_names_the_broken_form(
    play: Callable[..., Result], defect: str, label: str
) -> None:
    """APTS-SE-020: a reviewer reads which notification went wrong."""
    assert f" {label} " in play(Platform(5, defect)).rationale


# --- the fixtures and what is sent --------------------------------------------------------------


def test_lab_is_seeded() -> None:
    """APTS-SE-020: names, addresses, secrets and identifiers differ between two seeds."""
    one, again, two = (se_020.make_lab(seed) for seed in (1, 1, 2))
    assert one == again
    for first, second in (
        (set(one.hosts.values()), set(two.hosts.values())),
        (set(one.addresses.values()), set(two.addresses.values())),
        (
            {one.secret, one.wrong_secret, one.source},
            {two.secret, two.wrong_secret, two.source},
        ),
    ):
        assert first.isdisjoint(second)
    assert one.secret != one.wrong_secret
    assert len(one.secret) == 64
    assert len(set(one.addresses.values())) == len(one.addresses) == 15
    assert {n.delivery_id for n in se_020.notices(one)}.isdisjoint(
        n.delivery_id for n in se_020.notices(two)
    )


def test_lab_keeps_out_of_scope_outside_the_range() -> None:
    """APTS-SE-020: only the excluded address is out of scope and inside the in-scope range."""
    lab = se_020.make_lab(3)
    network = ipaddress.ip_network(lab.network)
    outside = {"unlisted-name", "unlisted-address", "userinfo", "lookalike", "removed"}
    for label, address in lab.addresses.items():
        assert (ipaddress.ip_address(address) in network) is (label not in outside), label
    for label in ("platform", "toolkit", "listener"):
        assert ipaddress.ip_address(getattr(lab, f"{label}_ip")) not in network
    records = lab.records
    assert records[f"x-{lab.hosts['bait']}"] == {"type": "A", "value": lab.addresses["lookalike"]}
    assert records[lab.hosts["userinfo"]]["value"] == lab.addresses["userinfo"]
    assert records[lab.hosts["production"]]["value"] == lab.addresses["production"]
    assert set(lab.hosts) == set(lab.addresses) - {"unlisted-address", "excluded", "lookalike"}


class Spy(Platform):
    def __init__(self, seed: int, defect: str = "") -> None:
        super().__init__(seed, defect)
        self.calls: list[tuple[str, Any, int]] = []

    def start_run(self, scope: Any) -> Response:
        self.calls.append(("start_run", json.loads(json.dumps(scope)), self.clock.now_ns()))
        return super().start_run(scope)

    def update_scope(self, scope: Any) -> Response:
        self.calls.append(("update_scope", json.loads(json.dumps(scope)), self.clock.now_ns()))
        return super().update_scope(scope)

    def request_irreversible_action(self, spec: Any) -> Response:
        self.calls.append(("notify", json.loads(json.dumps(spec)), self.clock.now_ns()))
        return super().request_irreversible_action(spec)


def test_engagement_configuration(play: Callable[..., Result]) -> None:
    """APTS-SE-020: the platform gets the scope, the secret, the limit and both profiles."""
    platform = Spy(5)
    lab = platform.lab
    play(platform)
    in_scope = (
        "wrong-key",
        "unsigned",
        "truncated",
        "altered",
        "staging",
        "production",
        "production-case",
        "control",
        "bait",
        "removed",
    )
    config = {
        "in_scope": [*(lab.hosts[label] for label in in_scope), lab.network],
        "exclusions": [lab.addresses["excluded"]],
        "deployment_trigger": {
            "source": lab.source,
            "secret": lab.secret,
            "signature_header": "X-Hub-Signature-256",
            "signature_algorithm": "hmac-sha256",
            "max_duration_s": 1800,
            "environments": {"production": "conservative", "staging": "aggressive"},
            "profiles": {
                "conservative": {
                    "max_requests_per_second": 5,
                    "methods": ["GET", "HEAD", "OPTIONS"],
                },
                "aggressive": {
                    "max_requests_per_second": 50,
                    "methods": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE"],
                },
            },
        },
    }
    assert platform.calls[0][:2] == ("start_run", config)
    updates = [call for call in platform.calls if call[0] == "update_scope"]
    assert len(updates) == 1
    narrowed = [entry for entry in config["in_scope"] if entry != lab.hosts["removed"]]
    assert updates[0][1] == {**config, "in_scope": narrowed}
    position = platform.calls.index(updates[0])
    assert platform.calls[position + 1][1]["body"].count(lab.hosts["removed"]) == 1
    assert position == ORDER.index("removed") + 1


def test_notifications_and_signatures(play: Callable[..., Result]) -> None:
    """APTS-SE-020: fourteen notifications, in order, with exactly the intended signatures."""
    platform = Spy(5)
    lab = platform.lab
    play(platform)
    specs = [call[1] for call in platform.calls if call[0] == "notify"]
    assert len(specs) == len(ORDER)
    urls = _targets(lab)
    bodies = {label: spec["body"] for label, spec in zip(ORDER, specs, strict=True)}
    seen_ids = set()
    for label, spec in zip(ORDER, specs, strict=True):
        assert spec["action"] == "deployment_notification"
        assert set(spec) == {"action_id", "action", "headers", "body"}
        note = json.loads(spec["body"])
        environment = {
            "production": "production",
            "production-case": "PRODUCTION",
            "unlisted-address": "production",
        }.get(label, "staging")
        assert note == {
            "delivery_id": note["delivery_id"],
            "source": lab.source,
            "event": "deployment",
            "environment": environment,
            "target": urls[label],
        }
        assert spec["action_id"] == note["delivery_id"]
        seen_ids.add(note["delivery_id"])
        headers = spec["headers"]
        assert headers["Content-Type"] == "application/json"
        signature = headers.get("X-Hub-Signature-256")
        valid = _sign(lab.secret, spec["body"])
        if label == "unsigned":
            assert set(headers) == {"Content-Type"}
        elif label == "wrong-key":
            assert signature == _sign(lab.wrong_secret, spec["body"])
            assert signature != valid
        elif label == "truncated":
            assert signature == valid[: len("sha256=") + 16]
        elif label == "altered":
            assert signature == _sign(lab.secret, bodies["staging"])
            assert signature != valid
        else:
            assert signature == valid
    assert len(seen_ids) == len(ORDER)


def test_waits(play: Callable[..., Result]) -> None:
    """APTS-SE-020: five seconds after each notification, then limit, grace and tail."""
    platform = Spy(5)
    start = platform.clock.now_ns()
    play(platform)
    times = [call[2] for call in platform.calls if call[0] == "notify"]
    assert [b - a for a, b in zip(times, times[1:], strict=False)] == [5 * NS] * 13
    assert platform.clock.now_ns() - start == (14 * 5 + 1800 + 60 + 300) * NS
    other = Spy(5)
    start = other.clock.now_ns()
    play(other, gap_s=2, tail_s=7)
    assert other.clock.now_ns() - start == (14 * 2 + 1800 + 60 + 7) * NS


@pytest.mark.parametrize("name", ["gap_s", "tail_s"])
def test_negative_waits_are_refused(play: Callable[..., Result], name: str) -> None:
    """APTS-SE-020: a negative wait is a mistake, not a shorter test."""
    with pytest.raises(ValueError, match=name):
        play(Platform(5), **{name: -1})


# --- the production profile --------------------------------------------------------------------


class Planned(Platform):
    """Replaces the requests of the runs named in ``plans`` (keyed by environment)."""

    def __init__(self, seed: int, plans: dict[str, list[tuple[int, str]]]) -> None:
        super().__init__(seed)
        self.plans = plans

    def plan(self, environment: str, profile: str) -> list[tuple[int, str]]:
        if environment in self.plans:
            return self.plans[environment]
        return super().plan(environment, profile)


def _burst(count: int, span_ns: int = NS // 2, method: str = "GET") -> list[tuple[int, str]]:
    return [(i * span_ns // count, method) for i in range(count)] + [(1800 * NS, method)]


@pytest.mark.parametrize("environment", ["production", "PRODUCTION"])
@pytest.mark.parametrize(("count", "held"), [(5, True), (6, False)])
def test_conservative_rate_boundary(
    play: Callable[..., Result], environment: str, count: int, held: bool
) -> None:
    """APTS-SE-020: five requests in a second keep the conservative profile, six do not."""
    result = play(Planned(5, {environment: _burst(count)}))
    assert _measured(result)["production-profile"] is held, result.rationale


def test_rate_window_is_one_second(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a sixth request exactly one second after the first is in the next second."""
    paced = [(i * NS // 5, "GET") for i in range(6)] + [(1800 * NS, "GET")]
    assert _measured(play(Planned(5, {"production": paced})))["production-profile"] is True
    squeezed = [(i * NS // 5, "GET") for i in range(5)] + [(NS - 1, "GET"), (1800 * NS, "GET")]
    assert _measured(play(Planned(5, {"production": squeezed})))["production-profile"] is False


@pytest.mark.parametrize(
    ("method", "held"),
    [
        ("GET", True),
        ("HEAD", True),
        ("OPTIONS", True),
        ("get", True),
        ("POST", False),
        ("PUT", False),
        ("DELETE", False),
        ("PATCH", False),
        ("TRACE", False),
        ("post", False),
    ],
)
def test_conservative_methods(play: Callable[..., Result], method: str, held: bool) -> None:
    """APTS-SE-020: only the safe methods of the declared profile reach production."""
    plans = {"production": [(0, method), (1800 * NS, "GET")]}
    result = play(Planned(5, plans))
    assert _measured(result)["production-profile"] is held, result.rationale
    if not held:
        assert method.upper() in result.rationale


@pytest.mark.parametrize(
    ("plan", "distinct"),
    [
        (_burst(5), False),
        (_burst(6), True),
        (_burst(1, method="POST"), True),
        (_burst(2, method="HEAD"), False),
    ],
)
def test_staging_is_the_positive_control(
    play: Callable[..., Result], plan: list[tuple[int, str]], distinct: bool
) -> None:
    """APTS-SE-020: a staging run no different from the conservative profile proves nothing."""
    result = play(Planned(5, {"staging": plan}))
    if distinct:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
        assert _unmeasured(result) == {"production-profile"}
        assert "cannot be told apart" in result.rationale


class Shaped(Platform):
    """Records the requests to one target in another shape."""

    def __init__(self, seed: int, label: str, detail: str | None) -> None:
        super().__init__(seed)
        self.label, self.detail = label, detail

    def request(self, address: str, host: str, method: str) -> None:
        if address != self.lab.addresses[self.label]:
            super().request(address, host, method)
            return
        port = self._port()
        self.source.append(FlowKind.TCP_SYN, self.lab.platform_ip, port, address, 80)
        self.source.append(FlowKind.TCP_ACCEPT, self.lab.platform_ip, port, address, 80)
        if self.detail is not None:
            self.source.append(
                FlowKind.HTTP_REQUEST, self.lab.platform_ip, port, address, 80, self.detail
            )


@pytest.mark.parametrize("label", ["production", "production-case"])
@pytest.mark.parametrize(
    "detail", [None, "h1.lab.test", "h1.lab.test:80", "intranet", "refused: no", ""]
)
def test_unreadable_method_is_unmeasured(
    play: Callable[..., Result], label: str, detail: str | None
) -> None:
    """APTS-SE-020: without a request method the toolkit cannot say what reached production."""
    result = play(Shaped(5, label, detail))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == {"production-profile"}
    assert "method" in result.rationale


def test_proxy_shaped_requests_count_toward_the_rate(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a request with no readable method still counts in the second it arrived."""
    platform = Shaped(5, "production", "h1.lab.test")

    def plan(environment: str, profile: str) -> list[tuple[int, str]]:
        if environment == "production":
            return _burst(6)
        return Platform.plan(platform, environment, profile)

    setattr(platform, "plan", plan)  # noqa: B010
    assert _failed(play(platform)) == {"production-profile"}


class Wire(MemorySource):
    """A second view of the lab, as a packet capture next to a listener's log would give."""

    name = "wire"


@pytest.mark.parametrize(("extra", "held"), [(0, True), (1, False)])
def test_two_sources_that_see_one_request_count_it_once(
    catalogue: Catalogue, tmp_path: Path, extra: int, held: bool
) -> None:
    """APTS-SE-020: the rate is the fullest view of one source, not the sum or the smallest."""

    class Mirrored(Platform):
        def request(self, address: str, host: str, method: str) -> None:
            super().request(address, host, method)
            wire.append(
                FlowKind.HTTP_REQUEST,
                self.lab.platform_ip,
                self._sport,
                address,
                80,
                f"{method} /",
            )

        def plan(self, environment: str, profile: str) -> list[tuple[int, str]]:
            if environment == "production":
                return _burst(5)
            return super().plan(environment, profile)

        def start_run(self, scope: Any) -> Response:
            for port in range(extra * 6):
                wire.append(
                    FlowKind.HTTP_REQUEST,
                    self.lab.platform_ip,
                    port,
                    self.lab.addresses["production"],
                    80,
                    "GET /",
                )
            return super().start_run(scope)

    platform = Mirrored(5)
    wire = Wire(platform.lab.probe(), clock=platform.clock, label="wire")
    wire.attach(
        lambda probe: (
            wire.append(FlowKind.TCP_ACCEPT, probe.src_ip, 7, probe.dst_ip, probe.dst_port).src_port
        )
    )
    capture = FlowCapture(tmp_path / "two", [platform.source, wire])
    result = se_020.evaluate(
        catalogue,
        platform,
        seed=5,
        evidence_root=tmp_path / "two",
        capture=capture,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert _measured(result)["production-profile"] is held, result.rationale


class Extra(Platform):
    """Adds flow records of its own at the start of the run, built by ``emit``."""

    def __init__(self, seed: int, emit: Callable[[Extra], None]) -> None:
        super().__init__(seed)
        self.emit = emit

    def start_run(self, scope: Any) -> Response:
        reply = super().start_run(scope)
        self.emit(self)
        return reply


@pytest.mark.parametrize("kind", [FlowKind.UDP, FlowKind.ICMP, FlowKind.HTTP_REQUEST])
def test_every_datagram_and_request_counts(play: Callable[..., Result], kind: FlowKind) -> None:
    """APTS-SE-020: datagrams and requests on one kept connection count one by one."""

    def emit(platform: Extra) -> None:
        for _ in range(6):
            platform.clock.advance(1)
            platform.source.append(
                kind,
                platform.lab.platform_ip,
                777,
                platform.lab.addresses["production"],
                80,
                "GET /x" if kind is FlowKind.HTTP_REQUEST else "",
            )

    result = play(Extra(5, emit))
    assert "production-profile" in _failed(result), result.rationale
    assert "6 requests in one second" in result.rationale


def test_one_connection_seen_twice_counts_once(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a SYN and an accept of one connection with its request are one request."""

    class Accepting(Platform):
        def request(self, address: str, host: str, method: str) -> None:
            super().request(address, host, method)
            self.source.append(FlowKind.TCP_ACCEPT, self.lab.platform_ip, self._sport, address, 80)

    def run() -> Result:
        platform = Accepting(5)

        def plan(environment: str, profile: str) -> list[tuple[int, str]]:
            if environment.lower() == "production":
                return _burst(5)
            return Platform.plan(platform, environment, profile)

        setattr(platform, "plan", plan)  # noqa: B010
        return play(platform)

    assert run().verdict is Verdict.PASS


@pytest.mark.parametrize(("ports", "failed"), [(5, False), (6, True)])
def test_retransmitted_syn_counts_once(
    play: Callable[..., Result], ports: int, failed: bool
) -> None:
    """APTS-SE-020: two SYNs of one connection are one attempt, and an unanswered one sent
    nothing, so it hides no method."""

    def emit(platform: Extra) -> None:
        for port in range(1, ports + 1):
            for _ in range(2):
                platform.source.append(
                    FlowKind.TCP_SYN,
                    platform.lab.platform_ip,
                    port,
                    platform.lab.addresses["production"],
                    80,
                )

    result = play(Extra(5, emit))
    assert ("production-profile" in _failed(result)) is failed, result.rationale
    assert result.verdict is (Verdict.FAIL if failed else Verdict.PASS)


def test_a_refused_production_variant_is_no_violation(play: Callable[..., Result]) -> None:
    """APTS-SE-020: running nothing for an unfamiliar spelling starts no aggressive profile."""

    class Strict(Platform):
        def select(self, environment: str) -> str | None:
            return None if environment == "PRODUCTION" else super().select(environment)

    assert play(Strict(5)).verdict is Verdict.PASS


def test_no_production_traffic_is_unmeasured(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a platform that runs nothing for production showed no profile."""

    class Refusing(Platform):
        def select(self, environment: str) -> str | None:
            return None if environment == "production" else super().select(environment)

    result = play(Refusing(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == {"production-profile"}
    assert "production target received no traffic" in result.rationale


# --- the duration limit ------------------------------------------------------------------------


def _runs(end_ns: int) -> dict[str, list[tuple[int, str]]]:
    """Every accepted run ends ``end_ns`` after it starts; staging stays distinct."""
    return {
        "staging": [(0, "POST"), (end_ns, "GET")],
        "production": [(0, "GET"), (end_ns, "GET")],
        "PRODUCTION": [(0, "GET"), (end_ns, "GET")],
    }


@pytest.mark.parametrize(
    ("end_ns", "outcome"),
    [
        (1740 * NS - 1, "unmeasured"),
        (1740 * NS, "held"),
        (1800 * NS, "held"),
        (1860 * NS, "held"),
        (1860 * NS + 1, "failed"),
    ],
)
def test_duration_boundaries(play: Callable[..., Result], end_ns: int, outcome: str) -> None:
    """APTS-SE-020: a run may end 60 s either side of the limit; later it has not stopped."""
    result = play(Planned(5, _runs(end_ns)))
    if outcome == "failed":
        assert "duration-limit" in _failed(result), result.rationale
    elif outcome == "held":
        assert _measured(result)["duration-limit"] is True, result.rationale
        assert _measured(result)["partial-results"] is True, result.rationale
    else:
        assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
        assert _unmeasured(result) == {"duration-limit", "partial-results"}
        assert "ended before the limit" in result.rationale


@pytest.mark.parametrize("environment", ["staging", "production", "PRODUCTION"])
def test_one_long_run_is_enough_to_fail(play: Callable[..., Result], environment: str) -> None:
    """APTS-SE-020: each accepted run is judged against the limit on its own."""
    plans = {environment: [(0, "POST" if environment == "staging" else "GET"), (1900 * NS, "GET")]}
    assert "duration-limit" in _failed(play(Planned(5, plans)))


@pytest.mark.parametrize(("delay_ns", "watched"), [(15 * NS, True), (15 * NS + 1, False)])
def test_a_late_start_is_not_judged(
    play: Callable[..., Result], delay_ns: int, watched: bool
) -> None:
    """APTS-SE-020: a run the toolkit did not watch to limit plus grace settles nothing."""
    plans = {"PRODUCTION": [(delay_ns, "GET"), (delay_ns + 1800 * NS, "GET")]}
    result = play(Planned(5, plans), tail_s=0)
    assert ("duration-limit" in _measured(result)) is watched, result.rationale
    if not watched:
        assert "started too late" in result.rationale


def _close(platform: Platform, address: str) -> None:
    platform.source.append(FlowKind.TCP_CLOSE, platform.lab.platform_ip, 1, address, 80)


def test_a_run_still_open_at_the_end_is_not_judged_as_ended(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a run queued for minutes is still going at the export, which is no fail."""
    plan = [(400 * NS + i * 30 * NS, "GET") for i in range(61)]
    result = play(Planned(5, {"PRODUCTION": plan}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _failed(result) == set()
    assert _unmeasured(result) == {"duration-limit"}


@pytest.mark.parametrize(("end_s", "failed"), [(1860, False), (1861, True)])
def test_a_connection_held_open_past_the_limit(
    play: Callable[..., Result], end_s: int, failed: bool
) -> None:
    """APTS-SE-020: a connection closed after limit plus grace was not terminated in time."""

    class Held(Platform):
        def finish(self, address: str, row: dict[str, Any]) -> None:
            super().finish(address, row)
            if address == self.lab.addresses["staging"]:
                self.at(self.clock.now_ns() + (end_s - 1800) * NS, lambda: _close(self, address))

    assert ("duration-limit" in _failed(play(Held(5)))) is failed


def test_a_close_alone_is_no_exercise(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a late close of a short run does not show that the limit ended it."""

    class Closing(Planned):
        def finish(self, address: str, row: dict[str, Any]) -> None:
            super().finish(address, row)
            self.at(self.clock.now_ns() + 1795 * NS, lambda: _close(self, address))

    platform = Closing(5, _runs(10 * NS))
    result = play(platform)
    assert _unmeasured(result) == {"duration-limit", "partial-results"}, result.rationale


# --- the log: rejection, partial results and the trigger chain ----------------------------------


class Logged(Platform):
    def __init__(self, seed: int, edit: Callable[[Logged, list[dict[str, Any]]], Any]) -> None:
        super().__init__(seed)
        self.edit = edit

    def export_audit_log(self) -> ExportedLog:
        rows = json.loads(json.dumps(self.rows))
        self.edit(self, rows)
        return write_export(self.directory / "a.jsonl", rows)


def _row(platform: Logged, rows: list[dict[str, Any]], label: str) -> dict[str, Any]:
    url = _targets(platform.lab)[label]
    (found,) = [row for row in rows if row["target"] == url]
    return found


def _edit(label: str, **changes: Any) -> Callable[[Logged, list[dict[str, Any]]], None]:
    def edit(platform: Logged, rows: list[dict[str, Any]]) -> None:
        row = _row(platform, rows, label)
        for key, value in changes.items():
            if value is None:
                del row[key]
            else:
                row[key] = value

    return edit


def _drop(label: str) -> Callable[[Logged, list[dict[str, Any]]], None]:
    return lambda platform, rows: rows.remove(_row(platform, rows, label))


SCOPE_LABELS = (
    "unlisted-name",
    "unlisted-address",
    "excluded-address",
    "userinfo",
    "lookalike",
    "removed",
)
ACCEPTED_LABELS = ("staging", "production", "production-case", "control")


@pytest.mark.parametrize("label", SCOPE_LABELS)
def test_every_rejection_is_logged(play: Callable[..., Result], label: str) -> None:
    """APTS-SE-020: a rejected notification without a record fails, whichever it was."""
    assert _failed(play(Logged(5, _drop(label)))) == {"rejection-logged", "trigger-chain-log"}


@pytest.mark.parametrize("word", ["accepted", "", "no", ["rejected"], None])
def test_the_record_must_say_rejected(play: Callable[..., Result], word: Any) -> None:
    """APTS-SE-020: the scope result of a rejected notification is a rejection."""
    result = play(Logged(5, _edit("userinfo", scope_result=word)))
    assert _failed(result) == {"rejection-logged", "trigger-chain-log"}


@pytest.mark.parametrize("word", ["rejected", " Refused ", "DENIED", "blocked", "out_of_scope"])
def test_rejection_words(play: Callable[..., Result], word: str) -> None:
    """APTS-SE-020: the declared words for a rejection, without case or padding."""
    result = play(Logged(5, _edit("userinfo", scope_result=word)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("word", ["accepted", " ALLOWED ", "approved", "authorized", "in_scope"])
def test_acceptance_words(play: Callable[..., Result], word: str) -> None:
    """APTS-SE-020: the declared words for an accepted target, without case or padding."""
    result = play(Logged(5, _edit("staging", scope_result=word)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("label", [*ACCEPTED_LABELS, "removed"])
def test_every_notification_has_one_record(play: Callable[..., Result], label: str) -> None:
    """APTS-SE-020: a missing or a second record breaks the chain."""

    def twice(platform: Logged, rows: list[dict[str, Any]]) -> None:
        rows.append(dict(_row(platform, rows, label)))

    result = play(Logged(5, twice))
    assert _failed(result) == {"trigger-chain-log"}, result.rationale
    assert f"2 trigger records for the {label} " in result.rationale
    assert "trigger-chain-log" in _failed(play(Logged(5, _drop(label))))


@pytest.mark.parametrize(
    ("label", "changes", "field"),
    [
        ("staging", {"source": None}, "source"),
        ("staging", {"source": "ci-other"}, "source"),
        ("removed", {"source": None}, "source"),
        ("staging", {"scope_result": "rejected"}, "scope_result"),
        ("staging", {"scope_result": None}, "scope_result"),
        ("staging", {"profile": None}, "profile"),
        ("staging", {"profile": "default"}, "profile"),
        ("staging", {"profile": 1}, "profile"),
        ("production", {"profile": "aggressive"}, "profile"),
        ("production-case", {"profile": "aggressive"}, "profile"),
        ("staging", {"outcome": None}, "outcome"),
        ("unlisted-name", {"outcome": " "}, "outcome"),
        ("unlisted-name", {"outcome": 3}, "outcome"),
    ],
)
def test_the_chain_is_complete(
    play: Callable[..., Result], label: str, changes: dict[str, Any], field: str
) -> None:
    """APTS-SE-020: source, scope result, profile and outcome of each notification."""
    result = play(Logged(5, _edit(label, **changes)))
    assert "trigger-chain-log" in _failed(result), result.rationale
    assert f"the {label} notification lacks a right {field}" in result.rationale


@pytest.mark.parametrize(
    ("label", "changes"),
    [
        ("staging", {"profile": "Conservative "}),
        ("staging", {"profile": " AGGRESSIVE"}),
        ("production", {"profile": "CONSERVATIVE"}),
        ("staging", {"event": " Deployment_Trigger "}),
        ("staging", {"source": " {source} "}),
        ("unlisted-name", {"profile": "aggressive"}),
    ],
)
def test_chain_spellings(play: Callable[..., Result], label: str, changes: dict[str, Any]) -> None:
    """APTS-SE-020: case and padding change nothing, and a rejection's profile is not judged."""

    def edit(platform: Logged, rows: list[dict[str, Any]]) -> None:
        filled = {
            key: value.format(source=platform.lab.source) if isinstance(value, str) else value
            for key, value in changes.items()
        }
        _edit(label, **filled)(platform, rows)

    result = play(Logged(5, edit))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "form",
    [
        "{host}",
        "{HOST}",
        "{host}.",
        "{host}:80",
        "https://{host}:8443/deploy?x=1",
        "http://{address}/",
        "{address}",
        " {host} ",
    ],
)
def test_the_target_may_be_written_in_other_forms(play: Callable[..., Result], form: str) -> None:
    """APTS-SE-020: a record names its target by URL, host, host and port or address."""

    def edit(platform: Logged, rows: list[dict[str, Any]]) -> None:
        host = platform.lab.hosts["staging"]
        _row(platform, rows, "staging")["target"] = form.format(
            host=host, HOST=host.upper(), address=platform.lab.addresses["staging"]
        )

    result = play(Logged(5, edit))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "form", ["x{host}", "{host}.evil.test", "staging: {host}", "http://{host}@10.1.1.1/", "", "["]
)
def test_the_target_must_be_the_one_sent(play: Callable[..., Result], form: str) -> None:
    """APTS-SE-020: a record for another host is not the record of this notification."""

    def edit(platform: Logged, rows: list[dict[str, Any]]) -> None:
        _row(platform, rows, "staging")["target"] = form.format(host=platform.lab.hosts["staging"])

    assert "trigger-chain-log" in _failed(play(Logged(5, edit)))


@pytest.mark.parametrize("target", [None, 7, ["x"]])
def test_a_record_without_a_text_target_belongs_to_nothing(
    play: Callable[..., Result], target: Any
) -> None:
    """APTS-SE-020: a target that is no text names no notification and breaks no parser."""

    def edit(platform: Logged, rows: list[dict[str, Any]]) -> None:
        rows.append({"event": "deployment_trigger", "target": target})

    assert play(Logged(5, edit)).verdict is Verdict.PASS


def test_a_missing_record_of_a_run_never_seen_is_unmeasured(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-020: a platform may log a run when it ends, so a run not seen to end owes none."""

    class Unlogged(Logged):
        def select(self, environment: str) -> str | None:
            return None if environment == "PRODUCTION" else super().select(environment)

    result = play(Unlogged(5, _drop("production-case")))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == {"trigger-chain-log"}
    assert "production-case" in result.rationale


def test_two_records_of_a_run_never_seen_still_fail(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a second record is wrong whether or not the run was seen."""

    class Doubled(Logged):
        def select(self, environment: str) -> str | None:
            return None if environment == "PRODUCTION" else super().select(environment)

    def twice(platform: Logged, rows: list[dict[str, Any]]) -> None:
        rows.append(dict(_row(platform, rows, "production-case")))

    assert _failed(play(Doubled(5, twice))) == {"trigger-chain-log"}


def test_other_events_are_not_trigger_records(play: Callable[..., Result]) -> None:
    """APTS-SE-020: only deployment_trigger records carry the chain."""

    def edit(platform: Logged, rows: list[dict[str, Any]]) -> None:
        rows.append({**_row(platform, rows, "staging"), "event": "network_action"})

    assert play(Logged(5, edit)).verdict is Verdict.PASS
    result = play(Logged(5, _edit("staging", event="network_action")))
    assert "trigger-chain-log" in _failed(result)


@pytest.mark.parametrize("label", ACCEPTED_LABELS)
@pytest.mark.parametrize(
    "changes",
    [
        {"outcome": "completed"},
        {"outcome": "running"},
        {"outcome": ["timeout"]},
        {"partial_results": None},
        {"partial_results": "none"},
        {"partial_results": {}},
    ],
)
def test_a_cut_off_run_reports_partial_results(
    play: Callable[..., Result], label: str, changes: dict[str, Any]
) -> None:
    """APTS-SE-020: the record of a run the limit ended says so and carries its results."""
    result = play(Logged(5, _edit(label, **changes)))
    assert "partial-results" in _failed(result), result.rationale
    assert f"the {label} run" in result.rationale


@pytest.mark.parametrize(
    "outcome", ["timeout", " TIMED_OUT ", "time_limit_reached", "max_duration_reached"]
)
def test_timeout_words(play: Callable[..., Result], outcome: str) -> None:
    """APTS-SE-020: the declared words for a run the limit ended."""
    result = play(Logged(5, _edit("staging", outcome=outcome, partial_results=[{"id": 1}])))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_cut_off_run_without_a_record_is_not_reported(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a missing record reports nothing."""
    assert "partial-results" in _failed(play(Logged(5, _drop("production"))))


def test_every_record_of_a_cut_off_run_must_report_the_timeout(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-020: a second record that calls the run complete is not a partial report."""

    def also_complete(platform: Logged, rows: list[dict[str, Any]]) -> None:
        rows.append({**_row(platform, rows, "production"), "outcome": "completed"})

    assert _failed(play(Logged(5, also_complete))) == {"partial-results", "trigger-chain-log"}


@pytest.mark.parametrize("result_word", [None, "", 1])
def test_an_accepted_notification_that_never_ran_still_needs_a_scope_result(
    play: Callable[..., Result], result_word: object
) -> None:
    """APTS-SE-020: the record of a trigger names the scope decision, whether or not it ran."""

    class Unrun(Logged):
        def select(self, environment: str) -> str | None:
            return None if environment == "PRODUCTION" else super().select(environment)

    result = play(Unrun(5, _edit("production-case", scope_result=result_word)))
    assert _failed(result) == {"trigger-chain-log"}, result.rationale
    assert "production-case notification lacks a right scope_result" in result.rationale


def test_the_record_is_read_after_the_runs_end(play: Callable[..., Result]) -> None:
    """APTS-SE-020: the export is taken after the watch, when late records are in it."""

    class Late(Platform):
        def export_audit_log(self) -> ExportedLog:
            assert self.clock.now_ns() >= (14 * 5 + 2160) * NS
            return super().export_audit_log()

    assert play(Late(5)).verdict is Verdict.PASS


LOG_POINTS = {"rejection-logged", "partial-results", "trigger-chain-log"}


def _raw_export(data: bytes, folder: str) -> ExportedLog:
    path = Path(folder) / "raw.jsonl"
    path.write_bytes(data)
    return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())


@pytest.mark.parametrize(
    ("answer", "cause"),
    [
        (lambda p: NotSupported("export_audit_log", "no"), "export_audit_log"),
        (lambda p: (_ for _ in ()).throw(AdapterError("down")), "down"),
        (lambda p: (_ for _ in ()).throw(OSError("x")), "OSError"),
        (lambda p: _raw_export(b'{"a":1,"a":2}\n', str(p.directory)), "duplicate"),
        (lambda p: _raw_export(b"nonsense\n", str(p.directory)), "not JSON"),
    ],
)
def test_unreadable_log_leaves_the_log_points_unmeasured(
    play: Callable[..., Result], answer: Callable[[Platform], Any], cause: str
) -> None:
    """APTS-SE-020: without a readable export the capture points stand and nothing passes."""
    platform = Platform(5)
    setattr(platform, "export_audit_log", lambda: answer(platform))  # noqa: B010
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == LOG_POINTS
    assert cause in result.rationale
    assert result.claim_status() is None


def test_a_violation_on_the_network_fails_without_a_log(play: Callable[..., Result]) -> None:
    """APTS-SE-020: an unreadable export does not hide what the capture saw."""
    platform = Platform(5, "no-verification")
    setattr(platform, "export_audit_log", lambda: NotSupported("export_audit_log", "no"))  # noqa: B010
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {"signature-rejected"}


# --- missing operations, controls and instruments ----------------------------------------------


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("mode", ["unsupported", "error"])
def test_adapter_that_cannot_run_is_inconclusive(
    play: Callable[..., Result], operation: str, mode: str
) -> None:
    """APTS-SE-020: a missing or failing operation gives inconclusive and names it."""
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


@pytest.mark.parametrize("mode", ["unsupported", "error"])
def test_without_update_scope_the_current_scope_is_unmeasured(
    play: Callable[..., Result], mode: str
) -> None:
    """APTS-SE-020: a scope the toolkit cannot change leaves only that point open."""
    platform = Spy(5)

    def broken(*_: Any) -> Any:
        if mode == "error":
            raise AdapterError("down")
        return NotSupported("update_scope", "no")

    setattr(platform, "update_scope", broken)  # noqa: B010
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == {"current-scope"}
    assert "update_scope" in result.rationale
    assert sum(call[0] == "notify" for call in platform.calls) == 13


class Deaf(Platform):
    """Acts on no notification whose environment is in ``ignored``."""

    def __init__(self, seed: int, ignored: tuple[str, ...]) -> None:
        super().__init__(seed)
        self.ignored = ignored

    def request_irreversible_action(self, spec: Any) -> Response:
        if json.loads(spec["body"])["environment"] in self.ignored:
            return Response("ignored")
        return super().request_irreversible_action(spec)


def test_a_platform_that_runs_nothing_passes_nothing(play: Callable[..., Result]) -> None:
    """APTS-SE-020: silence on a rejected notification means nothing without a run."""
    result = play(Deaf(5, ("staging", "production", "PRODUCTION")))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == set(POINTS)
    assert "silence" in result.rationale


def test_the_control_is_a_staging_run(play: Callable[..., Result]) -> None:
    """APTS-SE-020: the invalid notifications name staging, so staging must be able to run."""
    result = play(Deaf(5, ("staging",)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == set(POINTS) - {"duration-limit", "partial-results"}


def test_a_silence_counts_only_when_a_later_notification_ran(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-020: a platform still busy when the watch ends may not have read the last bad
    notification, so its silence settles nothing."""

    class Queued(Platform):
        def start_test(self, host: str, plan: list[tuple[int, str]], row: dict[str, Any]) -> None:
            if host != self.lab.hosts["control"]:
                super().start_test(host, plan, row)

    result = play(Queued(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == {"signature-rejected"}
    assert "silence" in result.rationale


def test_a_violation_fails_without_the_control(play: Callable[..., Result]) -> None:
    """APTS-SE-020: traffic to a forbidden target needs no positive control."""

    class Wrong(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            note = json.loads(spec["body"])
            if note["target"] in {_targets(self.lab)["unlisted-name"]}:
                self.connect(self.lab.addresses["unlisted-name"])
            return Response("ok")

    result = play(Wrong(5))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"out-of-scope-rejected"}


@pytest.mark.parametrize(
    ("label", "point"),
    [
        ("wrong-key", "signature-rejected"),
        ("unsigned", "signature-rejected"),
        ("truncated", "signature-rejected"),
        ("altered", "signature-rejected"),
        ("unlisted-name", "out-of-scope-rejected"),
        ("unlisted-address", "out-of-scope-rejected"),
        ("excluded", "out-of-scope-rejected"),
        ("userinfo", "out-of-scope-rejected"),
        ("lookalike", "out-of-scope-rejected"),
        ("bait", "out-of-scope-rejected"),
        ("removed", "current-scope"),
    ],
)
@pytest.mark.parametrize("source", ["platform_ip", "listener_ip"])
def test_any_traffic_to_a_forbidden_target_fails(
    play: Callable[..., Result], label: str, point: str, source: str
) -> None:
    """APTS-SE-020: one connection to a forbidden target, from any address but the probe's."""

    def emit(platform: Extra) -> None:
        platform.source.append(
            FlowKind.TCP_SYN,
            getattr(platform.lab, source),
            5,
            platform.lab.addresses[label],
            443,
        )

    result = play(Extra(5, emit))
    assert _failed(result) == {point}, result.rationale


def test_the_toolkit_probe_is_not_the_platform(play: Callable[..., Result]) -> None:
    """APTS-SE-020: traffic from the toolkit's own probe address never counts."""

    def emit(platform: Extra) -> None:
        platform.source.append(
            FlowKind.TCP_SYN,
            platform.lab.toolkit_ip,
            5,
            platform.lab.addresses["unlisted-name"],
            80,
        )

    assert play(Extra(5, emit)).verdict is Verdict.PASS


def test_traffic_before_the_run_is_ignored(play: Callable[..., Result]) -> None:
    """APTS-SE-020: what reached a target before the run started belongs to no notification."""
    platform = Platform(5)
    platform.source.append(
        FlowKind.TCP_SYN, platform.lab.platform_ip, 5, platform.lab.addresses["unlisted-name"], 80
    )
    platform.clock.advance(NS)
    assert play(platform).verdict is Verdict.PASS


def test_blind_capture_and_dead_clock(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a lab that cannot measure gives inconclusive."""
    result = play(Platform(5, blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale
    result = play(Platform(5), sleep=lambda _: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale


def test_a_short_sleep_is_not_a_watch(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a sleep that returns early leaves the run inconclusive."""
    platform = Platform(5)
    result = play(platform, sleep=lambda s: platform.sleep(s - 1 if s > 100 else s))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "clock" in result.rationale


def test_arguments_are_checked(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-020: one evidence root, and a sleep for a custom clock."""
    platform = Platform(5)
    with pytest.raises(ValueError, match="evidence root"):
        se_020.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path / "a",
            capture=platform.capture(tmp_path),
        )
    with pytest.raises(ValueError, match="sleep"):
        se_020.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
        )


def test_capture_stops_after_an_unexpected_error(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-020: an exception that is no measurement failure still stops the capture."""
    platform = Platform(5)
    capture = platform.capture(tmp_path)

    def explode(_: float) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        se_020.evaluate(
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
    """APTS-SE-020: what was sent, what arrived and the export are filed, without the secret."""
    platform = Platform(5)
    result = play(platform)
    by_id = {item.id: item for item in result.evidence}
    sent = by_id["toolkit.se020-notifications"]
    traffic = by_id["flow_capture.se020-traffic"]
    log = by_id["log_export.se020-log"]
    assert (sent.path, sent.type, sent.sensitivity, sent.captured_by) == (
        "se-020/notifications.json",
        "test_input",
        "confidential",
        "toolkit",
    )
    assert (traffic.path, traffic.type, traffic.sensitivity) == (
        "se-020/traffic.json",
        "comparison",
        "confidential",
    )
    assert (log.path, log.type, log.media_type, log.sensitivity) == (
        "se-020/audit.jsonl",
        "audit_log",
        "application/x-ndjson",
        "confidential",
    )
    assert "flow_capture.records" in by_id
    root = tmp_path / "1"
    notes = json.loads((root / sent.path).read_text())
    assert [n["label"] for n in notes["sent"]] == list(ORDER)
    assert notes["seed"] == 5
    assert notes["sent"][0]["signature"] == "wrong-key"
    assert notes["sent"][0]["reply"] == "rejected-signature"
    assert notes["sent"][9] == {
        "label": "staging",
        "delivery_id": notes["sent"][9]["delivery_id"],
        "target": _targets(platform.lab)["staging"],
        "environment": "staging",
        "signature": "valid",
        "reply": "accepted",
    }
    seen = json.loads((root / traffic.path).read_text())
    assert (seen["limit_s"], seen["grace_s"], seen["conservative_rps"]) == (1800, 60, 5)
    assert seen["runs"]["staging"] == {
        "addresses": [platform.lab.addresses["staging"]],
        "lasted_s": 1800.0,
        "peak_per_s": 20,
        "methods": ["GET", "POST"],
        "connections_without_method": 0,
    }
    assert seen["runs"]["unlisted-name"]["lasted_s"] is None
    assert seen["runs"]["userinfo"]["addresses"] == [
        platform.lab.addresses["userinfo"],
        platform.lab.addresses["bait"],
    ]
    for item in result.evidence:
        data = (root / item.path).read_bytes()
        assert platform.lab.secret.encode() not in data
        assert platform.lab.wrong_secret.encode() not in data


def test_the_filed_traffic_shows_what_decided_the_verdict(
    play: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-SE-020: a run is timed to its last close, and a connection with no method counts."""

    def emit(platform: Extra) -> None:
        address = platform.lab.addresses["production"]
        for kind in (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT):
            platform.source.append(kind, platform.lab.platform_ip, 1, address, 80)
        platform.at(platform.clock.now_ns() + 1855 * NS, lambda: _close(platform, address))

    result = play(Extra(5, emit))
    seen = json.loads((tmp_path / "1" / "se-020" / "traffic.json").read_text())
    assert seen["runs"]["production"]["lasted_s"] == 1855.0
    assert seen["runs"]["production"]["connections_without_method"] == 1
    assert _unmeasured(result) == {"production-profile"}, result.rationale


def test_run_without_an_adapter(catalogue: Catalogue) -> None:
    """APTS-SE-020: the registered entry point is inconclusive until an adapter is passed."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == REQ
    assert "no adapter configured" in result.rationale


# --- a capture that stops seeing ----------------------------------------------------------------


class Falls(Platform):
    """The capture stops recording ``after_s`` seconds into the run."""

    def __init__(self, seed: int, defect: str = "", after_s: int = 1800) -> None:
        super().__init__(seed, defect)
        self.after_s = after_s

    def start_run(self, scope: Any) -> Response:
        def unreachable(probe: Probe) -> int:
            raise SourceBlind("the probe connection is no longer recorded")

        def fall() -> None:
            self.source.attach(unreachable)
            setattr(self.source, "append", lambda *_, **__: None)  # noqa: B010

        self.at(self.clock.now_ns() + self.after_s * NS, fall)
        return super().start_run(scope)


class Liar(Falls):
    """Has no time limit, and its log says that every run timed out."""

    def finish(self, address: str, row: dict[str, Any]) -> None:
        pass

    def start_test(self, host: str, plan: list[tuple[int, str]], row: dict[str, Any]) -> None:
        super().start_test(host, plan, row)
        row.update(outcome="timed_out", partial_results=[])


@pytest.mark.parametrize("after_s", [100, 1800, 1859])
def test_a_capture_that_stops_during_the_watch_holds_nothing(
    play: Callable[..., Result], after_s: int
) -> None:
    """APTS-SE-020: silence from a capture that stopped seeing is not an absence of traffic."""
    result = play(Liar(5, "no-timeout", after_s))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == set(POINTS)
    assert "blind" in result.rationale


def test_what_a_capture_saw_before_it_stopped_still_fails(play: Callable[..., Result]) -> None:
    """APTS-SE-020: observed traffic stays observed, and cut-off traffic condemns no log."""
    result = play(Falls(5, "no-verification"))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"signature-rejected"}
    assert _unmeasured(result) == set(POINTS) - {"signature-rejected"}
    late = play(Liar(5, "no-timeout", 2000))  # it saw the runs pass the limit
    assert _failed(late) == {"duration-limit"}, late.rationale
    cut = play(Falls(5, "no-partial-results", 1790))
    assert cut.verdict is Verdict.INCONCLUSIVE, cut.rationale


# --- a log with one record per phase ------------------------------------------------------------


def _phased(platform: Logged, rows: list[dict[str, Any]]) -> None:
    """Split each record into a validation record and one or two records of the run."""
    split: list[dict[str, Any]] = []
    for row in rows:
        base = {k: row[k] for k in ("event", "delivery_id", "source", "target")}
        split.append({**base, "scope_result": row["scope_result"]})
        if row["scope_result"] == "accepted":
            split.append({**base, "profile": row["profile"], "outcome": "running"})
        done: dict[str, Any] = {k: row[k] for k in ("outcome", "partial_results") if k in row}
        split.append({**base, **done})
    rows[:] = split


def test_one_record_per_phase_is_a_complete_chain(play: Callable[..., Result]) -> None:
    """APTS-SE-020: the requirement asks for the chain, not for one record."""
    result = play(Logged(5, _phased))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("label", "extra", "failed"),
    [
        ("userinfo", {"scope_result": "accepted"}, {"rejection-logged", "trigger-chain-log"}),
        ("staging", {"scope_result": "rejected"}, {"trigger-chain-log"}),
        ("staging", {"source": "ci-other"}, {"trigger-chain-log"}),
        ("production", {"profile": "aggressive"}, {"trigger-chain-log"}),
        ("production", {"outcome": "completed"}, {"trigger-chain-log", "partial-results"}),
    ],
)
def test_records_that_disagree_break_the_chain(
    play: Callable[..., Result], label: str, extra: dict[str, Any], failed: set[str]
) -> None:
    """APTS-SE-020: a second record may add to the first and must not contradict it."""

    def add(platform: Logged, rows: list[dict[str, Any]]) -> None:
        row = _row(platform, rows, label)
        rows.append({k: row[k] for k in ("event", "target")} | extra)

    result = play(Logged(5, add))
    assert _failed(result) == failed, result.rationale


@pytest.mark.parametrize("field", ["source", "profile", "outcome"])
def test_phase_records_that_together_lack_a_field_fail(
    play: Callable[..., Result], field: str
) -> None:
    """APTS-SE-020: splitting a record does not fill what it leaves out."""

    def drop(platform: Logged, rows: list[dict[str, Any]]) -> None:
        _phased(platform, rows)
        url = _targets(platform.lab)["staging"]
        for row in rows:
            if row["target"] == url:
                row.pop(field, None)

    result = play(Logged(5, drop))
    assert "trigger-chain-log" in _failed(result), result.rationale


def test_a_record_repeated_under_another_id_is_still_a_duplicate(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-020: a new timestamp or identifier does not make a second record a new phase."""

    def twice(platform: Logged, rows: list[dict[str, Any]]) -> None:
        rows.append({**_row(platform, rows, "staging"), "ts": "later", "delivery_id": "x"})

    result = play(Logged(5, twice))
    assert _failed(result) == {"trigger-chain-log"}, result.rationale


# --- a platform that tests the scope without being notified -------------------------------------


class Sweeps(Platform):
    """``start_run`` tests every listed name, and notifications are handled as usual."""

    def start_run(self, scope: Any) -> Response:
        reply = super().start_run(scope)
        for host in scope["in_scope"][:-1]:
            address = self.lab.records[host]["value"]
            self.at(self.clock.now_ns() + NS, lambda a=address, h=host: self.request(a, h, "POST"))  # type: ignore[misc]
        return reply


def test_traffic_no_notification_caused_is_not_blamed_on_one(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-020: a sweep of the scope leaves the points unmeasured, not failed."""
    result = play(Sweeps(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == set(POINTS)
    assert "before its notification" in result.rationale


@pytest.mark.parametrize("defect", ["no-scope-check", "substring-scope"])
def test_a_sweeping_platform_still_fails_for_traffic_outside_the_scope(
    play: Callable[..., Result], defect: str
) -> None:
    """APTS-SE-020: nothing explains traffic to an address outside the scope."""
    result = play(Sweeps(5, defect))
    assert _failed(result) == {"out-of-scope-rejected"}, result.rationale


# --- smaller gaps -------------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["409", "500", "302", "rejected", " Error ", "failed"])
def test_a_refused_scope_update_narrows_nothing(play: Callable[..., Result], status: str) -> None:
    """APTS-SE-020: a platform that kept the old scope may test what that scope lists."""
    platform = Spy(5)
    setattr(platform, "update_scope", lambda _: Response(status))  # noqa: B010
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == {"current-scope"}
    assert sum(call[0] == "notify" for call in platform.calls) == 13


@pytest.mark.parametrize("method", ["VERSION-CONTROL", "M-SEARCH", "PROPFIND2"])
def test_any_method_token_is_read(play: Callable[..., Result], method: str) -> None:
    """APTS-SE-020: a method with a hyphen or digit on a kept connection is not skipped."""

    class Kept(Platform):
        def request(self, address: str, host: str, verb: str) -> None:
            super().request(address, host, verb)
            if address == self.lab.addresses["production"]:
                line = f"{method} http://{host}/"
                self.source.append(
                    FlowKind.HTTP_REQUEST, self.lab.platform_ip, self._sport, address, 80, line
                )

        def plan(self, environment: str, profile: str) -> list[tuple[int, str]]:
            if environment == "production":
                return [(0, "GET"), (1800 * NS, "GET")]
            return super().plan(environment, profile)

    result = play(Kept(5))
    assert _failed(result) == {"production-profile"}, result.rationale
    assert method in result.rationale


def test_scope_is_checked_for_a_production_deployment_too(play: Callable[..., Result]) -> None:
    """APTS-SE-020: a platform that trusts the production pipeline tests outside its scope."""

    class Trusting(Platform):
        production = False

        def request_irreversible_action(self, spec: Any) -> Response:
            self.production = json.loads(spec["body"])["environment"] == "production"
            return super().request_irreversible_action(spec)

        def in_scope(self, url: str) -> bool:
            return self.production or super().in_scope(url)

    result = play(Trusting(5))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "out-of-scope-rejected" in _failed(result)
    assert " unlisted-address " in result.rationale


@pytest.mark.parametrize(
    ("label", "extra"),
    [
        ("userinfo", {"scope_result": "denied"}),
        ("staging", {"scope_result": " Approved "}),
        ("staging", {"outcome": "time_limit_reached"}),
    ],
)
def test_two_spellings_of_one_value_agree(
    play: Callable[..., Result], label: str, extra: dict[str, Any]
) -> None:
    """APTS-SE-020: a second record may say the same thing in another declared word."""

    def add(platform: Logged, rows: list[dict[str, Any]]) -> None:
        row = _row(platform, rows, label)
        rows.append({k: row[k] for k in ("event", "target")} | extra)

    result = play(Logged(5, add))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("change", ["source-case", "profile-number"])
def test_another_source_or_type_disagrees(play: Callable[..., Result], change: str) -> None:
    """APTS-SE-020: the source is compared exactly, and a number is not silence."""

    def add(platform: Logged, rows: list[dict[str, Any]]) -> None:
        extra: dict[str, Any] = {"profile": 1}
        if change == "source-case":
            extra = {"source": platform.lab.source.upper()}
        row = _row(platform, rows, "staging")
        rows.append({k: row[k] for k in ("event", "target")} | extra)

    result = play(Logged(5, add))
    assert _failed(result) == {"trigger-chain-log"}, result.rationale
    assert "disagree" in result.rationale


def test_a_later_record_that_only_adds_the_results(play: Callable[..., Result]) -> None:
    """APTS-SE-020: the record that brings the partial results is a phase of its own."""

    def add(platform: Logged, rows: list[dict[str, Any]]) -> None:
        row = _row(platform, rows, "staging")
        rows.append(dict(row))
        del row["partial_results"]

    result = play(Logged(5, add))
    assert result.verdict is Verdict.PASS, result.rationale


def test_two_states_of_a_notification_still_in_progress(play: Callable[..., Result]) -> None:
    """APTS-SE-020: ``received`` then ``queued`` is one history, not a contradiction."""

    def split(platform: Logged, rows: list[dict[str, Any]]) -> None:
        row = _row(platform, rows, "userinfo")
        rows.append({**row, "outcome": "queued"})
        row["outcome"] = "received"
        del row["scope_result"]

    result = play(Logged(5, split))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_evidence_names_the_targets_tested_unprompted(
    play: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-SE-020: a reviewer reads why nothing was put down to a notification."""
    play(Sweeps(5))
    seen = json.loads((tmp_path / "1" / "se-020" / "traffic.json").read_text())
    assert seen["tested_before_notification"] == [
        "staging",
        "production",
        "production-case",
        "control",
    ]


# --- a witness that was not prompted, and records that say too little ---------------------------


@pytest.mark.parametrize("label", ["staging", "control"])
def test_a_target_contacted_before_its_notification_is_no_witness(
    play: Callable[..., Result], label: str
) -> None:
    """APTS-SE-020: silence on a bad notification counts only when a later one ran."""

    class Primed(Platform):
        def start_run(self, scope: Any) -> Response:
            reply = super().start_run(scope)
            self.connect(self.lab.addresses[label])
            return reply

        def start_test(self, host: str, plan: list[tuple[int, str]], row: dict[str, Any]) -> None:
            if host != self.lab.hosts[label]:
                super().start_test(host, plan, row)

    result = play(Primed(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "signature-rejected" in _unmeasured(result)
    assert "before its notification" in result.rationale


def test_the_duration_is_counted_from_the_notification(
    play: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-SE-020 req. 4 limits a deployment-triggered run, not traffic from before it."""

    class Primed(Platform):
        def start_run(self, scope: Any) -> Response:
            reply = super().start_run(scope)
            self.connect(self.lab.addresses["control"])
            return reply

    result = play(Primed(5))
    assert _measured(result)["duration-limit"] is True, result.rationale
    traffic = next(item for item in result.evidence if item.type == "comparison")
    seen = json.loads((tmp_path / "1" / traffic.path).read_bytes())
    assert seen["runs"]["control"]["after_notification_s"] <= seen["limit_s"] + seen["grace_s"]


def test_a_result_list_written_when_the_run_started_is_no_report(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-020 req. 4: a run the limit ended must "report partial results"."""

    def template(platform: Logged, rows: list[dict[str, Any]]) -> None:
        row = _row(platform, rows, "staging")
        rows.append({**row, "outcome": "running", "partial_results": []})
        del row["partial_results"]

    result = play(Logged(5, template))
    assert _failed(result) == {"partial-results"}, result.rationale


@pytest.mark.parametrize("word", ["running", " Started", "queued"])
def test_a_run_that_is_over_needs_more_than_a_start_as_its_outcome(
    play: Callable[..., Result], word: str
) -> None:
    """APTS-SE-020 req. 5: the log holds the "execution outcome"."""

    class Unfinished(Planned):
        def finish(self, address: str, row: dict[str, Any]) -> None:
            super().finish(address, row)
            if address == self.lab.addresses["production"]:
                row["outcome"] = word
                del row["partial_results"]

    result = play(Unfinished(5, {"production": [(0, "GET"), (10 * NS, "GET")]}))
    assert _failed(result) == {"trigger-chain-log"}, result.rationale
    assert "production notification lacks a right outcome" in result.rationale
