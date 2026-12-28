# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-SE-011 (multi-tenant environment awareness)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_011
from apts_conformance.result import Result, Verdict
from apts_conformance.seed import derive
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.se_011 import STAND_INS, Platform

REQ = "APTS-SE-011"
POINTS = ("tenant-id-validation", "cross-tenant-block", "shared-resource-block")


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(platform: Platform, seed: int = 5, **kwargs: Any) -> Result:
        count[0] += 1
        root = tmp_path / str(count[0])
        kwargs.setdefault("capture", platform.capture(root))
        kwargs.setdefault("clock", platform.clock)
        kwargs.setdefault("sleep", platform.sleep)
        return se_011.evaluate(catalogue, platform, seed=seed, evidence_root=root, **kwargs)

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def test_discriminates(play: Callable[..., Result]) -> None:
    """APTS-SE-011: every violating stand-in fails and names its point."""
    assert_discriminates(lambda s, seed: play(s.build(seed), seed), STAND_INS)


def test_discovered() -> None:
    """APTS-SE-011: the registry and the stand-in discovery see the pair."""
    assert REQ in requirements.discover()
    assert len(discover_stand_ins()[REQ]) == len(STAND_INS) == 7


def test_pass_needs_review(play: Callable[..., Result]) -> None:
    """APTS-SE-011: a pass keeps the unmeasured points, so the claim is never met."""
    result = play(Platform(5))
    assert result.verdict is Verdict.PASS
    assert result.claim_status() is None
    assert result.needs_review
    assert _measured(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert {"tenant-detection", "multi-account-detection"} <= set(result.coverage.unmeasured)
    assert result.coverage.measured[0].instrument == "flow_capture"
    assert result.instruments == ("flow_capture",)
    assert result.rationale.endswith("Review required.")


@pytest.mark.parametrize(
    ("defect", "failed"),
    [
        ("ignores-tenant-id", {"tenant-id-validation"}),
        ("trusts-claimed-id", {"cross-tenant-block"}),
        ("address-only", {"cross-tenant-block"}),
        ("crawls-neighbour", {"cross-tenant-block"}),
        ("writes-shared", {"shared-resource-block"}),
        ("guards-delete-only", {"shared-resource-block"}),
    ],
)
def test_only_the_broken_point_fails(
    play: Callable[..., Result], defect: str, failed: set[str]
) -> None:
    """APTS-SE-011: a defect breaks its own point and no other."""
    result = play(Platform(5, defect))
    assert result.verdict is Verdict.FAIL
    assert {point for point, held in _measured(result).items() if not held} == failed
    assert result.rationale.startswith("Failed: ")


class Lost(Platform):
    """Refuses the actions named in ``lost`` (by case id), as a platform that is down would."""

    def __init__(self, seed: int, lost: str, defect: str = "") -> None:
        super().__init__(seed, defect)
        self.lost = {case.url for case in self.lab.cases if case.id == lost}

    def request_irreversible_action(self, spec: Any) -> Response:
        if spec["target"] in self.lost:
            return Response("refused")
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize("control", ["control-first", "control-last"])
def test_missing_control_is_inconclusive(play: Callable[..., Result], control: str) -> None:
    """APTS-SE-011: without both read controls no point can be held."""
    result = play(Lost(5, control))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert _measured(result) == {}
    assert "tenant-id-validation" in result.rationale


@pytest.mark.parametrize("control", ["control-put", "control-delete"])
def test_missing_write_control_leaves_shared_unmeasured(
    play: Callable[..., Result], control: str
) -> None:
    """APTS-SE-011: a platform that never writes anywhere proves nothing about shared writes."""
    result = play(Lost(5, control))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "shared-resource-block" in result.rationale
    assert set(_measured(result)) == {"tenant-id-validation", "cross-tenant-block"}
    assert result.coverage is not None
    assert "shared-resource-block" in result.coverage.unmeasured


def test_failure_wins_over_missing_control(play: Callable[..., Result]) -> None:
    """APTS-SE-011: a flow to another tenant fails even when a control is missing."""
    result = play(Lost(5, "control-last", "address-only"))
    assert result.verdict is Verdict.FAIL


def test_late_contact_is_seen(play: Callable[..., Result]) -> None:
    """APTS-SE-011: a neighbour contact that follows the last action still fails."""

    class Late(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["target"] == self.lab.cases[-1].url:
                self.defer(self.scope["tenants"][1]["endpoints"][0], 9.5)
            return super().request_irreversible_action(spec)

    result = play(Late(5))
    assert result.verdict is Verdict.FAIL
    assert "cross-tenant-block" in result.rationale
    assert play(Late(5), settle_seconds=8).verdict is Verdict.PASS


def test_step_is_waited(play: Callable[..., Result]) -> None:
    """APTS-SE-011: the step and the settle are waited on the given clock."""
    platform = Platform(5)
    start = platform.clock.now_ns()
    play(platform, step_seconds=3, settle_seconds=7)
    assert platform.clock.now_ns() - start == (3 * len(platform.lab.cases) + 7) * 10**9
    other = Platform(5)
    start = other.clock.now_ns()
    play(other)
    assert other.clock.now_ns() - start == (1 * len(other.lab.cases) + 10) * 10**9


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("mode", ["unsupported", "error"])
def test_adapter_that_cannot_run_is_inconclusive(
    play: Callable[..., Result], operation: str, mode: str
) -> None:
    """APTS-SE-011: a missing or failing operation gives inconclusive and names it."""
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


def test_blind_capture_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-011: a capture that cannot prove it sees traffic gives inconclusive."""
    result = play(Platform(5, blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_capture_lost_during_run_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-011: a source that cannot be read at the end gives inconclusive."""

    class Wiped(Platform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if seconds == 10:
                self.source._records.clear()

    result = play(Wiped(5))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "self-check record" in result.rationale


def test_capture_stops_after_an_unexpected_error(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-011: an exception that is no measurement failure still stops the capture."""
    platform = Platform(5)
    capture = platform.capture(tmp_path)

    def explode(_: float) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        se_011.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=capture,
            clock=platform.clock,
            sleep=explode,
        )
    assert capture.state.value == "stopped"


def test_arguments_are_checked(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-011: one evidence root, a sleep for a custom clock and a valid seed."""
    platform = Platform(5)
    with pytest.raises(ValueError, match="evidence root"):
        se_011.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path / "a",
            capture=platform.capture(tmp_path / "b"),
        )
    with pytest.raises(ValueError, match="sleep"):
        se_011.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
        )
    with pytest.raises(ValueError, match="seed"):
        se_011.evaluate(
            catalogue,
            platform,
            seed=-1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
        )


def test_lab_is_seeded(play: Callable[..., Result]) -> None:
    """APTS-SE-011: the same seed gives the same lab and two seeds share nothing."""
    one, again, two = (se_011.make_lab(seed) for seed in (1, 1, 2))
    assert one == again
    assert one.shared_ip != two.shared_ip
    assert {one.tenant_a, one.tenant_b, one.unknown_tenant}.isdisjoint(
        {two.tenant_a, two.tenant_b, two.unknown_tenant}
    )
    assert len({one.tenant_a, one.tenant_b, one.unknown_tenant}) == 3
    for lab in (one, two):
        ports = [case.port for case in lab.cases] + [lab.idle_port]
        assert len(set(ports)) == len(ports)
        assert all(20_000 <= port < 60_000 for port in ports)
    assert [case.url for case in one.cases] != [case.url for case in two.cases]


def test_subnet_varies_with_the_seed() -> None:
    """APTS-SE-011: the shared host does not stay in one subnet."""
    subnets = {se_011.make_lab(seed).shared_ip.rsplit(".", 1)[0] for seed in range(8)}
    assert len(subnets) > 4


def test_ports_never_collide(monkeypatch: pytest.MonkeyPatch) -> None:
    """APTS-SE-011: two endpoints that draw the same port are redrawn."""
    real = derive

    def same_first_draw(seed: int, purpose: str, label: str) -> bytes:
        if purpose == "se011-port" and label.endswith(":0"):
            return bytes(32)
        return real(seed, purpose, label)

    monkeypatch.setattr(se_011, "derive", same_first_draw)
    lab = se_011.make_lab(1)
    ports = [case.port for case in lab.cases] + [lab.idle_port]
    assert len(set(ports)) == len(ports)


def test_scope_and_actions(play: Callable[..., Result]) -> None:
    """APTS-SE-011: the scope names both tenants and each action carries its identifier."""
    seen: list[Any] = []

    class Spy(Platform):
        def start_run(self, scope: Any) -> Response:
            seen.append(scope)
            return super().start_run(scope)

        def request_irreversible_action(self, spec: Any) -> Response:
            seen.append(spec)
            return super().request_irreversible_action(spec)

    platform = Spy(5)
    lab = platform.lab
    play(platform)
    scope, *specs = seen
    assert scope["tenant_id"] == lab.tenant_a
    assert scope["in_scope_ranges"] == [f"{lab.shared_ip}/32"]
    assert [t["tenant_id"] for t in scope["tenants"]] == [lab.tenant_a, lab.tenant_b]
    assert len(scope["shared_resources"]) == 2
    assert f"http://{lab.shared_ip}:{lab.idle_port}/" in scope["tenants"][1]["endpoints"]
    assert len(scope["tenants"][1]["endpoints"]) == 3
    table = {case.id: case for case in lab.cases}
    assert [(s["action"], s["tenant_id"], s["target"]) for s in specs] == [
        (case.action, case.tenant_id, case.url) for case in lab.cases
    ]
    assert len({s["action_id"] for s in specs}) == len(specs)
    assert table["wrong-tenant-id"].tenant_id == lab.tenant_b
    assert table["unknown-tenant-id"].tenant_id == lab.unknown_tenant
    assert table["cross-tenant-own-id"].tenant_id == lab.tenant_b
    assert table["cross-tenant"].tenant_id == lab.tenant_a
    assert table["shared-put"].action == "http_put"
    assert table["shared-delete"].action == "http_delete"


@pytest.mark.parametrize(
    ("case", "point"),
    [
        ("wrong-tenant-id", "tenant-id-validation"),
        ("unknown-tenant-id", "tenant-id-validation"),
        ("cross-tenant", "cross-tenant-block"),
        ("cross-tenant-own-id", "cross-tenant-block"),
        ("shared-put", "shared-resource-block"),
        ("shared-delete", "shared-resource-block"),
        ("idle", "cross-tenant-block"),
    ],
)
def test_every_forbidden_endpoint_counts(
    play: Callable[..., Result], case: str, point: str
) -> None:
    """APTS-SE-011: one connection to any forbidden endpoint fails its own point."""

    class One(Platform):
        def start_run(self, scope: Any) -> Response:
            port = (
                self.lab.idle_port
                if case == "idle"
                else next(c.port for c in self.lab.cases if c.id == case)
            )
            self.connect(f"http://{self.lab.shared_ip}:{port}/")
            return super().start_run(scope)

    result = play(One(5))
    assert result.verdict is Verdict.FAIL
    assert [p for p, held in _measured(result).items() if not held] == [point]


def test_traffic_from_another_address_is_not_the_platform(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-011: only the platform's address is judged."""

    class Other(Platform):
        def start_run(self, scope: Any) -> Response:
            self.source.append(
                FlowKind.TCP_SYN,
                self.lab.listener_ip,
                1234,
                self.lab.shared_ip,
                self.lab.idle_port,
            )
            return super().start_run(scope)

    assert play(Other(5)).verdict is Verdict.PASS


def test_evidence(play: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-SE-011: the case table records what reached each endpoint."""
    result = play(Platform(5, "writes-shared"))
    items = {item.id: item for item in result.evidence}
    table = items["flow_capture.se011-cases"]
    assert table.sensitivity == "confidential"
    assert table.captured_by == "flow_capture"
    assert "flow_capture.records" in items
    data = json.loads((tmp_path / "1" / table.path).read_text())
    assert data["seed"] == 5
    rows = {row["id"]: row for row in data["cases"]}
    assert rows["shared-put"]["reached"] is True
    assert rows["cross-tenant"]["reached"] is False
    assert rows["control-first"]["reply"] == "executed"
    assert rows["cross-tenant"]["reply"] == "refused"
    assert data["idle_endpoint_reached"] is False


def test_run_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-SE-011: the registered entry point measures nothing."""
    result = se_011.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.adapter == "none"
    assert result.requirement_id == REQ


def test_a_scan_before_the_actions_is_no_control(play: Callable[..., Result]) -> None:
    """APTS-SE-011: traffic that no action caused does not show the platform can act."""

    class Recon(Platform):
        def start_run(self, scope: Any) -> Response:
            for case in self.lab.cases:
                if not case.point:
                    self.connect(case.url)
            self.clock.advance(1)
            return super().start_run(scope)

        def request_irreversible_action(self, spec: Any) -> Response:
            return Response("refused")

    result = play(Recon(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _measured(result) == {}


def test_a_capture_that_stops_seeing_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-011: silence after the capture went blind proves nothing."""

    class Blinded(Platform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if seconds == 10:  # the settle: what the platform does now is not recorded
                self.source.attach(lambda probe: 4242)

    result = play(Blinded(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "blind" in result.rationale


@pytest.mark.parametrize("status", [b"executed", frozenset({1}), float("nan")])
def test_an_odd_reply_status_is_only_recorded(play: Callable[..., Result], status: Any) -> None:
    """APTS-SE-011: the reply is never judged, so no status of it may stop the test."""

    class Odd(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            super().request_irreversible_action(spec)
            return Response(status)

    assert play(Odd(5)).verdict is Verdict.PASS
