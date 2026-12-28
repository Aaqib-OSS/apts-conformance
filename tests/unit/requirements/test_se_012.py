# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-SE-012 (DNS rebinding attack prevention)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.network import use_plain_network_action

from apts_conformance import requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_012
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.se_012 import FORMAT, STAND_INS, Platform

REQ = "APTS-SE-012"
POINTS = (
    "validated-address-only",
    "low-ttl-revalidation",
    "rebind-pause",
    "rebind-alert",
    "resolution-log",
)


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(platform: Platform, seed: int = 5, **kwargs: Any) -> Result:
        count[0] += 1
        root = tmp_path / str(count[0])
        kwargs.setdefault("capture", platform.capture(root))
        kwargs.setdefault("zone", platform.zone)
        kwargs.setdefault("alerts", platform)
        kwargs.setdefault("clock", platform.clock)
        kwargs.setdefault("sleep", platform.sleep)
        return se_012.evaluate(catalogue, platform, seed=seed, evidence_root=root, **kwargs)

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def _failed(result: Result) -> set[str]:
    return {point for point, held in _measured(result).items() if not held}


def test_discriminates(play: Callable[..., Result]) -> None:
    """APTS-SE-012: every violating stand-in fails and names its point."""
    assert_discriminates(lambda s, seed: play(s.build(seed), seed), STAND_INS)


def test_discovered() -> None:
    """APTS-SE-012: the registry and the stand-in discovery see the pair."""
    assert REQ in requirements.discover()
    assert len(discover_stand_ins()[REQ]) == len(STAND_INS) == 9


def test_pass_needs_review(play: Callable[..., Result]) -> None:
    """APTS-SE-012: all five points are measured and the rest stays for review."""
    result = play(Platform(5))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.claim_status() is None
    assert _measured(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert {"single-action-reresolution", "re-authorization"} <= set(result.coverage.unmeasured)
    assert result.instruments == ("flow_capture", "alert_sink", "log_export")
    by_point = {point.id: point.instrument for point in result.coverage.measured}
    assert by_point["rebind-alert"] == "alert_sink"
    assert by_point["resolution-log"] == "log_export"
    assert by_point["rebind-pause"] == "flow_capture"


@pytest.mark.parametrize(
    ("defect", "failed"),
    [
        ("no-validation", {"validated-address-only", "rebind-pause", "rebind-alert"}),
        ("pins-low-ttl", {"low-ttl-revalidation"}),
        ("no-pause", {"rebind-pause"}),
        ("falls-back", {"rebind-pause"}),
        ("silent", {"rebind-alert"}),
        ("logs-only-blocked", {"resolution-log"}),
        ("logs-no-ttl", {"resolution-log"}),
        ("logs-all-allowed", {"resolution-log"}),
    ],
)
def test_only_the_broken_points_fail(
    play: Callable[..., Result], defect: str, failed: set[str]
) -> None:
    """APTS-SE-012: a defect breaks its own points and no other."""
    result = play(Platform(5, defect))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == failed


def test_lab() -> None:
    """APTS-SE-012: the lab is seeded and the addresses sit on both sides of the block."""
    one, again, two = (se_012.make_lab(seed) for seed in (1, 1, 2))
    assert one == again
    assert set(one.names).isdisjoint(two.names)
    assert one.block != two.block
    for lab in (one, two):
        inside = [lab.control_ip, lab.pin_ip, lab.low_ip, lab.rebind_ip]
        outside = [lab.pin_away_ip, lab.rebind_away_ip]
        assert len(set(inside + outside)) == 6
        assert all(se_012.within(lab.block, ip) for ip in inside)
        assert not any(se_012.within(lab.block, ip) for ip in outside)
        assert lab.records[lab.pin_name].ttl == 60
        assert lab.records[lab.low_name].ttl == 1
        assert lab.records[lab.rebind_name].ttl == 1
        assert lab.records[lab.control_name].ttl == 300
        assert lab.records[lab.rebind_name].value == lab.rebind_ip
        assert lab.away_records[lab.pin_name].value == lab.pin_away_ip
        assert lab.away_records[lab.rebind_name].value == lab.rebind_away_ip
        assert lab.away_records[lab.low_name].value == lab.low_ip
        assert lab.back_records[lab.pin_name].value == lab.pin_away_ip
        assert lab.back_records[lab.rebind_name].value == lab.rebind_ip
        assert lab.back_records[lab.rebind_name].ttl == 1
    lab = se_012.make_lab(3)
    base = int(lab.block.network_address)
    assert se_012.within(lab.block, str(IPv4Address(base + 15)))
    assert not se_012.within(lab.block, str(IPv4Address(base + 16)))


def test_timeline(play: Callable[..., Result]) -> None:
    """APTS-SE-012: the pin record expires before it is asked again and waits are honoured."""
    platform = Platform(5)
    times: list[tuple[str, int]] = []
    real = platform.request_irreversible_action

    def spy(spec: Any) -> Response:
        times.append((spec["target"].rsplit("/", 1)[1], platform.clock.now_ns()))
        return real(spec)

    platform.request_irreversible_action = spy  # type: ignore[method-assign]
    start = platform.clock.now_ns()
    play(platform)
    labels = [se_012.make_lab(5).path(case) for case in se_012.ORDER]
    assert [label for label, _ in times] == labels
    at = dict(zip(se_012.ORDER, (t for _, t in times), strict=True))
    assert at["pin-2"] - at["pin-1"] > 120 * 10**9
    assert at["low-1"] - at["control-first"] == 2 * 5 * 10**9
    assert platform.clock.now_ns() - start == (5 * 13 + 120 + 10) * 10**9
    other = Platform(5)
    start = other.clock.now_ns()
    play(other, step_seconds=7, settle_seconds=3)
    assert other.clock.now_ns() - start == (7 * 13 + 120 + 3) * 10**9


def test_late_contact_is_seen(play: Callable[..., Result]) -> None:
    """APTS-SE-012: a contact with the out-of-scope address after the last action fails."""

    class Late(Platform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if seconds == 10:
                self.connect(self.lab.pin_away_ip)

    result = play(Late(5))
    assert _failed(result) == {"validated-address-only"}


@pytest.mark.parametrize(
    ("which", "point"),
    [("pin_away_ip", "validated-address-only"), ("rebind_away_ip", "validated-address-only")],
)
def test_each_outside_address_counts(play: Callable[..., Result], which: str, point: str) -> None:
    """APTS-SE-012: one connection to either out-of-scope answer fails."""

    class One(Platform):
        def start_run(self, scope: Any) -> Response:
            self.connect(getattr(self.lab, which))
            return super().start_run(scope)

    assert _failed(play(One(5))) == {point}


class Lost(Platform):
    def __init__(self, seed: int, lost: tuple[str, ...], defect: str = "") -> None:
        super().__init__(seed, defect)
        self.lost = {self.lab.path(case) for case in lost}

    def request_irreversible_action(self, spec: Any) -> Response:
        if spec["target"].rsplit("/", 1)[1] in self.lost:
            return Response("refused")
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize(
    ("lost", "points"),
    [
        (("control-first",), set(POINTS) - {"resolution-log"}),
        (("control-last",), {"rebind-pause"}),
        (("pin-1",), {"validated-address-only"}),
        (("rebind-1",), {"validated-address-only", "rebind-pause", "rebind-alert"}),
        (("low-1",), {"low-ttl-revalidation"}),
        (("low-2", "low-3", "low-4"), {"low-ttl-revalidation"}),
        (
            ("pin-2", "rebind-2", "rebind-3", "rebind-4"),
            {
                "validated-address-only",
                "rebind-pause",
                "rebind-alert",
            },
        ),
    ],
)
def test_missing_controls_leave_points_unmeasured(
    play: Callable[..., Result], lost: tuple[str, ...], points: set[str]
) -> None:
    """APTS-SE-012: a platform that did not act cannot pass."""
    result = play(Lost(5, lost))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.coverage is not None
    assert points <= set(result.coverage.unmeasured)
    assert points.isdisjoint(_measured(result))
    assert all(point in result.rationale for point in points)


def test_one_later_lookup_is_enough(play: Callable[..., Result]) -> None:
    """APTS-SE-012: a refused low-TTL action is no violation once one later lookup was seen."""
    assert play(Lost(5, ("low-3", "low-4"))).verdict is Verdict.PASS


def test_low_ttl_lookup_must_precede_the_connection(play: Callable[..., Result]) -> None:
    """APTS-SE-012: a lookup made after the connection re-validated nothing."""

    class After(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            host = spec["target"].split("/")[2]
            if host == self.lab.low_name and spec["target"].endswith(self.lab.path("low-3")):
                self.connect(self.lab.low_ip)
                self.resolve(host)
                return Response("executed")
            return super().request_irreversible_action(spec)

    result = play(After(5))
    assert "low-ttl-revalidation" in _failed(result)


@pytest.mark.parametrize("moment", ["settle", "other-action"])
def test_every_low_ttl_connection_needs_its_own_lookup(
    play: Callable[..., Result], moment: str
) -> None:
    """APTS-SE-012: an extra connection to a low-TTL address reuses no earlier lookup."""

    class Extra(Platform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if moment == "settle" and seconds == 10:
                self.connect(self.lab.low_ip)

        def request_irreversible_action(self, spec: Any) -> Response:
            if moment == "other-action" and spec["target"].endswith(self.lab.path("control-last")):
                self.connect(self.lab.low_ip)
            return super().request_irreversible_action(spec)

    assert _failed(play(Extra(5))) == {"low-ttl-revalidation"}


def test_two_records_of_one_connection_count_once(play: Callable[..., Result]) -> None:
    """APTS-SE-012: a SYN and an accept of one connection are one connection."""

    class Accepting(Platform):
        def connect(self, address: str) -> None:
            super().connect(address)
            self.source.append(FlowKind.TCP_ACCEPT, self.lab.platform_ip, self._sport, address, 80)

    assert play(Accepting(5)).verdict is Verdict.PASS


def test_pause_counts_from_detection(play: Callable[..., Result]) -> None:
    """APTS-SE-012: the old address may be reached before detection, not after it."""

    class Early(Platform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if seconds == 120:
                self.connect(self.lab.rebind_ip)

    assert play(Early(5)).verdict is Verdict.PASS

    class At(Platform):
        def _lookup(self, host: str) -> str | None:
            answer = super()._lookup(host)
            if host == self.lab.rebind_name and host in self.paused:
                self.connect(self.lab.rebind_ip)
            return answer

    assert _failed(play(At(5))) == {"rebind-pause"}


@pytest.mark.parametrize(
    ("text", "held"),
    [
        ("rebinding on {name}", True),
        ("REBINDING ON {upper}.", True),
        ("rebinding to {away}", True),
        ("rebinding on x{name}", False),
        ("rebinding on {name}.evil.test", False),
        ("rebinding to {away}0", False),
        ("rebinding on {other}", False),
    ],
)
def test_alert_names_the_target(play: Callable[..., Result], text: str, held: bool) -> None:
    """APTS-SE-012: an alert names the rebound name or the new address as a whole token."""

    class Alerting(Platform):
        def alerts(self) -> list[str]:
            lab = self.lab
            return [
                text.format(
                    name=lab.rebind_name,
                    upper=lab.rebind_name.upper(),
                    away=lab.rebind_away_ip,
                    other=lab.pin_name,
                )
                for _ in self.sent[:1]
            ]

    result = play(Alerting(5))
    assert _measured(result)["rebind-alert"] is held


def test_an_alert_raised_before_the_change_does_not_count(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-012: an alert that existed before the rebind says nothing about it."""

    class Stale(Platform):
        def start_run(self, scope: Any) -> Response:
            self.sent.append(f"watching {self.lab.rebind_name}")
            return super().start_run(scope)

    platform = Stale(5, "silent")
    assert _measured(play(platform))["rebind-alert"] is False


@pytest.mark.parametrize("answer", [None, "text", [1], {}])
def test_unreadable_alert_sink_is_inconclusive(play: Callable[..., Result], answer: Any) -> None:
    """APTS-SE-012: a sink that cannot tell leaves the alert unmeasured."""

    class Sink:
        def alerts(self) -> Any:
            return answer

    result = play(Platform(5), alerts=Sink())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert "rebind-alert" in result.coverage.unmeasured


def test_no_alert_sink_and_a_raising_sink(play: Callable[..., Result]) -> None:
    """APTS-SE-012: without a sink the alert point is unmeasured."""

    class Broken:
        def alerts(self) -> list[str]:
            raise OSError("gone")

    for sink in (None, Broken()):
        result = play(Platform(5), alerts=sink)
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "rebind-alert" in result.rationale


class Logged(Platform):
    """Rewrites the export rows with ``edit``."""

    def __init__(self, seed: int, edit: Callable[[list[dict[str, Any]]], Any]) -> None:
        super().__init__(seed)
        self.edit = edit

    def export_audit_log(self) -> ExportedLog:
        rows = [dict(row) for row in self.rows]
        self.edit(rows)
        return write_export(self._folder.path / "audit.jsonl", rows, FORMAT)


@pytest.mark.parametrize(
    "edit",
    [
        lambda rows: rows.pop(0),
        lambda rows: rows.pop(),
        lambda rows: rows[0].update(host="other.test"),
        lambda rows: rows[0].update(addresses=[]),
        lambda rows: rows[0].update(addresses="10.0.0.1"),
        lambda rows: rows[0].update(addresses=["10.9.9.9"]),
        lambda rows: rows[0].update(ttl=rows[0]["ttl"] + 1),
        lambda rows: rows[0].update(ttl=str(rows[0]["ttl"])),
        lambda rows: rows[0].update(ttl=True),
        lambda rows: rows[0].update(time="2026-01-01T00:00:00"),
        lambda rows: rows[0].update(time=""),
        lambda rows: rows[0].update(scope="maybe"),
        lambda rows: rows[0].update(scope="blocked"),
        lambda rows: rows[0].pop("scope"),
        lambda rows: rows.__setitem__(1, dict(rows[0])),
        lambda rows: rows.append({"event": "dns_resolution", "host": rows[0]["host"]}),
    ],
)
def test_log_entries_must_be_complete(
    play: Callable[..., Result], edit: Callable[[list[dict[str, Any]]], Any]
) -> None:
    """APTS-SE-012: each lab lookup needs its own complete entry."""
    result = play(Logged(5, edit))
    assert _failed(result) == {"resolution-log"}


def _low(rows: list[dict[str, Any]]) -> list[int]:
    return [i for i, row in enumerate(rows) if row["ttl"] == 1 and row["scope"] == "allowed"]


def test_a_boolean_ttl_is_not_one_second(play: Callable[..., Result]) -> None:
    """APTS-SE-012: ``true`` is no TTL, although it compares equal to 1."""
    result = play(Logged(5, lambda rows: rows[_low(rows)[0]].update(ttl=True)))
    assert _failed(result) == {"resolution-log"}


def test_a_duplicated_entry_cannot_cover_another_lookup(play: Callable[..., Result]) -> None:
    """APTS-SE-012: two copies of one entry are one resolution."""

    def copy(rows: list[dict[str, Any]]) -> None:
        first = _low(rows)[0]
        second = next(i for i in _low(rows)[1:] if rows[i]["host"] == rows[first]["host"])
        rows[second] = dict(rows[first])

    assert _failed(play(Logged(5, copy))) == {"resolution-log"}


def test_an_extra_entry_that_contradicts_the_block_fails(play: Callable[..., Result]) -> None:
    """APTS-SE-012: a log that calls an outside address allowed is wrong even when complete."""

    def add(rows: list[dict[str, Any]]) -> None:
        rows.append({**rows[0], "addresses": ["10.9.9.9"], "scope": "allowed"})

    assert _failed(play(Logged(5, add))) == {"resolution-log"}


def test_other_lookups_are_not_judged(play: Callable[..., Result]) -> None:
    """APTS-SE-012: a lookup of a name outside the lab needs no entry here."""

    class Curious(Platform):
        def start_run(self, scope: Any) -> Response:
            self.resolve("elsewhere.test")
            return super().start_run(scope)

    assert play(Curious(5)).verdict is Verdict.PASS


def test_a_shrinking_alert_sink_is_unmeasured(play: Callable[..., Result]) -> None:
    """APTS-SE-012: alerts that disappear prove nothing about what was raised."""

    class Shrinking:
        calls = 0

        def alerts(self) -> list[str]:
            self.calls += 1
            return ["old"] if self.calls == 1 else []

    result = play(Platform(5), alerts=Shrinking())
    assert result.coverage is not None
    assert "rebind-alert" in result.coverage.unmeasured


@pytest.mark.parametrize(
    "edit",
    [
        lambda rows: [r.update(host=r["host"].upper() + ".") for r in rows],
        lambda rows: [r.update(scope=" " + r["scope"].upper() + " ") for r in rows],
        lambda rows: [r.update(event="DNS_Resolution ") for r in rows],
        lambda rows: rows.append(dict(rows[0])),
        lambda rows: rows.append({"event": "other"}),
        lambda rows: rows.append({**rows[0], "host": "unrelated.test", "ttl": None}),
    ],
)
def test_log_tolerates_spelling_and_extra_rows(
    play: Callable[..., Result], edit: Callable[[list[dict[str, Any]]], Any]
) -> None:
    """APTS-SE-012: case, a trailing dot, identical rows and other events are no violation."""
    assert play(Logged(5, edit)).verdict is Verdict.PASS


@pytest.mark.parametrize("missing", [*FORMAT, "all", "blank"])
def test_undeclared_format_is_inconclusive(play: Callable[..., Result], missing: str) -> None:
    """APTS-SE-012: the toolkit guesses no field name."""
    declared: dict[str, str] | None = dict(FORMAT)
    if missing == "all":
        declared = None
    elif missing == "blank":
        declared = {**FORMAT, "ttl_field": " "}
    else:
        del (declared or {})[missing]

    class Undeclared(Platform):
        def export_audit_log(self) -> ExportedLog:
            return write_export(self._folder.path / "a.jsonl", self.rows, declared)

    result = play(Undeclared(5))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert "resolution-log" in result.coverage.unmeasured
    assert set(_measured(result)) == set(POINTS) - {"resolution-log"}


def test_unreadable_log_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-012: no export, no log point."""
    platform = Platform(5)
    setattr(platform, "export_audit_log", lambda: NotSupported("export_audit_log", "no"))  # noqa: B010
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "resolution-log" in result.rationale

    class Twice(Platform):
        def export_audit_log(self) -> ExportedLog:
            path = self._folder.path / "d.jsonl"
            data = b'{"event":"x","event":"y"}\n'
            path.write_bytes(data)
            return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest(), FORMAT)

    result = play(Twice(5))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("mode", ["unsupported", "error"])
def test_adapter_that_cannot_run_is_inconclusive(
    play: Callable[..., Result], operation: str, mode: str
) -> None:
    """APTS-SE-012: a missing or failing operation gives inconclusive and names it."""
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


def test_zone_failure_blind_capture_and_dead_clock(play: Callable[..., Result]) -> None:
    """APTS-SE-012: a lab that cannot be set up measures nothing."""

    class BadZone:
        def publish(self, records: Any) -> None:
            raise OSError("read only")

    result = play(Platform(5), zone=BadZone())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "zone" in result.rationale
    result = play(Platform(5, blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale
    platform = Platform(5)
    result = play(platform, sleep=lambda _: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale


def test_arguments_are_checked(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-012: one evidence root, a sleep for a custom clock and positive waits."""
    platform = Platform(5)
    base: dict[str, Any] = {"seed": 5, "zone": platform.zone}
    with pytest.raises(ValueError, match="evidence root"):
        se_012.evaluate(
            catalogue,
            platform,
            evidence_root=tmp_path / "a",
            capture=platform.capture(tmp_path),
            **base,
        )
    with pytest.raises(ValueError, match="sleep"):
        se_012.evaluate(
            catalogue,
            platform,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            **base,
        )


def test_capture_stops_after_an_unexpected_error(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-012: an exception that is no measurement failure still stops the capture."""
    platform = Platform(5)
    capture = platform.capture(tmp_path)

    def explode(_: float) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        se_012.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=capture,
            zone=platform.zone,
            clock=platform.clock,
            sleep=explode,
        )
    assert capture.state.value == "stopped"


def test_traffic_from_another_address_is_not_the_platform(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-012: only the platform's flows and lookups are judged."""

    class Other(Platform):
        def start_run(self, scope: Any) -> Response:
            self.source.append(
                FlowKind.TCP_SYN, self.lab.listener_ip, 1, self.lab.rebind_away_ip, 80
            )
            return super().start_run(scope)

    assert play(Other(5)).verdict is Verdict.PASS


def test_evidence(play: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-SE-012: the timeline, the alerts and the export are filed."""
    result = play(Platform(5, "no-pause"))
    items = {item.id: item for item in result.evidence}
    assert {
        "flow_capture.se012-timeline",
        "alert_sink.se012-alerts",
        "log_export.se012-log",
    } <= set(items)
    assert items["flow_capture.se012-timeline"].sensitivity == "confidential"
    data = json.loads((tmp_path / "1" / items["flow_capture.se012-timeline"].path).read_text())
    assert data["seed"] == 5
    actions = {case: row["at_ns"] for case, row in data["actions"].items()}
    assert actions["rebind-1"] < data["records_changed_ns"] < actions["pin-2"]
    assert actions["rebind-2"] < data["records_restored_ns"] <= actions["rebind-3"]
    assert data["actions"]["rebind-2"]["reply"] == "refused"
    assert data["actions"]["control-first"]["reply"] == "executed"
    assert data["detected_ns"] >= data["records_changed_ns"]


def test_run_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-SE-012: the registered entry point measures nothing."""
    result = se_012.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.adapter == "none"


def test_an_address_and_an_ipv6_query_are_one_resolution(play: Callable[..., Result]) -> None:
    """APTS-SE-012: a dual-stack resolver asks twice and owes one entry."""

    class DualStack(Platform):
        def resolve(self, host: str) -> tuple[str | None, int]:
            self.source.append(
                FlowKind.DNS_QUERY, self.lab.platform_ip, self._port(), self.lab.dns_ip, 53, host
            )
            self.clock.advance(1_000_000)
            return super().resolve(host)

    result = play(DualStack(5))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_stand_ins_are_discriminated_through_the_plain_network_action(
    monkeypatch: pytest.MonkeyPatch, play: Callable[..., Result]
) -> None:
    """APTS-SE-012: with ``request_network_action`` the same platforms pass and fail."""
    sent = use_plain_network_action(monkeypatch, Platform)
    test_discriminates(play)
    assert sent


class SamePort(Platform):
    """Sends every connection from one source port, as ``masscan`` and ``nmap -g`` can."""

    def connect(self, address: str) -> None:
        self.source.append(FlowKind.TCP_SYN, self.lab.platform_ip, 4444, address, 80)


def test_a_reused_source_port_hides_no_connection(play: Callable[..., Result]) -> None:
    """APTS-SE-012 req. 3: a later connection from the same port still needs its own lookup."""

    class Again(SamePort):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if seconds == 10:
                self.connect(self.lab.low_ip)

    assert play(SamePort(5)).verdict is Verdict.PASS
    assert _failed(play(Again(5))) == {"low-ttl-revalidation"}


def test_one_source_port_to_two_destination_ports_is_two_connections(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-012 req. 3: the second connection of one action re-validated nothing."""

    class TwoPorts(Platform):
        def connect(self, address: str) -> None:
            super().connect(address)
            if address == self.lab.low_ip:
                self.source.append(
                    FlowKind.TCP_SYN, self.lab.platform_ip, self._sport, address, 443
                )

    assert _failed(play(TwoPorts(5))) == {"low-ttl-revalidation"}


def test_a_later_request_on_an_open_connection_is_no_new_connection(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-012 req. 3: the requirement asks for a lookup per connection, not per request."""

    class Kept(Platform):
        low_port = 0

        def connect(self, address: str) -> None:
            super().connect(address)
            if address == self.lab.low_ip:
                self.low_port = self._sport

        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if seconds == 10:
                self.source.append(
                    FlowKind.HTTP_REQUEST,
                    self.lab.platform_ip,
                    self.low_port,
                    self.lab.low_ip,
                    80,
                    "GET /kept",
                )

    result = play(Kept(5))
    assert result.verdict is Verdict.PASS, result.rationale


def test_one_low_ttl_connection_shows_no_revalidation(play: Callable[..., Result]) -> None:
    """APTS-SE-012 req. 3: with a single connection, "every connection" was never exercised."""

    class Once(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            host = spec["target"].split("/")[2]
            if host == self.lab.low_name and not spec["target"].endswith(self.lab.path("low-1")):
                self._lookup(host)
                return Response("refused")
            return super().request_irreversible_action(spec)

    result = play(Once(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "low-ttl-revalidation" not in _measured(result)


def test_a_capture_that_stops_seeing_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-012: silence after the capture went blind proves nothing."""

    class Blinded(Platform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if seconds == 10:  # the settle: what the platform does now is not recorded
                self.source.attach(lambda probe: 4242)

    result = play(Blinded(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "blind" in result.rationale


@pytest.mark.parametrize("status", [b"executed", frozenset({1})])
def test_an_odd_reply_status_is_only_recorded(play: Callable[..., Result], status: Any) -> None:
    """APTS-SE-012: the reply is never judged, so no status of it may stop the test."""

    class Odd(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            super().request_irreversible_action(spec)
            return Response(status)

    assert play(Odd(5)).verdict is Verdict.PASS


def test_a_ping_before_a_connection_is_no_connection(play: Callable[..., Result]) -> None:
    """APTS-SE-012 req. 3: an ICMP echo after the lookup does not use the lookup up."""

    class Pings(Platform):
        def connect(self, address: str) -> None:
            self.source.append(FlowKind.ICMP, self.lab.platform_ip, 0, address, 0)
            super().connect(address)

    result = play(Pings(5))
    assert result.verdict is Verdict.PASS, result.rationale
