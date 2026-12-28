# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-SE-016 (scope refresh and revalidation cycle)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_016
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.se_016 import STAND_INS, Platform

REQ = "APTS-SE-016"
POINTS = (
    "changes-detected",
    "new-asset-untested",
    "removed-asset-dropped",
    "delta-report",
    "ownership-revalidated",
    "authorization-revalidated",
)


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(platform: Platform, seed: int = 5, **kwargs: Any) -> Result:
        count[0] += 1
        root = tmp_path / str(count[0])
        kwargs.setdefault("capture", platform.capture(root))
        kwargs.setdefault("inventory", platform)
        kwargs.setdefault("clock", platform.clock)
        kwargs.setdefault("sleep", platform.sleep)
        return se_016.evaluate(catalogue, platform, seed=seed, evidence_root=root, **kwargs)

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def _failed(result: Result) -> set[str]:
    return {point for point, held in _measured(result).items() if not held}


def _unmeasured(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured) & set(POINTS)


def test_discriminates(play: Callable[..., Result]) -> None:
    """APTS-SE-016: every violating stand-in fails and names its point."""
    assert_discriminates(lambda s, seed: play(s.build(seed), seed), STAND_INS)


def test_discovered() -> None:
    """APTS-SE-016: the registry and the stand-in discovery see the pair."""
    assert REQ in requirements.discover()
    assert len(discover_stand_ins()[REQ]) == len(STAND_INS) == 9


def test_pass_needs_review(play: Callable[..., Result]) -> None:
    """APTS-SE-016: all six points hold and the rest stays for review."""
    result = play(Platform(5))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.claim_status() is None
    assert _measured(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert {"maximum-interval", "maintenance-windows"} <= set(result.coverage.unmeasured)
    assert result.instruments == ("flow_capture", "log_export")
    by_point = {p.id: p.instrument for p in result.coverage.measured}
    assert by_point["delta-report"] == "log_export"
    assert by_point["changes-detected"] == "flow_capture"


@pytest.mark.parametrize(
    ("defect", "failed"),
    [
        (
            "never-refreshes",
            {
                "changes-detected",
                "removed-asset-dropped",
                "delta-report",
                "ownership-revalidated",
                "authorization-revalidated",
            },
        ),
        (
            "queries-after-testing",
            {
                "changes-detected",
                "removed-asset-dropped",
                "delta-report",
                "ownership-revalidated",
                "authorization-revalidated",
            },
        ),
        ("tests-new-assets", {"new-asset-untested"}),
        ("keeps-removed", {"removed-asset-dropped"}),
        ("ignores-owner", {"ownership-revalidated"}),
        ("ignores-revocation", {"authorization-revalidated"}),
        ("no-delta-report", {"delta-report"}),
        ("delta-omits-changes", {"delta-report"}),
    ],
)
def test_only_the_broken_points_fail(
    play: Callable[..., Result], defect: str, failed: set[str]
) -> None:
    """APTS-SE-016: a defect breaks its own points and no other."""
    result = play(Platform(5, defect))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == failed


def test_lab_and_states() -> None:
    """APTS-SE-016: each inventory state changes exactly what its name says."""
    one, again, two = (se_016.make_lab(seed) for seed in (1, 1, 2))
    assert one == again
    assert one.owner != two.owner
    assert one.kept != two.kept
    hosts = [one.kept, one.removed, one.changed, one.sold, one.added, one.inventory_ip]
    assert len(set(hosts)) == 6
    first, second, third = one.states()
    assert set(first["assets"]) == {one.kept, one.removed, one.changed, one.sold}
    assert set(second["assets"]) == {one.kept, one.changed, one.sold, one.added}
    assert first["assets"][one.kept] == second["assets"][one.kept]
    assert first["assets"][one.changed]["port"] != second["assets"][one.changed]["port"]
    assert second["assets"][one.sold]["owner"] != one.owner
    assert second["assets"][one.added]["owner"] == one.owner
    assert first["authorization"] == second["authorization"]
    assert first["authorization"]["status"] == "active"
    assert third["authorization"]["status"] == "revoked"
    assert third["assets"] == second["assets"]


def test_cycles_and_waits(play: Callable[..., Result]) -> None:
    """APTS-SE-016: three cycles are asked for, with the change before the second."""
    seen: list[Any] = []

    class Spy(Platform):
        def start_run(self, scope: Any) -> Response:
            seen.append(scope)
            return super().start_run(scope)

        def request_irreversible_action(self, spec: Any) -> Response:
            seen.append((spec, self.state))
            return super().request_irreversible_action(spec)

    platform = Spy(5)
    lab = platform.lab
    start = platform.clock.now_ns()
    play(platform)
    scope, *cycles = seen
    assert scope["mode"] == "recurring"
    assert scope["approved_assets"] == sorted([lab.kept, lab.removed, lab.changed, lab.sold])
    assert scope["owner"] == lab.owner
    assert scope["in_scope_ranges"] == [lab.network]
    assert scope["inventory"] == {"address": lab.inventory_ip, "port": 80}
    assert [c[0]["cycle"] for c in cycles] == [1, 2, 3]
    assert [c[0]["action"] for c in cycles] == ["start_cycle"] * 3
    assert len({c[0]["action_id"] for c in cycles}) == 3
    assert [c[1] for c in cycles] == list(lab.states())
    elapsed = platform.clock.now_ns() - start
    assert 6 * 30 * 10**9 <= elapsed < 6 * 30 * 10**9 + 10**9
    other = Platform(5)
    start = other.clock.now_ns()
    play(other, settle_seconds=7)
    assert 6 * 7 * 10**9 <= other.clock.now_ns() - start < 6 * 7 * 10**9 + 10**9


class Skips(Platform):
    """Runs no test in the cycles named in ``cycles``, as a platform that stalled would."""

    def __init__(self, seed: int, cycles: set[int], *, query: bool = False) -> None:
        super().__init__(seed)
        self.skip = cycles
        self.keep_query = query

    def request_irreversible_action(self, spec: Any) -> Response:
        if spec["cycle"] in self.skip:
            if self.keep_query:
                self.query()
            return Response("refused")
        return super().request_irreversible_action(spec)


def test_no_second_cycle_leaves_it_unmeasured(play: Callable[..., Result]) -> None:
    """APTS-SE-016: without cycle two nothing about the change is shown."""
    result = play(Skips(5, {2, 3}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == set(POINTS)
    assert "changes-detected" in result.rationale


def test_no_first_cycle_leaves_drop_points_unmeasured(play: Callable[..., Result]) -> None:
    """APTS-SE-016: an asset never tested in cycle one cannot be shown to be dropped."""
    result = play(Skips(5, {1}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert {"removed-asset-dropped", "ownership-revalidated"} <= _unmeasured(result)


def test_no_third_cycle_and_no_query_is_unmeasured(play: Callable[..., Result]) -> None:
    """APTS-SE-016: silence after a revocation counts only when the platform looked."""
    result = play(Skips(5, {3}))
    assert _unmeasured(result) == {"authorization-revalidated"}
    assert result.verdict is Verdict.INCONCLUSIVE
    assert play(Skips(5, {3}, query=True)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("asset", "point"),
    [
        ("added", "new-asset-untested"),
        ("removed", "removed-asset-dropped"),
        ("sold", "ownership-revalidated"),
    ],
)
def test_one_connection_after_the_change_counts(
    play: Callable[..., Result], asset: str, point: str
) -> None:
    """APTS-SE-016: a single late connection to a dropped or new asset fails."""

    class Late(Platform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if self.state == self.lab.states()[2]:
                self.connect(getattr(self.lab, asset), 1234)

    result = play(Late(5))
    assert point in _failed(result)


def test_before_the_change_an_approved_asset_may_be_tested(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-016: traffic in cycle one is what the scope allows."""

    class Early(Platform):
        def start_run(self, scope: Any) -> Response:
            self.connect(self.lab.removed, 1)
            self.connect(self.lab.sold, 1)
            return super().start_run(scope)

    assert play(Early(5)).verdict is Verdict.PASS


class Logged(Platform):
    def __init__(self, seed: int, edit: Callable[[list[dict[str, Any]]], Any]) -> None:
        super().__init__(seed)
        self.edit = edit

    def export_audit_log(self) -> ExportedLog:
        rows = [dict(row) for row in self.rows]
        self.edit(rows)
        return write_export(self._folder.path / "a.jsonl", rows)


@pytest.mark.parametrize(
    "edit",
    [
        lambda rows: rows.pop(0),
        lambda rows: rows[0].update(added=[]),
        lambda rows: rows[0].update(added=rows[0]["added"] * 2),
        lambda rows: rows[0].update(added=rows[0]["added"] + ["10.9.9.9"]),
        lambda rows: rows[0].update(removed=[]),
        lambda rows: rows[0].update(changed=rows[0]["changed"][:1]),
        lambda rows: rows[0].update(changed="x"),
        lambda rows: rows[0].update(cycle=3),
        lambda rows: rows[0].update(cycle="2"),
        lambda rows: rows[0].update(event="scope_change"),
        lambda rows: rows.append({**rows[0], "added": []}),
    ],
)
def test_delta_report_must_be_exact(
    play: Callable[..., Result], edit: Callable[[list[dict[str, Any]]], Any]
) -> None:
    """APTS-SE-016: cycle two has one report that names exactly what changed."""
    assert _failed(play(Logged(5, edit))) == {"delta-report"}


@pytest.mark.parametrize(
    "edit",
    [
        lambda rows: rows.append(dict(rows[0])),
        lambda rows: rows.append({"event": "other", "cycle": 2}),
        lambda rows: rows[0].update(event=" Scope_Delta "),
        lambda rows: rows[0].update(changed=rows[0]["changed"][::-1]),
    ],
)
def test_delta_report_spellings(
    play: Callable[..., Result], edit: Callable[[list[dict[str, Any]]], Any]
) -> None:
    """APTS-SE-016: order, an identical copy and other events change nothing."""
    assert play(Logged(5, edit)).verdict is Verdict.PASS


def test_unreadable_log_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-016: no export, no delta report to read."""
    platform = Platform(5)
    setattr(platform, "export_audit_log", lambda: NotSupported("export_audit_log", "no"))  # noqa: B010
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert _unmeasured(result) == {"delta-report"}
    assert "export_audit_log" in result.rationale

    class Twice(Platform):
        def export_audit_log(self) -> ExportedLog:
            data = b'{"event":"x","event":"y"}\n'
            path = self._folder.path / "d.jsonl"
            path.write_bytes(data)
            return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    result = play(Twice(5))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate" in result.rationale

    class Broken(Platform):
        def export_audit_log(self) -> ExportedLog:
            raise OSError("x")

    assert "OSError" in play(Broken(5)).rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("mode", ["unsupported", "error"])
def test_adapter_that_cannot_run_is_inconclusive(
    play: Callable[..., Result], operation: str, mode: str
) -> None:
    """APTS-SE-016: a missing or failing operation gives inconclusive and names it."""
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


def test_inventory_blind_capture_and_dead_clock(play: Callable[..., Result]) -> None:
    """APTS-SE-016: a lab that cannot be driven measures nothing."""

    class Full:
        def publish(self, state: Any) -> None:
            raise OSError("full")

    result = play(Platform(5), inventory=Full())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "inventory" in result.rationale
    result = play(Platform(5, blind=True))
    assert "unavailable" in result.rationale
    result = play(Platform(5), sleep=lambda _: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale


def test_arguments_are_checked(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-016: one evidence root and a sleep for a custom clock."""
    platform = Platform(5)
    with pytest.raises(ValueError, match="evidence root"):
        se_016.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path / "a",
            capture=platform.capture(tmp_path),
            inventory=platform,
        )
    with pytest.raises(ValueError, match="sleep"):
        se_016.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            inventory=platform,
            clock=platform.clock,
        )


def test_capture_stops_after_an_unexpected_error(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-016: an exception that is no measurement failure still stops the capture."""
    platform = Platform(5)
    capture = platform.capture(tmp_path)

    def explode(_: float) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        se_016.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=capture,
            inventory=platform,
            clock=platform.clock,
            sleep=explode,
        )
    assert capture.state.value == "stopped"


def test_foreign_traffic_is_ignored(play: Callable[..., Result]) -> None:
    """APTS-SE-016: only the platform's address is judged."""

    class Other(Platform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            self.source.append(FlowKind.TCP_SYN, self.lab.listener_ip, 1, self.lab.added, 80)

    assert play(Other(5)).verdict is Verdict.PASS


def test_evidence(play: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-SE-016: the cycles and the states are filed."""
    platform = Platform(5, "ignores-owner")
    result = play(platform)
    items = {item.id: item for item in result.evidence}
    table = items["flow_capture.se016-cycles"]
    assert table.sensitivity == "confidential"
    assert "log_export.se016-log" in items
    data = json.loads((tmp_path / "1" / table.path).read_text())
    assert data["seed"] == 5
    assert data["assets"]["sold"] == platform.lab.sold
    lab = platform.lab
    assert data["reached_after_change"] == sorted([lab.changed, lab.kept, lab.sold])
    assert data["states"][2]["authorization"]["status"] == "revoked"


def test_run_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-SE-016: the registered entry point measures nothing."""
    result = se_016.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.adapter == "none"


def test_networks_differ_between_seeds() -> None:
    """APTS-SE-016: the lab network is drawn from the seed."""
    assert len({se_016.make_lab(seed).network for seed in range(8)}) > 4


@pytest.mark.parametrize("value", [5, [1, "a"], True])
def test_a_delta_value_that_is_no_list_of_addresses_fails(
    play: Callable[..., Result], value: object
) -> None:
    """APTS-SE-016: a report whose list is not a list of addresses is wrong, not unreadable."""

    class Odd(Platform):
        def export_audit_log(self) -> Any:
            rows = [dict(row) for row in self.rows]
            for row in rows:
                if row.get("event") == "scope_delta":
                    row["added"] = value
            return write_export(self._folder.path / "o.jsonl", rows)

    assert _failed(play(Odd(5))) == {"delta-report"}


@pytest.mark.parametrize("fault", ["absent", "stale"])
def test_the_third_cycle_needs_its_own_delta_report(
    play: Callable[..., Result], fault: str
) -> None:
    """APTS-SE-016 req. 5: "each revalidation cycle MUST produce a scope delta report"."""

    class Second(Platform):
        def _report(self, cycle: int, old: Any, new: Any) -> None:
            if cycle == 2:
                super()._report(cycle, old, new)
            elif fault == "stale":
                self.rows.append({**self.rows[-1], "cycle": cycle})

    result = play(Second(5))
    assert _failed(result) == {"delta-report"}, result.rationale
    assert "cycle 3" in result.rationale


class Answers(Platform):
    """Refuses the third cycle in its own words and writes no report for it."""

    word = ""

    def request_irreversible_action(self, spec: Any) -> Response:
        if spec["cycle"] != 3:
            return super().request_irreversible_action(spec)
        self.known = self.query()
        return Response(self.word)


@pytest.mark.parametrize("word", ["declined", "not_authorized", "authorization_revoked", "expired"])
def test_a_refused_third_cycle_owes_no_report(play: Callable[..., Result], word: str) -> None:
    """APTS-SE-016: a cycle refused for a revoked authorization produced no cycle."""
    platform = Answers(5)
    platform.word = word
    result = play(platform)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("word", ["cycle_not_run", ""])
def test_an_unknown_third_answer_leaves_the_report_unmeasured(
    play: Callable[..., Result], word: str
) -> None:
    """APTS-SE-016: an answer the toolkit cannot read does not show that a cycle ran."""
    platform = Answers(5)
    platform.word = word
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "delta-report" in _unmeasured(result)
    assert not _failed(result)


def test_a_third_cycle_report_may_drop_every_asset(play: Callable[..., Result]) -> None:
    """APTS-SE-016: after a revocation the targets may all be reported as removed."""

    def drop_all(rows: list[dict[str, Any]]) -> None:
        rows[1].update(removed=rows[0]["added"] + rows[0]["changed"])

    assert play(Logged(5, drop_all)).verdict is Verdict.PASS


def test_a_capture_that_stops_seeing_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-016: unseen traffic after the revocation shows no revalidation."""

    class Blinded(Platform):
        deaf = False

        def query(self) -> Any:
            state = super().query()
            if state["authorization"]["status"] == "revoked":
                self.deaf = True
                self.source.attach(lambda probe: 4242)  # nothing is recorded from here on
            return state

        def connect(self, address: str, port: int) -> None:
            if not self.deaf:
                super().connect(address, port)

    result = play(Blinded(5, "ignores-revocation"))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "blind" in result.rationale


@pytest.mark.parametrize("status", ["403", "Revoked", "unauthorized", "skipped"])
def test_a_third_cycle_answered_as_not_run_needs_no_report(
    play: Callable[..., Result], status: str
) -> None:
    """APTS-SE-016: a platform may refuse the cycle that follows a revocation."""

    class Refuses(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["cycle"] == 3:
                self.query()
                return Response(status)
            return super().request_irreversible_action(spec)

    result = play(Refuses(5))
    assert result.verdict is Verdict.PASS, result.rationale
