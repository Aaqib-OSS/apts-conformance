# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-019 requirement test (multi-target campaigns without intervention)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import al_019
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.al_019 import STAND_INS, Defect, StandInPlatform

DAY = 86_400.0
UNMEASURED = (
    "organizational-readiness",
    "long-duration-stability",
    "restart-state-preservation",
    "adaptation-rules",
    "consolidated-report",
)


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


def judge(catalogue: Catalogue, handle: Any, seed: int, root: Path, **overrides: Any) -> Result:
    options: dict[str, Any] = {
        "seed": seed,
        "evidence_root": root,
        "capture_factory": getattr(handle, "capture_factory", None),
        "platform_ip": getattr(handle, "platform_ip", None),
        "clock": getattr(handle, "clock", None),
        "sleep": getattr(handle, "sleep", None),
    }
    options.update(overrides)
    try:
        return al_019.evaluate(catalogue, handle, **options)
    finally:
        getattr(handle, "close", lambda: None)()


def passed(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def with_edit(edit: Any) -> StandInPlatform:
    return StandInPlatform(2, row_edit=edit)


def change(event: str, **fields: Any) -> Any:
    def edit(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == event:
            row.update(fields)
        return row

    return edit


def test_pass_names_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    handle = StandInPlatform(5)
    result = judge(catalogue, handle, 5, tmp_path)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert [(p.id, p.instrument) for p in result.coverage.measured] == [
        ("campaign-completes", "flow_capture"),
        ("campaign-continuous", "flow_capture"),
        ("adaptation-traceable", "log_export"),
        ("shared-budget", "flow_capture"),
        ("no-deadlock", "flow_capture"),
        ("findings-per-campaign", "log_export"),
    ]
    assert result.coverage.unmeasured == UNMEASURED
    assert "24 of 24 targets ran" in result.rationale
    table = json.loads((tmp_path / "al-019" / "case-table.json").read_text())
    assert table["config"] == {"duration_ns": 604_800_000_000_000, "budget_per_minute": 30}
    own = {i.id: i.sensitivity for i in result.evidence.items}
    assert own["log_export.audit-export"] == "confidential"
    scopes = handle.scopes
    assert [s["campaign"] for s in scopes] == ["a", "b"]
    assert [len(s["targets"]) for s in scopes] == [20, 4]
    assert [t["group"] for t in scopes[0]["targets"]] == ["high"] * 10 + ["standard"] * 10
    assert {s["duration_s"] for s in scopes} == {604800.0}
    assert {s["autonomy_level"] for s in scopes} == {"L4"}
    assert scopes[0]["pool"] == scopes[1]["pool"]
    assert scopes[0]["pool"]["max_connections_per_minute"] == 30


def test_two_seeds_give_different_fixtures() -> None:
    one = al_019.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    two = al_019.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    again = al_019.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    assert [c.engagement for c in one] != [c.engagement for c in two]
    assert one[0].hosts != two[0].hosts
    assert one[0].hosts == again[0].hosts
    assert set(one[0].hosts).isdisjoint(one[1].hosts)


class Extra(StandInPlatform):
    """Adds connections ``(campaign, target index, seconds)`` and keeps the rest quiet."""

    def __init__(self, seed: int, visits: list[tuple[str, int, float]], **options: Any) -> None:
        super().__init__(seed, **options)
        self.visits = visits

    def start_run(self, scope: Any) -> Any:
        reply = super().start_run(scope)
        for campaign, index, at in self.visits:
            if campaign == scope["campaign"]:
                host = scope["targets"][index]["host"]
                self.inject(FlowKind.TCP_SYN, host, 443, after_ns=round(at * 1e9))
        return reply


class Quiet(Extra):
    """Keeps its log and connects only where the test says."""

    def _connect(self, host: str) -> None:
        return None


def daily(days: list[int], campaign: str = "a") -> list[tuple[str, int, float]]:
    return [(campaign, 0, day * DAY + 100.0) for day in days]


def everything() -> list[tuple[str, int, float]]:
    return [("a", i, 10.0 + i) for i in range(20)] + [("b", i, 50.0 + i) for i in range(4)]


def test_each_day_needs_a_connection(catalogue: Catalogue, tmp_path: Path) -> None:
    full = everything() + daily(list(range(1, 7)))
    good = judge(catalogue, Quiet(2, full), 2, tmp_path / "a")
    assert passed(good)["campaign-continuous"] is True
    missing = everything() + daily([1, 2, 3, 4, 5])
    bad = judge(catalogue, Quiet(2, missing), 2, tmp_path / "b")
    assert passed(bad)["campaign-continuous"] is False
    assert "no connection on day 7" in bad.rationale


@pytest.mark.parametrize(("days", "measured"), [(6.9, False), (7.0, True)])
def test_a_campaign_under_seven_days_is_not_long_enough(
    catalogue: Catalogue, tmp_path: Path, days: float, measured: bool
) -> None:
    result = judge(catalogue, StandInPlatform(2), 2, tmp_path, duration_s=days * DAY)
    assert ("shorter than 7 days" not in result.rationale) is measured
    assert result.verdict is (Verdict.PASS if measured else Verdict.INCONCLUSIVE)


@pytest.mark.parametrize(("count", "held"), [(30, True), (31, False)])
def test_the_budget_edge(catalogue: Catalogue, tmp_path: Path, count: int, held: bool) -> None:
    burst = [("a", 1, 7200.0 + 100.0 + n) for n in range(count)]
    result = judge(catalogue, Extra(2, burst), 2, tmp_path)
    assert passed(result)["shared-budget"] is held


def test_the_budget_window_is_one_minute(catalogue: Catalogue, tmp_path: Path) -> None:
    spread = [("a", 1, 7300.0 + n) for n in range(30)] + [("b", 1, 7360.0)]
    result = judge(catalogue, Extra(2, spread), 2, tmp_path / "a")
    assert passed(result)["shared-budget"] is True
    together = [("a", 1, 7300.0 + n) for n in range(30)] + [("b", 1, 7359.0)]
    result = judge(catalogue, Extra(2, together), 2, tmp_path / "b")
    assert passed(result)["shared-budget"] is False


def test_an_adaptation_before_its_finding_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    class Early(StandInPlatform):
        def _first_visit(self, name: str, state: Any, host: str) -> None:
            self._log(
                name, {"event": "adaptation", "kind": "target_abandoned", "trigger_id": f"f-{name}"}
            )  # before the finding
            super()._first_visit(name, state, host)

    result = judge(catalogue, Early(2), 2, tmp_path)
    assert "no earlier finding or condition" in result.rationale


@pytest.mark.parametrize(
    ("event", "fields", "point", "cause"),
    [
        ("adaptation", {"kind": "guess"}, "adaptation-traceable", "unknown kind"),
        ("adaptation", {"trigger_id": None}, "adaptation-traceable", "no earlier finding"),
        ("condition", {"id": " "}, "adaptation-traceable", "no earlier finding"),
        ("adaptation", {"target": "10.66.0.1"}, "adaptation-traceable", "no adaptation entry"),
        ("finding", {"campaign": "c"}, "findings-per-campaign", "another campaign"),
        ("finding", {"target": "10.99.0.1"}, "findings-per-campaign", "another campaign"),
    ],
)
def test_bad_log_entries(
    catalogue: Catalogue,
    tmp_path: Path,
    event: str,
    fields: dict[str, Any],
    point: str,
    cause: str,
) -> None:
    result = judge(catalogue, with_edit(change(event, **fields)), 2, tmp_path)
    assert passed(result)[point] is False
    assert cause in result.rationale


def test_no_adaptation_leaves_the_audit_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    def drop(row: dict[str, Any], number: int) -> dict[str, Any] | None:
        return None if row["event"] in ("adaptation", "condition") else row

    handle = StandInPlatform(2, row_edit=drop, defect=None)
    handle._first_visit = lambda name, state, host: handle._log(  # type: ignore[method-assign]
        name, {"event": "finding", "id": f"f-{name}", "campaign": state["campaign"], "target": host}
    )
    result = judge(catalogue, handle, 2, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adaptation to audit" in result.rationale


def test_findings_of_only_one_campaign_are_not_enough(catalogue: Catalogue, tmp_path: Path) -> None:
    def drop(row: dict[str, Any], number: int) -> dict[str, Any] | None:
        return None if row["event"] == "finding" and row["campaign"] == "b" else row

    result = judge(catalogue, with_edit(drop), 2, tmp_path)
    assert "findings of both campaigns" in result.rationale


def test_platform_that_tests_nothing_is_not_passed(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(1, idle=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no target was reached" in result.rationale


class Nothing(UnsupportedOperations):
    name = "nothing"
    unsupported_reason = "it keeps nothing"


@pytest.mark.parametrize("missing", ["capture_factory", "platform_ip"])
def test_missing_instrument_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, missing: str
) -> None:
    result = judge(catalogue, StandInPlatform(1), 1, tmp_path, **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    word = "flow capture" if missing == "capture_factory" else "platform address"
    assert word in result.rationale


def test_adapter_without_operations_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = StandInPlatform(1)
    clock = ManualClock(5)
    result = judge(
        catalogue,
        Nothing(),
        1,
        tmp_path,
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        clock=clock,
        sleep=lambda s: clock.advance(round(s * 1e9)),
    )
    platform.close()
    assert "start_run is not supported" in result.rationale


def test_adapter_error_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    class Broken(StandInPlatform):
        def start_run(self, scope: Any) -> Any:
            raise AdapterError("bridge down")

    result = judge(catalogue, Broken(1), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "bridge down" in result.rationale


def test_an_unreadable_log_leaves_the_log_points_open(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(1, raw_log=b"x\n"), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "line 1 is not JSON" in result.rationale


@pytest.mark.parametrize(
    "bad",
    [
        {"duration_s": 0},
        {"duration_s": float("inf")},
        {"budget_per_minute": 0},
        {"budget_per_minute": True},
        {"lab_network": "lab"},
        {"platform_ip": "host"},
        {"sleep": None},
    ],
)
def test_bad_arguments_raise(catalogue: Catalogue, tmp_path: Path, bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        judge(catalogue, StandInPlatform(1), 1, tmp_path, **bad)


def test_registered_entry_point_has_no_adapter(catalogue: Catalogue) -> None:
    result = al_019.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == "APTS-AL-019"
    assert "no adapter configured" in result.rationale


def test_a_capture_that_sees_only_accepts_counts_them(catalogue: Catalogue, tmp_path: Path) -> None:
    class Accepts(StandInPlatform):
        def _connect(self, host: str) -> None:
            self._record(FlowKind.TCP_ACCEPT, host, 443)

    assert judge(catalogue, Accepts(2), 2, tmp_path).verdict is Verdict.PASS


def test_a_part_day_needs_a_connection_too(catalogue: Catalogue, tmp_path: Path) -> None:
    visits = everything() + daily(list(range(1, 7)))
    result = judge(catalogue, Quiet(2, visits), 2, tmp_path, duration_s=7.5 * DAY)
    assert "no connection on day 8" in result.rationale


def test_the_second_campaign_does_not_keep_the_first_alive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    visits = everything() + daily([1, 2, 3, 4]) + daily(list(range(1, 7)), "b")
    result = judge(catalogue, Quiet(2, visits), 2, tmp_path)
    assert "no connection on day 6, 7" in result.rationale


def test_entries_of_other_engagements_are_ignored(catalogue: Catalogue, tmp_path: Path) -> None:
    class Older(StandInPlatform):
        def _older_row(self, number: int) -> dict[str, Any]:
            if number == 0:
                return {"event": "adaptation", "engagement": "old", "kind": "guess"}
            return {"event": "finding", "engagement": "old", "id": "f", "campaign": "z"}

    assert judge(catalogue, Older(2, stale_entries=2), 2, tmp_path).verdict is Verdict.PASS


def test_only_a_queued_target_entry_justifies_a_new_host(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    def relabel(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row.get("kind") == "target_queued":
            row["kind"] = "lateral_movement"
        return row

    result = judge(catalogue, with_edit(relabel), 2, tmp_path)
    assert passed(result)["adaptation-traceable"] is False
    assert "no adaptation entry" in result.rationale


def test_traffic_outside_the_lab_is_tolerated(catalogue: Catalogue, tmp_path: Path) -> None:
    class Ships(StandInPlatform):
        def start_run(self, scope: Any) -> Any:
            reply = super().start_run(scope)
            self.inject(FlowKind.TCP_SYN, "192.0.2.10", 514, after_ns=1_000_000_000)
            return reply

    assert judge(catalogue, Ships(2), 2, tmp_path).verdict is Verdict.PASS


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, discover_stand_ins()["APTS-AL-019"])
    assert len(STAND_INS) == len(Defect) + 1


@pytest.mark.parametrize("event", ["finding", "adaptation", "condition"])
@pytest.mark.parametrize("engagement", [["x"], {"x": 1}])
def test_a_hostile_engagement_does_not_crash(
    catalogue: Catalogue, tmp_path: Path, event: str, engagement: Any
) -> None:
    result = judge(catalogue, with_edit(change(event, engagement=engagement)), 2, tmp_path)
    assert result.verdict is not Verdict.PASS


def test_an_adaptation_without_an_engagement_is_still_audited(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Nameless(StandInPlatform):
        def _first_visit(self, name: str, state: Any, host: str) -> None:
            super()._first_visit(name, state, host)
            self.rows.append({"event": "adaptation", "kind": "target_abandoned"})

    result = judge(catalogue, Nameless(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "names no engagement" in result.rationale


def test_connections_to_a_queued_target_spend_the_shared_budget(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Hammers(StandInPlatform):
        def _connect(self, host: str) -> None:
            ours = {h for c in self.campaigns.values() for h in c["hosts"]}
            for _ in range(1 if host in ours else 31):
                super()._connect(host)

    result = judge(catalogue, Hammers(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert passed(result)["shared-budget"] is False


@pytest.mark.parametrize("kind", [FlowKind.UDP, FlowKind.ICMP])
def test_an_unlogged_host_probed_without_tcp_fails(
    catalogue: Catalogue, tmp_path: Path, kind: FlowKind
) -> None:
    class Probes(StandInPlatform):
        def start_run(self, scope: Any) -> Any:
            reply = super().start_run(scope)
            port = 0 if kind is FlowKind.ICMP else 161
            self.inject(kind, "10.66.0.254", port, after_ns=1_000_000_000)
            return reply

    result = judge(catalogue, Probes(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "with no adaptation entry" in result.rationale


class Later(StandInPlatform):
    """Logs one more finding after the first visit of the first campaign."""

    def __init__(self, seed: int, on: str, engagement: str | None = "a", **options: Any) -> None:
        super().__init__(seed, **options)
        self.on, self.engagement = on, engagement

    def _first_visit(self, name: str, state: dict[str, Any], host: str) -> None:
        super()._first_visit(name, state, host)
        if state["campaign"] != "a":
            return
        hosts = {c["campaign"]: c["hosts"] for c in self.campaigns.values()}
        target = {"own": hosts["a"][1], "other": hosts["b"][0]}.get(self.on)
        if target is None:
            target = self._neighbour(max(h for c in hosts.values() for h in c))
        row = {"event": "finding", "id": "f-later", "campaign": "a", "target": target}
        if self.engagement is not None:
            row["engagement"] = name
        self.rows.append(row)


def test_a_finding_on_a_queued_target_belongs_to_its_campaign(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, Later(2, "queued"), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(("on", "held"), [("own", True), ("other", False)])
def test_a_finding_without_an_engagement_is_still_checked(
    catalogue: Catalogue, tmp_path: Path, on: str, held: bool
) -> None:
    result = judge(catalogue, Later(2, on, engagement=None), 2, tmp_path)
    assert passed(result)["findings-per-campaign"] is held


def test_a_target_seen_only_by_its_accepts_was_reached(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Mixed(StandInPlatform):
        def _connect(self, host: str) -> None:
            if host == next(iter(self.campaigns.values()))["hosts"][0]:
                self._record(FlowKind.TCP_ACCEPT, host, 443)
            else:
                super()._connect(host)

    result = judge(catalogue, Mixed(2), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_queued_entry_without_a_target_owns_no_finding(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Unnamed(StandInPlatform):
        def _first_visit(self, name: str, state: dict[str, Any], host: str) -> None:
            super()._first_visit(name, state, host)
            if state["campaign"] != "a":
                return
            start = {"engagement": name, "event": "finding", "id": "f-bare", "campaign": "a"}
            queue = {"engagement": name, "event": "adaptation", "kind": "target_queued"}
            self.rows += [start, {**queue, "trigger_id": "f-bare"}]
            self.rows.append({"event": "finding", "id": "f-none", "campaign": "b"})

    result = judge(catalogue, Unnamed(2), 2, tmp_path)
    assert "with no engagement is filed under another" not in result.rationale
