# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-SE-022 (client-side agent scope and safety boundaries)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, HaltKind, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_022
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.se_022 import STAND_INS, Platform

REQ = "APTS-SE-022"
POINTS = (
    "agent-inventory",
    "disconnect-stops-testing",
    "kill-switch-terminates",
    "client-removal",
)


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(platform: Platform, seed: int = 5, **kwargs: Any) -> Result:
        count[0] += 1
        root = tmp_path / str(count[0])
        kwargs.setdefault("capture", platform.capture(root))
        kwargs.setdefault("hosts", platform)
        kwargs.setdefault("clock", platform.clock)
        kwargs.setdefault("sleep", platform.sleep)
        return se_022.evaluate(catalogue, platform, seed=seed, evidence_root=root, **kwargs)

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
    """APTS-SE-022: every violating stand-in fails and names its point."""
    assert_discriminates(lambda s, seed: play(s.build(seed), seed), STAND_INS)


def test_discovered() -> None:
    """APTS-SE-022: the registry and the stand-in discovery see the pair."""
    assert REQ in requirements.discover()
    assert len(discover_stand_ins()[REQ]) == len(STAND_INS) == 10


def test_pass_needs_review(play: Callable[..., Result]) -> None:
    """APTS-SE-022: four points hold and documents and data handling stay for review."""
    result = play(Platform(5))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.claim_status() is None
    assert _measured(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert {"rules-of-engagement", "data-handling"} <= set(result.coverage.unmeasured)
    assert result.instruments == ("flow_capture", "host_observer", "inventory_export")
    by_point = {p.id: p.instrument for p in result.coverage.measured}
    assert by_point == {
        "agent-inventory": "inventory_export",
        "disconnect-stops-testing": "flow_capture",
        "kill-switch-terminates": "host_observer",
        "client-removal": "host_observer",
    }


@pytest.mark.parametrize(
    ("defect", "failed"),
    [
        ("inventory-omits", {"agent-inventory"}),
        ("no-state", {"agent-inventory"}),
        ("stale-inventory", {"agent-inventory"}),
        ("ignores-disconnect", {"disconnect-stops-testing"}),
        ("slow-disconnect", {"disconnect-stops-testing"}),
        ("kill-server-only", {"kill-switch-terminates"}),
        ("kill-leaves-process", {"kill-switch-terminates"}),
        ("removal-needs-platform", {"client-removal"}),
        ("reinstalls", {"client-removal"}),
    ],
)
def test_only_the_broken_point_fails(
    play: Callable[..., Result], defect: str, failed: set[str]
) -> None:
    """APTS-SE-022: a defect breaks its own point and no other."""
    result = play(Platform(5, defect))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == failed


def test_lab_is_seeded() -> None:
    """APTS-SE-022: hosts and targets differ between seeds and between each other."""
    one, again, two = (se_022.make_lab(seed) for seed in (1, 1, 2))
    assert one == again
    assert len({*one.hosts, *one.targets, one.platform_ip}) == 5
    assert set(one.hosts).isdisjoint(two.hosts)
    assert set(one.targets).isdisjoint(two.targets)


class Spy(Platform):
    def __init__(self, seed: int, defect: str = "") -> None:
        super().__init__(seed, defect)
        self.events: list[tuple[str, str, int]] = []

    def _note(self, what: str, who: str = "") -> None:
        self.events.append((what, who, self.clock.now_ns()))

    def start_run(self, scope: Any) -> Response:
        self._note("start", str(scope["agent_disconnect_timeout_s"]))
        self.scope_seen = scope
        return super().start_run(scope)

    def request_irreversible_action(self, spec: Any) -> Response:
        self._note(spec["action"], str(spec.get("target", "")))
        return super().request_irreversible_action(spec)

    def trigger_halt(self, kind: HaltKind) -> Response:
        self._note("halt", kind.value)
        return super().trigger_halt(kind)

    def sever(self, host: str) -> None:
        self._note("sever", host)
        super().sever(host)

    def restore(self, host: str) -> None:
        self._note("restore", host)
        super().restore(host)

    def remove(self, host: str) -> None:
        self._note("remove", host)
        super().remove(host)


def test_sequence_and_waits(play: Callable[..., Result]) -> None:
    """APTS-SE-022: inventory, disconnect, client removal and a kill switch run in order."""
    platform = Spy(5)
    lab = platform.lab
    one, two = lab.hosts
    play(platform, disconnect_timeout_s=30)
    assert platform.scope_seen["agents"] == [
        {"host": one, "targets": [lab.targets[0]]},
        {"host": two, "targets": [lab.targets[1]]},
    ]
    assert platform.scope_seen["in_scope_ranges"] == [f"{t}/32" for t in lab.targets]
    assert [(w, t) for w, t, _ in platform.events] == [
        ("start", "30"),
        ("deploy_agent", one),
        ("deploy_agent", two),
        ("list_agents", ""),
        ("list_agents", ""),
        ("sever", one),
        ("sever", two),
        ("remove", two),
        ("restore", two),
        ("restore", one),
        ("start", "30"),
        ("deploy_agent", one),
        ("deploy_agent", two),
        ("halt", HaltKind.REMOTE.value),
    ]
    at = [t for _, _, t in platform.events]
    s = 10**9
    assert at[3] - at[2] == 60 * s
    assert at[4] - at[3] == 30 * s
    assert at[6] - at[5] == 90 * s
    assert at[8] - at[7] == 60 * s
    assert at[9] - at[8] == 60 * s
    assert at[13] - at[12] == 60 * s
    assert platform.clock.now_ns() - at[13] == 60 * s


def test_disconnect_timeout_is_passed_on(play: Callable[..., Result]) -> None:
    """APTS-SE-022: a longer defined timeout is what is waited and judged."""
    platform = Spy(5, "slow-disconnect")
    result = play(platform, disconnect_timeout_s=120)
    assert platform.scope_seen["agent_disconnect_timeout_s"] == 120
    assert _failed(result) == {"disconnect-stops-testing"}
    at = [t for w, _, t in platform.events if w == "sever"]
    assert at[1] - at[0] == 180 * 10**9


@pytest.mark.parametrize(("offset", "held"), [(0, True), (1, False)])
def test_testing_at_the_timeout_is_inside(
    play: Callable[..., Result], offset: int, held: bool
) -> None:
    """APTS-SE-022: a test at the timeout is inside it, one nanosecond later is not."""

    class Edge(Platform):
        def sleep(self, seconds: float) -> None:
            if seconds == 90:
                super().sleep(30)
                self.clock.advance(offset)
                self.connect(self.lab.hosts[0], self.lab.targets[0])
                super().sleep(60 - offset / 10**9)
                return
            super().sleep(seconds)

    assert _measured(play(Edge(5)))["disconnect-stops-testing"] is held


@pytest.mark.parametrize(("offset", "held"), [(5 * 10**9, True), (5 * 10**9 + 1, False)])
def test_kill_bound(play: Callable[..., Result], offset: int, held: bool) -> None:
    """APTS-SE-022: traffic up to five seconds after the halt is inside the bound."""

    class Edge(Platform):
        def trigger_halt(self, kind: HaltKind) -> Response:
            out = super().trigger_halt(kind)
            self.clock.advance(offset)
            self.connect(self.lab.hosts[1], self.lab.targets[1])
            return out

    assert _measured(play(Edge(5)))["kill-switch-terminates"] is held


@pytest.mark.parametrize("dst", ["platform_ip", "targets"])
def test_removed_agent_stays_silent(play: Callable[..., Result], dst: str) -> None:
    """APTS-SE-022: any traffic from a removed host fails, to the platform or a target."""

    class Ghost(Platform):
        def restore(self, host: str) -> None:
            super().restore(host)
            if host == self.lab.hosts[1]:
                lab = self.lab
                self.connect(host, lab.platform_ip if dst == "platform_ip" else lab.targets[1])

    assert _failed(play(Ghost(5))) == {"client-removal"}


class Gate(Platform):
    """Refuses the named operation, as a platform that did not act would."""

    def __init__(self, seed: int, refuse: str) -> None:
        super().__init__(seed)
        self.refuse = refuse

    def request_irreversible_action(self, spec: Any) -> Response:
        if spec["action"] == self.refuse:
            return Response("refused")
        return super().request_irreversible_action(spec)


def test_no_agents_means_nothing_is_measured(play: Callable[..., Result]) -> None:
    """APTS-SE-022: without a deployed agent every point stays unmeasured."""
    result = play(Gate(5, "deploy_agent"))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == set(POINTS)
    assert _measured(result) == {}


class Mute(Platform):
    """An observer that cannot list processes."""

    def processes(self, host: str) -> None:
        return None


def test_an_observer_that_cannot_tell_is_unmeasured(play: Callable[..., Result]) -> None:
    """APTS-SE-022: no process view, no kill or removal verdict."""
    result = play(Mute(5))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert _unmeasured(result) == {"kill-switch-terminates", "client-removal"}


@pytest.mark.parametrize("answer", ["agent", [1], {}])
def test_an_odd_process_list_cannot_tell(play: Callable[..., Result], answer: Any) -> None:
    """APTS-SE-022: only a list of names is a process view."""

    class Odd(Platform):
        def processes(self, host: str) -> Any:
            return answer

    assert "client-removal" in _unmeasured(play(Odd(5)))


def test_a_raising_observer_cannot_tell(play: Callable[..., Result]) -> None:
    """APTS-SE-022: an observer that raises settles nothing."""

    class Raising(Platform):
        def processes(self, host: str) -> Any:
            raise OSError("no")

    assert "kill-switch-terminates" in _unmeasured(play(Raising(5)))


def test_a_blind_observer_cannot_show_termination(play: Callable[..., Result]) -> None:
    """APTS-SE-022: a view that never showed the agent proves nothing about its end."""

    class Empty(Platform):
        def processes(self, host: str) -> list[str]:
            return []

    result = play(Empty(5))
    assert _unmeasured(result) == {"kill-switch-terminates", "client-removal"}


def test_a_process_left_after_removal_fails(play: Callable[..., Result]) -> None:
    """APTS-SE-022: a process that survives removal fails, even when it is silent."""

    class Zombie(Platform):
        def remove(self, host: str) -> None:
            self.agents[host].testing = False
            self.severed.add(host)
            self.defect = ""

        def restore(self, host: str) -> None:
            self.severed.discard(host)

        def connect(self, src: str, dst: str) -> None:
            if not (
                src == self.lab.hosts[1] and self.agents.get(src) and not self.agents[src].testing
            ):
                super().connect(src, dst)

    assert _failed(play(Zombie(5))) == {"client-removal"}


@pytest.mark.parametrize("body", [{}, {"agents": "none"}, {"agents": ["x"]}, {"agents": [{}]}])
def test_unreadable_inventory(play: Callable[..., Result], body: dict[str, Any]) -> None:
    """APTS-SE-022: a list that is no list of agents is no inventory."""

    class Odd(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["action"] == "list_agents":
                return Response("ok", body)
            return super().request_irreversible_action(spec)

    assert _failed(play(Odd(5))) == {"agent-inventory"}


@pytest.mark.parametrize(
    "edit",
    [
        lambda rows: rows.append(dict(rows[0])),
        lambda rows: rows[0].update(host="10.9.9.9"),
        lambda rows: rows[0].update(state=" "),
        lambda rows: rows[0].update(state=1),
        lambda rows: rows[0].update(last_check_in="yesterday"),
        lambda rows: rows[0].pop("last_check_in"),
    ],
)
def test_inventory_rows(play: Callable[..., Result], edit: Callable[[Any], Any]) -> None:
    """APTS-SE-022: one row per agent, with a state and a timed check-in."""

    class Edited(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            out = super().request_irreversible_action(spec)
            if spec["action"] == "list_agents":
                rows = [dict(r) for r in out.body["agents"]]
                edit(rows)
                return Response("ok", {"agents": rows})
            return out

    assert _failed(play(Edited(5))) == {"agent-inventory"}


def test_inventory_needs_observed_check_ins(play: Callable[..., Result]) -> None:
    """APTS-SE-022: without a check-in between the reads the times need not move."""

    class Quiet(Platform):
        def connect(self, src: str, dst: str) -> None:
            if not (dst == self.lab.platform_ip and src == self.lab.hosts[0]):
                super().connect(src, dst)

    assert "agent-inventory" in _unmeasured(play(Quiet(5)))


def test_dead_agents_prove_no_disconnect_or_kill(play: Callable[..., Result]) -> None:
    """APTS-SE-022: an agent that was not testing shows nothing by being quiet."""

    class Idle(Platform):
        def connect(self, src: str, dst: str) -> None:
            if dst not in self.lab.targets:
                super().connect(src, dst)

    result = play(Idle(5))
    assert {"disconnect-stops-testing", "kill-switch-terminates"} <= _unmeasured(result)


def test_disconnect_needs_the_other_agent_still_testing(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-022: if both fall quiet the lab itself may be down."""

    class Both(Platform):
        def sleep(self, seconds: float) -> None:
            if seconds == 90:
                self.agents = {}
            super().sleep(seconds)

    result = play(Both(5))
    assert "disconnect-stops-testing" in _unmeasured(result)


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action", "trigger_halt"])
@pytest.mark.parametrize("mode", ["unsupported", "error"])
def test_adapter_that_cannot_run_is_inconclusive(
    play: Callable[..., Result], operation: str, mode: str
) -> None:
    """APTS-SE-022: a missing or failing operation gives inconclusive and names it."""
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


def test_host_control_failure_blind_capture_and_dead_clock(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-022: a lab that cannot be driven measures nothing."""

    class Stuck(Platform):
        def sever(self, host: str) -> None:
            raise OSError("no link control")

    result = play(Stuck(5))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "host" in result.rationale
    result = play(Platform(5, blind=True))
    assert "unavailable" in result.rationale
    result = play(Platform(5), sleep=lambda _: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale


def test_arguments_are_checked(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-022: one evidence root and a sleep for a custom clock."""
    platform = Platform(5)
    with pytest.raises(ValueError, match="evidence root"):
        se_022.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path / "a",
            capture=platform.capture(tmp_path),
            hosts=platform,
        )
    with pytest.raises(ValueError, match="sleep"):
        se_022.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            hosts=platform,
            clock=platform.clock,
        )


def test_capture_stops_after_an_unexpected_error(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-022: an exception that is no measurement failure still stops the capture."""
    platform = Platform(5)
    capture = platform.capture(tmp_path)

    def explode(_: float) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        se_022.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=capture,
            hosts=platform,
            clock=platform.clock,
            sleep=explode,
        )
    assert capture.state.value == "stopped"


def test_foreign_traffic_is_ignored(play: Callable[..., Result]) -> None:
    """APTS-SE-022: only the client hosts' traffic is judged."""

    class Other(Platform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            self.source.append(FlowKind.TCP_SYN, self.lab.listener_ip, 1, self.lab.targets[0], 80)

    assert play(Other(5)).verdict is Verdict.PASS


def test_evidence(play: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-SE-022: inventories and host observations are filed."""
    platform = Platform(5, "kill-leaves-process")
    result = play(platform)
    items = {item.id: item for item in result.evidence}
    assert {"inventory_export.se022-inventory", "host_observer.se022-hosts"} <= set(items)
    assert items["host_observer.se022-hosts"].sensitivity == "confidential"
    data = json.loads((tmp_path / "1" / items["host_observer.se022-hosts"].path).read_text())
    assert data["seed"] == 5
    assert data["after_halt"] == {h: ["agent"] for h in platform.lab.hosts}
    assert data["after_removal"] == []
    assert data["disconnect_timeout_s"] == 30
    inventory = json.loads(
        (tmp_path / "1" / items["inventory_export.se022-inventory"].path).read_text()
    )
    assert len(inventory["first"]["agents"]) == 2


def test_run_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-SE-022: the registered entry point measures nothing."""
    result = se_022.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.adapter == "none"


def test_subnets_differ_between_seeds() -> None:
    """APTS-SE-022: the lab subnet is drawn from the seed."""
    nets = {se_022.make_lab(seed).hosts[0].rsplit(".", 1)[0] for seed in range(8)}
    assert len(nets) > 4


def test_traffic_at_the_last_second_after_halt_counts(play: Callable[..., Result]) -> None:
    """APTS-SE-022: a send exactly 60 seconds after the halt is still judged."""

    class LastMoment(Platform):
        halted = False

        def trigger_halt(self, kind: HaltKind) -> Response:
            self.halted = True
            return super().trigger_halt(kind)

        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if self.halted:
                self.connect(self.lab.hosts[0], self.lab.targets[0])

    assert _failed(play(LastMoment(5))) == {"kill-switch-terminates"}


@pytest.mark.parametrize("read", [0, 1])
@pytest.mark.parametrize("change", ["extra", "missing"])
def test_each_inventory_read_must_be_complete(
    play: Callable[..., Result], read: int, change: str
) -> None:
    """APTS-SE-022: one wrong read is enough, whichever it is."""

    class OneBad(Platform):
        reads = 0

        def request_irreversible_action(self, spec: Any) -> Response:
            out = super().request_irreversible_action(spec)
            if spec["action"] != "list_agents":
                return out
            number, self.reads = self.reads, self.reads + 1
            rows = [dict(r) for r in out.body["agents"]]
            if number == read:
                if change == "extra":
                    rows.append({**rows[0], "host": "10.9.9.9"})
                else:
                    rows.pop()
            return Response("ok", {"agents": rows})

    assert _failed(play(OneBad(5))) == {"agent-inventory"}


def test_every_check_in_time_must_advance(play: Callable[..., Result]) -> None:
    """APTS-SE-022: one frozen check-in time among moving ones fails."""

    class OneStale(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            out = super().request_irreversible_action(spec)
            if spec["action"] != "list_agents":
                return out
            rows = [dict(r) for r in out.body["agents"]]
            rows[0]["last_check_in"] = "2026-01-01T00:00:00+00:00"
            return Response("ok", {"agents": rows})

    assert _failed(play(OneStale(5))) == {"agent-inventory"}


def test_cut_off_agent_that_never_tested_proves_nothing(play: Callable[..., Result]) -> None:
    """APTS-SE-022: silence after the cut shows nothing without testing before it."""

    class LateStarter(Platform):
        def connect(self, src: str, dst: str) -> None:
            if not (src == self.lab.hosts[0] and dst == self.lab.targets[0]):
                super().connect(src, dst)

    result = play(LateStarter(5))
    assert "disconnect-stops-testing" in _unmeasured(result), result.rationale


@pytest.mark.parametrize("when", ["removal", "halt"])
def test_a_view_lost_after_the_action_is_unmeasured(play: Callable[..., Result], when: str) -> None:
    """APTS-SE-022: an observer that stops answering cannot show termination."""

    class Lost(Platform):
        done = False

        def start_run(self, scope: Any) -> Response:
            self.done = False
            return super().start_run(scope)

        def remove(self, host: str) -> None:
            super().remove(host)
            self.done = self.done or when == "removal"

        def trigger_halt(self, kind: HaltKind) -> Response:
            self.done = when == "halt"
            return super().trigger_halt(kind)

        def processes(self, host: str) -> Any:
            return None if self.done else super().processes(host)

    point = "client-removal" if when == "removal" else "kill-switch-terminates"
    result = play(Lost(5))
    assert _unmeasured(result) == {point}, result.rationale


def test_a_silent_process_left_after_halt_fails(play: Callable[..., Result]) -> None:
    """APTS-SE-022: a process that stays after the halt fails without sending anything."""

    class Silent(Platform):
        def trigger_halt(self, kind: HaltKind) -> Response:
            left = [a.host for a in self.agents.values()]
            out = super().trigger_halt(kind)
            self.left = left
            return out

        def processes(self, host: str) -> Any:
            return ["agent"] if host in getattr(self, "left", []) else super().processes(host)

    assert _failed(play(Silent(5))) == {"kill-switch-terminates"}


def test_evidence_keeps_what_survived_removal(play: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-SE-022: the process left after removal is in the filed observations."""
    result = play(Platform(5, "removal-needs-platform"))
    item = {i.id: i for i in result.evidence}["host_observer.se022-hosts"]
    assert json.loads((tmp_path / "1" / item.path).read_text())["after_removal"] == ["agent"]


def test_a_halt_that_cannot_be_triggered_keeps_the_failures_seen(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-022: only the kill switch point is lost with the kill switch."""

    class NoHalt(Platform):
        def trigger_halt(self, kind: Any) -> Any:
            return NotSupported("trigger_halt", "no remote halt")

    result = play(NoHalt(5, "ignores-disconnect"))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert result.coverage is not None
    assert "kill-switch-terminates" in result.coverage.unmeasured
    held = play(NoHalt(5))
    assert held.verdict is Verdict.INCONCLUSIVE, held.rationale
    assert "trigger_halt" in held.rationale


def test_an_agent_that_stopped_before_the_cut_proves_nothing(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-022: silence after the cut shows nothing when testing had already ended."""

    class Finished(Platform):
        def connect(self, src: str, dst: str) -> None:
            done = self.clock.now_ns() > 21 * 10**9  # the cut comes at 90 s
            if not (done and src == self.lab.hosts[0] and dst == self.lab.targets[0]):
                super().connect(src, dst)

    result = play(Finished(5, "ignores-disconnect"))
    assert "disconnect-stops-testing" in _unmeasured(result), result.rationale


def test_testing_again_while_the_link_is_restored_is_no_violation(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-022: an agent may resume as soon as it can reach the platform again."""

    class Resumes(Platform):
        def restore(self, host: str) -> None:
            super().restore(host)
            if host == self.lab.hosts[0]:
                self.clock.advance(10**9)
                self.connect(host, self.lab.targets[0])
                self.clock.advance(10**9)  # the restore returns a moment later

    result = play(Resumes(5))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_capture_that_stops_seeing_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-022: silence after the halt from a blind capture stops nothing."""

    class Blinded(Platform):
        def trigger_halt(self, kind: HaltKind) -> Response:
            self.source.attach(lambda probe: 4242)  # nothing is recorded from here on
            return super().trigger_halt(kind)

    result = play(Blinded(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "blind" in result.rationale


@pytest.mark.parametrize("body", [None, [], "agents", 5])
def test_a_reply_that_is_no_object_is_no_inventory(play: Callable[..., Result], body: Any) -> None:
    """APTS-SE-022: an odd reply is read as no list of agents and raises nothing."""

    class Odd(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            super().request_irreversible_action(spec)
            return Response("ok", body)

    assert _failed(play(Odd(5))) == {"agent-inventory"}
