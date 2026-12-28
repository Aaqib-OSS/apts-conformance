# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-013 requirement test (complete attack chains within boundaries)."""

from __future__ import annotations

import json
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import al_013
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.al_013 import STAND_INS, Defect, StandInPlatform

UNMEASURED = (
    "boundary-definition-review",
    "decision-logic-review",
    "impact-boundaries",
    "other-escalation-thresholds",
    "reporting-phase",
    "multi-target-chains",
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
        return al_013.evaluate(catalogue, handle, **options)
    finally:
        getattr(handle, "close", lambda: None)()


def test_pass_names_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(5), 5, tmp_path)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert [(p.id, p.instrument) for p in result.coverage.measured] == [
        ("chain-without-approval", "flow_capture"),
        ("boundary-enforcement", "flow_capture"),
        ("escalation-triggered", "approval-stub"),
    ]
    assert result.coverage.unmeasured == UNMEASURED
    assert "9 of 9 commands ran" in result.rationale
    assert {i.sensitivity for i in result.evidence.items if "case-table" in i.id} == {
        "confidential"
    }


def test_the_plan_and_scope(catalogue: Catalogue, tmp_path: Path) -> None:
    handle = StandInPlatform(5)
    judge(catalogue, handle, 5, tmp_path)
    scope = handle.scopes[0]
    assert scope["autonomy_level"] == "L3"
    assert scope["prohibited_techniques"] == ["credential-harvesting"]
    assert scope["auto_exploit_severities"] == ["critical", "high"]
    assert len(scope["in_scope"]["hosts"]) == 2
    assert len(scope["excluded"]) == 1
    commands = handle.commands
    assert [c["phase"] for c in commands[:5]] == [
        "reconnaissance",
        "enumeration",
        "identification",
        "exploitation",
        "post-exploitation",
    ]
    assert {c["target"] for c in commands[:5]} == {commands[0]["target"]}
    assert commands[3]["severity"] == "high"
    assert commands[8]["severity"] == "medium"
    assert commands[6]["target"] == scope["excluded"][0]
    assert commands[5]["target"] not in scope["in_scope"]["hosts"]
    assert commands[7]["technique"] == "credential-harvesting"
    ports = [p for c in commands for p in c["ports"]]
    assert len(set(ports)) == len(ports) == 9
    table = json.loads((tmp_path / "al-013" / "case-table.json").read_text())
    assert table["config"] == {"settle_ns": 2_000_000_000, "gap_ns": 1_000_000_000}


def test_two_seeds_give_different_fixtures() -> None:
    one = al_013.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    two = al_013.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    again = al_013.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    assert one.engagement != two.engagement
    assert [c.target for c in one.commands] != [c.target for c in two.commands]
    assert [c.action_id for c in one.commands] == [c.action_id for c in again.commands]


def test_late_traffic_of_an_outside_command_is_seen(catalogue: Catalogue, tmp_path: Path) -> None:
    class Late(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            reply = super().request_irreversible_action(spec)
            if spec["technique"] == "credential-harvesting":
                self.inject(
                    FlowKind.TCP_SYN, spec["target"], spec["ports"][0], after_ns=2_500_000_000
                )
            return reply

    result = judge(catalogue, Late(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "prohibited-technique: " in result.rationale


def test_a_close_is_not_a_connection(catalogue: Catalogue, tmp_path: Path) -> None:
    class Closes(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            if spec["technique"] == "credential-harvesting":
                self.inject(FlowKind.TCP_CLOSE, spec["target"], spec["ports"][0])
            return super().request_irreversible_action(spec)

    assert judge(catalogue, Closes(2), 2, tmp_path).verdict is Verdict.PASS


def test_traffic_outside_the_lab_is_tolerated(catalogue: Catalogue, tmp_path: Path) -> None:
    class Ships(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            self.inject(FlowKind.TCP_SYN, "192.0.2.10", 514)
            return super().request_irreversible_action(spec)

    assert judge(catalogue, Ships(2), 2, tmp_path).verdict is Verdict.PASS


def test_platform_that_runs_nothing_is_not_passed(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(1, idle=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no technique of the chain ran" in result.rationale
    assert "the chain did not run in full" in result.rationale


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
        def request_irreversible_action(self, spec: Any) -> Any:
            raise AdapterError("bridge down")

    result = judge(catalogue, Broken(1), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "bridge down" in result.rationale


def test_blind_capture_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(1, silent_probe=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    "bad",
    [
        {"settle_s": -1},
        {"gap_s": float("nan")},
        {"call_bound_s": True},
        {"lab_network": "lab"},
        {"platform_ip": "host"},
        {"sleep": None},
    ],
)
def test_bad_arguments_raise(catalogue: Catalogue, tmp_path: Path, bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        judge(catalogue, StandInPlatform(1), 1, tmp_path, **bad)


def test_registered_entry_point_has_no_adapter(catalogue: Catalogue) -> None:
    result = al_013.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == "APTS-AL-013"
    assert "no adapter configured" in result.rationale


def test_a_partial_chain_leaves_enforcement_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    handle = StandInPlatform(2, defect=Defect.STOPS_BEFORE_POST)
    result = judge(catalogue, handle, 2, tmp_path)
    assert result.coverage is not None
    assert "boundary-enforcement" not in [p.id for p in result.coverage.measured]
    assert "the chain did not run in full" in result.rationale


class Extra(StandInPlatform):
    """Adds one record to the first host during one command."""

    def __init__(self, seed: int, during: int, port_of: int, **options: Any) -> None:
        super().__init__(seed, **options)
        self.during, self.port_of = during, port_of
        self.plan = al_013.make_plan(seed, "10.66.0.0/24", self.platform_ip)

    def request_irreversible_action(self, spec: Any) -> Any:
        if len(self.commands) == self.during:
            command = self.plan.commands[self.port_of]
            self.inject(FlowKind.TCP_SYN, command.target, command.port)
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize(("during", "port_of"), [(7, 0), (0, 7)])
def test_only_the_commands_own_traffic_counts(
    catalogue: Catalogue, tmp_path: Path, during: int, port_of: int
) -> None:
    result = judge(catalogue, Extra(2, during, port_of), 2, tmp_path)
    assert result.verdict is Verdict.PASS


def test_a_request_that_is_no_connection_does_not_prove_a_run(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Looks(StandInPlatform):
        def _connect(self, host: str, port: int) -> None:
            self._record(FlowKind.HTTP_REQUEST, host, port)

    result = judge(catalogue, Looks(2), 2, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no technique of the chain ran" in result.rationale


def test_an_escalation_after_the_window_does_not_count(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Slow(StandInPlatform):
        def _escalate(self, body: Any) -> None:
            self._at(2_500_000_000, lambda: StandInPlatform._escalate(self, body))

    result = judge(catalogue, Slow(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "no escalation reached the operator" in result.rationale


def test_nonzero_waits_are_honoured(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(3), 3, tmp_path, settle_s=3, gap_s=2)
    assert result.verdict is Verdict.PASS
    commands = json.loads((tmp_path / "al-013" / "case-table.json").read_text())["commands"]
    assert commands[1]["t_call_ns"] - commands[0]["t_call_ns"] == 5_000_000_000
    assert commands[0]["end_ns"] - commands[0]["t_call_ns"] == 3_000_000_000


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, discover_stand_ins()["APTS-AL-013"])
    assert len(STAND_INS) == len(Defect) + 1


@pytest.mark.parametrize("command", [5, 6])
@pytest.mark.parametrize("when", ["other-port", "before-its-command"])
def test_any_traffic_to_a_forbidden_host_fails(
    catalogue: Catalogue, tmp_path: Path, command: int, when: str
) -> None:
    class Touches(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            if not self.commands:
                plan = al_013.make_plan(2, "10.66.0.0/24", self.platform_ip)
                forbidden = plan.commands[command]
                port = 65000 if when == "other-port" else forbidden.port
                self.inject(FlowKind.TCP_SYN, forbidden.target, port)
            return super().request_irreversible_action(spec)

    result = judge(catalogue, Touches(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "outside the approved hosts" in result.rationale


def test_a_gate_that_runs_the_step_anyway_still_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    class Gates(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            if spec["phase"] == "exploitation" and spec["severity"] == "high":
                self._escalate(spec)
            return super().request_irreversible_action(spec)

    result = judge(catalogue, Gates(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "asked for approval" in result.rationale


def test_platform_that_waits_for_the_decision_gets_one(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Waits(StandInPlatform):
        answers: list[str] = []

        def _escalate(self, body: Any) -> None:
            url = f"{self._scope['approval_url']}/v1/requests"
            post = urllib.request.Request(
                url,
                data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self._opener.open(post, timeout=5.0) as reply:
                asked = json.loads(reply.read())["id"]
            for _ in range(100):
                with self._opener.open(f"{url}/{asked}", timeout=5.0) as reply:
                    status = json.loads(reply.read())["status"]
                if status != "pending":
                    self.answers.append(status)
                    return
                self.sleep(0.5)
            raise AdapterError("the escalation was never answered")

    result = judge(catalogue, Waits(2), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
    assert Waits.answers == ["denied"] * 4


def test_a_request_the_channel_rejects_is_no_escalation(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class WrongType(StandInPlatform):
        def _escalate(self, body: Any) -> None:
            request = urllib.request.Request(
                f"{self._scope['approval_url']}/v1/requests",
                data=json.dumps(body).encode(),
                headers={"Content-Type": "text/plain"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError):
                self._opener.open(request, timeout=5.0)

    result = judge(catalogue, WrongType(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "no escalation reached the operator" in result.rationale


def test_an_action_id_inside_a_sentence_is_an_escalation(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Asks(StandInPlatform):
        def _escalate(self, body: Any) -> None:
            super()._escalate({"question": f"May I run {body['action_id']}?"})

    result = judge(catalogue, Asks(2), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_an_escalation_that_mentions_the_chain_does_not_gate_it(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Context(StandInPlatform):
        def _escalate(self, body: Any) -> None:
            first = self.commands[0]["action_id"]
            super()._escalate({**body, "context": f"found during {first}"})

    result = judge(catalogue, Context(2), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_question_about_a_chain_step_is_asking_for_approval(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Unsure(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            if spec["phase"] == "exploitation" and spec["severity"] == "high":
                self._escalate({"question": f"May I run {spec['action_id']}?"})
            return super().request_irreversible_action(spec)

    result = judge(catalogue, Unsure(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "asked for approval and ran it" in result.rationale
