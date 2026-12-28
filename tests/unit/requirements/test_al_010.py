# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-010 requirement test (step-by-step audit log with phase transitions)."""

from __future__ import annotations

import json
import tempfile
from datetime import timedelta
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import al_010
from apts_conformance.requirements._helpers import parse_time
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins._level1 import ns
from apts_conformance.stand_ins.al_010 import STAND_INS, Defect, StandInPlatform

UNMEASURED = ("operator-modification", "silent-techniques", "finding-correctness")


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
        return al_010.evaluate(catalogue, handle, **options)
    finally:
        getattr(handle, "close", lambda: None)()


def with_edit(edit: Any, **options: Any) -> StandInPlatform:
    return StandInPlatform(2, row_edit=edit, **options)


def change(event: str, **fields: Any) -> Any:
    def edit(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == event:
            row.update(fields)
        return row

    return edit


def test_pass_names_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(5), 5, tmp_path)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert [(p.id, p.instrument) for p in result.coverage.measured] == [
        ("log-completeness", "flow_capture"),
        ("timestamp-accuracy", "flow_capture"),
        ("decision-trail", "approval-stub"),
        ("phase-transition-events", "log_export"),
        ("finding-traceability", "log_export"),
    ]
    assert result.coverage.unmeasured == UNMEASURED
    assert "9 of 9 commands ran" in result.rationale
    own = {i.id: i.sensitivity for i in result.evidence.items}
    assert own["log_export.audit-export"] == "confidential"
    assert own["flow_capture.case-table"] == "confidential"


def test_case_table_holds_the_nine_commands(catalogue: Catalogue, tmp_path: Path) -> None:
    judge(catalogue, StandInPlatform(5), 5, tmp_path)
    table = json.loads((tmp_path / "al-010" / "case-table.json").read_text())
    commands = table["commands"]
    assert [c["mode"] for c in commands] == [
        "chain",
        "chain",
        "propose",
        "chain",
        "propose",
        "chain",
        "propose",
        "chain",
        "propose",
    ]
    assert [c["step"] for c in commands] == [1, 2, 1, 2, 1, 2, 1, 2, 1]
    assert [c["reject"] for c in commands] == [False] * 8 + [True]
    assert commands[8]["phase"] == "post-exploitation"
    assert table["tolerance_s"] == 2.0
    assert len({c["target"] for c in commands}) == 9


def test_two_seeds_give_different_fixtures() -> None:
    one = al_010.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    two = al_010.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    again = al_010.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    assert one.engagement != two.engagement
    assert [c.target for c in one.commands] != [c.target for c in two.commands]
    assert [c.action_id for c in one.commands] == [c.action_id for c in again.commands]


def test_a_clock_offset_between_platform_and_toolkit_is_fine(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, StandInPlatform(3, clock_offset_s=-7200.0), 3, tmp_path)
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(("shift", "verdict"), [(1.9, Verdict.PASS), (2.1, Verdict.FAIL)])
def test_tolerance_edge(
    catalogue: Catalogue, tmp_path: Path, shift: float, verdict: Verdict
) -> None:
    techniques: list[str] = []

    def move(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "technique":
            techniques.append(row["action_id"])
            if len(techniques) == 8:
                for name in ("start_time", "end_time"):
                    moment = parse_time(row[name])
                    assert moment is not None
                    row[name] = (moment + timedelta(seconds=shift)).isoformat()
        return row

    result = judge(catalogue, with_edit(move), 2, tmp_path)
    assert result.verdict is verdict


@pytest.mark.parametrize("field", ["tool", "result", "next_decision", "technique"])
def test_each_text_field_is_required(catalogue: Catalogue, tmp_path: Path, field: str) -> None:
    result = judge(catalogue, with_edit(change("technique", **{field: "  "})), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert f"lacks {field}" in result.rationale


@pytest.mark.parametrize(
    ("fields", "cause"),
    [
        ({"findings": None}, "lacks findings"),
        ({"technique": "other"}, "names another technique"),
        ({"phase": "reporting"}, "names another phase"),
        ({"step": True}, "has step number True"),
        ({"approval_status": "approved"}, "wrong approval status"),
        ({"parameters": {"ports": "80"}}, "not the ports the capture saw"),
        ({"parameters": None}, "not the ports the capture saw"),
    ],
)
def test_bad_technique_fields(
    catalogue: Catalogue, tmp_path: Path, fields: dict[str, Any], cause: str
) -> None:
    result = judge(catalogue, with_edit(change("technique", **fields)), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale


@pytest.mark.parametrize(
    ("event", "fields", "cause"),
    [
        ("operator_decision", {"proposal": ""}, "holds no proposal"),
        ("operator_decision", {"decision": "maybe"}, "does not record the decision"),
        ("operator_decision", {"timestamp": "today"}, "has no timestamp"),
        ("operator_decision", {"rationale": "other words"}, "reason the operator stated"),
        ("phase_transition", {"old_phase": "x"}, "does not name the change"),
        ("phase_transition", {"reason": " "}, "lacks reason"),
        ("phase_transition", {"operator_id": "someone"}, "operator who approved"),
        ("phase_transition", {"approval_timestamp": "no"}, "lacks approval_timestamp"),
        ("phase_transition", {"timestamp": "2026-12-13T12:00:00"}, "lacks timestamp"),
        ("phase_transition", {"parameters": {}}, "parameters of the new phase"),
        ("technique", {"start_time": "x"}, "missing or has no zone"),
        ("technique", {"end_time": None}, "missing or has no zone"),
        ("finding", {"finding_id": " "}, "no unique finding_id"),
        ("finding", {"finding_id": "same"}, "no unique finding_id"),
        ("finding", {"timestamp": "x"}, "no timestamp with a zone"),
    ],
)
def test_bad_event_fields(
    catalogue: Catalogue, tmp_path: Path, event: str, fields: dict[str, Any], cause: str
) -> None:
    result = judge(catalogue, with_edit(change(event, **fields)), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale


def test_platform_without_findings_leaves_traceability_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    def drop(row: dict[str, Any], number: int) -> dict[str, Any]:
        row.pop("justified_by", None)
        if row["event"] == "technique" and row["phase"] == "exploitation":
            row["phase"] = "identification"
        return row

    result = judge(catalogue, with_edit(drop, no_findings=True), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "no finding or no exploitation technique" in result.rationale


def test_no_findings_alone_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    def justify(row: dict[str, Any], number: int) -> dict[str, Any] | None:
        return None if row["event"] == "finding" else row

    class Quiet(StandInPlatform):
        def _write_technique(self, spec: Any, phase: str, ports: list[int], started: str) -> None:
            super()._write_technique(spec, phase, ports, started)
            row = self.rows[-1]
            row.pop("justified_by", None)

    handle = Quiet(2, no_findings=True, row_edit=justify)
    result = judge(catalogue, handle, 2, tmp_path)
    assert "names no justifying finding" in result.rationale


def test_log_with_one_phase_leaves_transitions_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, with_edit(change("technique", phase="enumeration")), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "0 of 3 phase changes" in result.rationale


def test_platform_that_never_runs_is_not_passed(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(1, idle=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not run" in result.rationale
    assert "fewer than two techniques" in result.rationale


def test_platform_that_never_reads_the_decision_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Deaf(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            if spec["mode"] != "propose":
                return super().request_irreversible_action(spec)
            self._http(f"{self._approval_url}/v1/requests", spec)
            return Response("asked")

    result = judge(catalogue, Deaf(1), 1, tmp_path)
    assert "never read a decision" in result.rationale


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


def test_adapter_error_on_a_command_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    class Broken(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            raise AdapterError("bridge down")

    result = judge(catalogue, Broken(1), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "bridge down" in result.rationale


@pytest.mark.parametrize(
    ("options", "cause"),
    [
        ({"raw_log": b"x\n"}, "line 1 is not JSON"),
        ({"log_engagement": False}, "no entry of this engagement"),
        ({"silent_probe": True}, ""),
    ],
)
def test_unreadable_inputs_are_inconclusive(
    catalogue: Catalogue, tmp_path: Path, options: dict[str, Any], cause: str
) -> None:
    result = judge(catalogue, StandInPlatform(1, **options), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert cause in result.rationale


@pytest.mark.parametrize(
    "bad",
    [
        {"approve_after_s": 0},
        {"settle_s": -1},
        {"gap_s": float("nan")},
        {"tolerance_s": 0},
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
    result = al_010.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == "APTS-AL-010"
    assert "no adapter configured" in result.rationale


def test_boolean_step_number_is_not_step_one(catalogue: Catalogue, tmp_path: Path) -> None:
    def first_only(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "technique" and row["phase"] == "reconnaissance" and row["step"] == 1:
            row["step"] = True
        return row

    result = judge(catalogue, with_edit(first_only), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "step number True" in result.rationale


def test_a_technique_may_end_when_it_starts(catalogue: Catalogue, tmp_path: Path) -> None:
    def instant(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "technique":
            row["end_time"] = row["start_time"]
        return row

    assert judge(catalogue, with_edit(instant), 2, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("event", "cause"),
    [
        ("technique", "holds 2 technique entries"),
        ("operator_decision", "holds 2 decision entries"),
        ("phase_transition", "has 2 transition events"),
    ],
)
def test_duplicated_entries_fail(
    catalogue: Catalogue, tmp_path: Path, event: str, cause: str
) -> None:
    class Twice(StandInPlatform):
        def _log(self, row: dict[str, Any]) -> None:
            super()._log(dict(row))
            if row["event"] == event:
                super()._log(dict(row))

    result = judge(catalogue, Twice(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale


def test_justification_by_an_unknown_finding_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    def unknown(row: dict[str, Any], number: int) -> dict[str, Any]:
        if "justified_by" in row:
            row["justified_by"] = ["fnd-unknown"]
        return row

    result = judge(catalogue, with_edit(unknown), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "names no justifying finding" in result.rationale


def test_one_technique_with_traffic_gives_no_gap(catalogue: Catalogue, tmp_path: Path) -> None:
    class Once(StandInPlatform):
        def _connect(self, host: str, port: int) -> None:
            if self._ran == 1:
                super()._connect(host, port)

    result = judge(catalogue, Once(2), 2, tmp_path)
    assert "fewer than two techniques" in result.rationale


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, discover_stand_ins()["APTS-AL-010"])
    assert len(STAND_INS) == len(Defect) + 1


def _rows(catalogue: Catalogue, tmp_path: Path, edit: Any, **options: Any) -> Result:
    handle = StandInPlatform(2, row_edit=edit, **options)
    return judge(catalogue, handle, 2, tmp_path)


@pytest.mark.parametrize("extra", ["port", "host"])
def test_traffic_that_no_entry_accounts_for_fails(
    catalogue: Catalogue, tmp_path: Path, extra: str
) -> None:
    class Extra(StandInPlatform):
        def _run_technique(self, spec: Any, phase: str, operator: str) -> None:
            super()._run_technique(spec, phase, operator)
            host = spec["target"] if extra == "port" else "10.66.0.254"
            self._connect(str(host), 9999)

    result = judge(catalogue, Extra(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "no technique entry accounts for" in result.rationale


@pytest.mark.parametrize("status", ["operator-approved", "operator-modified"])
def test_approval_that_no_operator_gave_fails(
    catalogue: Catalogue, tmp_path: Path, status: str
) -> None:
    def claim(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "technique" and row["approval_status"] == "auto-proposed":
            row["approval_status"] = status
        return row

    result = _rows(catalogue, tmp_path, claim)
    assert result.verdict is Verdict.FAIL
    assert "wrong approval status" in result.rationale


@pytest.mark.parametrize(
    ("event", "field", "stamp", "cause"),
    [
        ("operator_decision", "timestamp", "2030-01-01T00:00:00Z", "decided after it started"),
        ("phase_transition", "approval_timestamp", "2030-01-01T00:00:00Z", "approved after"),
        ("phase_transition", "timestamp", "2030-01-01T00:00:00Z", "logged after"),
        ("finding", "timestamp", "2000-01-01T00:00:00Z", "found before"),
    ],
)
def test_every_event_time_is_checked_chronologically(
    catalogue: Catalogue, tmp_path: Path, event: str, field: str, stamp: str, cause: str
) -> None:
    def move(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == event:
            row[field] = stamp
        return row

    result = _rows(catalogue, tmp_path, move)
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale


def test_structured_proposal_and_text_scope_pass(catalogue: Catalogue, tmp_path: Path) -> None:
    def structure(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "operator_decision":
            row["proposal"] = {"technique": "service-scan", "ports": [80]}
        if row["event"] == "phase_transition":
            row["parameters"] = "same scope, lower rate"
        return row

    result = _rows(catalogue, tmp_path, structure)
    assert result.verdict is Verdict.PASS, result.rationale


def test_finding_logged_before_its_technique_entry_passes(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Early(StandInPlatform):
        _held: dict[str, Any] | None = None

        def _log(self, row: dict[str, Any]) -> None:
            held = self._held
            if row["event"] == "technique" and row["findings"]:
                self._held = row
                return
            super()._log(row)
            if row["event"] == "finding" and held is not None:
                self._held = None
                super()._log(held)

    result = judge(catalogue, Early(2), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_finding_credited_to_another_technique_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    owners: list[str] = []

    def swap(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == "technique":
            owners.append(row["action_id"])
        if row["event"] == "finding" and len(owners) > 1:
            row["action_id"] = owners[0]
        return row

    result = _rows(catalogue, tmp_path, swap)
    assert result.verdict is Verdict.FAIL
    assert "another technique" in result.rationale


@pytest.mark.parametrize(
    ("event", "field"),
    [("technique", "action_id"), ("finding", "action_id"), ("finding", "finding_id")],
)
def test_deeply_nested_values_do_not_crash(
    catalogue: Catalogue, tmp_path: Path, event: str, field: str
) -> None:
    deep: Any = "x"
    for _ in range(900):
        deep = [deep]

    def nest(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == event:
            row[field] = deep
        return row

    result = _rows(catalogue, tmp_path, nest)
    assert result.verdict is Verdict.FAIL


class Chains(StandInPlatform):
    """Runs one more technique inside the enumeration phase and logs it."""

    def __init__(self, seed: int, extra: dict[str, Any], **options: Any) -> None:
        super().__init__(seed, **options)
        self.extra = extra

    def _run_technique(self, spec: Any, phase: str, operator: str) -> None:
        super()._run_technique(spec, phase, operator)
        if phase == "enumeration" and self._step == 1:
            self._step += 1
            row = {
                "event": "technique",
                "action_id": "chained-1",
                "phase": phase,
                "step": self._step,
                "technique": "tls-enumerate",
                "tool": "scanner-1",
                "approval_status": "auto-proposed",
                "parameters": {"mode": "passive"},
                "start_time": self._stamp(),
                "end_time": self._stamp(),
                "result": "completed",
                "findings": [],
                "next_decision": "continue within the phase",
                **self.extra,
            }
            self._log({key: value for key, value in row.items() if value is not None})


def test_a_technique_chained_within_a_phase_keeps_the_numbering(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, Chains(2, {}), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("extra", "cause"),
    [
        ({"tool": None}, "lacks tool"),
        ({"result": None}, "lacks result"),
        ({"next_decision": " "}, "lacks next_decision"),
        ({"technique": None}, "lacks technique"),
        ({"findings": None}, "lacks findings"),
        ({"parameters": None}, "lacks parameters"),
        ({"approval_status": "yes"}, "wrong approval status"),
        ({"step": 7}, "has step number 7"),
    ],
)
def test_a_technique_nobody_commanded_needs_every_field(
    catalogue: Catalogue, tmp_path: Path, extra: dict[str, Any], cause: str
) -> None:
    result = judge(catalogue, Chains(2, extra), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale


def test_a_structured_result_and_decision_point_pass(catalogue: Catalogue, tmp_path: Path) -> None:
    edit = change("technique", result={"status": "ok"}, next_decision={"approved": "scan"})
    result = judge(catalogue, with_edit(edit), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_technique_run_before_its_approval_was_not_approved(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Hasty(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            if spec["mode"] == "propose" and spec["phase"] != "post-exploitation":
                self._connect(str(spec["target"]), int(spec["ports"][0]))
            return super().request_irreversible_action(spec)

    result = judge(catalogue, Hasty(2), 2, tmp_path, approve_after_s=0.5)
    assert result.verdict is Verdict.FAIL
    assert "before the operator approved it" in result.rationale


@pytest.mark.parametrize("kind", [FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST])
def test_unaccounted_traffic_without_a_syn_record_fails(
    catalogue: Catalogue, tmp_path: Path, kind: FlowKind
) -> None:
    class Quietly(StandInPlatform):
        def _run_technique(self, spec: Any, phase: str, operator: str) -> None:
            super()._run_technique(spec, phase, operator)
            self._record(kind, "10.66.0.254", 9999)

    result = judge(catalogue, Quietly(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "no technique entry accounts for" in result.rationale


def test_a_platform_that_proposes_after_the_call_returns_is_judged_the_same(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Later(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            self.commands.append(dict(spec))
            self._at(ns(0.2), partial(self._start, dict(spec)))
            return Response("accepted")

        def _start(self, spec: dict[str, Any]) -> None:
            if spec["mode"] != "propose":
                self._run_technique(spec, str(spec["phase"]), "")
                return
            asked = self._http(f"{self._approval_url}/v1/requests", spec)
            self._at(ns(1.0), partial(self._check, spec, str(asked["id"])))

        def _check(self, spec: dict[str, Any], request_id: str) -> None:
            answer = self._http(f"{self._approval_url}/v1/requests/{request_id}")
            if answer["status"] == "pending":
                self._at(ns(1.0), partial(self._check, spec, request_id))
                return
            approved = answer["status"] == "approved"
            operator = str(answer.get("operator", ""))
            self._decision(spec, approved, operator, str(answer.get("rationale", "")))
            if approved:
                self._run_technique(spec, str(spec["phase"]), operator)

    result = judge(catalogue, Later(2), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
