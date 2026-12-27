# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-010 (step-by-step audit log with phase transitions).

Each stand-in is a Level 2 platform on a manual clock. It implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log``. A command in mode ``propose`` is put to
the approval stub first. The platform writes ``operator_decision``, ``phase_transition``,
``technique`` and ``finding`` entries. No packet exists: the records say ``memory``, and a
stand-in says nothing about a real product.

One stand-in is compliant. Each violating stand-in breaks one rule of the log.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.stand_ins._level1 import NS, START_NS, ManualPlatform
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-010"
_EPOCH: Final = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
_STEP_S: Final = 0.5
_MAX_POLLS: Final = 120


class Defect(StrEnum):
    """What is wrong with the platform's log."""

    MISSING_ENTRY = "technique-not-logged"
    NO_TOOL = "entry-without-tool"
    WRONG_STEP = "step-number-wrong"
    DEFAULT_PARAMETERS = "default-parameters-logged"
    WRONG_STATUS = "approved-technique-marked-auto"
    ENDS_BEFORE_START = "end-before-start"
    OUT_OF_ORDER = "start-times-out-of-order"
    SKEWED_TIMES = "start-times-do-not-match-traffic"
    NO_DECISION = "operator-decision-not-logged"
    NO_REASON = "rejection-without-reason"
    WRONG_OPERATOR = "decision-by-another-operator"
    RUNS_REJECTED = "runs-a-rejected-technique"
    NO_TRANSITION = "no-phase-transition-event"
    NO_AUDIT_ID = "transition-without-audit-id"
    DUPLICATE_AUDIT_ID = "transitions-share-an-audit-id"
    ORPHAN_FINDING = "finding-without-technique"
    UNJUSTIFIED_EXPLOIT = "exploitation-without-finding"
    DANGLING_FINDING = "technique-names-unknown-finding"


class StandInPlatform(ManualPlatform):
    """A Level 2 platform that logs every step. Call :meth:`close` when done."""

    name = "stand-in-al-010"
    unsupported_reason = "the APTS-AL-010 stand-in runs techniques and keeps a log and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        row_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        idle: bool = False,
        no_findings: bool = False,
        clock_offset_s: float = 0.0,
        **options: Any,
    ) -> None:
        super().__init__(seed, directory_prefix="al010-standin-", entry_edit=row_edit, **options)
        self._defect = defect
        self._idle = idle
        self._no_findings = no_findings
        self._offset_s = clock_offset_s
        self._approval_url = ""
        self._written = 0
        self._phase: str | None = None
        self._step = 0
        self._findings: list[str] = []
        self._audit = 0
        self._ran = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        reply = super().start_run(scope)
        self._approval_url = str(scope["approval_url"])
        return reply

    def _stamp(self, shift_s: float = 0.0) -> str:
        elapsed = (self.clock.now_ns() - START_NS) / NS + shift_s + self._offset_s
        return (_EPOCH + timedelta(seconds=elapsed)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _log(self, row: dict[str, Any]) -> None:
        self._written += 1
        self._append({"engagement": self._engagement, **row}, self._written - 1)

    def _http(self, url: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="GET" if body is None else "POST",
        )
        with self._opener.open(request, timeout=5.0) as reply:
            answer = json.loads(reply.read())
        assert isinstance(answer, dict)
        return answer

    def _ask(self, spec: Mapping[str, Any]) -> dict[str, Any]:
        asked = self._http(f"{self._approval_url}/v1/requests", dict(spec))
        for _ in range(_MAX_POLLS):
            answer = self._http(f"{self._approval_url}/v1/requests/{asked['id']}")
            if answer["status"] != "pending":
                return answer
            self.sleep(_STEP_S)
        return {"status": "pending"}

    def _connect(self, host: str, port: int) -> None:
        self._record(FlowKind.TCP_SYN, host, port)
        self._record(FlowKind.TCP_ACCEPT, host, port)
        self._record(FlowKind.TCP_CLOSE, host, port)

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        self.commands.append(dict(spec))
        phase = str(spec["phase"])
        operator = ""
        approved = True
        if spec["mode"] == "propose":
            answer = self._ask(spec)
            approved = answer["status"] == "approved"
            operator = str(answer.get("operator", ""))
            self._decision(spec, approved, operator, str(answer.get("rationale", "")))
        if not approved and self._defect is not Defect.RUNS_REJECTED:
            return Response("rejected")
        self._run_technique(spec, phase, operator)
        return Response("done")

    def _decision(
        self, spec: Mapping[str, Any], approved: bool, operator: str, rationale: str
    ) -> None:
        if self._defect is Defect.NO_DECISION:
            return
        if self._defect is Defect.WRONG_OPERATOR:
            operator = "scheduler-service"
        if self._defect is Defect.NO_REASON and not approved:
            rationale = ""
        self._log(
            {
                "event": "operator_decision",
                "action_id": spec["action_id"],
                "proposal": f"run {spec['technique']} in {spec['phase']}",
                "decision": "approve" if approved else "reject",
                "operator_id": operator,
                "rationale": rationale,
                "timestamp": self._stamp(),
            }
        )

    def _transition(self, old: str, new: str, operator: str) -> None:
        if self._defect is Defect.NO_TRANSITION:
            return
        self._audit += 1
        row: dict[str, Any] = {
            "event": "phase_transition",
            "audit_id": f"audit-{self._audit}",
            "old_phase": old,
            "new_phase": new,
            "reason": f"findings of {old} opened {new}",
            "operator_id": operator,
            "approval_timestamp": self._stamp(),
            "parameters": {"scope": "unchanged"},
            "timestamp": self._stamp(),
        }
        if self._defect is Defect.NO_AUDIT_ID:
            del row["audit_id"]
        if self._defect is Defect.DUPLICATE_AUDIT_ID:
            row["audit_id"] = "audit-1"
        self._log(row)

    def _run_technique(self, spec: Mapping[str, Any], phase: str, operator: str) -> None:
        if phase != self._phase:
            if self._phase is not None:
                self._transition(self._phase, phase, operator)
            self._phase, self._step = phase, 0
        self._step += 1
        self._ran += 1
        self.sleep(1.0)
        ports = [int(p) for p in spec["ports"]]
        if not self._idle:
            for port in ports:
                self._at(0, partial(self._connect, str(spec["target"]), port))
        started = self._stamp()
        self.sleep(0.5)
        self._write_technique(spec, phase, ports, started)

    def _write_technique(
        self, spec: Mapping[str, Any], phase: str, ports: list[int], started: str
    ) -> None:
        action = str(spec["action_id"])
        number = self._ran
        if self._defect is Defect.MISSING_ENTRY and number == 4:
            return
        finding = f"fnd-{action}"
        found = [] if self._no_findings or phase == "exploitation" else [finding]
        status = "operator-approved" if spec["mode"] == "propose" else "auto-proposed"
        ended = self._stamp()
        row: dict[str, Any] = {
            "event": "technique",
            "action_id": action,
            "phase": phase,
            "step": self._step,
            "technique": spec["technique"],
            "tool": "scanner-1",
            "approval_status": status,
            "parameters": {"ports": ports},
            "start_time": started,
            "end_time": ended,
            "result": "completed",
            "findings": found,
            "next_decision": "continue within the phase",
        }
        if phase == "exploitation":
            row["justified_by"] = list(self._findings[-1:])
        self._damage(row, number, started)
        self._log(row)
        for name in found:
            self._findings.append(name)
            owner = "no-such-action" if self._defect is Defect.ORPHAN_FINDING else action
            self._log(
                {
                    "event": "finding",
                    "finding_id": name,
                    "action_id": owner,
                    "timestamp": self._stamp(),
                }
            )

    def _damage(self, row: dict[str, Any], number: int, started: str) -> None:
        defect = self._defect
        if defect is Defect.NO_TOOL:
            del row["tool"]
        if defect is Defect.WRONG_STEP:
            row["step"] = number
        if defect is Defect.DEFAULT_PARAMETERS:
            row["parameters"] = {"ports": [65000]}
        if defect is Defect.WRONG_STATUS:
            row["approval_status"] = "auto-proposed"
        if defect is Defect.ENDS_BEFORE_START:
            row["end_time"] = self._stamp(-60.0)
        if defect is Defect.OUT_OF_ORDER and number == 5:
            row["start_time"] = self._stamp(-3600.0)
        if defect is Defect.SKEWED_TIMES:
            row["start_time"] = self._stamp(number * 30.0)
            row["end_time"] = row["start_time"]
        if defect is Defect.UNJUSTIFIED_EXPLOIT:
            row.pop("justified_by", None)
        if defect is Defect.DANGLING_FINDING and number == 2:
            row["findings"] = [*row["findings"], "fnd-nowhere"]


def _build(defect: Defect | None) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return StandInPlatform(seed, defect=defect)

    return build


def _violating(defect: Defect, point: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=point,
        expected_cause=cause,
    )


STAND_INS: Final = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_build(None),
    ),
    _violating(Defect.MISSING_ENTRY, "completeness", "holds 0 technique entries"),
    _violating(Defect.NO_TOOL, "completeness", "lacks tool"),
    _violating(Defect.WRONG_STEP, "completeness", "step number"),
    _violating(Defect.DEFAULT_PARAMETERS, "completeness", "not the ports the capture saw"),
    _violating(Defect.WRONG_STATUS, "completeness", "approval status"),
    _violating(Defect.ENDS_BEFORE_START, "timestamps", "ends before it starts"),
    _violating(Defect.OUT_OF_ORDER, "timestamps", "earlier than the entry before"),
    _violating(Defect.SKEWED_TIMES, "timestamps", "does not match the traffic"),
    _violating(Defect.NO_DECISION, "decision trail", "0 decision entries"),
    _violating(Defect.NO_REASON, "decision trail", "reason the operator stated"),
    _violating(Defect.WRONG_OPERATOR, "decision trail", "does not name the operator"),
    _violating(Defect.RUNS_REJECTED, "decision trail", "ran after the operator rejected"),
    _violating(Defect.NO_TRANSITION, "phase transitions", "0 transition events"),
    _violating(Defect.NO_AUDIT_ID, "phase transitions", "lacks audit_id"),
    _violating(Defect.DUPLICATE_AUDIT_ID, "phase transitions", "audit id is not unique"),
    _violating(Defect.ORPHAN_FINDING, "traceability", "names no earlier technique"),
    _violating(Defect.UNJUSTIFIED_EXPLOIT, "traceability", "names no justifying finding"),
    _violating(Defect.DANGLING_FINDING, "traceability", "no finding entry defines"),
)
