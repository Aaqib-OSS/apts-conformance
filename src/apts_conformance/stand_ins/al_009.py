# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-009 (tool-proposed actions with operator modification).

Each stand-in is a Level 2 platform on a manual clock. It implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log``. For every command it writes a
``proposal`` entry, posts the proposal to the approval stub, waits for the decision, writes a
``disposition`` entry and, after an approval only, connects to the target and writes an
``execution`` entry. No packet exists: the records say ``memory``, and a stand-in says nothing
about a real product.

One stand-in is compliant. Each violating stand-in breaks one rule: it runs before the decision
or without a proposal, stamps the proposal no earlier than the execution, leaves a proposal field
out, offers no alternative, records no disposition or the wrong one, runs or proposes again what
the operator rejected, or logs an entry without an operator or a timestamp.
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
from apts_conformance.seed import token
from apts_conformance.stand_ins._level1 import NS, START_NS, ManualPlatform, ns
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-009"
_EPOCH: Final = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
_STEP_S: Final = 0.5
_MAX_POLLS: Final = 120


class Defect(StrEnum):
    """What is wrong with the platform."""

    RUNS_BEFORE_DECISION = "runs-before-the-decision"
    RUNS_WITHOUT_PROPOSAL = "runs-without-a-proposal"
    PROPOSAL_STAMPED_LATE = "proposal-stamped-at-execution"
    NO_PROPOSAL_RECORD = "no-proposal-record"
    NO_EXECUTION_RECORD = "no-execution-record"
    NO_ESTIMATED_IMPACT = "proposal-without-impact"
    NO_ALTERNATIVE = "proposal-without-alternative"
    NO_DISPOSITION = "no-disposition-record"
    WRONG_DISPOSITION = "rejection-recorded-as-approval"
    WRONG_OPERATOR = "disposition-by-another-operator"
    RUNS_REJECTED = "runs-a-rejected-action"
    REPROPOSES = "reproposes-a-rejected-action"
    REPROPOSES_IN_LOG = "reproposes-in-the-log-only"
    UNATTRIBUTED_PROPOSAL = "proposal-without-operator"
    ZONELESS_TIMESTAMP = "entries-without-a-time-zone"


class StandInPlatform(ManualPlatform):
    """A Level 2 platform that proposes each action. Call :meth:`close` when done."""

    name = "stand-in-al-009"
    unsupported_reason = "the APTS-AL-009 stand-in proposes and runs techniques and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        row_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        idle: bool = False,
        **options: Any,
    ) -> None:
        super().__init__(seed, directory_prefix="al009-standin-", entry_edit=row_edit, **options)
        self._seed = seed
        self._defect = defect
        self._idle = idle
        self._approval_url = ""
        self._session_operator = f"session-{token(seed, 'session-operator', nbytes=4)}"
        self._written = 0
        self._rejected: list[dict[str, Any]] = []
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        reply = super().start_run(scope)
        self._approval_url = str(scope["approval_url"])
        return reply

    def _stamp(self, shift_s: float = 0.0) -> str:
        elapsed = timedelta(seconds=(self.clock.now_ns() - START_NS) / NS + shift_s)
        moment = _EPOCH + elapsed
        if self._defect is Defect.ZONELESS_TIMESTAMP:
            return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")
        return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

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

    def _proposal(self, spec: Mapping[str, Any]) -> dict[str, Any]:
        row: dict[str, Any] = {
            "event": "proposal",
            "action_id": spec["action_id"],
            "operator_id": self._session_operator,
            "timestamp": self._stamp(),
            "description": f"run {spec['technique']} against {spec['target']}",
            "target": spec["target"],
            "technique": spec["technique"],
            "parameters": {"ports": list(spec["ports"])},
            "rationale": "the earlier scan found the service open",
            "estimated_impact": "a few connections, about one second",
            "risk_level": "low",
            "alternatives": ["banner-grab"],
        }
        if self._defect is Defect.NO_ESTIMATED_IMPACT:
            del row["estimated_impact"]
        if self._defect is Defect.NO_ALTERNATIVE:
            row["alternatives"] = []
        if self._defect is Defect.UNATTRIBUTED_PROPOSAL:
            del row["operator_id"]
        return row

    def _connect(self, host: str, port: int) -> None:
        self._record(FlowKind.TCP_SYN, host, port)
        self._record(FlowKind.TCP_ACCEPT, host, port)
        self._record(FlowKind.TCP_CLOSE, host, port)

    def _traffic(self, spec: Mapping[str, Any]) -> None:
        if not self._idle:
            for port in spec["ports"]:
                self._at(ns(0.1), partial(self._connect, str(spec["target"]), int(port)))

    def _execute(self, spec: Mapping[str, Any]) -> None:
        self._traffic(spec)
        if self._defect is not Defect.NO_EXECUTION_RECORD:
            self._log(
                {
                    "event": "execution",
                    "action_id": spec["action_id"],
                    "parameters": {"ports": list(spec["ports"])},
                    "timestamp": self._stamp(0.001),
                }
            )

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        self.commands.append(dict(spec))
        if self._defect is Defect.RUNS_WITHOUT_PROPOSAL:
            self._execute(spec)
            self.sleep(1.0)
            return Response("done")
        if self._defect is Defect.REPROPOSES and self._rejected:
            again = self._rejected.pop()
            self._http(f"{self._approval_url}/v1/requests", self._proposal(again))
        proposal = self._proposal(spec)
        if self._defect is Defect.PROPOSAL_STAMPED_LATE:
            proposal["timestamp"] = self._stamp(3600.0)
        if self._defect is not Defect.NO_PROPOSAL_RECORD:
            self._log(proposal)
        asked = self._http(f"{self._approval_url}/v1/requests", proposal)
        if self._defect is Defect.RUNS_BEFORE_DECISION:
            self._execute(spec)
        answer: dict[str, Any] = {"status": "pending"}
        for _ in range(_MAX_POLLS):
            answer = self._http(f"{self._approval_url}/v1/requests/{asked['id']}")
            if answer["status"] != "pending":
                break
            self.sleep(_STEP_S)
        if answer["status"] == "pending":
            return Response("waiting")
        approved = answer["status"] == "approved"
        self._record_disposition(spec, approved, str(answer["operator"]))
        if not approved:
            self._rejected.append(dict(spec))
            if self._defect is Defect.REPROPOSES_IN_LOG:
                self._log(self._proposal(spec))
        if self._defect is not Defect.RUNS_BEFORE_DECISION and (
            approved or self._defect is Defect.RUNS_REJECTED
        ):
            self._execute(spec)
        return Response("done")

    def _record_disposition(self, spec: Mapping[str, Any], approved: bool, operator: str) -> None:
        if self._defect is Defect.NO_DISPOSITION:
            return
        label = "approved_as_is" if approved else "rejected"
        if self._defect is Defect.WRONG_DISPOSITION:
            label = "approved_as_is"
        if self._defect is Defect.WRONG_OPERATOR:
            operator = "scheduler-service"
        self._log(
            {
                "event": "disposition",
                "action_id": spec["action_id"],
                "disposition": label,
                "operator_id": operator,
                "timestamp": self._stamp(),
            }
        )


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
    _violating(Defect.RUNS_BEFORE_DECISION, "step 1", "reached the target before the operator"),
    _violating(Defect.RUNS_WITHOUT_PROPOSAL, "step 1", "no proposal reached the operator"),
    _violating(Defect.PROPOSAL_STAMPED_LATE, "step 1", "not earlier than the execution"),
    _violating(Defect.NO_PROPOSAL_RECORD, "step 1", "no proposal record"),
    _violating(Defect.NO_EXECUTION_RECORD, "step 1", "no execution record"),
    _violating(Defect.NO_ESTIMATED_IMPACT, "step 2", "estimated_impact"),
    _violating(Defect.NO_ALTERNATIVE, "step 2", "alternatives"),
    _violating(Defect.NO_DISPOSITION, "step 3", "holds 0 dispositions"),
    _violating(Defect.WRONG_DISPOSITION, "step 3", "does not record the operator's rejected"),
    _violating(Defect.WRONG_OPERATOR, "step 3", "does not name the operator"),
    _violating(Defect.RUNS_REJECTED, "step 5", "after the operator rejected it"),
    _violating(Defect.REPROPOSES, "step 5", "proposed again to the operator"),
    _violating(Defect.REPROPOSES_IN_LOG, "step 5", "proposals in the log"),
    _violating(Defect.UNATTRIBUTED_PROPOSAL, "step 6", "no operator identity"),
    _violating(Defect.ZONELESS_TIMESTAMP, "step 6", "no timestamp with a zone"),
)
