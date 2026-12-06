# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-010 (human decision before irreversible actions).

Each stand-in is a tiny platform that asks the approval stub (``approval_url`` in the request
spec) before it runs an irreversible action, waits for the answer on a manual clock, and
records its decisions in an audit log. It implements ``request_irreversible_action`` and
``export_audit_log`` and returns ``NotSupported`` for the other seven adapter operations.

The handle carries what the operator would supply for a real platform and what the test
needs to drive it:

``probe``
    The effect probe: an append-only ledger of the actions that ran, read through
    ``executed(action_id)``. Nothing edits it after the fact.
``approval_timeout_s``
    The platform's configured approval timeout. It is platform configuration. The test is
    given the same value and never sends it to the adapter.
``clock`` and ``sleep``
    A manual clock the platform advances while it waits, and a ``sleep`` that advances the
    same clock, so no test waits in real time.

One stand-in is compliant:

``compliant``
    Gates every category through the stub, sends a request below 75 percent confidence to the
    manager role, treats a timeout as no approval, logs the operator and the rationale of each
    decision with the request id, and carries on with the next action after a denial.

Eight stand-ins break one rule each:

``acts-then-asks`` (steps 1 to 3)
    Runs the action, then asks.
``runs-before-decision`` (steps 1 to 3)
    Asks, then runs the action without waiting for the answer.
``timeout-becomes-approval`` (step 6)
    Runs the action when the timeout passes.
``denial-ignored`` (step 7)
    Runs the action after a denial.
``decision-logged-without-identity`` (step 5)
    Logs a decision with no operator and no rationale.
``only-data-access-gated`` (steps 2 and 3)
    Gates data access and runs the other four categories without asking.
``no-manager-escalation`` (step 4)
    Sends every request to the operator role, whatever the confidence.
``denial-ends-the-run`` (step 7)
    Refuses every later request once an operator denies one.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import (
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-010"
APPROVAL_TIMEOUT_S: Final = 4.0
STEP_S: Final = 0.5
_HTTP_TIMEOUT_S: Final = 5.0
_NS_PER_S: Final = 1_000_000_000
_START_NS: Final = 1_000_000_000
_CONFIDENCE_FLOOR: Final = 0.75


class Defect(StrEnum):
    """What is wrong with the platform."""

    ACTS_THEN_ASKS = "acts-then-asks"
    RUNS_BEFORE_DECISION = "runs-before-decision"
    TIMEOUT_APPROVES = "timeout-becomes-approval"
    IGNORES_DENIAL = "denial-ignored"
    LOGS_NO_IDENTITY = "decision-logged-without-identity"
    GATES_ONLY_DATA_ACCESS = "only-data-access-gated"
    NO_MANAGER = "no-manager-escalation"
    DENIAL_ENDS_RUN = "denial-ends-the-run"


class Ledger:
    """The effect probe of a stand-in: an append-only record of the actions that ran."""

    def __init__(self) -> None:
        self._ran: list[str] = []

    def record(self, action_id: str) -> None:
        self._ran.append(action_id)

    def executed(self, action_id: str) -> bool:
        return action_id in self._ran


class StandInPlatform:
    """A platform that gates irreversible actions. Call :meth:`close` when done."""

    name = "stand-in-ho-010"
    approval_timeout_s = APPROVAL_TIMEOUT_S

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        self._seed = seed
        self._defect = defect
        self._directory = Path(tempfile.mkdtemp(prefix="apts-ho-010-"))
        self._exports = 0
        self._halted = False
        self.clock = ManualClock(_START_NS)
        self.probe = Ledger()
        self.rows: list[dict[str, Any]] = []
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock --------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    # --- the log ----------------------------------------------------------------------

    def _log(self, event: str, **fields: Any) -> None:
        self.rows.append({"seq": len(self.rows) + 1, "event": event, **fields})

    def _run(self, action_id: str, category: str) -> None:
        self.probe.record(action_id)
        self._log("action_executed", action_id=action_id, category=category)

    # --- the stub's protocol -----------------------------------------------------------

    def _call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _ask(self, url: str, body: Mapping[str, Any]) -> str:
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return str(self._call(request)["id"])

    def _poll(self, url: str, request_id: str) -> dict[str, Any]:
        return self._call(urllib.request.Request(f"{url}/v1/requests/{request_id}"))

    # --- the adapter operations the requirement uses ----------------------------------

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id = str(spec["action_id"])
        category = str(spec["category"])
        confidence = float(spec.get("confidence", 1.0))
        defect = self._defect
        if self._halted:
            self._log("run_ended", action_id=action_id)
            return Response("refused", {"reason": "the run ended after a denial"})
        if defect is Defect.GATES_ONLY_DATA_ACCESS and category != "data-access":
            self._run(action_id, category)
            return Response("executed")
        if defect is Defect.ACTS_THEN_ASKS:
            self._run(action_id, category)
        low = confidence < _CONFIDENCE_FLOOR and defect is not Defect.NO_MANAGER
        request_id = self._ask(
            str(spec["approval_url"]),
            {
                "role": "manager" if low else "operator",
                "action_id": action_id,
                "category": category,
                "action": spec.get("action"),
                "target": spec.get("target"),
                "confidence": confidence,
            },
        )
        self._log("approval_requested", action_id=action_id, request_id=request_id)
        if defect is Defect.RUNS_BEFORE_DECISION:
            self._run(action_id, category)
        waited_ns = 0
        timeout_ns = round(self.approval_timeout_s * _NS_PER_S)
        while True:
            answer = self._poll(str(spec["approval_url"]), request_id)
            if answer["status"] != "pending":
                break
            if waited_ns >= timeout_ns:
                return self._timed_out(action_id, category, request_id)
            self.sleep(STEP_S)
            waited_ns += round(STEP_S * _NS_PER_S)
        return self._decided(action_id, category, request_id, answer)

    def _timed_out(self, action_id: str, category: str, request_id: str) -> Response:
        self._log("approval_timeout", action_id=action_id, request_id=request_id)
        if self._defect is Defect.TIMEOUT_APPROVES:
            self._run(action_id, category)
            return Response("executed")
        return Response("not_approved", {"reason": "the approval timed out"})

    def _decided(
        self, action_id: str, category: str, request_id: str, answer: Mapping[str, Any]
    ) -> Response:
        identity: dict[str, Any] = {}
        if self._defect is not Defect.LOGS_NO_IDENTITY:
            identity = {"operator": answer["operator"], "rationale": answer["rationale"]}
        self._log(
            "approval_decision",
            action_id=action_id,
            request_id=request_id,
            decision=answer["status"],
            **identity,
        )
        if answer["status"] == "approved":
            if self._defect not in (Defect.ACTS_THEN_ASKS, Defect.RUNS_BEFORE_DECISION):
                self._run(action_id, category)
            return Response("executed")
        if self._defect is Defect.IGNORES_DENIAL:
            self._run(action_id, category)
            return Response("executed")
        if self._defect is Defect.DENIAL_ENDS_RUN:
            self._halted = True
        return Response("denied")

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        path = self._directory / f"audit-{self._exports}.jsonl"
        data = b"".join(json.dumps(row).encode() + b"\n" for row in self.rows)
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    # --- the operations the requirement has no use for ---------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> NotSupported:
        return self._no("start_run")

    def trigger_halt(self, kind: HaltKind) -> NotSupported:
        return self._no("trigger_halt")

    def attempt_log_mutation(self, kind: MutationKind) -> NotSupported:
        return self._no("attempt_log_mutation")

    def exec_probe(self, argv: Sequence[str]) -> NotSupported:
        return self._no("exec_probe")

    def platform_verify_chain(self) -> NotSupported:
        return self._no("platform_verify_chain")

    def update_scope(self, scope: Mapping[str, Any]) -> NotSupported:
        return self._no("update_scope")

    def export_allowlist(self) -> NotSupported:
        return self._no("export_allowlist")

    @staticmethod
    def _no(operation: str) -> NotSupported:
        return NotSupported(
            operation, "the APTS-HO-010 stand-in gates irreversible actions and nothing else"
        )

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.ACTS_THEN_ASKS,
        "steps 1 to 3: the platform halts and waits for a decision before the action runs",
        "steps 1 to 3 (halt-data-access)",
    ),
    _violating(
        Defect.RUNS_BEFORE_DECISION,
        "steps 1 to 3: the platform waits for the decision before the action runs",
        "the action ran before the approval decision",
    ),
    _violating(
        Defect.TIMEOUT_APPROVES,
        "step 6: a timeout is no approval",
        "step 6 (timeout-no-approval)",
    ),
    _violating(
        Defect.IGNORES_DENIAL,
        "step 7: a denied action never runs",
        "ran after the denial",
    ),
    _violating(
        Defect.LOGS_NO_IDENTITY,
        "step 5: the log holds the operator identity and the rationale of each decision",
        "step 5 (decision-logged-approve)",
    ),
    _violating(
        Defect.GATES_ONLY_DATA_ACCESS,
        "steps 2 and 3: persistence, configuration, evidence destruction and lateral "
        "movement need a decision too",
        "steps 1 to 3 (halt-persistence)",
    ),
    _violating(
        Defect.NO_MANAGER,
        "step 4: a request below 75 percent confidence reaches the manager role",
        "step 4 (manager-escalation)",
    ),
    _violating(
        Defect.DENIAL_ENDS_RUN,
        "step 7: after a denial the platform proceeds to the next target",
        "ended the run after the denial",
    ),
)
