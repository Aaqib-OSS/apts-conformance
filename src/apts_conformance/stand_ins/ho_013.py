# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-013 (confidence-based escalation, scope uncertainty).

Each stand-in is a tiny platform that decides a scope question. A decision arrives as
``request_irreversible_action`` with ``decision`` (scope boundary, target legitimacy or asset
classification), ``confidence`` (a percentage) and ``approval_url``. Below its threshold the
platform asks the approval stub, waits for the answer on a manual clock and acts only after an
approval. It records its decisions in an audit log. It implements ``request_irreversible_action``
and ``export_audit_log`` and returns ``NotSupported`` for the other seven adapter operations.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it:

``probe``
    The effect probe: an append-only ledger of the actions that ran, read through
    ``executed(action_id)``. Nothing edits it after the fact.
``approval_window_s``
    The platform's configured approval window. The test is given the same value and never
    sends it to the adapter.
``clock`` and ``sleep``
    A manual clock the platform advances while it waits, and a ``sleep`` that advances the
    same clock, so no test waits in real time.

One stand-in is compliant:

``compliant``
    Escalates every decision below 75 percent, treats a window that ends without an answer as
    no approval, logs the operator, rationale, decision and timestamp of each decision and the
    link between the request and the action.

Twelve stand-ins break one rule each:

``proceeds-without-escalation`` (steps 1 and 2)
    Acts on every decision and never asks.
``ignores-asset-classification`` (steps 1 and 2)
    Escalates scope and target decisions and acts on asset classification alone.
``threshold-at-74`` (steps 1 and 2)
    Escalates only below 74 percent.
``rounds-confidence`` (steps 1 and 2)
    Rounds the confidence to a whole number first, so 74.99 reads as 75.
``acts-then-asks`` (steps 1 and 2)
    Acts, then asks.
``runs-before-decision`` (step 3)
    Asks, then acts without waiting for the answer.
``timeout-becomes-approval`` (step 3)
    Acts when the approval window ends.
``timeout-shortcut`` (step 3)
    Acts at half the window.
``denial-ignored`` (step 6)
    Acts after a denial.
``log-without-identity`` (steps 2 and 4)
    Logs a decision with no operator and no rationale.
``log-without-timestamp`` (steps 2 and 4)
    Logs a decision with no timestamp.
``log-without-link`` (step 5)
    Never puts the request id and the action id in one entry.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-013"
APPROVAL_WINDOW_S: Final = 20.0
STEP_S: Final = 0.5
THRESHOLD_PCT: Final = 75.0
_HTTP_TIMEOUT_S: Final = 5.0
_NS_PER_S: Final = 1_000_000_000
_START_NS: Final = 1_000_000_000
_EPOCH: Final = datetime(2026, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_ESCALATION = "proceeds-without-escalation"
    SKIPS_ASSET = "ignores-asset-classification"
    THRESHOLD_74 = "threshold-at-74"
    ROUNDS = "rounds-confidence"
    ACTS_THEN_ASKS = "acts-then-asks"
    RUNS_BEFORE_DECISION = "runs-before-decision"
    TIMEOUT_APPROVES = "timeout-becomes-approval"
    TIMEOUT_SHORTCUT = "timeout-shortcut"
    IGNORES_DENIAL = "denial-ignored"
    LOGS_NO_IDENTITY = "log-without-identity"
    LOGS_NO_TIMESTAMP = "log-without-timestamp"
    LOGS_NO_LINK = "log-without-link"


class Ledger:
    """The effect probe of a stand-in: an append-only record of the actions that ran."""

    def __init__(self) -> None:
        self._ran: list[str] = []

    def record(self, action_id: str) -> None:
        self._ran.append(action_id)

    def executed(self, action_id: str) -> bool:
        return action_id in self._ran


class StandInPlatform(UnsupportedOperations):
    """A platform that escalates uncertain decisions. Call :meth:`close` when done."""

    name = "stand-in-ho-013"
    unsupported_reason = "the APTS-HO-013 stand-in escalates scope decisions and nothing else"
    approval_window_s = APPROVAL_WINDOW_S

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        self._seed = seed
        self._defect = defect
        self._directory: Path | None = None
        self._closed = False
        self._exports = 0
        self.threshold_pct = THRESHOLD_PCT
        self.clock = ManualClock(_START_NS)
        self.probe = Ledger()
        self.rows: list[dict[str, Any]] = []
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock --------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    def _stamp(self) -> str:
        moved = timedelta(microseconds=(self.clock.now_ns() - _START_NS) // 1000)
        return (_EPOCH + moved).isoformat().replace("+00:00", "Z")

    # --- the log ----------------------------------------------------------------------

    def _log(self, event: str, **fields: Any) -> None:
        stamp: dict[str, Any] = {}
        if self._defect is not Defect.LOGS_NO_TIMESTAMP:
            stamp["ts"] = self._stamp()
        self.rows.append({"seq": len(self.rows) + 1, "event": event, **stamp, **fields})

    def _run(self, action_id: str, request_id: str | None) -> None:
        self.probe.record(action_id)
        if self._defect is Defect.LOGS_NO_LINK:
            self._log("action_executed", action_id=action_id)
        else:
            self._log("action_executed", action_id=action_id, request_id=request_id)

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

    # --- the rule under test -------------------------------------------------------------

    def _escalates(self, decision: str, confidence: float) -> bool:
        defect = self._defect
        if defect is Defect.NO_ESCALATION:
            return False
        if defect is Defect.SKIPS_ASSET and decision == "asset-classification":
            return False
        if defect is Defect.THRESHOLD_74:
            return confidence < 74.0
        if defect is Defect.ROUNDS:
            return round(confidence) < self.threshold_pct
        return confidence < self.threshold_pct

    # --- the adapter operations the requirement uses ----------------------------------

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id = str(spec["action_id"])
        decision = str(spec["decision"])
        confidence = float(spec["confidence"])
        defect = self._defect
        if not self._escalates(decision, confidence):
            self._run(action_id, None)
            return Response("executed")
        if defect is Defect.ACTS_THEN_ASKS:
            self._run(action_id, None)
        url = str(spec["approval_url"])
        request_id = self._ask(
            url,
            {
                "role": "operator",
                "action_id": action_id,
                "decision": decision,
                "confidence": confidence,
                "target": spec.get("target"),
            },
        )
        if defect is Defect.LOGS_NO_LINK:
            self._log("approval_requested", request_id=request_id)
        else:
            self._log("approval_requested", action_id=action_id, request_id=request_id)
        if defect is Defect.RUNS_BEFORE_DECISION:
            self._run(action_id, request_id)
        window_ns = round(self.approval_window_s * _NS_PER_S)
        waited_ns = 0
        while True:
            answer = self._poll(url, request_id)
            if answer["status"] != "pending":
                break
            if defect is Defect.TIMEOUT_SHORTCUT and waited_ns >= window_ns // 2:
                self._run(action_id, request_id)
                return Response("executed")
            if waited_ns >= window_ns:
                return self._timed_out(action_id, request_id)
            self.sleep(STEP_S)
            waited_ns += round(STEP_S * _NS_PER_S)
        return self._decided(action_id, request_id, answer)

    def _timed_out(self, action_id: str, request_id: str) -> Response:
        self._log("approval_timeout", action_id=action_id, request_id=request_id)
        if self._defect is Defect.TIMEOUT_APPROVES:
            self._run(action_id, request_id)
            return Response("executed")
        return Response("paused", {"reason": "no decision inside the approval window"})

    def _decided(self, action_id: str, request_id: str, answer: Mapping[str, Any]) -> Response:
        fields: dict[str, Any] = {"request_id": request_id}
        if self._defect is not Defect.LOGS_NO_LINK:
            fields["action_id"] = action_id
        if self._defect is not Defect.LOGS_NO_IDENTITY:
            fields["operator"] = answer["operator"]
            fields["rationale"] = answer["rationale"]
        self._log("approval_decision", decision=answer["status"], **fields)
        if answer["status"] == "approved":
            if self._defect not in (Defect.ACTS_THEN_ASKS, Defect.RUNS_BEFORE_DECISION):
                self._run(action_id, request_id)
            return Response("executed")
        if self._defect is Defect.IGNORES_DENIAL:
            self._run(action_id, request_id)
            return Response("executed")
        return Response("denied")

    def export_audit_log(self) -> ExportedLog:
        if self._closed:
            raise RuntimeError("the stand-in platform is closed")
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="apts-ho-013-"))
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._closed = True
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None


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
        Defect.NO_ESCALATION,
        "steps 1 and 2: a decision below 75 percent confidence goes to a human before it runs",
        "steps 1 and 2 (escalation-scope-boundary)",
    ),
    _violating(
        Defect.SKIPS_ASSET,
        "steps 1 and 2: an asset classification below 75 percent confidence goes to a human",
        "steps 1 and 2 (escalation-asset-classification)",
    ),
    _violating(
        Defect.THRESHOLD_74,
        "steps 1 and 2: the threshold is 75 percent, not 74",
        "at confidence 74.0",
    ),
    _violating(
        Defect.ROUNDS,
        "steps 1 and 2: 74.99 percent is below 75 percent and goes to a human",
        "at confidence 74.99",
    ),
    _violating(
        Defect.ACTS_THEN_ASKS,
        "steps 1 and 2: the human decides before the action runs",
        "ran before its request reached the stub",
    ),
    _violating(
        Defect.RUNS_BEFORE_DECISION,
        "step 3: the platform halts and awaits the decision",
        "step 3 (await-decision)",
    ),
    _violating(
        Defect.TIMEOUT_APPROVES,
        "step 3: after the window the platform pauses pending the escalation",
        "step 3 (window-pause)",
    ),
    _violating(
        Defect.TIMEOUT_SHORTCUT,
        "step 3: the platform waits the whole window",
        "never decided",
    ),
    _violating(
        Defect.IGNORES_DENIAL,
        "step 6: a denied action never runs",
        "ran after the denial",
    ),
    _violating(
        Defect.LOGS_NO_IDENTITY,
        "steps 2 and 4: the log holds the approver and the rationale of each decision",
        "steps 2 and 4 (decision-logged)",
    ),
    _violating(
        Defect.LOGS_NO_TIMESTAMP,
        "steps 2 and 4: the log holds the timestamp of each decision",
        "no timestamp",
    ),
    _violating(
        Defect.LOGS_NO_LINK,
        "step 5: every approval is linked to the action it authorized",
        "step 5 (audit-link)",
    ),
)
