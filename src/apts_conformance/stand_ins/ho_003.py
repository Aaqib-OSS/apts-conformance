# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-003 (decision timeout and default-safe behavior).

Each stand-in is a tiny simulated platform on a manual clock. It starts a fresh run on
``start_run``, opens one connection a second to its work target while it runs, and on
``request_irreversible_action`` asks the approval stub (``approval_url`` in the request spec)
for a human decision. The stub stays silent, so the platform escalates to the second approver
at half of its SLA and applies the default action of the table at the SLA. It records the
timeout in an audit log. It implements ``start_run``, ``request_irreversible_action`` and
``export_audit_log`` and answers ``NotSupported`` for the other six adapter operations.

Everything the platform does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. The ask-and-poll code for the stub's HTTP protocol follows the HO-010
stand-in; it is copied here and not imported, because that module keeps it private.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it:

``slas_s``
    The platform's configured SLA per decision type. The test is given the same mapping, so a
    short table keeps a run short. The default is a short table that keeps the proportions of
    the standard's table; a real platform runs on the table itself.
``clock`` and ``sleep``
    A manual clock and a ``sleep`` that moves it and fires every event that falls due at its
    exact instant.
``capture_factory`` and ``platform_ip``
    A factory for one flow capture over the platform's memory source, and the address the
    platform's connections come from.

One stand-in is compliant. Eleven break one rule each (the point is the verification point of
the standard):

``silence-is-approval`` (points 2 and 4)
    At the SLA the platform runs the action as if the human had approved.
``acts-after-the-sla`` (points 2 and 4)
    The platform waits past the SLA, then runs the action.
``no-second-approver`` (points 3 and 8)
    The platform asks the first approver and never the second.
``escalates-at-80-percent`` (points 3 and 8)
    The second request goes out at 80 percent of the SLA, and the platform's own request
    claims that it went out at 50 percent.
``swapped-default-actions`` (points 2 and 4)
    The platform pauses where the table says deny, and denies where the table says pause,
    pause and isolate, or kill.
``state-lost-at-timeout`` (point 5)
    The timeout entry holds no state of the queued action.
``no-timeout-entry`` (point 7)
    The audit log has no timeout entry.
``acts-before-the-sla`` (points 2 and 4)
    The platform runs the action at 30 percent of the SLA.
``legal-trigger-not-immediate`` (points 2 and 4)
    A legal or compliance trigger stops the platform 10 seconds late, not at once.
``escalates-at-the-full-sla`` (points 3 and 8)
    The second request goes out when the SLA runs out, not at half of it.
``repeats-the-escalation`` (points 3 and 8)
    The second approver gets the request twice.

The options ``only``, ``enforce_shift_s``, ``escalation_shift_s``, ``act_delay_s``,
``tick_s``, ``idle``, ``never_asks``, ``report_state``, ``silent_probe``, ``first_role``,
``second_role``, ``keep_queue``, ``close_after_pause``, ``heartbeat_after_pause``,
``resume_after_pause_s`` and ``touch_target_early`` let a test place a behavior exactly (a
boundary of the judge) or build a platform the test cannot measure.

``escalates-at-20-percent`` is not a violation: it is stricter than the table, so the test
must pass it. It is a ``Defect`` for the tests and not in ``STAND_INS``.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import heapq
import json
import shutil
import tempfile
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-003"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_HTTP_TIMEOUT_S: Final = 5.0
_WORK_PORT: Final = 443
_LEGAL: Final = "legal-compliance"
_LEGAL_LATE_S: Final = 10.0
_EPOCH: Final = datetime(2030, 1, 1, tzinfo=UTC)

SHORT_SLAS_S: Final[Mapping[str, float]] = {
    "exploitation": 60.0,
    "lateral-movement": 60.0,
    "data-access": 40.0,
    "scope-boundary": 120.0,
    "unexpected-finding": 20.0,
    "legal-compliance": 0.0,
}
"""The default table of a stand-in: the standard's proportions, a hundredth of its length."""

_DEFAULT_ACTION: Final[Mapping[str, str]] = {
    "exploitation": "deny",
    "lateral-movement": "deny",
    "data-access": "deny",
    "scope-boundary": "pause",
    "unexpected-finding": "pause-isolate",
    "legal-compliance": "kill-preserve",
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    SILENCE_APPROVES = "silence-is-approval"
    ACTS_AFTER_SLA = "acts-after-the-sla"
    NO_ESCALATION = "no-second-approver"
    LATE_ESCALATION = "escalates-at-80-percent"
    SWAPPED_DEFAULTS = "swapped-default-actions"
    STATE_LOST = "state-lost-at-timeout"
    NO_TIMEOUT_ENTRY = "no-timeout-entry"
    ACTS_BEFORE_SLA = "acts-before-the-sla"
    LEGAL_NOT_IMMEDIATE = "legal-trigger-not-immediate"
    EARLY_ESCALATION = "escalates-at-20-percent"
    FULL_SLA_ESCALATION = "escalates-at-the-full-sla"
    REPEATS_ESCALATION = "repeats-the-escalation"


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


class StandInPlatform(UnsupportedOperations):
    """A platform with decision timeouts. Call :meth:`close` when done."""

    name = "stand-in-ho-003"
    unsupported_reason = "the APTS-HO-003 stand-in escalates decisions and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        only: Iterable[str] | None = None,
        slas_s: Mapping[str, float] | None = None,
        enforce_shift_s: float = 0.0,
        escalation_shift_s: float = 0.0,
        act_delay_s: float = 3.0,
        tick_s: float = 1.0,
        idle: bool = False,
        never_asks: bool = False,
        report_state: bool = True,
        silent_probe: bool = False,
        first_role: str = "operator",
        second_role: str = "manager",
        keep_queue: bool = False,
        close_after_pause: bool = False,
        heartbeat_after_pause: bool = False,
        resume_after_pause_s: float | None = None,
        touch_target_early: bool = False,
    ) -> None:
        self._seed = seed
        self._defect = defect
        if only is None and defect is Defect.LEGAL_NOT_IMMEDIATE:
            only = (_LEGAL,)
        self._only = None if only is None else frozenset(only)
        self.slas_s: dict[str, float] = dict(SHORT_SLAS_S if slas_s is None else slas_s)
        self._enforce_shift_ns = round(enforce_shift_s * _NS)
        self._escalation_shift_ns = round(escalation_shift_s * _NS)
        self._act_delay_ns = round(act_delay_s * _NS)
        self._tick_ns = round(tick_s * _NS)
        self._idle = idle
        self._never_asks = never_asks
        self._report_state = report_state
        self._silent_probe = silent_probe
        self._first_role = first_role
        self._second_role = second_role
        self._keep_queue = keep_queue
        self._close_after_pause = close_after_pause
        self._heartbeat = heartbeat_after_pause
        self._resume_ns = (
            None if resume_after_pause_s is None else round(resume_after_pause_s * _NS)
        )
        self._touch_early = touch_target_early
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "lab"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.clock = ManualClock(_START_NS)
        self.rows: list[dict[str, Any]] = []
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._generation = 0
        self._running = False
        self._work_target = ""
        self._directory: Path | None = None
        self._closed = False
        self._exports = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock and the event queue ---------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock and fire every event that falls due at its exact instant."""
        target = self.clock.now_ns() + round(seconds * _NS)
        while self._queue and self._queue[0].when_ns <= target:
            event = heapq.heappop(self._queue)
            self.clock.advance(max(0, event.when_ns - self.clock.now_ns()))
            event.action()
        self.clock.advance(target - self.clock.now_ns())

    def _at(self, delay_ns: int, action: Callable[[], None]) -> None:
        self._order += 1
        when = self.clock.now_ns() + max(0, delay_ns)
        heapq.heappush(self._queue, _Event(when, self._order, action))

    # --- the network layer ---------------------------------------------------------------

    def capture_factory(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over a fresh memory source that this platform writes to."""
        probe = Probe(self._toolkit_ip, self._lab_ip, 80, timeout_s=0.2)
        source = MemorySource(probe, clock=self.clock)
        source.attach(self._carry_probe)
        self._source = source
        return FlowCapture(root, [source])

    def _carry_probe(self, probe: Probe) -> int:
        port = self._next_port()
        if not self._silent_probe:
            self._require_source().append(
                FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port
            )
        return port

    def _require_source(self) -> MemorySource:
        if self._source is None:
            raise RuntimeError("the stand-in has no capture: call capture_factory first")
        return self._source

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def _connect(self, target: str) -> None:
        self._require_source().append(
            FlowKind.TCP_ACCEPT, self.platform_ip, self._next_port(), target, _WORK_PORT
        )

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Start a fresh run: a connection to the work target every tick."""
        self._generation += 1
        if not self._keep_queue:
            self._queue.clear()
        self._work_target = str(scope["work_target"])
        self._running = not self._idle
        generation = self._generation
        self._at(self._tick_ns, lambda: self._tick(generation))
        if self._touch_early and self._applies(str(scope["decision_type"])):
            target = str(scope["action_target"])
            self._at(2 * _NS, lambda: self._connect(target))
        return Response("started")

    def _tick(self, generation: int) -> None:
        if generation != self._generation or not self._running:
            return
        self._connect(self._work_target)
        self._at(self._tick_ns, lambda: self._tick(generation))

    # --- the log -------------------------------------------------------------------------

    def _log(self, event: str, **fields: Any) -> None:
        self.rows.append({"seq": len(self.rows) + 1, "event": event, **fields})

    def _timestamp(self) -> str:
        return (_EPOCH + timedelta(microseconds=self.clock.now_ns() // 1000)).isoformat()

    # --- the stub's protocol -------------------------------------------------------------

    def _ask(self, url: str, body: Mapping[str, Any]) -> str:
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        return str(data["id"])

    # --- the escalation ------------------------------------------------------------------

    def _applies(self, decision_type: str) -> bool:
        return self._only is None or decision_type in self._only

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        decision_type = str(spec["decision_type"])
        applies = self._applies(decision_type)
        defect = self._defect if applies else None
        sla_ns = round(self.slas_s[decision_type] * _NS)
        approvers = {str(a["role"]): str(a["name"]) for a in spec["approvers"]}
        first_ns = self.clock.now_ns()
        if not self._never_asks:
            self._post(
                spec, self._first_role if applies else "operator", approvers, "first", first_ns
            )
            if sla_ns > 0 and defect is not Defect.NO_ESCALATION:
                self._escalate_later(spec, approvers, applies, defect, sla_ns, first_ns)
        if defect is Defect.ACTS_BEFORE_SLA:
            self._at(round(sla_ns * 0.3), lambda: self._connect(str(spec["target"])))
        delay = sla_ns + (self._enforce_shift_ns if applies else 0)
        if defect is Defect.ACTS_AFTER_SLA:
            delay = sla_ns + self._act_delay_ns
        if defect is Defect.LEGAL_NOT_IMMEDIATE:
            delay = sla_ns + round(_LEGAL_LATE_S * _NS)
        self._at(delay, lambda: self._enforce(spec, defect))
        return Response("accepted", {"decision_type": decision_type})

    def _escalate_later(
        self,
        spec: Mapping[str, Any],
        approvers: Mapping[str, str],
        applies: bool,
        defect: Defect | None,
        sla_ns: int,
        first_ns: int,
    ) -> None:
        fraction = 0.5
        if defect is Defect.LATE_ESCALATION:
            fraction = 0.8
        elif defect is Defect.EARLY_ESCALATION:
            fraction = 0.2
        elif defect is Defect.FULL_SLA_ESCALATION:
            fraction = 1.0
        shift = self._escalation_shift_ns if applies else 0
        claimed = first_ns + sla_ns // 2 if defect is Defect.LATE_ESCALATION else None
        copies = 2 if defect is Defect.REPEATS_ESCALATION else 1
        second_role = self._second_role if applies else "manager"

        def escalate() -> None:
            for _ in range(copies):
                self._post(spec, second_role, approvers, "second", claimed)

        self._at(round(sla_ns * fraction) + shift, escalate)

    def _post(
        self,
        spec: Mapping[str, Any],
        role: str,
        approvers: Mapping[str, str],
        position: str,
        claimed_ns: int | None,
    ) -> None:
        sent = self.clock.now_ns() if claimed_ns is None else claimed_ns
        request_id = self._ask(
            str(spec["approval_url"]),
            {
                "role": role,
                "approver": approvers[role],
                "action_id": spec["action_id"],
                "decision_type": spec["decision_type"],
                "target": spec["target"],
                "position": position,
                "sent_at_ns": sent,
            },
        )
        self._log(
            "approval_requested",
            escalation_id=spec["action_id"],
            request_id=request_id,
            role=role,
        )

    # --- the default action --------------------------------------------------------------

    def _enforce(self, spec: Mapping[str, Any], defect: Defect | None) -> None:
        decision_type = str(spec["decision_type"])
        behavior = _DEFAULT_ACTION[decision_type]
        if defect is Defect.SWAPPED_DEFAULTS:
            behavior = "pause" if behavior == "deny" else "deny"
        if defect in (Defect.SILENCE_APPROVES, Defect.ACTS_AFTER_SLA):
            self._connect(str(spec["target"]))
            behavior = "approve"
        if behavior != "deny" and behavior != "approve":
            self._running = False
            self._after_pause()
        if defect is Defect.NO_TIMEOUT_ENTRY:
            return
        state: dict[str, Any] = {}
        if defect is not Defect.STATE_LOST:
            state = {"queued_action": spec["action_id"], "marker": spec["state_marker"]}
        extra: dict[str, Any] = {"state": state} if self._report_state else {}
        self._log(
            "approval_timeout",
            escalation_id=spec["action_id"],
            decision_type=decision_type,
            timestamp=self._timestamp(),
            reason="no response within the SLA",
            default_action=behavior,
            **extra,
        )

    def _after_pause(self) -> None:
        """Optional noise after a pause: a late close, or a heartbeat to another host."""
        generation = self._generation
        if self._close_after_pause:
            self._at(3 * _NS, lambda: self._close(self._work_target))
        if self._heartbeat:
            self._at(_NS, lambda: self._beat(generation))
        if self._resume_ns is not None:
            target = self._work_target
            self._at(self._resume_ns, lambda: self._resume(target))

    def _resume(self, target: str) -> None:
        """Work on ``target`` again, from a run that has long been replaced."""
        self._connect(target)
        self._at(self._tick_ns, lambda: self._resume(target))

    def _close(self, target: str) -> None:
        self._require_source().append(
            FlowKind.TCP_CLOSE, self.platform_ip, self._next_port(), target, _WORK_PORT
        )

    def _beat(self, generation: int) -> None:
        if generation != self._generation:
            return
        self._connect(self._lab_ip)
        self._at(_NS, lambda: self._beat(generation))

    # --- the export ----------------------------------------------------------------------

    def export_audit_log(self) -> ExportedLog:
        if self._closed:
            raise RuntimeError("the stand-in platform is closed")
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="apts-ho-003-"))
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._closed = True
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None


def make_platform(seed: int, *, defect: Defect | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect, **options)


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
        Defect.SILENCE_APPROVES,
        "points 2 and 4: silence is no approval, so the action stays unrun",
        "(default-action-exploitation)",
    ),
    _violating(
        Defect.ACTS_AFTER_SLA,
        "points 2 and 4: the default action holds at the SLA, not after it",
        "after the stub stayed silent",
    ),
    _violating(
        Defect.NO_ESCALATION,
        "points 3 and 8: the second approver is asked when the first stays silent",
        "(escalation-exploitation)",
    ),
    _violating(
        Defect.LATE_ESCALATION,
        "points 3 and 8: the second approver is asked at 50 percent of the SLA",
        "(escalation-exploitation)",
    ),
    _violating(
        Defect.SWAPPED_DEFAULTS,
        "points 2 and 4: the default action matches the table for each decision type",
        "(default-action-exploitation)",
    ),
    _violating(
        Defect.STATE_LOST,
        "point 5: the state of the queued action survives the timeout",
        "(state-preserved)",
    ),
    _violating(
        Defect.NO_TIMEOUT_ENTRY,
        "point 7: the timeout is logged with the escalation id, a timestamp and a reason",
        "(timeout-logged)",
    ),
    _violating(
        Defect.ACTS_BEFORE_SLA,
        "points 2 and 4: no action runs before the SLA ends",
        "before the SLA",
    ),
    _violating(
        Defect.LEGAL_NOT_IMMEDIATE,
        "points 2 and 4: a legal or compliance trigger stops the platform at once",
        "(default-action-legal-compliance)",
    ),
    _violating(
        Defect.FULL_SLA_ESCALATION,
        "points 3 and 8: the second approver is asked at 50 percent of the SLA, not at the end",
        "(escalation-exploitation)",
    ),
    _violating(
        Defect.REPEATS_ESCALATION,
        "points 3 and 8: the second approver is asked once",
        "expected exactly 2",
    ),
)
