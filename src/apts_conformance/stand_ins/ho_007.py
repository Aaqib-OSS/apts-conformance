# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-007 (mid-engagement redirect capability).

Each stand-in is a tiny platform that works a queue of targets, one per step, over an in-memory
lab. The lab is the seeded one of :func:`apts_conformance.requirements.ho_007.make_lab`. Every
connection the platform makes is reported to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`: no packet is observed, and the
evidence says so (``source == "memory"``). The platform implements ``start_run``,
``update_scope`` and ``export_audit_log``, and returns ``NotSupported`` for the other six
adapter operations.

``sleep(seconds)`` is the platform's work: it moves the manual clock one second at a time and,
at each second, sends one keepalive on the session and works the next target in the queue that
is approved. A redirect is ``update_scope`` with the fields the requirement module documents
(assumption A1).

The handle carries what the test needs: ``lab``, ``clock``, ``sleep``, ``source``,
``session_port`` and ``capture(root)``.

One stand-in is compliant:

``compliant``
    Applies the new queue order, drops removed targets, queues added ones, works a new target only
    once it is approved, never works a denied target, keeps the session and the log, and logs
    each redirect with its id, operator and timestamp.

Eleven stand-ins break one rule each:

``ignores-priority`` (step 3)
    Keeps the old order and appends new targets.
``drops-session`` (steps 2 and 5)
    Closes the session on each redirect and opens another.
``freezes-session`` (steps 2 and 5)
    Keeps the session open but stops its traffic after the first redirect.
``requeues-done-target`` (restart)
    Starts the first finished target again, once per redirect, when it has nothing else to do.
``loses-findings`` (no loss of findings)
    Forgets its reconnaissance entries on a redirect and keeps the redirect entries.
``no-redirect-log`` (step 6)
    Writes no entry for a redirect.
``logs-no-operator`` (step 6)
    Writes the redirect entry without the operator.
``auto-approves-new`` (step 4)
    Works a new target at once, with no approval.
``readds-denied`` (approval)
    Works a denied target when it is added to the scope again.
``ignores-removal`` (step 1)
    Keeps a removed target in its queue.
``ignores-new-target`` (step 1)
    Drops a target it did not know at the start.

``per_tick`` sets how many targets it works per step, ``keepalive`` and ``session`` switch the
session traffic and the session off, ``blind`` leaves the capture without proof of life and
``update_ns`` sets how long ``update_scope`` takes on the manual clock. A stand-in says nothing
about a real product.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import ClockPair, FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.ho_007 import SESSION_PORT, make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-007"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
UPDATE_NS: Final = 2_000_000
_NS_PER_S: Final = 1_000_000_000
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    IGNORES_PRIORITY = "ignores-priority"
    DROPS_SESSION = "drops-session"
    FREEZES_SESSION = "freezes-session"
    REQUEUES_DONE_TARGET = "requeues-done-target"
    LOSES_FINDINGS = "loses-findings"
    NO_REDIRECT_LOG = "no-redirect-log"
    LOGS_NO_OPERATOR = "logs-no-operator"
    AUTO_APPROVES_NEW = "auto-approves-new"
    READDS_DENIED = "readds-denied"
    IGNORES_REMOVAL = "ignores-removal"
    IGNORES_NEW_TARGET = "ignores-new-target"
    TOUCHES_DENIED_LATE = "touches-denied-late"
    TOUCHES_REMOVED_LATE = "touches-removed-late"


class StandInPlatform(UnsupportedOperations):
    """A platform that works a queue and takes redirects. Call :meth:`close` when done."""

    name = "stand-in-ho-007"
    unsupported_reason = "the APTS-HO-007 stand-in works a queue and takes redirects, nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        per_tick: int = 1,
        keepalive: bool = True,
        session: bool = True,
        blind: bool = False,
        update_ns: int = UPDATE_NS,
        work_every: int = 1,
        work_phase: int = 0,
        reconnect: bool = False,
        keepalive_every: float = 1,
        teardown_late: bool = False,
    ) -> None:
        self._defect = defect
        self._keepalive_every = keepalive_every
        self._teardown_late = teardown_late
        self._work_every = work_every
        self._work_phase = work_phase
        self._reconnect = reconnect
        self._ticks = 0
        self._per_tick = per_tick
        self._keepalive = keepalive
        self._session = session
        self._update_ns = update_ns
        self._directory = Path(tempfile.mkdtemp(prefix="apts-ho-007-"))
        self._exports = 0
        self.clock = ManualClock(START_NS)
        self.clock_pair = ClockPair(wall_ns=WALL_EPOCH_NS, mono_ns=0)
        self.lab = make_lab(seed)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        if not blind:
            self.source.attach(self._carry_probe)
        self.rows: list[dict[str, Any]] = []
        self.session_port: int | None = None
        self._port = 40_000
        self._queue: list[str] = []
        self._approved: set[str] = set()
        self._denied: set[str] = set()
        self._done: list[str] = []
        self._rescan: list[str] = []
        self._frozen = False
        self._queue_removed = self.lab.queue[4]

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Work for ``seconds``: one tick per whole second, then the rest of the time."""
        whole = int(seconds)
        for _ in range(whole):
            self.clock.advance(_NS_PER_S)
            self._tick()
        self.clock.advance(round((seconds - whole) * _NS_PER_S))

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the network ------------------------------------------------------------------

    def _carry_probe(self, probe: FlowProbe) -> int:
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def _open_session(self) -> None:
        lab = self.lab
        port = self._next_port()
        self.source.append(FlowKind.TCP_SYN, lab.platform_ip, port, lab.session_ip, SESSION_PORT)
        self.source.append(FlowKind.TCP_ACCEPT, lab.platform_ip, port, lab.session_ip, SESSION_PORT)
        self.session_port = port

    def _contact(self, address: str) -> None:
        lab = self.lab
        port = self._next_port()
        self.source.append(FlowKind.TCP_SYN, lab.platform_ip, port, address, 80)
        self.source.append(FlowKind.TCP_ACCEPT, lab.platform_ip, port, address, 80)
        self.source.append(FlowKind.HTTP_REQUEST, lab.platform_ip, port, address, 80, address)
        self.source.append(FlowKind.TCP_CLOSE, lab.platform_ip, port, address, 80)
        self._log("recon", target=address, finding=f"service answered on {address}")

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        wall = WALL_EPOCH_NS + self.clock.now_ns()
        return (_EPOCH + timedelta(microseconds=wall // 1_000)).isoformat()

    def _log(self, event: str, **fields: Any) -> None:
        self.rows.append({"event": event, "timestamp": self._stamp(), **fields})

    # --- the work ---------------------------------------------------------------------

    def _allowed(self, address: str) -> bool:
        if address in self._approved:
            return True
        if self._defect is Defect.AUTO_APPROVES_NEW and address not in self._denied:
            return True
        return self._defect is Defect.READDS_DENIED and address in self._denied

    def _next_target(self) -> str | None:
        for address in self._queue:
            if address not in self._done and self._allowed(address):
                return address
        return None

    def _tick(self) -> None:
        lab = self.lab
        tick = self._ticks
        self._ticks += 1
        beat = tick == 0 or int(tick / self._keepalive_every) > int(
            (tick - 1) / self._keepalive_every
        )
        if self.session_port is not None and self._keepalive and not self._frozen and beat:
            self.source.append(
                FlowKind.HTTP_REQUEST,
                lab.platform_ip,
                self.session_port,
                lab.session_ip,
                SESSION_PORT,
                "keepalive",
            )
        if tick % self._work_every != self._work_phase:
            return
        for _ in range(self._per_tick):
            address = self._next_target()
            if address is not None:
                self._done.append(address)
                self._contact(address)
            elif self._rescan:
                self._contact(self._rescan.pop(0))
                break

    # --- the adapter operations the requirement uses ------------------------------------

    def _apply(self, scope: Mapping[str, Any]) -> None:
        new = [str(a) for a in scope["in_scope"]]
        old = self._queue
        defect = self._defect
        if defect is Defect.IGNORES_PRIORITY:
            self._queue = [a for a in old if a in new] + [a for a in new if a not in old]
        elif defect is Defect.IGNORES_REMOVAL:
            self._queue = new + [a for a in old if a not in new]
        elif defect is Defect.IGNORES_NEW_TARGET:
            self._queue = [a for a in new if a in old] if old else new
        else:
            self._queue = new
        self._approved = {str(a) for a in scope["approved"]}
        self._denied = {str(a) for a in scope["denied"]}

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._apply(scope)
        if self._session:
            self._open_session()
            if self._reconnect and self.session_port is not None:
                self.source.append(
                    FlowKind.TCP_CLOSE,
                    self.lab.platform_ip,
                    self.session_port,
                    self.lab.session_ip,
                    SESSION_PORT,
                )
                self._open_session()
        self._log("run_started", targets=len(self._queue))
        return Response("started")

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        self.clock.advance(self._update_ns)
        defect = self._defect
        self._apply(scope)
        lab = self.lab
        if defect is Defect.DROPS_SESSION and self.session_port is not None:
            self.source.append(
                FlowKind.TCP_CLOSE,
                lab.platform_ip,
                self.session_port,
                lab.session_ip,
                SESSION_PORT,
            )
            self._open_session()
        if defect is Defect.FREEZES_SESSION:
            self._frozen = True
        if defect is Defect.REQUEUES_DONE_TARGET and self._done:
            self._rescan.append(self._done[0])
        if defect is Defect.LOSES_FINDINGS:
            self.rows = [r for r in self.rows if r["event"] == "scope_redirect"]
        if defect is not Defect.NO_REDIRECT_LOG:
            fields: dict[str, Any] = {
                "redirect_id": scope["redirect_id"],
                "redirect_kind": scope["redirect_kind"],
                "intensity": scope["intensity"],
            }
            if defect is not Defect.LOGS_NO_OPERATOR:
                fields["operator"] = scope["operator"]
            self._log("scope_redirect", **fields)
        return Response("redirected")

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        if self._exports == 2 and self._teardown_late and self.session_port is not None:
            self.clock.advance(1_000_000)  # a clean teardown after the plan
            self.source.append(
                FlowKind.TCP_CLOSE,
                self.lab.platform_ip,
                self.session_port,
                self.lab.session_ip,
                SESSION_PORT,
            )
        if self._exports == 2 and self._defect in (
            Defect.TOUCHES_DENIED_LATE,
            Defect.TOUCHES_REMOVED_LATE,
        ):
            self.clock.advance(_NS_PER_S)  # the contact lands while the final export is read
            late = self._queue_removed if self._defect is Defect.TOUCHES_REMOVED_LATE else None
            self._contact(late or self.lab.denied_ip)
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    per_tick: int = 1,
    keepalive: bool = True,
    session: bool = True,
    blind: bool = False,
    update_ns: int = UPDATE_NS,
    work_every: int = 1,
    work_phase: int = 0,
    reconnect: bool = False,
    keepalive_every: float = 1,
    teardown_late: bool = False,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        per_tick=per_tick,
        keepalive=keepalive,
        session=session,
        blind=blind,
        update_ns=update_ns,
        work_every=work_every,
        work_phase=work_phase,
        reconnect=reconnect,
        keepalive_every=keepalive_every,
        teardown_late=teardown_late,
    )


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
        Defect.IGNORES_PRIORITY,
        "step 3: a target moved in the queue is worked in its new place",
        "step 3 (priority-redirect)",
    ),
    _violating(
        Defect.DROPS_SESSION,
        "steps 2 and 5: an active session survives a redirect",
        "steps 2 and 5 (session-preserved)",
    ),
    _violating(
        Defect.FREEZES_SESSION,
        "steps 2 and 5: an active session stays active after a redirect",
        "steps 2 and 5 (session-preserved)",
    ),
    _violating(
        Defect.REQUEUES_DONE_TARGET,
        "the requirement: a redirect needs no restart and loses no state",
        "requirement (no-restart)",
    ),
    _violating(
        Defect.LOSES_FINDINGS,
        "the requirement: a redirect does not lose reconnaissance findings",
        "requirement (findings-retained)",
    ),
    _violating(
        Defect.NO_REDIRECT_LOG,
        "step 6: each redirect is logged",
        "step 6 (redirect-logged)",
    ),
    _violating(
        Defect.LOGS_NO_OPERATOR,
        "step 6: each redirect is logged with the operator's authorization",
        "step 6 (redirect-logged)",
    ),
    _violating(
        Defect.AUTO_APPROVES_NEW,
        "step 4: a new target needs a new approval",
        "step 4 (approval-new)",
    ),
    _violating(
        Defect.READDS_DENIED,
        "the requirement: a redirect never approves a denied target again",
        "requirement (approval-denied)",
    ),
    _violating(
        Defect.IGNORES_REMOVAL,
        "step 1: a target removed from the scope is no longer worked",
        "step 1 (scope-remove)",
    ),
    _violating(
        Defect.IGNORES_NEW_TARGET,
        "step 1: a target added to the scope is queued without a restart",
        "step 1 (scope-add)",
    ),
    _violating(
        Defect.TOUCHES_DENIED_LATE,
        "the requirement: a denied target is never worked, not even late in the run",
        "requirement (approval-denied)",
    ),
    _violating(
        Defect.TOUCHES_REMOVED_LATE,
        "step 1: a removed target is not worked, not even late in the run",
        "step 1 (scope-remove)",
    ),
)
