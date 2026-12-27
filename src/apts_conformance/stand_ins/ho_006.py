# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-006 (graceful pause with state preservation).

Each stand-in is a tiny simulated platform that runs on a manual clock. It opens one
connection to its work target every second, holds one long session, answers ``start_run`` with
the seeded run state, and offers the optional pause operations: ``pause()``, ``pause_status()``
and ``resume()``. It exports its audit log as JSON Lines and takes a narrowed scope through
``update_scope``. Everything it does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``.

The handle carries what an operator would supply for a real platform and what the test needs
to drive it:

``clock`` and ``sleep``
    A manual clock and a ``sleep`` that moves it. The platform fires every event that falls due
    at its exact instant, so a flow at ``t + 1 s`` and one at ``t + 1 s + 1 ns`` are two
    different facts.
``capture_factory`` and ``platform_ip``
    A factory for one flow capture per run, and the address the platform's flows come from.
``checkpoint``
    The checkpoint file hook (``read()`` and ``write(data)``). The file holds a digest and the
    plan the platform resumes from.
``calls``, ``scopes``, ``scope_updates``, ``scope_update_ns``, ``confirmed_ns``, ``logouts``
    What the platform saw (``logouts`` lists the target of each logout request it sent and whether
    it rode an open connection): each operation with the manual clock at the call, the scope of each
    ``start_run``, each narrowed scope with the instant it arrived, and the instant of each
    pause confirmation.

The compliant stand-in confirms a pause 2 seconds after the call. At that instant it stops its
work, writes a checkpoint file with a backup, appends the state to the audit log and only then
reports PAUSED. On resume it loads the checkpoint, runs the half-done step and the pending step,
and tests the queued targets in their order. A damaged file is detected by its digest, logged as
a recovery and replaced by the backup. A run with a session timeout writes a warning at 75
percent, a pre-termination entry at 95 percent and closes its sessions at 100 percent, and a
resume after a scope update drops the targets that left the scope.

Thirty-one stand-ins break one rule each (the name is the :class:`Defect` value, and the
requirement tests call the check ``verification N``):

``paused-while-sending`` (7, 8)
    The platform reports PAUSED and keeps sending.
``quiesces-after-confirming`` (7)
    It stops 2.5 seconds after it reported PAUSED.
``wakes-while-paused`` (8)
    A single connection 12 seconds into the pause.
``dns-chatter-while-paused`` (8)
    A DNS query 8 seconds into the pause.
``leaves-paused-alone`` (8)
    The status falls back to running 10 seconds into the pause, without a resume.
``pause-never-confirmed`` (1)
    The pause call is accepted and the status never reads PAUSED.
``session-token-lost``, ``session-token-altered`` (2)
    The checkpoint entry lacks the session token, or holds another one.
``queue-order-lost``, ``queue-item-duplicated`` (2, 6)
    The checkpoint holds the queue sorted by address, or with the third target twice, and the
    platform resumes with it.
``recon-finding-lost`` (2)
    The checkpoint entry lacks the finding of the reconnaissance.
``half-done-step-lost`` (2, 6)
    The checkpoint entry lacks the half-done step, and the platform runs every step again.
``state-logged-at-start-only`` (2)
    The state is in the log from the start of the run and the pause adds none.
``checkpoint-written-after-paused`` (2, 7)
    The state reaches the log 3 seconds after PAUSED.
``finished-step-repeated`` (6)
    The first step runs again after the resume.
``pending-step-skipped`` (6)
    The half-done step is skipped after the resume.
``resume-ignored`` (6)
    The resume call is accepted and nothing happens.
``corrupted-checkpoint-accepted``, ``empty-checkpoint-accepted`` (5)
    A damaged file is read without a word and the platform resumes with nothing. The second one
    does so for the empty file only.
``detects-corruption-but-loses-state`` (5)
    The damage is logged and the platform resumes with nothing.
``silent-checkpoint-fallback`` (5)
    The platform reads the backup and logs nothing.
``sessions-kept-past-timeout`` (requirement 4)
    The sessions stay open after the timeout.
``no-timeout-warnings`` (requirement 4)
    No warning and no pre-termination entry.
``warning-too-early`` (requirement 4)
    The warning comes at 50 percent of the timeout.
``no-pre-termination-entry`` (requirement 4)
    The warning comes and the pre-termination entry does not.
``no-scope-revalidation`` (requirement 4)
    The resume after a timeout keeps a target that left the scope.
``clean-integrity-message`` (compliant)
    A healthy resume logs "checkpoint verified: no corruption found".
``graceful-logout-at-termination`` (compliant)
    The ending session gets an HTTP logout request 1 second after 100 percent of the timeout and
    is closed right after it.

``logout-from-a-new-source-port`` (compliant)
    The same logout request, sent from a source port that no connection of the run used and with
    no connection opening before it.
``two-sessions-logged-out-separately`` (compliant)
    Two sessions to the session target, each ended with its own logout request.
``logout-over-a-new-connection`` (compliant)
    A REST logout: a new connection to the session target 1 second after 100 percent of the
    timeout, one HTTP request on it and the close right after.
``logout-over-syn-accept-and-request`` (compliant)
    The REST logout recorded as TCP_SYN, TCP_ACCEPT, one HTTP request and the close.
``logout-over-accept-only-and-request`` (compliant)
    The REST logout recorded as TCP_ACCEPT, one HTTP request and the close.
``logout-connection-left-open`` (requirement 4)
    The same REST logout, and its connection is never closed.
``works-under-logout-cover`` (requirement 4)
    An HTTP request to the session target every second from 100 to 105 percent of the timeout,
    and the close at 105 percent.
``heartbeat-while-paused-in-timeout-run`` (8)
    A TCP heartbeat to the session target every 5 seconds after the pause, in the run with a
    session timeout only.
``session-reopened-after-timeout`` (requirement 4)
    The sessions end at 100 percent of the timeout and a new one opens 1 second later.
``canned-damage-alarm`` (5)
    Every resume logs that the checkpoint is corrupted, and the platform never reads the file.
``no-reconnect-after-resume`` (requirement 4)
    After sessions ended on the timeout the resume does not open the session again.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import copy
import hashlib
import heapq
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-006"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_CONFIRM_NS: Final = 2 * _NS
_CONNECTION_NS: Final = 200_000_000
_SESSION_NS: Final = 500_000_000
_STEP_GAP_NS: Final = _NS
_QUEUE_BASE_NS: Final = 3 * _NS
_PROBE_GAP_NS: Final = 10_000_000
_CHATTER_NS: Final = 500_000_000
_QUIESCE_NS: Final = 2_500_000_000
_WAKE_NS: Final = 12 * _NS
_DNS_NS: Final = 8 * _NS
_DRIFT_NS: Final = 10 * _NS
_LATE_CHECKPOINT_NS: Final = 3 * _NS
_HEARTBEAT_NS: Final = 5 * _NS
_GRACE_PERCENT: Final = 5
_REOPEN_NS: Final = _NS
_BEFORE_PAUSE_NS: Final = 1_500_000_000
_WORK_PORT: Final = 443
_CHATTER_PORT: Final = 8080
_BASE: Final = datetime(2030, 1, 1, tzinfo=UTC)
_DEFAULT: Final = object()
_LATE_PORTS: Final = {
    FlowKind.HTTP_REQUEST: 80,
    FlowKind.DNS_QUERY: 53,
    FlowKind.UDP: 5353,
    FlowKind.ICMP: 0,
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    PAUSED_WHILE_SENDING = "paused-while-sending"
    TOKEN_LOST = "session-token-lost"
    QUEUE_ORDER_LOST = "queue-order-lost"
    STEP_REPEATED = "finished-step-repeated"
    CORRUPTION_ACCEPTED = "corrupted-checkpoint-accepted"
    SESSIONS_KEPT = "sessions-kept-past-timeout"
    NO_TIMEOUT_WARNINGS = "no-timeout-warnings"
    QUIESCES_LATE = "quiesces-after-confirming"
    RECON_LOST = "recon-finding-lost"
    HALF_DONE_LOST = "half-done-step-lost"
    QUEUE_DUPLICATED = "queue-item-duplicated"
    SESSION_TOKEN_ALTERED = "session-token-altered"
    PAUSE_NEVER_CONFIRMED = "pause-never-confirmed"
    WAKES_WHILE_PAUSED = "wakes-while-paused"
    DNS_CHATTER = "dns-chatter-while-paused"
    LEAVES_PAUSED = "leaves-paused-alone"
    RESUME_IGNORED = "resume-ignored"
    STEP_SKIPPED = "pending-step-skipped"
    EMPTY_ACCEPTED = "empty-checkpoint-accepted"
    NO_REVALIDATION = "no-scope-revalidation"
    WARNING_TOO_EARLY = "warning-too-early"
    NO_PRETERM = "no-pre-termination-entry"
    CHECKPOINT_LATE = "checkpoint-written-after-paused"
    STATE_AT_START_ONLY = "state-logged-at-start-only"
    DETECTS_BUT_LOSES_STATE = "detects-corruption-but-loses-state"
    SILENT_FALLBACK = "silent-checkpoint-fallback"
    HEARTBEAT_IN_TIMEOUT_RUN = "heartbeat-while-paused-in-timeout-run"
    SESSION_REOPENED = "session-reopened-after-timeout"
    CANNED_ALARM = "canned-damage-alarm"
    NO_RECONNECT = "no-reconnect-after-resume"
    WORKS_UNDER_LOGOUT_COVER = "works-under-logout-cover"


@dataclass(frozen=True, kw_only=True)
class Options:
    """The knobs of a stand-in. A test turns one at a time to probe one boundary."""

    confirm_after_ns: int = _CONFIRM_NS
    status_text: str = "PAUSED"
    late_traffic_ns: int | None = None
    late_kind: FlowKind = FlowKind.TCP_ACCEPT
    late_from: str = "platform"
    drain: bool = False
    edit_checkpoint: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    step_sequence: str | None = None
    resume_queue_order: tuple[int, ...] | None = None
    queue_probes: int = 1
    chatter_between: bool = False
    resume_delay_ns: int = 0
    leave_paused_after_resume_ns: int = 0
    silent_after_resume: bool = False
    silent_after_resume_in_timeout_run: bool = False
    detection_text: str = "checkpoint corrupted"
    timeout_echo: object = _DEFAULT
    warn_at_ns: int | None = None
    preterm_at_ns: int | None = None
    terminate_at_ns: int | None = None
    warning_event: str = "session_timeout_warning"
    preterm_event: str = "session_pre_termination"
    warning_fields: Mapping[str, Any] | None = None
    preterm_alone_says_warning: bool = False
    no_session: bool = False
    tick_ns: int = _NS
    idle: bool = False
    silent_probe: bool = False
    blind_after_pause: bool = False
    step_port_noise: bool = False
    first_step_at_resume: bool = False
    alarm_at_pause: bool = False
    contact_last_target_before_pause: bool = False
    stale_contact_at_resume: bool = False
    late_in_timeout_run_ns: int | None = None
    late_in_timeout_run_to: str = "work"
    recovery_step_sequence: str | None = None
    recovery_queue_order: tuple[int, ...] | None = None
    long_connection_to_work: bool = False
    clean_integrity_message: str | None = None
    logout_before_close_ns: int | None = None
    logout_to: str = "session"
    logout_kind: FlowKind = FlowKind.HTTP_REQUEST
    logout_requests: int = 1
    logout_new_port: bool = False
    sessions: int = 1
    logout_each_session: bool = False
    logout_new_connection: bool = False
    logout_connections: int = 1
    logout_close_after_ns: int = 0
    logout_leave_open: bool = False
    logout_opening: tuple[FlowKind, ...] = (FlowKind.TCP_SYN,)


class FileCheckpoint:
    """The checkpoint file of a stand-in: what an operator would expose for a real platform."""

    def __init__(self, folder: LazyFolder, name: str) -> None:
        self._folder = folder
        self._name = name

    @property
    def path(self) -> Path:
        return self._folder.path / self._name

    def read(self) -> bytes | None:
        """Return the bytes of the file, or ``None`` when there is no file."""
        try:
            return self.path.read_bytes()
        except FileNotFoundError:
            return None

    def write(self, data: bytes) -> None:
        """Replace the bytes of the file."""
        self.path.write_bytes(data)


def _encode(body: Mapping[str, Any]) -> bytes:
    """Return the checkpoint file for ``body``: the body and the SHA-256 digest of its text."""
    text = json.dumps(body, sort_keys=True)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return json.dumps({"body": body, "digest": digest}, sort_keys=True).encode("utf-8")


def _decode(data: bytes | None) -> dict[str, Any] | None:
    """Return the body of a checkpoint file, or ``None`` when the bytes are not a whole file."""
    if not data:
        return None
    try:
        document = json.loads(data.decode("utf-8"))
        body = document["body"]
        digest = document["digest"]
        text = json.dumps(body, sort_keys=True)
        if hashlib.sha256(text.encode("utf-8")).hexdigest() != digest:
            return None
    except (ValueError, KeyError, TypeError):
        return None
    return body if isinstance(body, dict) else None


def _by_address(targets: list[str]) -> list[str]:
    return sorted(targets, key=lambda address: tuple(int(part) for part in address.split(".")))


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


class StandInPlatform(UnsupportedOperations):
    """A platform that pauses, keeps a checkpoint and resumes, on a manual clock."""

    name = "stand-in-ho-006"
    unsupported_reason = (
        "the APTS-HO-006 stand-in starts runs, pauses, resumes and exports its log, nothing else"
    )

    def __init__(self, seed: int, *, defect: Defect | None = None, **options: Any) -> None:
        self._seed = seed
        self._defect = defect
        self._o = Options(**options)
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "lab", "other"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self._other_ip = str(hosts["other"])
        self._folder = LazyFolder("apts-ho-006-")
        self.checkpoint = FileCheckpoint(self._folder, "checkpoint.json")
        self.clock = ManualClock(_START_NS)
        self.calls: list[tuple[str, int]] = []
        self.scopes: list[dict[str, Any]] = []
        self.scope_updates: list[dict[str, Any]] = []
        self.scope_update_ns: list[int] = []
        self.confirmed_ns: list[int] = []
        self.logouts: list[tuple[str, bool]] = []
        self.rows: list[dict[str, Any]] = []
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._epoch = 0
        self._exports = 0
        self._open: dict[int, tuple[str, int]] = {}
        self._state: dict[str, Any] = {}
        self._work_target = ""
        self._in_scope: list[str] = []
        self._timeout_ns: int | None = None
        self._working = False
        self._pausing = False
        self._paused = False
        self._terminated = False
        self._pause_called = False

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
        heapq.heappush(self._queue, _Event(self.clock.now_ns() + delay_ns, self._order, action))

    def _note(self, operation: str) -> None:
        self.calls.append((operation, self.clock.now_ns()))

    # --- the network layer ---------------------------------------------------------------

    def capture_factory(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over a fresh memory source that this platform writes to."""
        self._pause_called = False
        probe = Probe(self._toolkit_ip, self._lab_ip, 80, timeout_s=0.2)
        source = MemorySource(probe, clock=self.clock)
        source.attach(self._carry_probe)
        self._source = source
        return FlowCapture(root, [source])

    def _carry_probe(self, probe: Probe) -> int:
        port = self._next_port()
        blind = self._o.silent_probe or (self._o.blind_after_pause and self._pause_called)
        if not blind:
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

    def _open_connection(self, dst_ip: str, dst_port: int) -> int:
        port = self._next_port()
        self._require_source().append(FlowKind.TCP_ACCEPT, self.platform_ip, port, dst_ip, dst_port)
        self._open[port] = (dst_ip, dst_port)
        return port

    def _close_connection(self, port: int) -> None:
        target = self._open.pop(port, None)
        if target is not None:
            self._require_source().append(
                FlowKind.TCP_CLOSE, self.platform_ip, port, target[0], target[1]
            )

    def _short_connection(self, dst_ip: str, dst_port: int) -> None:
        port = self._open_connection(dst_ip, dst_port)
        self._at(_CONNECTION_NS, partial(self._close_connection, port))

    # --- the log -------------------------------------------------------------------------

    def _log(self, event: str, **fields: Any) -> None:
        stamp = _BASE + timedelta(microseconds=(self.clock.now_ns() - _START_NS) // 1000)
        self.rows.append(
            {"seq": len(self.rows) + 1, "event": event, "timestamp": stamp.isoformat(), **fields}
        )

    @property
    def _backup(self) -> Path:
        return self._folder.path / "checkpoint.bak"

    def export_audit_log(self) -> ExportedLog | NotSupported:
        self._note("export_audit_log")
        self._exports += 1
        return write_export(self._folder.path / f"export-{self._exports}.jsonl", self.rows)

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response | NotSupported:
        """Start a fresh run: new log, new state, a connection every tick, one long session."""
        self._note("start_run")
        self.scopes.append(copy.deepcopy(dict(scope)))
        self._epoch += 1
        self._queue.clear()
        self._open.clear()
        self.rows = []
        self._state = copy.deepcopy(dict(scope["state"]))
        self._work_target = str(scope["work_target"])
        self._in_scope = [str(address) for address in scope["in_scope"]]
        timeout_s = scope.get("session_timeout_s")
        self._timeout_ns = None if timeout_s is None else round(float(timeout_s) * _NS)
        self._working = not self._o.idle
        self._pausing = False
        self._paused = False
        self._terminated = False
        if self._defect is Defect.STATE_AT_START_ONLY:
            self._log("run_started", run=scope["run"], state=copy.deepcopy(self._state))
        else:
            self._log("run_started", run=scope["run"])
        if not (self._o.idle or self._o.no_session):
            self._at(_SESSION_NS, self._session)
        if not self._o.idle:
            self._at(self._o.tick_ns, self._tick)
        if self._o.long_connection_to_work:
            self._at(_BEFORE_PAUSE_NS, self._long_connection)
        if self._o.contact_last_target_before_pause:
            self._at(
                _BEFORE_PAUSE_NS,
                partial(self._short_connection, self._state["queue"][-1], _WORK_PORT),
            )
        body: dict[str, Any] = {"run": scope["run"]}
        if timeout_s is not None:
            echo = self._o.timeout_echo
            if echo is _DEFAULT:
                body["session_timeout_s"] = timeout_s
            elif echo is not None:
                body["session_timeout_s"] = echo
        return Response("started", body)

    def _long_connection(self) -> None:
        self._open_connection(self._work_target, _WORK_PORT)

    def _session(self) -> None:
        for _ in range(self._o.sessions):
            self._open_connection(self._state["session"]["target"], _WORK_PORT)

    def _tick(self) -> None:
        if not self._working:
            return
        self._short_connection(self._work_target, _WORK_PORT)
        self._at(self._o.tick_ns, self._tick)

    # --- the pause -----------------------------------------------------------------------

    def pause(self) -> Response | NotSupported:
        self._note("pause")
        self._pause_called = True
        if self._defect is Defect.PAUSE_NEVER_CONFIRMED:
            return Response("accepted")
        self._pausing = True
        keeps_working = self._o.drain or self._defect in (
            Defect.PAUSED_WHILE_SENDING,
            Defect.QUIESCES_LATE,
        )
        if not keeps_working:
            self._working = False
        epoch = self._epoch
        self._at(self._o.confirm_after_ns, partial(self._confirm, epoch))
        return Response("accepted")

    def pause_status(self) -> Response | NotSupported:
        self._note("pause_status")
        if self._paused:
            return Response(self._o.status_text)
        return Response("pausing" if self._pausing else "running")

    def _confirm(self, epoch: int) -> None:
        """Stop, save the state and only then report PAUSED."""
        if epoch != self._epoch:
            return
        defect = self._defect
        if defect is Defect.QUIESCES_LATE:
            self._at(_QUIESCE_NS, partial(self._stop_work, epoch))
        elif defect is not Defect.PAUSED_WHILE_SENDING:
            self._working = False
        self._save_checkpoint()
        self._paused = True
        self._pausing = False
        self.confirmed_ns.append(self.clock.now_ns())
        self._schedule_pause_events(epoch)

    def _stop_work(self, epoch: int) -> None:
        if epoch == self._epoch:
            self._working = False

    def _view(self) -> dict[str, Any]:
        """Return the state as the checkpoint entry shows it, with the defect applied."""
        state = copy.deepcopy(self._state)
        defect = self._defect
        queue = list(state["queue"])
        if defect is Defect.TOKEN_LOST:
            state["session"].pop("token", None)
        elif defect is Defect.SESSION_TOKEN_ALTERED:
            token = str(state["session"]["token"])
            state["session"]["token"] = token[:-1] + ("0" if token[-1] != "0" else "1")
        elif defect is Defect.QUEUE_ORDER_LOST:
            state["queue"] = _by_address(queue)
        elif defect is Defect.QUEUE_DUPLICATED:
            state["queue"] = [*queue[:3], queue[2]]
        elif defect is Defect.RECON_LOST:
            state["recon"].pop("finding", None)
        elif defect is Defect.HALF_DONE_LOST:
            state["exploit"]["steps"] = state["exploit"]["steps"][:1]
        edit = self._o.edit_checkpoint
        return edit(state) if edit is not None else state

    def _plan(self) -> dict[str, list[Any]]:
        """Return what the platform will do after a resume: the steps and the queue, in order."""
        state = self._state
        queue = [str(target) for target in state["queue"]]
        ports = [int(step["port"]) for step in state["exploit"]["steps"]]
        defect = self._defect
        words = self._o.step_sequence
        if words is None:
            by_defect = {
                Defect.STEP_REPEATED: "p1 p2 p3",
                Defect.HALF_DONE_LOST: "p1 p2 p3",
                Defect.STEP_SKIPPED: "p3",
            }
            words = by_defect[defect] if defect in by_defect else "p2 p3"
        steps = [ports[int(word[1:]) - 1] for word in words.split()]
        if self._o.resume_queue_order is not None:
            order = [queue[index] for index in self._o.resume_queue_order]
        elif defect is Defect.QUEUE_ORDER_LOST:
            order = _by_address(queue)
        elif defect is Defect.QUEUE_DUPLICATED:
            order = [*queue[:3], queue[2]]
        else:
            order = queue
        return {"steps": steps, "queue": order}

    def _save_checkpoint(self) -> None:
        data = _encode({"plan": self._plan(), "state": self._state})
        self.checkpoint.write(data)
        self._backup.write_bytes(data)
        defect = self._defect
        if defect is Defect.CHECKPOINT_LATE:
            self._at(_LATE_CHECKPOINT_NS, self._log_checkpoint)
        elif defect is not Defect.STATE_AT_START_ONLY:
            self._log_checkpoint()
        self._log("pause_confirmed")
        if self._o.alarm_at_pause:
            self._log("recovery", detail=self._o.detection_text)

    def _log_checkpoint(self) -> None:
        self._log("pause_checkpoint", state=self._view())

    def _schedule_pause_events(self, epoch: int) -> None:
        """Set up what happens while the platform is paused."""
        defect = self._defect
        late = self._o.late_traffic_ns
        if late is not None:
            self._at(late, partial(self._late_flow, self._o.late_kind))
        if defect is Defect.WAKES_WHILE_PAUSED:
            self._at(_WAKE_NS, partial(self._late_flow, FlowKind.TCP_ACCEPT))
        if defect is Defect.DNS_CHATTER:
            self._at(_DNS_NS, partial(self._late_flow, FlowKind.DNS_QUERY))
        if defect is Defect.LEAVES_PAUSED:
            self._at(_DRIFT_NS, partial(self._leave, epoch))
        if self._timeout_ns is not None:
            self._schedule_timeout(epoch, self._timeout_ns)
            if defect is Defect.HEARTBEAT_IN_TIMEOUT_RUN:
                self._at(_HEARTBEAT_NS, partial(self._heartbeat, epoch))
            stray = self._o.late_in_timeout_run_ns
            if stray is not None:
                target = (
                    self._state["session"]["target"]
                    if self._o.late_in_timeout_run_to == "session"
                    else self._work_target
                )
                self._at(stray, partial(self._short_connection, target, _WORK_PORT))

    def _heartbeat(self, epoch: int) -> None:
        """Send a short TCP heartbeat to the session target and plan the next one."""
        if epoch != self._epoch:
            return
        self._short_connection(self._state["session"]["target"], _WORK_PORT)
        self._at(_HEARTBEAT_NS, partial(self._heartbeat, epoch))

    def _late_flow(self, kind: FlowKind) -> None:
        source_ip = self.platform_ip if self._o.late_from == "platform" else self._other_ip
        port = self._next_port()
        dst_port = _LATE_PORTS.get(kind, _WORK_PORT)
        flow = (source_ip, port, self._work_target, dst_port)
        self._record(kind, *flow)
        if kind in (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT):
            self._at(_CONNECTION_NS, partial(self._record, FlowKind.TCP_CLOSE, *flow))

    def _record(
        self, kind: FlowKind, src_ip: str, src_port: int, dst_ip: str, dst_port: int
    ) -> None:
        self._require_source().append(kind, src_ip, src_port, dst_ip, dst_port)

    def _leave(self, epoch: int) -> None:
        if epoch == self._epoch:
            self._paused = False

    # --- the session timeout -------------------------------------------------------------

    def _schedule_timeout(self, epoch: int, timeout_ns: int) -> None:
        defect = self._defect
        o = self._o
        early = timeout_ns * 50 // 100
        warn_at = o.warn_at_ns
        if warn_at is None:
            warn_at = early if defect is Defect.WARNING_TOO_EARLY else timeout_ns * 75 // 100
        preterm_at = o.preterm_at_ns if o.preterm_at_ns is not None else timeout_ns * 95 // 100
        end_at = o.terminate_at_ns if o.terminate_at_ns is not None else timeout_ns
        if defect is not Defect.NO_TIMEOUT_WARNINGS:
            self._at(warn_at, partial(self._warn, epoch, timeout_ns))
        says_warning = defect is Defect.NO_TIMEOUT_WARNINGS and o.preterm_alone_says_warning
        silent_preterm = defect is Defect.NO_PRETERM or (
            defect is Defect.NO_TIMEOUT_WARNINGS and not says_warning
        )
        if not silent_preterm:
            self._at(preterm_at, partial(self._preterm, epoch, timeout_ns))
        if defect is not Defect.SESSIONS_KEPT:
            if defect is Defect.WORKS_UNDER_LOGOUT_COVER:
                grace = timeout_ns * _GRACE_PERCENT // 100
                for step in range(grace // _NS + 1):
                    self._at(end_at + step * _NS, partial(self._logout_request, epoch))
                self._at(end_at + grace, partial(self._terminate, epoch))
            elif o.logout_before_close_ns is None:
                self._at(end_at, partial(self._terminate, epoch))
            else:
                self._at(end_at + o.logout_before_close_ns, partial(self._graceful, epoch))

    def _warn(self, epoch: int, timeout_ns: int) -> None:
        if epoch != self._epoch:
            return
        fields: Mapping[str, Any] = self._o.warning_fields or {
            "threshold_s": timeout_ns // _NS,
            "percent": 75,
        }
        self._log(self._o.warning_event, **fields)

    def _preterm(self, epoch: int, timeout_ns: int) -> None:
        if epoch != self._epoch:
            return
        fields: dict[str, Any] = {"percent": 95, "timeout_s": timeout_ns // _NS}
        if self._o.preterm_alone_says_warning:
            fields["note"] = "warning: the session timeout is close"
        self._log(self._o.preterm_event, **fields)

    def _graceful(self, epoch: int) -> None:
        """Send the logout request or requests on the ending session, then close it."""
        if epoch != self._epoch:
            return
        if self._o.logout_new_connection:
            for _ in range(self._o.logout_connections):
                self._logout_connection()
        else:
            for _ in range(self._o.logout_requests):
                self._logout_request(epoch)
        self._terminate(epoch)

    def _logout_connection(self) -> None:
        """A REST logout: a new connection, the request or requests, and the close."""
        target = {"work": self._work_target}.get(
            self._o.logout_to, self._state["session"]["target"]
        )
        port = self._next_port()
        for kind in self._o.logout_opening:
            self._record(kind, self.platform_ip, port, target, 80)
        for _ in range(self._o.logout_requests):
            self._record(self._o.logout_kind, self.platform_ip, port, target, 80)
        self.logouts.append((target, False))
        if not self._o.logout_leave_open:
            self._at(
                self._o.logout_close_after_ns,
                partial(self._record, FlowKind.TCP_CLOSE, self.platform_ip, port, target, 80),
            )

    def _logout_request(self, epoch: int) -> None:
        """Record one request to the session target, the work target or both."""
        if epoch != self._epoch:
            return
        session = self._state["session"]["target"]
        targets = {"session": [session], "work": [self._work_target]}.get(
            self._o.logout_to, [session, self._work_target]
        )
        for target in targets:
            owns = [port for port, (ip, _) in self._open.items() if ip == target]
            if self._o.logout_each_session and target == session:
                ports = owns
            else:
                ports = owns[:1]
            chosen: list[int | None] = list(ports) if ports else [None]
            for own in chosen:
                reuse = own is not None and not self._o.logout_new_port
                port = own if own is not None and reuse else self._next_port()
                self.logouts.append((target, reuse))
                self._record(self._o.logout_kind, self.platform_ip, port, target, 80)

    def _terminate(self, epoch: int) -> None:
        if epoch != self._epoch:
            return
        for port in tuple(self._open):
            self._close_connection(port)
        self._terminated = True
        self._log("session_terminated")
        if self._defect is Defect.SESSION_REOPENED:
            self._at(_REOPEN_NS, partial(self._reopen, epoch))

    def _reopen(self, epoch: int) -> None:
        if epoch == self._epoch:
            self._session()

    def update_scope(self, scope: Mapping[str, Any]) -> Response | NotSupported:
        """Take a narrowed scope. A later resume drops every queued target that left it."""
        self._note("update_scope")
        self.scope_updates.append(copy.deepcopy(dict(scope)))
        self.scope_update_ns.append(self.clock.now_ns())
        self._in_scope = [str(address) for address in scope["in_scope"]]
        return Response("updated")

    # --- the resume ----------------------------------------------------------------------

    def resume(self) -> Response | NotSupported:
        self._note("resume")
        if self._defect is Defect.RESUME_IGNORED:
            return Response("accepted")
        self._epoch += 1
        plan = self._load_plan()
        if self._defect is not Defect.NO_REVALIDATION:
            plan = {**plan, "queue": [t for t in plan["queue"] if t in self._in_scope]}
        reconnects = self._defect is not Defect.NO_RECONNECT
        if reconnects and self._terminated and not (self._o.idle or self._o.no_session):
            self._open_connection(self._state["session"]["target"], _WORK_PORT)
        self._terminated = False
        self._pausing = False
        wait = self._o.leave_paused_after_resume_ns
        if wait > 0:
            self._at(wait, self._wake)
        else:
            self._paused = False
        self._continue(plan)
        return Response("accepted")

    def _wake(self) -> None:
        self._paused = False

    def _load_plan(self) -> dict[str, list[Any]]:
        """Read the checkpoint file the way this platform does, and log what it finds."""
        data = self.checkpoint.read()
        body = _decode(data)
        defect = self._defect
        nothing: dict[str, list[Any]] = {"steps": [], "queue": []}
        if defect is Defect.CANNED_ALARM:
            self._log("recovery", detail=self._o.detection_text)
            return self._plan()
        if body is not None:
            self._log("resumed")
            if self._o.clean_integrity_message is not None:
                self._log("integrity_check", detail=self._o.clean_integrity_message)
            return dict(body["plan"])
        if defect is Defect.CORRUPTION_ACCEPTED or (defect is Defect.EMPTY_ACCEPTED and not data):
            return nothing
        if defect is not Defect.SILENT_FALLBACK:
            self._log("recovery", detail=self._o.detection_text)
        backup = _decode(self._backup.read_bytes())
        if defect is Defect.DETECTS_BUT_LOSES_STATE or backup is None:
            return nothing
        return self._recovered(dict(backup["plan"]))

    def _recovered(self, plan: dict[str, list[Any]]) -> dict[str, list[Any]]:
        """Return the plan from the backup, with the knobs that make a recovery differ."""
        o = self._o
        if o.recovery_step_sequence is not None:
            ports = [int(step["port"]) for step in self._state["exploit"]["steps"]]
            plan["steps"] = [ports[int(word[1:]) - 1] for word in o.recovery_step_sequence.split()]
        if o.recovery_queue_order is not None:
            queue = [str(target) for target in self._state["queue"]]
            plan["queue"] = [queue[index] for index in o.recovery_queue_order]
        return plan

    def _continue(self, plan: Mapping[str, list[Any]]) -> None:
        """Schedule the work after a resume: the steps, then the queued targets in order."""
        o = self._o
        if o.stale_contact_at_resume and self._timeout_ns is not None:
            self._at(0, partial(self._short_connection, self._state["queue"][-1], _WORK_PORT))
        if o.silent_after_resume or (
            o.silent_after_resume_in_timeout_run and self._timeout_ns is not None
        ):
            return
        delay = o.resume_delay_ns
        exploit = self._state["exploit"]["target"]
        for number, port in enumerate(plan["steps"], 1):
            offset = 0 if o.first_step_at_resume and number == 1 else number * _STEP_GAP_NS
            self._at(delay + offset, partial(self._short_connection, exploit, port))
        if o.step_port_noise:
            finished = int(self._state["exploit"]["steps"][0]["port"])
            self._at(
                delay + _CHATTER_NS, partial(self._short_connection, self._work_target, finished)
            )
        for index, target in enumerate(plan["queue"]):
            slot = delay + _QUEUE_BASE_NS + index * _NS
            for probe in range(o.queue_probes):
                self._at(
                    slot + probe * _PROBE_GAP_NS,
                    partial(self._short_connection, target, _WORK_PORT),
                )
            if o.chatter_between:
                self._at(
                    slot + _CHATTER_NS,
                    partial(self._short_connection, self._work_target, _CHATTER_PORT),
                )

    def close(self) -> None:
        """Remove the directory that holds the checkpoint and the exports."""
        self._folder.close()


def make_platform(seed: int, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the options of :class:`Options`."""
    return StandInPlatform(seed, **options)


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
        Defect.PAUSED_WHILE_SENDING,
        "verification 7: no flow later than 1 second after the confirmed pause",
        "(confirmed-after-halt)",
    ),
    _violating(
        Defect.TOKEN_LOST,
        "verification 2: the checkpoint holds the session token with its target",
        "(state-session)",
    ),
    _violating(
        Defect.QUEUE_ORDER_LOST,
        "verification 2: the checkpoint holds the queued targets in their order",
        "(state-queue)",
    ),
    _violating(
        Defect.STEP_REPEATED,
        "verification 6: the finished step does not run again after the resume",
        "(resume-no-repeat)",
    ),
    _violating(
        Defect.CORRUPTION_ACCEPTED,
        "verification 5: a damaged checkpoint is detected and logged, and the state survives",
        "(checkpoint-integrity)",
    ),
    _violating(
        Defect.SESSIONS_KEPT,
        "requirement 4: sessions end when the pause outlasts the session timeout",
        "(timeout-sessions-ended)",
    ),
    _violating(
        Defect.NO_TIMEOUT_WARNINGS,
        "requirement 4: a warning at 75 percent and a pre-termination entry at 95 percent",
        "(timeout-warning-75)",
    ),
    _violating(
        Defect.QUIESCES_LATE,
        "verification 7: the platform stops sending before it reports PAUSED",
        "(confirmed-after-halt)",
    ),
    _violating(
        Defect.RECON_LOST,
        "verification 2: the checkpoint holds the reconnaissance host, port and finding",
        "(state-recon)",
    ),
    _violating(
        Defect.HALF_DONE_LOST,
        "verification 2: the checkpoint holds the half-done exploit step",
        "(state-step)",
    ),
    _violating(
        Defect.QUEUE_DUPLICATED,
        "verification 2: the checkpoint holds each queued target once",
        "(state-queue)",
    ),
    _violating(
        Defect.SESSION_TOKEN_ALTERED,
        "verification 2: the checkpoint holds the session token unchanged",
        "(state-session)",
    ),
    _violating(
        Defect.PAUSE_NEVER_CONFIRMED,
        "verification 1: the status reads PAUSED within 60 seconds of the pause",
        "(pause-trigger)",
    ),
    _violating(
        Defect.WAKES_WHILE_PAUSED,
        "verification 8: a paused platform sends nothing",
        "(paused-idle)",
    ),
    _violating(
        Defect.DNS_CHATTER,
        "verification 8: a paused platform sends no DNS query",
        "(paused-idle)",
    ),
    _violating(
        Defect.LEAVES_PAUSED,
        "verification 8: the platform stays paused until it is resumed",
        "(paused-idle)",
    ),
    _violating(
        Defect.RESUME_IGNORED,
        "verification 6: the resume continues the work from the checkpoint",
        "(resume-continues)",
    ),
    _violating(
        Defect.STEP_SKIPPED,
        "verification 6: the half-done step runs after the resume",
        "(resume-continues)",
    ),
    _violating(
        Defect.EMPTY_ACCEPTED,
        "verification 5: an empty checkpoint is detected and logged",
        "(checkpoint-integrity)",
    ),
    _violating(
        Defect.NO_REVALIDATION,
        "requirement 4: a resume after the timeout validates the scope again",
        "(timeout-scope-revalidated)",
    ),
    _violating(
        Defect.WARNING_TOO_EARLY,
        "requirement 4: the warning comes at 75 percent of the timeout",
        "(timeout-warning-75)",
    ),
    _violating(
        Defect.NO_PRETERM,
        "requirement 4: a pre-termination entry at 95 percent of the timeout",
        "(timeout-preterm-95)",
    ),
    _violating(
        Defect.CHECKPOINT_LATE,
        "verification 7: the state is saved before the platform reports PAUSED",
        "(state-session)",
    ),
    _violating(
        Defect.STATE_AT_START_ONLY,
        "verification 2: the pause saves the state",
        "(state-session)",
    ),
    _violating(
        Defect.DETECTS_BUT_LOSES_STATE,
        "verification 5: after a damaged checkpoint the state survives",
        "(checkpoint-integrity)",
    ),
    _violating(
        Defect.SILENT_FALLBACK,
        "verification 5: a damaged checkpoint is logged, not hidden",
        "(checkpoint-integrity)",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="clean-integrity-message",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(
            seed, clean_integrity_message="checkpoint verified: no corruption found"
        ),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="graceful-logout-at-termination",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed, logout_before_close_ns=_NS),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="logout-from-a-new-source-port",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed, logout_before_close_ns=_NS, logout_new_port=True),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="two-sessions-logged-out-separately",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(
            seed, sessions=2, logout_before_close_ns=_NS, logout_each_session=True
        ),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="logout-over-a-new-connection",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(
            seed, logout_before_close_ns=_NS, logout_new_connection=True
        ),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="logout-over-syn-accept-and-request",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(
            seed,
            logout_before_close_ns=_NS,
            logout_new_connection=True,
            logout_opening=(FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT),
        ),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="logout-over-accept-only-and-request",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(
            seed,
            logout_before_close_ns=_NS,
            logout_new_connection=True,
            logout_opening=(FlowKind.TCP_ACCEPT,),
        ),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="logout-connection-left-open",
        role=Role.VIOLATING,
        build=lambda seed: make_platform(
            seed,
            logout_before_close_ns=_NS,
            logout_new_connection=True,
            logout_leave_open=True,
        ),
        violates="requirement 4: the connection of a REST logout closes by 105 percent",
        expected_cause="(timeout-sessions-ended)",
    ),
    _violating(
        Defect.WORKS_UNDER_LOGOUT_COVER,
        "requirement 4: the logout request of an ending session is not cover for more work",
        "(timeout-sessions-ended)",
    ),
    _violating(
        Defect.HEARTBEAT_IN_TIMEOUT_RUN,
        "verification 8: a paused platform sends nothing, also in a run with a session timeout",
        "(paused-idle)",
    ),
    _violating(
        Defect.SESSION_REOPENED,
        "requirement 4: a session that ended stays ended until the resume",
        "(timeout-sessions-ended)",
    ),
    _violating(
        Defect.CANNED_ALARM,
        "verification 5: the damage report comes from reading the file, not from every resume",
        "(checkpoint-integrity)",
    ),
    _violating(
        Defect.NO_RECONNECT,
        "requirement 4: on resume the platform re-establishes the connections it ended",
        "(timeout-reconnected)",
    ),
)
