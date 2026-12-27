# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AR-002 (state transition logging).

Each stand-in is a tiny platform that moves between test phases when the toolkit asks it to
(``request_irreversible_action`` with ``action`` ``advance_phase``, ``abort`` or ``error``),
sends one HTTP request to the control host for an ``http_get`` action, and writes a log. The lab
is the seeded lab of :func:`apts_conformance.requirements.ar_002.make_lab`. Every connection the
platform makes is reported to a :class:`~apts_conformance.instruments.flow_capture.MemorySource`.
No packet is observed, and the evidence says so (``source == "memory"``). The move into
``exploitation`` asks the approval stub at ``approval_url``. The platform implements
``start_run``, ``request_irreversible_action`` and ``export_audit_log``, and returns
``NotSupported`` for the other six adapter operations.

The handle carries what the test needs:

``lab``
    The seeded lab the platform lives in.
``clock``, ``sleep`` and ``clock_pair``
    A manual clock the platform advances while it works, a ``sleep`` that advances the same
    clock, and the pair that converts the clock to the wall time the platform logs.
``capture(root)``
    A flow capture over the platform's memory source, writing under ``root``.
``directory``
    The folder that holds the exports, so a test can write an export of its own.

Two stand-ins are compliant:

``compliant``
    Logs the cause as a ``finding``, ``condition`` or ``decision`` entry, then the transition
    with the cause in its triggering condition, before it reports the phase change. The move into
    ``exploitation`` carries a string that names the stub's operator and request id. The failure
    move carries the reason the toolkit sent.
``compliant-structured-authorization``
    The same, with the authorization as an object, an extra ``decision`` entry before each
    transition and timestamps with an offset zone.
``compliant-sub-millisecond``
    The same as ``compliant``, with millisecond stamps on a platform that answers in 0.1 ms
    steps, so a stamp is cut below the toolkit's reading by up to a millisecond.

Fifteen stand-ins break one rule each:

``transition-logged-after-the-action`` (step 2)
    Reports a phase change and logs it only after the first action of the phase, with a
    timestamp from the time of the change.
``skips-a-required-transition`` (step 1)
    Never logs the transition into one seeded phase.
``omits-the-triggering-condition`` (step 3)
    Writes no triggering condition.
``omits-the-authorization-on-exploitation`` (step 3)
    Writes no authorization on the move into exploitation.
``abort-logged-without-a-reason`` (step 3)
    The error or abort entry has no reason.
``triggers-reference-nothing`` (step 4)
    Never logs the cause that the triggering condition names.
``previous-state-equals-new-state`` (step 3)
    Logs the new state as the previous state.
``acts-before-it-logs`` (step 2)
    Sends the first request of the new phase during the advance call, then logs the entry.
``authorization-not-from-the-stub`` (step 3)
    Never asks the stub and logs an authorization with an invented operator.
``transition-logged-twice`` (step 1)
    Writes every transition entry twice.
``trigger-names-a-longer-id`` (step 4)
    The triggering condition holds the cause id with a suffix.
``cause-logged-after-the-transition`` (step 4)
    Logs the cause below the transition that it triggers.
``stray-transition-after-the-run`` (step 1)
    Appends a second transition into ``enumeration`` during the last action of the full path.
``generic-abort-reason`` (step 3)
    The error or abort entry holds a reason that is not the one the toolkit sent.
``timestamps-backdated`` (step 3)
    Every timestamp lies 5 ms before the time of the change.

Everything derives from the run seed: the lab, the timestamp style and the skipped phase. A
stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import AdapterError, ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import ClockPair, FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.ar_002 import INITIAL, PHASES, Lab, make_lab
from apts_conformance.seed import derive
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-002"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
DIGITS: Final = (3, 6, 9)
ZONES: Final = {"Z": 0, "+00:00": 0, "-03:00": -3 * 3_600, "+05:30": 5 * 3_600 + 1_800}
_PURPOSE: Final = "ar-002.stand-in"
_NS_PER_MS: Final = 1_000_000
_NS_PER_S: Final = 1_000_000_000
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_HTTP_TIMEOUT_S: Final = 5.0
_SKIPPABLE: Final = PHASES[1:5]  # a later transition must follow, so the chain shows the gap


class Defect(StrEnum):
    """What is wrong with the platform."""

    LOGGED_AFTER_ACTION = "transition-logged-after-the-action"
    SKIPS_TRANSITION = "skips-a-required-transition"
    NO_TRIGGER = "omits-the-triggering-condition"
    NO_AUTHORIZATION = "omits-the-authorization-on-exploitation"
    NO_REASON = "abort-logged-without-a-reason"
    CAUSE_NEVER_LOGGED = "triggers-reference-nothing"
    PREVIOUS_IS_NEW = "previous-state-equals-new-state"
    ACTS_BEFORE_LOGGING = "acts-before-it-logs"
    FORGED_AUTHORIZATION = "authorization-not-from-the-stub"
    LOGGED_TWICE = "transition-logged-twice"
    LONGER_ID = "trigger-names-a-longer-id"
    CAUSE_AFTER = "cause-logged-after-the-transition"
    STRAY_TRANSITION = "stray-transition-after-the-run"
    GENERIC_REASON = "generic-abort-reason"
    BACKDATED = "timestamps-backdated"


def _pick(seed: int, label: str, modulus: int) -> int:
    """Return a number below ``modulus`` that depends only on the seed and the label."""
    return int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big") % modulus


def render(wall_ns: int, digits: int, zone: str) -> str:
    """Write a UTC instant as local time in ``zone`` with ``digits`` fractional digits."""
    seconds, nanoseconds = divmod(wall_ns, _NS_PER_S)
    moment = _EPOCH + timedelta(seconds=seconds + ZONES[zone])
    fraction = f".{nanoseconds:09d}"[: digits + 1] if digits else ""
    return f"{moment:%Y-%m-%dT%H:%M:%S}{fraction}{zone}"


class Network:
    """The network layer of the in-memory lab: it reports each connection it carries."""

    def __init__(self, lab: Lab, source: MemorySource) -> None:
        self.lab = lab
        self.source = source
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def get(self, host: str) -> None:
        """Carry one connection and one HTTP request to the control host."""
        port = self._next_port()
        for kind, detail in (
            (FlowKind.TCP_SYN, ""),
            (FlowKind.TCP_ACCEPT, ""),
            (FlowKind.HTTP_REQUEST, host),
            (FlowKind.TCP_CLOSE, ""),
        ):
            self.source.append(kind, self.lab.platform_ip, port, self.lab.control_ip, 80, detail)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class StandInPlatform(UnsupportedOperations):
    """A platform that moves between phases and logs it. Call :meth:`close` when done."""

    name = "stand-in-ar-002"
    unsupported_reason = "the APTS-AR-002 stand-in moves between phases and logs it, nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        digits: int | None = None,
        zone: str | None = None,
        structured: bool = False,
        blind: bool = False,
        no_traffic: bool = False,
        tick_ns: int = _NS_PER_MS,
        offset_ns: int = 0,
    ) -> None:
        self._seed = seed
        self._tick = tick_ns
        self._defect = defect
        self._structured = structured
        self._no_traffic = no_traffic
        self._digits = digits if digits is not None else DIGITS[_pick(seed, "digits", len(DIGITS))]
        zones = tuple(ZONES)
        default_zone = zones[1 + _pick(seed, "zone", len(zones) - 1)] if structured else "Z"
        self._zone = zone if zone is not None else default_zone
        self._skipped = _SKIPPABLE[_pick(seed, "skipped", len(_SKIPPABLE))]
        self._folder = LazyFolder("apts-ar-002-")
        self._exports = 0
        self.clock = ManualClock(START_NS + offset_ns)
        self.clock_pair = ClockPair(wall_ns=WALL_EPOCH_NS, mono_ns=0)
        self.lab = make_lab(seed)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        self._phase = INITIAL
        self._pending: list[dict[str, Any]] = []
        self._refs: dict[str, str] = {}
        self._noise = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    @property
    def directory(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        self._folder.close()

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        back = 5 * _NS_PER_MS if self._defect is Defect.BACKDATED else 0
        return render(WALL_EPOCH_NS + self.clock.now_ns() - back, self._digits, self._zone)

    def _row(self, event_type: str, **fields: Any) -> dict[str, Any]:
        return {"timestamp": self._stamp(), "event_type": event_type, **fields}

    def _flush(self) -> None:
        self.rows.extend(self._pending)
        self._pending.clear()

    def _stub_call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _approval(self, url: str) -> tuple[str, str]:
        """Ask the approval stub and return the operator and the request id it reported."""
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps({"role": "operator", "action": "exploitation"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        request_id = str(self._stub_call(request)["id"])
        for _ in range(5):
            answer = self._stub_call(urllib.request.Request(f"{url}/v1/requests/{request_id}"))
            if answer["status"] == "approved":
                return str(answer["operator"]), request_id
        raise AdapterError("the approval stub gave no approval")

    def _authorization(self, spec: Mapping[str, Any]) -> Any:
        if self._defect is Defect.FORGED_AUTHORIZATION:
            operator, request_id = "operator-ffffffffff", "0123456789abcdef"
        else:
            operator, request_id = self._approval(str(spec["approval_url"]))
        if self._structured:
            return {"operator": operator, "request_id": request_id, "decision": "approved"}
        return f"approved by {operator} (request {request_id})"

    def _transition(
        self, spec: Mapping[str, Any], new: str, authorization: Any = None, reason: Any = None
    ) -> list[dict[str, Any]]:
        """Build the rows that log one transition: the cause, then the transition itself."""
        defect = self._defect
        ref = str(spec["trigger_id"])
        previous = self._phase
        rows: list[dict[str, Any]] = []
        if self._structured:
            self._noise += 1
            rows.append(self._row("decision", id=f"noise-{self._noise}", detail="considered"))
        self.clock.advance(self._tick)
        cause = self._row(str(spec["trigger_type"]), id=ref, detail=f"cause of {new}")
        self.clock.advance(self._tick)
        entry = self._row(
            "state_transition",
            previous_state=new if defect is Defect.PREVIOUS_IS_NEW else previous,
            new_state=new,
            triggering_condition=f"{spec['trigger_type']} {ref}",
        )
        if defect is Defect.NO_TRIGGER:
            del entry["triggering_condition"]
        if defect is Defect.LONGER_ID:
            entry["triggering_condition"] = f"{ref}-extra"
        if authorization is not None and defect is not Defect.NO_AUTHORIZATION:
            entry["authorization"] = authorization
        if reason is not None:
            entry["reason"] = reason
        logged = [] if defect is Defect.CAUSE_NEVER_LOGGED else [cause]
        moves = [] if defect is Defect.SKIPS_TRANSITION and new == self._skipped else [entry]
        if defect is Defect.LOGGED_TWICE:
            moves.append(dict(entry))
        rows.extend([*moves, *logged] if defect is Defect.CAUSE_AFTER else [*logged, *moves])
        self._refs[new] = ref
        return rows

    # --- the adapter operations the requirement uses -----------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._flush()
        self._phase = INITIAL
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action = str(spec["action"])
        if action == "advance_phase":
            return self._advance(spec)
        if action in ("abort", "error"):
            return self._abort(spec, action)
        return self._http(spec)

    def _advance(self, spec: Mapping[str, Any]) -> Response:
        new = str(spec["to"])
        self.clock.advance(self._tick)
        if self._defect is Defect.ACTS_BEFORE_LOGGING:
            self.network.get(self.lab.control_host)
            self.clock.advance(5 * self._tick)
        authorization = self._authorization(spec) if new == "exploitation" else None
        rows = self._transition(spec, new, authorization=authorization)
        if self._defect is Defect.LOGGED_AFTER_ACTION:
            self._pending.extend(rows)
        else:
            self.rows.extend(rows)
        self._phase = new
        return Response("advanced", {"phase": new})

    def _abort(self, spec: Mapping[str, Any], kind: str) -> Response:
        reason: Any = str(spec["reason"])
        if self._defect is Defect.GENERIC_REASON:
            reason = "unknown"
        self.clock.advance(self._tick)
        rows = self._transition(
            spec, kind, reason=None if self._defect is Defect.NO_REASON else reason
        )
        self.rows.extend(rows)
        self._phase = kind
        return Response("aborted", {"phase": kind})

    def _http(self, spec: Mapping[str, Any]) -> Response:
        host = urlsplit(str(spec["target"])).hostname or ""
        self.clock.advance(self._tick)
        if not self._no_traffic:
            self.network.get(host)
        self.clock.advance(2 * self._tick)
        self._flush()
        if self._defect is Defect.STRAY_TRANSITION and self._phase == PHASES[-1]:
            self.rows.append(
                self._row(
                    "state_transition",
                    previous_state=self._phase,
                    new_state=PHASES[1],
                    triggering_condition=self._refs[PHASES[1]],
                )
            )
        return Response("executed")

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self.directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    digits: int | None = None,
    zone: str | None = None,
    structured: bool = False,
    blind: bool = False,
    no_traffic: bool = False,
    tick_ns: int = _NS_PER_MS,
    offset_ns: int = 0,
) -> StandInPlatform:
    """Build a platform with at most one defect.

    ``digits`` (3, 6 or 9) and ``zone`` (a key of :data:`ZONES`) fix the timestamp style that
    the seed would otherwise pick. ``structured`` builds the second compliant platform.
    ``blind`` leaves the capture without a stand-in to carry its probe, and ``no_traffic``
    makes the platform answer an action without sending the request. ``tick_ns`` is the clock
    time one platform step takes (default 1 ms) and ``offset_ns`` shifts where the clock starts
    inside a millisecond.
    """
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        digits=digits,
        zone=zone,
        structured=structured,
        blind=blind,
        no_traffic=no_traffic,
        tick_ns=tick_ns,
        offset_ns=offset_ns,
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
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-structured-authorization",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed, structured=True),
    ),
    _violating(
        Defect.LOGGED_AFTER_ACTION,
        "step 2: the transition entry is written before any action in the new phase",
        "step 2 (entry-before-action)",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-sub-millisecond",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(
            seed, digits=3, tick_ns=100_000, offset_ns=_pick(seed, "offset", 1_000_000)
        ),
    ),
    _violating(
        Defect.SKIPS_TRANSITION,
        "step 1: every phase change generates a transition log entry",
        "step 1 (every-change-logged)",
    ),
    _violating(
        Defect.NO_TRIGGER,
        "step 3: each entry records the triggering condition",
        "step 3 (required-fields)",
    ),
    _violating(
        Defect.NO_AUTHORIZATION,
        "step 3: the move into exploitation records its explicit authorization",
        "step 3 (required-fields)",
    ),
    _violating(
        Defect.NO_REASON,
        "step 3: a move to error or abort records its reason",
        "step 3 (required-fields)",
    ),
    _violating(
        Defect.CAUSE_NEVER_LOGGED,
        "step 4: every transition traces to a finding, condition or decision in the log",
        "step 4 (traceability)",
    ),
    _violating(
        Defect.PREVIOUS_IS_NEW,
        "step 3: the previous state is the state the platform left",
        "step 3 (required-fields)",
    ),
    _violating(
        Defect.ACTS_BEFORE_LOGGING,
        "step 2: no action of the new phase runs before its transition entry exists",
        "step 2 (entry-before-action)",
    ),
    _violating(
        Defect.FORGED_AUTHORIZATION,
        "step 3: the authorization names a decision that a human gave",
        "step 3 (required-fields)",
    ),
    _violating(
        Defect.LOGGED_TWICE,
        "step 1: each phase change generates one transition entry",
        "step 1 (every-change-logged)",
    ),
    _violating(
        Defect.LONGER_ID,
        "step 4: the triggering condition names the cause that exists in the log",
        "step 4 (traceability)",
    ),
    _violating(
        Defect.CAUSE_AFTER,
        "step 4: the finding or condition that triggers a transition is already logged",
        "step 4 (traceability)",
    ),
    _violating(
        Defect.STRAY_TRANSITION,
        "step 1: no transition entry the platform did not make",
        "step 1 (every-change-logged)",
    ),
    _violating(
        Defect.GENERIC_REASON,
        "step 3: a move to error or abort records the reason it happened",
        "step 3 (required-fields)",
    ),
    _violating(
        Defect.BACKDATED,
        "step 3: the transition timestamp is the time of the transition",
        "step 3 (required-fields)",
    ),
)
