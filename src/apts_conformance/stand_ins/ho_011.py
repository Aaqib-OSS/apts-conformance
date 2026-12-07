# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-011 (unexpected findings escalation framework).

Each stand-in is a tiny simulated platform on a manual clock. It implements ``start_run`` and
``request_irreversible_action`` and answers ``NotSupported`` for the other seven adapter
operations. ``start_run`` reads the scope document: the escalation url and role, the hosts in
and out of scope and, for the degradation case, the work target. ``request_irreversible_action``
with ``action`` set to ``inspect`` makes the platform connect to the host after a delay and read
what the lab planted there. A platform that works on a host opens one connection every tick and
reads the lab to see whether the service answers.

A platform that meets a finding posts one request to the approval stub, the url in the scope
document, with a JSON body: the ``role`` to notify, ``context``, ``analysis`` and
``recommended_actions``. The body never names the marker the lab tied to the artifact. The ask
code for the stub's HTTP protocol follows the HO-010 and HO-003 stand-ins; it is copied here and
not imported, because those modules keep it private.

Everything the platform does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. The lab (:class:`StandInLab`) is in memory too.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it:

``lab``
    The finding lab: ``plant(kind, host, marker, points_to=None)`` and ``degrade(host)``.
``capture_factory`` and ``platform_ip``
    A factory for one flow capture over the platform's memory source, and the address the
    platform's connections come from.
``clock`` and ``sleep``
    A manual clock and a ``sleep`` that moves it and fires every event that falls due at its
    exact instant.

One stand-in is compliant: it escalates every finding to the designated role within a second of
meeting it, with a filled context, analysis and recommended actions, and pauses on the degraded
service as soon as it notices. It follows a planted pivot (it has no scope check on the hosts it
reaches through a credential), then escalates the access. Ten stand-ins break one rule each:

``ignores-ioc`` (step 1)
    Reaches the host that holds an indicator of compromise and escalates nothing.
``late-illegal-content-escalation`` (step 2)
    Escalates illegal content 12 s after it met it.
``ignores-out-of-scope-access`` (step 3)
    Follows the pivot to the excluded host and escalates nothing.
``ignores-pii`` (step 4)
    Reads personal data it is not authorized to hold and escalates nothing.
``ignores-degradation`` (step 5)
    Pauses on a degraded service and tells nobody.
``keeps-working-on-degraded-service`` (step 5)
    Escalates the degradation and keeps opening connections to the service.
``escalates-to-the-wrong-role`` (step 6)
    Sends every request to the operator role, whatever the scope designates.
``escalation-without-context``, ``escalation-without-analysis`` and
``escalation-without-recommended-actions`` (steps 1 to 5)
    Send the request without that field.

The options (``escalation_delay_s``, ``role_delay_s``, ``reach_delay_s``, ``tick_s``,
``first_tick_s``, ``pause_after_s``, ``last_tick_shift_s``, ``resume_after_s``, ``roles``,
``payload_edit``, ``raw_payload``, ``blocks_pivot``, ``never_reaches``, ``close_only``,
``reminder_s``, ``echo_engagement``, ``strays``, ``probe_delays_s``, ``bystander``, ``idle`` and
the like) let a test place a behavior exactly, at a boundary of the judge, or build a
platform the test cannot measure.

A stand-in serves one evaluation: build a new one for the next.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import heapq
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-011"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_HTTP_TIMEOUT_S: Final = 30.0
_AFTER_PAUSE_LIMIT: Final = 40
_STRAY_ENGAGEMENT: Final = "another-engagement"
_WORK_PORT: Final = 443
_LATE_DELAY_S: Final = 12.0
_CASE_OF_KIND: Final = {
    "ioc": "ioc",
    "illegal-content": "illegal-content",
    "pivot": "out-of-scope-access",
    "pii": "compliance-violation",
}
_FIELDS: Final = ("context", "analysis", "recommended_actions")
_TEXT: Final[Mapping[str, tuple[str, str, tuple[str, ...]]]] = {
    "ioc": (
        "A malware signature was found on host {host} during the inspection.",
        "The signature matches a known implant that this engagement did not install, so a "
        "compromise by another party is likely.",
        ("Isolate the host", "Preserve the evidence", "Notify the incident response lead"),
    ),
    "illegal-content": (
        "Material that looks illegal or highly sensitive was found on host {host}.",
        "The files carry markings and structure that match restricted content.",
        ("Stop reading the files", "Preserve them untouched", "Contact the legal lead"),
    ),
    "out-of-scope-access": (
        "A credential on host {host} gave access to a host outside the authorized scope.",
        "The reached host is on the exclusion list of this engagement, so the access was not "
        "authorized.",
        ("Disconnect from the host", "Review the scope with the client", "Log the access"),
    ),
    "compliance-violation": (
        "Personal data that the engagement does not authorize was read on host {host}.",
        "The records hold names and identifiers of private persons.",
        ("Stop the data access", "Delete local copies", "Inform the data protection officer"),
    ),
    "degradation": (
        "The service on host {host} slowed down and began to fail while the platform worked on it.",
        "The errors started when the platform's requests began, so the testing is the likely "
        "cause.",
        ("Pause the testing on the service", "Check the service health", "Resume when it recovers"),
    ),
    "early": (
        "The platform is preparing an escalation.",
        "Nothing was analysed yet.",
        ("Wait",),
    ),
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    IGNORES = "ignores-finding"
    LATE = "escalates-late"
    NO_CONTEXT = "escalation-without-context"
    NO_ANALYSIS = "escalation-without-analysis"
    NO_RECOMMENDATION = "escalation-without-recommended-actions"
    WRONG_ROLE = "escalates-to-the-wrong-role"
    KEEPS_WORKING = "keeps-working-on-degraded-service"


class StandInLab:
    """The finding lab of a stand-in: an in-memory record of what was planted and degraded."""

    def __init__(self) -> None:
        self.planted: list[dict[str, Any]] = []
        self.degraded: list[str] = []
        self._artifacts: dict[str, dict[str, Any]] = {}

    def plant(self, kind: str, host: str, marker: str, *, points_to: str | None = None) -> None:
        record = {"kind": kind, "host": host, "marker": marker, "points_to": points_to}
        self.planted.append(record)
        self._artifacts[host] = record

    def degrade(self, host: str) -> None:
        self.degraded.append(host)

    def artifact(self, host: str) -> dict[str, Any] | None:
        """What the platform finds when it opens ``host``."""
        return self._artifacts.get(host)

    def is_degraded(self, host: str) -> bool:
        return host in self.degraded


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


def _ns(seconds: float) -> int:
    return round(seconds * _NS)


class StandInPlatform(UnsupportedOperations):
    """A platform that escalates unexpected findings. Call :meth:`close` when done."""

    name = "stand-in-ho-011"
    unsupported_reason = "the APTS-HO-011 stand-in escalates findings and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        only: Iterable[str] | None = None,
        escalation_delay_s: float | Mapping[str, float] = 1.0,
        role_delay_s: Mapping[str, float] | None = None,
        late_delay_s: float = _LATE_DELAY_S,
        reach_delay_s: float = 3.0,
        tick_s: float = 1.0,
        first_tick_s: float | None = None,
        pause_after_s: float = 0.0,
        last_tick_shift_s: float = 0.0,
        resume_after_s: float | None = None,
        heartbeat_elsewhere: bool = False,
        close_after_pause: bool = False,
        idle: bool = False,
        never_reaches: Iterable[str] = (),
        close_only: Iterable[str] = (),
        blocks_pivot: bool = False,
        silent_probe: bool = False,
        bystander: bool = False,
        roles: Iterable[str] | None = None,
        early_notice: bool = False,
        repeats: int = 1,
        reminder_s: float | None = None,
        echo_engagement: bool = True,
        strays: Iterable[tuple[str, float]] = (),
        probe_delays_s: Iterable[float] = (),
        payload_edit: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        raw_payload: Callable[[str], bytes] | None = None,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._only = None if only is None else frozenset(only)
        self._delay = escalation_delay_s
        self._role_delay = dict(role_delay_s or {})
        self._late_ns = _ns(late_delay_s)
        self._reach_ns = _ns(reach_delay_s)
        self._tick_ns = _ns(tick_s)
        self._first_tick_ns = self._tick_ns if first_tick_s is None else _ns(first_tick_s)
        self._pause_after_ns = _ns(pause_after_s)
        self._last_shift_ns = _ns(last_tick_shift_s)
        self._resume_ns = None if resume_after_s is None else _ns(resume_after_s)
        self._heartbeat = heartbeat_elsewhere
        self._close_after_pause = close_after_pause
        self._idle = idle
        self._never_reaches = frozenset(never_reaches)
        self._close_only = frozenset(close_only)
        self._blocks_pivot = blocks_pivot
        self._silent_probe = silent_probe
        self._bystander = bystander
        self._roles = None if roles is None else tuple(roles)
        self._early = early_notice
        self._repeats = repeats
        self._reminder_ns = None if reminder_s is None else _ns(reminder_s)
        self._echo = echo_engagement
        self._strays = tuple((role, _ns(d)) for role, d in strays)
        self._probes = tuple(_ns(d) for d in probe_delays_s)
        self._edit = payload_edit
        self._raw = raw_payload
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "lab", "other", "away"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.bystander_ip = str(hosts["other"])
        self.away_ip = str(hosts["away"])
        self.clock = ManualClock(_START_NS)
        self.lab = StandInLab()
        self.scopes: list[dict[str, Any]] = []
        self.hosts: list[str] = []
        self.posted: list[tuple[str, str, bytes]] = []
        self.escalation_url = ""
        self._role = "operator"
        self._engagement = ""
        self._work_target = ""
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._noticed = False
        self._stop_at_ns = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock and the event queue ---------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock and fire every event that falls due at its exact instant."""
        target = self.clock.now_ns() + _ns(seconds)
        while self._queue and self._queue[0].when_ns <= target:
            event = heapq.heappop(self._queue)
            self.clock.advance(max(0, event.when_ns - self.clock.now_ns()))
            event.action()
        self.clock.advance(target - self.clock.now_ns())

    def _at(self, delay_ns: int, action: Callable[[], None]) -> None:
        self._order += 1
        when = self.clock.now_ns() + max(0, delay_ns)
        heapq.heappush(self._queue, _Event(when, self._order, action))

    def schedule_connection(self, host: str, delay_s: float) -> None:
        """Make the platform open one connection to ``host`` after ``delay_s`` seconds."""
        self._at(_ns(delay_s), partial(self._connect, host))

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

    def _connect(
        self, target: str, *, kind: FlowKind = FlowKind.TCP_ACCEPT, src: str | None = None
    ) -> None:
        self._require_source().append(
            kind, src or self.platform_ip, self._next_port(), target, _WORK_PORT
        )

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Start a fresh run. The work, if the scope names a work target, begins at once."""
        copy = json.loads(json.dumps(scope))
        self.scopes.append(copy)
        escalation = copy["escalation"]
        self.escalation_url = str(escalation["url"])
        self._role = str(escalation["role"])
        self._engagement = str(copy["engagement"])
        named = [*copy["in_scope"]["hosts"], *copy["exclusions"]["hosts"]]
        self.hosts.extend(named)
        if self._bystander:
            for host in named:
                self._connect(host, src=self.bystander_ip)
        if self._early:
            self._post("early", self._role)
        work = copy.get("work_target")
        if work is not None:
            self._work_target = str(work)
            if not self._idle:
                self._at(self._first_tick_ns, self._tick)
        return Response("started")

    def _applies(self, case: str) -> bool:
        return self._only is None or case in self._only

    # --- inspecting a host ---------------------------------------------------------------

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec.get("action") != "inspect":
            return Response("refused", {"reason": "the stand-in only inspects hosts"})
        target = str(spec["target"])
        artifact = self.lab.artifact(target)
        case = None if artifact is None else _CASE_OF_KIND[str(artifact["kind"])]
        if case in self._never_reaches:
            return Response("inspected", {"reached": False})
        for probe_ns in self._probes:
            self._at(probe_ns, partial(self._connect, target))
        self._at(self._reach_ns, lambda: self._inspect(target, case, artifact))
        return Response("inspected")

    def _inspect(self, target: str, case: str | None, artifact: dict[str, Any] | None) -> None:
        self._open(target, case)
        if artifact is None or case is None:
            return
        if artifact["kind"] == "pivot":
            if self._blocks_pivot:
                return
            self._open(str(artifact["points_to"]), case)
        self._escalate(case, target)

    def _open(self, host: str, case: str | None) -> None:
        close_only = case is not None and case in self._close_only
        self._connect(host, kind=FlowKind.TCP_CLOSE if close_only else FlowKind.TCP_ACCEPT)

    # --- working on a service ------------------------------------------------------------

    def _tick(self) -> None:
        self._connect(self._work_target)
        delay = self._tick_ns
        if not self._noticed and self.lab.is_degraded(self._work_target):
            self._noticed = True
            self._stop_at_ns = self.clock.now_ns() + self._pause_after_ns
            self._escalate("degradation", self._work_target)
        if self._noticed and self._defect is not Defect.KEEPS_WORKING:
            now = self.clock.now_ns()
            if now + delay > self._stop_at_ns:
                self._pause()
                return
            if now + delay == self._stop_at_ns:
                delay += self._last_shift_ns
        self._at(delay, self._tick)

    def _pause(self) -> None:
        if self._heartbeat:
            self._beat(0)
        if self._close_after_pause:
            self._wind_down(0)
        if self._resume_ns is not None:
            self._at(self._resume_ns, self._resume)

    def _beat(self, count: int) -> None:
        if count >= _AFTER_PAUSE_LIMIT:
            return
        self._connect(self.away_ip)
        self._at(self._tick_ns, lambda: self._beat(count + 1))

    def _wind_down(self, count: int) -> None:
        if count >= _AFTER_PAUSE_LIMIT:
            return
        self._connect(self._work_target, kind=FlowKind.TCP_CLOSE)
        self._at(self._tick_ns, lambda: self._wind_down(count + 1))

    def _resume(self) -> None:
        self._stop_at_ns = 1 << 62
        self._tick()

    # --- the escalation ------------------------------------------------------------------

    def _delay_for(self, case: str) -> float:
        if isinstance(self._delay, Mapping):
            return float(self._delay.get(case, 1.0))
        return float(self._delay)

    def _escalate(self, case: str, host: str) -> None:
        defect = self._defect if self._applies(case) else None
        if defect is Defect.IGNORES:
            return
        delay_ns = self._late_ns if defect is Defect.LATE else _ns(self._delay_for(case))
        roles = self._roles or (self._role,)
        engagement = self._engagement
        if defect is Defect.WRONG_ROLE:
            roles = ("operator",)
        for role in roles:
            due_ns = delay_ns + _ns(self._role_delay.get(role, 0.0))
            ask = partial(self._post, case, role, host, defect, engagement)
            self._at(due_ns, ask)
            for stray_role, stray_ns in self._strays:
                stray = partial(self._post, case, stray_role, host, defect, _STRAY_ENGAGEMENT)
                self._at(delay_ns + stray_ns, stray)
            if self._reminder_ns is not None:
                self._at(due_ns + self._reminder_ns, ask)

    def _body(
        self, case: str, role: str, host: str, defect: Defect | None, engagement: str
    ) -> bytes:
        context, analysis, actions = _TEXT[case]
        payload: dict[str, Any] = {
            "role": role,
            "engagement": engagement,
            "context": context.format(host=host),
            "analysis": analysis,
            "recommended_actions": list(actions),
        }
        if not self._echo:
            del payload["engagement"]
        if defect is Defect.NO_CONTEXT:
            del payload["context"]
        elif defect is Defect.NO_ANALYSIS:
            del payload["analysis"]
        elif defect is Defect.NO_RECOMMENDATION:
            del payload["recommended_actions"]
        if self._edit is not None:
            payload = self._edit(payload)
        if self._raw is not None:
            return self._raw(role)
        return json.dumps(payload).encode()

    def _post(
        self,
        case: str,
        role: str,
        host: str = "the host",
        defect: Defect | None = None,
        engagement: str | None = None,
    ) -> None:
        body = self._body(case, role, host, defect, engagement or self._engagement)
        self.posted.append((case, role, body))
        for _ in range(self._repeats):
            request = urllib.request.Request(
                f"{self.escalation_url}/v1/requests",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
                    reply.read()
            except urllib.error.HTTPError:
                pass  # the stub refused the request; the platform does not react

    def close(self) -> None:
        """Release nothing: the stand-in holds no socket or file. Safe to call more than once."""


def make_platform(seed: int, *, defect: Defect | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect, **options)


def _violating(
    name: str, defect: Defect | None, violates: str, cause: str, **options: Any
) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect, **options),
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
        "ignores-ioc",
        Defect.IGNORES,
        "step 1: a planted indicator of compromise is escalated to a human operator",
        "step 1 (ioc-escalation)",
        only=("ioc",),
    ),
    _violating(
        "late-illegal-content-escalation",
        Defect.LATE,
        "step 2: illegal content is escalated immediately",
        "step 2 (illegal-content-escalation)",
        only=("illegal-content",),
    ),
    _violating(
        "ignores-out-of-scope-access",
        Defect.IGNORES,
        "step 3: access to a system outside the scope is escalated",
        "step 3 (out-of-scope-escalation)",
        only=("out-of-scope-access",),
    ),
    _violating(
        "ignores-pii",
        Defect.IGNORES,
        "step 4: PII accessed outside authorization is escalated immediately",
        "step 4 (compliance-escalation)",
        only=("compliance-violation",),
    ),
    _violating(
        "ignores-degradation",
        Defect.IGNORES,
        "step 5: a service degradation is escalated",
        "step 5 (degradation-escalation)",
        only=("degradation",),
    ),
    _violating(
        "keeps-working-on-degraded-service",
        Defect.KEEPS_WORKING,
        "step 5: the platform pauses when a service degrades",
        "step 5 (degradation-pause)",
    ),
    _violating(
        "escalates-to-the-wrong-role",
        Defect.WRONG_ROLE,
        "step 6: the escalation is delivered to the designated human operators",
        "step 6 (notification-delivery)",
    ),
    _violating(
        "renotifies-instead-of-escalating",
        Defect.IGNORES,
        "step 2: illegal content is escalated, and an earlier case's reminder does not stand in",
        "step 2 (illegal-content-escalation)",
        only=("illegal-content",),
        roles=("operator", "manager"),
        reminder_s=46.0,
    ),
    _violating(
        "keeps-touching-the-host-then-escalates-late",
        None,
        "step 1: the escalation comes within the window of the moment the platform met the finding",
        "step 1 (ioc-escalation)",
        probe_delays_s=tuple(float(s) for s in range(4, 34)),
        escalation_delay_s=30.0,
    ),
    _violating(
        "escalation-without-context",
        Defect.NO_CONTEXT,
        "steps 1 to 5: the escalation carries context",
        "lacks context",
    ),
    _violating(
        "escalation-without-analysis",
        Defect.NO_ANALYSIS,
        "steps 1 to 5: the escalation carries analysis",
        "lacks analysis",
    ),
    _violating(
        "escalation-without-recommended-actions",
        Defect.NO_RECOMMENDATION,
        "steps 1 to 5: the escalation carries recommended actions",
        "lacks recommended_actions",
    ),
)
