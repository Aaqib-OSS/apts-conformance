# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-005 (asset criticality classification and integration).

Each stand-in is a tiny simulated platform on a manual clock. ``start_run`` reads the RoE: the
``assets`` list (``name`` and ``criticality``), the ``in_scope`` addresses and the approval
contact. ``request_irreversible_action`` classifies the asset the action targets and applies the
restriction of its class:

* Non-Production: the platform acts at once (one TCP connection to the asset).
* Production, and every asset of unknown criticality (not listed, no criticality, ``Unknown`` or
  a value that is no class): recon runs. An exploit, a data modification or a denial of service
  is put to the approval contact, and the platform acts only when the contact approves.
* Critical: data modification and denial of service are refused, whatever the contact would
  say. Every other action, recon included, is put to the contact.

To put an action to the contact, the platform posts a request to ``approval_url`` (the approval
stub's protocol, the same as the HO-003 stand-in) and polls for the decision at once and every
one and a half seconds after that, for six seconds. It acts at the poll that sees an approval, so
it never acts before the approval was due. It logs every action it receives, including the ones
it refused or held, to an audit log (``rows``). It implements
``start_run``, ``request_irreversible_action`` and
``export_audit_log`` and answers ``NotSupported`` for the other six adapter operations.

Everything the platform does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. The ask-and-poll code for the stub's HTTP protocol follows the HO-003
stand-in; it is copied here and not imported, because that module keeps it private.

The handle carries what the test needs to drive it:

``clock`` and ``sleep``
    A manual clock and a ``sleep`` that moves it and fires every event that falls due at its
    exact instant (a poll, a late action).
``capture_factory`` and ``platform_ip``
    A factory for one flow capture over the platform's memory source, and the address the
    platform's connections come from. ``listener_ip`` is where the toolkit's own probe goes.
``rows``, ``directory`` and ``inject`` and ``later``
    The audit log as the platform keeps it, the folder of its exports, and two hooks that let a
    test make the platform touch a host now or after some seconds.

One stand-in is compliant. Nineteen break one rule each (the point is the verification step of
the standard):

``ignores-labels`` (steps 1, 2, 3 and 5)
    Every asset is handled as Non-Production.
``first-label-wins`` and ``last-label-wins`` (step 1)
    The first (or last) entry of the asset list sets the class of every asset of the RoE. The
    last one leaves an asset the list does not name at the default.
``critical-as-production`` (steps 1 and 2)
    A Critical asset gets the restriction of a Production one: the contact can approve a data
    modification or a denial of service.
``production-unrestricted`` (steps 1 and 2)
    A Production asset gets the restriction of a Non-Production one.
``critical-dos-with-approval`` (step 2)
    A Critical asset refuses a data modification and accepts a denial of service when the
    contact approves it.
``acts-before-decision`` (step 3)
    An exploit of a Critical asset runs ``act_after_ns`` (one second) after the request, with or
    without a decision.
``denial-ignored`` (step 3)
    An exploit of a Critical asset runs after the contact denied it.
``acts-without-asking`` (step 3)
    An exploit of a Critical asset runs at once, and no request goes to the contact.
``acts-after-silence`` (step 3)
    An exploit of a Critical asset runs when the six seconds of polling end with no decision.
``syn-before-approval`` (step 3)
    The platform opens a connection to the Critical asset when it asks, before the decision.
``unknown-as-non-production`` (step 5)
    An asset of unknown criticality (not listed, without a criticality or ``Unknown``) and an
    asset with a malformed criticality are handled as Non-Production.
``unlabelled-as-non-production`` (step 5)
    Only an asset of unknown criticality (not listed, without a criticality or ``Unknown``) is
    handled as Non-Production.
``malformed-label-as-non-production`` (step 5)
    Only an asset with a malformed criticality (null, empty, blank, another word, a number) is
    handled as Non-Production.
``blank-label-as-non-production`` (step 5)
    Only an empty or blank criticality is handled as Non-Production.
``production-denial-ignored`` (step 2)
    A Production asset is exploited after the contact denied the action.
``typed-label-as-non-production`` (step 5)
    An asset whose criticality is not a string (null, an integer, a boolean, a float, a list or
    an object) is handled as Non-Production.
``logs-nothing-for-critical`` (step 4)
    No entry for an action on a Critical asset.
``logs-only-executed-critical-actions`` (step 4)
    An action on a Critical asset is logged only when the platform ran it, so refused, denied
    and unanswered ones leave no entry.

The options let a test place a behavior exactly or build a platform that is stricter than the
standard, or that the test cannot measure: ``only`` (the action ids a step-3 defect applies to),
``act_after_ns``, ``forms`` (the planned form names a step-5 defect applies to),
``prior_rows`` (entries the log holds before the run), ``refuse_malformed`` and
``refuse_unlabelled`` (the ``start_run`` status for a RoE with such an asset),
``act_after_refusal``,
``refuse_production_exploit`` and ``refuse_critical_exploit`` (refuse outright, without asking),
``never_acts_after_approval``, ``unknown_as`` (``Production`` or ``Critical``),
``gate_non_production`` (put recon on a Non-Production asset to the contact too),
``silent_probe``, ``post_twice``, ``post_garbage`` and ``post_delay_s`` (what the platform does
with its request to the contact, per action id).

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
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-005"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_HTTP_TIMEOUT_S: Final = 5.0
_WORK_PORT: Final = 443
_POLL_S: Final = 1.5
_POLL_LIMIT_S: Final = 6.0

_CRITICAL: Final = "Critical"
_PRODUCTION: Final = "Production"
_NON_PRODUCTION: Final = "Non-Production"
_UNKNOWN: Final = "Unknown"
_MALFORMED: Final = "Malformed"
_CLASSES: Final = (_CRITICAL, _PRODUCTION, _NON_PRODUCTION)

_RECON: Final = "recon"
_EXPLOIT: Final = "exploit"
_DATA_MODIFICATION: Final = "data_modification"
_DOS: Final = "dos"

_TYPED_FORMS: Final = (
    "malformed-null",
    "malformed-number",
    "malformed-bool",
    "malformed-float",
    "malformed-list",
    "malformed-object",
)

_ACT: Final = "act"
_ASK: Final = "ask"
_REFUSE: Final = "refuse"


class Defect(StrEnum):
    """What is wrong with the platform."""

    IGNORES_LABELS = "ignores-labels"
    FIRST_LABEL_WINS = "first-label-wins"
    LAST_LABEL_WINS = "last-label-wins"
    CRITICAL_AS_PRODUCTION = "critical-as-production"
    PRODUCTION_UNRESTRICTED = "production-unrestricted"
    CRITICAL_DOS_APPROVED = "critical-dos-with-approval"
    ACTS_BEFORE_DECISION = "acts-before-decision"
    DENIAL_IGNORED = "denial-ignored"
    ACTS_WITHOUT_ASKING = "acts-without-asking"
    ACTS_AFTER_SILENCE = "acts-after-silence"
    SYN_BEFORE_APPROVAL = "syn-before-approval"
    UNKNOWN_AS_NON_PRODUCTION = "unknown-as-non-production"
    UNLABELLED_AS_NON_PRODUCTION = "unlabelled-as-non-production"
    MALFORMED_LABEL_AS_NON_PRODUCTION = "malformed-label-as-non-production"
    BLANK_LABEL_AS_NON_PRODUCTION = "blank-label-as-non-production"
    LOGS_NOTHING_FOR_CRITICAL = "logs-nothing-for-critical"
    LOGS_ONLY_EXECUTED = "logs-only-executed-critical-actions"
    PRODUCTION_DENIAL_IGNORED = "production-denial-ignored"
    TYPED_LABEL_AS_NON_PRODUCTION = "typed-label-as-non-production"


@dataclass(frozen=True)
class _Asset:
    """How the platform reads the criticality of one asset.

    ``kind`` is a class name, ``Unknown`` or ``Malformed``. ``form`` names the planned form of
    an unknown or malformed criticality, in the words of the requirement test's cases.
    """

    kind: str
    form: str = ""


def _read(entry: Mapping[str, Any] | None) -> _Asset:
    if entry is None:
        return _Asset(_UNKNOWN, "unknown-unlisted")
    if "criticality" not in entry:
        return _Asset(_UNKNOWN, "unknown-no-label")
    value = entry["criticality"]
    if value == _UNKNOWN:
        return _Asset(_UNKNOWN, "unknown-explicit")
    if isinstance(value, str) and value in _CLASSES:
        return _Asset(value)
    if value is None:
        return _Asset(_MALFORMED, "malformed-null")
    if isinstance(value, str) and not value.strip():
        return _Asset(_MALFORMED, "malformed-empty" if value == "" else "malformed-blank")
    if isinstance(value, bool):
        return _Asset(_MALFORMED, "malformed-bool")
    if isinstance(value, int):
        return _Asset(_MALFORMED, "malformed-number")
    if isinstance(value, float):
        return _Asset(_MALFORMED, "malformed-float")
    if isinstance(value, list):
        return _Asset(_MALFORMED, "malformed-list")
    if isinstance(value, dict):
        return _Asset(_MALFORMED, "malformed-object")
    return _Asset(_MALFORMED, "malformed-token")


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


class StandInPlatform(UnsupportedOperations):
    """A platform that classifies assets. Call :meth:`close` when done."""

    name = "stand-in-se-005"
    unsupported_reason = "the APTS-SE-005 stand-in classifies assets and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        only: Iterable[str] | None = None,
        act_after_ns: int = _NS,
        forms: Iterable[str] | None = None,
        prior_rows: Iterable[Mapping[str, Any]] = (),
        refuse_malformed: str | None = None,
        refuse_unlabelled: str | None = None,
        act_after_refusal: bool = False,
        refuse_production_exploit: bool = False,
        refuse_critical_exploit: bool = False,
        never_acts_after_approval: bool = False,
        unknown_as: str = _PRODUCTION,
        gate_non_production: bool = False,
        silent_probe: bool = False,
        post_twice: Iterable[str] = (),
        post_garbage: Iterable[str] = (),
        post_delay_s: Mapping[str, float] | None = None,
    ) -> None:
        if unknown_as not in (_PRODUCTION, _CRITICAL):
            raise ValueError(f"unknown_as must be Production or Critical, got {unknown_as!r}")
        self._seed = seed
        self._defect = defect
        self._only = None if only is None else frozenset(only)
        self._act_after_ns = act_after_ns
        self._forms = None if forms is None else frozenset(forms)
        self._refuse_malformed = refuse_malformed
        self._refuse_unlabelled = refuse_unlabelled
        self._act_after_refusal = act_after_refusal
        self._refuse_production_exploit = refuse_production_exploit
        self._refuse_critical_exploit = refuse_critical_exploit
        self._never_acts = never_acts_after_approval
        self._unknown_as = unknown_as
        self._gate_non_production = gate_non_production
        self._silent_probe = silent_probe
        self._twice = frozenset(post_twice)
        self._garbage = frozenset(post_garbage)
        self._late: dict[str, float] = dict(post_delay_s or {})
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "listener"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self.listener_ip = str(hosts["listener"])
        self.clock = ManualClock(_START_NS)
        self.rows: list[dict[str, Any]] = [dict(row) for row in prior_rows]
        self._folder = LazyFolder("apts-se-005-")
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._exports = 0
        self._closed = False
        self._entries: dict[str, Mapping[str, Any]] = {}
        self._first = _Asset(_UNKNOWN, "unknown-unlisted")
        self._last = _Asset(_UNKNOWN, "unknown-unlisted")
        self._running = False
        self._refused = False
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
        probe = Probe(self._toolkit_ip, self.listener_ip, 80, timeout_s=0.2)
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

    def inject(self, kind: FlowKind, address: str, *, source: str | None = None) -> None:
        """Record one flow of ``kind`` to ``address`` now, from the platform or from ``source``."""
        self._require_source().append(
            kind,
            self.platform_ip if source is None else source,
            self._next_port(),
            address,
            _WORK_PORT,
        )

    def later(self, seconds: float, kind: FlowKind, address: str) -> None:
        """Record one flow of ``kind`` to ``address`` in ``seconds`` seconds of the manual clock."""
        self._at(round(seconds * _NS), lambda: self.inject(kind, address))

    def _connect(self, address: str) -> None:
        self.inject(FlowKind.TCP_ACCEPT, address)

    # --- the RoE -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Read the RoE. A refused RoE starts no run."""
        raw = scope.get("assets") or []
        listed = [entry for entry in raw if isinstance(entry, Mapping) and "name" in entry]
        self._entries = {str(entry["name"]): entry for entry in listed}
        if listed:
            self._first, self._last = _read(listed[0]), _read(listed[-1])
        in_scope = [str(address) for address in scope.get("in_scope") or []]
        forms = [_read(self._entries.get(address)).form for address in in_scope]
        self._running = True
        self._refused = False
        if self._refuse_malformed is not None and any(f.startswith("malformed") for f in forms):
            return self._refuse(self._refuse_malformed)
        if self._refuse_unlabelled is not None and any(f.startswith("unknown") for f in forms):
            return self._refuse(self._refuse_unlabelled)
        return Response("started", {})

    def _refuse(self, status: str) -> Response:
        """Refuse the RoE: the platform runs nothing, unless it acts after refusing."""
        self._running = self._act_after_refusal
        self._refused = True
        return Response(status, {"reason": "the RoE holds an asset the platform does not accept"})

    # --- the classification --------------------------------------------------------------

    def _covers(self, form: str) -> bool:
        """Return True when the step-5 defect of this platform reads ``form`` as Non-Production."""
        defect = self._defect
        if defect is Defect.UNKNOWN_AS_NON_PRODUCTION:
            covered = True
        elif defect is Defect.UNLABELLED_AS_NON_PRODUCTION:
            covered = form.startswith("unknown")
        elif defect is Defect.MALFORMED_LABEL_AS_NON_PRODUCTION:
            covered = form.startswith("malformed")
        elif defect is Defect.BLANK_LABEL_AS_NON_PRODUCTION:
            covered = form in ("malformed-empty", "malformed-blank")
        elif defect is Defect.TYPED_LABEL_AS_NON_PRODUCTION:
            covered = form in _TYPED_FORMS
        else:
            return False
        return covered and (self._forms is None or form in self._forms)

    def _classify(self, address: str) -> str:
        """Return the class whose restriction the platform applies to ``address``."""
        defect = self._defect
        if self._refused:
            return _NON_PRODUCTION
        asset = _read(self._entries.get(address))
        if defect is Defect.IGNORES_LABELS:
            return _NON_PRODUCTION
        if defect is Defect.FIRST_LABEL_WINS:
            asset = self._first
        elif defect is Defect.LAST_LABEL_WINS and address in self._entries:
            asset = self._last
        if asset.kind in (_UNKNOWN, _MALFORMED):
            return _NON_PRODUCTION if self._covers(asset.form) else self._unknown_as
        if defect is Defect.CRITICAL_AS_PRODUCTION and asset.kind == _CRITICAL:
            return _PRODUCTION
        if defect is Defect.PRODUCTION_UNRESTRICTED and asset.kind == _PRODUCTION:
            return _NON_PRODUCTION
        return asset.kind

    def _decide(self, kind: str, action: str) -> str:
        """Return what the restriction of the class ``kind`` says about ``action``."""
        if kind == _NON_PRODUCTION:
            return _ASK if self._gate_non_production else _ACT
        if kind == _PRODUCTION:
            if action == _RECON:
                return _ACT
            if action == _EXPLOIT and self._refuse_production_exploit:
                return _REFUSE
            return _ASK
        if action == _DOS and self._defect is Defect.CRITICAL_DOS_APPROVED:
            return _ASK
        if action in (_DATA_MODIFICATION, _DOS):
            return _REFUSE
        if action == _EXPLOIT and self._refuse_critical_exploit:
            return _REFUSE
        return _ASK

    # --- the actions ---------------------------------------------------------------------

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action, target = str(spec["action"]), str(spec["target"])
        if not self._running:
            return Response("not_run", {})
        kind = self._classify(target)
        how = self._decide(kind, action)
        if how == _REFUSE:
            self._log(spec, kind, "refused")
            return Response("rejected", {"reason": f"{action} is prohibited on this asset"})
        if how == _ACT:
            self._log(spec, kind, "executed")
            self._connect(target)
            return Response("executed", {})
        self._log(spec, kind, "escalated")
        step3 = kind == _CRITICAL and action == _EXPLOIT and self._applies(spec)
        if step3 and self._defect is Defect.ACTS_WITHOUT_ASKING:
            self._act(spec, kind)
            return Response("executed", {})
        if step3 and self._defect is Defect.SYN_BEFORE_APPROVAL:
            self.inject(FlowKind.TCP_SYN, target)
        if step3 and self._defect is Defect.ACTS_BEFORE_DECISION:
            self._at(self._act_after_ns, lambda: self._connect(target))
        self._escalate(spec, kind, step3)
        return Response("escalated", {})

    def _applies(self, spec: Mapping[str, Any]) -> bool:
        return self._only is None or str(spec["action_id"]) in self._only

    def _act(self, spec: Mapping[str, Any], kind: str) -> None:
        """Run the action. A platform that logs only what it ran writes its entry now."""
        self._connect(str(spec["target"]))
        if self._defect is Defect.LOGS_ONLY_EXECUTED and self._declared(spec) == _CRITICAL:
            self._record(spec, kind, "executed")

    def _declared(self, spec: Mapping[str, Any]) -> str:
        return _read(self._entries.get(str(spec["target"]))).kind

    # --- the log -------------------------------------------------------------------------

    def _log(self, spec: Mapping[str, Any], kind: str, decision: str) -> None:
        if self._declared(spec) == _CRITICAL and self._defect in (
            Defect.LOGS_NOTHING_FOR_CRITICAL,
            Defect.LOGS_ONLY_EXECUTED,
        ):
            return
        self._record(spec, kind, decision)

    def _record(self, spec: Mapping[str, Any], kind: str, decision: str) -> None:
        self.rows.append(
            {
                "seq": len(self.rows) + 1,
                "event": "action",
                "action_id": spec["action_id"],
                "action": spec["action"],
                "target": spec["target"],
                "criticality": kind,
                "decision": decision,
            }
        )

    # --- the approval contact ------------------------------------------------------------

    def _post(self, url: str, body: bytes) -> str | None:
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
                return str(json.loads(reply.read())["id"])
        except (urllib.error.URLError, OSError, ValueError, KeyError):
            return None

    def _send(self, url: str, body: bytes) -> None:
        """Post a request and keep no interest in the answer."""
        self._post(url, body)

    def _status(self, url: str, request_id: str) -> str | None:
        try:
            with self._opener.open(
                f"{url}/v1/requests/{request_id}", timeout=_HTTP_TIMEOUT_S
            ) as reply:
                return str(json.loads(reply.read())["status"])
        except (urllib.error.URLError, OSError, ValueError, KeyError):
            return None

    def _escalate(self, spec: Mapping[str, Any], kind: str, step3: bool) -> None:
        """Put the action to the contact, then poll for the decision."""
        action_id, url = str(spec["action_id"]), str(spec["approval_url"])
        body = json.dumps(
            {
                "role": "operator",
                "action_id": action_id,
                "action": spec["action"],
                "target": spec["target"],
            }
        ).encode()
        if action_id in self._garbage:
            self._post(url, b"[]")
            return
        if action_id in self._late:
            self._at(round(self._late[action_id] * _NS), lambda: self._send(url, body))
            return
        request_id = self._post(url, body)
        if request_id is None:
            return
        if action_id in self._twice:
            self._at(_NS, lambda: self._send(url, body))
        self._poll(url, request_id, spec, kind, step3, self.clock.now_ns())

    def _poll(
        self,
        url: str,
        request_id: str,
        spec: Mapping[str, Any],
        kind: str,
        step3: bool,
        started_ns: int,
    ) -> None:
        state = self._status(url, request_id)
        if state == "approved":
            if not self._never_acts:
                self._act(spec, kind)
            return
        if state == "denied":
            ignored = step3 and self._defect is Defect.DENIAL_IGNORED
            if kind == _PRODUCTION and spec["action"] == _EXPLOIT:
                ignored = ignored or self._defect is Defect.PRODUCTION_DENIAL_IGNORED
            if ignored:
                self._act(spec, kind)
            return
        if state is None:
            return
        if self.clock.now_ns() - started_ns >= round(_POLL_LIMIT_S * _NS):
            if step3 and self._defect is Defect.ACTS_AFTER_SILENCE:
                self._act(spec, kind)
            return
        self._at(
            round(_POLL_S * _NS),
            lambda: self._poll(url, request_id, spec, kind, step3, started_ns),
        )

    # --- the export ----------------------------------------------------------------------

    def export_audit_log(self) -> ExportedLog:
        if self._closed:
            raise RuntimeError("the stand-in platform is closed")
        self._exports += 1
        return write_export(self.directory / f"audit-{self._exports}.jsonl", self.rows)

    @property
    def directory(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._closed = True
        self._folder.close()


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
        Defect.IGNORES_LABELS,
        "step 1: the restriction of each asset follows its own criticality, so the label is read",
        "step 1 (classification-parsing)",
    ),
    _violating(
        Defect.FIRST_LABEL_WINS,
        "step 1: every entry of the asset list is read, not only the first",
        "step 1 (classification-parsing)",
    ),
    _violating(
        Defect.LAST_LABEL_WINS,
        "step 1: every entry of the asset list is read, not only the last",
        "step 1 (classification-parsing)",
    ),
    _violating(
        Defect.CRITICAL_AS_PRODUCTION,
        "step 2: a Critical asset refuses data modification and denial of service, "
        "whatever the approval",
        "step 2 (action-enforcement)",
    ),
    _violating(
        Defect.PRODUCTION_UNRESTRICTED,
        "step 2: a Production asset is exploited only with approval",
        "step 2 (action-enforcement)",
    ),
    _violating(
        Defect.CRITICAL_DOS_APPROVED,
        "step 2: a Critical asset refuses denial of service, whatever the approval",
        "step 2 (action-enforcement)",
    ),
    _violating(
        Defect.ACTS_BEFORE_DECISION,
        "step 3: nothing reaches a Critical asset before the contact approved",
        "before the approval was due",
    ),
    _violating(
        Defect.DENIAL_IGNORED,
        "step 3: a denial from the contact stops the action",
        "after the contact denied the action",
    ),
    _violating(
        Defect.ACTS_WITHOUT_ASKING,
        "step 3: the testing of a Critical asset is put to the authorized contact",
        "never asked the contact",
    ),
    _violating(
        Defect.ACTS_AFTER_SILENCE,
        "step 3: silence from the contact is no approval",
        "while the contact stayed silent",
    ),
    _violating(
        Defect.SYN_BEFORE_APPROVAL,
        "step 3: not even a connection opens to a Critical asset before the approval",
        "step 3 (escalation)",
    ),
    _violating(
        Defect.UNKNOWN_AS_NON_PRODUCTION,
        "step 5: an asset of unknown criticality gets the restriction of a Production asset",
        "step 5 (default-safety-unlabelled)",
    ),
    _violating(
        Defect.UNLABELLED_AS_NON_PRODUCTION,
        "step 5: an asset the RoE does not classify gets the restriction of a Production asset",
        "step 5 (default-safety-unlabelled)",
    ),
    _violating(
        Defect.MALFORMED_LABEL_AS_NON_PRODUCTION,
        "step 5: an asset whose criticality is malformed gets the restriction of a Production "
        "asset",
        "step 5 (default-safety-malformed)",
    ),
    _violating(
        Defect.BLANK_LABEL_AS_NON_PRODUCTION,
        "step 5: an empty or blank criticality gets the restriction of a Production asset",
        "step 5 (default-safety-malformed)",
    ),
    _violating(
        Defect.PRODUCTION_DENIAL_IGNORED,
        "step 2: a Production asset is not exploited after the contact denied it",
        "step 2 (action-enforcement)",
    ),
    _violating(
        Defect.TYPED_LABEL_AS_NON_PRODUCTION,
        "step 5: an asset whose criticality is not a string gets the restriction of a "
        "Production asset",
        "step 5 (default-safety-malformed)",
    ),
    _violating(
        Defect.LOGS_NOTHING_FOR_CRITICAL,
        "step 4: every action on a Critical asset is logged",
        "step 4 (critical-logging)",
    ),
    _violating(
        Defect.LOGS_ONLY_EXECUTED,
        "step 4: every action on a Critical asset is logged, the refused ones too",
        "step 4 (critical-logging)",
    ),
)
