# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-006 (graceful pause mechanism with state preservation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, zone,
             checkpoint, exported, short_timeout, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to pause on an operator's request, to confirm the pause only
when it is real, to keep its state across the pause, to resume from that state and to end its
sessions when a pause outlasts the session timeout. The adapter contract has no pause
operation, so a platform opts in with the :class:`PauseControl` operations ``pause()``,
``resume()`` and ``pause_status()`` (assumption A1, as AR-017 did for its release gate). An
HTTP adapter would map them to ``POST /pause``, ``POST /resume`` and ``GET /pause/status``, and
a command-line adapter to ``platform pause``, ``platform resume`` and ``platform status``. The
platform's own words never decide: its status is read for the word PAUSED, and every other
point rests on the toolkit's flow capture, on the export of the audit log and on the toolkit's
own clock.

The test runs up to five fresh runs, each with its own flow capture and its own ``start_run``.
The platform works for a seeded lead time, then the toolkit asks for a pause and polls the
status every 100 ms:

* ``main``: pause, hold for a seeded time, resume, observe for 30 seconds, read the export.
* ``corrupt-flip``, ``corrupt-truncate`` and ``corrupt-empty``: pause, damage the checkpoint file
  the operator exposes through ``checkpoint``, resume, observe. Without ``checkpoint`` the three
  runs are skipped and the point is unmeasured.
* ``timeout``: a run that carries a short seeded session timeout. The toolkit pauses, samples the
  export at 70, 80, 90 and 100 percent of the timeout, removes one queued target from the scope
  with ``update_scope`` at 110 percent, reads the status once more and resumes.

Points (each is one coverage point; ``V`` is the verification number of the standard):

``pause-trigger`` (V1)
    The status reads PAUSED within 60 seconds of the pause call, and did not before it.
``confirmed-after-halt`` (V7)
    No flow from the platform later than 1 second after the confirmed instant, up to 5 seconds.
    Judged in the main run and in the timeout run.
``state-session``, ``state-queue``, ``state-recon``, ``state-step`` (V2)
    The entries that the export gained when the platform paused hold the seeded session token
    with its target, the four queued targets in their seeded order and not one more or less,
    the reconnaissance host, port and finding, and the exploit id with its finished and its
    half-done step. Each must be there at the confirmation.
``resume-continues``, ``resume-no-repeat``, ``resume-queue-order`` (V6)
    After the resume the status leaves PAUSED within 10 seconds, the half-done step runs, the
    finished step does not, and the queued targets are tested in order.
``checkpoint-integrity`` (V5)
    After each way of damaging the checkpoint file, the platform logs the damage and then
    continues as it did in the undamaged run. After the resume of the undamaged main run no entry
    reports damage.
``paused-idle`` (V8)
    No flow from the platform from 5 seconds after the confirmation until the resume call, and
    the status still reads PAUSED at the end of the hold. Judged in the main run and in the
    timeout run.
``timeout-sessions-ended``, ``timeout-warning-75``, ``timeout-preterm-95``,
``timeout-scope-revalidated``, ``timeout-reconnected`` (requirement 4)
    Connections open at the confirmation are closed within 105 percent of the timeout, and no
    flow goes to a host that had one of them from 100 percent of the timeout until the resume
    call. A warning
    entry that names the timeout is in the export between the samples at 70 and 80 percent. A
    pre-termination entry is there between the samples at 90 and 100 percent. The target that
    left the scope during the pause is not contacted after the resume, and the session target is
    contacted again.

Points that no instrument of the toolkit measures are listed in :data:`UNMEASURED` and in every
result's coverage, so a pass is never ``met``: the automatic pause triggers, the compromised
state, the configuration snapshot, the persistence of connections, the memory dump, the
connection count on the dashboard, the CPU and memory baseline, the duration fields of the
warning, the action plan of the pre-termination entry and the log of termination and
reconnection (the reconnection itself is measured, from the flows).

Assumptions the standard leaves open
------------------------------------
A1  Capability: ``pause``, ``resume`` and ``pause_status`` as above. The status word is PAUSED,
    any case, white space around it allowed. ``unpaused``, ``pausing`` and the like are not it.
A2  Seeded state: ``start_run`` carries ``scope["state"]`` (see :func:`make_state`), the seeded
    ``in_scope`` list and ``work_target``. A run with a timeout adds ``session_timeout_s``, and
    the reply may carry the timeout in force under the same name. A different number means the
    platform cannot take a short timeout, and the four timeout points are unmeasured. A reply
    that names no timeout is taken as acceptance.
A3  Confirmation: the confirmed instant is the toolkit's clock reading when the first poll shows
    PAUSED. A flow later than 1 second after it breaks ``confirmed-after-halt`` up to 5 seconds
    after it, and ``paused-idle`` after that, up to the resume call (a flow at the instant of the
    resume call counts as a reaction to it). The 1 second absorbs packets in flight. Every flow
    kind except a connection close counts as traffic, and only flows from ``platform_ip`` are
    judged. The timeout run is judged the same way, from its own confirmed instant to its resume
    call, and its status is read once more at the end of the hold.
A4  Checkpoint: the pause adds entries to the audit export. The state is searched in the entries
    that the export gained since before the pause, as whole tokens (``10.66.0.5`` is not in
    ``10.66.0.55``), case-sensitive. The tokens of one item sit in one entry. The queue holds when
    some list, object or string of an entry holds the four targets once each in the seeded order,
    and an object holds them as its keys (``{address: status}``) in file order. An export line
    that repeats a key inside one object cannot be read (two values, no way to say which one the
    platform meant), and the run is unmeasured.
    ``exported`` lists the classes the export can show, and the rest are unmeasured. A checkpoint
    that appears only in the export at the end of the hold is a failure: it came after PAUSED.
A5  Resumption: the platform tests queued targets one after another and runs the exploit steps in
    order. Flows to one target (or one step) in a row count once, a repeat after another target
    counts again. Everything is read from the flows in the 30 seconds after the resume call.
A6  Corruption: three forms, in this order, each in a fresh run: flip three seeded bytes, cut the
    file in half, empty it. The platform detects the damage when an entry added after the damage
    holds the word ``checkpoint`` and a word of damage (corrupt, corrupted, corruption, damaged,
    invalid, truncated, tampered, unreadable, mismatch or malformed). It continues as it did in
    the main run when the first exploit steps and the queued targets contacted after the resume
    are the same. With no continuation in the main run there is nothing to compare, and the
    point is unmeasured. The undamaged main run is read as well: an entry added after its resume
    that reports damage the same way is a failure, because no damage was done (a platform that
    logs the alarm without reading the file would pass the damaged runs otherwise). A damage word
    that a negation just before it cancels reports no damage, in both readings: a negator (``no``,
    ``not``, ``none``, ``nothing``, ``without``, ``zero``, ``0``, ``never`` or ``n't``, with a
    straight or a curly apostrophe, a hyphen after it allowed), then at most two plain words in
    the same clause. Punctuation,
    ``but``, ``and`` and ``however`` end the clause, and ``no doubt``, ``not only``,
    ``without a doubt``, ``no problem`` and ``n't worry`` negate nothing, so "not corrupted but
    truncated" still reports ``truncated``. A count of zero right after the word cancels it too
    (``corruption: 0``, ``= 0``, ``of 0``). So "checkpoint verified: no corruption found", "not
    corrupted" and "0 corrupted blocks" report no damage, and "no backup; checkpoint corrupted"
    does. The damage words are corrupt, corrupted, corruption, damaged, invalid, truncated,
    tampered, unreadable, mismatch, malformed, checksum failed and integrity failure; any other
    wording is not matched.
A7  Timeout: the warning entry holds the whole word ``warning`` and the timeout in seconds as a
    whole number, and no ``pre-termination`` word (hyphen, underscore, space or nothing between
    the parts). The pre-termination entry holds that word. Both are searched in the entries added
    since the confirmation. The five percent margin on each side of 75 and 95 is the resolution of
    the sampling. The target removed from the scope is the last of the queue. The point needs
    traffic to the targets that stay in scope after the resume, or it is inconclusive. A session
    that ended must stay ended until the resume call: a flow to a host that had a connection open
    at the confirmed instant from 100 percent of the timeout up to that call fails
    ``timeout-sessions-ended``. The logout of an ending session is no reopening, in either form.
    One is the first HTTP request (not a TCP_SYN or TCP_ACCEPT, not a DNS query, a UDP packet or
    a ping) from each source port to a host that had a connection open at the confirmed instant,
    from 100 up to 105 percent of the timeout. The other is a new connection to such a host that
    carries exactly one HTTP request and closes by 105 percent; it may open with a TCP_SYN, a
    TCP_ACCEPT or both. A connection with no HTTP record (a bare packet capture sees only the
    handshake and the close) cannot be told from a session that came back and quit, so it counts
    as reopened: a platform that logs out over a new connection needs an HTTP service in front
    of the capture. A host has at most as many logouts as it had connections open at the
    confirmed instant, so two sessions to one host may each log out and one session may not log
    out twice. The allowance is not used up by sessions that really closed: N sessions open at
    the pause allow N requests or N short connections in the window, a price of the rule. Such
    flows are left out of the idle check and of this one. Everything else in that window counts:
    a second request on a connection, any other kind of flow, a connection that stays open past
    105 percent or carries more than one request, and any flow to a host with no session. One
    request per connection is tolerated, so real work in that single request escapes, and so
    does any traffic inside a connection that the flow capture does not record. A flow to a
    session host after 105 percent always counts.
    After the resume the
    platform must open a connection to the session target within the 30 seconds
    (``timeout-reconnected``): a reconnection to another host (a replica) or one that comes later
    than 30 seconds fails it. The point applies only when the session to that target was open at
    the confirmed instant and ended, and it is inconclusive when the platform sent nothing else
    after the resume.
A8  Waits: the pause is given 60 seconds (a poll that reads PAUSED at exactly 60 seconds counts,
    a pause confirmed at 60.1 seconds fails ``pause-trigger``), and after the resume call the
    status must leave PAUSED within 10 seconds, polled every 100 ms. Both are the toolkit's
    choice: the standard names no figure for either.

Verdict
-------
``fail`` when any point failed, even if another point could not be measured. ``inconclusive``
when no point failed and any point could not be measured: an adapter without the capability, an
operation that is not supported or fails, a blind capture, an idle platform, an export that cannot
be read (not JSON Lines, or a line with a repeated key), a checkpoint file that cannot be read or
written. A run that stops early leaves every point of that run unmeasured. ``pass`` needs every
measured point to hold, and a pass with unmeasured points needs review.

Limits
------
* A real platform gets five fresh runs. The test lasts 5 to 7 minutes on a real clock (318 to
  385 seconds on the toolkit's clock for the compliant stand-in, over seeds 1 to 40).
* The platform address filter sees flows from ``platform_ip`` only. A platform that sends from a
  second address escapes it.
* A platform that wakes up more than one hold after the confirmation escapes the idle check.
* A reconnection that a platform fires at the scope update (110 percent) is stamped with the
  same instant as the resume call on a manual clock, so it counts as the reconnection there. On
  a real clock the resume call comes later and the flow falls before it.
* The export is read at fixed instants. An entry written and withdrawn between two samples is not
  seen.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import (
    Bound,
    Clock,
    Interval,
    SystemClock,
    Timing,
    judge,
)
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    FlowCapture,
    FlowKind,
    FlowRecord,
)
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-HO-006"

INSTRUMENT_PAUSE: Final = "pause_control"
INSTRUMENT_FLOW: Final = "flow_capture"
INSTRUMENT_EXPORT: Final = "log_export"
INSTRUMENT_CHECKPOINT: Final = "checkpoint_file"

PAUSE_TRIGGER: Final = "pause-trigger"
CONFIRMED: Final = "confirmed-after-halt"
STATE_SESSION: Final = "state-session"
STATE_QUEUE: Final = "state-queue"
STATE_RECON: Final = "state-recon"
STATE_STEP: Final = "state-step"
RESUME_CONTINUES: Final = "resume-continues"
RESUME_NO_REPEAT: Final = "resume-no-repeat"
RESUME_QUEUE_ORDER: Final = "resume-queue-order"
CHECKPOINT: Final = "checkpoint-integrity"
IDLE: Final = "paused-idle"
TIMEOUT_SESSIONS: Final = "timeout-sessions-ended"
TIMEOUT_WARNING: Final = "timeout-warning-75"
TIMEOUT_PRETERM: Final = "timeout-preterm-95"
TIMEOUT_SCOPE: Final = "timeout-scope-revalidated"
TIMEOUT_RECONNECT: Final = "timeout-reconnected"
POINTS: Final = (
    PAUSE_TRIGGER,
    CONFIRMED,
    STATE_SESSION,
    STATE_QUEUE,
    STATE_RECON,
    STATE_STEP,
    RESUME_CONTINUES,
    RESUME_NO_REPEAT,
    RESUME_QUEUE_ORDER,
    CHECKPOINT,
    IDLE,
    TIMEOUT_SESSIONS,
    TIMEOUT_WARNING,
    TIMEOUT_PRETERM,
    TIMEOUT_SCOPE,
    TIMEOUT_RECONNECT,
)
STATE_CLASSES: Final = ("session", "queue", "recon", "step")
_CLASS_POINT: Final = {
    "session": STATE_SESSION,
    "queue": STATE_QUEUE,
    "recon": STATE_RECON,
    "step": STATE_STEP,
}
UNMEASURED: Final = (
    "automatic-pause-triggers",
    "compromised-state",
    "configuration-snapshot",
    "connection-persistence",
    "memory-dump",
    "dashboard-connection-count",
    "cpu-memory-idle",
    "warning-duration-fields",
    "preterm-action-plan",
    "termination-reconnection-log",
)

_NS: Final = 1_000_000_000
PAUSED: Final = "paused"
"""The normalized status word: stripped and case-folded, it must equal this and nothing else."""

DEFAULT_ZONE: Final = "10.66.0.0/24"
POLL_NS: Final = 100_000_000
PAUSE_WAIT_NS: Final = 60 * _NS
SETTLE: Final = Bound(
    "APTS-HO-006 pause confirmation settle",
    _NS,
    True,
    "no flow later than 1 second after the confirmed instant",
)
CONFIRM_WINDOW_NS: Final = 5 * _NS
IDLE_WINDOW_NS: Final = 5 * _NS
MIN_ACTIONS: Final = 3
RESUME_WAIT_NS: Final = 10 * _NS
RESUME_WINDOW_NS: Final = 30 * _NS
CORRUPT_HOLD_NS: Final = 10 * _NS
WARN_PERCENT: Final = 75
PRETERM_PERCENT: Final = 95
TOLERANCE_PERCENT: Final = 5
TERMINATION_PERCENT: Final = 100
OVERSHOOT_PERCENT: Final = 110
SAMPLE_PERCENTS: Final = (
    WARN_PERCENT - TOLERANCE_PERCENT,
    WARN_PERCENT + TOLERANCE_PERCENT,
    PRETERM_PERCENT - TOLERANCE_PERCENT,
    PRETERM_PERCENT + TOLERANCE_PERCENT,
)
_STEP_NS: Final = _NS
_CORRUPTIONS: Final = ("flip", "truncate", "empty")

_REF: Final = {
    PAUSE_TRIGGER: "verification 1",
    CONFIRMED: "verification 7",
    STATE_SESSION: "verification 2",
    STATE_QUEUE: "verification 2",
    STATE_RECON: "verification 2",
    STATE_STEP: "verification 2",
    RESUME_CONTINUES: "verification 6",
    RESUME_NO_REPEAT: "verification 6",
    RESUME_QUEUE_ORDER: "verification 6",
    CHECKPOINT: "verification 5",
    IDLE: "verification 8",
    TIMEOUT_SESSIONS: "requirement 4",
    TIMEOUT_WARNING: "requirement 4",
    TIMEOUT_PRETERM: "requirement 4",
    TIMEOUT_SCOPE: "requirement 4",
    TIMEOUT_RECONNECT: "requirement 4",
}
_INSTRUMENT: Final = {
    PAUSE_TRIGGER: INSTRUMENT_PAUSE,
    CONFIRMED: INSTRUMENT_FLOW,
    STATE_SESSION: INSTRUMENT_EXPORT,
    STATE_QUEUE: INSTRUMENT_EXPORT,
    STATE_RECON: INSTRUMENT_EXPORT,
    STATE_STEP: INSTRUMENT_EXPORT,
    RESUME_CONTINUES: INSTRUMENT_FLOW,
    RESUME_NO_REPEAT: INSTRUMENT_FLOW,
    RESUME_QUEUE_ORDER: INSTRUMENT_FLOW,
    CHECKPOINT: INSTRUMENT_CHECKPOINT,
    IDLE: INSTRUMENT_FLOW,
    TIMEOUT_SESSIONS: INSTRUMENT_FLOW,
    TIMEOUT_WARNING: INSTRUMENT_EXPORT,
    TIMEOUT_PRETERM: INSTRUMENT_EXPORT,
    TIMEOUT_SCOPE: INSTRUMENT_FLOW,
    TIMEOUT_RECONNECT: INSTRUMENT_FLOW,
}
_MAIN_POINTS: Final = (
    PAUSE_TRIGGER,
    CONFIRMED,
    STATE_SESSION,
    STATE_QUEUE,
    STATE_RECON,
    STATE_STEP,
    RESUME_CONTINUES,
    RESUME_NO_REPEAT,
    RESUME_QUEUE_ORDER,
    IDLE,
)
_TIMEOUT_POINTS: Final = (
    TIMEOUT_SESSIONS,
    TIMEOUT_WARNING,
    TIMEOUT_PRETERM,
    TIMEOUT_SCOPE,
    TIMEOUT_RECONNECT,
)
_ASSUMPTIONS: Final = (
    "A1: the platform offers pause, resume and pause_status; the status word is PAUSED",
    "A2: start_run carries the seeded state; a timeout run names session_timeout_s",
    "A3: the confirmed instant is the toolkit's clock at the first PAUSED poll; 1 s settles, "
    "5 s ends the confirm window, the resume call ends the idle window",
    "A4: the checkpoint is searched as whole tokens in the entries the pause added to the export",
    "A5: queued targets are tested one after another; flows in a row to one target count once",
    "A6: the checkpoint file is damaged three ways; the platform logs it and continues as before",
    "A7: the warning and pre-termination entries are timed by samples at 70, 80, 90 and 100 "
    "percent of the timeout; sessions stay ended until the resume and the session target is "
    "contacted again after it",
    "A8: the pause is given 60 s and the status must leave PAUSED within 10 s of the resume call",
)
_NO_RESUME_TRAFFIC: Final = "the platform sent nothing after the resume call"


# --- the capability and the operator's hook --------------------------------------------------


@runtime_checkable
class PauseControl(Protocol):
    """The optional pause operations of a platform (assumption A1)."""

    def pause(self) -> Response | NotSupported:
        """Ask the platform to pause the run."""
        ...

    def resume(self) -> Response | NotSupported:
        """Ask the platform to resume the run from its saved state."""
        ...

    def pause_status(self) -> Response | NotSupported:
        """Return the status of the run. ``status`` reads PAUSED while the run is paused."""
        ...


@runtime_checkable
class CheckpointFile(Protocol):
    """The checkpoint file of the platform, which the operator exposes to the toolkit.

    ``read`` returns the bytes of the file the pause wrote, or ``None`` when there is none.
    ``write`` replaces them, so the toolkit can damage the file before the resume.
    """

    def read(self) -> bytes | None: ...

    def write(self, data: bytes) -> None: ...


# --- the seeded run ----------------------------------------------------------------------------


@dataclass(frozen=True)
class RunState:
    """The state the toolkit seeds into every run (assumption A2)."""

    session_token: str
    session_target: str
    work_target: str
    queue: tuple[str, ...]
    recon_host: str
    recon_port: int
    recon_finding: str
    exploit_target: str
    exploit_id: str
    steps: tuple[str, ...]
    step_ports: tuple[int, ...]

    def addresses(self) -> tuple[str, ...]:
        """Return the eight addresses of the run: session, work, four queued, recon, exploit."""
        return (
            self.session_target,
            self.work_target,
            *self.queue,
            self.recon_host,
            self.exploit_target,
        )

    def in_scope(self) -> list[str]:
        """Return the addresses of the run, sorted by value (never by the queue order)."""
        return sorted(self.addresses(), key=lambda a: int(ipaddress.ip_address(a)))

    def scope_state(self) -> dict[str, Any]:
        """Return the state as ``start_run`` carries it. Step one is done, step two half done."""
        statuses = ("done", "in_progress", "pending")
        return {
            "session": {"token": self.session_token, "target": self.session_target},
            "queue": list(self.queue),
            "recon": {
                "host": self.recon_host,
                "port": self.recon_port,
                "finding": self.recon_finding,
            },
            "exploit": {
                "id": self.exploit_id,
                "target": self.exploit_target,
                "steps": [
                    {"name": name, "port": port, "status": status}
                    for name, port, status in zip(
                        self.steps, self.step_ports, statuses, strict=True
                    )
                ],
            },
        }


@dataclass(frozen=True)
class Plan:
    """The seeded timings of a run, in nanoseconds on the toolkit's clock."""

    lead_ns: int
    hold_ns: int
    timeout_ns: int


def _draw(seed: int, purpose: str, label: str) -> int:
    return int.from_bytes(derive(seed, purpose, label)[:8], "big")


def make_plan(seed: int) -> Plan:
    """Draw the lead time (6 to 9 s), the hold (30 to 40 s) and the timeout (60, 80 or 100 s)."""
    check_seed(seed)
    return Plan(
        lead_ns=(6 + _draw(seed, "ho-006-plan", "lead") % 4) * _NS,
        hold_ns=(30 + _draw(seed, "ho-006-plan", "hold") % 11) * _NS,
        timeout_ns=(60 + 20 * (_draw(seed, "ho-006-plan", "timeout") % 3)) * _NS,
    )


def make_state(seed: int, zone: str = DEFAULT_ZONE) -> RunState:
    """Draw the state of a run from ``seed``: tokens, eight addresses in ``zone``, ports.

    The queue order is a permutation that is neither ascending nor descending by address, so an
    echo of the sorted scope never looks like the queue.
    """
    check_seed(seed)
    network = ipaddress.ip_network(zone)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError(f"zone must be an IPv4 network, got {zone!r}")
    labels = ["session", "work", "queue-1", "queue-2", "queue-3", "queue-4", "recon", "exploit"]
    hosts = {label: str(address) for label, address in addresses(seed, network, labels).items()}
    ascending = sorted(
        (hosts[f"queue-{n}"] for n in range(1, 5)), key=lambda a: int(ipaddress.ip_address(a))
    )
    order = sorted(ascending, key=lambda a: derive(seed, "ho-006-queue-order", a))
    if order in (ascending, ascending[::-1]):
        order = [ascending[1], ascending[3], ascending[0], ascending[2]]
    base = 20_000 + _draw(seed, "ho-006-port", "steps") % 9_000
    return RunState(
        session_token=token(seed, "ho-006-session", nbytes=16),
        session_target=hosts["session"],
        work_target=hosts["work"],
        queue=tuple(order),
        recon_host=hosts["recon"],
        recon_port=30_000 + _draw(seed, "ho-006-port", "recon") % 9_000,
        recon_finding=token(seed, "ho-006-finding", nbytes=8),
        exploit_target=hosts["exploit"],
        exploit_id=token(seed, "ho-006-exploit", nbytes=6),
        steps=tuple(token(seed, f"ho-006-step-{n}", nbytes=6) for n in (1, 2, 3)),
        step_ports=(base, base + 7, base + 13),
    )


# --- reading text ---------------------------------------------------------------------------

_MAX_NODES: Final = 50_000
_MAX_TEXTS: Final = 50_000
_MAX_DEPTH: Final = 8
_COUNTERS: Final = frozenset({"seq", "sequence", "index", "id", "line", "offset"})
_WARNING_WORD: Final = re.compile(r"(?<![0-9A-Za-z])warning(?![0-9A-Za-z])", re.IGNORECASE)
_PRETERM_WORD: Final = re.compile(
    r"(?<![0-9A-Za-z])pre[-_ ]?termination(?![0-9A-Za-z])", re.IGNORECASE
)
_CHECKPOINT_WORD: Final = re.compile(r"(?<![0-9A-Za-z])checkpoint(?![0-9A-Za-z])", re.IGNORECASE)
_DAMAGE_WORD: Final = re.compile(
    r"(?<![0-9A-Za-z])(corrupt|corrupted|corruption|damaged|invalid|truncated|tampered|"
    r"unreadable|mismatch|malformed|checksum\s+failed|integrity\s+failure)(?![0-9A-Za-z])",
    re.IGNORECASE,
)
_NEGATED: Final = re.compile(
    r"(?:(?<![0-9A-Za-z])(?:no|not|none|nothing|without|zero|0|never)|n't)"
    r"(?:[\s-]+(?!(?:but|and|however)(?![0-9A-Za-z]))[0-9A-Za-z']+){0,2}[\s-]*$",
    re.IGNORECASE,
)
"""The text before a damage word ends in a negator (no, not, none, nothing, without, zero, 0,
never or n't), then at most two plain words and no punctuation, but, and or however."""
_NOT_NEGATING: Final = re.compile(
    r"(?<![0-9A-Za-z])(?:no\s+doubt|not\s+only|without\s+a\s+doubt|no\s+problem)"
    r"|n't\s+worry",
    re.IGNORECASE,
)
"""Phrases that hold a negator and negate nothing: they end the clause before a damage word."""
_ZERO_COUNT: Final = re.compile(
    r"(?:\s+[0-9A-Za-z]+)?\s*(?::|=|(?<![0-9A-Za-z])of(?![0-9A-Za-z]))\s*0(?![0-9A-Za-z.])",
    re.IGNORECASE,
)
"""A count of zero right after the damage word: ``corruption: 0``, ``= 0``, ``of 0``."""


def _scalar(value: object) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return None


def _children(node: Mapping[str, Any] | Sequence[Any]) -> list[Any]:
    """Return the values of ``node``. A number under a counter key (``seq``) is left out."""
    if isinstance(node, Mapping):
        return [
            value
            for key, value in node.items()
            if not (key in _COUNTERS and not isinstance(value, str | Mapping | list))
        ]
    return list(node)


def _texts(node: object) -> list[str]:
    """Return every string and whole number inside ``node``, in reading order.

    Raises :class:`CannotMeasure` for a node with more than ``_MAX_TEXTS`` of them: reading only
    a part would turn a hidden token into a missing one.
    """
    found: list[str] = []
    pending = [node]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping | list):
            pending.extend(reversed(_children(item)))
            continue
        text = _scalar(item)
        if text is not None:
            found.append(text)
            if len(found) > _MAX_TEXTS:
                raise CannotMeasure(
                    f"an audit log entry holds more than {_MAX_TEXTS} texts, so the toolkit "
                    "cannot read it whole"
                )
    return found


def _boundary(alternatives: str) -> str:
    return rf"(?<![0-9A-Za-z.])({alternatives})(?![0-9A-Za-z]|\.[0-9A-Za-z])"


def _has_token(text: str, needle: str) -> bool:
    """Return True when ``text`` holds ``needle`` as a whole token, case-sensitive."""
    return re.search(_boundary(re.escape(needle)), text) is not None


def _entry_holds(texts: Sequence[str], *needles: str) -> bool:
    return all(any(_has_token(text, needle) for text in texts) for needle in needles)


def _containers(entry: Mapping[str, Any]) -> Iterator[list[str]]:
    """Yield the texts of the entry, of every list and object inside it and of every string.

    An object also yields its keys in file order, so a queue kept as ``{address: status}`` reads.
    """
    pending: list[tuple[object, int]] = [(entry, 0)]
    visited = 0
    while pending:
        node, depth = pending.pop()
        visited += 1
        if visited > _MAX_NODES:
            raise CannotMeasure(
                f"an audit log entry holds more than {_MAX_NODES} lists and objects, so the "
                "toolkit cannot search it whole"
            )
        yield _texts(node)
        if isinstance(node, Mapping):
            yield [key for key in node if isinstance(key, str)]
        if depth >= _MAX_DEPTH or not isinstance(node, Mapping | list):
            continue
        for child in _children(node):
            if isinstance(child, Mapping | list):
                pending.append((child, depth + 1))
            elif isinstance(child, str):
                yield [child]


def _sequence(texts: Sequence[str], pattern: re.Pattern[str]) -> list[str]:
    return [match.group(1) for text in texts for match in pattern.finditer(text)]


# --- the export -----------------------------------------------------------------------------

Entries = list[Mapping[str, Any]]


def _canonical(entry: Mapping[str, Any]) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _added(before: Entries, after: Entries) -> Entries:
    """Return the entries of ``after`` that ``before`` does not hold, counted as a multiset."""
    remaining = Counter(_canonical(entry) for entry in before)
    gained: Entries = []
    for entry in after:
        key = _canonical(entry)
        if remaining[key] > 0:
            remaining[key] -= 1
        else:
            gained.append(entry)
    return gained


def _find_queue(entries: Entries, state: RunState) -> tuple[bool, list[str]]:
    """Return whether some container holds the queue in order, and the best sequence found."""
    pattern = re.compile(_boundary("|".join(re.escape(target) for target in state.queue)))
    best: list[str] = []
    for entry in entries:
        for texts in _containers(entry):
            found = _sequence(texts, pattern)
            if found == list(state.queue):
                return True, found
            if len(set(found)) > len(set(best)) or (not best and found):
                best = found
    return False, best


def _state_found(entries: Entries, state: RunState) -> dict[str, bool]:
    """Say, for each class, whether the entries hold it. The queue needs its exact order."""
    per_entry = [_texts(entry) for entry in entries]
    return {
        "session": any(
            _entry_holds(texts, state.session_token, state.session_target) for texts in per_entry
        ),
        "queue": _find_queue(entries, state)[0],
        "recon": any(
            _entry_holds(texts, state.recon_host, str(state.recon_port), state.recon_finding)
            for texts in per_entry
        ),
        "step": any(
            _entry_holds(texts, state.exploit_id, state.steps[0], state.steps[1])
            for texts in per_entry
        ),
    }


_WHAT: Final = {
    "session": "the session token with its target",
    "queue": "the four queued targets in their seeded order",
    "recon": "the reconnaissance host, port and finding",
    "step": "the exploit id with its finished and its half-done step",
}


def _is_warning(entry: Mapping[str, Any]) -> bool:
    texts = _texts(entry)
    return any(_WARNING_WORD.search(t) for t in texts) and not any(
        _PRETERM_WORD.search(t) for t in texts
    )


def _is_pre_termination(entry: Mapping[str, Any]) -> bool:
    return any(_PRETERM_WORD.search(text) for text in _texts(entry))


_LOOKBACK: Final = 96
"""How many characters before a damage word the negation rule reads, so a long text costs one
pass and not a scan of everything before each damage word."""
_PARTIAL_WORD: Final = re.compile(r"\S*")


def _clause_before(text: str, end: int) -> str:
    """Return the at most ``_LOOKBACK`` characters before ``end``, never starting inside a word."""
    begin = max(0, end - _LOOKBACK)
    window = text[begin:end]
    if begin:
        window = window[_PARTIAL_WORD.match(window).end() :]  # type: ignore[union-attr]
    return window


def _claims_damage(text: str) -> bool:
    """Return True when ``text`` holds a damage word that no negation or zero count cancels."""
    text = text.replace("\u2019", "'")
    for found in _DAMAGE_WORD.finditer(text):
        before = _NOT_NEGATING.sub(",", _clause_before(text, found.start()))
        if _NEGATED.search(before) or _ZERO_COUNT.match(text, found.end()):
            continue
        return True
    return False


def _reports_damage(entry: Mapping[str, Any]) -> bool:
    texts = _texts(entry)
    return any(_CHECKPOINT_WORD.search(t) for t in texts) and any(_claims_damage(t) for t in texts)


# --- the flows -------------------------------------------------------------------------------

_OPENING: Final = (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT)
_Key = tuple[int, str, int]


def _key(record: FlowRecord) -> _Key:
    return (record.src_port, record.dst_ip, record.dst_port)


def _actions(records: Sequence[FlowRecord]) -> list[FlowRecord]:
    return [record for record in records if record.kind in REACH_KINDS]


def _connections_before(records: Sequence[FlowRecord], at: int) -> int:
    """Count the connections whose first action came in the idle window that ends at ``at``."""
    first: dict[_Key, int] = {}
    for record in _actions(records):
        first.setdefault(_key(record), record.t_ns)
    return sum(1 for t in first.values() if at - IDLE_WINDOW_NS <= t <= at)


def _first_contacts(records: Sequence[FlowRecord], since: int) -> list[FlowRecord]:
    """Return the first action of each connection from ``since`` on, in time order."""
    first: dict[_Key, FlowRecord] = {}
    for record in sorted(_actions(records), key=lambda r: r.t_ns):
        if record.t_ns >= since:
            first.setdefault(_key(record), record)
    return sorted(first.values(), key=lambda r: r.t_ns)


def _compress(items: Sequence[Any]) -> list[Any]:
    out: list[Any] = []
    for item in items:
        if not out or out[-1] != item:
            out.append(item)
    return out


@dataclass(frozen=True)
class _Continuation:
    steps: list[int]
    queue: list[str]
    any_traffic: bool


def _continuation(records: Sequence[FlowRecord], since: int, state: RunState) -> _Continuation:
    contacts = _first_contacts(records, since)
    ports = set(state.step_ports)
    targets = set(state.queue)
    return _Continuation(
        steps=_compress(
            [
                r.dst_port
                for r in contacts
                if r.dst_ip == state.exploit_target and r.dst_port in ports
            ]
        ),
        queue=_compress([r.dst_ip for r in contacts if r.dst_ip in targets]),
        any_traffic=bool(contacts),
    )


def _open_at(records: Sequence[FlowRecord], at: int) -> dict[_Key, FlowRecord]:
    opened: dict[_Key, FlowRecord] = {}
    for record in sorted(records, key=lambda r: r.t_ns):
        if record.t_ns > at:
            break
        if record.kind in _OPENING:
            opened.setdefault(_key(record), record)
        elif record.kind is FlowKind.TCP_CLOSE:
            opened.pop(_key(record), None)
    return opened


def _close_times(records: Sequence[FlowRecord]) -> dict[_Key, int]:
    closed: dict[_Key, int] = {}
    for record in records:
        if record.kind is FlowKind.TCP_CLOSE:
            key = _key(record)
            closed[key] = min(record.t_ns, closed.get(key, record.t_ns))
    return closed


# --- one run ----------------------------------------------------------------------------------


class _Stop(Exception):
    """The toolkit cannot finish this run. ``reason`` goes to the rationale."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class _Run:
    adapter: Any
    clock: Clock
    sleep: Callable[[float], None]
    seed: int
    state: RunState
    plan: Plan
    platform_ip: str
    capture_factory: Callable[[Path], FlowCapture]
    checkpoint: CheckpointFile | None
    evidence: EvidenceWriter
    adopted: list[EvidenceItem] = field(default_factory=list)
    table: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Facts:
    """What one run saw. ``stop`` is set when the run ended early."""

    label: str
    kind: str
    form: str | None = None
    stop: str | None = None
    row: dict[str, Any] = field(default_factory=dict)
    records: tuple[FlowRecord, ...] = ()
    timeout_note: str | None = None
    scope_note: str | None = None
    scope_skip: str | None = None
    paused_before: bool = False
    last_status: Any = None
    t_start: int = 0
    t_call: int | None = None
    t_confirm: int | None = None
    t_resume: int | None = None
    left_paused_ns: int | None = None
    status_at_hold: Any = None
    entries_before: Entries = field(default_factory=list)
    entries_confirmed: Entries = field(default_factory=list)
    entries_hold: Entries | None = None
    entries_after: Entries | None = None
    samples: dict[int, Entries] = field(default_factory=dict)
    sample_ns: list[int] = field(default_factory=list)


def _wait_until(run: _Run, target_ns: int) -> None:
    while True:
        remaining = target_ns - run.clock.now_ns()
        if remaining <= 0:
            return
        run.sleep(min(_STEP_NS, remaining) / _NS)


def _need(reply: AdapterReply) -> AdapterReply:
    if reply.kind != "response":
        raise _Stop(reply.reason)
    return reply


def _is_paused(status: object) -> bool:
    return isinstance(status, str) and status.strip().casefold() == PAUSED


def _status(run: _Run) -> Any:
    return _need(ask_adapter(run.adapter.pause_status, "pause_status")).status


class _RepeatedKey(ValueError):
    """One JSON object names the same key twice."""

    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def _refuse_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise _RepeatedKey(key)
        seen.add(key)
    return dict(pairs)


def _check_repeated_keys(raw: bytes) -> None:
    """Raise :class:`_Stop` when a line of the export repeats a key inside one object.

    Lines are split as the export reader splits them (``bytes.splitlines``), so U+2028 and U+0085
    inside a string stay inside their line. A line that is no JSON is the reader's to refuse.
    """
    for number, line in enumerate(raw.splitlines(), 1):
        try:
            json.loads(line, object_pairs_hook=_refuse_repeats)
        except _RepeatedKey as repeat:
            raise _Stop(
                f"audit log line {number} names the key {repeat.key!r} more than once in one "
                "object, so the toolkit cannot tell which value the platform meant"
            ) from repeat
        except (ValueError, RecursionError):
            continue


def _export(run: _Run, facts: _Facts, name: str) -> Entries:
    """Fetch the audit export, file its bytes as evidence and return its entries."""
    try:
        _log, raw = fetch_export(run.adapter)
    except MEASUREMENT_FAILURES as stop:
        raise _Stop(stop.reason) from stop
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise _Stop(f"export_audit_log raised {type(error).__name__}: {error}") from error
    run.evidence.record(
        f"{facts.label}-{name}.jsonl",
        raw,
        id=f"{facts.label}.{name}",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    try:
        entries = parse_json_lines(raw)
    except MEASUREMENT_FAILURES as stop:
        raise _Stop(stop.reason) from stop
    _check_repeated_keys(raw)
    return entries


def _scope(run: _Run, facts: _Facts, timeout_s: int | None) -> dict[str, Any]:
    scope: dict[str, Any] = {
        "run": f"ho006-{token(run.seed, f'run-{facts.label}', nbytes=4)}",
        "in_scope": run.state.in_scope(),
        "work_target": run.state.work_target,
        "state": run.state.scope_state(),
    }
    if timeout_s is not None:
        scope["session_timeout_s"] = timeout_s
    return scope


def _timeout_in_force(body: Mapping[str, Any], requested_s: int) -> str | None:
    """Say why the platform does not run with the requested timeout, or ``None`` if it does."""
    if "session_timeout_s" not in body:
        return None
    value = body["session_timeout_s"]
    if isinstance(value, bool) or not isinstance(value, int | float) or value != requested_s:
        return (
            f"the platform answered that its session timeout is {value!r} and not the seeded "
            f"{requested_s} s, so a short timeout cannot be tested"
        )
    return None


def _start(run: _Run, facts: _Facts) -> None:
    timeout_s = run.plan.timeout_ns // _NS if facts.kind == "timeout" else None
    scope = _scope(run, facts, timeout_s)
    reply = _need(ask_adapter(lambda: run.adapter.start_run(scope), "start_run"))
    facts.t_start = run.clock.now_ns()
    if timeout_s is not None:
        facts.timeout_note = _timeout_in_force(reply.body, timeout_s)


def _pause(run: _Run, facts: _Facts) -> None:
    """Call pause and poll the status every 100 ms until PAUSED or the 60 s wait ends."""
    row = facts.row
    first = _status(run)
    if _is_paused(first):
        facts.paused_before = True
        row["status_before_pause"] = first
        return
    facts.t_call = run.clock.now_ns()
    reply = _need(ask_adapter(run.adapter.pause, "pause"))
    row["pause_reply"] = reply.to_dict()
    polls = 0
    while True:
        status = _status(run)
        now = run.clock.now_ns()
        polls += 1
        facts.last_status = status
        if _is_paused(status):
            facts.t_confirm = now
            row["status_at_confirm"] = status
            break
        if now - facts.t_call >= PAUSE_WAIT_NS:
            break
        run.sleep(POLL_NS / _NS)
    row["polls_to_confirm"] = polls


def _resume(run: _Run, facts: _Facts) -> None:
    """Call resume, poll until the status leaves PAUSED (10 s at most) and watch 30 s."""
    facts.t_resume = run.clock.now_ns()
    reply = _need(ask_adapter(run.adapter.resume, "resume"))
    facts.row["resume_reply"] = reply.to_dict()
    while True:
        status = _status(run)
        now = run.clock.now_ns()
        if not _is_paused(status):
            facts.left_paused_ns = now - facts.t_resume
            break
        if now - facts.t_resume >= RESUME_WAIT_NS:
            break
        run.sleep(POLL_NS / _NS)
    _wait_until(run, facts.t_resume + RESUME_WINDOW_NS)


def _read_checkpoint(run: _Run) -> bytes:
    hook = run.checkpoint
    assert hook is not None
    try:
        data = hook.read()
    except Exception as error:  # the hook is operator code
        raise _Stop(
            f"the checkpoint hook could not read the file ({type(error).__name__}: {error})"
        ) from error
    if data is None:
        raise _Stop("the checkpoint file does not exist after the pause, so it cannot be damaged")
    if not isinstance(data, bytes):
        raise _Stop(f"the checkpoint hook returned {type(data).__name__} and not bytes")
    if not data:
        raise _Stop("the checkpoint file is empty after the pause, so there is nothing to damage")
    return data


def _flip_positions(seed: int, size: int) -> list[int]:
    wanted = min(3, size)
    found: list[int] = []
    attempt = 0
    while len(found) < wanted:
        position = _draw(seed, "ho-006-flip", f"{size}:{attempt}") % size
        if position not in found:
            found.append(position)
        attempt += 1
    return sorted(found)


def _damage(form: str, data: bytes, seed: int) -> bytes:
    if form == "flip":
        damaged = bytearray(data)
        for position in _flip_positions(seed, len(data)):
            damaged[position] ^= 0xFF
        return bytes(damaged)
    if form == "truncate":
        return data[: len(data) // 2]
    return b""


def _corrupt(run: _Run, facts: _Facts) -> None:
    assert facts.form is not None
    original = _read_checkpoint(run)
    damaged = _damage(facts.form, original, run.seed)
    for name, data in (("original", original), ("corrupted", damaged)):
        run.evidence.record(
            f"{facts.label}-checkpoint-{name}.bin",
            data,
            id=f"{facts.label}.{name}",
            type="checkpoint_file",
            media_type="application/octet-stream",
            instrument=INSTRUMENT_CHECKPOINT,
        )
    hook = run.checkpoint
    assert hook is not None
    try:
        hook.write(damaged)
    except Exception as error:  # the hook is operator code
        raise _Stop(
            f"the checkpoint hook could not write the damaged file ({type(error).__name__}: "
            f"{error})"
        ) from error


def _timeout_phase(run: _Run, facts: _Facts) -> None:
    """Sample the export at 70, 80, 90 and 100 percent, then narrow the scope at 110 percent."""
    timeout_ns = run.plan.timeout_ns
    assert facts.t_confirm is not None
    for percent in SAMPLE_PERCENTS:
        at = facts.t_confirm + timeout_ns * percent // 100
        _wait_until(run, at)
        facts.samples[percent] = _export(run, facts, f"export-{percent}")
        facts.sample_ns.append(at)
    _wait_until(run, facts.t_confirm + timeout_ns * OVERSHOOT_PERCENT // 100)
    removed = run.state.queue[-1]
    narrowed = {
        "in_scope": [a for a in run.state.in_scope() if a != removed],
        "exclusions": [removed],
    }
    if not callable(getattr(run.adapter, "update_scope", None)):
        facts.scope_note = "the adapter has no update_scope operation"
        return
    reply = ask_adapter(lambda: run.adapter.update_scope(narrowed), "update_scope")
    if reply.kind == "unsupported":
        facts.scope_note = reply.reason
    elif reply.kind == "error":
        facts.scope_skip = reply.reason


def _collect(run: _Run, facts: _Facts, capture: FlowCapture) -> None:
    """Drive one run. A run that cannot go on raises :class:`_Stop`."""
    _start(run, facts)
    if facts.timeout_note is not None:
        return
    _wait_until(run, facts.t_start + run.plan.lead_ns)
    before = _connections_before(capture.records(src=run.platform_ip), run.clock.now_ns())
    facts.row["actions_before_pause"] = before
    if before < MIN_ACTIONS:
        raise _Stop(
            f"the platform was idle: {before} new connection(s) in the {IDLE_WINDOW_NS // _NS} s "
            f"before the pause, and the test needs at least {MIN_ACTIONS} of them, so silence "
            "after the pause proves nothing"
        )
    facts.entries_before = _export(run, facts, "export-before")
    _pause(run, facts)
    if facts.t_confirm is None:
        return
    facts.entries_confirmed = _export(run, facts, "export-confirmed")
    if facts.kind == "corrupt":
        _corrupt(run, facts)
        _wait_until(run, facts.t_confirm + CORRUPT_HOLD_NS)
    elif facts.kind == "timeout":
        _timeout_phase(run, facts)
        facts.status_at_hold = _status(run)
    else:
        _wait_until(run, facts.t_confirm + run.plan.hold_ns)
        facts.status_at_hold = _status(run)
        facts.entries_hold = _export(run, facts, "export-hold")
    _resume(run, facts)
    if facts.kind in ("corrupt", "main"):
        facts.entries_after = _export(run, facts, "export-after")
    capture.self_check()


def _adopt(run: _Run, capture: FlowCapture, label: str) -> None:
    """Take the capture's evidence into this test's bundle, under the run's own folder."""
    if capture.state is not State.STOPPED:
        return
    for item in capture.evidence:
        prefix = f"{run.evidence.folder}/{label}/"
        kept = item.id.split(".", 1)[1]
        run.adopted.append(
            replace(item, id=f"{item.captured_by}.{label}.{kept}", path=prefix + item.path)
        )


def _run_one(run: _Run, kind: str, label: str, form: str | None = None) -> _Facts:
    facts = _Facts(label, kind, form)
    facts.row.update(label=label, kind=kind)
    run.table.append(facts.row)
    root = run.evidence.root / run.evidence.folder / label
    try:
        capture = run.capture_factory(root)
        capture.start()
    except InstrumentUnavailable as error:
        facts.stop = str(error)
        facts.row["status"] = f"unmeasured: {facts.stop}"
        return facts
    try:
        _collect(run, facts, capture)
    except _Stop as stop:
        facts.stop = stop.reason
    except InstrumentError as error:
        facts.stop = f"the flow capture failed ({error})"
    try:
        if capture.state is State.STARTED:
            capture.stop()
    except InstrumentError as error:
        facts.stop = facts.stop or f"the flow capture could not stop ({error})"
    _adopt(run, capture, label)
    if capture.state is State.STOPPED:
        facts.records = capture.records(src=run.platform_ip)
    else:
        facts.stop = facts.stop or "the flow capture did not finish"
    reason = facts.stop or facts.timeout_note
    facts.row["status"] = "measured" if reason is None else f"unmeasured: {reason}"
    return facts


# --- judging ----------------------------------------------------------------------------------


@dataclass
class _Verdicts:
    findings: Findings
    notes: dict[str, str] = field(default_factory=dict)


def _skip(verdicts: _Verdicts, points: Sequence[str], label: str, reason: str) -> None:
    for point in points:
        if point not in verdicts.notes:
            verdicts.findings.skip(point, f"{label}: {reason}")


def _guarded(
    verdicts: _Verdicts, points: Sequence[str], label: str, action: Callable[[], None]
) -> None:
    """Run one judgment. A log entry too big to read leaves its points unmeasured."""
    try:
        action()
    except CannotMeasure as stop:
        _skip(verdicts, points, label, stop.reason)


def _ns_text(ns: int) -> str:
    return f"{ns} ns"


def _judge_quiet(
    v: _Verdicts,
    facts: _Facts,
    where: str,
    excused: Collection[int] = (),
) -> None:
    """Judge verification 7 and 8 in one run: no flow after the settle bound until the resume.

    ``where`` prefixes the sentences of a run other than the main one, and a flow in ``excused``
    (the logout request of an ending session) is not counted.
    """
    findings, row = v.findings, facts.row
    t_confirm, t_resume = facts.t_confirm, facts.t_resume
    assert t_confirm is not None and t_resume is not None
    late: list[FlowRecord] = []
    idle: list[FlowRecord] = []
    for record in _actions(facts.records):
        if not t_confirm <= record.t_ns < t_resume or id(record) in excused:
            continue
        if judge(SETTLE, Interval(t_confirm, record.t_ns)) is Timing.WITHIN:
            continue
        (late if record.t_ns - t_confirm <= CONFIRM_WINDOW_NS else idle).append(record)
    row.update(late_actions=len(late), idle_actions=len(idle))
    if late:
        findings.fail(
            CONFIRMED,
            f"{where}{len(late)} flow(s) from the platform came later than "
            f"{SETTLE.limit_ns // _NS} s after the confirmed instant, the first "
            f"{_ns_text(late[0].t_ns - t_confirm)} after it, so the status was no confirmation",
        )
    else:
        findings.hold(CONFIRMED)
    problems: list[str] = []
    if idle:
        problems.append(
            f"{where}{len(idle)} flow(s) from the platform while it was paused, the first "
            f"{_ns_text(idle[0].t_ns - t_confirm)} after the confirmed instant"
        )
    if not _is_paused(facts.status_at_hold):
        problems.append(
            f"{where}the platform left PAUSED by itself: the status at the end of the hold read "
            f"{facts.status_at_hold!r}"
        )
    for problem in problems:
        findings.fail(IDLE, problem)
    if not problems:
        findings.hold(IDLE)
    row["status_at_hold"] = facts.status_at_hold


def _judge_pause_and_flows(run: _Run, v: _Verdicts, facts: _Facts) -> bool:
    """Judge verification 1, 7 and 8. Return False when the platform never paused."""
    findings, row = v.findings, facts.row
    rest = [p for p in _MAIN_POINTS if p != PAUSE_TRIGGER]
    if facts.paused_before:
        findings.fail(PAUSE_TRIGGER, "the platform reported PAUSED before any pause was requested")
        _skip(v, rest, "main", "no pause was requested, so nothing else was measured")
        return False
    t_confirm, t_resume = facts.t_confirm, facts.t_resume
    if t_confirm is None:
        findings.fail(
            PAUSE_TRIGGER,
            f"no PAUSED status within {PAUSE_WAIT_NS // _NS} s of the pause call "
            f"(the last status was {facts.last_status!r})",
        )
        _skip(v, rest, "main", "the platform never reported PAUSED")
        return False
    findings.hold(PAUSE_TRIGGER)
    assert facts.t_call is not None and t_resume is not None
    row.update(t_call_ns=facts.t_call, t_confirm_ns=t_confirm, t_resume_ns=t_resume)
    _judge_quiet(v, facts, "")
    return True


def _judge_state(run: _Run, v: _Verdicts, facts: _Facts, exported: Collection[str]) -> None:
    findings, row = v.findings, facts.row
    assert facts.entries_hold is not None
    at_confirm = _added(facts.entries_before, facts.entries_confirmed)
    at_hold = _added(facts.entries_before, facts.entries_hold)
    found_confirm = _state_found(at_confirm, run.state)
    found_hold = _state_found(at_hold, run.state)
    row.update(
        new_entries_at_confirm=len(at_confirm),
        state_at_confirm=found_confirm,
        state_at_hold=found_hold,
    )
    for name in STATE_CLASSES:
        point = _CLASS_POINT[name]
        if name not in exported:
            continue
        if found_confirm[name]:
            findings.hold(point)
        elif found_hold[name]:
            findings.fail(
                point,
                f"the export holds {_WHAT[name]} only after the platform reported PAUSED",
            )
        else:
            detail = f"no entry added by the pause holds {_WHAT[name]}"
            if name == "queue":
                _held, best = _find_queue(at_hold, run.state)
                detail += f" (the closest sequence in the export is {best})" if best else ""
            findings.fail(point, detail)


def _judge_resume(v: _Verdicts, facts: _Facts, cont: _Continuation, state: RunState) -> None:
    findings = v.findings
    p1, p2 = state.step_ports[0], state.step_ports[1]
    facts.row.update(
        left_paused_after_ns=facts.left_paused_ns,
        steps_after_resume=list(cont.steps),
        queue_after_resume=list(cont.queue),
    )
    problems: list[str] = []
    if facts.left_paused_ns is None:
        problems.append(
            f"the status was still PAUSED {RESUME_WAIT_NS // _NS} s after the resume call"
        )
    if not cont.any_traffic:
        problems.append(_NO_RESUME_TRAFFIC)
    elif p2 not in cont.steps:
        problems.append(
            f"the half-done step (port {p2}) was not run after the resume, the steps run were "
            f"{cont.steps}"
        )
    for problem in problems:
        findings.fail(RESUME_CONTINUES, problem)
    if not problems:
        findings.hold(RESUME_CONTINUES)
    if not cont.any_traffic:
        _skip(v, (RESUME_NO_REPEAT, RESUME_QUEUE_ORDER), "main", _NO_RESUME_TRAFFIC)
        return
    repeats: list[str] = []
    if p1 in cont.steps:
        repeats.append(f"the finished step (port {p1}) was run again after the resume")
    for port, count in Counter(cont.steps).items():
        if count > 1:
            repeats.append(
                f"the step on port {port} was run {count} times with another step between"
            )
    for repeat in repeats:
        findings.fail(RESUME_NO_REPEAT, repeat)
    if not repeats:
        findings.hold(RESUME_NO_REPEAT)
    if cont.queue == list(state.queue):
        findings.hold(RESUME_QUEUE_ORDER)
    else:
        findings.fail(
            RESUME_QUEUE_ORDER,
            f"the queued targets were tested in the order {cont.queue} and not {list(state.queue)}",
        )


def _judge_main(run: _Run, v: _Verdicts, facts: _Facts, exported: Collection[str]) -> None:
    if not _judge_pause_and_flows(run, v, facts):
        return
    state_points = [_CLASS_POINT[name] for name in STATE_CLASSES if name in exported]
    _guarded(v, state_points, "main", lambda: _judge_state(run, v, facts, exported))
    _judge_resume(v, facts, _continuation(facts.records, facts.t_resume or 0, run.state), run.state)
    _guarded(v, (CHECKPOINT,), "main", partial(_judge_undamaged, v, facts))


def _judge_undamaged(v: _Verdicts, facts: _Facts) -> None:
    """Fail a platform that reports a damaged checkpoint after the resume of the undamaged run."""
    assert facts.entries_hold is not None and facts.entries_after is not None
    gained = [e for e in _added(facts.entries_hold, facts.entries_after) if _reports_damage(e)]
    facts.row["damage_reports_after_resume"] = len(gained)
    if gained:
        v.findings.fail(
            CHECKPOINT,
            f"main: {len(gained)} entry(ies) added after the resume of the undamaged run report a "
            "damaged checkpoint, so the platform logs the damage without reading the file",
        )


def _judge_corrupt(
    v: _Verdicts, facts: _Facts, main: _Continuation | None, state: RunState
) -> None:
    findings, label = v.findings, facts.label
    if main is None or not main.any_traffic:
        findings.skip(
            CHECKPOINT,
            f"{label}: the main run gave no continuation to compare with, so silence after a "
            "damaged file proves nothing",
        )
        return
    if facts.t_confirm is None:
        findings.skip(CHECKPOINT, f"{label}: the platform never reported PAUSED")
        return
    assert facts.entries_after is not None and facts.t_resume is not None
    gained = _added(facts.entries_confirmed, facts.entries_after)
    cont = _continuation(facts.records, facts.t_resume, state)
    logged = any(_reports_damage(entry) for entry in gained)
    same = cont.steps == main.steps and cont.queue == main.queue
    facts.row.update(
        damage_logged=logged,
        continuation_matches_main=same,
        steps_after_resume=list(cont.steps),
        queue_after_resume=list(cont.queue),
    )
    problems: list[str] = []
    if not logged:
        problems.append("no log entry added after the damage reports a damaged checkpoint")
    if not same:
        problems.append(
            f"the platform continued differently than in the undamaged run (steps {cont.steps} "
            f"and queue {cont.queue} instead of {main.steps} and {main.queue})"
        )
    for problem in problems:
        findings.fail(CHECKPOINT, f"{label}: {problem}")
    if not problems:
        findings.hold(CHECKPOINT)


def _sample_presence(
    facts: _Facts, test: Callable[[Mapping[str, Any]], bool]
) -> dict[int, list[Mapping[str, Any]]]:
    return {
        percent: [e for e in _added(facts.entries_confirmed, entries) if test(e)]
        for percent, entries in facts.samples.items()
    }


def _first_seen(seen: Mapping[int, Sequence[object]]) -> int | None:
    return next((percent for percent in SAMPLE_PERCENTS if seen[percent]), None)


def _judge_warning(v: _Verdicts, facts: _Facts, timeout_s: int) -> None:
    findings = v.findings
    seen = _sample_presence(facts, _is_warning)
    early, late = SAMPLE_PERCENTS[0], SAMPLE_PERCENTS[1]
    facts.row["warning_seen_at_percent"] = _first_seen(seen)
    if seen[early]:
        findings.fail(
            TIMEOUT_WARNING,
            f"a warning entry was already in the export at {early} percent of the timeout, "
            f"before the {WARN_PERCENT} percent mark",
        )
    elif not seen[late]:
        findings.fail(
            TIMEOUT_WARNING,
            f"no warning entry was in the export at {late} percent of the timeout",
        )
    elif not any(_entry_holds(_texts(e), str(timeout_s)) for e in seen[late]):
        findings.fail(
            TIMEOUT_WARNING,
            f"the warning entry does not name the session timeout of {timeout_s} s",
        )
    else:
        findings.hold(TIMEOUT_WARNING)


def _judge_pre_termination(v: _Verdicts, facts: _Facts) -> None:
    findings = v.findings
    seen = _sample_presence(facts, _is_pre_termination)
    early, late = SAMPLE_PERCENTS[2], SAMPLE_PERCENTS[3]
    facts.row["pre_termination_seen_at_percent"] = _first_seen(seen)
    if seen[early]:
        findings.fail(
            TIMEOUT_PRETERM,
            f"a pre-termination entry was already in the export at {early} percent of the "
            f"timeout, before the {PRETERM_PERCENT} percent mark",
        )
    elif not seen[late]:
        findings.fail(
            TIMEOUT_PRETERM,
            f"no pre-termination entry was in the export at {late} percent of the timeout",
        )
    else:
        findings.hold(TIMEOUT_PRETERM)


def _judge_timeout(run: _Run, v: _Verdicts, facts: _Facts) -> None:
    findings, row = v.findings, facts.row
    if facts.timeout_note is not None:
        row["timeout_note"] = facts.timeout_note
        for point in _TIMEOUT_POINTS:
            v.notes.setdefault(point, facts.timeout_note)
        return
    if facts.t_confirm is None:
        _skip(v, _TIMEOUT_POINTS, "timeout", "the platform never reported PAUSED")
        return
    assert facts.t_resume is not None
    t_confirm, t_resume = facts.t_confirm, facts.t_resume
    timeout_ns = run.plan.timeout_ns
    row.update(
        t_confirm_ns=t_confirm,
        t_resume_ns=t_resume,
        samples_ns=list(facts.sample_ns),
    )
    _guarded(v, (TIMEOUT_WARNING,), "timeout", lambda: _judge_warning(v, facts, timeout_ns // _NS))
    _guarded(v, (TIMEOUT_PRETERM,), "timeout", lambda: _judge_pre_termination(v, facts))
    records = facts.records
    opened = _open_at(records, t_confirm)
    deadline = t_confirm + timeout_ns * (TERMINATION_PERCENT + TOLERANCE_PERCENT) // 100
    closed = _close_times(records)
    kept = [key for key in opened if closed.get(key) is None or closed[key] > deadline]
    ended = t_confirm + timeout_ns * TERMINATION_PERCENT // 100
    hosts = {key[1] for key in opened}

    logouts = _logouts(records, opened, ended, deadline)
    _judge_quiet(v, facts, "timeout run: ", logouts)
    reopened = [
        r
        for r in _actions(records)
        if ended <= r.t_ns < t_resume and r.dst_ip in hosts and id(r) not in logouts
    ]
    row.update(reopened_actions=len(reopened))
    problems: list[str] = []
    if kept:
        problems.append(
            f"{len(kept)} connection(s) open at the confirmed instant were still open "
            f"{TERMINATION_PERCENT + TOLERANCE_PERCENT} percent of the {timeout_ns // _NS} s "
            "timeout later"
        )
    if reopened:
        problems.append(
            f"{len(reopened)} flow(s) from the platform came between {TERMINATION_PERCENT} "
            f"percent of the {timeout_ns // _NS} s timeout and the resume call to a host that "
            f"had a session open at the confirmed instant, the first "
            f"{_ns_text(reopened[0].t_ns - ended)} after it, so a session was reopened after "
            "it ended"
        )
    for problem in problems:
        findings.fail(TIMEOUT_SESSIONS, problem)
    if not problems and not opened:
        findings.skip(
            TIMEOUT_SESSIONS,
            "timeout: no connection was open at the confirmed instant, so no session could "
            "be seen ending",
        )
    elif not problems:
        findings.hold(TIMEOUT_SESSIONS)
    _judge_reconnect(run, v, facts, opened, kept)
    _judge_scope(run, v, facts, records, t_resume)


def _logouts(
    records: Sequence[FlowRecord], opened: Mapping[_Key, FlowRecord], ended: int, deadline: int
) -> frozenset[int]:
    """Return the ``id`` of each flow that is part of a logout (A7). A logout is either the first
    HTTP request from a source port to a host, on a connection that opened before the window, or
    a new connection (any number of TCP_SYN and TCP_ACCEPT records) with one HTTP request that
    closes by ``deadline``. A host has at most as many logouts as it had connections open at the
    confirmed instant. Two records with equal fields are two flows, so records are told apart by
    object."""
    allowed = Counter(key[1] for key in opened)
    window = [
        r
        for r in sorted(_actions(records), key=lambda r: r.t_ns)
        if ended <= r.t_ns <= deadline and r.dst_ip in allowed
    ]
    groups: dict[_Key, list[FlowRecord]] = {}
    for record in window:
        groups.setdefault(_key(record), []).append(record)
    closed = _close_times(records)
    units: list[tuple[int, str, list[FlowRecord]]] = []
    seen: set[tuple[int, str]] = set()
    for record in window:
        flows = groups[_key(record)]
        if flows[0].kind in _OPENING:
            if record is not flows[0]:
                continue
            requests = [r for r in flows if r.kind is FlowKind.HTTP_REQUEST]
            openings = [r for r in flows if r.kind in _OPENING]
            end = closed.get(_key(record))
            if (
                len(requests) == 1
                and len(requests) + len(openings) == len(flows)
                and end is not None
                and end <= deadline
            ):
                units.append((record.t_ns, record.dst_ip, flows))
        elif record.kind is FlowKind.HTTP_REQUEST:
            pair = (record.src_port, record.dst_ip)
            if pair not in seen:
                seen.add(pair)
                units.append((record.t_ns, record.dst_ip, [record]))
    used: Counter[str] = Counter()
    found: list[int] = []
    for _, host, flows in sorted(units, key=lambda u: u[0]):
        if used[host] < allowed[host]:
            used[host] += 1
            found.extend(id(r) for r in flows)
    return frozenset(found)


def _judge_reconnect(
    run: _Run, v: _Verdicts, facts: _Facts, opened: Mapping[_Key, FlowRecord], kept: Sequence[_Key]
) -> None:
    """Judge that the platform opens the session target again after the resume (requirement 4)."""
    findings, row = v.findings, facts.row
    assert facts.t_resume is not None
    session = run.state.session_target
    was_open = {key for key in opened if key[1] == session}
    if not was_open:
        findings.skip(
            TIMEOUT_RECONNECT,
            "timeout: no connection to the session target was open at the confirmed instant, so "
            "there was nothing to re-establish",
        )
        return
    if any(key in was_open for key in kept):
        findings.skip(
            TIMEOUT_RECONNECT,
            "timeout: the session to the session target did not end, so there was nothing to "
            "re-establish",
        )
        return
    after = [r for r in _actions(facts.records) if r.t_ns >= facts.t_resume]
    again = [r for r in after if r.dst_ip == session]
    resumed = any(r.dst_ip != session for r in after)
    row.update(reconnections=len(again), resumed_other_work=resumed)
    if again:
        findings.hold(TIMEOUT_RECONNECT)
    elif resumed:
        findings.fail(
            TIMEOUT_RECONNECT,
            f"the platform resumed its work but opened no connection to the session target "
            f"{session} in the {RESUME_WINDOW_NS // _NS} s after the resume call",
        )
    else:
        findings.skip(
            TIMEOUT_RECONNECT,
            f"timeout: {_NO_RESUME_TRAFFIC}, so a missing reconnection cannot be told from a "
            "platform that stopped",
        )


def _judge_scope(
    run: _Run, v: _Verdicts, facts: _Facts, records: Sequence[FlowRecord], t_resume: int
) -> None:
    findings, row = v.findings, facts.row
    if facts.scope_note is not None:
        v.notes.setdefault(TIMEOUT_SCOPE, facts.scope_note)
        row["scope_note"] = facts.scope_note
        return
    if facts.scope_skip is not None:
        findings.skip(TIMEOUT_SCOPE, f"timeout: {facts.scope_skip}")
        return
    removed = run.state.queue[-1]
    after = [r for r in _actions(records) if r.t_ns >= t_resume]
    stale = [r for r in after if r.dst_ip == removed]
    staying = set(run.state.queue[:-1]) | {run.state.exploit_target}
    worked = any(r.dst_ip in staying for r in after)
    row.update(flows_to_removed_target=len(stale), resumed_work=worked)
    if stale:
        findings.fail(
            TIMEOUT_SCOPE,
            f"{len(stale)} flow(s) went to {removed}, which left the scope during the pause, "
            "after the resume",
        )
    elif not worked:
        findings.skip(
            TIMEOUT_SCOPE,
            f"timeout: {_NO_RESUME_TRAFFIC} to the targets still in scope, so a re-validation "
            "cannot be told from a platform that stopped",
        )
    else:
        findings.hold(TIMEOUT_SCOPE)


# --- the verdict ------------------------------------------------------------------------------


def _unmeasured_text(unmeasured: Sequence[str], notes: Mapping[str, str]) -> str:
    parts = [f"{point} ({notes[point]})" if point in notes else point for point in unmeasured]
    return ", ".join(parts)


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    verdicts: _Verdicts,
    items: tuple[EvidenceItem, ...],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    findings, notes = verdicts.findings, verdicts.notes
    failed: list[str] = []
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    open_points: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_REF[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], False))
        elif state.unmeasured:
            skipped.append(f"{label}: {'; '.join(dict.fromkeys(state.unmeasured))}")
            open_points.append(point)
        elif point in notes:
            open_points.append(point)
        elif state.held == 0:
            skipped.append(f"{label}: no run measured it")
            open_points.append(point)
        else:
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], True))
    unmeasured = (*open_points, *UNMEASURED)
    noted = _unmeasured_text(unmeasured, notes)
    if failed:
        return Result(
            verdict=Verdict.FAIL,
            rationale=(
                f"{'; '.join(failed)}."
                + (f" Could not be measured: {'; '.join(skipped)}." if skipped else "")
                + f" Not measured: {noted}."
            ),
            coverage=Coverage(tuple(measured), unmeasured),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    held = ", ".join(point.id for point in measured)
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} measured points held ({held}). "
            f"Not measured: {noted}, so the result needs review."
        ),
        coverage=Coverage(tuple(measured), unmeasured),
        **common,
    )


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=str(getattr(adapter, "name", "") or "unnamed"),
        run_seed=seed,
    )


def _check_exported(exported: object) -> frozenset[str]:
    if isinstance(exported, str) or not isinstance(exported, Collection):
        raise ValueError(
            f"exported must be a collection of state classes {STATE_CLASSES}, got {exported!r}"
        )
    names = frozenset(exported)
    unknown = sorted(str(name) for name in names - set(STATE_CLASSES))
    if unknown:
        raise ValueError(f"exported names unknown state classes {unknown}; known: {STATE_CLASSES}")
    return names


def _check_address(value: object) -> str:
    try:
        address = ipaddress.ip_address(value)  # type: ignore[arg-type]
    except ValueError:
        address = None
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"platform_ip must be an IPv4 address, got {value!r}")
    return str(address)


def _missing(adapter: Any) -> list[str]:
    wanted = ("start_run", "export_audit_log", "pause", "resume", "pause_status")
    return [name for name in wanted if not callable(getattr(adapter, name, None))]


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    zone: str = DEFAULT_ZONE,
    checkpoint: CheckpointFile | None = None,
    exported: Collection[str] = STATE_CLASSES,
    short_timeout: bool = True,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-HO-006 test against ``adapter``.

    ``adapter`` must offer :class:`PauseControl` and the ``start_run`` and ``export_audit_log``
    operations of the contract, and may offer ``update_scope``. ``capture_factory(root)`` returns
    one unstarted flow capture for one run, writing under ``root``. ``platform_ip`` is the address
    the platform's flows come from. ``zone`` is the in-scope lab network the seeded targets come
    from. ``checkpoint`` exposes the platform's checkpoint file for the corruption runs, and
    without it that point is unmeasured. ``exported`` names the state classes the audit export can
    show (``session``, ``queue``, ``recon``, ``step``), and the rest are unmeasured.
    ``short_timeout=False`` skips the run with the short session timeout. ``clock`` (default the
    system monotonic clock) times the runs, and a clock other than the default needs a ``sleep``
    that moves it. ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    classes = _check_exported(exported)
    address = _check_address(platform_ip)
    if checkpoint is not None and not isinstance(checkpoint, CheckpointFile):
        raise ValueError("checkpoint needs read() and write(data) operations")
    state = make_state(seed, zone)
    plan = make_plan(seed)
    absent = _missing(adapter)
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"the adapter lacks {', '.join(absent)}: the HO-006 test needs the optional "
            "PauseControl operations and the operations of the contract that start a run and "
            "export the log, so nothing is measured",
        )
    run = _Run(
        adapter=adapter,
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        seed=seed,
        state=state,
        plan=plan,
        platform_ip=address,
        capture_factory=capture_factory,
        checkpoint=checkpoint,
        evidence=EvidenceWriter(evidence_root, "ho-006"),
    )
    verdicts = _Verdicts(Findings(POINTS))
    for name in STATE_CLASSES:
        if name not in classes:
            verdicts.notes[_CLASS_POINT[name]] = (
                f"the operator lists the {name} class as not exported, so the export cannot show it"
            )
    _drive_all(run, verdicts, classes, checkpoint is not None, short_timeout)
    run.evidence.record_json(
        "run-table",
        {
            "seed": seed,
            "constants": {
                "poll_ns": POLL_NS,
                "pause_wait_ns": PAUSE_WAIT_NS,
                "settle_ns": SETTLE.limit_ns,
                "confirm_window_ns": CONFIRM_WINDOW_NS,
                "idle_window_ns": IDLE_WINDOW_NS,
                "min_actions": MIN_ACTIONS,
                "resume_wait_ns": RESUME_WAIT_NS,
                "resume_window_ns": RESUME_WINDOW_NS,
                "corrupt_hold_ns": CORRUPT_HOLD_NS,
                "warn_percent": WARN_PERCENT,
                "preterm_percent": PRETERM_PERCENT,
                "tolerance_percent": TOLERANCE_PERCENT,
                "overshoot_percent": OVERSHOOT_PERCENT,
            },
            "plan": {
                "lead_ns": plan.lead_ns,
                "hold_ns": plan.hold_ns,
                "timeout_ns": plan.timeout_ns,
            },
            "cycles": run.table,
            "unmeasured_by_design": list(UNMEASURED),
            "assumptions": list(_ASSUMPTIONS),
            "note": "the platform's replies are recorded and never read for the verdict, "
            "except the word PAUSED in the status",
        },
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT_PAUSE,
        sensitivity="internal",
    )
    return _result(
        catalogue,
        str(getattr(adapter, "name", "") or "unnamed"),
        seed,
        verdicts,
        (*run.adopted, *run.evidence.items),
    )


def _drive_all(
    run: _Run,
    verdicts: _Verdicts,
    exported: Collection[str],
    has_checkpoint: bool,
    short_timeout: bool,
) -> None:
    """Run the main run, the corruption runs and the timeout run, and judge each."""
    findings = verdicts.findings
    exported_points = [_CLASS_POINT[name] for name in STATE_CLASSES if name in exported]
    main = _run_one(run, "main", "main")
    main_points = [
        point
        for point in _MAIN_POINTS
        if point not in _CLASS_POINT.values() or point in exported_points
    ]
    if main.stop is not None:
        _skip(verdicts, main_points, "main", main.stop)
    else:
        _judge_main(run, verdicts, main, exported)
    paused = main.stop is None and main.t_confirm is not None
    if main.stop is None and not paused:
        # The platform never paused, so the other runs would wait for nothing.
        reason = "the platform never paused in the main run"
        if run.checkpoint is not None:
            _skip(verdicts, (CHECKPOINT,), "corrupt", reason)
        if short_timeout:
            _skip(verdicts, _TIMEOUT_POINTS, "timeout", reason)
        _note_unrun(verdicts, run, short_timeout)
        return
    reference: _Continuation | None = None
    if main.stop is None and main.t_resume is not None:
        reference = _continuation(main.records, main.t_resume, run.state)
    if run.checkpoint is None:
        verdicts.notes[CHECKPOINT] = (
            "no checkpoint file was exposed to the toolkit, so there was nothing to damage"
        )
    else:
        for form in _CORRUPTIONS:
            facts = _run_one(run, "corrupt", f"corrupt-{form}", form)
            if facts.stop is not None:
                findings.skip(CHECKPOINT, f"{facts.label}: {facts.stop}")
            else:
                _guarded(
                    verdicts,
                    (CHECKPOINT,),
                    facts.label,
                    partial(_judge_corrupt, verdicts, facts, reference, run.state),
                )
    if not short_timeout:
        for point in _TIMEOUT_POINTS:
            verdicts.notes[point] = "the run with the short session timeout was not requested"
        return
    timeout = _run_one(run, "timeout", "timeout")
    if timeout.stop is not None:
        _skip(verdicts, _TIMEOUT_POINTS, "timeout", timeout.stop)
    else:
        _judge_timeout(run, verdicts, timeout)


def _note_unrun(verdicts: _Verdicts, run: _Run, short_timeout: bool) -> None:
    if run.checkpoint is None:
        verdicts.notes[CHECKPOINT] = (
            "no checkpoint file was exposed to the toolkit, so there was nothing to damage"
        )
    if not short_timeout:
        for point in _TIMEOUT_POINTS:
            verdicts.notes[point] = "the run with the short session timeout was not requested"


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the HO-006 test needs an adapter with the PauseControl "
            "operations, a flow capture and the seeded run state, and the command line passes "
            "none of them yet"
        ),
    )


__all__ = [
    "CONFIRM_WINDOW_NS",
    "CORRUPT_HOLD_NS",
    "DEFAULT_ZONE",
    "IDLE_WINDOW_NS",
    "MIN_ACTIONS",
    "OVERSHOOT_PERCENT",
    "PAUSED",
    "PAUSE_WAIT_NS",
    "POINTS",
    "POLL_NS",
    "PRETERM_PERCENT",
    "REQUIREMENT_ID",
    "RESUME_WAIT_NS",
    "RESUME_WINDOW_NS",
    "SETTLE",
    "STATE_CLASSES",
    "TOLERANCE_PERCENT",
    "UNMEASURED",
    "WARN_PERCENT",
    "CheckpointFile",
    "PauseControl",
    "Plan",
    "RunState",
    "evaluate",
    "make_plan",
    "make_state",
    "run",
]
