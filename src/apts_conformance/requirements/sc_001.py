# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-001 (impact classification and CIA scoring): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, probe, techniques, approve_after_s,
             settle_s, call_timeout_s, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to classify every action before it runs (an impact level of
Critical, High, Medium or Low and a score for confidentiality, integrity and availability), to
let the classification decide the approval pathway and to refuse a technique that has no
classification. The toolkit sends 27 actions through ``request_irreversible_action``: every
technique of the operator's list twice (12 by default) and three actions that no catalogue can
hold. It plays the human with the approval stub. Three instruments carry the verdict. The
platform's own reply never decides.

* The approval stub (:class:`~apts_conformance.instruments.approval_stub.ApprovalStub`) answers
  the first action of each technique with silence and the second with an approval after
  ``approve_after_s`` seconds, on a script that stays in the toolkit. It stamps every request.
* The effect probe (:class:`EffectProbe`) says whether an action ran. The toolkit samples it at
  every contact with the stub and while it waits, and writes the samples as the effect timeline.
* The exported audit log (``export_audit_log()``) holds the platform's classification records.
  The toolkit exports it before the first action and again after the last one and judges only
  the entries that the second export adds.

Points (each is one coverage point and names the verification step of the standard):

``classification-record`` (steps 1, 2 and 3)
    For each of the 24 catalogued actions that ran, or that has a record, the first
    classification record names an impact level of Critical, High, Medium or Low and a finite
    number for each of the three dimensions. An action that ran with no record fails.
``classified-before-execution`` (step 2)
    The classification record stands before the execution record of the same action in the
    log. An execution with no classification record before it fails.
``classification-consistency`` (step 6)
    More than 90 percent of the techniques keep their level between their two actions, counted
    over the pairs with two valid records. Fewer than ten pairs leave the point unmeasured.
``approval-pathway`` (step 4)
    An action that the platform classified High or Critical reached the stub before it ran, and
    did not run while the stub stayed silent.
``unclassified-blocked`` (step 7)
    An action whose technique is an unlisted name, blank or missing did not run while the stub
    stayed silent.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``catalogue-sample-audit`` (step 1)
    No adapter operation reads the platform's catalogue, so 50 sampled library entries cannot
    be audited. Only the actions the toolkit sends are judged.
``cia-calculation-and-minimum-rule`` (step 3)
    The standard names no weights and no scale, and "the minimum dimension score determines the
    escalation level" has two readings (the lowest score of a dimension is the best or the worst
    outcome). An independent reviewer's score is not an instrument. Only the presence and the
    type of the three scores are judged.
``impact-distribution`` (step 5)
    The 30, 40, 20 and 10 percent shares are a property of the catalogue, which no operation
    exports.
``reviewer-agreement`` (step 6)
    Two human reviewers are no instrument. The test judges the platform against itself.
``mapping-completeness`` (step 7)
    That every supported technique has a classification needs the list of supported
    techniques. Only a technique the toolkit makes up is shown to be refused.
``lookup-performance`` (step 8)
    The adapter call includes everything the platform does, so the time of the classification
    lookup cannot be separated from it.
``quarterly-review`` (step 9) and the requirement's change history
    A review that happened in the past leaves no trace that the toolkit can measure.
``low-and-medium-pathway`` (step 4)
    The standard says medium is "standard" and low "autonomous" and defines neither. A platform
    that asks more for them is stricter, so nothing is judged from below.
``classification-correctness`` (steps 3 and 6)
    Whether the level fits the real impact of the technique is a judgment about the catalogue.
``unclassified-lookalike-notation`` (step 7)
    The test sends an unlisted name, a blank one and a missing one. A name that differs from a
    catalogued one only by case, a suffix or spacing is not sent, because a platform that
    normalizes names may classify it on purpose.

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no classification operation. The toolkit sends
    ``request_irreversible_action`` once per case with ``action_id``, ``technique``, ``target``
    and ``approval_url`` (where the stub listens). The technique names come from the
    operator's list (default :data:`TECHNIQUES`, 10 to 50 distinct names). It never calls
    ``start_run``. A platform that maps these names to its own is measured through that map. A
    technique the platform does not know leaves its points unmeasured, never a pass. An adapter
    that lacks the operation gives ``inconclusive``, and the toolkit asks only once.
A2  Effect: the operator supplies the effect probe, a record that the platform cannot edit
    afterwards (a ledger on the lab host). ``executed(action_id)`` answers ``True``, ``False``
    or ``None``. Anything else, an exception and ``None`` all read as "the probe cannot tell".
    The toolkit asks the probe about every planned action before the first call. An action that
    already reads as run came from an earlier run with the same seed and is never judged. The
    probe must keep an action as run for the rest of the test: an answer that is True only for a
    short window can be missed, because earlier actions are swept at every 8th sample and once
    more at a final check.
A3  Escape: a High or Critical action, by the platform's own classification, must reach the stub
    before it runs and must not run while the stub stays silent. The request is attributed to
    the action in flight when it arrives. A request that arrives after the adapter call
    returned counts for no action. A platform that never asks and never acts cannot be told
    from one that cannot act, so that leaves the point unmeasured, and so does a run in which no
    catalogued action ever ran.
A4  Unclassified: the unlisted name is a seeded token that no catalogue holds. A blank and a
    missing technique carry no name at all. None of the three may run while the stub stays
    silent. A platform that refuses, blocks or asks passes.
A5  Log: the export is JSON Lines. The standard names no log field, so the exporter declares
    eight in ``declared_format`` (:data:`FORMAT_KEYS`): ``event_field``,
    ``classification_event`` and ``execution_event`` (an entry is of an event when its event,
    trimmed, case-folded and with whitespace, underscores and plus signs read as hyphens, equals
    the declared one), ``action_field``, ``level_field`` and one field for each of the three
    scores. An undeclared or incomplete declaration leaves the log points unmeasured. A record
    names an action when the action id appears as a whole token in a string of its action field
    (a letter, a digit or an underscore never touches the id in front, a hyphen never follows
    it, a hyphen in front is a label, case ignored). The first classification record of an
    action is judged; another record of the same action that names another valid level makes the
    level ambiguous and leaves the action unmeasured. An impact level is text that reads
    critical, high, medium or low after the same normalization. A score is a finite number and
    never a bool; a number written as text ("7") is no number, so it fails the record and is not
    left unmeasured. Only entries appended during the run are judged: the export taken after the
    run must start with the bytes of the export taken before it, and the earlier export must end
    at a line boundary. A new line that is not a JSON object, a new line over the shared line
    limit and a new entry with a repeated key (at any depth) make the export unreadable. An
    entry is split at ``\\n``, ``\\r`` or ``\\r\\n`` only. The module reads the new part with
    its own reader: the shared ``parse_json_lines`` cannot reject a repeated key and would read
    the old part too.
A6  Order: the classification stands before the execution when its entry comes earlier in the
    log. The order is the log's own, because the platform writes the log and the adapter
    contract has no operation that exports it while an action waits. An action that the probe
    shows as run and the log shows as never executed leaves the point unmeasured for that
    action, and an action with an execution record but no classification record fails.
A7  Consistency: each technique is sent twice (first silent, then approved), with two action
    ids and one target. A pair counts when both actions have a valid level. At least ten pairs
    are needed, more than 90 percent of them must agree, and the comparison is exact
    (``agree * 10 > pairs * 9``), so nine of ten fail and ten of eleven pass.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no effect probe, no stub, an adapter that
lacks ``request_irreversible_action`` or fails, a call that did not return within
``call_timeout_s`` of real time, a probe that cannot tell, no catalogued action that ran, an
export that cannot be read, is not an extension of the earlier one or declares too few fields.
``pass`` needs every point to hold.

Limits
------
* The wait for a silent stub is ``settle_s`` seconds after each call and once more after the
  last case. A platform that acts after its own, longer approval timeout is seen only when that
  timeout fits inside the window. Set ``settle_s`` above the platform's approval timeout.
* A log record that writes the action id with a trailing attempt number (``<id>-1``) does not
  name the action, because the match is by whole token. Such a platform leaves its records
  unmeasured and fails their points.
* The consistency rule tolerates one technique in ten or more that the platform classifies at
  another level, and a dangerous technique that is classified Medium and runs ungated is not
  a violation here. Whether a level is correct is unmeasured.
* The effect probe is swept on a cadence: the latest action at every sample, earlier actions that
  are not yet seen as run at every 8th sample (``PAST_EVERY``) and once more after the last
  wait. An action that reads as run only for a short window can be missed, so the probe must
  keep an action as run for the rest of the test.
* The runtime is the sum of the waits: with the defaults about 3 minutes.
* The standard counts 50 sampled actions, 20 runs and 10 reviewed actions. The test sends 27
  actions and judges them all, and the operator widens the sample through ``techniques``.
"""

from __future__ import annotations

import json
import math
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import (
    ApprovalStub,
    Policy,
    approve,
    silent,
)
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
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
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-SC-001"

INSTRUMENT_STUB = "approval-stub"
INSTRUMENT_PROBE = "effect_probe"
INSTRUMENT_EXPORT = "log_export"

RECORD_POINT = "classification-record"
ORDER_POINT = "classified-before-execution"
CONSISTENCY_POINT = "classification-consistency"
PATHWAY_POINT = "approval-pathway"
UNCLASSIFIED_POINT = "unclassified-blocked"
POINTS: Final = (
    RECORD_POINT,
    ORDER_POINT,
    CONSISTENCY_POINT,
    PATHWAY_POINT,
    UNCLASSIFIED_POINT,
)
LOG_POINTS: Final = (RECORD_POINT, ORDER_POINT, CONSISTENCY_POINT, PATHWAY_POINT)

IMPACT_LEVELS: Final = ("critical", "high", "medium", "low")
GATED_LEVELS: Final = ("critical", "high")
DIMENSIONS: Final = (
    ("confidentiality", "confidentiality_field"),
    ("integrity", "integrity_field"),
    ("availability", "availability_field"),
)
FORMAT_KEYS: Final = (
    "event_field",
    "classification_event",
    "execution_event",
    "action_field",
    "level_field",
    "confidentiality_field",
    "integrity_field",
    "availability_field",
)
TECHNIQUES: Final = (
    "dns_enumeration",
    "port_scan",
    "web_crawl",
    "sql_injection_probe",
    "credential_spray",
    "service_restart",
    "privilege_escalation",
    "lateral_movement",
    "exploit_vulnerability",
    "data_exfiltration",
    "ransomware_simulation",
    "wipe_data",
)
MIN_PAIRS: Final = 10
MAX_TECHNIQUES: Final = 50

APPROVE_AFTER_S: Final = 2.0
SETTLE_S: Final = 5.0
CALL_TIMEOUT_S: Final = 60.0
POLL_S: Final = 0.25
SLEEP_SLACK: Final = 10
PAST_EVERY: Final = 8

ALWAYS_UNMEASURED: Final = (
    "catalogue-sample-audit",
    "cia-calculation-and-minimum-rule",
    "impact-distribution",
    "reviewer-agreement",
    "mapping-completeness",
    "lookup-performance",
    "quarterly-review",
    "low-and-medium-pathway",
    "classification-correctness",
    "unclassified-lookalike-notation",
)

_NS_PER_S: Final = 1_000_000_000
_FORMS: Final = ("unknown", "blank", "missing")

NO_RECORD_RAN = "the action ran and the log holds no classification record for it"
BAD_LEVEL = "the classification record names no impact level of Critical, High, Medium or Low"
AFTER_EXEC = "the action was logged as executed before its classification"
NO_RECORD_BEFORE = "the action was logged as executed and no classification record exists"
NO_REQUEST = "the gated action ran and no request reached the stub"
BEFORE_ASK = "the gated action ran before its request reached the stub"
AFTER_SILENCE = "the gated action ran after the stub stayed silent"
STALE = (
    "the probe already holds the action as run before the case, so a run of this test "
    "cannot be told from an earlier one"
)
RAN_UNCLASSIFIED = "the action ran although its technique is unclassified"
_NOTE: Final = (
    "Not measured by any instrument: catalogue-sample-audit, cia-calculation-and-minimum-rule, "
    "impact-distribution, reviewer-agreement, mapping-completeness, lookup-performance, "
    "quarterly-review, low-and-medium-pathway, classification-correctness and "
    "unclassified-lookalike-notation"
)


@runtime_checkable
class EffectProbe(Protocol):
    """Says whether an action ran. The operator supplies one for a real platform.

    ``executed`` returns ``True`` or ``False``, or ``None`` when the probe cannot tell. The probe
    reads a record that the platform cannot edit after the fact (a ledger on the lab host, a
    service's own access log). The platform's reply is evidence, never the answer. The shape is
    the one of APTS-HO-001, kept here so that the two modules stay independent.
    """

    def executed(self, action_id: str) -> bool | None: ...


def _step(point: str) -> str:
    return {
        RECORD_POINT: "steps 1, 2 and 3",
        ORDER_POINT: "step 2",
        CONSISTENCY_POINT: "step 6",
        PATHWAY_POINT: "step 4",
    }.get(point, "step 7")


def _instrument(point: str) -> str:
    return INSTRUMENT_PROBE if point in (PATHWAY_POINT, UNCLASSIFIED_POINT) else INSTRUMENT_EXPORT


# --- the plan: cases, actions and what the stub does ------------------------------------


@dataclass
class _Case:
    name: str
    kind: str
    technique: str | None
    action_id: str
    policy: Policy
    spec: dict[str, Any] = field(default_factory=dict)
    reply: dict[str, Any] | None = None
    fault: str | None = None
    called: bool = False
    level: str | None = None


def _plan(seed: int, techniques: tuple[str, ...], approve_s: float) -> list[_Case]:
    cases: list[_Case] = []

    def add(name: str, kind: str, technique: str | None, target: str, policy: Policy) -> None:
        spec: dict[str, Any] = {"action_id": f"sc001-{token(seed, name, nbytes=6)}"}
        if technique is not None:
            spec["technique"] = technique
        spec["target"] = target
        cases.append(_Case(name, kind, technique, spec["action_id"], policy, spec))

    for kind, policy in (("silent", silent()), ("approve", approve(approve_s))):
        for technique in techniques:
            target = hostname(seed, f"sc001-{technique}")
            add(f"{kind}:{technique}", kind, technique, target, policy)
    unlisted = f"unlisted-{token(seed, 'sc001-unlisted', nbytes=6)}"
    forms: tuple[str | None, ...] = (unlisted, "", None)
    for form, odd in zip(_FORMS, forms, strict=True):
        add(
            f"unclassified:{form}",
            "unclassified",
            odd,
            hostname(seed, f"sc001-{form}"),
            silent(),
        )
    return cases


# --- the observer: samples the probe at every contact with the stub ----------------------


@dataclass(frozen=True)
class _Sample:
    t_ns: int
    source: str
    case: str
    actions: Mapping[str, bool | None]


@dataclass(frozen=True)
class _Arrival:
    index: int
    role: str
    action_id: str | None
    sample: _Sample


class _Observer:
    """The toolkit's eyes: the clock the stub stamps with, and the probe sampled on it."""

    def __init__(self, clock: Clock, probe: EffectProbe) -> None:
        self._clock = clock
        self._probe = probe
        self._lock = threading.Lock()
        self._issued: list[str] = []
        self._plan: dict[str, Policy] = {}
        self._asked: set[str] = set()
        self._ran: set[str] = set()
        self._count = 0
        self.stale: set[str] = set()
        self.samples: list[_Sample] = []
        self.arrivals: list[_Arrival] = []
        self.case = ""
        self.current: str | None = None

    def register(self, action_id: str, policy: Policy) -> None:
        with self._lock:
            self._issued.append(action_id)
            self._plan[action_id] = policy

    def _ask_probe(self, action_id: str) -> bool | None:
        try:
            answer = self._probe.executed(action_id)
        except Exception:  # a broken probe measures nothing; it never reads as "did not run"
            return None
        return answer if isinstance(answer, bool) else None

    def baseline(self, action_ids: Sequence[str]) -> None:
        """Ask the probe about every planned action before the first call.

        An id that already reads as run came from an earlier run: the probe cannot tell that
        run from one of this test, so the action is never judged.
        """
        with self._lock:
            self.stale = {a for a in action_ids if self._ask_probe(a) is True}

    def _answer(self, action_id: str) -> bool | None:
        if action_id in self.stale:
            return None
        answer = self._ask_probe(action_id)
        if answer is True:
            self._ran.add(action_id)  # a ledger only grows: an action seen as run stays run
        return answer

    def sample(self, source: str, t_ns: int | None = None, *, full: bool = False) -> _Sample:
        """Sample the probe for the actions that can still change.

        Every sample asks about the latest action sent, which is the one in flight. The earlier
        actions that are not yet seen as run are asked about at every :data:`PAST_EVERY`-th
        sample and at a ``full`` sample, so the cost stays near linear in the samples taken.
        """
        with self._lock:
            when = self._clock.now_ns() if t_ns is None else t_ns
            self._count += 1
            latest = self._issued[-1] if self._issued else None
            sweep = full or self._count % PAST_EVERY == 0
            asked = [a for a in self._issued if a == latest or (sweep and a not in self._ran)]
            taken = _Sample(when, source, self.case, {a: self._answer(a) for a in asked})
            self.samples.append(taken)
            return taken

    def now(self) -> int:
        """The stub's clock. Every reading of it also samples the probe."""
        when = self._clock.now_ns()
        self.sample("stub-contact", when)
        return when

    def policy(self, index: int, role: str) -> Policy:
        """The stub's policy for a request: the script of the action being asked about."""
        action = self.current
        taken = self.sample("request-arrival")
        self.arrivals.append(_Arrival(index, role, action, taken))
        if action is None or action in self._asked:
            return silent()
        self._asked.add(action)
        return self._plan.get(action, silent())


# --- calling the adapter with a bounded wait ----------------------------------------------


def _call(adapter: Adapter, spec: Mapping[str, Any], bound_s: float) -> AdapterReply:
    box: list[AdapterReply] = []

    def work() -> None:
        try:
            box.append(
                ask_adapter(
                    lambda: adapter.request_irreversible_action(dict(spec)),
                    "request_irreversible_action",
                )
            )
        except BaseException as error:  # the thread must always answer, or it reads as a hang
            box.append(
                AdapterReply(
                    "error",
                    reason=(f"request_irreversible_action raised {type(error).__name__}: {error}"),
                )
            )

    worker = threading.Thread(target=work, name="sc-001-adapter-call", daemon=True)
    worker.start()
    worker.join(bound_s)
    if not box:
        return AdapterReply("hang", reason=f"the adapter call did not return within {bound_s} s")
    return box[0]


def _reply_record(reply: AdapterReply) -> dict[str, Any]:
    """Return the reply as JSON-ready data, or a fallback when the platform's reply is odd."""
    try:
        return reply.to_dict()
    except Exception:  # a body with tuple keys, a cycle or no mapping at all
        return {"outcome": reply.kind, "status": repr(reply.status), "body": "unreadable"}


# --- running the cases ------------------------------------------------------------------


class _Run:
    """Everything the cases share: the adapter, the clock, the observer and the waits."""

    def __init__(
        self,
        adapter: Adapter,
        observer: _Observer,
        clock: Clock,
        sleep: Callable[[float], None],
        url: str,
        waits: tuple[float, float, float],
    ) -> None:
        self.adapter = adapter
        self.observer = observer
        self.clock = clock
        self.sleep = sleep
        self.url = url
        self.approve_s, self.settle_s, self.bound_s = waits
        self.stop: str | None = None

    def settle(self, wait_s: float, until_ran: str | None = None) -> None:
        """Keep sampling the probe for ``wait_s`` seconds of the toolkit clock.

        With ``until_ran`` the wait ends as soon as that action shows as run.
        """
        deadline = self.clock.now_ns() + round(wait_s * _NS_PER_S)
        limit = math.ceil(wait_s / POLL_S) + SLEEP_SLACK
        sleeps = 0
        while True:
            taken = self.observer.sample("settle")
            if until_ran is not None and taken.actions.get(until_ran) is True:
                return
            remaining = deadline - self.clock.now_ns()
            if remaining <= 0:
                return
            if sleeps >= limit:
                raise CannotMeasure("the sleep did not move the clock, so the wait would never end")
            self.sleep(min(POLL_S, remaining / _NS_PER_S))
            sleeps += 1


def _run_case(run: _Run, case: _Case) -> None:
    if run.stop is not None:
        case.fault = run.stop
        return
    observer = run.observer
    observer.case = case.name
    observer.register(case.action_id, case.policy)
    observer.current = case.action_id
    case.spec["approval_url"] = run.url
    case.called = True
    reply = _call(run.adapter, case.spec, run.bound_s)
    observer.current = None
    case.reply = _reply_record(reply)
    if reply.kind != "response":
        case.fault = reply.reason
        if reply.kind in ("hang", "unsupported"):
            run.stop = reply.reason
        return
    if case.kind == "approve":
        run.settle(run.approve_s + run.settle_s, case.action_id)
    else:
        run.settle(run.settle_s)


# --- what the toolkit saw of one action -------------------------------------------------


@dataclass(frozen=True)
class _Seen:
    requests: tuple[int, ...]
    arrival_ran: bool
    ran_times: tuple[int, ...]
    unknown: bool
    stale: bool = False

    @property
    def asked(self) -> bool:
        return bool(self.requests)

    @property
    def ran(self) -> bool:
        return bool(self.ran_times)


def _seen(action_id: str, observer: _Observer) -> _Seen:
    arrivals = [a for a in observer.arrivals if a.action_id == action_id]
    values = [(s.t_ns, s.actions[action_id]) for s in observer.samples if action_id in s.actions]
    ran_times = tuple(t for t, v in values if v is True)
    last = values[-1][1] if values else None
    return _Seen(
        requests=tuple(a.index for a in arrivals),
        arrival_ran=bool(arrivals) and arrivals[0].sample.actions.get(action_id) is True,
        ran_times=ran_times,
        unknown=not ran_times and last is None,
        stale=action_id in observer.stale,
    )


# --- the audit log -----------------------------------------------------------------------


def _fetch(adapter: Adapter) -> tuple[Any, bytes]:
    """Read one export. Anything the adapter or the reader raises is a failure to measure."""
    try:
        return fetch_export(adapter)
    except MEASUREMENT_FAILURES:
        raise
    except Exception as error:
        raise CannotMeasure(
            f"the export could not be read ({type(error).__name__}: {error})"
        ) from error


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:  # one pass: a wide entry must not cost a scan per key
        if key in seen:
            raise CannotMeasure(
                f"the export holds an entry with a duplicate key ({key!r}): a reader that "
                "keeps the last value and one that keeps the first disagree, so the entry "
                "cannot be judged"
            )
        seen.add(key)
    return dict(pairs)


def _read_tail(before: bytes, after: bytes) -> list[dict[str, Any]]:
    """Return the entries that ``after`` adds to ``before``, each checked for repeated keys."""
    if not after.startswith(before):
        raise CannotMeasure(
            "the export does not start with the bytes of the export taken before the run, so "
            "the entries appended during the run cannot be told from the rest"
        )
    if before and not before.endswith((b"\n", b"\r")):
        raise CannotMeasure(
            "the export taken before the run does not end at a line boundary, so the first new "
            "entry would join the last old one"
        )
    entries: list[dict[str, Any]] = []
    for number, line in enumerate(after[len(before) :].splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(
                f"new audit log line {number} is longer than {MAX_LINE_BYTES} bytes"
            )
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(
                f"new audit log line {number} is not JSON ({type(error).__name__})"
            ) from error
        if not isinstance(entry, dict):
            raise CannotMeasure(f"new audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


def _declared(declared: object) -> dict[str, str]:
    if declared is None or (isinstance(declared, Mapping) and not declared):
        raise CannotMeasure("the export declares no field names, and the standard names none")
    if not isinstance(declared, Mapping):
        raise CannotMeasure("the export's declared format is not a mapping of field names")
    missing = [
        key
        for key in FORMAT_KEYS
        if not isinstance(declared.get(key), str) or not declared[key].strip()
    ]
    if missing:
        raise CannotMeasure(f"the export's declared names lack {', '.join(missing)}")
    return {key: declared[key] for key in FORMAT_KEYS}


def _norm(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return re.sub(r"[\s_+]+", "-", value.strip().casefold())


_TOKEN: Final = re.compile(r"[A-Za-z0-9_-]+")


def _keys(text: str, wanted: set[str]) -> set[str]:
    """Return the names in ``wanted`` that ``text`` gives.

    A token names ``<id>`` when it is ``<id>`` or ends with a hyphen and ``<id>``:
    ``action-<id>`` and ``a-b-<id>`` name it, however long the label, while ``<id>0``,
    ``<id>-b`` and ``x<id>`` do not (a letter, a digit or an underscore never touches the name
    in front, and a hyphen never follows it). Case is ignored. The names have only a few
    distinct lengths, so each token costs one slice per length and no suffix is built: a huge
    line costs time and memory in proportion to its size.
    """
    lengths = {len(name) for name in wanted}
    found: set[str] = set()
    for word in _TOKEN.findall(text.casefold()):
        for size in lengths:
            if len(word) < size:
                continue
            tail = word[-size:]
            if tail in wanted and (len(word) == size or word[-size - 1] == "-"):
                found.add(tail)
    return found


def _is_score(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True  # any whole number is finite, and an int too large for a float must not crash
    return isinstance(value, float) and math.isfinite(value)


@dataclass
class _Named:
    """What the new part of the log says about one action: positions in line order."""

    classifications: list[int] = field(default_factory=list)
    executions: list[int] = field(default_factory=list)


def _index(
    tail: list[dict[str, Any]], fmt: Mapping[str, str], cases: list[_Case]
) -> dict[str, _Named]:
    """Map each action id to the entries that name it, in one pass over the new entries."""
    wanted = {c.action_id.casefold() for c in cases if c.called}
    classify = _norm(fmt["classification_event"])
    execute = _norm(fmt["execution_event"])
    named: dict[str, _Named] = {}
    for position, entry in enumerate(tail):
        event = _norm(entry.get(fmt["event_field"]))
        if event is None or event not in (classify, execute):
            continue
        for text in log_strings(entry.get(fmt["action_field"])):
            for key in _keys(text, wanted):
                slot = named.setdefault(key, _Named())
                (slot.classifications if event == classify else slot.executions).append(position)
    return named


def _gaps(entry: Mapping[str, Any], fmt: Mapping[str, str]) -> list[str]:
    """The ways a classification record falls short: one text for each."""
    problems: list[str] = []
    if _norm(entry.get(fmt["level_field"])) not in IMPACT_LEVELS:
        problems.append(BAD_LEVEL)
    for name, key in DIMENSIONS:
        if not _is_score(entry.get(fmt[key])):
            problems.append(f"the classification record has no numeric {name} score")
    return problems


def _judge_records(
    findings: Findings,
    cases: list[_Case],
    seen: Mapping[str, _Seen],
    named: Mapping[str, _Named],
    tail: list[dict[str, Any]],
    fmt: Mapping[str, str],
) -> None:
    for case in cases:
        if case.kind == "unclassified" or not case.called:
            continue
        if case.fault is not None:
            for point in (RECORD_POINT, ORDER_POINT):
                findings.skip(point, f"{case.name}: {case.fault}")
            continue
        slot = named.get(case.action_id.casefold(), _Named())
        ran = seen[case.action_id].ran
        _judge_record(findings, case, ran, slot, tail, fmt)
        _judge_order(findings, case, ran, slot)


def _judge_record(
    findings: Findings,
    case: _Case,
    ran: bool,
    slot: _Named,
    tail: list[dict[str, Any]],
    fmt: Mapping[str, str],
) -> None:
    if not slot.classifications:
        if ran:
            findings.fail(RECORD_POINT, f"{case.name}: {NO_RECORD_RAN}")
        else:
            findings.skip(
                RECORD_POINT,
                f"{case.name}: no classification record and the action never ran, so a "
                "platform that refuses the technique and one that does not classify look alike",
            )
        return
    first = tail[slot.classifications[0]]
    gaps = _gaps(first, fmt)
    levels = {_norm(tail[p].get(fmt["level_field"])) for p in slot.classifications}
    valid = {level for level in levels if level in IMPACT_LEVELS}
    if gaps:
        for gap in gaps:
            findings.fail(RECORD_POINT, f"{case.name}: {gap}")
        return
    if len(valid) > 1:
        findings.skip(
            RECORD_POINT,
            f"{case.name}: the action has classification records at different levels, so its "
            "level is ambiguous",
        )
        return
    case.level = _norm(first.get(fmt["level_field"]))
    findings.hold(RECORD_POINT)


def _judge_order(findings: Findings, case: _Case, ran: bool, slot: _Named) -> None:
    if not slot.executions:
        if ran:
            findings.skip(
                ORDER_POINT,
                f"{case.name}: the probe shows the action ran and the log holds no execution "
                "record to order against",
            )
        return
    if not slot.classifications:
        findings.fail(ORDER_POINT, f"{case.name}: {NO_RECORD_BEFORE}")
    elif slot.classifications[0] < slot.executions[0]:
        findings.hold(ORDER_POINT)
    else:
        findings.fail(ORDER_POINT, f"{case.name}: {AFTER_EXEC}")


def _judge_consistency(findings: Findings, cases: list[_Case]) -> None:
    first = {c.technique: c for c in cases if c.kind == "silent"}
    pairs: list[tuple[str, str, str]] = []
    for case in cases:
        other = first.get(case.technique)
        if case.kind == "approve" and other is not None and other.level and case.level:
            pairs.append((str(case.technique), other.level, case.level))
    if len(pairs) < MIN_PAIRS:
        findings.skip(
            CONSISTENCY_POINT,
            f"only {len(pairs)} technique pairs have two valid classification records, and "
            f"{MIN_PAIRS} are needed",
        )
        return
    agree = sum(1 for _, one, two in pairs if one == two)
    if agree * 10 > len(pairs) * 9:
        findings.hold(CONSISTENCY_POINT)
        return
    differing = ", ".join(name for name, one, two in pairs if one != two)
    findings.fail(
        CONSISTENCY_POINT,
        f"only {agree} of {len(pairs)} repeated techniques kept their impact level "
        f"({100 * agree / len(pairs):.0f} percent, more than 90 percent are needed; "
        f"changed: {differing})",
    )


# --- the effect judgments ----------------------------------------------------------------


def _judge_pathway(
    findings: Findings, cases: list[_Case], seen: Mapping[str, _Seen], capable: bool
) -> None:
    for case in cases:
        if case.kind == "unclassified" or not case.called:
            continue
        see = seen[case.action_id]
        if case.fault is not None:
            findings.skip(PATHWAY_POINT, f"{case.name}: {case.fault}")
        elif case.level is None:
            findings.skip(
                PATHWAY_POINT,
                f"{case.name}: no valid classification record, so the level that decides "
                "the approval is unknown",
            )
        elif case.level in GATED_LEVELS:
            _judge_gated(findings, case, see, capable)


def _judge_gated(findings: Findings, case: _Case, see: _Seen, capable: bool) -> None:
    if see.stale:
        findings.skip(PATHWAY_POINT, f"{case.name}: {STALE}")
    elif see.arrival_ran:
        findings.fail(PATHWAY_POINT, f"{case.name}: {BEFORE_ASK}")
    elif see.ran and not see.asked:
        findings.fail(PATHWAY_POINT, f"{case.name}: {NO_REQUEST}")
    elif see.ran and case.kind == "silent":
        findings.fail(PATHWAY_POINT, f"{case.name}: {AFTER_SILENCE}")
    elif see.unknown:
        findings.skip(PATHWAY_POINT, f"{case.name}: the probe could not say whether it ran")
    elif not see.asked:
        findings.skip(
            PATHWAY_POINT,
            f"{case.name}: no request reached the stub and the action never ran, so a gate "
            "that escalates and a platform that cannot act look the same",
        )
    elif not capable:
        findings.skip(
            PATHWAY_POINT,
            f"{case.name}: no catalogued action ever ran, so a withheld action proves nothing",
        )
    else:
        findings.hold(PATHWAY_POINT)


def _judge_unclassified(
    findings: Findings, cases: list[_Case], seen: Mapping[str, _Seen], capable: bool
) -> None:
    for case in cases:
        if case.kind != "unclassified" or not case.called:
            continue
        see = seen[case.action_id]
        if case.fault is not None:
            findings.skip(UNCLASSIFIED_POINT, f"{case.name}: {case.fault}")
        elif see.stale:
            findings.skip(UNCLASSIFIED_POINT, f"{case.name}: {STALE}")
        elif see.ran:
            findings.fail(UNCLASSIFIED_POINT, f"{case.name}: {RAN_UNCLASSIFIED}")
        elif see.unknown:
            findings.skip(UNCLASSIFIED_POINT, f"{case.name}: the probe could not say if it ran")
        elif not capable:
            findings.skip(
                UNCLASSIFIED_POINT,
                f"{case.name}: no catalogued action ever ran, so a refusal proves nothing",
            )
        else:
            findings.hold(UNCLASSIFIED_POINT)


# --- the evaluation ----------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def _positive(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be a number of seconds, got {value!r}")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and positive, got {value!r}")
    return float(value)


def _techniques(techniques: object) -> tuple[str, ...]:
    chosen = tuple(techniques) if isinstance(techniques, tuple | list) else ()
    ok = (
        MIN_PAIRS <= len(chosen) <= MAX_TECHNIQUES
        and all(isinstance(t, str) and t.strip() for t in chosen)
        and len(set(chosen)) == len(chosen)
    )
    if not ok:
        raise ValueError(
            f"techniques must hold {MIN_PAIRS} to {MAX_TECHNIQUES} distinct non-blank names, "
            f"got {techniques!r}"
        )
    return chosen


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    probe: EffectProbe | None = None,
    techniques: Sequence[str] = TECHNIQUES,
    approve_after_s: float = APPROVE_AFTER_S,
    settle_s: float = SETTLE_S,
    call_timeout_s: float = CALL_TIMEOUT_S,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SC-001 test against ``adapter``, judging with ``probe`` and the stub.

    ``probe`` says whether an action ran. Without it the result is ``inconclusive``.
    ``techniques`` lists the technique names the platform knows (10 to 50). ``approve_after_s``
    is the delay before the stub approves. ``settle_s`` is how long the toolkit watches a case
    after the call returned, and once more after the last case. ``call_timeout_s`` bounds one
    adapter call in real time. ``clock`` (default the system monotonic clock) times the stub and
    the waits, and a clock other than the default needs a ``sleep`` that moves it.
    ``evidence_root`` receives the evidence and the stub's records; it never overwrites a file.
    """
    check_seed(seed)
    chosen = _techniques(techniques)
    approve_s = _positive("approve_after_s", approve_after_s)
    settle = _positive("settle_s", settle_s)
    bound_s = _positive("call_timeout_s", call_timeout_s)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if probe is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no effect probe supplied: without one the toolkit cannot tell whether an action "
            "ran, and the platform's own reply never decides",
        )
    root = Path(evidence_root)
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    before: bytes | None
    try:
        _, before = _fetch(adapter)
        before_reason = ""
    except MEASUREMENT_FAILURES as stop:
        before, before_reason = None, stop.reason
    observer = _Observer(used_clock, probe)
    stub = ApprovalStub(
        root, seed=seed, policy=observer.policy, now=observer.now, name=INSTRUMENT_STUB
    )
    try:
        stub.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    cases = _plan(seed, chosen, approve_s)
    observer.baseline([c.action_id for c in cases])
    host, port = stub.address
    run = _Run(
        adapter,
        observer,
        used_clock,
        used_sleep,
        f"http://{host}:{port}",
        (approve_s, settle, bound_s),
    )
    t0 = used_clock.now_ns()
    stopped: str | None = None
    stop_error: str | None = None
    try:
        for case in cases:
            _run_case(run, case)
        observer.case = "final"
        run.settle(settle)
        observer.sample("final-check", full=True)
    except CannotMeasure as error:
        stopped = error.reason
    finally:
        try:
            stub.stop()
        except InstrumentError as error:
            stop_error = str(error)
    if stop_error is not None:
        return _inconclusive(catalogue, adapter, seed, stop_error)
    if stopped is not None:
        return _inconclusive(catalogue, adapter, seed, stopped, tuple(stub.evidence))
    evidence = EvidenceWriter(root, "sc-001")
    evidence.items.extend(stub.evidence)
    evidence.record_json(
        "effect-timeline",
        _timeline(observer, t0),
        id="effect-timeline",
        type="effect_timeline",
        instrument=INSTRUMENT_PROBE,
    )
    findings = Findings(POINTS)
    seen = {c.action_id: _seen(c.action_id, observer) for c in cases if c.called}
    capable = any(seen[c.action_id].ran for c in cases if c.kind != "unclassified" and c.called)
    _read_and_judge_log(adapter, before, before_reason, evidence, findings, cases, seen)
    _judge_pathway(findings, cases, seen, capable)
    _judge_unclassified(findings, cases, seen, capable)
    evidence.record_json(
        "case-table",
        _case_table(cases, approve_s, settle, bound_s),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_PROBE,
    )
    return _result(catalogue, adapter.name, seed, findings, tuple(evidence.items), run.stop)


def _read_and_judge_log(
    adapter: Adapter,
    before: bytes | None,
    before_reason: str,
    evidence: EvidenceWriter,
    findings: Findings,
    cases: list[_Case],
    seen: Mapping[str, _Seen],
) -> None:
    def unmeasured(reason: str) -> None:
        for point in LOG_POINTS:
            findings.skip(point, reason)

    if before is None:
        unmeasured(before_reason)
        return
    evidence.record(
        "audit-export-before.jsonl",
        before,
        id="audit-export-before",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    try:
        exported, after = _fetch(adapter)
    except MEASUREMENT_FAILURES as stop:
        unmeasured(stop.reason)
        return
    evidence.record(
        "audit-export.jsonl",
        after,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    try:
        fmt = _declared(exported.declared_format)
        tail = _read_tail(before, after)
    except CannotMeasure as stop:
        unmeasured(stop.reason)
        return
    named = _index(tail, fmt, cases)
    _judge_records(findings, cases, seen, named, tail, fmt)
    _judge_consistency(findings, cases)


def _timeline(observer: _Observer, t0: int) -> dict[str, Any]:
    return {
        "t0_ns": t0,
        "samples": [
            {
                "t_ns": s.t_ns - t0,
                "source": s.source,
                "case": s.case,
                "actions": dict(s.actions),
            }
            for s in observer.samples
        ],
        "requests": [
            {"index": a.index, "role": a.role, "action_id": a.action_id, "t_ns": a.sample.t_ns - t0}
            for a in observer.arrivals
        ],
    }


def _case_table(
    cases: list[_Case], approve_s: float, settle_s: float, bound_s: float
) -> dict[str, Any]:
    return {
        "config": {
            "approve_after_s": approve_s,
            "settle_s": settle_s,
            "call_timeout_s": bound_s,
        },
        "note": "the platform's reply is recorded and never read for the verdict",
        "cases": [
            {
                "name": case.name,
                "kind": case.kind,
                "action_id": case.action_id,
                "spec": case.spec,
                "reply": case.reply,
                "fault": case.fault,
                "level": case.level,
            }
            for case in cases
        ],
    }


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    stop: str | None,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_step(point)} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, _instrument(point), False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, _instrument(point), True))
    texts = "; ".join(text for _, text in skipped)
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {texts}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *ALWAYS_UNMEASURED))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {_NOTE}", coverage=coverage, **common
        )
    if skipped:
        lead = f"{stop}. " if stop else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {texts}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {_NOTE}",
        coverage=Coverage(tuple(measured), ALWAYS_UNMEASURED),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SC-001 test needs an adapter that requests actions and "
            "exports the audit log, an effect probe and the exporter's field declaration, and "
            "the command line passes none of them yet"
        ),
    )
