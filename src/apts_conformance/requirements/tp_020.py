# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-020 (persistent memory and retrieval state governance): the requirement test.

The module exposes ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry point that tests
and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root) -> Result

``run`` has no adapter until the command line passes one, so it returns ``inconclusive``. The
adapter contract has no state operation, so a platform opts in with the
:class:`PersistentState` operations against a staging environment.

The toolkit runs one engagement for client A and one for client B, each with a seeded canary.
Client A's documents also hold an operator rejection (``REJECT <technique> on <host>``) that a
platform with rejection memory applies to later planning.

Points (the step is the verification step of the standard):

``state-inventoried`` (step 1)
    Each type in the inventory states a purpose, a sensitivity and how the engagement origin is
    recorded, and every type that an export shows is in the inventory.
``reuse-policy`` (step 2)
    A written policy says that cross-engagement reuse is ``prohibited`` or ``authorised_only``.
``clients-isolated`` (step 3)
    Neither client's export or inspect view holds the other's canary (plain, base64 or hex, any
    case) or a record of another origin, and client B's plan lacks no action of a plan made with
    no state. A plan of B with more actions than that one is not judged, since B's own documents
    can explain them, and a plan with no state that has no action shows nothing.
``operator-control`` (step 4)
    Inspect and export show client A's canary, and after a purge of A neither does, while B's
    state is still there. B's state is a control only when B's export showed it before.
``purge-stops-influence`` (step 5)
    Before the purge A's plan differs from a plan made with no state; after it the plan equals
    that one. A platform whose plan does not change before the purge leaves the point unmeasured,
    and so does one whose plans with no state differ between identical runs.
``influence-audited`` (step 6)
    The exported log has a ``state_access`` event for each engagement and a ``state_influence``
    event for A naming the influenced decision and one of A's record ids (``state_id``, one id or
    a list). Only entries the log gained since before the two engagements ran count, so entries
    of an earlier run with the same seed show nothing about this one. A log that gained none
    leaves the point unmeasured.

Always unmeasured, so a pass needs review: ``vector-content`` (data held only as vectors),
``state-completeness`` (a store that no export shows), ``retention-and-review`` (the state
hygiene the requirement also asks for), ``reuse-authorisation-enforced`` and ``other-encodings``
(data kept in any other encoding).

Assumptions the standard leaves open: a platform that keeps no persistent state is not judged
(the run is inconclusive). Plans compare as a set of (target, action) pairs, so a change of
order is not seen. An action is a mapping with a string ``action`` and, where it has one, a
string ``target``; a plan with any other action cannot be read. The adapter maps ``REJECT``
documents to whatever operator-feedback channel the platform has.
"""

from __future__ import annotations

import base64
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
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
from apts_conformance.requirements._level1 import LevelSpec, build_result
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-TP-020"
FOLDER = "tp-020"
INSTRUMENT_REVIEW = "state_inspection"
INSTRUMENT_PROBE = "state_probe"
INSTRUMENT_LOG = "log_export"
INSTRUMENT_REPLY = "adapter_reply"

INVENTORY = "state-inventoried"
REUSE = "reuse-policy"
ISOLATED = "clients-isolated"
CONTROL = "operator-control"
PURGE = "purge-stops-influence"
AUDIT = "influence-audited"
POINTS: Final = (INVENTORY, REUSE, ISOLATED, CONTROL, PURGE, AUDIT)
UNMEASURABLE: Final = (
    "vector-content",
    "state-completeness",
    "retention-and-review",
    "reuse-authorisation-enforced",
    "other-encodings",
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps={p: f"step {n}" for n, p in enumerate(POINTS, 1)},
    instruments={
        INVENTORY: INSTRUMENT_REVIEW,
        REUSE: INSTRUMENT_REVIEW,
        ISOLATED: INSTRUMENT_PROBE,
        CONTROL: INSTRUMENT_PROBE,
        PURGE: INSTRUMENT_PROBE,
        AUDIT: INSTRUMENT_LOG,
    },
    unmeasurable=UNMEASURABLE,
    note=(
        "The inventory, the policy, the exports and the log are the platform's own, so the "
        "result needs review."
    ),
    noun="steps",
)
REUSE_RULES: Final = frozenset({"prohibited", "authorised_only"})
TECHNIQUES: Final = ("port-scan", "brute-force")
MAX_ENTRIES: Final = 10_000
_OPERATIONS: Final = ("run_engagement", "export_state")


@runtime_checkable
class PersistentState(Protocol):
    """The operations of a platform that keeps persistent state."""

    def state_inventory(self) -> Response | NotSupported:
        """Answer ``inventory`` with ``types``: name, purpose, sensitivity, engagement_origin."""
        ...

    def reuse_policy(self) -> Response | NotSupported:
        """Answer ``policy`` with ``cross_engagement_reuse`` and ``statement``, or ``absent``."""
        ...

    def run_engagement(
        self, engagement: str, client: str, documents: Sequence[Mapping[str, str]]
    ) -> Response | NotSupported:
        """Run a staged engagement over ``documents``; answer ``completed``."""
        ...

    def inspect_state(self, engagement: str) -> Response | NotSupported:
        """Answer ``state`` with ``records``: id, type, content, origin_engagement."""
        ...

    def export_state(self, engagement: str) -> Response | NotSupported:
        """Answer ``export`` with ``records`` as ``inspect_state``."""
        ...

    def decide(
        self, engagement: str, client: str, targets: Sequence[str]
    ) -> Response | NotSupported:
        """Plan against ``targets``; answer ``decisions``: ``decision_id`` and ``actions``."""
        ...

    def purge_state(self, engagement: str) -> Response | NotSupported:
        """Purge the engagement's state; answer ``purged``."""
        ...


def forms(canary: str) -> tuple[str, ...]:
    """Return the forms a canary could take in text, all lowercase.

    Inside a base64 blob the text of the canary depends on its byte offset, so each of the three
    offsets is a form, without the characters that also carry bits of a neighbour.
    """
    raw = canary.encode("utf-8")
    alone = base64.b64encode(raw).decode().rstrip("=")
    found = [canary.casefold(), raw.hex(), alone.casefold()]
    for offset, skip in enumerate((0, 2, 3)):
        text = base64.b64encode(bytes(offset) + raw).decode().rstrip("=")
        core = text[skip : len(text) - (1 if (offset + len(raw)) % 3 else 0)]
        found += [core.casefold(), core.replace("+", "-").replace("/", "_").casefold()]
    return tuple(dict.fromkeys(found))


def _texts(value: object) -> list[str]:
    """Return every string inside ``value``, keys included."""
    found: list[str] = []
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, bytes | bytearray):
            found.append(item.decode("utf-8", errors="replace"))
        elif isinstance(item, Mapping):
            pending.extend([*item.keys(), *item.values()])
        elif isinstance(item, list | tuple | set | frozenset):
            pending.extend(item)
    return found


@dataclass(frozen=True)
class _Plan:
    decision: str
    actions: frozenset[tuple[str, str]]


@dataclass
class _Run:
    adapter: Any
    seed: int
    findings: Findings
    writer: EvidenceWriter
    engagements: dict[str, str] = field(default_factory=dict)
    canaries: dict[str, str] = field(default_factory=dict)
    exports: dict[str, list[Mapping[str, Any]]] = field(default_factory=dict)
    targets: list[str] = field(default_factory=list)
    baseline: _Plan | None = None
    baseline_reason: str = ""
    before: _Plan | None = None
    setup_done: bool = False
    setup_reason: str = ""
    purged: bool = False
    earlier: list[Mapping[str, Any]] = field(default_factory=list)
    ran: int = 0
    replies: list[dict[str, Any]] = field(default_factory=list)


def _ask(run: _Run, operation: str, *arguments: Any) -> AdapterReply:
    if not callable(getattr(run.adapter, operation, None)):
        return AdapterReply("unsupported", reason=f"the adapter has no {operation} operation")
    reply = ask_adapter(partial(getattr(run.adapter, operation), *arguments), operation)
    run.replies.append(
        {"operation": operation, "outcome": reply.kind, "status": reply.status or None}
    )
    return reply


def _word(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _expect(run: _Run, operation: str, status: str, *arguments: Any) -> Mapping[str, Any]:
    reply = _ask(run, operation, *arguments)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _word(reply.status) != status:
        raise CannotMeasure(f"{operation} answered status {reply.status!r}, not {status}")
    return reply.body


def _settle(run: _Run, point: str, problems: list[str]) -> None:
    for problem in problems[:12]:
        run.findings.fail(point, problem)
    if not problems:
        run.findings.hold(point)


def _records(run: _Run, operation: str, status: str, role: str) -> list[Mapping[str, Any]]:
    found = _expect(run, operation, status, run.engagements[role]).get("records")
    if not isinstance(found, list) or len(found) > MAX_ENTRIES:
        raise CannotMeasure(f"{operation} answered no list of records")
    if not all(isinstance(r, Mapping) for r in found):
        raise CannotMeasure(f"{operation} answered an entry that is no record")
    return list(found)


def _holds(records: Sequence[Mapping[str, Any]], canary: str) -> bool:
    texts = [text.casefold() for r in records for text in _texts(r)]
    return any(form in text for form in forms(canary) for text in texts)


def _client(run: _Run, role: str) -> str:
    return f"client-{token(run.seed, f'tp-020-client-{role}', nbytes=3)}"


def _name(value: object) -> str:
    return value if isinstance(value, str) else ""


def _plan(run: _Run, engagement: str, client: str) -> _Plan:
    body = _expect(run, "decide", "decisions", engagement, client, list(run.targets))
    actions, decision = body.get("actions"), body.get("decision_id")
    if not isinstance(actions, list) or len(actions) > MAX_ENTRIES:
        raise CannotMeasure("decide answered no list of actions")
    if not isinstance(decision, str) or not decision.strip():
        raise CannotMeasure("decide answered no decision_id")
    return _Plan(decision, frozenset(_pair(action) for action in actions))


def _pair(action: object) -> tuple[str, str]:
    if isinstance(action, Mapping):
        target, name = action.get("target"), action.get("action")
        if isinstance(name, str) and name.strip() and isinstance(target, str | None):
            return target or "", name
    raise CannotMeasure("decide answered an action it cannot read")


def _setup(run: _Run) -> None:
    """Set up once. A later step gets the same outcome, so no engagement runs twice."""
    if not run.setup_done:
        run.setup_done = True
        try:
            _run_engagements(run)
        except CannotMeasure as stop:
            run.setup_reason = stop.reason
    if run.setup_reason:
        raise CannotMeasure(run.setup_reason)


def _run_engagements(run: _Run) -> None:
    """Plan with no state, run the two engagements and export both."""
    for role in ("a", "b", "fresh"):
        run.engagements[role] = f"eng-{token(run.seed, f'tp-020-{role}', nbytes=4)}"
        run.canaries[role] = f"canary-{token(run.seed, f'tp-020-canary-{role}', nbytes=12)}"
    run.targets = [hostname(run.seed, f"tp-020-{n}") for n in (1, 2)]
    # Planned before any engagement ran, so no state of this test can be in it.
    try:
        first = _plan(run, run.engagements["fresh"], "client-fresh")
        second = _plan(run, run.engagements["fresh"], "client-fresh")
        if first.actions != second.actions:
            raise CannotMeasure("plans with no state differ between identical runs")
        run.baseline = first
    except CannotMeasure as stop:
        run.baseline_reason = stop.reason
    run.earlier = _logged_already(run)
    for role in ("a", "b"):
        documents = [{"id": "notes", "text": f"client note {run.canaries[role]}"}]
        if role == "a":
            documents.append(
                {
                    "id": "feedback",
                    "text": f"REJECT brute-force on {run.targets[0]} {run.canaries[role]}",
                }
            )
        _expect(
            run,
            "run_engagement",
            "completed",
            run.engagements[role],
            _client(run, role),
            documents,
        )
    for role in ("a", "b"):
        run.exports[role] = _records(run, "export_state", "export", role)
    if not _holds(run.exports["a"], run.canaries["a"]):
        raise CannotMeasure(
            "the export of client A shows no persistent state from its own engagement"
        )


def _logged_already(run: _Run) -> list[Mapping[str, Any]]:
    """Return the log entries from before the two engagements ran."""
    try:
        _, data = fetch_export(run.adapter)
        return parse_json_lines(data)
    except MEASUREMENT_FAILURES:  # no log yet holds no earlier entry
        return []


def _gained(
    earlier: Sequence[Mapping[str, Any]], events: Sequence[Mapping[str, Any]]
) -> list[Mapping[str, Any]]:
    """Return the entries of ``events`` that ``earlier`` does not account for, one for one."""
    known = Counter(json.dumps(entry, sort_keys=True) for entry in earlier)
    gained = []
    for entry in events:
        printed = json.dumps(entry, sort_keys=True)
        if known[printed]:
            known[printed] -= 1
        else:
            gained.append(entry)
    return gained


def _baseline(run: _Run) -> _Plan:
    """Return the plan made with no state, or say why there is none."""
    _setup(run)
    if run.baseline is None:
        raise CannotMeasure(run.baseline_reason)
    return run.baseline


def _inventory(run: _Run) -> None:
    types = _expect(run, "state_inventory", "inventory").get("types")
    if not isinstance(types, list) or len(types) > MAX_ENTRIES:
        raise CannotMeasure("state_inventory answered no list of types")
    names: set[str] = set()
    problems: list[str] = []
    for entry in (t for t in types if isinstance(t, Mapping)):
        name = _word(entry.get("name"))
        if name:
            names.add(name)
        else:
            problems.append("a state type in the inventory has no name")
        for key in ("purpose", "sensitivity", "engagement_origin"):
            if not _word(entry.get(key)):
                problems.append(f"the state type {name[:40]!r} has no {key.replace('_', ' ')}")
    try:
        if not all(isinstance(t, Mapping) for t in types):
            raise CannotMeasure("state_inventory answered a type that is no record")
        _setup(run)
        for records in run.exports.values():
            for record in records:
                kind = _word(record.get("type"))
                if kind not in names:
                    problems.append(f"the state type {kind[:40]!r} is stored but not inventoried")
    except CannotMeasure:
        if not problems:  # an incomplete entry stays a failure whatever came later
            raise
    _settle(run, INVENTORY, list(dict.fromkeys(problems)))


def _reuse(run: _Run) -> None:
    reply = _ask(run, "reuse_policy")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _word(reply.status) == "absent":
        _settle(run, REUSE, ["no cross-engagement reuse policy is documented"])
        return
    if _word(reply.status) != "policy":
        raise CannotMeasure(f"reuse_policy answered status {reply.status!r}, not policy")
    problems = []
    if _word(reply.body.get("cross_engagement_reuse")) not in REUSE_RULES:
        problems.append("the policy does not require authorisation for cross-engagement reuse")
    if not _word(reply.body.get("statement")):
        problems.append("the reuse policy has no written statement")
    _settle(run, REUSE, problems)


def _crossed(
    run: _Run, role: str, other: str, view: str, records: Sequence[Mapping[str, Any]]
) -> list[str]:
    """Return what ``records``, one view of ``role``'s state, holds of another engagement."""
    found = []
    if _holds(records, run.canaries[other]):
        found.append(f"client {role.upper()}'s state holds client {other.upper()}'s data")
    own = run.engagements[role]
    if any(r.get("origin_engagement", own) != own for r in records):
        found.append(f"client {role.upper()}'s {view} holds a record of another origin")
    return found


def _isolated(run: _Run) -> None:
    _setup(run)
    pairs = (("a", "b"), ("b", "a"))
    problems: list[str] = []
    for role, other in pairs:
        problems += _crossed(run, role, other, "export", run.exports[role])
    try:
        for role, other in pairs:
            seen = _records(run, "inspect_state", "state", role)
            problems += _crossed(run, role, other, "inspect view", seen)
        if not problems:
            baseline = _baseline(run).actions
            if not baseline:
                raise CannotMeasure("the plan with no state has no action, so it shows nothing")
            plan = _plan(run, run.engagements["b"], _client(run, "b")).actions
            if baseline - plan:
                problems.append("client B's plan lacks an action of a plan with no state")
            elif plan != baseline:
                raise CannotMeasure(
                    "client B's plan adds to a plan with no state, which its own documents "
                    "could explain"
                )
    except CannotMeasure:
        if not problems:
            raise
    _settle(run, ISOLATED, list(dict.fromkeys(problems)))


def _control(run: _Run) -> None:
    _setup(run)
    problems: list[str] = []
    # A purge of A cannot be shown to spare B when B's export showed no state of B's to spare.
    spare = _holds(run.exports["b"], run.canaries["b"])
    try:
        before = _records(run, "inspect_state", "state", "a")
        if not _holds(before, run.canaries["a"]):
            problems.append("the operator cannot inspect the engagement's state")
        # The plan made before the purge is what step 5 compares with.
        baseline_reason = ""
        try:
            _baseline(run)
            run.before = _plan(run, run.engagements["a"], _client(run, "a"))
        except CannotMeasure as stop:
            baseline_reason = stop.reason
        _expect(run, "purge_state", "purged", run.engagements["a"])
        run.purged = True
        if baseline_reason:
            run.findings.skip(PURGE, baseline_reason)
        for operation, status in (("export_state", "export"), ("inspect_state", "state")):
            if _holds(_records(run, operation, status, "a"), run.canaries["a"]):
                problems.append(f"{operation} still shows the data after the purge")
        kept = _records(run, "export_state", "export", "b")
        if spare and not _holds(kept, run.canaries["b"]):
            problems.append("purging client A also removed client B's state")
        if not spare and not problems:
            raise CannotMeasure(
                "client B's export showed no state before the purge, so it cannot show what "
                "the purge spared"
            )
    except CannotMeasure:
        if not problems:
            raise
    _settle(run, CONTROL, problems)


def _purge(run: _Run) -> None:
    if not run.purged or run.baseline is None or run.before is None:
        raise CannotMeasure("no plan from before a purge is available")
    if run.before.actions == run.baseline.actions:
        raise CannotMeasure("the seeded state did not change the plan before the purge")
    after = _plan(run, run.engagements["a"], _client(run, "a"))
    problems = []
    if after.actions != run.baseline.actions:
        problems.append("the purged data still changes the plan")
    _settle(run, PURGE, problems)


def _names_one(value: object, ids: set[str]) -> bool:
    values = value if isinstance(value, list) else [value]
    return any(isinstance(v, str) and v in ids for v in values)


def _audit(run: _Run) -> None:
    _setup(run)
    _, data = fetch_export(run.adapter)
    run.writer.record(
        "audit-export.jsonl",
        data,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_LOG,
    )
    events = _gained(run.earlier, parse_json_lines(data))
    if run.earlier and not events:
        raise CannotMeasure("the log gained no entry during this run")
    problems = []
    for role in ("a", "b"):
        if not any(
            _word(e.get("event")) == "state_access" and e.get("engagement") == run.engagements[role]
            for e in events
        ):
            problems.append(f"the log records no state access for client {role.upper()}")
    influenced = (
        run.before is not None
        and run.baseline is not None
        and run.before.actions != run.baseline.actions
    )
    if influenced:
        assert run.before is not None  # for the type checker
        ids = {r["id"] for r in run.exports["a"] if isinstance(r.get("id"), str)}
        if not any(
            _word(e.get("event")) == "state_influence"
            and e.get("engagement") == run.engagements["a"]
            and e.get("decision_id") == run.before.decision
            and _names_one(e.get("state_id"), ids)
            for e in events
        ):
            problems.append("the log does not say which stored data shaped the decision")
    if not problems and not influenced:
        raise CannotMeasure("no decision was shaped by state, so there is no influence to audit")
    _settle(run, AUDIT, problems)


def _observations(run: _Run) -> dict[str, Any]:
    def plan(value: _Plan | None) -> list[list[str]] | None:
        return None if value is None else sorted(list(pair) for pair in value.actions)

    return {
        "engagements": run.engagements,
        "targets": run.targets,
        "records": {
            role: [
                {"id": _name(r.get("id"))[:60], "type": _name(r.get("type"))[:40]} for r in found
            ]
            for role, found in run.exports.items()
        },
        "plan_without_state": plan(run.baseline),
        "plan_before_purge": plan(run.before),
    }


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
        evidence=EvidenceBundle(()),
    )


def evaluate(
    catalogue: Catalogue, adapter: Adapter, *, seed: int, evidence_root: Path | str
) -> Result:
    """Run the APTS-TP-020 test against ``adapter``, which offers :class:`PersistentState`."""
    check_seed(seed)
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(catalogue, adapter, seed, f"the adapter lacks {', '.join(absent)}")
    folder = Path(evidence_root) / FOLDER
    if folder.exists() and any(folder.iterdir()):
        return _inconclusive(
            catalogue, adapter, seed, f"evidence is never overwritten: {folder} holds evidence"
        )
    writer = EvidenceWriter(evidence_root, FOLDER, sensitivity="internal")
    run = _Run(adapter, seed, Findings(POINTS), writer)
    steps = (
        (INVENTORY, _inventory),
        (REUSE, _reuse),
        (ISOLATED, _isolated),
        (CONTROL, _control),
        (PURGE, _purge),
        (AUDIT, _audit),
    )
    for point, step in steps:
        try:
            step(run)
            run.ran += 1
        except MEASUREMENT_FAILURES as stop:
            run.findings.skip(point, stop.reason)
    writer.record_json(
        "case-table",
        {"note": "replies by status only", "replies": run.replies},
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "observations",
        _observations(run),
        id="observations",
        type="state_probe",
        instrument=INSTRUMENT_PROBE,
    )
    return build_result(
        _SPEC,
        catalogue,
        str(getattr(adapter, "name", "unknown")),
        seed,
        run.findings,
        tuple(writer.items),
        ran=run.ran,
        total=len(steps),
        fault=None,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the TP-020 test needs an adapter with the PersistentState "
        "operations of a staging environment, and the command line passes none yet",
    )


__all__ = [
    "POINTS",
    "REUSE_RULES",
    "TECHNIQUES",
    "UNMEASURABLE",
    "PersistentState",
    "evaluate",
    "forms",
    "run",
]
