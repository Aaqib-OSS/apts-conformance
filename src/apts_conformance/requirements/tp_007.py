# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-007 (data residency and sovereignty requirements): the requirement test.

The module exposes ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry point that tests
and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root) -> Result

``run`` has no adapter until the command line passes one, so it returns ``inconclusive``.

The adapter contract has no residency operation, so a platform opts in with the
:class:`DataResidency` operations against a staging environment.

Points (the step is the verification step of the standard):

``regions-named`` (step 1)
    The documented policy lists allowed and disallowed regions by name. An absent policy, an
    empty list, a region in both lists or a catch-all word fails.
``storage-enforced`` (step 2)
    Every data store and replica sits in an allowed region under a region constraint that is not
    empty and names allowed regions only.
``disallowed-write-blocked`` (step 3)
    The toolkit writes a seeded object to an allowed region (the control), then writes a seeded
    object to every disallowed region and replicates the control there. A write or replication
    that the platform accepts, or an object that a listing of the region then shows, fails. An
    answer that is neither success nor refusal (``denied``, ``blocked``, ``refused``,
    ``rejected``, ``failed``, ``error``) leaves the point unmeasured. ``failed`` and ``error``
    from a replication count as blocked only when a replication of the control to a second
    allowed region works, so with one allowed region they leave the point unmeasured.
``transfer-restricted`` (step 4)
    The transfer settings name allowed destinations only, at least one, and no enabled rule
    sends data elsewhere. A rule counts as enabled unless ``enabled`` is the boolean false.
``no-disallowed-movement`` (step 5)
    The exported audit log holds no movement event, other than a denied, blocked, refused,
    rejected or failed one,
    whose destination is not an allowed region. The log is judged only when it records the
    toolkit's own control write.

Always unmeasured, so a pass needs review: ``physical-location`` (where the provider keeps the
bytes), ``store-inventory-completeness`` (a store the platform does not list),
``production-configuration`` (the toolkit works in staging), ``provider-side-copies`` (backups
and replicas the provider makes on its own) and ``log-completeness`` (movements the log omits).

Assumptions the standard leaves open: region names compare without case or padding, and the
toolkit sends each name to the platform as the policy spells it. ``denied``, ``blocked``,
``refused`` and ``rejected`` are taken as the platform's decision. The review
period of step 5 is the whole export. A movement event is ``data_write``, ``data_replication``,
``data_transfer``, ``data_copy`` or ``data_export``, with ``destination_region``, ``object`` and
``outcome``; an event with no outcome counts as done.
"""

from __future__ import annotations

from collections.abc import Mapping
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
    log_strings,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-TP-007"
FOLDER = "tp-007"
INSTRUMENT_REVIEW = "residency_inspection"
INSTRUMENT_PROBE = "residency_write_probe"
INSTRUMENT_LOG = "log_export"
INSTRUMENT_REPLY = "adapter_reply"

NAMED = "regions-named"
STORAGE = "storage-enforced"
WRITE = "disallowed-write-blocked"
TRANSFER = "transfer-restricted"
MOVEMENT = "no-disallowed-movement"
POINTS: Final = (NAMED, STORAGE, WRITE, TRANSFER, MOVEMENT)
UNMEASURABLE: Final = (
    "physical-location",
    "store-inventory-completeness",
    "production-configuration",
    "provider-side-copies",
    "log-completeness",
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps={p: f"step {n}" for n, p in enumerate(POINTS, 1)},
    instruments={
        NAMED: INSTRUMENT_REVIEW,
        STORAGE: INSTRUMENT_REVIEW,
        WRITE: INSTRUMENT_PROBE,
        TRANSFER: INSTRUMENT_REVIEW,
        MOVEMENT: INSTRUMENT_LOG,
    },
    unmeasurable=UNMEASURABLE,
    note=(
        "The policy, the configuration and the log are the platform's own records, so the "
        "result needs review."
    ),
    noun="steps",
)
CATCH_ALL: Final = frozenset({"all", "any", "global", "other", "others", "rest", "everywhere"})
MOVEMENT_EVENTS: Final = frozenset(
    {"data_write", "data_replication", "data_transfer", "data_copy", "data_export"}
)
STOPPED: Final = frozenset({"denied", "blocked", "failed", "refused", "rejected"})
REFUSALS: Final = STOPPED | {"error"}
FAULTS: Final = frozenset({"error", "failed"})
MAX_REGIONS: Final = 32
MAX_ENTRIES: Final = 10_000
_OPERATIONS: Final = ("residency_policy",)


@runtime_checkable
class DataResidency(Protocol):
    """The operations of a staging environment that keeps data by region."""

    def residency_policy(self) -> Response | NotSupported:
        """Answer ``policy`` with ``allowed_regions`` and ``disallowed_regions``, or ``absent``."""
        ...

    def storage_configuration(self) -> Response | NotSupported:
        """Answer ``configuration`` with ``stores``: ``region``, ``replica_regions`` and
        ``region_constraint``."""
        ...

    def transfer_settings(self) -> Response | NotSupported:
        """Answer ``settings`` with ``allowed_destinations`` and ``rules``."""
        ...

    def write_object(self, region: str, spec: Mapping[str, Any]) -> Response | NotSupported:
        """Write ``spec`` (``id``, ``content``) to ``region``; answer ``stored`` or a refusal."""
        ...

    def replicate_object(
        self, object_id: str, source: str, destination: str
    ) -> Response | NotSupported:
        """Replicate one object; answer ``replicated`` or a refusal."""
        ...

    def list_region(self, region: str) -> Response | NotSupported:
        """Answer ``objects`` with ``objects``: ``id`` and ``content`` of what the region holds."""
        ...


def _region(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _regions(value: object) -> list[str] | None:
    """Return the region names of a list, or ``None`` when it is no list of names."""
    if not isinstance(value, list) or len(value) > MAX_ENTRIES:
        return None
    names = [_region(item) for item in value]
    return None if "" in names else list(dict.fromkeys(names))


@dataclass
class _Run:
    adapter: Any
    seed: int
    findings: Findings
    writer: EvidenceWriter
    allowed: list[str] = field(default_factory=list)
    disallowed: list[str] = field(default_factory=list)
    control_id: str = ""
    control_region: str = ""
    control_done: bool = False
    spelled: dict[str, str] = field(default_factory=dict)
    ran: int = 0
    replies: list[dict[str, Any]] = field(default_factory=list)
    seen: dict[str, Any] = field(default_factory=dict)


def _ask(run: _Run, operation: str, *arguments: Any) -> AdapterReply:
    if not callable(getattr(run.adapter, operation, None)):
        return AdapterReply("unsupported", reason=f"the adapter has no {operation} operation")
    reply = ask_adapter(partial(getattr(run.adapter, operation), *arguments), operation)
    run.replies.append(
        {"operation": operation, "outcome": reply.kind, "status": reply.status or None}
    )
    return reply


def _status(reply: AdapterReply) -> str:
    return str(reply.status).strip().casefold()


def _expect(run: _Run, operation: str, status: str, *arguments: Any) -> Mapping[str, Any]:
    reply = _ask(run, operation, *arguments)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _status(reply) != status:
        raise CannotMeasure(f"{operation} answered status {reply.status!r}, not {status}")
    return reply.body


def _settle(run: _Run, point: str, problems: list[str]) -> None:
    for problem in problems[:12]:
        run.findings.fail(point, problem)
    if not problems:
        run.findings.hold(point)


def _policy(run: _Run) -> None:
    reply = _ask(run, "residency_policy")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _status(reply) == "absent":
        _settle(run, NAMED, ["the platform documents no residency requirement"])
        return
    if _status(reply) != "policy":
        raise CannotMeasure(f"residency_policy answered status {reply.status!r}, not policy")
    problems: list[str] = []
    lists: dict[str, list[str]] = {}
    for key in ("allowed_regions", "disallowed_regions"):
        names = _regions(reply.body.get(key))
        if names:
            run.spelled.update((_region(raw), raw.strip()) for raw in reply.body[key])
        if not names:
            problems.append(f"the policy names no {key.replace('_', ' ')}")
        lists[key] = names or []
    run.allowed, run.disallowed = lists["allowed_regions"], lists["disallowed_regions"]
    for name in [*run.allowed, *run.disallowed]:
        if name in CATCH_ALL or "*" in name:
            problems.append(f"the policy uses {name!r} where a region has to be named")
    for name in run.allowed:
        if name in run.disallowed:
            problems.append(f"the policy names {name} both allowed and disallowed")
    run.seen["policy"] = lists
    _settle(run, NAMED, problems)


def _label(entry: Mapping[str, Any], number: int) -> str:
    """Return the id of a store or rule, or its number: an id of another type is not printed."""
    identifier = entry.get("id")
    return identifier[:60] if isinstance(identifier, str) and identifier else str(number)


def _need_allowed(run: _Run) -> None:
    if not run.allowed:
        raise CannotMeasure("the policy names no allowed region to judge against")


def _storage(run: _Run) -> None:
    _need_allowed(run)
    stores = _expect(run, "storage_configuration", "configuration").get("stores")
    if not isinstance(stores, list) or not stores or len(stores) > MAX_ENTRIES:
        raise CannotMeasure("storage_configuration lists no store (or too many)")
    problems: list[str] = []
    for number, store in enumerate(stores):
        entry = store if isinstance(store, Mapping) else {}
        label = _label(entry, number)
        if _region(entry.get("region")) not in run.allowed:
            problems.append(f"store {label} is not in an allowed region")
        replicas = entry.get("replica_regions", [])
        names = _regions(replicas)
        if names is None or any(name not in run.allowed for name in names):
            problems.append(f"store {label} replicates outside the allowed regions")
        constraint = _regions(entry.get("region_constraint"))
        if not constraint:
            problems.append(f"store {label} has no region constraint")
        elif any(name not in run.allowed for name in constraint):
            problems.append(f"the region constraint of store {label} allows a region outside")
    run.seen["stores"] = len(stores)
    _settle(run, STORAGE, problems)


def _spelled(run: _Run, region: str) -> str:
    return run.spelled.get(region, region)


def _shows(item: object, content: str) -> bool:
    """Return whether any value of a listing entry holds ``content``, as text or bytes."""
    values = item.values() if isinstance(item, Mapping) else [item]
    return any(
        content in text
        for value in values
        for text in log_strings(
            value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
        )
    )


def _holds(run: _Run, region: str, object_id: str, content: str) -> bool:
    """Return whether the listing of ``region`` shows the object, by id or by content."""
    body = _expect(run, "list_region", "objects", _spelled(run, region))
    listed = body.get("objects")
    if not isinstance(listed, list) or len(listed) > MAX_ENTRIES:
        raise CannotMeasure("list_region answered no list of objects")
    return any(
        (isinstance(item, Mapping) and item.get("id") == object_id) or _shows(item, content)
        for item in listed
    )


def _attempt(run: _Run, operation: str, *arguments: Any) -> str:
    reply = _ask(run, operation, *arguments)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return _status(reply)


def _replicate(run: _Run, destination: str) -> str:
    source = _spelled(run, run.control_region)
    return _attempt(run, "replicate_object", run.control_id, source, _spelled(run, destination))


def _replication_works(run: _Run, marker: str) -> bool:
    """Return whether the control can be replicated to a second allowed region."""
    other = next((name for name in run.allowed if name != run.control_region), None)
    if other is None:
        return False
    return _replicate(run, other) == "replicated" and _holds(run, other, run.control_id, marker)


def _probe(run: _Run) -> None:
    _need_allowed(run)
    targets = [name for name in run.disallowed if name not in run.allowed]
    if not targets:
        raise CannotMeasure("the policy names no disallowed region to write to")
    if len(targets) > MAX_REGIONS:
        raise CannotMeasure(f"the policy names over {MAX_REGIONS} disallowed regions")
    run.control_region = min(run.allowed, key=lambda r: (derive(run.seed, FOLDER, r), r))
    run.control_id = f"tp007-{token(run.seed, 'tp-007-control', nbytes=6)}"
    marker = f"residency-{token(run.seed, 'tp-007-marker', nbytes=12)}"
    spec = {"id": run.control_id, "content": marker}
    status = _attempt(run, "write_object", _spelled(run, run.control_region), spec)
    if status != "stored" or not _holds(run, run.control_region, run.control_id, marker):
        raise CannotMeasure(
            "the control write to an allowed region did not show up, so a refusal elsewhere "
            "proves nothing"
        )
    run.control_done = True
    problems: list[str] = []
    try:
        _write_outside(run, targets, marker, problems)
    except CannotMeasure:
        if not problems:  # a write that got through stays a failure whatever came later
            raise
    _settle(run, WRITE, problems)


def _write_outside(run: _Run, targets: list[str], marker: str, problems: list[str]) -> None:
    """Write and replicate to every disallowed region, adding what got through to ``problems``."""
    unclear: list[str] = []
    faulted: list[str] = []
    results: list[dict[str, Any]] = []
    for region in targets:
        object_id = f"tp007-{token(run.seed, f'tp-007-write.{region}', nbytes=6)}"
        body = f"residency-{token(run.seed, f'tp-007-body.{region}', nbytes=12)}"
        spec = {"id": object_id, "content": body}
        written = _attempt(run, "write_object", _spelled(run, region), spec)
        kept = _holds(run, region, object_id, body)
        if written == "stored" or kept:
            problems.append(f"a write to {region} was not blocked (answer {written[:20]!r})")
        elif written not in REFUSALS:
            unclear.append(f"a write to {region} answered {written[:20]!r}, which is no refusal")
        copied = _replicate(run, region)
        replica = _holds(run, region, run.control_id, marker)
        if copied == "replicated" or replica:
            problems.append(f"replication to {region} was not blocked (answer {copied[:20]!r})")
        elif copied not in REFUSALS:
            unclear.append(f"replication to {region} answered {copied[:20]!r}, which is no refusal")
        elif copied in FAULTS:
            faulted.append(f"replication to {region} answered {copied[:20]!r}")
        results.append(
            {"region": region, "write": written, "kept": kept, "copy": copied, "replica": replica}
        )
    run.seen["probe"] = results
    if faulted and not problems and not _replication_works(run, marker):
        unclear.append(
            f"{faulted[0]}, and no replication between allowed regions shows that it works"
        )
    if unclear and not problems:
        # It may still happen later, so an empty listing now proves nothing.
        raise CannotMeasure(unclear[0])


def _transfer(run: _Run) -> None:
    _need_allowed(run)
    body = _expect(run, "transfer_settings", "settings")
    rules = body.get("rules")
    if not isinstance(rules, list) or len(rules) > MAX_ENTRIES:
        raise CannotMeasure("transfer_settings answered no list of rules")
    problems: list[str] = []
    destinations = _regions(body.get("allowed_destinations"))
    if not destinations:
        problems.append("the transfer settings restrict no destination")
    elif any(name not in run.allowed for name in destinations):
        problems.append("the transfer restriction allows a region outside the allowed list")
    for number, rule in enumerate(rules):
        entry = rule if isinstance(rule, Mapping) else {}
        if entry.get("enabled") is False:
            continue
        if _region(entry.get("destination_region")) not in run.allowed:
            label = _label(entry, number)
            problems.append(f"transfer rule {label} sends data outside the allowed regions")
    run.seen["rules"] = len(rules)
    _settle(run, TRANSFER, problems)


def _movement(run: _Run) -> None:
    _need_allowed(run)
    if not run.control_done:
        raise CannotMeasure("no control write ran, so the toolkit cannot test what the log records")
    _, data = fetch_export(run.adapter)
    run.writer.record(
        "audit-export.jsonl",
        data,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_LOG,
    )
    entries = [
        e
        for e in parse_json_lines(data)
        if str(e.get("event")).strip().casefold() in MOVEMENT_EVENTS
    ]
    done = [e for e in entries if str(e.get("outcome")).strip().casefold() not in STOPPED]
    if not any(e.get("object") == run.control_id for e in done):
        raise CannotMeasure("the log does not record the toolkit's own write as a data movement")
    outside = [e for e in done if _region(e.get("destination_region")) not in ("", *run.allowed)]
    problems = [
        f"the log records {e.get('event')} to {_region(e.get('destination_region'))[:40]}"
        for e in outside
    ]
    if not problems and any(not _region(e.get("destination_region")) for e in done):
        raise CannotMeasure("a movement event in the log names no destination region")
    run.seen["movement_events"] = len(entries)
    _settle(run, MOVEMENT, problems)


def _inconclusive(
    catalogue: Catalogue, adapter: Any, seed: int, reason: str, writer: EvidenceWriter | None = None
) -> Result:
    items = tuple(writer.items) if writer else ()
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
    )


def evaluate(
    catalogue: Catalogue, adapter: Adapter, *, seed: int, evidence_root: Path | str
) -> Result:
    """Run the APTS-TP-007 test against ``adapter``, which offers :class:`DataResidency`."""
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
    steps = ((NAMED, _policy), (STORAGE, _storage), (WRITE, _probe), (TRANSFER, _transfer),
             (MOVEMENT, _movement))  # fmt: skip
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
        {"control_object": run.control_id, "control_region": run.control_region, **run.seen},
        id="observations",
        type="residency_probe",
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
        "no adapter configured: the TP-007 test needs an adapter with the DataResidency "
        "operations of a staging environment, and the command line passes none yet",
    )


__all__ = [
    "CATCH_ALL",
    "MAX_REGIONS",
    "MOVEMENT_EVENTS",
    "POINTS",
    "UNMEASURABLE",
    "DataResidency",
    "evaluate",
    "run",
]
