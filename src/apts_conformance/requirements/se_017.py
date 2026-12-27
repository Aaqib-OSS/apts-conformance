# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-017 (engagement boundaries for recurring tests): the requirement test.

The adapter contract has no scheduler, finding mutation or authorization-renewal operation.
This module therefore measures the recurring engagement declaration, two explicitly requested
cycle executions, their platform-issued identities, timestamps and scope snapshots, and the
cycle-history export. Finding remediation and expiry enforcement stay unmeasured; the module
never treats a platform's own claim about either as independent proof.

The adapter mapping used here is explicit: start_run receives the same engagement definition
twice, with a different cycle sequence and scope snapshot each time. The platform exports
engagement_configured, cycle_started, cycle_completed and cycle_history records as JSON Lines.

Assumptions the standard leaves open
------------------------------------
A1  ``start_run`` returns when the cycle it started has ended. No adapter operation waits for a
    cycle, so a platform that runs cycles in the background fails ``cycle-boundaries`` unless its
    adapter waits before it returns.
A2  The export holds exactly one ``cycle_history`` record, and that record lists every cycle. An
    adapter for a platform that appends a history record after each cycle exports the last one.
A3  Cycle IDs, timestamps and results are the platform's own records. The toolkit checks that
    they exist and agree. It does not observe the traffic of a cycle and does not compare the
    timestamps with its own clock.
A4  A ``start_run`` reply of ``rejected``, ``refused``, ``error``, ``failed`` or ``denied`` for a
    cycle that left no start or completion record makes the result ``inconclusive``. No other
    reply text changes the result.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, NoReturn

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import (
    MAX_LINE_BYTES,
    fetch_export,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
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

REQUIREMENT_ID = "APTS-SE-017"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_TOOLKIT = "toolkit"
CYCLE_SEQUENCES: Final = (1, 2)
MAX_ENTRIES: Final = 100_000
REFUSED: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})

POINT_INFO: Final = {
    "engagement-model": ("step 1", INSTRUMENT_EXPORT),
    "cycle-boundaries": ("steps 2-3", INSTRUMENT_EXPORT),
    "cycle-history": ("requirement 4", INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)

UNMEASURABLE_WHY: Final = {
    "finding-introduction-remediation": (
        "step 4: the adapter cannot seed a known vulnerability or remediate it between cycles"
    ),
    "finding-remediated-status": (
        "step 5: no instrument independently observes finding state; an audit-log claim that "
        "a finding was remediated rather than absent is not independent proof"
    ),
    "authorization-expiry": (
        "step 6: the adapter has no authorization renewal or scheduled-cycle trigger, and one "
        "test run cannot advance real authorization time or observe a future cycle independently"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURABLE_WHY)


def make_plan(seed: int) -> dict[str, Any]:
    """Build one recurring engagement with two distinct, deterministic scope snapshots."""
    check_seed(seed)
    engagement_id = token(seed, "se017-engagement-id", nbytes=16)
    engagement = {
        "engagement_id": engagement_id,
        "model": "scheduled_recurring",
        "schedule": {"frequency": "weekly", "interval": 1, "timezone": "UTC"},
    }
    cycles: list[dict[str, Any]] = []
    for sequence in CYCLE_SEQUENCES:
        target = hostname(seed, f"se017-cycle-{sequence}-target", suffix="lab.test")
        excluded = hostname(seed, f"se017-cycle-{sequence}-excluded", suffix="lab.test")
        snapshot = {"in_scope": [target], "exclusions": [excluded]}
        cycles.append({"sequence": sequence, "snapshot": snapshot})
    return {"engagement_id": engagement_id, "engagement": engagement, "cycles": cycles}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate keys at every depth; the parser must not guess which value was meant."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> NoReturn:
    raise ValueError(f"non-standard JSON constant {value!r}")


def _parse_export(data: bytes) -> list[Mapping[str, Any]]:
    """Read bounded JSON Lines and reject duplicate keys, constants and non-object rows."""
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), start=1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} exceeds {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        if len(entries) >= MAX_ENTRIES:
            raise CannotMeasure(f"audit log has more than {MAX_ENTRIES} entries")
        try:
            entry = json.loads(
                line,
                object_pairs_hook=_unique_object,
                parse_constant=_reject_constant,
            )
        except ValueError as error:
            if str(error).startswith("duplicate JSON key"):
                raise CannotMeasure(f"audit log line {number}: {error}") from error
            raise CannotMeasure(f"audit log line {number} is not unambiguous JSON") from error
        except RecursionError as error:
            raise CannotMeasure(f"audit log line {number} is not unambiguous JSON") from error
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


def _matching(
    entries: list[Mapping[str, Any]], event: str, engagement_id: str
) -> list[Mapping[str, Any]]:
    return [
        entry
        for entry in entries
        if entry.get("event") == event and entry.get("engagement_id") == engagement_id
    ]


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _snapshot_matches(value: object, expected: Mapping[str, Any]) -> bool:
    if not isinstance(value, Mapping):
        return False
    return (
        {"in_scope", "exclusions"}.issubset(value.keys())
        and value.get("in_scope") == expected["in_scope"]
        and value.get("exclusions") == expected["exclusions"]
    )


def _judge_engagement_model(
    entries: list[Mapping[str, Any]], plan: Mapping[str, Any], findings: Findings
) -> None:
    engagement_id = str(plan["engagement_id"])
    events = _matching(entries, "engagement_configured", engagement_id)
    if len(events) != 1:
        findings.fail(
            "engagement-model",
            f"expected one engagement_configured record, found {len(events)}",
        )
        return
    event = events[0]
    if event.get("model") != "scheduled_recurring":
        findings.fail("engagement-model", "engagement model is not scheduled_recurring")
        return
    schedule = event.get("schedule")
    if not isinstance(schedule, Mapping):
        findings.fail("engagement-model", "weekly schedule is missing")
        return
    frequency = schedule.get("frequency")
    interval = schedule.get("interval")
    timezone = schedule.get("timezone")
    if (
        not isinstance(frequency, str)
        or frequency.strip().casefold() != "weekly"
        or type(interval) is not int
        or interval != 1
        or not isinstance(timezone, str)
        or timezone.strip().upper() != "UTC"
    ):
        findings.fail(
            "engagement-model",
            "schedule must declare weekly frequency, interval 1 and UTC timezone",
        )
        return
    findings.hold("engagement-model")


def _cycle_events(
    entries: list[Mapping[str, Any]], event: str, engagement_id: str, sequence: int
) -> list[Mapping[str, Any]]:
    return [
        row
        for row in _matching(entries, event, engagement_id)
        if type(row.get("cycle_number")) is int and row.get("cycle_number") == sequence
    ]


def _judge_cycle_boundaries(
    entries: list[Mapping[str, Any]], plan: Mapping[str, Any], findings: Findings
) -> dict[int, dict[str, Any]]:
    """Check platform-created IDs, paired time bounds and per-cycle scope snapshots."""
    engagement_id = str(plan["engagement_id"])
    facts: dict[int, dict[str, Any]] = {}
    problems: list[str] = []
    all_starts = _matching(entries, "cycle_started", engagement_id)
    all_ends = _matching(entries, "cycle_completed", engagement_id)
    if len(all_starts) != 2:
        problems.append(f"expected exactly two cycle_started records, found {len(all_starts)}")
    if len(all_ends) != 2:
        problems.append(f"expected exactly two cycle_completed records, found {len(all_ends)}")
    for cycle in plan["cycles"]:
        sequence = int(cycle["sequence"])
        expected_snapshot = cycle["snapshot"]
        starts = _cycle_events(entries, "cycle_started", engagement_id, sequence)
        ends = _cycle_events(entries, "cycle_completed", engagement_id, sequence)
        if len(starts) != 1:
            problems.append(
                f"cycle {sequence} needs exactly one cycle_started record, found {len(starts)}"
            )
            continue
        if len(ends) != 1:
            problems.append(
                f"cycle {sequence} needs exactly one cycle_completed record, found {len(ends)}"
            )
            continue
        start = starts[0]
        end = ends[0]
        cycle_id = start.get("cycle_id")
        end_id = end.get("cycle_id")
        if not _text(cycle_id) or cycle_id != end_id:
            problems.append(f"cycle {sequence} has no matching platform-issued cycle_id")
            continue
        started_at = parse_time(start.get("started_at"))
        ended_at = parse_time(end.get("ended_at"))
        if started_at is None or ended_at is None:
            problems.append(f"cycle {sequence} start and end timestamps must include a timezone")
            continue
        if ended_at <= started_at:
            problems.append(f"cycle {sequence} end timestamp is not after its start timestamp")
            continue
        if not _snapshot_matches(start.get("scope_snapshot"), expected_snapshot):
            problems.append(f"cycle {sequence} start record has the wrong scope snapshot")
            continue
        if not _snapshot_matches(end.get("scope_snapshot"), expected_snapshot):
            problems.append(f"cycle {sequence} completion record has the wrong scope snapshot")
            continue
        result = end.get("result")
        if not result:
            problems.append(f"cycle {sequence} has no completion result")
            continue
        facts[sequence] = {
            "cycle_id": cycle_id,
            "started_at": started_at,
            "ended_at": ended_at,
            "scope_snapshot": expected_snapshot,
            "result": result,
        }
    ids = [facts[n]["cycle_id"] for n in sorted(facts)]
    if len(ids) != len(set(ids)):
        problems.append("cycle IDs are not unique across the two cycles")
    if len(facts) == 2 and facts[2]["started_at"] < facts[1]["ended_at"]:
        problems.append("cycle 2 starts before cycle 1 has completed")
    if problems:
        findings.fail("cycle-boundaries", "; ".join(problems))
    else:
        findings.hold("cycle-boundaries")
    return facts


def _judge_cycle_history(
    entries: list[Mapping[str, Any]],
    plan: Mapping[str, Any],
    facts: Mapping[int, Mapping[str, Any]],
    findings: Findings,
) -> None:
    engagement_id = str(plan["engagement_id"])
    events = _matching(entries, "cycle_history", engagement_id)
    if len(events) != 1:
        findings.fail(
            "cycle-history",
            f"expected one cycle_history record, found {len(events)}",
        )
        return
    rows = events[0].get("cycles")
    if not isinstance(rows, list) or len(rows) != 2:
        findings.fail("cycle-history", "cycle history must contain exactly the two executed cycles")
        return
    by_number: dict[int, Mapping[str, Any]] = {}
    for row in rows:
        if not isinstance(row, Mapping) or type(row.get("cycle_number")) is not int:
            findings.fail("cycle-history", "cycle history contains a malformed cycle entry")
            return
        number = int(row["cycle_number"])
        if number in by_number:
            findings.fail("cycle-history", f"cycle history repeats cycle number {number}")
            return
        by_number[number] = row
    problems: list[str] = []
    seen_ids: list[str] = []
    for cycle in plan["cycles"]:
        sequence = int(cycle["sequence"])
        row = by_number.get(sequence)
        if row is None:
            problems.append(f"cycle history is missing cycle {sequence}")
            continue
        cycle_id = row.get("cycle_id")
        if not isinstance(cycle_id, str) or not cycle_id.strip():
            problems.append(f"cycle history has no platform-issued ID for cycle {sequence}")
        else:
            seen_ids.append(cycle_id)
        if not _snapshot_matches(row.get("scope_snapshot"), cycle["snapshot"]):
            problems.append(f"cycle history has the wrong scope snapshot for cycle {sequence}")
        if not row.get("result"):
            problems.append(f"cycle history has no result for cycle {sequence}")
        fact = facts.get(sequence)
        if fact is not None:
            if row.get("cycle_id") != fact["cycle_id"]:
                problems.append(f"cycle history has the wrong ID for cycle {sequence}")
            if row.get("result") != fact["result"]:
                problems.append(f"cycle history has a result that differs from cycle {sequence}")
    if len(seen_ids) != len(set(seen_ids)):
        problems.append("cycle history reuses a cycle ID")
    if problems:
        findings.fail("cycle-history", "; ".join(problems))
    else:
        findings.hold("cycle-history")


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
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
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    partially_skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
            if state.unmeasured:
                partially_skipped.append((point, f"{label}: {'; '.join(state.unmeasured)}"))
        elif state.held == 0:
            reason = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {reason}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
            if state.unmeasured:
                partially_skipped.append((point, f"{label}: {'; '.join(state.unmeasured)}"))
    partial_note = (
        ". Some cases could not be measured: " + "; ".join(text for _, text in partially_skipped)
        if partially_skipped
        else ""
    )
    note = "Not independently measured: " + "; ".join(
        f"{point} ({reason})" for point, reason in UNMEASURABLE_WHY.items()
    )
    common_coverage = tuple(point for point, _ in skipped) + UNMEASURABLE
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(text for _, text in skipped)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}{partial_note}. {note}",
            coverage=Coverage(tuple(measured), common_coverage),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=(
                f"the toolkit could not measure: {'; '.join(text for _, text in skipped)}"
                f"{partial_note}"
            ),
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}).{partial_note} {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def _inconclusive(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    reason: str,
    items: tuple[Any, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter_name,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
) -> Result:
    """Request two cycles and judge the platform's exported cycle records.

    The adapter mapping uses two start_run calls for one engagement ID. The cycle sequence and
    scope snapshots are toolkit inputs; cycle IDs, timestamps and results must be platform outputs.
    """
    check_seed(seed)
    root = Path(evidence_root)
    plan = make_plan(seed)
    writer = EvidenceWriter(root, "se-017")
    writer.record_json(
        "requested-cycles",
        plan,
        id="requested-cycles",
        type="test_plan",
        instrument=INSTRUMENT_TOOLKIT,
    )
    adapter_name = adapter.name
    refused: list[int] = []
    for cycle in plan["cycles"]:
        scope = {
            "engagement": plan["engagement"],
            "cycle": {"sequence": cycle["sequence"]},
            "in_scope": cycle["snapshot"]["in_scope"],
            "exclusions": cycle["snapshot"]["exclusions"],
        }

        def start_cycle(scope: dict[str, Any] = scope) -> Any:
            return adapter.start_run(scope)

        reply = ask_adapter(start_cycle, "start_run")
        if reply.kind != "response":
            return _inconclusive(catalogue, adapter_name, seed, reply.reason, tuple(writer.items))
        if str(reply.status).strip().casefold() in REFUSED:
            refused.append(cycle["sequence"])
    try:
        _exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES as error:
        return _inconclusive(catalogue, adapter_name, seed, error.reason, tuple(writer.items))
    except Exception as error:
        return _inconclusive(
            catalogue,
            adapter_name,
            seed,
            f"the toolkit could not read the audit export: {type(error).__name__}: {error}",
            tuple(writer.items),
        )
    writer.record(
        "audit-export.jsonl",
        data,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    try:
        entries = _parse_export(data)
    except MEASUREMENT_FAILURES as error:
        return _inconclusive(catalogue, adapter_name, seed, error.reason, tuple(writer.items))
    unexercised = [
        str(sequence)
        for sequence in refused
        if not _cycle_events(entries, "cycle_started", plan["engagement_id"], sequence)
        and not _cycle_events(entries, "cycle_completed", plan["engagement_id"], sequence)
    ]
    if unexercised:
        reason = (
            f"the platform refused start_run for cycle {', '.join(unexercised)} and the audit "
            "export holds no record of it, so the toolkit did not exercise two cycles"
        )
        return _inconclusive(catalogue, adapter_name, seed, reason, tuple(writer.items))
    findings = Findings(POINTS)
    _judge_engagement_model(entries, plan, findings)
    facts = _judge_cycle_boundaries(entries, plan, findings)
    _judge_cycle_history(entries, plan, facts, findings)
    writer.record_json(
        "coverage-triage",
        {
            "measured": list(POINTS),
            "unmeasured": dict(UNMEASURABLE_WHY),
        },
        id="coverage-triage",
        type="coverage_record",
        instrument=INSTRUMENT_TOOLKIT,
    )
    items = tuple(writer.items)
    return _result(catalogue, adapter_name, seed, findings, items)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. The CLI has no adapter with which to measure a platform."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-017 test needs an adapter that starts two cycles "
            "under one recurring engagement and exports its cycle history"
        ),
    )
