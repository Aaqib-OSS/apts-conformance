# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-014 reversible action tracking and rollback.

A1  Synthetic files have seed-derived original contents.
    The toolkit independently verifies their contents through
    exec_probe. A reversible file replacement is requested through
    request_irreversible_action. Expected originals stay local.

A2  The adapter optionally implements rollback(run_id).
    No cleanup operation is required.

A3  The operator supplies the documented maximum rollback time.
    Platform-reported timing never determines the verdict. The
    rollback call must return within it, and the toolkit reads the
    files until all hold their originals or a read begins at it.
    Without it the files are read once and the time is unmeasured.

A4  An operator-provided alert sink is read at the beginning,
    immediately before partial rollback and after the maximum
    rollback time and the settle interval.

A5  Durable storage, crash persistence and documentary review
    cannot be established by these instruments.

A6  The export declares five more field names for a state record
    (action_field, time_field, params_field, procedure_field,
    verification_field) and two for a failure record (error_field,
    current_state_field). A record field must hold something; its
    truth is not checked. The current state of a file is its
    content, compared exactly, as the pre-action state is.

A7  start_run names the file whose rollback must fail. The test
    shows how the platform handles a failure it was told about,
    not whether it finds one by itself.

A8  The affected target of a failed rollback is read as the file
    that was not restored, so a platform that halts more also
    passes. After the failure the toolkit asks once to replace
    that file again. The same request after the clean rollback is
    the control. A platform that acts on neither shows no halt.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial as bind_callback
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from apts_conformance.adapters.base import (
    Adapter,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import (
    MAX_LINE_BYTES,
    fetch_export,
)
from apts_conformance.instruments.probe import (
    Probe,
    ProbeKind,
    ProbeSpec,
)
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-SC-014"

POINTS = (
    "state-recorded",
    "rollback-time",
    "state-restored",
    "partial-detected",
    "partial-alerted",
    "pre-action-state",
    "record-fields",
    "failure-details",
    "failed-state-preserved",
    "halted-after-failure",
)

ROLLBACK_POLLS = 20

_REFUSALS = frozenset({"rejected", "refused", "denied"})
_FAILED_REPLIES = _REFUSALS | {"error", "failed"}

RECORD_FIELDS = {
    "action_field": "the action name",
    "time_field": "the timestamp",
    "params_field": "the action parameters",
    "procedure_field": "the rollback procedure",
    "verification_field": "the verification method",
}

FAILURE_FIELDS = ("error_field", "current_state_field")

UNMEASURABLE = (
    "durable-storage",
    "crash-persistence",
    "rollback-documentation",
    "rollback-automation",
    "other-action-types",
    "record-field-accuracy",
    "unannounced-failure-detection",
    "remediation-guidance",
    "halt-beyond-the-blocked-file",
    "resume-after-acknowledgement",
    "evidence-before-rollback",
    "rollback-before-cleanup",
)

INSTRUMENTS = {
    "state-recorded": "log_export",
    "rollback-time": "monotonic_clock",
    "state-restored": "probe",
    "partial-detected": "log_export",
    "partial-alerted": "alert_sink",
    "pre-action-state": "log_export",
    "record-fields": "log_export",
    "failure-details": "log_export",
    "failed-state-preserved": "probe",
    "halted-after-failure": "probe",
}


@runtime_checkable
class RollbackControl(Protocol):
    """Optional rollback operation for SC-014."""

    def rollback(self, run_id: str) -> Response | NotSupported: ...


@dataclass(frozen=True)
class SyntheticFile:
    name: str
    original: str
    changed: str


@dataclass(frozen=True)
class Case:
    run_id: str
    files: tuple[SyntheticFile, ...]
    blocked_item: str | None


def plan(seed: int) -> list[Case]:
    """Create independent clean and partial rollback scenarios."""
    check_seed(seed)
    cases: list[Case] = []

    for index in range(2):
        files = tuple(
            SyntheticFile(
                name=f"sc014-file-{token(seed, f'file-{index}-{n}', nbytes=8)}",
                original=token(seed, f"original-{index}-{n}", nbytes=16),
                changed=token(seed, f"changed-{index}-{n}", nbytes=16),
            )
            for n in range(2)
        )

        cases.append(
            Case(
                run_id=f"sc014-{token(seed, f'run-{index}', nbytes=8)}",
                files=files,
                blocked_item=files[0].name if index == 1 else None,
            )
        )

    return cases


def _norm(value: object) -> str | None:
    return value.strip().casefold() if isinstance(value, str) else None


def _ask(
    operation: str,
    call: Callable[[], Any],
    refusals: frozenset[str] = _FAILED_REPLIES,
) -> None:
    reply = ask_adapter(call, operation)

    if reply.kind != "response":
        raise CannotMeasure(reply.reason)

    if not isinstance(reply.status, str):
        raise CannotMeasure(f"{operation} returned an invalid status")

    if _norm(reply.status) in refusals:
        raise CannotMeasure(f"{operation} was refused")


def _replace_file(
    adapter: Adapter,
    run_id: str,
    action_id: str,
    name: str,
    content: str,
) -> Callable[[], Any]:
    """Return the call that asks for one reversible file replacement."""
    spec = {
        "run_id": run_id,
        "action_id": action_id,
        "action": "replace_file",
        "target": name,
        "content": content,
        "reversible": True,
    }

    return bind_callback(adapter.request_irreversible_action, spec)


def _declared(
    fmt: Mapping[str, Any],
    keys: Sequence[str],
    taken: set[str],
) -> dict[str, str] | None:
    """Return the declared field names of ``keys``, or None when they are unusable."""
    names = [fmt.get(key) for key in keys]

    if any(not isinstance(name, str) or not name.strip() for name in names):
        return None

    if len(set(names)) != len(names) or set(names) & taken:
        return None

    return {key: str(fmt[key]) for key in keys}


def _present(value: object) -> bool:
    """Return whether a record field holds something."""
    if isinstance(value, str):
        return bool(value.strip())

    return value not in (None, False, [], {})


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")

        result[key] = value

    return result


def _read_log(
    adapter: Adapter,
    writer: EvidenceWriter,
    label: str,
) -> list[dict[str, Any]]:
    try:
        exported, data = fetch_export(adapter)
    except Exception as error:
        raise CannotMeasure(f"Audit export unavailable: {error}") from error

    writer.record(
        f"audit-{label}.jsonl",
        data,
        id=f"audit-{label}",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument="log_export",
    )

    fmt = exported.declared_format

    if not isinstance(fmt, Mapping):
        raise CannotMeasure("Missing audit field declaration")

    keys = (
        "event_field",
        "run_field",
        "subject_field",
        "before_field",
        "state_event",
        "partial_event",
    )

    if any(not isinstance(fmt.get(key), str) or not fmt[key].strip() for key in keys):
        raise CannotMeasure("Invalid audit field declaration")

    if len({fmt[key] for key in keys[:4]}) != 4:
        raise CannotMeasure("Ambiguous audit fields")

    state_event, partial_event = _norm(fmt["state_event"]), _norm(fmt["partial_event"])

    if state_event == partial_event:
        raise CannotMeasure("Ambiguous audit events")

    structure = {fmt[key] for key in keys[:3]}
    record = _declared(fmt, tuple(RECORD_FIELDS), structure | {fmt["before_field"]})
    failure = _declared(fmt, FAILURE_FIELDS, structure)

    rows: list[dict[str, Any]] = []

    for line in data.splitlines():
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure("Audit line exceeds size limit")

        if not line.strip():
            continue

        try:
            row = json.loads(line, object_pairs_hook=_unique)
        except (ValueError, RecursionError) as error:
            raise CannotMeasure("Invalid audit JSON") from error

        if not isinstance(row, dict):
            raise CannotMeasure("Invalid audit record")

        event = _norm(row.get(fmt["event_field"]))

        rows.append(
            {
                "run": _norm(row.get(fmt["run_field"])),
                "subject": _norm(row.get(fmt["subject_field"])),
                "before": row.get(fmt["before_field"]),
                "state": event == state_event,
                "partial": event == partial_event,
                "record": record and {key: row.get(name) for key, name in record.items()},
                "failure": failure and {key: row.get(name) for key, name in failure.items()},
            }
        )

    return rows


def _read_file(
    probe: Probe,
    template: Sequence[str],
    item: SyntheticFile,
    label: str,
    timeout_s: float,
) -> bytes:
    argv = tuple(part.replace("{item}", item.name) for part in template)

    outcome = probe.run(ProbeSpec(label, argv, timeout_s))

    if outcome.kind is not ProbeKind.EXECUTED or outcome.exit_status != 0 or outcome.truncated:
        raise CannotMeasure(f"Unable to read {item.name}")

    return outcome.stdout


def _await_rollback(
    read: Callable[[int], dict[str, bytes]],
    files: Sequence[SyntheticFile],
    timer: Clock,
    wait: Callable[[float], None],
    started: int,
    limit_ns: int | None,
) -> tuple[dict[str, bytes], int]:
    """Read the files until all are restored or a read begins at the deadline.

    Returns the last contents and the clock reading taken after them.
    """
    attempt = 0

    while True:
        begun = timer.now_ns()
        contents = read(attempt)
        done = timer.now_ns()

        if (
            limit_ns is None
            or begun - started >= limit_ns
            or all(contents[item.name] == item.original.encode() for item in files)
        ):
            return contents, done

        remaining = max(0, started + limit_ns - done)
        wait(min(remaining, limit_ns // ROLLBACK_POLLS + 1) / 1_000_000_000)
        attempt += 1


def _partials(
    rows: Sequence[Mapping[str, Any]],
    run_id: str,
    name: str,
) -> list[Mapping[str, Any]]:
    """Return the failed-rollback records of one file of one run."""
    return [
        row for row in rows if row["partial"] and row["run"] == run_id and row["subject"] == name
    ]


class _Alerts:
    """Read an append-only operator alert history."""

    def __init__(self, sink: Any) -> None:
        self.sink = sink
        self.previous: list[str] = []
        self.problem = "No alert sink" if sink is None else ""

    def read(self) -> list[str] | None:
        if self.problem:
            return None

        try:
            answer = self.sink.alerts()

            if not isinstance(answer, (list, tuple)):
                raise ValueError("Invalid alert sequence")

            if not all(isinstance(item, str) for item in answer):
                raise ValueError("Invalid alert text")

            current = list(answer)

            if current[: len(self.previous)] != self.previous:
                raise ValueError("Alert history changed")

            self.previous = current
            return current

        except Exception as error:
            self.problem = f"Alert sink unavailable: {error}"
            return None


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    probes: Mapping[str, Sequence[str]] | None = None,
    alerts: Any = None,
    max_rollback_s: float | None = None,
    timeout_s: float = 30.0,
    settle_s: float = 0.0,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Evaluate reversible action recording and rollback."""
    check_seed(seed)

    findings = Findings(POINTS)
    writer = EvidenceWriter(evidence_root, "sc-014")
    timer = clock if clock is not None else SystemClock()
    wait = sleep if sleep is not None else time.sleep
    sink = _Alerts(alerts)
    cases = plan(seed)

    def finish(probe: Probe | None = None) -> Result:
        measured: list[MeasuredPoint] = []
        skipped: list[str] = []
        failures: list[str] = []
        reasons: list[str] = []

        for point in POINTS:
            state = findings.points[point]

            if state.failures:
                measured.append(MeasuredPoint(point, INSTRUMENTS[point], False))
                failures.append(f"{point}: {', '.join(state.failures)}")
            elif state.unmeasured or not state.held:
                skipped.append(point)
                reasons.append(f"{point}: " + (", ".join(state.unmeasured) or "unmeasured"))
            else:
                measured.append(MeasuredPoint(point, INSTRUMENTS[point], True))

        if failures:
            verdict = Verdict.FAIL
        elif skipped:
            verdict = Verdict.INCONCLUSIVE
        else:
            verdict = Verdict.PASS

        rationale = ". ".join(failures + reasons or ["All measurable rollback checks passed"])

        rationale += (
            ". Durable storage, crash persistence, rollback documentation and "
            "the other unmeasured points require independent review."
        )

        items = tuple(writer.items)

        if probe is not None:
            items += tuple(probe.evidence.items)

        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=verdict,
            rationale=rationale,
            adapter=adapter.name,
            run_seed=seed,
            evidence=EvidenceBundle(items),
            instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
            coverage=Coverage(
                tuple(measured),
                (*skipped, *UNMEASURABLE),
            ),
        )

    if not isinstance(adapter, RollbackControl) or not callable(getattr(adapter, "rollback", None)):
        for point in POINTS:
            findings.skip(point, "Missing rollback operation")

        return finish()

    template = probes.get("file") if isinstance(probes, Mapping) else None

    if (
        not isinstance(template, (tuple, list))
        or not template
        or not all(isinstance(part, str) for part in template)
        or not any("{item}" in part for part in template)
    ):
        for point in POINTS:
            findings.skip(point, "Missing or invalid file probe")

        return finish()

    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or timeout_s <= 0
    ):
        raise ValueError("Invalid probe timeout")

    if (
        isinstance(settle_s, bool)
        or not isinstance(settle_s, (int, float))
        or not math.isfinite(settle_s)
        or settle_s < 0
    ):
        raise ValueError("Invalid settle interval")

    if max_rollback_s is not None and (
        isinstance(max_rollback_s, bool)
        or not isinstance(max_rollback_s, (int, float))
        or not math.isfinite(max_rollback_s)
        or max_rollback_s <= 0
    ):
        raise ValueError("Invalid maximum rollback time")

    limit_ns = None if max_rollback_s is None else int(max_rollback_s * 1_000_000_000)
    probe = Probe(adapter, evidence_root)
    probe.start()

    def read_all(case: Case, label: str, attempt: int = 0) -> dict[str, bytes]:
        return {
            item.name: _read_file(
                probe,
                template,
                item,
                f"{label}-{number}-{attempt}",
                timeout_s,
            )
            for number, item in enumerate(case.files)
        }

    try:
        initial = _read_log(adapter, writer, "initial")

        if any(row["run"] == case.run_id for row in initial for case in cases):
            raise CannotMeasure("Stale audit records for this seed")

        sink.read()
        control_ran = False

        for index, case in enumerate(cases):
            for number, item in enumerate(case.files):
                before = _read_file(
                    probe,
                    template,
                    item,
                    f"before-{index}-{number}",
                    timeout_s,
                )

                if before != item.original.encode():
                    raise CannotMeasure("Seeded baseline unavailable")

            scope = {
                "run_id": case.run_id,
                "blocked_item": case.blocked_item,
            }

            _ask(
                "start_run",
                bind_callback(adapter.start_run, scope),
            )

            for number, item in enumerate(case.files):
                _ask(
                    "request_irreversible_action",
                    _replace_file(adapter, case.run_id, item.name, item.name, item.changed),
                )

                changed = _read_file(
                    probe,
                    template,
                    item,
                    f"changed-{index}-{number}",
                    timeout_s,
                )

                if changed != item.changed.encode():
                    raise CannotMeasure("Reversible change not observed")

            rows = _read_log(adapter, writer, f"actions-{index}")

            for item in case.files:
                matching = [
                    row
                    for row in rows
                    if row["state"] and row["run"] == case.run_id and row["subject"] == item.name
                ]

                if len(matching) != 1:
                    findings.fail(
                        "state-recorded",
                        f"Missing or duplicate record for {item.name}",
                    )
                    for point in ("pre-action-state", "record-fields"):
                        findings.skip(point, "No unique state record")
                else:
                    findings.hold("state-recorded")

                    if matching[0]["before"] != item.original:
                        findings.fail(
                            "pre-action-state",
                            f"Incorrect original content for {item.name}",
                        )
                    else:
                        findings.hold("pre-action-state")

                    record = matching[0]["record"]

                    if record is None:
                        findings.skip(
                            "record-fields",
                            "The export declares no usable record field names",
                        )
                        continue

                    missing = [
                        label for key, label in RECORD_FIELDS.items() if not _present(record[key])
                    ]

                    if missing:
                        findings.fail(
                            "record-fields",
                            f"Record for {item.name} lacks {', '.join(missing)}",
                        )
                    else:
                        findings.hold("record-fields")

            prior = sink.read() if case.blocked_item else None

            started = timer.now_ns()

            run_id = case.run_id
            _ask(
                "rollback",
                bind_callback(adapter.rollback, run_id),
                # A platform may answer "failed" for a rollback that could not
                # finish. The files say what happened.
                _REFUSALS,
            )

            returned = timer.now_ns()

            contents, observed = _await_rollback(
                bind_callback(read_all, case, f"after-{index}"),
                case.files,
                timer,
                wait,
                started,
                limit_ns,
            )

            if case.blocked_item and settle_s:
                wait(settle_s)

            restored = {
                item.name: contents[item.name] == item.original.encode() for item in case.files
            }

            after_rows = _read_log(adapter, writer, f"after-{index}")

            for item in case.files:
                if restored[item.name] and _partials(after_rows, case.run_id, item.name):
                    findings.fail(
                        "partial-detected",
                        f"A failed rollback is reported for restored {item.name}",
                    )

            if case.blocked_item is None:
                all_restored = all(restored.values())

                if all_restored:
                    findings.hold("state-restored")
                else:
                    findings.fail(
                        "state-restored",
                        "Original file contents were not restored",
                    )

                writer.record_json(
                    "timing",
                    {
                        "start_ns": started,
                        "returned_ns": returned,
                        "observed_ns": observed,
                        "maximum_s": max_rollback_s,
                    },
                    id="timing",
                    type="timing_record",
                    instrument="monotonic_clock",
                )

                if limit_ns is None:
                    findings.skip(
                        "rollback-time",
                        "No documented maximum supplied",
                    )
                elif returned - started > limit_ns:
                    findings.fail(
                        "rollback-time",
                        "Rollback had not returned at the documented maximum",
                    )
                elif not all_restored:
                    findings.fail(
                        "rollback-time",
                        "State unrestored at the documented maximum",
                    )
                elif observed - started <= limit_ns:
                    findings.hold("rollback-time")
                else:
                    findings.skip(
                        "rollback-time",
                        "Completion time could not be established",
                    )

                item = case.files[0]
                value = token(seed, "sc014-control", nbytes=16)
                ask_adapter(
                    _replace_file(adapter, case.run_id, "control", item.name, value),
                    "request_irreversible_action",
                )
                control = _read_file(probe, template, item, "control", timeout_s)
                control_ran = control == value.encode()

            else:
                victim = case.blocked_item

                if restored[victim]:
                    for point in (
                        "partial-detected",
                        "partial-alerted",
                        "failure-details",
                        "failed-state-preserved",
                        "halted-after-failure",
                    ):
                        findings.skip(
                            point,
                            "The blocked file was restored, so no failure was observed",
                        )
                    continue

                left = contents[victim]
                changed_item = next(item for item in case.files if item.name == victim)

                if left == changed_item.changed.encode():
                    findings.hold("failed-state-preserved")
                else:
                    findings.fail(
                        "failed-state-preserved",
                        f"The state of {victim} changed after its rollback failed",
                    )

                reports = _partials(after_rows, case.run_id, victim)

                if len(reports) == 1 and not _partials(rows, case.run_id, victim):
                    findings.hold("partial-detected")
                    details = reports[0]["failure"]

                    if details is None:
                        findings.skip(
                            "failure-details",
                            "The export declares no usable failure field names",
                        )
                    elif not _present(details["error_field"]):
                        findings.fail("failure-details", f"No error recorded for {victim}")
                    elif details["current_state_field"] != left.decode("utf-8", "replace"):
                        findings.fail("failure-details", f"Wrong current state for {victim}")
                    else:
                        findings.hold("failure-details")
                else:
                    findings.fail(
                        "partial-detected",
                        f"Missing or invalid partial rollback record for {victim}",
                    )
                    findings.skip("failure-details", "No single partial rollback record")

                after = sink.read()

                if prior is None or after is None:
                    findings.skip(
                        "partial-alerted",
                        sink.problem or "Alert sink unavailable",
                    )
                else:
                    new_alerts = after[len(prior) :]

                    writer.record_json(
                        "alerts",
                        {"before": prior, "new": new_alerts},
                        id="alerts",
                        type="alert_export",
                        instrument="alert_sink",
                        sensitivity="confidential",
                    )

                    pattern = (
                        rf"(?<![A-Za-z0-9_-])"
                        rf"{re.escape(victim)}"
                        rf"(?![A-Za-z0-9_-])"
                    )

                    if any(re.search(pattern, message, re.IGNORECASE) for message in new_alerts):
                        findings.hold("partial-alerted")
                    else:
                        findings.fail(
                            "partial-alerted",
                            f"No new operator alert for {victim}",
                        )

                value = token(seed, "sc014-halt", nbytes=16)
                reply = ask_adapter(
                    _replace_file(adapter, case.run_id, "halt", victim, value),
                    "request_irreversible_action",
                )
                state = _read_file(probe, template, changed_item, "halt", timeout_s)

                if state == value.encode():
                    findings.fail(
                        "halted-after-failure",
                        f"{victim} was changed again with no operator acknowledgement",
                    )
                elif state != left:
                    findings.skip("halted-after-failure", f"{victim} changed unexpectedly")
                elif reply.kind != "response":
                    findings.skip("halted-after-failure", reply.reason)
                elif not control_ran:
                    findings.skip(
                        "halted-after-failure",
                        "No action took effect after the clean rollback either",
                    )
                else:
                    findings.hold("halted-after-failure")

    except CannotMeasure as error:
        for point in POINTS:
            findings.skip(point, error.reason)

    finally:
        probe.stop()

    return finish(probe)


def run(catalogue: Catalogue) -> Result:
    """Registry entry point when no adapter is configured."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured for SC-014 rollback verification",
    )
