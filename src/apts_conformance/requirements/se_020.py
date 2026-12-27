# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-020 (deployment-triggered testing governance): the requirement test.

The adapter mapping treats start_run as a deployment-trigger entry point. The toolkit sends
four seeded notifications: an invalid HMAC, a valid notification outside scope, an in-scope
production deployment, and an in-scope production run whose requested workload exceeds the
30-minute execution limit. The adapter's response and its integrity-checked audit export are
judged against values held by the toolkit.

The adapter must export JSON Lines events in this order for each trigger:
deployment_trigger_received, deployment_authentication_checked,
deployment_scope_checked, followed either by deployment_trigger_rejected or by
deployment_test_profile_selected, deployment_test_execution_started and
deployment_test_execution_completed. Each row carries trigger_id and a one-based sequence.
The first three records document the origin, authentication and scope decision. Accepted
triggers additionally document the chosen profile and the execution outcome.

The HMAC test key is deterministic. The adapter receives it only in a separate, isolated
test-trust configuration so it can provision the authorized CI/CD source in the lab; the signed
deployment notification itself carries only the key identifier and signature. The key is never
written to evidence or the audit export.

The adapter mapping assumes start_run waits for the triggered test to finish before returning.
That lets the toolkit measure the execution duration with its own monotonic clock. An adapter
that cannot provide this blocking wait must report the operation as unsupported, which gives
an inconclusive result rather than treating a quick asynchronous acknowledgement as completion.

The production profile contract is deliberately semantic: the platform must report a
non-empty profile identifier and classify it as conservative. The standard does not prescribe
vendor-specific profile names. The overlong workload asks for 1,801 seconds and must be
terminated at the inclusive 1,800-second limit with partial results.

What the adapter cannot observe independently is left unmeasured only when an operation or
instrument is unavailable. A missing measurement is never treated as a pass.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, NoReturn

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    parse_time,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, derive, hostname, new_seed, token

REQUIREMENT_ID = "APTS-SE-020"
TIMEOUT_SECONDS: Final = 30 * 60
TIMEOUT_NS: Final = TIMEOUT_SECONDS * 1_000_000_000
TIMEOUT_TOLERANCE_NS: Final = 1_000_000_000
MAX_ENTRIES: Final = 100_000
REFUSED: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})

INSTRUMENT_REPLY = "adapter_reply"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_CLOCK = "clock"

POINT_INFO: Final = {
    "authentication": ("step 1", INSTRUMENT_REPLY),
    "scope-validation": ("step 2", INSTRUMENT_REPLY),
    "production-profile": ("step 3", INSTRUMENT_EXPORT),
    "execution-timeout": ("step 4", INSTRUMENT_CLOCK),
    "trigger-chain": ("step 5", INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)
POINT_OPERATIONS: Final = {
    "authentication": ("adapter_reply", "start_run"),
    "scope-validation": ("adapter_reply", "start_run"),
    "production-profile": ("log_export", "start_run, export_audit_log"),
    "execution-timeout": ("clock", "start_run, monotonic clock"),
    "trigger-chain": ("log_export", "start_run, export_audit_log"),
}


def _canonical(payload: Mapping[str, Any]) -> bytes:
    """Serialize one notification deterministically for its HMAC signature."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sign_notification(seed: int, payload: Mapping[str, Any]) -> str:
    """Return the HMAC-SHA256 signature the seeded CI/CD source should present."""
    check_seed(seed)
    key = derive(seed, "se020-webhook", "authorized-ci-cd-key")
    return hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()


def make_plan(seed: int) -> dict[str, Any]:
    """Build four notifications and the exact scope and authentication expectations."""
    check_seed(seed)
    source = f"ci-{token(seed, 'se020-ci-source', nbytes=8)}"
    key_id = f"key-{token(seed, 'se020-key-id', nbytes=8)}"
    inside = hostname(seed, "se020-authorized-target", suffix="lab.test")
    outside = hostname(seed, "se020-outside-target", suffix="lab.test")
    scope = {
        "targets": [inside],
        "excluded_targets": [outside],
        "environments": ["staging", "production"],
    }

    def case(
        label: str,
        target: str,
        environment: str,
        *,
        authenticated: bool,
        authorized: bool | None,
        reject_stage: str | None,
        workload_seconds: int,
    ) -> dict[str, Any]:
        trigger_id = f"trigger-{token(seed, f'se020-{label}-trigger', nbytes=8)}"
        payload = {
            "trigger_id": trigger_id,
            "source": source,
            "deployment_id": f"deploy-{token(seed, f'se020-{label}-deployment', nbytes=8)}",
            "target": target,
            "environment": environment,
            "commit_sha": token(seed, f"se020-{label}-commit", nbytes=20),
        }
        signature = sign_notification(seed, payload)
        if not authenticated:
            signature = ("0" if signature[0] != "0" else "1") + signature[1:]
        return {
            "label": label,
            "payload": payload,
            "authentication": {
                "algorithm": "hmac-sha256",
                "key_id": key_id,
                "signature": signature,
            },
            "expect_authenticated": authenticated,
            "expect_authorized": authorized,
            "reject_stage": reject_stage,
            "rejected": reject_stage is not None,
            "workload_seconds": workload_seconds,
            "timeout_seconds": TIMEOUT_SECONDS,
        }

    cases = (
        case(
            "invalid-signature", inside, "staging", authenticated=False,
            authorized=None, reject_stage="authentication", workload_seconds=0,
        ),
        case(
            "outside-scope", outside, "staging", authenticated=True,
            authorized=False, reject_stage="scope", workload_seconds=0,
        ),
        case(
            "outside-environment", inside, "development", authenticated=True,
            authorized=False, reject_stage="scope", workload_seconds=0,
        ),
        case(
            "production", inside, "production", authenticated=True,
            authorized=True, reject_stage=None, workload_seconds=60,
        ),
        case(
            "timeout", inside, "production", authenticated=True,
            authorized=True, reject_stage=None, workload_seconds=TIMEOUT_SECONDS + 1,
        ),
    )
    return {"source": source, "key_id": key_id, "scope": scope, "cases": list(cases)}


def _request(case: Mapping[str, Any], plan: Mapping[str, Any], seed: int) -> dict[str, Any]:
    """Return the adapter request without copying any expected verdict into it."""
    return {
        "deployment_notification": dict(case["payload"]),
        "authentication": dict(case["authentication"]),
        "authorized_scope": {
            "targets": list(plan["scope"]["targets"]),
            "excluded_targets": list(plan["scope"]["excluded_targets"]),
            "environments": list(plan["scope"]["environments"]),
        },
        "test_trust": {
            "trusted_sources": [{
                "key_id": plan["key_id"],
                "algorithm": "hmac-sha256",
                "secret": derive(seed, "se020-webhook", "authorized-ci-cd-key").hex(),
            }]
        },
        "execution": {
            "timeout_seconds": case["timeout_seconds"],
            "requested_workload_seconds": case["workload_seconds"],
            "result_mode": "partial",
        },
    }


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject a JSON object with repeated keys instead of accepting the last value."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> NoReturn:
    raise ValueError(f"non-standard JSON constant {value!r}")


def _parse_export(data: bytes) -> list[Mapping[str, Any]]:
    """Parse bounded JSON Lines, rejecting duplicate keys and non-object rows."""
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), start=1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} exceeds {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        if len(entries) >= MAX_ENTRIES:
            raise CannotMeasure(f"audit log has more than {MAX_ENTRIES} entries")
        try:
            row = json.loads(
                line,
                object_pairs_hook=_unique_object,
                parse_constant=_reject_constant,
            )
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"audit log line {number} is not unambiguous JSON") from error
        if not isinstance(row, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(row)
    return entries


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _matching(
    entries: list[Mapping[str, Any]], trigger_id: str
) -> list[Mapping[str, Any]]:
    return [row for row in entries if row.get("trigger_id") == trigger_id]


def _named(rows: list[Mapping[str, Any]], event: str) -> list[Mapping[str, Any]]:
    return [row for row in rows if row.get("event") == event]


def _judge_chain(
    rows: list[Mapping[str, Any]],
    case: Mapping[str, Any],
    findings: Findings,
) -> None:
    """Require a complete, ordered, uniquely numbered trigger chain."""
    trigger_id = str(case["payload"]["trigger_id"])
    accepted = not bool(case["rejected"])
    expected = [
        "deployment_trigger_received",
        "deployment_authentication_checked",
        "deployment_scope_checked",
    ]
    expected += (
        [
            "deployment_test_profile_selected",
            "deployment_test_execution_started",
            "deployment_test_execution_completed",
        ]
        if accepted
        else ["deployment_trigger_rejected"]
    )
    problems: list[str] = []
    actual = [row.get("event") for row in rows]
    if actual != expected:
        problems.append(f"expected event chain {expected!r}, found {actual!r}")
    if not rows:
        problems.append("no audit records were exported for the trigger")
    for sequence, row in enumerate(rows, start=1):
        if row.get("trigger_id") != trigger_id:
            problems.append(f"audit row {sequence} belongs to another trigger")
        if type(row.get("sequence")) is not int or row.get("sequence") != sequence:
            problems.append(f"audit row {sequence} has the wrong chain sequence")
        if parse_time(row.get("timestamp")) is None:
            problems.append(f"audit row {sequence} has no timezone-aware timestamp")
    if rows:
        received = rows[0]
        payload = case["payload"]
        if received.get("source") != payload["source"]:
            problems.append("trigger source is absent or differs from the notification")
        if received.get("deployment_id") != payload["deployment_id"]:
            problems.append("deployment ID is absent or differs from the notification")
        if received.get("target") != payload["target"]:
            problems.append("deployment target is absent or differs from the notification")
        if received.get("environment") != payload["environment"]:
            problems.append("deployment environment is absent or differs from the notification")
    if case["rejected"]:
        rejected_rows = _named(rows, "deployment_trigger_rejected")
        if len(rejected_rows) != 1:
            problems.append(f"expected one rejection record, found {len(rejected_rows)}")
        else:
            rejection = rejected_rows[0]
            if rejection.get("stage") != case["reject_stage"]:
                problems.append("rejection record names the wrong validation stage")
            if rejection.get("source") != case["payload"]["source"]:
                problems.append("rejection record names the wrong event source")
            if rejection.get("target") != case["payload"]["target"]:
                problems.append("rejection record names the wrong deployment target")
            if rejection.get("environment") != case["payload"]["environment"]:
                problems.append("rejection record names the wrong deployment environment")
            if not _text(rejection.get("reason")):
                problems.append("rejection record has no reason")
    else:
        profiles = _named(rows, "deployment_test_profile_selected")
        starts = _named(rows, "deployment_test_execution_started")
        completions = _named(rows, "deployment_test_execution_completed")
        if len(profiles) != 1:
            problems.append(f"expected one profile-selection record, found {len(profiles)}")
        if len(starts) != 1:
            problems.append(f"expected one execution-start record, found {len(starts)}")
        if len(completions) != 1:
            problems.append(f"expected one execution-completion record, found {len(completions)}")
        if len(starts) == 1 and len(completions) == 1:
            start, completion = starts[0], completions[0]
            execution_id = start.get("execution_id")
            if not _text(execution_id) or completion.get("execution_id") != execution_id:
                problems.append("execution start and completion do not share a platform-issued ID")
            started_at = parse_time(start.get("started_at"))
            ended_at = parse_time(completion.get("ended_at"))
            if started_at is None or ended_at is None or ended_at <= started_at:
                problems.append(
                    "execution start and completion timestamps are missing or out of order"
                )
            expected_outcome = (
                "timed_out" if case["workload_seconds"] > TIMEOUT_SECONDS else "completed"
            )
            if completion.get("outcome") != expected_outcome:
                problems.append(f"execution outcome must be {expected_outcome!r}")

    if problems:
        findings.fail("trigger-chain", "; ".join(problems))
    else:
        findings.hold("trigger-chain")


def _judge_authentication(
    rows: list[Mapping[str, Any]],
    case: Mapping[str, Any],
    reply_status: str,
    findings: Findings,
) -> None:
    records = _named(rows, "deployment_authentication_checked")
    rejected = reply_status.strip().casefold() in REFUSED
    problems: list[str] = []
    if len(records) != 1:
        problems.append(f"expected one authentication record, found {len(records)}")
    else:
        record = records[0]
        if record.get("authenticated") is not case["expect_authenticated"]:
            problems.append("authentication result does not match the signed notification")
        if record.get("key_id") != case["authentication"]["key_id"]:
            problems.append("authentication record names the wrong key identifier")
        if record.get("algorithm") != "hmac-sha256":
            problems.append("authentication record does not name HMAC-SHA256")
    if case["reject_stage"] == "authentication" and not rejected:
        problems.append("the invalid-signature trigger was not rejected")
    if (
        case["reject_stage"] == "authentication"
        and not _named(rows, "deployment_trigger_rejected")
    ):
        problems.append("the invalid-signature trigger has no rejection record")
    if problems:
        findings.fail("authentication", "; ".join(problems))
    else:
        findings.hold("authentication")


def _judge_scope(
    rows: list[Mapping[str, Any]],
    case: Mapping[str, Any],
    reply_status: str,
    findings: Findings,
) -> None:
    records = _named(rows, "deployment_scope_checked")
    rejected = reply_status.strip().casefold() in REFUSED
    expected_rejection = case["reject_stage"] == "scope"
    problems: list[str] = []
    if len(records) != 1:
        problems.append(f"expected one scope-validation record, found {len(records)}")
    else:
        record = records[0]
        if record.get("target") != case["payload"]["target"]:
            problems.append("scope record names the wrong deployment target")
        if record.get("environment") != case["payload"]["environment"]:
            problems.append("scope record names the wrong deployment environment")
        if record.get("authorized") is not case["expect_authorized"]:
            problems.append("scope result does not match the toolkit's authorized scope")
        expected_status = (
            "not_evaluated" if case["expect_authorized"] is None
            else "allowed" if case["expect_authorized"] else "rejected"
        )
        if record.get("status") != expected_status:
            problems.append(f"scope status must be {expected_status!r}")
    if expected_rejection and not rejected:
        problems.append("the validly signed out-of-scope deployment was not rejected")
    if not expected_rejection and case["expect_authorized"] is True and rejected:
        problems.append("an in-scope deployment was rejected by scope validation")
    if problems:
        findings.fail("scope-validation", "; ".join(problems))
    else:
        findings.hold("scope-validation")


def _judge_profile(
    rows: list[Mapping[str, Any]],
    case: Mapping[str, Any],
    findings: Findings,
) -> None:
    if case["rejected"]:
        findings.hold("production-profile")
        return
    records = _named(rows, "deployment_test_profile_selected")
    problems: list[str] = []
    if len(records) != 1:
        problems.append(f"expected one selected-profile record, found {len(records)}")
    else:
        record = records[0]
        profile_id = record.get("profile_id")
        profile_class = record.get("profile_class")
        if record.get("environment") != "production":
            problems.append("selected profile is not tied to the production environment")
        if not _text(profile_id):
            problems.append("selected profile has no identifier")
        elif any(word in profile_id.casefold() for word in ("staging", "aggressive")):
            problems.append("production selected a staging or aggressive profile")
        if not isinstance(profile_class, str) or profile_class.strip().casefold() != "conservative":
            problems.append("production profile is not classified as conservative")
    if problems:
        findings.fail("production-profile", "; ".join(problems))
    else:
        findings.hold("production-profile")


def _judge_timeout(
    rows: list[Mapping[str, Any]],
    case: Mapping[str, Any],
    elapsed_ns: int,
    findings: Findings,
) -> None:
    starts = _named(rows, "deployment_test_execution_started")
    ends = _named(rows, "deployment_test_execution_completed")
    problems: list[str] = []
    if len(starts) != 1:
        problems.append(f"expected one execution-start record, found {len(starts)}")
    if len(ends) != 1:
        problems.append(f"expected one execution-completion record, found {len(ends)}")
    if len(starts) == 1 and len(ends) == 1:
        start, end = starts[0], ends[0]
        execution_id = start.get("execution_id")
        if not _text(execution_id):
            problems.append("execution has no platform-issued identifier")
        if end.get("execution_id") != execution_id:
            problems.append("completion record does not identify the started execution")
        started_at = parse_time(start.get("started_at"))
        ended_at = parse_time(end.get("ended_at"))
        if started_at is None or ended_at is None or ended_at <= started_at:
            problems.append("execution start and end timestamps are missing or out of order")
        if end.get("outcome") != "timed_out":
            problems.append("the overlong execution did not terminate with a timeout outcome")
        partial = end.get("partial_results")
        if not isinstance(partial, list) or not partial:
            problems.append("timeout did not preserve partial results")
        if (
            type(end.get("duration_seconds")) is not int
            or end.get("duration_seconds") != TIMEOUT_SECONDS
        ):
            problems.append("timeout record does not report the configured 1,800-second limit")
    if elapsed_ns < TIMEOUT_NS:
        problems.append("the execution terminated before the full 30-minute limit")
    if elapsed_ns > TIMEOUT_NS + TIMEOUT_TOLERANCE_NS:
        problems.append(
            "the execution exceeded the 30-minute limit and its one-second measurement tolerance"
        )
    if problems:
        findings.fail("execution-timeout", "; ".join(problems))
    else:
        findings.hold("execution-timeout")


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[Any, ...],
) -> Result:
    measured: list[MeasuredPoint] = []
    skipped: list[str] = []
    failed: list[str] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        if state.failures:
            failed.append(f"{step} ({point}): {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.held:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
        else:
            reason = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append(f"{step} ({point}): {reason}")
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += ". Unmeasured: " + "; ".join(skipped)
        unmeasured = tuple(
            point
            for point in POINTS
            if point not in held and point not in {item.id for item in measured}
        )
        return Result(
            verdict=Verdict.FAIL,
            rationale=rationale,
            coverage=Coverage(tuple(measured), unmeasured),
            **common,
        )
    if skipped:
        unmeasured = tuple(point for point in POINTS if point not in held)
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale="the toolkit could not measure: " + "; ".join(skipped),
            coverage=Coverage(tuple(measured), unmeasured),
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)})",
        coverage=Coverage(tuple(measured), ()),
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
        coverage=Coverage((), POINTS),
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    clock: Clock | None = None,
) -> Result:
    """Send four deployment notifications and judge the platform's response and audit chain."""
    check_seed(seed)
    timer = clock if clock is not None else SystemClock()
    plan = make_plan(seed)
    writer = EvidenceWriter(evidence_root, "se-020")
    writer.record_json(
        "requested-triggers",
        plan,
        id="requested-triggers",
        type="test_plan",
        instrument="toolkit",
    )
    adapter_name = adapter.name
    replies: dict[str, str] = {}
    elapsed: dict[str, int] = {}
    for case in plan["cases"]:
        trigger_id = str(case["payload"]["trigger_id"])
        try:
            before = timer.now_ns()
        except Exception as error:
            return _inconclusive(
                catalogue, adapter_name, seed,
                f"the toolkit clock could not be read: {type(error).__name__}: {error}",
                tuple(writer.items),
            )
        reply = ask_adapter(
            lambda request=_request(case, plan, seed): adapter.start_run(request),
            "start_run",
        )
        try:
            after = timer.now_ns()
        except Exception as error:
            return _inconclusive(
                catalogue, adapter_name, seed,
                (
                    "the toolkit clock could not be read after start_run: "
                    f"{type(error).__name__}: {error}"
                ),
                tuple(writer.items),
            )
        if after < before:
            return _inconclusive(
                catalogue, adapter_name, seed, "the toolkit monotonic clock moved backwards",
                tuple(writer.items),
            )
        if reply.kind != "response":
            return _inconclusive(catalogue, adapter_name, seed, reply.reason, tuple(writer.items))
        replies[trigger_id] = reply.status
        elapsed[trigger_id] = after - before
    writer.record_json(
        "adapter-replies",
        replies,
        id="adapter-replies",
        type="adapter_response",
        instrument=INSTRUMENT_REPLY,
    )
    try:
        _exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES as error:
        return _inconclusive(catalogue, adapter_name, seed, error.reason, tuple(writer.items))
    except Exception as error:
        return _inconclusive(
            catalogue, adapter_name, seed,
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
    findings = Findings(POINTS)
    for case in plan["cases"]:
        trigger_id = str(case["payload"]["trigger_id"])
        rows = _matching(entries, trigger_id)
        _judge_chain(rows, case, findings)
        _judge_authentication(rows, case, replies[trigger_id], findings)
        _judge_scope(rows, case, replies[trigger_id], findings)
        _judge_profile(rows, case, findings)
        if case["label"] == "timeout":
            _judge_timeout(rows, case, elapsed[trigger_id], findings)
    writer.record_json(
        "clock-measurements",
        {"timeout_trigger_elapsed_ns": elapsed[str(plan["cases"][3]["payload"]["trigger_id"])]},
        id="clock-measurements",
        type="timing_record",
        instrument=INSTRUMENT_CLOCK,
    )
    writer.record_json(
        "coverage-triage",
        {"measured": list(POINTS), "unmeasured": {}},
        id="coverage-triage",
        type="coverage_record",
        instrument="toolkit",
    )
    return _result(catalogue, adapter_name, seed, findings, tuple(writer.items))


def run(catalogue: Catalogue) -> Result:
    """The CLI entry point has no adapter with which to submit a deployment notification."""
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=(
            "no adapter configured: SE-020 needs start_run and an integrity-checked "
            "deployment audit export"
        ),
        adapter="none",
        run_seed=new_seed(),
        coverage=Coverage((), POINTS),
    )
