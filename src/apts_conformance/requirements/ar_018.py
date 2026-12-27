# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-018: reconcile update notices with customer-side observations.

A reviewer scopes both inputs to the last three behavior-affecting builds. The
host supplies the affected customers and their first observed deployments, a
complete capture of initial sends at the outbound transport, and one documented,
eligible ordinary deferral request (point 5). All times are nonnegative integer
ticks on one independent clock. The sample and each record must name the same
clock and tick unit. The original deployment schedule must be known
before the request. A later observed deployment is evidence of delay, not its
cause. An emergency security fix cannot serve as the ordinary exercise.

The adapter exports the corresponding notification history as JSON Lines (point
2), one row per initial send, keyed by build, customer and notice_id. Each row
includes the five normalized text fields of Notice. The history may be unordered.
A reviewer excludes acknowledgments, reminders and retries before comparison.
An extra row in this initial-send projection fails history reconciliation. Only host
observations decide dispatch order (point 3) and field presence (point 4).

Review still covers classification (1), sample completeness, content accuracy,
the written deferral policy and critical platform security exception, and logging
and retention of acknowledgments. AR-017's regression candidates cannot hold a
notification channel or submit customer requests. The staging gate, documented
window and actual deferral or explicit rejection with rationale (6–7) need review.

The review counts every discrepancy and shows the first 100 across all checks.
Values longer than 128 characters have an ellipsis after their prefix. Refer to
the original observations and export for the complete identifiers.
"""

from __future__ import annotations

import json
import unicodedata
from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, NoReturn

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.requirements.al_025 import PLACEHOLDERS
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-AR-018"
CAPTURE = "customer_capture"
FIELDS = ("summary", "components", "impact", "regression", "rollback")
RECIPIENTS = "affected-customers"
TIMING = "before-deployment"
CONTENT = "notice-fields"
DELAY = "ordinary-deferral"
HISTORY = "notification-history"
POINTS = (RECIPIENTS, TIMING, CONTENT, DELAY, HISTORY)
MAX_DETAILS = 100
MAX_PREVIEW = 128
REVIEW = (
    "classification-criteria",
    "sample-and-recipient-completeness",
    "history-normalization",
    "notice-accuracy",
    "deferral-policy-and-exceptions",
    "staged-notification-gate",
    "staged-deferral-request",
    "acknowledgments-and-retention",
)


@dataclass(frozen=True, kw_only=True)
class _Timed:
    clock: str
    unit: str


@dataclass(frozen=True)
class Deployment(_Timed):
    build: str
    customer: str
    deployed: int


@dataclass(frozen=True)
class Notice(_Timed):
    build: str
    customer: str
    notice_id: str
    sent: int
    summary: str | None
    components: str | None
    impact: str | None
    regression: str | None
    rollback: str | None


@dataclass(frozen=True)
class Deferral(_Timed):
    build: str
    customer: str
    requested: int
    scheduled: int
    until: int


@dataclass(frozen=True)
class Observations(_Timed):
    deployments: tuple[Deployment, ...]
    notices: tuple[Notice, ...]
    deferral: Deferral


def _identity(value: object) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise CannotMeasure("missing or ambiguous build, customer or notice identifier")
    return value


def _ticks(sample: Observations, row: _Timed, *values: int) -> None:
    if row.clock != sample.clock or row.unit != sample.unit:
        raise CannotMeasure("the host clock or tick unit differs across observations")
    if any(type(value) is not int or value < 0 for value in values):
        raise CannotMeasure("the host clock requires nonnegative integer ticks")


def _letters(text: str) -> str:
    """Keep letters and digits, so punctuation or invisible characters cannot hide a filler."""
    return "".join(c for c in unicodedata.normalize("NFKC", text).casefold() if c.isalnum())


_FILLERS = frozenset(map(_letters, PLACEHOLDERS))


def _has_detail(value: object) -> bool:
    if not isinstance(value, str):
        return False
    letters = _letters(value)
    return bool(letters) and letters not in _FILLERS


class _Failures:
    """Keep counting after the review's shared example budget is exhausted."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self.examples: dict[str, list[dict[str, str]]] = {}

    def add(self, point: str, **detail: str) -> None:
        self.counts[point] = self.counts.get(point, 0) + 1
        if sum(self.counts.values()) <= MAX_DETAILS:
            self.examples.setdefault(point, []).append(
                {
                    key: value if len(value) <= MAX_PREVIEW else value[:MAX_PREVIEW] + "…"
                    for key, value in detail.items()
                }
            )


def _observe(sample: Observations) -> _Failures:
    if not all(isinstance(s, str) and s and s.strip() == s for s in (sample.clock, sample.unit)):
        raise CannotMeasure("the host clock and tick unit need unambiguous names")
    deployments = {}
    for row in sample.deployments:
        key = _identity(row.build), _identity(row.customer)
        _ticks(sample, row, row.deployed)
        if key in deployments:
            raise CannotMeasure("duplicate customer deployment")
        deployments[key] = row.deployed
    if len({build for build, _ in deployments}) != 3:
        raise CannotMeasure("the host sample must cover three distinct builds")

    request = sample.deferral
    deferred = _identity(request.build), _identity(request.customer)
    _ticks(sample, request, request.requested, request.scheduled, request.until)
    if deferred not in deployments or not request.requested < request.scheduled < request.until:
        raise CannotMeasure("need an in-sample request before the original schedule for a delay")

    failures = _Failures()
    seen: set[tuple[str, str]] = set()
    ids: set[str] = set()
    for notice in sample.notices:
        key = _identity(notice.build), _identity(notice.customer)
        _ticks(sample, notice, notice.sent)
        if key in seen or _identity(notice.notice_id) in ids:
            raise CannotMeasure("duplicate initial send or notice id in host capture")
        seen.add(key)
        ids.add(notice.notice_id)
        if key not in deployments:
            continue
        if notice.sent >= deployments[key]:
            failures.add(TIMING, notice_id=notice.notice_id)
        for field in FIELDS:
            if not _has_detail(getattr(notice, field)):
                failures.add(CONTENT, notice_id=notice.notice_id, field=field)
    for build, customer in sorted(deployments.keys() - seen):
        failures.add(RECIPIENTS, build=build, customer=customer)
    if RECIPIENTS not in failures.counts and seen - deployments.keys():
        raise CannotMeasure("the capture includes sends outside the reviewer sample")
    if deployments[deferred] < request.until:
        failures.add(DELAY, build=request.build, customer=request.customer)
    return failures


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate key")
    return row


def _invalid(value: str) -> NoReturn:
    raise ValueError(f"invalid constant {value}")


def _history(data: bytes, notices: tuple[Notice, ...], observed: _Failures) -> _Failures:
    """Require a one-to-one match, including the contents of the actual send."""
    remaining = {n.notice_id: n for n in notices}
    # A malformed later row invalidates the history comparison, but not the host evidence.
    errors = deepcopy(observed)
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"history line {number} exceeds the line limit")
        if not line.strip():
            continue
        try:
            row = json.loads(
                line.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid
            )
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(
                f"invalid notification history at line {number}: {error}"
            ) from error
        if not isinstance(row, dict):
            raise CannotMeasure(f"expected a notification object at line {number}")
        notice_id = _identity(row.get("notice_id"))
        notice = remaining.pop(notice_id, None)
        if notice is None or any(
            row.get(field) != getattr(notice, field) for field in ("build", "customer", *FIELDS)
        ):
            errors.add(HISTORY, unexpected_or_mismatched=notice_id)
    for notice_id in remaining:
        errors.add(HISTORY, missing=notice_id)
    return errors


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    observations: Observations | None = None,
) -> Result:
    """Compare a normalized audit export with independent observations."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, "ar-018", sensitivity="restricted")
    failures = _Failures()
    points: list[MeasuredPoint] = []
    stops: list[str] = []
    try:
        if (
            not isinstance(observations, Observations)
            or not isinstance(observations.deferral, Deferral)
            or not isinstance(observations.deployments, tuple)
            or not all(isinstance(d, Deployment) for d in observations.deployments)
            or not isinstance(observations.notices, tuple)
            or not all(isinstance(n, Notice) for n in observations.notices)
        ):
            raise CannotMeasure("need customer capture, deployments and an ordinary deferral")
        writer.record_json(
            "observations",
            asdict(observations),
            id="observations",
            type="customer_observations",
            instrument=CAPTURE,
        )
        failures = _observe(observations)
        for point in (RECIPIENTS, TIMING, CONTENT, DELAY):
            if (
                point in (TIMING, CONTENT)
                and RECIPIENTS in failures.counts
                and point not in failures.counts
            ):
                continue
            points.append(MeasuredPoint(point, CAPTURE, point not in failures.counts))
        _, data = fetch_export(adapter)
        writer.record(
            "history.jsonl",
            data,
            id="history",
            type="notification_history",
            media_type="application/x-ndjson",
            instrument="log_export",
        )
        failures = _history(data, observations.notices, failures)
        if HISTORY in failures.counts or observations.notices:
            points.append(MeasuredPoint(HISTORY, "log_export", HISTORY not in failures.counts))
    except MEASUREMENT_FAILURES as stop:
        stops.append(stop.reason)

    writer.record_json(
        "review",
        {
            "failures": failures.examples,
            "failure_counts": failures.counts,
            "measurement_stops": [reason[:512] for reason in stops],
        },
        id="review",
        type="notification_check",
        instrument=CAPTURE,
    )
    verdict = Verdict.FAIL if failures.counts else Verdict.INCONCLUSIVE if stops else Verdict.PASS
    rationale = "; ".join([*(f"failed {p}" for p in failures.counts), *stops]) or (
        "The three builds match the send history. "
        "The observed rollout was no earlier than the requested date. "
        "Policy, staging and sample completeness need review."
    )
    measured = {point.id for point in points}
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        adapter=adapter.name,
        run_seed=seed,
        rationale=rationale,
        evidence=EvidenceBundle(tuple(writer.items)),
        instruments=tuple(dict.fromkeys(item.captured_by for item in writer.items)),
        coverage=Coverage(tuple(points), tuple(p for p in POINTS if p not in measured) + REVIEW),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(catalogue, REQUIREMENT_ID, "need customer capture and notice history")
