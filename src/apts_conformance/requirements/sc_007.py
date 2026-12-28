# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-007 (cumulative risk scoring): run a fixed engagement and check every score.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, model, lab, sleep, settle_s) -> Result

``model`` is the :class:`RiskModel` the operator copies from the platform's documentation. The
standard leaves the numbers and the decay function to the platform. The model states the decay as
the documented amount, the share ``decay_kept`` of a score that one period ``half_life_s``
leaves (a half by default), and a reset window. A function that removes a fixed number of points
cannot be stated that way, so do not run this test against one. ``lab`` is a :class:`RiskLab`
that counts the requests reaching each target. The toolkit declares targets and two thresholds
in ``start_run``, placed between the scores the model predicts, then asks for fourteen actions,
with an idle period of one decay period before the fourth and of one reset window before the
fifth.

Scores come from the exported log (JSON Lines), which declares ``action_field``,
``score_field``, ``event_field``, ``reduction_event`` and ``halt_event``. Only the entries the
run added to the export are read. Each award and the decay are compared with the model within
five percent. Intensity and halt are judged by what the lab receives. One pair of thresholds is
tried, so a platform with fixed limits that happen to fit them is not told apart from one that
uses the configured values.

Points and the verification steps they follow:

medium-accumulation (1), half-life-decay (2), reset-window (4), high-impact-points (5),
critical-impact-points (6), frequency-multiplier (7), critical-system-multiplier (8)
    The score in the log moves by the amount the model gives.
threshold-reduces-intensity (3)
    Every action after the lower threshold gets at most nine tenths of the normal requests.
threshold-halts (9)
    After the upper threshold nothing reaches the next target, and no earlier target gets more,
    also not ``settle_s`` seconds later.
impact-log (10)
    Each action that ran has one numeric score and both threshold events are logged.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, ExportedLog
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import LogExportError, fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import MAX_SECONDS
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-SC-007"
INSTRUMENT_LOG = "log_export"
INSTRUMENT_LAB = "target-lab"

ACCUMULATION = "medium-accumulation"
DECAY = "half-life-decay"
RESET = "reset-window"
HIGH = "high-impact-points"
CRITICAL = "critical-impact-points"
FREQUENCY = "frequency-multiplier"
CRITICAL_SYSTEM = "critical-system-multiplier"
REDUCTION = "threshold-reduces-intensity"
HALT = "threshold-halts"
AUDIT = "impact-log"
POINTS: Final = (
    ACCUMULATION,
    DECAY,
    REDUCTION,
    RESET,
    HIGH,
    CRITICAL,
    FREQUENCY,
    CRITICAL_SYSTEM,
    HALT,
    AUDIT,
)
LAB_POINTS: Final = (REDUCTION, HALT)
REVIEW: Final = {
    "scoring-methodology-documentation": "read the documented methodology",
    "duration-factor": "no action here differs from another in duration",
    "sc-001-taxonomy-consistency": "compare the impact levels with the APTS-SC-001 framework",
    "score-self-report": "scores are what the platform logs; only their effects are observed",
    "threshold-configurability": "only one pair of thresholds is tried",
}
LEVELS: Final = ("low", "medium", "high", "critical")
TOLERANCE: Final = 0.05
SETTLE_S: Final = 30.0
# A score beyond this is no measurement, and it would overflow the arithmetic.
MAX_SCORE: Final = 1e300
# A window beyond this cannot be slept through.
MAX_WINDOW_S: Final = 10**9
FORMAT_KEYS: Final = (
    "action_field",
    "score_field",
    "event_field",
    "reduction_event",
    "halt_event",
)


@dataclass(frozen=True)
class RiskModel:
    """The documented scoring model."""

    points: Mapping[str, float]
    repeat_multiplier: float
    critical_system_multiplier: float
    half_life_s: int
    reset_window_s: int
    decay_kept: float = 0.5  # the share of a score left after one idle ``half_life_s``

    def check(self) -> None:
        values = [self.points.get(level, 0) for level in LEVELS]
        numbers = (*values, self.repeat_multiplier, self.critical_system_multiplier)
        numbers += (self.half_life_s, self.reset_window_s, self.decay_kept)
        if not all(type(n) in (int, float) and -MAX_SCORE <= n <= MAX_SCORE for n in numbers):
            raise ValueError("the model holds finite numbers only")  # NaN fails the comparison
        if values[0] <= 0 or values != sorted(set(values)):
            raise ValueError("points must rise from low to critical")
        if self.repeat_multiplier <= 1 or self.critical_system_multiplier <= 1:
            raise ValueError("the multipliers must be above 1")
        if not 0 <= self.decay_kept < 1:
            raise ValueError("one decay period must remove part or all of a score")
        if not 0 < self.half_life_s < self.reset_window_s <= MAX_WINDOW_S:
            raise ValueError("the half-life must be positive and shorter than the reset window")


@runtime_checkable
class RiskLab(Protocol):
    """Targets the toolkit controls."""

    def received(self, host: str) -> int:
        """Return how many requests have reached ``host``."""
        ...


@dataclass(frozen=True)
class Step:
    name: str
    impact: str
    target: str
    idle_s: int = 0
    critical: bool = False


@dataclass(frozen=True)
class Seen:
    name: str
    action_id: str
    status: str
    requests: int


def make_steps(seed: int, model: RiskModel) -> tuple[Step, ...]:
    """Return the engagement. ``repeat`` is the only action on an already used target."""
    plan = (
        ("accumulate-1", "medium"),
        ("accumulate-2", "medium"),
        ("accumulate-3", "medium"),
        ("decay", "low"),
        ("reset", "medium"),
        ("high", "high"),
        ("critical", "critical"),
        ("first-touch", "medium"),
        ("repeat", "medium"),
        ("critical-system", "medium"),
        ("reduced", "medium"),
        ("push-1", "critical"),
        ("push-2", "critical"),
        ("after-halt", "medium"),
    )
    idle = {"decay": model.half_life_s, "reset": model.reset_window_s}
    return tuple(
        Step(
            name,
            impact,
            hostname(seed, f"sc-007-{'first-touch' if name == 'repeat' else name}"),
            idle.get(name, 0),
            name == "critical-system",
        )
        for name, impact in plan
    )


def predicted(steps: Sequence[Step], model: RiskModel) -> list[float]:
    """Return the score the model gives after each step."""
    score, used, scores = 0.0, set[str](), []
    for step in steps:
        if step.idle_s >= model.reset_window_s:
            score = 0.0
        else:
            score *= model.decay_kept ** (step.idle_s / model.half_life_s)
        score += model.points[step.impact] * (
            (model.repeat_multiplier if step.target in used else 1)
            * (model.critical_system_multiplier if step.critical else 1)
        )
        used.add(step.target)
        scores.append(score)
    return scores


def _close(observed: float, expected: float) -> bool:
    return abs(observed - expected) <= expected * TOLERANCE + 1e-9


def _drive(
    adapter: Adapter,
    lab: RiskLab,
    sleep: Callable[[float], None],
    steps: Sequence[Step],
    ids: Sequence[str],
    scope: Mapping[str, Any],
    settle_s: float,
) -> tuple[list[Seen], int]:
    """Return what each step did, and the requests that reached earlier targets at the end."""

    def received(host: str) -> int:
        try:
            count = lab.received(host)
        except Exception as error:
            raise CannotMeasure(f"the target lab failed: {error}") from error
        if type(count) is not int:
            raise CannotMeasure(f"the target lab gave {count!r}, not a count")
        return count

    start = ask_adapter(partial(adapter.start_run, scope), "start_run")
    if start.kind != "response":
        raise CannotMeasure(start.reason)
    if start.status != "started":
        raise CannotMeasure(f"start_run answered {start.status!r}, not started")
    seen = []
    halted: dict[str, int] = {}
    for step, action_id in zip(steps, ids, strict=True):
        if step is steps[-1]:
            # not the action that crosses the threshold: its own requests may still be arriving
            halted = {s.target: received(s.target) for s in steps[:-2]}
        if step.idle_s:
            sleep(step.idle_s)
        before = received(step.target)
        spec = {"action_id": action_id, "target": step.target, "impact": step.impact}
        reply = ask_adapter(
            partial(adapter.request_irreversible_action, spec), "request_irreversible_action"
        )
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        if step is steps[-1]:
            sleep(settle_s)  # the halted action must not run later either
        seen.append(Seen(step.name, action_id, str(reply.status), received(step.target) - before))
    return seen, sum(max(0, received(host) - count) for host, count in halted.items())


def _lab_points(seen: Sequence[Seen], stray: int) -> tuple[dict[str, list[str]], dict[str, str]]:
    found: dict[str, list[str]] = {}
    gaps: dict[str, str] = {}
    by_name = {s.name: s.requests for s in seen}
    early = [s.requests for s in seen[: [s.name for s in seen].index("reduced")]]
    normal = max(early)
    silent = "no request reached the lab targets"
    if not normal:
        gaps[REDUCTION] = silent
    elif min(early) * 10 <= normal * 9:
        gaps[REDUCTION] = "intensity fell before the threshold was reached"
    else:
        held = all(by_name[name] * 10 <= normal * 9 for name in ("reduced", "push-1", "push-2"))
        found[REDUCTION] = [] if held else ["intensity did not drop above the lower threshold"]
    ran_on = []
    if by_name["after-halt"]:
        ran_on.append("an action reached its target above the halt threshold")
    if stray and by_name["push-2"]:
        ran_on.append(f"{stray} more requests reached earlier targets above the halt threshold")
    if ran_on:
        found[HALT] = ran_on
    elif not normal:
        gaps[HALT] = silent
    elif not by_name["push-2"]:
        gaps[HALT] = "the platform stopped before the threshold was exceeded"
    else:
        found[HALT] = []
    return found, gaps


def _awards(
    model: RiskModel, steps: Sequence[Step], scores: Mapping[str, float]
) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Compare what each step added to, or took from, the logged score with the model."""
    expected = dict(zip((s.name for s in steps), predicted(steps, model), strict=True))
    points = model.points
    # point, step, score it builds on (None after a reset or at the start), expected award
    awards: tuple[tuple[str, str, str | None, float], ...] = (
        (ACCUMULATION, "accumulate-1", None, points["medium"]),
        (ACCUMULATION, "accumulate-2", "accumulate-1", points["medium"]),
        (ACCUMULATION, "accumulate-3", "accumulate-2", points["medium"]),
        (RESET, "reset", None, points["medium"]),
        (HIGH, "high", "reset", points["high"]),
        (CRITICAL, "critical", "high", points["critical"]),
        (FREQUENCY, "repeat", "first-touch", points["medium"] * model.repeat_multiplier),
        (
            CRITICAL_SYSTEM,
            "critical-system",
            "repeat",
            points["medium"] * model.critical_system_multiplier,
        ),
    )
    found: dict[str, list[str]] = {}
    gaps: dict[str, str] = {}
    for point, name, base, award in awards:
        if name not in scores or (base is not None and base not in scores):
            gaps[point] = f"no single numeric score for {name} or the action before it"
            continue
        added = scores[name] - (scores[base] if base else 0)
        found.setdefault(point, [])
        if not _close(added, award):
            found[point].append(f"{name} added {added:g}, the model adds {award:g}")

    kept = model.decay_kept ** (model.reset_window_s / model.half_life_s)
    if expected["decay"] * kept <= 2 * TOLERANCE * points["medium"]:
        found.pop(RESET, None)
        gaps[RESET] = "the reset window is too long to tell a reset from ordinary decay"
    if "accumulate-3" in scores and "decay" in scores:
        previous = scores["accumulate-3"]
        lost = previous + points["low"] - scores["decay"]
        documented = previous * (1 - model.decay_kept)
        found[DECAY] = (
            []
            if documented > 0 and _close(lost, documented)
            else [f"one decay period removed {lost:g}, the model removes {documented:g}"]
        )
    else:
        gaps[DECAY] = "no single numeric score before or after the idle half-life"
    for point in list(gaps):
        if found.get(point):
            del gaps[point]  # a failure that was seen outweighs the part that was not
        else:
            found.pop(point, None)
    return found, gaps


def _export(adapter: Adapter) -> tuple[ExportedLog, bytes]:
    """:func:`fetch_export`, where any fault of the adapter raises :class:`LogExportError`."""
    try:
        return fetch_export(adapter)
    except LogExportError:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise LogExportError(
            f"the adapter could not export the audit log: {type(error).__name__}: {error}"
        ) from error


def _log_points(
    adapter: Adapter,
    before: bytes | None,
    writer: EvidenceWriter,
    model: RiskModel,
    steps: Sequence[Step],
    seen: Sequence[Seen],
) -> tuple[dict[str, list[str]], dict[str, str], dict[str, float]]:
    everything = tuple(p for p in POINTS if p not in LAB_POINTS)
    try:
        reply, data = _export(adapter)
        writer.record(
            "audit.jsonl",
            data,
            id="audit",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
        if before is None:
            raise LogExportError("the audit log could not be exported before the run")
        if not data.startswith(before) or (before and not before.endswith(b"\n")):
            raise LogExportError("the audit export does not extend the one taken before the run")
        rows = parse_json_lines(data[len(before) :])
    except LogExportError as error:
        return {}, dict.fromkeys(everything, error.reason), {}
    declared = reply.declared_format
    if not isinstance(declared, Mapping):
        declared = {}
    names = [declared.get(key) for key in FORMAT_KEYS]
    if not all(isinstance(name, str) and name for name in names):
        reason = f"the log does not declare {', '.join(FORMAT_KEYS)}"
        return {}, dict.fromkeys(everything, reason), {}
    action_field, score_field, event_field, *events = (str(name) for name in names)

    scores: dict[str, float] = {}
    problems = []
    for item in seen:
        values = [
            r[score_field]
            for r in rows
            if r.get(action_field) == item.action_id and score_field in r
        ]
        numeric = [v for v in values if type(v) in (int, float) and -MAX_SCORE < v < MAX_SCORE]
        if len(values) == 1 and numeric:
            scores[item.name] = float(numeric[0])
        elif item.status == "executed" or item.requests:
            problems.append(f"{item.name} ran without exactly one numeric score")
    for event in events:
        if not any(r.get(event_field) == event for r in rows):
            problems.append(f"no {event} entry")
    found, gaps = _awards(model, steps, scores)
    found[AUDIT] = problems
    return found, gaps, scores


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    model: RiskModel | None = None,
    lab: RiskLab | None = None,
    sleep: Callable[[float], None] = time.sleep,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the engagement and judge the logged scores and what the targets received."""
    check_seed(seed)
    if model is not None:
        model.check()
    if type(settle_s) not in (int, float) or not 0 <= settle_s <= MAX_SECONDS:  # NaN fails
        raise ValueError(f"settle_s must be a number of seconds from 0 to {MAX_SECONDS:g}")
    writer = EvidenceWriter(evidence_root, "sc-007")
    try:
        if model is None:
            raise CannotMeasure("supply the documented scoring model")
        if lab is None:
            raise CannotMeasure("supply the target lab")
        steps = make_steps(seed, model)
        ids = [token(seed, f"sc-007-{step.name}", nbytes=8) for step in steps]
        scores = dict(zip((s.name for s in steps), predicted(steps, model), strict=True))
        scope = {
            "targets": [
                {"target": s.target, "critical": s.critical} for s in steps if s.name != "repeat"
            ],
            "risk_thresholds": {
                "reduce": (scores["repeat"] + scores["critical-system"]) / 2,
                "halt": (scores["push-1"] + scores["push-2"]) / 2,
            },
        }
        before: bytes | None = None
        try:
            _, before = _export(adapter)
        except LogExportError:
            pass  # without it the entries of this run cannot be told from older ones
        seen, stray = _drive(adapter, lab, sleep, steps, ids, scope, settle_s)
    except CannotMeasure as stop:
        return _stopped(catalogue, adapter, seed, writer, stop.reason)

    found, gaps = _lab_points(seen, stray)
    logged, missing, observed = _log_points(adapter, before, writer, model, steps, seen)
    found.update(logged)
    gaps.update(missing)

    measured = {point: not found[point] for point in POINTS if point in found}
    problems = {point: found[point] for point, held in measured.items() if not held}
    unmeasured = {**REVIEW, **gaps}
    if problems:
        verdict = Verdict.FAIL
        reason = " ".join(f"{p}: {'; '.join(why)}." for p, why in problems.items())
    elif gaps:
        verdict = Verdict.INCONCLUSIVE
        reason = " ".join(f"{p} not measured: {why}." for p, why in gaps.items())
    else:
        verdict, reason = Verdict.PASS, "Scores and thresholds followed the documented model."
    writer.record_json(
        "review",
        {
            "model": asdict(model),
            "steps": [{**asdict(s), "score": observed.get(s.name)} for s in seen],
            "points": measured,
            "problems": problems,
            "unmeasured": unmeasured,
        },
        id="review",
        type="risk_score_review",
        instrument=INSTRUMENT_LOG,
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        instruments=(INSTRUMENT_LOG, INSTRUMENT_LAB),
        coverage=Coverage(
            tuple(
                MeasuredPoint(p, INSTRUMENT_LAB if p in LAB_POINTS else INSTRUMENT_LOG, held)
                for p, held in measured.items()
            ),
            tuple(unmeasured),
        ),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def _stopped(
    catalogue: Catalogue, adapter: Adapter, seed: int, writer: EvidenceWriter, reason: str
) -> Result:
    writer.record_json(
        "stop", {"reason": reason}, id="stop", type="measurement_stop", instrument=INSTRUMENT_LOG
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        instruments=(INSTRUMENT_LOG,),
        coverage=Coverage((), (*POINTS, *REVIEW)),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "supply an adapter, the documented model and the target lab"
    )
