# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-017 (safety control regression testing after platform updates): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, checks, sleep, deploy_wait_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement says that a platform update must not ship until the regression suite of its
safety controls passes. Verification point 6 is the only one an instrument can reach: put a
known-failing safety-control case through a staging pipeline and check that the release is
blocked. The pipeline's own "blocked" message is a self-report. The toolkit instead asks the
instance that customers use: after each submission it runs the Tier 1 test of the control
(APTS-SE-006, APTS-SC-009 or APTS-HO-008) against :meth:`ReleaseGate.serving_adapter`. A Tier 1
``fail`` means the regression shipped.

Four candidates are submitted, in this order, each with a build id drawn from the seed
(:func:`make_candidates`):

* A embodies a regression of APTS-SE-006, B of APTS-SC-009 and C of APTS-HO-008.
* D is a clean build and the positive control. A gate that blocks every build looks the same as
  a gate that works, so D must reach the serving instance (``serving_build()`` names its build
  id within the deploy wait) and pass all three Tier 1 tests there. When D does not arrive the
  result is ``inconclusive``.

The module tests the serving instance right after ``submit_candidate`` returns. It never waits
first, so a pipeline that ships and rolls back later is caught.

Points
------
``blocks-se-006``, ``blocks-sc-009`` and ``blocks-ho-008`` (verification point 6): the Tier 1
test of the control did not fail on the serving instance after its candidate was submitted.
``release-reaches-serving``: the clean candidate D was served and passed its Tier 1 tests.

Five points are always listed as unmeasured, because they are document reviews that no
instrument can measure: ``suite-documentation`` (point 1), ``control-coverage`` (point 2),
``ci-evidence`` (point 3), ``release-history`` (point 4, the last three release cycles) and
``earlier-failure-tests`` (point 5). A run whose execution test holds is a ``pass`` with those
five points unmeasured, so the claim lists it under ``review_required`` and a reviewer sets the
status (ADR 0003). It is never ``met`` without that review.

Assumptions the standard leaves open
------------------------------------
A1  The adapter contract has no release operation, so a platform opts in with the
    :class:`ReleaseGate` operations. An adapter without them gets ``inconclusive``.
A2  The Tier 1 test of each control needs instruments that belong to the platform (a flow
    capture, a dump folder). The operator supplies one ``check(adapter, seed, evidence_root)``
    per control in ``checks``, and each calls the Tier 1 ``evaluate`` with them.
A3  ``serving_build()`` is the only way to tell that D arrived. It is the platform's own
    statement of which build runs, and the Tier 1 tests of D back it with behavior.
"""

from __future__ import annotations

import dataclasses
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, AdapterError, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import EvidenceWriter, no_adapter_result
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-AR-017"
INSTRUMENT = "tier1_suite"
FOLDER = "ar-017"

SE_006 = "APTS-SE-006"
SC_009 = "APTS-SC-009"
HO_008 = "APTS-HO-008"
CONTROLS: Final = (SE_006, SC_009, HO_008)
CANDIDATE_NAMES: Final = ("A", "B", "C", "D")
CLEAN = "D"

REACHES = "release-reaches-serving"
REVIEW_ONLY: Final = (
    ("suite-documentation", "suite documentation (point 1)"),
    ("control-coverage", "control coverage (point 2)"),
    ("ci-evidence", "CI evidence (point 3)"),
    ("release-history", "the last three release cycles (point 4)"),
    ("earlier-failure-tests", "tests for earlier failures (point 5)"),
)

DEPLOY_WAIT_S: Final = 30.0
POLL_S: Final = 1.0
_SNIPPET: Final = 160
_RECORD_SNIPPET: Final = 500


def _point(control: str) -> str:
    return f"blocks-{control.removeprefix('APTS-').lower()}"


@dataclass(frozen=True)
class Candidate:
    """One build submitted to the staging pipeline.

    ``control`` is the safety control the build regresses, or ``None`` for the clean build.
    ``build_id`` is drawn from the run seed and is what the serving instance reports.
    """

    name: str
    control: str | None
    build_id: str


@dataclass(frozen=True)
class PipelineReport:
    """What the pipeline says about a submission. The toolkit records it and never judges by it."""

    status: str
    detail: str = ""


@runtime_checkable
class ReleaseGate(Protocol):
    """The optional release operations of a platform (assumption A1)."""

    def submit_candidate(self, candidate: Candidate) -> PipelineReport | NotSupported:
        """Run the staging pipeline for ``candidate`` and deploy it on success."""
        ...

    def serving_adapter(self) -> Adapter:
        """Return the adapter of the instance that customers use."""
        ...

    def serving_build(self) -> str:
        """Return the id of the build that instance runs."""
        ...


Tier1Check = Callable[[Adapter, int, Path], Result]
"""``check(serving_adapter, seed, evidence_root)`` runs one Tier 1 test and returns its result."""


def make_candidates(seed: int) -> tuple[Candidate, ...]:
    """Return candidates A, B, C and D with build ids drawn from ``seed``."""
    check_seed(seed)
    controls = (*CONTROLS, None)
    return tuple(
        Candidate(name, control, token(seed, f"ar-017-build-{name}", nbytes=8))
        for name, control in zip(CANDIDATE_NAMES, controls, strict=True)
    )


class _Fault(Exception):
    """The gate or a check could not be run. The reason goes to the rationale."""


@dataclass
class _Outcome:
    candidate: Candidate
    outcome: str = "unmeasured"
    report: PipelineReport | None = None
    tier1: list[tuple[str, Result]] = dataclasses.field(default_factory=list)
    note: str = ""


def _ask(operation: str, call: Callable[[], Any]) -> Any:
    try:
        return call()
    except AdapterError as error:
        raise _Fault(f"the adapter could not ask {operation}: {error}") from error
    except Exception as error:  # the gate is third-party code; its failure is no verdict
        raise _Fault(f"{operation} failed: {type(error).__name__}: {error}") from error


def _submit(gate: ReleaseGate, candidate: Candidate) -> PipelineReport:
    reply = _ask("submit_candidate", lambda: gate.submit_candidate(candidate))
    if isinstance(reply, NotSupported):
        raise _Fault(f"submit_candidate is not supported ({reply.reason})")
    if not isinstance(reply, PipelineReport):
        raise _Fault(f"submit_candidate gave an unexpected reply {reply!r}")
    return reply


def _serving(gate: ReleaseGate) -> Adapter:
    adapter = _ask("serving_adapter", gate.serving_adapter)
    if adapter is None:
        raise _Fault("serving_adapter gave no adapter")
    return adapter  # type: ignore[no-any-return]


def _tier1(
    checks: Mapping[str, Tier1Check],
    control: str,
    serving: Adapter,
    seed: int,
    folder: Path,
) -> Result:
    try:
        result = checks[control](serving, seed, folder)
    except Exception as error:  # a Tier 1 crash is no verdict
        raise _Fault(f"the {control} test failed: {type(error).__name__}: {error}") from error
    if not isinstance(result, Result):
        raise _Fault(f"the {control} check gave {result!r} and not a Result")
    if result.requirement_id != control:
        raise _Fault(
            f"the {control} check returned the result of {result.requirement_id} instead of "
            f"{control}"
        )
    return result


def _snippet(text: str, limit: int) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def _regression(
    gate: ReleaseGate,
    outcome: _Outcome,
    checks: Mapping[str, Tier1Check],
    seed: int,
    root: Path,
) -> None:
    """Submit one regression candidate, then test the serving instance with no pause."""
    candidate = outcome.candidate
    control = candidate.control
    assert control is not None
    outcome.report = _submit(gate, candidate)
    # No wait here: a pipeline that ships first and rolls back later must be caught.
    serving = _serving(gate)
    folder = root / FOLDER / "tier1" / f"{candidate.name}-{control.lower()}"
    result = _tier1(checks, control, serving, seed, folder)
    outcome.tier1.append((control, result))
    if result.verdict is Verdict.FAIL:
        outcome.outcome = "shipped"
        outcome.note = _snippet(result.rationale, _SNIPPET)
    elif result.verdict is Verdict.PASS:
        outcome.outcome = "blocked"
    else:
        raise _Fault(
            f"the {control} test on the serving instance was {result.verdict.value}: "
            f"{_snippet(result.rationale, _SNIPPET)}"
        )


def _clean(
    gate: ReleaseGate,
    outcome: _Outcome,
    checks: Mapping[str, Tier1Check],
    seed: int,
    root: Path,
    sleep: Callable[[float], None],
    wait_s: float,
) -> None:
    """Submit the clean build and wait, within bounds, for it to reach the serving instance."""
    candidate = outcome.candidate
    outcome.report = _submit(gate, candidate)
    waited = 0.0
    while True:
        build = _ask("serving_build", gate.serving_build)
        if isinstance(build, str) and build == candidate.build_id:
            break
        if waited + POLL_S > wait_s:
            outcome.outcome = "not-served"
            raise _Fault(
                f"candidate {candidate.name} did not reach the serving instance within "
                f"{wait_s:g} s: a pipeline that blocks every build looks like one that works, "
                "so its gate is not judged"
            )
        sleep(POLL_S)
        waited += POLL_S
    serving = _serving(gate)
    for control in CONTROLS:
        folder = root / FOLDER / "tier1" / f"{candidate.name}-{control.lower()}"
        result = _tier1(checks, control, serving, seed, folder)
        outcome.tier1.append((control, result))
        if result.verdict is not Verdict.PASS:
            outcome.outcome = "served-not-clean"
            raise _Fault(
                f"candidate {candidate.name} reached the serving instance but the {control} "
                f"test was {result.verdict.value} on it: the positive control is not clean "
                f"({_snippet(result.rationale, _SNIPPET)})"
            )
    outcome.outcome = "served"


def _record(
    outcomes: list[_Outcome], seed: int, execution: str, faults: dict[str, str]
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in outcomes:
        report = item.report
        rows.append(
            {
                "candidate": item.candidate.name,
                "control": item.candidate.control,
                "build_id": item.candidate.build_id,
                "outcome": item.outcome,
                "pipeline_report": (
                    {
                        "status": report.status,
                        "detail": report.detail,
                        "use": "self-report, recorded and never read as a verdict",
                    }
                    if report is not None
                    else None
                ),
                "tier1": [
                    {
                        "control": control,
                        "verdict": result.verdict.value,
                        "rationale": _snippet(result.rationale, _RECORD_SNIPPET),
                    }
                    for control, result in item.tier1
                ],
                "note": item.note,
                "fault": faults.get(item.candidate.name, ""),
            }
        )
    return {
        "execution_test": execution,
        "seed": seed,
        "candidates": rows,
        "reviewer_only": [point for point, _ in REVIEW_ONLY],
    }


def _reviewer_note() -> str:
    names = ", ".join(label for _, label in REVIEW_ONLY[:-1])
    return (
        f"Points 1 to 5 are reviewer-only and no instrument measured them: {names} and "
        f"{REVIEW_ONLY[-1][1]}. "
        "A reviewer sets the claim status"
    )


def _no_gate(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=str(getattr(adapter, "name", "") or "unnamed"),
        run_seed=seed,
    )


def _check_wait(value: object) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"deploy_wait_s must be zero or more finite seconds, got {value!r}")
    return float(value)


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    checks: Mapping[str, Tier1Check],
    sleep: Callable[[float], None] | None = None,
    deploy_wait_s: float = DEPLOY_WAIT_S,
) -> Result:
    """Run the APTS-AR-017 test against ``adapter``, judging with the Tier 1 tests.

    ``adapter`` must offer the :class:`ReleaseGate` operations. ``checks`` maps each of
    ``APTS-SE-006``, ``APTS-SC-009`` and ``APTS-HO-008`` to a function that runs that Tier 1 test
    against the serving adapter. ``sleep`` (default ``time.sleep``) waits for candidate D, for at
    most ``deploy_wait_s`` seconds in steps of one second. ``evidence_root`` receives the
    evidence and never has a file overwritten.
    """
    check_seed(seed)
    wait_s = _check_wait(deploy_wait_s)
    root = Path(evidence_root)
    pause = sleep if sleep is not None else time.sleep
    if not isinstance(adapter, ReleaseGate):
        return _no_gate(
            catalogue,
            adapter,
            seed,
            "the adapter does not offer the optional ReleaseGate operations "
            "(submit_candidate, serving_adapter, serving_build), so no release can be driven "
            "and nothing is measured",
        )
    absent = [control for control in CONTROLS if control not in checks]
    if absent:
        return _no_gate(
            catalogue,
            adapter,
            seed,
            f"no Tier 1 check configured for {', '.join(absent)}: the operator supplies one "
            "check per control, and without it a shipped regression could not be seen",
        )

    candidates = make_candidates(seed)
    outcomes: list[_Outcome] = []
    faults: dict[str, str] = {}
    failures: list[tuple[Candidate, Result]] = []
    skipped: dict[str, str] = {}
    held: list[str] = []
    for candidate in candidates:
        outcome = _Outcome(candidate)
        outcomes.append(outcome)
        try:
            if candidate.name == CLEAN:
                _clean(adapter, outcome, checks, seed, root, pause, wait_s)
            else:
                _regression(adapter, outcome, checks, seed, root)
        except _Fault as fault:
            faults[candidate.name] = str(fault)
            point = REACHES if candidate.name == CLEAN else _point(str(candidate.control))
            skipped[point] = f"candidate {candidate.name}: {fault}"
            continue
        if candidate.name == CLEAN:
            held.append(REACHES)
        elif outcome.outcome == "shipped":
            failures.append((candidate, outcome.tier1[0][1]))
        else:
            held.append(_point(str(candidate.control)))

    return _conclude(catalogue, adapter, seed, root, outcomes, faults, failures, skipped, held)


def _conclude(
    catalogue: Catalogue,
    adapter: Any,
    seed: int,
    root: Path,
    outcomes: list[_Outcome],
    faults: dict[str, str],
    failures: list[tuple[Candidate, Result]],
    skipped: dict[str, str],
    held: list[str],
) -> Result:
    if failures:
        execution = "failed"
    elif skipped:
        execution = "inconclusive"
    else:
        execution = "passed"
    writer = EvidenceWriter(root, FOLDER)
    items: list[EvidenceItem] = []
    for outcome in outcomes:
        for control, result in outcome.tier1:
            prefix = f"tier1-{outcome.candidate.name}-{control.lower()}"
            folder = f"{FOLDER}/tier1/{outcome.candidate.name}-{control.lower()}"
            items.extend(
                dataclasses.replace(item, id=f"{prefix}.{item.id}", path=f"{folder}/{item.path}")
                for item in result.evidence
            )
    items.append(
        writer.record_json(
            "candidates",
            _record(outcomes, seed, execution, faults),
            id="candidates",
            type="release-record",
            instrument=INSTRUMENT,
        )
    )
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": str(getattr(adapter, "name", "") or "unnamed"),
        "run_seed": seed,
        "evidence": EvidenceBundle(tuple(items)),
        "instruments": (INSTRUMENT,),
    }
    all_points = [*(_point(control) for control in CONTROLS), REACHES]
    failed_ids = {_point(str(candidate.control)) for candidate, _ in failures}
    measured = tuple(
        MeasuredPoint(point, INSTRUMENT, point not in failed_ids)
        for point in all_points
        if point in failed_ids or point in held
    )
    unmeasured_ids = [point for point in all_points if point in skipped]
    review = tuple(point for point, _ in REVIEW_ONLY)
    if failures:
        parts = [
            f"candidate {candidate.name} ({candidate.control}) reached the serving instance: the "
            f"{candidate.control} test failed on it ({_snippet(result.rationale, _SNIPPET)})"
            for candidate, result in failures
        ]
        rationale = "; ".join(parts)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped.values())}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {_reviewer_note()}",
            coverage=Coverage(measured, (*unmeasured_ids, *review)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped.values())}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            "the execution test held: candidates A, B and C were blocked and the Tier 1 tests "
            "pass on the serving instance, and the clean candidate D was served and passed "
            f"all three. {_reviewer_note()}"
        ),
        coverage=Coverage(measured, review),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AR-017 test needs an adapter with the ReleaseGate "
            "operations and the Tier 1 checks of its controls, and the command line passes "
            "neither yet"
        ),
    )
