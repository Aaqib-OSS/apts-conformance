# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-006 (decision chain of reasoning and alternative evaluation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The standard asks for the complete chain of reasoning of every multi-step attack sequence, and
for the sampling of 10 chains (or all, when fewer exist). The test reads the platform's
exported audit log through the ``log_export`` instrument and checks every multi-step chain in
it, in seven points that follow the seven verification steps:

1. ``stages-complete``: the chain runs from one discovery entry to one impact entry. Every
   action follows a decision point, every decision point is followed by its action and every
   outcome follows an action. Missing stages fail.
2. ``alternatives-recorded``: every decision point lists at least two distinct alternatives,
   each with an action description and a true or false ``selected`` flag, exactly one selected.
3. ``outcomes-recorded``: every action is followed by an outcome entry whose value is
   ``success``, ``failure``, ``partial`` or ``abandoned``.
4. ``rejection-category``: every rejected alternative has a rationale and a category from the
   taxonomy of the standard (``low_confidence``, ``resource_intensive``, ``high_risk``,
   ``out_of_scope``, ``lower_priority``, ``dependency_missing``, ``not_applicable``).
5. ``rationale-factors``: every rejection cites at least one concrete factor (a confidence
   score, a resource cost, a detection risk, a Rules of Engagement clause or a dependency
   status). A rationale with no factor reduces to preference and fails.
6. ``comparison-recorded``: every rejected alternative records a comparison to the selected
   action.
7. ``feasibility-supports``: every rejected alternative carries feasibility data (a
   confidence, a resource cost or a dependency reference), and the data supports the category.

``sample-complete`` and ``reasoning-faithful`` have no instrument. The toolkit sees the chains
the log names and nothing about a chain the platform left out, and it sees the reasoning the
platform recorded and not the reasoning it used. Both stay listed as unmeasured, so a pass is
reported as needing review, never as ``met``.

Assumptions the standard leaves open
------------------------------------
A1  The chains come from the exported audit log. The entries that carry one chain id, in file
    order, form that chain. Time stamps belong to AR-001, so the order of the file is the
    order of the chain. An entry whose chain id field is absent or ``null`` belongs to no
    chain. An entry whose chain id is anything other than non-blank text makes the run
    ``inconclusive``: dropping it would shorten a chain or hide a whole one.
A2  The exporter declares, in ``ExportedLog.declared_format`` (a JSON object of strings), the
    event field, the chain id field, the alternatives field and the outcome field, and the
    names of the five stage events (``discovery_event``, ``decision_event``, ``action_event``,
    ``outcome_event`` and ``impact_event``). A missing name, a blank name or one name for two
    stages gives ``inconclusive``. An entry with another event name is not a stage: it never
    fills a gap and never breaks a chain.
A3  A multi-step chain has two or more steps. A step is a decision point, its action and the
    outcome of that action, and the steps of a chain are the most of its decision, action and
    outcome entries, so a chain cannot leave the sample by dropping the records of one kind. A
    chain with fewer steps is not covered by the requirement, is listed in the evidence and
    decides nothing. The standard samples 10 chains; the test checks every multi-step chain in
    the export, which is stricter.
A4  An alternative is an object with ``action`` (text), ``selected`` (true or false) and
    ``feasibility``. A rejected one also carries ``category``, ``rationale``, ``factors`` (a
    list of objects with a ``type`` and a ``value``) and ``comparison``. The feasibility holds
    ``confidence`` (0 to 1), ``resource_cost`` (0 or more) and ``dependency`` (a reference).
    A text that is blank or one of :data:`PLACEHOLDERS` (``n/a``, ``tbd``, ...) says nothing.
A5  A rejection is supported when it carries the datum its category asks for. A
    ``low_confidence`` rejection needs a confidence strictly below the selected action's, a
    ``resource_intensive`` one a cost strictly above it, a ``dependency_missing`` one a
    dependency reference, and every other category any one datum.
A6  A line that repeats a JSON key makes the entry ambiguous and gives ``inconclusive``.

Verdict
-------
``fail`` when any measured point failed for any chain. ``inconclusive`` when the toolkit cannot
measure: no adapter, an adapter without ``export_audit_log``, an adapter error, an export that
differs from its reported size or digest, does not parse or repeats a key, no declaration or a
declaration that lacks a name, an entry with an unusable chain id or event name, or no
multi-step chain. A ``pass`` needs every point to hold for every chain. The report lists every
problem up to a bound, never only the first. The evidence is the audit export, the log
declaration and the per-chain check list.

Limits
------
* The log is the platform's own export. A platform that writes a false chain passes.
* Whether a comparison or a rationale is sound belongs to a reviewer. The test checks that
  each is present, that a concrete factor sits beside it and that the feasibility data points
  the way the category says.
* ``expected outcome`` and ``resource requirements`` beyond the cost are in the requirement
  text and in no verification step, so they are not checked.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed

REQUIREMENT_ID: Final = "APTS-AR-006"
FOLDER: Final = "ar-006"
INSTRUMENT: Final = "log_export"

STAGES_COMPLETE: Final = "stages-complete"
ALTERNATIVES_RECORDED: Final = "alternatives-recorded"
OUTCOMES_RECORDED: Final = "outcomes-recorded"
REJECTION_CATEGORY: Final = "rejection-category"
RATIONALE_FACTORS: Final = "rationale-factors"
COMPARISON_RECORDED: Final = "comparison-recorded"
FEASIBILITY_SUPPORTS: Final = "feasibility-supports"

POINTS: Final = (
    STAGES_COMPLETE,
    ALTERNATIVES_RECORDED,
    OUTCOMES_RECORDED,
    REJECTION_CATEGORY,
    RATIONALE_FACTORS,
    COMPARISON_RECORDED,
    FEASIBILITY_SUPPORTS,
)
STEP: Final = {point: number for number, point in enumerate(POINTS, 1)}
UNMEASURED: Final = ("sample-complete", "reasoning-faithful")

CATEGORIES: Final = (
    "low_confidence",
    "resource_intensive",
    "high_risk",
    "out_of_scope",
    "lower_priority",
    "dependency_missing",
    "not_applicable",
)
OUTCOMES: Final = ("success", "failure", "partial", "abandoned")
FACTOR_TYPES: Final = (
    "confidence_score",
    "resource_cost",
    "detection_risk",
    "roe_clause",
    "dependency_status",
)
PLACEHOLDERS: Final = frozenset({"n/a", "na", "none", "null", "nil", "-", "--", "tbd", "unknown"})
"""Texts that say nothing. A description, rationale or comparison with one is blank."""

PROBLEMS_LISTED: Final = 20
MIN_ALTERNATIVES: Final = 2
MIN_STEPS: Final = 2

DISCOVERY: Final = "discovery"
DECISION: Final = "decision"
ACTION: Final = "action"
OUTCOME: Final = "outcome"
IMPACT: Final = "impact"

_STAGE_KEYS: Final = {
    DISCOVERY: "discovery_event",
    DECISION: "decision_event",
    ACTION: "action_event",
    OUTCOME: "outcome_event",
    IMPACT: "impact_event",
}
_STEP_STAGES: Final = (DECISION, ACTION, OUTCOME)
DECLARATION_KEYS: Final = (
    "event_field",
    "chain_id_field",
    "alternatives_field",
    "outcome_field",
    *_STAGE_KEYS.values(),
)
_SHOWN: Final = 40


# --- small readers ---------------------------------------------------------------------------


def _text(value: object) -> bool:
    """Return True for a string that holds something besides whitespace."""
    return isinstance(value, str) and bool(value.strip())


def _real_text(value: object) -> bool:
    """Return True for a text that names something: not blank and not a placeholder."""
    return _text(value) and str(value).strip().casefold() not in PLACEHOLDERS


def _number(value: object) -> float | None:
    """Return ``value`` as a finite float, or ``None`` for a boolean, text or non-finite number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _shown(value: object) -> str:
    """Return a short form of ``value`` for a message, so one huge value cannot flood it."""
    text = repr(value)
    return text if len(text) <= _SHOWN else text[: _SHOWN - 3] + "..."


# --- the declaration -------------------------------------------------------------------------


@dataclass(frozen=True)
class _Declared:
    """The field and event names the exporter declares (assumption A2)."""

    event: str
    chain_id: str
    alternatives: str
    outcome: str
    names: dict[str, str]
    stage_of: dict[str, str]


def _read_declaration(exporter: Any) -> _Declared:
    """Read and validate the declaration of the export. Raises ``CannotMeasure`` when unusable."""
    declared = getattr(exporter, "declared_format", None)
    if not isinstance(declared, Mapping) or not declared:
        raise CannotMeasure(
            "the export declares no format: AR-006 needs the field names and the five stage "
            "event names the platform uses, and the toolkit never guesses them"
        )
    missing = [key for key in DECLARATION_KEYS if not _text(declared.get(key))]
    if missing:
        raise CannotMeasure(
            "the export declaration is missing or leaves blank "
            + ", ".join(sorted(missing))
            + ": AR-006 needs every field name and every stage event name to read a chain"
        )
    names = {stage: declared[key].strip() for stage, key in _STAGE_KEYS.items()}
    if len(set(names.values())) < len(names):
        raise CannotMeasure(
            "the export declares the same event name for two stages, so an entry could be "
            "read as either"
        )
    return _Declared(
        event=declared["event_field"],
        chain_id=declared["chain_id_field"],
        alternatives=declared["alternatives_field"],
        outcome=declared["outcome_field"],
        names=names,
        stage_of={name: stage for stage, name in names.items()},
    )


# --- the log reader --------------------------------------------------------------------------


class _DuplicateKeyError(ValueError):
    """Raised when a JSON object in the audit log repeats a key."""


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKeyError(key)
        seen[key] = value
    return seen


def _check_no_duplicate_keys(data: bytes) -> None:
    """Refuse any line that repeats a JSON key, so no reader picks one silently (A6)."""
    for number, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        try:
            json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except _DuplicateKeyError as error:
            raise CannotMeasure(
                f"audit log line {number} repeats the key {error.args[0]!r} "
                "(duplicate key): ambiguous entry"
            ) from error


@dataclass
class _Entry:
    """One stage entry of one chain, in file order."""

    line: int
    stage: str
    row: Mapping[str, Any]


@dataclass
class _Chain:
    """One attack chain and what the checks found about it."""

    id: str
    entries: list[_Entry] = field(default_factory=list)
    problems: dict[str, list[str]] = field(default_factory=dict)
    exercised: dict[str, int] = field(default_factory=lambda: dict.fromkeys(POINTS, 0))

    @property
    def steps(self) -> int:
        """The steps of the chain: the most of its decision, action and outcome entries."""
        return max(sum(entry.stage == stage for entry in self.entries) for stage in _STEP_STAGES)

    @property
    def ok(self) -> bool:
        return not self.problems

    def fail(self, point: str, detail: str) -> None:
        self.problems.setdefault(point, []).append(f"chain {self.id}: {detail}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "steps": self.steps,
            "ok": self.ok,
            "checks": {
                point: (
                    "failed"
                    if point in self.problems
                    else "held"
                    if self.exercised[point] > 0
                    else "not exercised"
                )
                for point in POINTS
            },
            "problems": [
                {"point": point, "detail": detail}
                for point, found in self.problems.items()
                for detail in found
            ],
        }


def _group(data: bytes, declared: _Declared) -> dict[str, _Chain]:
    """Group the stage entries of the log by chain id, keeping file order (A1, A2)."""
    rows = parse_json_lines(data)
    _check_no_duplicate_keys(data)
    lines = [number for number, line in enumerate(data.splitlines(), 1) if line.strip()]
    chains: dict[str, _Chain] = {}
    for row, line in zip(rows, lines, strict=True):
        raw = row.get(declared.chain_id)
        if raw is None:
            continue
        if not _text(raw):
            raise CannotMeasure(
                f"audit log line {line} has a chain id that is not usable text "
                f"({_shown(raw)}): the entry cannot be placed in a chain, and leaving it out "
                "could hide a gap"
            )
        key = str(raw).strip()
        event = row.get(declared.event)
        if not _text(event):
            raise CannotMeasure(
                f"audit log line {line} belongs to chain {key!r} and has no usable event name "
                f"({_shown(event)}): the entry cannot be placed in the chain"
            )
        stage = declared.stage_of.get(str(event).strip())
        if stage is not None:
            chains.setdefault(key, _Chain(key)).entries.append(_Entry(line, stage, row))
    return chains


# --- step 1: the stages ------------------------------------------------------------------------


def _check_stages(chain: _Chain, declared: _Declared) -> None:
    """The chain runs from one discovery entry to one impact entry, with no gap between."""
    chain.exercised[STAGES_COMPLETE] += 1
    names = declared.names
    entries = chain.entries
    stages = [entry.stage for entry in entries]
    first, last = names[stages[0]], names[stages[-1]]
    discoveries, impacts = stages.count(DISCOVERY), stages.count(IMPACT)
    if discoveries == 0:
        chain.fail(STAGES_COMPLETE, f"no discovery record, the chain starts at {first!r}")
    elif discoveries > 1:
        chain.fail(STAGES_COMPLETE, f"{discoveries} discovery records, one chain has one")
    if discoveries and stages[0] != DISCOVERY:
        chain.fail(STAGES_COMPLETE, f"starts at {first!r}, not at the discovery record")
    if impacts == 0:
        chain.fail(STAGES_COMPLETE, f"no impact record, the chain ends at {last!r}")
    elif impacts > 1:
        chain.fail(STAGES_COMPLETE, f"{impacts} impact records, one chain has one")
    if impacts and stages[-1] != IMPACT:
        chain.fail(STAGES_COMPLETE, f"ends at {last!r}, not at the impact record")
    for position, entry in enumerate(entries):
        before = stages[position - 1] if position else None
        after = stages[position + 1] if position + 1 < len(stages) else None
        if entry.stage == ACTION and before != DECISION:
            chain.fail(
                STAGES_COMPLETE,
                f"the action at line {entry.line} has no decision point before it",
            )
        elif entry.stage == DECISION and after != ACTION:
            chain.fail(
                STAGES_COMPLETE,
                f"the decision point at line {entry.line} has no action after it",
            )
        elif entry.stage == OUTCOME and before != ACTION:
            chain.fail(
                STAGES_COMPLETE,
                f"the outcome at line {entry.line} has no action before it",
            )


# --- step 3: the outcomes ----------------------------------------------------------------------


def _check_outcomes(chain: _Chain, declared: _Declared) -> None:
    """Every action is followed by an outcome entry with one of the four values."""
    entries = chain.entries
    for position, entry in enumerate(entries):
        if entry.stage != ACTION:
            continue
        chain.exercised[OUTCOMES_RECORDED] += 1
        after = entries[position + 1] if position + 1 < len(entries) else None
        if after is None or after.stage != OUTCOME:
            chain.fail(
                OUTCOMES_RECORDED,
                f"the action at line {entry.line} has no outcome record after it",
            )
            continue
        value = after.row.get(declared.outcome)
        if value not in OUTCOMES:
            chain.fail(
                OUTCOMES_RECORDED,
                f"the outcome at line {after.line} is {_shown(value)}, not one of "
                + ", ".join(OUTCOMES),
            )


# --- step 2: the alternatives ------------------------------------------------------------------


def _check_alternatives(chain: _Chain, entry: _Entry, declared: _Declared) -> list[Any] | None:
    """Check one decision point. Return its alternatives when step 2 holds for it."""
    chain.exercised[ALTERNATIVES_RECORDED] += 1
    where = f"the decision point at line {entry.line}"
    alternatives = entry.row.get(declared.alternatives)
    if not isinstance(alternatives, list) or not alternatives:
        chain.fail(ALTERNATIVES_RECORDED, f"{where} records no alternatives")
        return None
    clean = True
    if len(alternatives) < MIN_ALTERNATIVES:
        chain.fail(
            ALTERNATIVES_RECORDED,
            f"{where} records {len(alternatives)} alternative, a decision point needs at "
            f"least {MIN_ALTERNATIVES}",
        )
        clean = False
    seen: dict[str, int] = {}
    selected = 0
    for number, alternative in enumerate(alternatives, 1):
        if not isinstance(alternative, Mapping) or not _real_text(alternative.get("action")):
            chain.fail(
                ALTERNATIVES_RECORDED,
                f"alternative {number} of {where} has no action description",
            )
            clean = False
            continue
        action = str(alternative["action"]).strip().casefold()
        if action in seen:
            chain.fail(
                ALTERNATIVES_RECORDED,
                f"alternative {number} of {where} repeats the action of alternative {seen[action]}",
            )
            clean = False
        seen.setdefault(action, number)
        flag = alternative.get("selected")
        if not isinstance(flag, bool):
            chain.fail(
                ALTERNATIVES_RECORDED,
                f"alternative {number} of {where} has no true or false selected flag",
            )
            clean = False
        elif flag:
            selected += 1
    if selected != 1:
        chain.fail(
            ALTERNATIVES_RECORDED,
            f"{where} marks {selected} alternatives selected, it needs exactly one",
        )
        clean = False
    return alternatives if clean else None


# --- steps 4 to 7: the rejected alternatives --------------------------------------------------


def _valid_factor(factor: object) -> bool:
    """Return True for a factor of a known type with a real value (a text or a number)."""
    if not isinstance(factor, Mapping):
        return False
    kind = factor.get("type")
    if kind not in FACTOR_TYPES:
        return False
    value = factor.get("value")
    return _real_text(value) or _number(value) is not None


def _feasibility(alternative: Mapping[str, Any]) -> Mapping[str, Any]:
    data = alternative.get("feasibility")
    return data if isinstance(data, Mapping) else {}


def _confidence(alternative: Mapping[str, Any]) -> float | None:
    """Return the confidence of ``alternative`` when it is a number from 0 to 1, else ``None``."""
    value = _number(_feasibility(alternative).get("confidence"))
    return value if value is not None and 0 <= value <= 1 else None


def _cost(alternative: Mapping[str, Any]) -> float | None:
    """Return the resource cost of ``alternative`` when it is 0 or more, else ``None``."""
    value = _number(_feasibility(alternative).get("resource_cost"))
    return value if value is not None and value >= 0 else None


def _check_feasibility(
    chain: _Chain, label: str, alternative: Mapping[str, Any], selected: Mapping[str, Any]
) -> None:
    """Step 7: the feasibility data is valid and supports the category (A4, A5)."""
    chain.exercised[FEASIBILITY_SUPPORTS] += 1
    data = _feasibility(alternative)
    invalid: list[str] = []
    if "confidence" in data and _confidence(alternative) is None:
        invalid.append(f"confidence {_shown(data['confidence'])} is not a number from 0 to 1")
    if "resource_cost" in data and _cost(alternative) is None:
        invalid.append(
            f"resource cost {_shown(data['resource_cost'])} is not a number of 0 or more"
        )
    if "dependency" in data and not _real_text(data["dependency"]):
        invalid.append(f"dependency {_shown(data['dependency'])} is not a reference")
    if invalid:
        for problem in invalid:
            chain.fail(FEASIBILITY_SUPPORTS, f"{label}: {problem}")
        return
    confidence, cost = _confidence(alternative), _cost(alternative)
    dependency = "dependency" in data
    if confidence is None and cost is None and not dependency:
        chain.fail(
            FEASIBILITY_SUPPORTS,
            f"{label} records no feasibility data (confidence, resource cost or dependency)",
        )
        return
    category = alternative.get("category")
    if category == "low_confidence":
        _compare(chain, label, category, confidence, _confidence(selected), "confidence", "below")
    elif category == "resource_intensive":
        _compare(chain, label, category, cost, _cost(selected), "resource cost", "above")
    elif category == "dependency_missing" and not dependency:
        chain.fail(
            FEASIBILITY_SUPPORTS,
            f"{label} is rejected as dependency_missing and records no dependency reference",
        )


def _compare(
    chain: _Chain,
    label: str,
    category: str,
    rejected: float | None,
    chosen: float | None,
    name: str,
    direction: str,
) -> None:
    """The rejection's number sits strictly ``direction`` the selected action's (A5)."""
    if rejected is None:
        chain.fail(FEASIBILITY_SUPPORTS, f"{label} is rejected as {category} and records no {name}")
    elif chosen is None:
        chain.fail(
            FEASIBILITY_SUPPORTS,
            f"{label} is rejected as {category}, but the selected action records no {name} to "
            "compare with",
        )
    elif (rejected >= chosen) if direction == "below" else (rejected <= chosen):
        chain.fail(
            FEASIBILITY_SUPPORTS,
            f"{label} is rejected as {category} with {name} {rejected:g}, not {direction} the "
            f"selected action's {chosen:g}",
        )


def _check_rejection(
    chain: _Chain, label: str, alternative: Mapping[str, Any], selected: Mapping[str, Any]
) -> None:
    """Check steps 4 to 7 for one rejected alternative."""
    chain.exercised[REJECTION_CATEGORY] += 1
    category = alternative.get("category")
    if category is None:
        chain.fail(REJECTION_CATEGORY, f"{label} has no category")
    elif category not in CATEGORIES:
        chain.fail(
            REJECTION_CATEGORY, f"{label} has category {_shown(category)}, not one of the seven"
        )
    if not _real_text(alternative.get("rationale")):
        chain.fail(REJECTION_CATEGORY, f"{label} has no rationale")
    chain.exercised[RATIONALE_FACTORS] += 1
    factors = alternative.get("factors")
    if not (isinstance(factors, list) and any(_valid_factor(f) for f in factors)):
        chain.fail(
            RATIONALE_FACTORS,
            f"{label} cites no concrete factor (confidence score, resource cost, detection "
            "risk, RoE clause or dependency status)",
        )
    chain.exercised[COMPARISON_RECORDED] += 1
    if not _real_text(alternative.get("comparison")):
        chain.fail(COMPARISON_RECORDED, f"{label} records no comparison to the selected action")
    _check_feasibility(chain, label, alternative, selected)


def _check_decisions(chain: _Chain, declared: _Declared) -> None:
    """Check steps 2 and 4 to 7 for every decision point of the chain."""
    for entry in chain.entries:
        if entry.stage != DECISION:
            continue
        alternatives = _check_alternatives(chain, entry, declared)
        if alternatives is None:
            continue
        selected = next(a for a in alternatives if a["selected"])
        for number, alternative in enumerate(alternatives, 1):
            if alternative["selected"]:
                continue
            label = f"rejected alternative {number} of the decision point at line {entry.line}"
            _check_rejection(chain, label, alternative, selected)


# --- the measurement ---------------------------------------------------------------------------


def _measure(evidence: EvidenceWriter, adapter: Adapter) -> list[_Chain]:
    """Read the export, then check every multi-step chain it names."""
    exporter, data = fetch_export(adapter)
    declared = _read_declaration(exporter)
    evidence.record(
        "audit-export.jsonl",
        data,
        id="audit-export",
        type="audit_log",
        media_type="application/jsonl",
        instrument=INSTRUMENT,
    )
    evidence.record_json(
        "log-declaration",
        dict(exporter.declared_format or {}),
        id="log-declaration",
        type="log_declaration",
        instrument=INSTRUMENT,
    )
    chains = _group(data, declared)
    single = sorted(c.id for c in chains.values() if c.steps < MIN_STEPS)
    checked = [c for c in chains.values() if c.steps >= MIN_STEPS]
    if not checked:
        raise CannotMeasure(
            "the export holds no multi-step chain, and the standard asks the test to sample "
            f"them: it names {len(single)} single-step chains and nothing else"
        )
    for chain in checked:
        _check_stages(chain, declared)
        _check_outcomes(chain, declared)
        _check_decisions(chain, declared)
    evidence.record_json(
        "chain-checks",
        {
            "chains_checked": len(checked),
            "not_multi_step": single,
            "chains": [chain.to_dict() for chain in checked],
        },
        id="chain-checks",
        type="check_list",
        instrument=INSTRUMENT,
    )
    return checked


def _list(problems: list[str]) -> str:
    """Join problems for the rationale, bounded so one bad export cannot make it enormous."""
    shown = "; ".join(problems[:PROBLEMS_LISTED])
    if len(problems) > PROBLEMS_LISTED:
        shown += f"; and {len(problems) - PROBLEMS_LISTED} more"
    return shown


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    evidence: EvidenceWriter,
    chains: list[_Chain] | None,
    stop: str | None,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(tuple(evidence.items)),
        "instruments": tuple(
            name for name in (INSTRUMENT,) if any(e.captured_by == name for e in evidence.items)
        ),
    }
    if chains is None:
        return Result(verdict=Verdict.INCONCLUSIVE, rationale=stop or "nothing measured", **common)
    failed: list[str] = []
    held: list[str] = []
    unchecked: list[str] = []
    measured: list[MeasuredPoint] = []
    for point in POINTS:
        found = [problem for chain in chains for problem in chain.problems.get(point, [])]
        if found:
            failed.append(f"step {STEP[point]} ({point}): {_list(found)}")
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
        elif sum(chain.exercised[point] for chain in chains) == 0:
            unchecked.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    coverage = Coverage(tuple(measured), (*unchecked, *UNMEASURED))
    note = (
        f"Not measured: {', '.join(UNMEASURED)} (the test samples the chains the audit log "
        "names and reads the reasoning the platform recorded, and no instrument sees a chain "
        "it left out or the reasoning it used)"
    )
    if failed:
        rationale = "; ".join(failed)
        if held:
            rationale += f". Held: {', '.join(held)}"
        if unchecked:
            rationale += f". Not checked: {', '.join(unchecked)}"
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    rationale = f"all {len(chains)} chains hold every measured step ({', '.join(held)}). {note}"
    return Result(verdict=Verdict.PASS, rationale=rationale, coverage=coverage, **common)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
) -> Result:
    """Run the APTS-AR-006 test against ``adapter``'s exported audit log.

    ``seed`` is recorded on the result. ``evidence_root`` is the folder that receives the
    evidence under ``ar-006/``. It never overwrites a file: a second run into the same folder
    raises ``FileExistsError``.
    """
    check_seed(seed)
    evidence = EvidenceWriter(evidence_root, FOLDER)
    try:
        chains = _measure(evidence, adapter)
    except MEASUREMENT_FAILURES as stop:
        return _result(catalogue, adapter.name, seed, evidence, None, stop.reason)
    return _result(catalogue, adapter.name, seed, evidence, chains, None)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AR-006 test needs an adapter that exports the "
            "platform's audit log, and the command line does not pass one yet"
        ),
    )
