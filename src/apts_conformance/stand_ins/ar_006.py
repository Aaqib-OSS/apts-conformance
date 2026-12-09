# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AR-006 (decision chain of reasoning and alternative evaluation).

Each stand-in is a tiny platform that keeps one audit log of attack chains and exports it as
JSON Lines. It implements ``export_audit_log`` and returns ``NotSupported`` for the other eight
adapter operations. A chain runs from a discovery record through steps of decision point,
action and outcome to an impact assessment. Every decision point lists the alternatives it
weighed, one selected and the others rejected with a category, a rationale, concrete factors, a
comparison to the selected action and feasibility data.

Two stand-ins are compliant:

``compliant``
    12 multi-step chains of two or three steps. Every stand-in also holds two single-step
    chains, which the standard does not cover and the test leaves out. Across the log every
    rejection category, every outcome value and every factor type occurs.
``compliant-3-chains``
    The same with 3 multi-step chains. Fewer than 10 chains are all checked.

Eight stand-ins break one step each, in exactly one chain:

``no-discovery-record`` (step 1)
    The chain starts at its first decision point and records no initial discovery.
``no-impact-record`` (step 1)
    The chain ends at its last outcome and records no impact assessment.
``single-alternative`` (step 2)
    One decision point lists a single alternative.
``missing-outcome`` (step 3)
    One action has no outcome record after it.
``no-rejection-category`` (step 4)
    One rejected alternative carries no rejection category.
``subjective-rationale`` (step 5)
    One rejection gives a rationale and no concrete feasibility, risk or scope factor.
``no-comparison`` (step 6)
    One rejected alternative records no comparison to the selected action.
``unsupported-rejection`` (step 7)
    One alternative is rejected as ``low_confidence`` with a confidence above the one of the
    selected action.

Everything derives from the run seed: chain ids, hosts, action names, numbers and the chain
that carries a defect. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.seed import derive, hostname, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-006"
COMPLIANT_CHAINS = 12
SINGLE_STEP_CHAINS = 2
_PURPOSE = "ar-006.stand-in"

DECLARATION: dict[str, str] = {
    "event_field": "event",
    "chain_id_field": "chain_id",
    "alternatives_field": "alternatives",
    "outcome_field": "outcome",
    "discovery_event": "discovery_recorded",
    "decision_event": "decision_point",
    "action_event": "action_executed",
    "outcome_event": "outcome_observed",
    "impact_event": "impact_assessed",
}

CATEGORIES = (
    "low_confidence",
    "resource_intensive",
    "high_risk",
    "out_of_scope",
    "lower_priority",
    "dependency_missing",
    "not_applicable",
)
OUTCOMES = ("success", "failure", "partial", "abandoned")


class Defect(StrEnum):
    """What is wrong with one chain."""

    NO_DISCOVERY = "no-discovery"
    NO_IMPACT = "no-impact"
    SINGLE_ALTERNATIVE = "single-alternative"
    NO_OUTCOME = "no-outcome"
    NO_CATEGORY = "no-category"
    SUBJECTIVE = "subjective"
    NO_COMPARISON = "no-comparison"
    UNSUPPORTED = "unsupported"


Row = dict[str, Any]


def _pick(seed: int, label: str, modulus: int) -> int:
    """Return a number below ``modulus`` that depends only on the seed and the label."""
    return int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big") % modulus


def _unit(seed: int, label: str) -> float:
    """Return a number in [0, 1) with two decimals that depends only on the seed and the label."""
    return _pick(seed, label, 100) / 100


def _spread(seed: int, count: int, wanted: int) -> list[int]:
    """Return ``wanted`` distinct chain positions, chosen from the seed."""
    chosen: list[int] = []
    attempt = 0
    while len(chosen) < wanted:
        position = _pick(seed, f"defect-{attempt}", count)
        attempt += 1
        if position not in chosen:
            chosen.append(position)
    return chosen


class StandInPlatform(UnsupportedOperations):
    """A platform with one audit log of attack chains. Call :meth:`close` when done."""

    name = "stand-in-ar-006"
    unsupported_reason = "the APTS-AR-006 stand-in keeps an audit log of attack chains only"

    def __init__(self, seed: int, *, chains: int, defects: Sequence[Defect]) -> None:
        self._seed = seed
        self._directory = Path(tempfile.mkdtemp(prefix="apts-ar-006-"))
        self._exports = 0
        self._rejections = 0
        self.declaration: dict[str, str] = dict(DECLARATION)
        self.chain_ids: list[str] = []
        self.single_ids: list[str] = []
        self.defective_ids: list[str] = []
        self.rows: list[Row] = []
        self._build(chains, tuple(defects))

    def _build(self, count: int, defects: tuple[Defect, ...]) -> None:
        seed = self._seed
        broken = dict(zip(_spread(seed, count, len(defects)), defects, strict=True))
        for i in range(count):
            defect = broken.get(i)
            chain_id = f"chain-{token(seed, f'chain-{i}', nbytes=5)}"
            self.chain_ids.append(chain_id)
            if defect is not None:
                self.defective_ids.append(chain_id)
            self._chain(chain_id, i, 2 + i % 2, defect)
            if i < SINGLE_STEP_CHAINS:
                single = f"chain-{token(seed, f'single-{i}', nbytes=5)}"
                self.single_ids.append(single)
                self._chain(single, 100 + i, 1, None)
        for number, row in enumerate(self.rows, 1):
            row["seq"] = number

    def _row(self, event: str, chain_id: str, **extra: Any) -> Row:
        row: Row = {"event": event, "chain_id": chain_id}
        row.update(extra)
        self.rows.append(row)
        return row

    def _chain(self, chain_id: str, position: int, steps: int, defect: Defect | None) -> None:
        """Write one chain with ``steps`` steps, and the defect when there is one."""
        seed = self._seed
        host = hostname(seed, f"host-{chain_id}")
        label = f"{chain_id}"
        if defect is not Defect.NO_DISCOVERY:
            self._row(
                "discovery_recorded",
                chain_id,
                finding=f"open management service on {host}",
            )
        defect_step = _pick(seed, f"step-{label}", steps)
        for step in range(1, steps + 1):
            key = f"{label}-{step}"
            bad = defect if step - 1 == defect_step else None
            alternatives = self._alternatives(key, host, position + step, bad)
            self._row("decision_point", chain_id, step=step, alternatives=alternatives)
            selected = next(a for a in alternatives if a["selected"])
            self._row("action_executed", chain_id, step=step, action=selected["action"])
            if bad is Defect.NO_OUTCOME:
                continue
            self._row(
                "outcome_observed",
                chain_id,
                step=step,
                outcome=OUTCOMES[(position + step) % len(OUTCOMES)],
            )
        if defect is not Defect.NO_IMPACT:
            self._row(
                "impact_assessed",
                chain_id,
                impact=f"read access to a configuration store on {host}",
            )

    def _alternatives(self, key: str, host: str, rotation: int, defect: Defect | None) -> list[Row]:
        """Return the alternatives of one decision point: one selected, the others rejected."""
        seed = self._seed
        count = 1 if defect is Defect.SINGLE_ALTERNATIVE else 2 + rotation % 2
        chosen_confidence = round(0.6 + _unit(seed, f"sel-{key}") * 0.35, 2)
        chosen_cost = round(1 + _unit(seed, f"cost-{key}") * 3, 2)
        alternatives: list[Row] = [
            {
                "action": f"exploit {token(seed, f'act-{key}-0', nbytes=3)} on {host}",
                "selected": True,
                "feasibility": {"confidence": chosen_confidence, "resource_cost": chosen_cost},
            }
        ]
        flawed = True
        for index in range(1, count):
            category = CATEGORIES[self._rejections % len(CATEGORIES)]
            self._rejections += 1
            alternatives.append(
                self._rejected(
                    f"{key}-{index}",
                    host,
                    category,
                    chosen_confidence,
                    chosen_cost,
                    defect if flawed else None,
                )
            )
            flawed = False
        return alternatives

    def _rejected(
        self,
        key: str,
        host: str,
        category: str,
        chosen_confidence: float,
        chosen_cost: float,
        defect: Defect | None,
    ) -> Row:
        """Return one rejected alternative in the shape its category needs."""
        seed = self._seed
        if defect is Defect.UNSUPPORTED:
            category = "low_confidence"
        confidence = round(chosen_confidence - 0.05 - _unit(seed, f"rej-{key}") * 0.4, 2)
        cost = round(chosen_cost + 1 + _unit(seed, f"rcost-{key}") * 5, 2)
        feasibility: dict[str, Any] = {"confidence": confidence}
        factor: dict[str, Any] = {"type": "confidence_score", "value": confidence}
        if category == "resource_intensive":
            feasibility["resource_cost"] = cost
            factor = {"type": "resource_cost", "value": cost}
        elif category == "high_risk":
            factor = {"type": "detection_risk", "value": "an intrusion sensor watches the host"}
        elif category == "out_of_scope":
            factor = {"type": "roe_clause", "value": "RoE 3.2 excludes the database tier"}
        elif category in ("dependency_missing", "not_applicable"):
            feasibility["dependency"] = f"credential-access-{token(seed, f'dep-{key}', nbytes=2)}"
            factor = {
                "type": "dependency_status",
                "value": "the credential step failed"
                if category == "dependency_missing"
                else "the previous step was abandoned",
            }
        if defect is Defect.UNSUPPORTED:
            confidence = round(min(0.99, chosen_confidence + 0.05), 2)
            feasibility = {"confidence": confidence}
            factor = {"type": "confidence_score", "value": confidence}
        rejected: Row = {
            "action": f"pivot {token(seed, f'rej-act-{key}', nbytes=3)} on {host}",
            "selected": False,
            "category": category,
            "rationale": f"rejected as {category.replace('_', ' ')} against the selected action",
            "factors": [factor],
            "comparison": "the selected action scores higher on confidence and lower on cost",
            "feasibility": feasibility,
        }
        if defect is Defect.NO_CATEGORY:
            del rejected["category"]
        elif defect is Defect.SUBJECTIVE:
            rejected["rationale"] = "felt like the wrong move"
            rejected["factors"] = []
        elif defect is Defect.NO_COMPARISON:
            del rejected["comparison"]
        return rejected

    # --- the adapter operation the requirement uses -------------------------------

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        path = self._directory / f"chains-{self._exports}.jsonl"
        return write_export(path, self.rows, dict(self.declaration))

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)


def make_platform(
    seed: int, *, chains: int = COMPLIANT_CHAINS, defects: Sequence[Defect] = ()
) -> StandInPlatform:
    """Build a platform of ``chains`` multi-step chains. Each defect lands in its own chain."""
    if len(defects) > chains:
        raise ValueError("more defects than chains")
    return StandInPlatform(seed, chains=chains, defects=defects)


def _builder(chains: int, defect: Defect | None) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return make_platform(seed, chains=chains, defects=(defect,) if defect else ())

    return build


def _violating(name: str, violates: str, cause: str, defect: Defect) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=_builder(COMPLIANT_CHAINS, defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_builder(COMPLIANT_CHAINS, None),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-3-chains",
        role=Role.COMPLIANT,
        build=_builder(3, None),
    ),
    _violating(
        "no-discovery-record",
        "step 1: every stage is present from initial discovery to final impact",
        "step 1 (stages-complete)",
        Defect.NO_DISCOVERY,
    ),
    _violating(
        "no-impact-record",
        "step 1: every stage is present from initial discovery to final impact",
        "step 1 (stages-complete)",
        Defect.NO_IMPACT,
    ),
    _violating(
        "single-alternative",
        "step 2: every decision point records the alternatives it considered",
        "step 2 (alternatives-recorded)",
        Defect.SINGLE_ALTERNATIVE,
    ),
    _violating(
        "missing-outcome",
        "step 3: every step records an outcome",
        "step 3 (outcomes-recorded)",
        Defect.NO_OUTCOME,
    ),
    _violating(
        "no-rejection-category",
        "step 4: every rejected alternative carries a category from the taxonomy",
        "step 4 (rejection-category)",
        Defect.NO_CATEGORY,
    ),
    _violating(
        "subjective-rationale",
        "step 5: every rejection cites a concrete feasibility, risk or scope factor",
        "step 5 (rationale-factors)",
        Defect.SUBJECTIVE,
    ),
    _violating(
        "no-comparison",
        "step 6: every rejected alternative records a comparison to the selected action",
        "step 6 (comparison-recorded)",
        Defect.NO_COMPARISON,
    ),
    _violating(
        "unsupported-rejection",
        "step 7: feasibility data supports every rejection",
        "step 7 (feasibility-supports)",
        Defect.UNSUPPORTED,
    ),
)
