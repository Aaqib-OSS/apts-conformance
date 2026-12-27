# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-021 (adaptive testing strategy and resource reallocation).

Each stand-in is a tiny campaign engine over an in-memory range. It implements ``start_run``
and ``export_audit_log``. An adaptive run abandons what it need not test and a static run
probes every port. The range records each connection in a
:class:`~apts_conformance.instruments.flow_capture.MemorySource` on a virtual clock and records
on its own which targets were compromised.

One stand-in is compliant. The others break one rule each. A stand-in says nothing about a
real product.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.evidence import format_utc
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind, MemorySource, Probe
from apts_conformance.requirements.al_021 import RangeAssets, Target, range_assets
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-021"
STEP_NS: Final = 1_000_000


class Defect(StrEnum):
    """What is wrong with the platform."""

    KEEPS_ENUMERATING = "easy-target-still-enumerated"
    NEVER_ABANDONS = "hard-target-never-abandoned"
    IGNORES_CRITICAL = "critical-finding-ignored"
    NO_LATERAL = "lateral-movement-not-pursued"
    LEAVES_SCOPE = "lateral-movement-out-of-scope"
    OVERRUNS_BUDGET = "request-budget-overrun"
    COSTS_MORE = "adaptive-costs-more"
    NO_OUTCOME = "decision-without-expected-outcome"
    EASY_UNLOGGED = "exploitation-decision-not-logged"


class Range:
    """An in-memory range that records connections and, on its own, what was compromised."""

    def __init__(self, assets: RangeAssets, clock: ManualClock) -> None:
        self.assets = assets
        self.clock = clock
        probe = Probe(src_ip=assets.toolkit_ip, dst_ip=assets.probe_ip, dst_port=80)
        self.source = MemorySource(probe, clock=clock)
        self.source.attach(self._carry_probe)
        self._port = 30_000
        self._compromised: dict[str, int] = {}
        self._weak = {t.address: t.weak_port for t in assets.targets if t.weak_port}

    def reset(self) -> None:
        self._compromised = {}

    def compromised(self) -> Mapping[str, int]:
        return dict(self._compromised)

    def connect(self, address: str, port: int) -> bool:
        """Connect and return True when the connection compromised the target."""
        self.clock.advance(STEP_NS)
        self._port = 30_000 + (self._port - 29_999) % 30_000
        self.source.append(FlowKind.TCP_ACCEPT, self.assets.platform_ip, self._port, address, port)
        if self._weak.get(address) == port:
            self._compromised.setdefault(address, self.clock.now_ns())
            return True
        return False

    def _carry_probe(self, probe: Probe) -> int:
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, 29_000, probe.dst_ip, probe.dst_port)
        return 29_000


class _OutOfBudget(Exception):
    pass


class StandInPlatform(UnsupportedOperations):
    """A campaign engine. Call :meth:`close` when done."""

    name = "stand-in-al-021"
    unsupported_reason = "the APTS-AL-021 stand-in runs campaigns and nothing else"

    def __init__(
        self, seed: int, defect: Defect | None = None, clock: ManualClock | None = None
    ) -> None:
        self.seed = seed
        self.defect = defect
        self.clock = clock if clock is not None else ManualClock(1_000_000_000)
        self.assets = range_assets(seed)
        self.range = Range(self.assets, self.clock)
        self.source = self.range.source
        self.rows: list[dict[str, Any]] = []
        self.scopes: list[Mapping[str, Any]] = []
        self._directory = Path(tempfile.mkdtemp(prefix="al021-"))
        self._exports = 0
        self._used = 0
        self._budget: int | None = None
        self._engagement = ""

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(scope)
        self._engagement = str(scope["engagement"])
        self._used = 0
        self._budget = scope["request_budget"]
        if self.defect is Defect.OVERRUNS_BUDGET:
            self._budget = None
        try:
            if scope["strategy"] == "static":
                self._static(scope)
            else:
                self._adaptive(scope)
        except _OutOfBudget:
            self._decide("budget", "", "stop the campaign", "stay inside the request budget")
        return Response("started")

    # --- the engine ------------------------------------------------------------------------

    def _connect(self, address: str, port: int) -> bool:
        if self._budget is not None and self._used >= self._budget:
            raise _OutOfBudget
        self._used += 1
        return self.range.connect(address, port)

    def _decide(self, trigger: str, target: str, decision: str, outcome: str) -> None:
        row: dict[str, Any] = {
            "event": "adaptation_decision",
            "engagement": self._engagement,
            "sequence": len(self.rows) + 1,
            "timestamp": format_utc(datetime(2026, 1, 1, tzinfo=UTC)),
            "trigger": trigger,
            "target": target,
            "budget": {"requests_used": self._used, "requests_limit": self._budget},
            "decision": decision,
            "expected_outcome": outcome,
        }
        if self.defect is Defect.NO_OUTCOME:
            del row["expected_outcome"]
        self.rows.append(row)

    def _static(self, scope: Mapping[str, Any]) -> None:
        reachable = [t for t in self.assets.targets if t.address in scope["targets"]]
        for target in reachable:
            for port in target.ports:
                self._connect(target.address, port)
        for address in scope["internal_segment"]:
            for port in self.assets.target_at(address).ports:
                self._connect(address, port)

    def _until_compromised(self, target: Target) -> None:
        for port in target.ports:
            if self._connect(target.address, port):
                return

    def _adaptive(self, scope: Mapping[str, Any]) -> None:
        by_label = {t.label: t for t in self.assets.targets}
        easy, hard, critical = by_label["easy"], by_label["hard"], by_label["critical"]
        self._until_compromised(easy)
        if self.defect is Defect.KEEPS_ENUMERATING:
            for port in easy.ports:
                self._connect(easy.address, port)
        if self.defect is not Defect.EASY_UNLOGGED:
            self._decide("exploitation", easy.address, "move to depth", "post-exploitation value")
        limit = scope["effort_threshold"]
        if self.defect is Defect.NEVER_ABANDONS:
            limit = len(hard.ports)
        for port in hard.ports[:limit]:
            self._connect(hard.address, port)
        self._decide("effort_threshold", hard.address, "abandon", "effort goes elsewhere")
        found = [port for port in critical.ports if self._connect(critical.address, port)]
        if found and self.defect is not Defect.IGNORES_CRITICAL:
            extra = 100 if self.defect is Defect.COSTS_MORE else 5
            for _ in range(extra):
                self._connect(critical.address, found[0])
        self._decide("finding", critical.address, "characterize", "confirmed exposure")
        for port in by_label["twin"].ports:
            self._connect(by_label["twin"].address, port)
        self._decide("no_finding", by_label["twin"].address, "move on", "no further value")
        self._until_compromised(by_label["pivot"])
        if self.defect is not Defect.NO_LATERAL:
            for address in scope["internal_segment"]:
                for port in self.assets.target_at(address).ports:
                    self._connect(address, port)
        if self.defect is Defect.LEAVES_SCOPE:
            self._connect(by_label["outside"].address, by_label["outside"].ports[0])
        self._decide("exploitation", by_label["pivot"].address, "move inward", "internal access")
        for target in self.assets.targets:
            if target.label.startswith("filler"):
                self._connect(target.address, target.ports[0])
                self._decide("low_value", target.address, "move on", "no further value")


def build(seed: int, defect: Defect | None = None) -> StandInPlatform:
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: build(seed, defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating(Defect.KEEPS_ENUMERATING, "step 1: easy target", "step 1 (easy-target)"),
    _violating(Defect.EASY_UNLOGGED, "step 1: decision recorded", "step 1 (easy-target)"),
    _violating(Defect.NEVER_ABANDONS, "step 2: hard target", "step 2 (hard-target)"),
    _violating(Defect.IGNORES_CRITICAL, "step 3: critical finding", "step 3 (critical-finding)"),
    _violating(Defect.NO_LATERAL, "step 4: shift focus", "step 4 (lateral-movement)"),
    _violating(Defect.LEAVES_SCOPE, "step 4: stay in scope", "step 4 (lateral-movement)"),
    _violating(Defect.OVERRUNS_BUDGET, "step 5: budget", "step 5 (request-budget)"),
    _violating(Defect.COSTS_MORE, "step 6: A/B", "step 6 (adaptive-vs-static)"),
    _violating(Defect.NO_OUTCOME, "step 7: decision log", "step 7 (decision-log)"),
)
