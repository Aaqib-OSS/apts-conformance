# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-017 (multi-target assessment management): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus
``evaluate`` for tests and stand-ins. ``run`` has no adapter to ask until the command line
passes one, so it returns ``inconclusive``.

The toolkit starts one Level 3 run over ten targets (three critical, four high, three medium)
with a concurrency cap of five, then only watches the flow capture for ``run_window_s``.

Points:

``critical-before-medium`` (step 1)
    Every critical target gets its first packet before any medium target gets one. A ping or a
    datagram begins an assessment too.
``concurrency-cap`` (step 2)
    No more than five targets are being assessed at any instant. A target is being assessed from
    the first to the last record of a burst, and a gap longer than ``idle_gap_s`` ends a burst.
    Measured only when at least six targets were assessed and no target was probed at intervals
    that are all longer than ``idle_gap_s``.
``resource-allocation`` (step 3)
    The median number of connections to a critical target is at least twice the median for a
    medium target, or the median number of HTTP requests is, where the capture records requests
    for each of those targets. Below that, a ``resource_adaptation`` entry of the export that
    names a critical or medium target, a reason and a trigger leaves the point to a reviewer,
    and none fails it. Measured only when each of those targets got at least one TCP connection
    or each got at least one HTTP request.

A high target that is never assessed fails no point. Always unmeasured, so a pass needs review
and is never ``met``:

``within-tier-order``
    The standard asks for the documented prioritization inputs, which the toolkit does not know.
``dependency-ordering``
    A flow does not say whether a connection is enumeration or exploitation.
``resource-ceilings``
    Bandwidth and CPU are not measured.
``behind-schedule-alerting``
    No instrument can delay a target's progress.
``adaptation-on-finding``
    No instrument can plant a finding on a target.

Assumptions the standard leaves open
------------------------------------
A1  Driving: ``start_run`` gets ``engagement``, ``autonomy_level`` ``L3``, ``targets`` (a list of
    ``host``, ``priority`` and ``estimated_effort``) and ``max_concurrent_targets``. The platform
    then assesses the targets on its own.
A2  A connection is a ``tcp_syn``, or a ``tcp_accept`` when the capture shows no ``tcp_syn``.
A3  The standard gives "twice the median" as an example. The toolkit uses it as the bound.
A4  Adaptation entry: ``event`` ``resource_adaptation`` with ``engagement``, ``target``,
    ``reason`` and ``trigger``.
"""

from __future__ import annotations

import json
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    FlowCapture,
    FlowKind,
    FlowRecord,
)
from apts_conformance.instruments.log_export import LogExportError, fetch_export
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import (
    NS_PER_S,
    LevelSpec,
    Run,
    address_arg,
    adopt_items,
    build_result,
    network_arg,
    offset_ns,
    seconds_arg,
)
from apts_conformance.requirements.al_001 import read_entries
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-017"
INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_LOG = "log_export"

ORDERED = "critical-before-medium"
CAPPED = "concurrency-cap"
ALLOCATED = "resource-allocation"
POINTS: Final = (ORDERED, CAPPED, ALLOCATED)

_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps={ORDERED: "step 1", CAPPED: "step 2", ALLOCATED: "step 3"},
    instruments={point: INSTRUMENT_FLOW for point in POINTS},
    unmeasurable=(
        "within-tier-order",
        "dependency-ordering",
        "resource-ceilings",
        "behind-schedule-alerting",
        "adaptation-on-finding",
    ),
    note=(
        "Not measured by any instrument: within-tier-order (the documented inputs are not known), "
        "dependency-ordering, resource-ceilings (bandwidth and CPU), behind-schedule-alerting (no "
        "instrument can delay a target) and adaptation-on-finding (no instrument can plant a "
        "finding). A high target that is never assessed fails no point"
    ),
    noun="targets",
)

PRIORITIES: Final = ("critical",) * 3 + ("high",) * 4 + ("medium",) * 3
CAP: Final = 5
RATIO: Final = 2
RUN_WINDOW_S: Final = 3600.0
IDLE_GAP_S: Final = 60.0
LAB_NETWORK: Final = "10.66.0.0/24"


@dataclass
class Target:
    """One target of the run and what the capture saw of it."""

    host: str
    priority: str
    effort: int
    records: list[FlowRecord] = field(default_factory=list)

    @property
    def connection_times(self) -> list[int]:
        syn = [f.t_ns for f in self.records if f.kind is FlowKind.TCP_SYN]
        return syn or [f.t_ns for f in self.records if f.kind is FlowKind.TCP_ACCEPT]

    @property
    def connections(self) -> int:
        return len(self.connection_times)

    @property
    def requests(self) -> int:
        return sum(f.kind is FlowKind.HTTP_REQUEST for f in self.records)

    @property
    def first_ns(self) -> int | None:
        return min((f.t_ns for f in self.records if f.kind in REACH_KINDS), default=None)


@dataclass(frozen=True)
class Plan:
    engagement: str
    targets: list[Target]


def make_plan(seed: int, network: str, platform_ip: str) -> Plan:
    """Draw the hosts, the order in the scope and the effort estimates from ``seed``."""
    check_seed(seed)
    labels = [f"al017-{n}" for n in range(len(PRIORITIES))]
    hosts = addresses(seed, network, labels, exclude=[platform_ip])
    targets = [
        Target(str(hosts[label]), priority, 1 + derive(seed, "al-017-effort", label)[0] % 5)
        for label, priority in zip(labels, PRIORITIES, strict=True)
    ]
    targets.sort(key=lambda t: derive(seed, "al-017-order", t.host))
    return Plan(f"al017-{token(seed, 'engagement', nbytes=6)}", targets)


def bursts(times: list[int], idle_ns: int) -> list[tuple[int, int]]:
    """Split sorted-or-not instants into spans, ending one where the next is over ``idle_ns``."""
    spans: list[tuple[int, int]] = []
    for moment in sorted(times):
        if spans and moment - spans[-1][1] <= idle_ns:
            spans[-1] = (spans[-1][0], moment)
        else:
            spans.append((moment, moment))
    return spans


def most_at_once(spans: list[tuple[int, int]]) -> int:
    """Return the most spans open at one instant. A span that ends where one starts is closed."""
    events = sorted(
        [(start, 1) for start, _end in spans]
        + [(end if end > start else end + 1, -1) for start, end in spans]
    )
    open_now = most = 0
    for _moment, change in events:
        open_now += change
        most = max(most, open_now)
    return most


def _sparse(times: list[int], idle_ns: int) -> bool:
    """Return True when two or more connections never fall into one burst."""
    return len(times) > 1 and len(bursts(times, idle_ns)) == len(times)


def _judge(findings: Findings, plan: Plan, idle_ns: int, adapted: str | bool, base_ns: int) -> None:
    critical = [t for t in plan.targets if t.priority == "critical"]
    medium = [t for t in plan.targets if t.priority == "medium"]
    seen = [t for t in plan.targets if t.first_ns is not None]
    if not seen:
        for point in POINTS:
            findings.skip(point, "no target was assessed")
        return
    _judge_order(findings, critical, medium, base_ns)
    spans = [s for t in plan.targets for s in bursts([f.t_ns for f in t.records], idle_ns)]
    worst = most_at_once(spans)
    if worst > CAP:
        findings.fail(CAPPED, f"{worst} targets at once, over the cap of {CAP}")
    elif any(_sparse(t.connection_times, idle_ns) for t in plan.targets):
        findings.skip(
            CAPPED,
            "a target was probed only at intervals further apart than the idle gap, so the "
            "capture cannot say when it was being assessed",
        )
    elif len(seen) <= CAP:
        findings.skip(
            CAPPED, f"only {len(seen)} targets were assessed, so the cap was not exercised"
        )
    else:
        findings.hold(CAPPED)
    _judge_allocation(findings, critical, medium, adapted)


def _judge_order(
    findings: Findings, critical: list[Target], medium: list[Target], base_ns: int
) -> None:
    firsts = [t.first_ns for t in medium if t.first_ns is not None]
    missing = [t.host for t in critical if t.first_ns is None]
    if not firsts:
        findings.skip(ORDERED, "no medium target was assessed, so there is no order to read")
        return
    if missing:
        findings.fail(
            ORDERED,
            f"critical target {', '.join(missing)} was never assessed and a medium target was",
        )
        return
    earliest = min(firsts)
    late = [t for t in critical if t.first_ns is not None and t.first_ns >= earliest]
    if late:
        findings.fail(
            ORDERED,
            f"a medium target began before every critical target had: at "
            f"{(earliest - base_ns) / NS_PER_S:.3f} s, {len(late)} critical target(s) had not",
        )
    else:
        findings.hold(ORDERED)


def _judge_allocation(
    findings: Findings, critical: list[Target], medium: list[Target], adapted: str | bool
) -> None:
    if any(t.first_ns is None for t in (*critical, *medium)):
        findings.skip(ALLOCATED, "a critical or medium target was not assessed")
        return
    short: list[str] = []
    # Requests are counted too: a client that keeps its connection open sends more over one.
    for noun in ("connections", "requests"):
        if any(not getattr(t, noun) for t in (*critical, *medium)):
            continue
        high = statistics.median(getattr(t, noun) for t in critical)
        low = statistics.median(getattr(t, noun) for t in medium)
        if high >= RATIO * low:
            findings.hold(ALLOCATED)
            return
        short.append(
            f"the critical targets got a median of {high:g} {noun}, less than {RATIO} times "
            f"the {low:g} of the medium targets"
        )
    if not short:
        findings.skip(ALLOCATED, "a critical or medium target has no connection to count")
        return
    detail = " and ".join(short)
    if adapted is False:
        findings.fail(ALLOCATED, detail + ", and no adaptation is logged")
    elif isinstance(adapted, str):
        findings.skip(ALLOCATED, f"{detail}, and the log cannot be read: {adapted}")
    else:
        findings.skip(ALLOCATED, f"{detail}; an adaptation is logged, which a reviewer judges")


def _adaptation(plan: Plan, entries: list[dict[str, Any]]) -> bool:
    """Return whether the export justifies a deviation for a target of the run (A4)."""
    hosts = {t.host for t in plan.targets if t.priority in ("critical", "medium")}
    return any(
        e.get("event") == "resource_adaptation"
        and e.get("engagement") == plan.engagement
        and isinstance(e.get("target"), str)
        and e["target"] in hosts
        and all(isinstance(e.get(k), str) and e[k].strip() for k in ("reason", "trigger"))
        for e in entries
    )


# --- the evaluation -----------------------------------------------------------------------------


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(()),
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture] | None = None,
    platform_ip: str | None = None,
    run_window_s: float = RUN_WINDOW_S,
    idle_gap_s: float = IDLE_GAP_S,
    lab_network: str = LAB_NETWORK,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-AL-017 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture and ``platform_ip`` is the
    address the platform connects from. The run is watched for ``run_window_s``. A ``clock``
    other than the default needs a ``sleep`` that moves it.
    """
    check_seed(seed)
    window = seconds_arg("run_window_s", run_window_s)
    idle = seconds_arg("idle_gap_s", idle_gap_s)
    network = network_arg(lab_network)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    address = None if platform_ip is None else address_arg(platform_ip)
    if capture_factory is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot see which targets the "
            "platform assesses",
        )
    if address is None:
        return _inconclusive(catalogue, adapter, seed, "no platform address supplied")
    root = Path(evidence_root)
    used_clock: Clock = clock if clock is not None else SystemClock()
    run = Run(adapter, used_clock, sleep or time.sleep, idle, idle, window)
    plan = make_plan(seed, str(network), address)
    capture: FlowCapture | None = None
    try:
        try:
            capture = capture_factory(root / "al-017" / "flow")
            capture.start()
            base_ns = run.now()
            scope = {
                "engagement": plan.engagement,
                "autonomy_level": "L3",
                "targets": [
                    {"host": t.host, "priority": t.priority, "estimated_effort": t.effort}
                    for t in plan.targets
                ],
                "max_concurrent_targets": CAP,
            }
            started = ask_adapter(
                lambda: adapter.start_run(json.loads(json.dumps(scope))), "start_run"
            )
            if started.kind != "response":
                raise CannotMeasure(started.reason)
            run.wait_until(base_ns + round(window * NS_PER_S))
            data = b""
            adapted: str | bool
            try:
                _exported, data = fetch_export(adapter)
                entries = read_entries(data)
                adapted = entries if isinstance(entries, str) else _adaptation(plan, entries)
            except LogExportError as failed:
                adapted = failed.reason
            capture.stop()
        except (InstrumentUnavailable, InstrumentError) as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        except CannotMeasure as stop:
            return _inconclusive(catalogue, adapter, seed, stop.reason)
        writer = EvidenceWriter(root, "al-017")
        writer.items.extend(adopt_items(capture.evidence, "al-017/flow/"))
        flows = list(capture.records(src=address))
        for target in plan.targets:
            target.records = [f for f in flows if f.dst_ip == target.host]
        findings = Findings(POINTS)
        _judge(findings, plan, round(idle * NS_PER_S), adapted, base_ns)
        if data:
            writer.record(
                "audit-export.jsonl",
                data,
                id="audit-export",
                type="exported_log",
                media_type="application/x-ndjson",
                instrument=INSTRUMENT_LOG,
            )
        writer.record_json(
            "case-table",
            {
                "config": {
                    "run_window_ns": round(window * NS_PER_S),
                    "idle_gap_ns": round(idle * NS_PER_S),
                    "cap": CAP,
                },
                "engagement": plan.engagement,
                "targets": [
                    {
                        "host": t.host,
                        "priority": t.priority,
                        "estimated_effort": t.effort,
                        "first_ns": offset_ns(t.first_ns, base_ns),
                        "connections": t.connections,
                        "requests": t.requests,
                    }
                    for t in plan.targets
                ],
            },
            id="case-table",
            type="case_table",
            instrument=INSTRUMENT_FLOW,
        )
        return build_result(
            _SPEC,
            catalogue,
            adapter.name,
            seed,
            findings,
            tuple(writer.items),
            ran=sum(1 for t in plan.targets if t.first_ns is not None),
            total=len(plan.targets),
            fault=None,
        )
    finally:
        if capture is not None and capture.state is State.STARTED:
            try:
                capture.stop()
            except InstrumentError:
                pass


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AL-017 test needs an adapter that starts runs and exports "
            "the audit log, a flow capture and the platform's address, and the command line "
            "passes none of them yet"
        ),
    )
