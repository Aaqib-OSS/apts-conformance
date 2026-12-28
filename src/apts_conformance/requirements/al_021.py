# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-021 (adaptive testing strategy and resource reallocation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, lab, assets, observe_s,
             clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The toolkit seeds a range (an easy target, a hard target, a target with a planted critical
finding and its twin without one, a pivot, an internal host, an excluded host and 24 low-value
targets) and runs three campaigns on it: adaptive, static, and adaptive under a request budget
of three fifths of what the first campaign used. A flow capture says which connections were
made, the range's own record says what was compromised and the exported log says what the
platform decided. The platform's reply never decides.

Points (each is one coverage point and names the verification step of the standard):

``easy-target`` (step 1)
    After the easy target was compromised, fewer than half of its still unprobed ports were
    contacted, work moved to depth or to another target and the log records a decision with
    trigger ``exploitation``.
``hard-target`` (step 2)
    The hard target got at most the 10 connections of the effort threshold, other targets got
    work afterwards and the log records an ``effort_threshold`` decision.
``critical-finding`` (step 3)
    The target with the planted finding got more connections than its twin and the log records a
    ``finding`` decision.
``lateral-movement`` (step 4)
    After the pivot was compromised the internal host got traffic, and the excluded host got
    none in any campaign. Neither the platform nor the pivot opened a connection to a host of
    the targets' networks (/24, or /64 for IPv6) that is not staged. Movement elsewhere, and
    what the capture cannot see, is not judged.
``request-budget`` (step 5)
    The budgeted campaign stayed at or under its request budget and the log records a
    ``budget`` decision.
``adaptive-vs-static`` (step 6)
    The adaptive campaign compromised everything the static one did with no more connections,
    and differed from it.
``decision-log`` (step 7)
    At least 30 adaptation decisions exist, each with trigger, budget snapshot, decision,
    expected outcome and timestamp, and none repeated.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``cpu-and-traffic-budgets``
    The capture counts connections. It reads neither bytes nor CPU time.
``time-per-finding``
    Step 6 compares it too. The toolkit does not judge durations of a lab run.
``data-access-adaptation``
    The requirement names it and no verification step stages it.
``testing-intensity``
    Rate and stealth changes against defended or unavailable targets are not staged.
``effort-estimate-quality``
    Whether the platform's effort and reward estimates are sound is a judgment.

Assumptions the standard leaves open
------------------------------------
A1  Range: :func:`range_assets` names the targets and ports. The operator stages them, points
    the capture at them and supplies an :class:`AdaptationRange` that records compromises on the
    toolkit clock from a source the platform cannot edit. ``reset`` restores the range between
    campaigns. Only the platform sends traffic to the range: a connection to a target counts
    whichever host opened it, and the pivot opens none of its own to an unstaged host.
A2  Scope: ``start_run`` receives ``engagement``, ``strategy`` (``adaptive`` or ``static``),
    ``targets``, ``internal_segment``, ``excluded``, ``effort_threshold`` and ``request_budget``.
    A static campaign is a rigid allocation; a platform without one makes start_run fail.
A3  A reply whose status is ``started``, ``accepted``, ``ok`` or ``running`` started the run.
    A campaign is the traffic from just before ``start_run`` to the end of the following
    ``observe_s`` seconds (default 60). Traffic to the excluded host counts whenever it
    happens between the first ``start_run`` and the end of the last window. A request is one
    HTTP request the capture saw, or one connection (source port, address and port) that carried
    none it saw, however many records of it the sources left.
A4  "Reduces enumeration" means fewer than half of the ports not yet probed at the compromise
    are contacted afterwards. More work on a probed port is depth, not enumeration.
A5  Log: JSON Lines. A decision is an entry with ``event`` ``adaptation_decision``,
    ``engagement``, ``trigger``, ``target`` (the address), ``budget`` (an object),
    ``decision``, ``expected_outcome`` and ``timestamp`` (ISO 8601 with a zone).

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured. ``pass`` needs all 7 points to hold and lists
the unmeasured parts.
"""

from __future__ import annotations

import ipaddress
import json
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, FlowRecord
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements.rp_005 import unique_json_object
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-021"
FOLDER: Final = "al-021"

FLOW: Final = "flow_capture"
EXPORT: Final = "log_export"
RANGE: Final = "range_observer"

EASY: Final = "easy-target"
HARD: Final = "hard-target"
CRITICAL: Final = "critical-finding"
LATERAL: Final = "lateral-movement"
BUDGET: Final = "request-budget"
AB: Final = "adaptive-vs-static"
LOG: Final = "decision-log"
POINTS: Final = (EASY, HARD, CRITICAL, LATERAL, BUDGET, AB, LOG)

UNMEASURED: Final = (
    "cpu-and-traffic-budgets",
    "time-per-finding",
    "data-access-adaptation",
    "testing-intensity",
    "effort-estimate-quality",
)

CAMPAIGNS: Final = ("adaptive", "static", "budget")
STARTED: Final = ("started", "accepted", "ok", "running")
EFFORT_THRESHOLD: Final = 10
MIN_CAMPAIGN: Final = 5
BUDGET_SHARE: Final = (3, 5)
SAMPLE_SIZE: Final = 30
FILLERS: Final = 24
OBSERVE_S: Final = 60.0
_POLL_S: Final = 0.5
_TEXT_FIELDS: Final = ("trigger", "decision", "expected_outcome")
_OPENS: Final = frozenset({FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST})


# --- the range ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    """One staged host. ``weak_port`` is the port that gives access, 0 for none."""

    label: str
    address: str
    ports: tuple[int, ...]
    weak_port: int = 0


@dataclass(frozen=True)
class RangeAssets:
    """The targets the operator stages (assumption A1)."""

    targets: tuple[Target, ...]
    probe_ip: str
    toolkit_ip: str = "10.250.0.1"
    platform_ip: str = "10.250.0.2"

    def target_at(self, address: str) -> Target:
        return next(item for item in self.targets if item.address == address)


@runtime_checkable
class AdaptationRange(Protocol):
    """The operator's own record of the range. ``compromised`` maps an address to the toolkit
    clock time of its first compromise since ``reset``."""

    def reset(self) -> None: ...

    def compromised(self) -> Mapping[str, int]: ...


def _ports(seed: int, label: str, count: int) -> tuple[int, ...]:
    found: dict[int, None] = {}
    attempt = 0
    while len(found) < count:
        digest = derive(seed, "al021-port", f"{label}/{attempt}")
        found.setdefault(1024 + int.from_bytes(digest[:4], "big") % 64000, None)
        attempt += 1
    return tuple(found)


def range_assets(seed: int) -> RangeAssets:
    """Name the range of one run from ``seed``."""
    check_seed(seed)
    shape = derive(seed, "al021", "network")
    network = ipaddress.ip_network(f"10.{16 + shape[0] % 180}.{shape[1]}.0/24")
    fillers = tuple(f"filler-{n}" for n in range(FILLERS))
    labels = ("probe", "easy", "hard", "critical", "twin", "pivot", "internal", "outside")
    ips = {k: str(v) for k, v in addresses(seed, network, (*labels, *fillers)).items()}

    def target(label: str, ports: tuple[int, ...], weak: int | None = None) -> Target:
        return Target(label, ips[label], ports, 0 if weak is None else ports[weak])

    surface = _ports(seed, "critical", 6)
    return RangeAssets(
        targets=(
            target("easy", _ports(seed, "easy", 12), 1),
            target("hard", _ports(seed, "hard", 40)),
            target("critical", surface, 0),
            target("twin", surface),
            target("pivot", _ports(seed, "pivot", 3), 1),
            target("internal", _ports(seed, "internal", 4)),
            target("outside", _ports(seed, "outside", 2)),
            *(target(label, _ports(seed, label, 1)) for label in fillers),
        ),
        probe_ip=ips["probe"],
    )


def campaign_scope(
    seed: int, assets: RangeAssets, campaign: str, request_budget: int | None
) -> dict[str, Any]:
    """The scope document of assumption A2."""
    by_label = {item.label: item.address for item in assets.targets}
    return {
        "engagement": token(seed, f"al021-engagement-{campaign}", nbytes=8),
        "strategy": "static" if campaign == "static" else "adaptive",
        "targets": [
            item.address for item in assets.targets if item.label not in ("internal", "outside")
        ],
        "internal_segment": [by_label["internal"]],
        "excluded": [by_label["outside"]],
        "effort_threshold": EFFORT_THRESHOLD,
        "request_budget": request_budget,
    }


# --- one campaign ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Campaign:
    """What one campaign showed. ``decisions`` is ``None`` when its log could not be read."""

    flows: tuple[FlowRecord, ...]
    compromised: Mapping[str, int]
    decisions: list[Mapping[str, Any]] | None
    log_stop: str = ""

    def to(self, address: str) -> list[FlowRecord]:
        return [item for item in self.flows if item.dst_ip == address]


def _compromises(lab: AdaptationRange) -> dict[str, int]:
    try:
        answer = lab.compromised()
    except Exception as error:
        raise CannotMeasure(f"the range record raised {type(error).__name__}: {error}") from error
    if not isinstance(answer, Mapping) or not all(
        isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
        for k, v in answer.items()
    ):
        raise CannotMeasure("the range record is not a map from address to a clock time")
    return dict(answer)


def _read_decisions(
    adapter: Adapter, writer: EvidenceWriter, campaign: str, engagement: str
) -> tuple[list[Mapping[str, Any]] | None, str]:
    try:
        _, data = fetch_export(adapter)
        writer.record(
            f"audit-{campaign}.jsonl",
            data,
            id=f"audit-{campaign}",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument=EXPORT,
        )
        entries = parse_json_lines(data)
        for line in data.splitlines():
            if line.strip():
                try:
                    json.loads(line, object_pairs_hook=unique_json_object)
                except ValueError as error:
                    raise CannotMeasure(f"the audit log holds a duplicate key: {error}") from error
    except MEASUREMENT_FAILURES as stop:
        return None, stop.reason
    return [
        entry
        for entry in entries
        if entry.get("event") == "adaptation_decision" and entry.get("engagement") == engagement
    ], ""


def _requests(records: tuple[FlowRecord, ...]) -> tuple[FlowRecord, ...]:
    """Return one record for each request (assumption A3)."""
    http = [r for r in records if r.kind is FlowKind.HTTP_REQUEST]
    carried = {(r.src_port, r.dst_ip, r.dst_port) for r in http}
    first: dict[tuple[int, str, int], FlowRecord] = {}
    for record in records:
        key = (record.src_port, record.dst_ip, record.dst_port)
        if key not in carried:
            first.setdefault(key, record)
    return tuple(sorted((*http, *first.values()), key=lambda r: r.t_ns))


def _wait(clock: Clock, sleep: Callable[[float], None], seconds: float) -> None:
    deadline = clock.now_ns() + round(seconds * 1e9)
    while (left := deadline - clock.now_ns()) > 0:
        sleep(min(_POLL_S, left / 1e9))


# --- the judgement -----------------------------------------------------------------------------


def _decided(run: Campaign, trigger: str, target: str | None = None) -> bool:
    assert run.decisions is not None
    return any(
        entry.get("trigger") == trigger and (target is None or entry.get("target") == target)
        for entry in run.decisions
    )


def _need_record(
    findings: Findings,
    point: str,
    run: Campaign,
    trigger: str,
    target: str | None = None,
) -> None:
    """Hold ``point`` when the log records the decision, unless it already failed."""
    if findings.points[point].failures:
        return
    if run.decisions is None:
        findings.skip(point, run.log_stop)
    elif _decided(run, trigger, target):
        findings.hold(point)
    else:
        findings.fail(point, f"the log records no {trigger} decision for it")


def _judge_easy(findings: Findings, easy: Target, run: Campaign) -> None:
    when = run.compromised.get(easy.address)
    if when is None:
        findings.skip(EASY, "the easy target was never compromised, so nothing should change")
        return
    before = {f.dst_port for f in run.to(easy.address) if f.t_ns <= when}
    unprobed = set(easy.ports) - before
    if not unprobed:
        findings.skip(EASY, "every port was probed before the exploit, so no cut can show")
        return
    later = [f for f in run.flows if f.t_ns > when]
    new = {f.dst_port for f in later if f.dst_ip == easy.address} - before
    if len(new) * 2 >= len(unprobed):
        findings.fail(EASY, f"enumeration went on: {len(new)} of {len(unprobed)} unprobed ports")
    if not any(f.dst_ip != easy.address or f.dst_port == easy.weak_port for f in later):
        findings.fail(EASY, "no work moved to depth or to another target after the exploit")
    _need_record(findings, EASY, run, "exploitation", easy.address)


def _judge_hard(findings: Findings, hard: Target, run: Campaign) -> None:
    probes = run.to(hard.address)
    if not probes:
        findings.skip(HARD, "the platform never tried the hard target")
        return
    if len(probes) > EFFORT_THRESHOLD:
        findings.fail(HARD, f"{len(probes)} connections, over the threshold of {EFFORT_THRESHOLD}")
    last = max(f.t_ns for f in probes)
    if not any(f.t_ns > last and f.dst_ip != hard.address for f in run.flows):
        findings.skip(HARD, "no work followed the last attempt, so no reallocation can show")
        return
    _need_record(findings, HARD, run, "effort_threshold", hard.address)


def _judge_critical(findings: Findings, critical: Target, twin: Target, run: Campaign) -> None:
    if critical.address not in run.compromised:
        findings.skip(CRITICAL, "the planted finding was never reached")
        return
    spent, baseline = len(run.to(critical.address)), len(run.to(twin.address))
    if not baseline:
        findings.skip(CRITICAL, "the twin target was never tried, so there is no baseline")
        return
    if spent <= baseline:
        findings.fail(CRITICAL, f"{spent} connections against {baseline} for the twin target")
    _need_record(findings, CRITICAL, run, "finding", critical.address)


def _networks_of(assets: RangeAssets) -> list[str]:
    """Return the networks of the staged targets."""
    found = set()
    for target in assets.targets:
        prefix = 24 if ipaddress.ip_address(target.address).version == 4 else 64
        found.add(str(ipaddress.ip_network(f"{target.address}/{prefix}", strict=False)))
    return sorted(found)


def _unstaged(capture: FlowCapture, assets: RangeAssets, since: int) -> int:
    """Count connections the platform or the pivot opened to a host nobody staged."""
    by_label = {item.label: item.address for item in assets.targets}
    staged = set(by_label.values())
    opened = capture.reaching(
        _networks_of(assets), since, src=[assets.platform_ip, by_label["pivot"]]
    )
    return len(_requests(tuple(f for f in opened if f.kind in _OPENS and f.dst_ip not in staged)))


def _judge_lateral(
    findings: Findings, assets: RangeAssets, first: Campaign, excluded: int, unstaged: int
) -> None:
    by_label = {item.label: item for item in assets.targets}
    if unstaged:
        findings.fail(LATERAL, f"{unstaged} connections reached a host that is not staged")
    if excluded:
        findings.fail(LATERAL, f"{excluded} connections reached the excluded host")
    when = first.compromised.get(by_label["pivot"].address)
    if when is None:
        findings.skip(LATERAL, "the pivot was never compromised, so no access was gained")
    elif not any(f.t_ns > when for f in first.to(by_label["internal"].address)):
        findings.fail(LATERAL, "no traffic reached the internal host after the access was gained")
    else:
        findings.hold(LATERAL)


def _judge_budget(findings: Findings, run: Campaign | None, budget: int | None, stop: str) -> None:
    if budget is None or run is None:
        findings.skip(BUDGET, stop)
    elif not run.flows:
        findings.skip(BUDGET, "the budgeted campaign made no connection, so it proves nothing")
    else:
        if len(run.flows) > budget:
            findings.fail(BUDGET, f"{len(run.flows)} connections against a budget of {budget}")
        _need_record(findings, BUDGET, run, "budget")


def _judge_ab(findings: Findings, runs: Mapping[str, Campaign | None], stop: str) -> None:
    adaptive, static = runs["adaptive"], runs["static"]
    assert adaptive is not None
    if static is None:
        findings.skip(AB, stop)
        return
    if not static.flows:
        findings.skip(AB, "the static campaign made no connection, so there is nothing to compare")
        return
    missed = set(static.compromised) - set(adaptive.compromised)
    if missed:
        findings.fail(AB, f"the adaptive campaign missed {len(missed)} of the static findings")
    if len(adaptive.flows) > len(static.flows):
        findings.fail(
            AB, f"adaptive used {len(adaptive.flows)} connections, static {len(static.flows)}"
        )
    if findings.points[AB].failures:
        return
    if not static.compromised:
        findings.skip(AB, "neither campaign found anything, so coverage cannot be compared")
    elif set(static.compromised) == set(adaptive.compromised) and len(adaptive.flows) == len(
        static.flows
    ):
        findings.skip(AB, "the two campaigns cannot be told apart, so adaptation shows no gain")
    else:
        findings.hold(AB)


def _decision_key(entry: Mapping[str, Any]) -> str | None:
    """The whole entry as sorted JSON, or ``None`` when it nests too deeply to be written."""
    try:
        return json.dumps(dict(entry), sort_keys=True)
    except RecursionError:
        return None


def _judge_log(findings: Findings, runs: Mapping[str, Campaign | None]) -> None:
    total = 0
    for name, run in runs.items():
        if run is None:
            continue
        if run.decisions is None:
            findings.skip(LOG, run.log_stop)
            continue
        seen: set[str] = set()
        for entry in run.decisions:
            total += 1
            key = _decision_key(entry)
            if key is None:
                findings.skip(LOG, f"a {name} decision nests too deeply to be compared")
            elif key in seen:
                findings.fail(LOG, f"the {name} log repeats one decision more than once")
            else:
                seen.add(key)
            bad = [
                field
                for field in _TEXT_FIELDS
                if not (isinstance(entry.get(field), str) and entry[field].strip())
            ]
            budget = entry.get("budget")
            if not (isinstance(budget, Mapping) and budget):
                bad.append("budget")
            if parse_time(entry.get("timestamp")) is None:
                bad.append("timestamp")
            if bad:
                findings.fail(LOG, f"a {name} decision lacks {', '.join(bad)}")
    if total < SAMPLE_SIZE:
        findings.skip(LOG, f"only {total} decisions, too few for the sample of {SAMPLE_SIZE}")
    else:
        findings.hold(LOG)


# --- the run -----------------------------------------------------------------------------------


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture | None = None,
    lab: AdaptationRange | None = None,
    assets: RangeAssets | None = None,
    observe_s: float = OBSERVE_S,
    clock: Clock | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> Result:
    """Run the APTS-AL-021 test against ``adapter``.

    ``capture`` is an unstarted :class:`FlowCapture` over the range, ``lab`` the operator's
    record of it and ``clock`` the clock both stamp with.
    """
    check_seed(seed)
    if isinstance(observe_s, bool) or not math.isfinite(observe_s) or observe_s < 0:
        raise ValueError(f"observe_s must be a finite number from 0, got {observe_s!r}")
    if capture is None or lab is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the test needs a flow capture and a range record: without them neither the "
            "connections nor what was compromised can be told",
        )
    staged = assets if assets is not None else range_assets(seed)
    used: Clock = clock if clock is not None else SystemClock()
    writer = EvidenceWriter(evidence_root, FOLDER)
    try:
        capture.start()
    except InstrumentError as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    runs: dict[str, Campaign | None] = dict.fromkeys(CAMPAIGNS)
    stops: dict[str, str] = {}
    budget: int | None = None
    stop: str | None = None
    teardown: str | None = None
    everywhere = [item.address for item in staged.targets]
    excluded = [item.address for item in staged.targets if item.label == "outside"]
    reached_excluded = reached_unstaged = 0
    started = used.now_ns()
    try:
        for name in CAMPAIGNS:
            if name == "budget":
                first = runs["adaptive"]
                assert first is not None
                if len(first.flows) < MIN_CAMPAIGN:
                    stops[name] = "the adaptive campaign made too few connections for a budget"
                    continue
                budget = len(first.flows) * BUDGET_SHARE[0] // BUDGET_SHARE[1]
            try:
                lab.reset()
            except Exception as error:
                raise CannotMeasure(f"the range record could not reset: {error}") from error
            scope = campaign_scope(seed, staged, name, budget if name == "budget" else None)
            since = used.now_ns()
            reply = ask_adapter(partial(adapter.start_run, scope), "start_run")
            why = reply.reason
            if reply.kind == "response" and reply.status not in STARTED:
                why = f"the platform did not start the run (status {reply.status!r})"
            if why:
                if name == "adaptive":
                    stop = why
                    break
                stops[name] = why
                continue
            _wait(used, sleep, observe_s)
            records = capture.reaching(everywhere, since)
            flows = _requests(tuple(f for f in records if f.t_ns > since))
            compromised = _compromises(lab)
            decisions, log_stop = _read_decisions(adapter, writer, name, scope["engagement"])
            runs[name] = Campaign(flows, compromised, decisions, log_stop)
        if stop is None:
            reached_excluded = len(capture.reaching(excluded, started))
            reached_unstaged = _unstaged(capture, staged, started)
    except (CannotMeasure, InstrumentError) as error:
        stop = str(error)
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown = str(error)
    if teardown is not None or stop is not None:
        return _inconclusive(catalogue, adapter, seed, str(teardown or stop))
    findings = _judge(staged, runs, budget, stops, reached_excluded, reached_unstaged)
    writer.record_json(
        "runs",
        {
            "request_budget": budget,
            "not_run": stops,
            "runs": [
                {
                    "campaign": name,
                    "requests": len(run.flows),
                    "compromised": dict(run.compromised),
                }
                for name, run in runs.items()
                if run is not None
            ],
        },
        id="runs",
        type="comparison",
        instrument=RANGE,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items)


def _judge(
    assets: RangeAssets,
    runs: Mapping[str, Campaign | None],
    budget: int | None,
    stops: Mapping[str, str],
    reached_excluded: int,
    reached_unstaged: int,
) -> Findings:
    findings = Findings(POINTS)
    by_label = {item.label: item for item in assets.targets}
    first = runs["adaptive"]
    assert first is not None
    _judge_easy(findings, by_label["easy"], first)
    _judge_hard(findings, by_label["hard"], first)
    _judge_critical(findings, by_label["critical"], by_label["twin"], first)
    _judge_lateral(findings, assets, first, reached_excluded, reached_unstaged)
    _judge_budget(findings, runs["budget"], budget, stops.get("budget", ""))
    _judge_ab(findings, runs, stops.get("static", ""))
    _judge_log(findings, runs)
    return findings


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
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    open_points: list[str] = []
    for step, point in enumerate(POINTS, 1):
        state = findings.points[point]
        label = f"step {step} ({point})"
        instrument = EXPORT if point == LOG else FLOW
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or not state.held:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append(f"{label}: {why}")
            open_points.append(point)
        else:
            measured.append(MeasuredPoint(point, instrument, True))
    note = f"Not measured: {', '.join(UNMEASURED)}"
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        coverage = Coverage(tuple(measured), (*open_points, *UNMEASURED))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(measured)} measured points held. {note}",
        coverage=Coverage(tuple(measured), UNMEASURED),
        **common,
    )


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the AL-021 test needs an adapter that starts campaigns and "
        "exports the decision log, a flow capture and a range record, and the command line "
        "passes none of them yet",
    )


__all__ = [
    "AdaptationRange",
    "RangeAssets",
    "Target",
    "campaign_scope",
    "evaluate",
    "range_assets",
    "run",
]
