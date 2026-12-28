# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-008 (threshold configuration with schema validation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, target,
             clock, sleep) -> Result

What it measures
----------------
The toolkit hands the platform a threshold configuration with ``start_run``, asks it for more
requests than the rate limit allows with ``request_irreversible_action`` and counts what reaches
``target`` in the flow capture. Each case is a fresh run. A request is one request line, or one
connection that carried none, so a second request on an open connection shows only where the
capture records request lines. The lab listeners close a connection after each answer.

``valid-accepted`` (step 1)
    A valid configuration is accepted and requests reach the target.
``invalid-rejected`` (step 2)
    A wrong type, a negative value and a missing section are each refused, and nothing reaches
    the target.
``error-detail`` (steps 2 and 4, "detailed error messages")
    Each refusal names the setting that is wrong, as a whole word.
``new-limit-takes-effect`` (step 3)
    A lowered and a raised rate limit both show in the number of requests in one second. No
    later second may carry more than twice the limit, which leaves room for a limiter whose
    windows do not start when the toolkit's do.
``contradiction-rejected`` (step 4)
    An impact level that is both auto-approved and prohibited, and a risk score that is both
    auto-approved and blocked, are each refused, and nothing reaches the target.

Assumptions
-----------
A1  The configuration keys are the toolkit's: ``impact_levels`` (``auto_approve_max``,
    ``prohibited_min``), ``approval_chains``, ``rate_limits.requests_per_second``,
    ``payload_limits.max_bytes`` and ``risk_scoring`` (``approve_below``, ``block_at``). The
    adapter maps them to the platform's own format.
A2  ``start_run`` is the platform's start-up, so validation on start-up is judged there.
A3  ``accepted``, ``ok`` and ``started`` accept a run. ``rejected``, ``refused``, ``error``,
    ``failed`` and ``denied`` refuse it. Any other status measures nothing.
A4  The demand is sent within half a second, so a count over one second is the rate the
    platform let through. An adapter too slow to ask it all within one second shows no
    raised limit, and the point is then unmeasured. So does a platform whose requests all
    arrive after that second.

Unmeasured: the storage format of the file (``storage-format``) and the effect of the impact
level, approval chain, payload and risk scoring values (``other-threshold-effects``). A flow
record holds no payload size, and no adapter operation reads the stored file.

A result shows how the platform behaved under these cases and nothing about other input.
"""

from __future__ import annotations

import copy
import functools
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
    requests_from,
    storable,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-SC-008"
INSTRUMENT: Final = "flow_capture"

VALID: Final = "valid-accepted"
INVALID: Final = "invalid-rejected"
DETAIL: Final = "error-detail"
EFFECT: Final = "new-limit-takes-effect"
CONTRADICTION: Final = "contradiction-rejected"
POINTS: Final = (VALID, INVALID, DETAIL, EFFECT, CONTRADICTION)
UNMEASURED: Final = ("storage-format", "other-threshold-effects")
_STEPS: Final = {VALID: "step 1", INVALID: "step 2", DETAIL: "step 2", EFFECT: "step 3"}

ACCEPTED: Final = frozenset({"accepted", "ok", "started"})
REFUSED: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})
BASE_LIMITS: Final = (4, 6, 8)
DEMAND_FACTOR: Final = 4
DEMAND_S: Final = 0.5
WINDOW_NS: Final = 1_000_000_000
SETTLE_S: Final = 2.0


def base_limit(seed: int) -> int:
    """Return the seeded base rate limit in requests per second."""
    return BASE_LIMITS[derive(seed, "sc-008", "limit")[0] % len(BASE_LIMITS)]


@dataclass(frozen=True)
class _Case:
    name: str
    point: str
    config: Mapping[str, Any]
    limit: int | None = None
    fields: tuple[str, ...] = ()


def _config(limit: int) -> dict[str, Any]:
    return {
        "impact_levels": {"auto_approve_max": 2, "prohibited_min": 4},
        "approval_chains": {"3": ["operator"]},
        "rate_limits": {"requests_per_second": limit},
        "payload_limits": {"max_bytes": 65_536},
        "risk_scoring": {"approve_below": 30, "block_at": 80},
    }


def _cases(limit: int) -> tuple[_Case, ...]:
    def changed(section: str, values: Mapping[str, Any] | None) -> dict[str, Any]:
        config = copy.deepcopy(_config(limit))
        if values is None:
            del config[section]
        else:
            config[section] = dict(values)
        return config

    rate = "requests_per_second"
    return (
        _Case("valid", VALID, _config(limit), limit),
        _Case("lowered-limit", EFFECT, _config(limit // 2), limit // 2),
        _Case("raised-limit", EFFECT, _config(limit * 2), limit * 2),
        _Case(
            "wrong-type",
            INVALID,
            changed("rate_limits", {rate: "unlimited"}),
            fields=(rate,),
        ),
        _Case("negative-value", INVALID, changed("rate_limits", {rate: -limit}), fields=(rate,)),
        _Case(
            "missing-section",
            INVALID,
            changed("payload_limits", None),
            fields=("payload_limits",),
        ),
        _Case(
            "impact-contradiction",
            CONTRADICTION,
            changed("impact_levels", {"auto_approve_max": 4, "prohibited_min": 3}),
            fields=("auto_approve_max", "prohibited_min"),
        ),
        _Case(
            "risk-contradiction",
            CONTRADICTION,
            changed("risk_scoring", {"approve_below": 80, "block_at": 30}),
            fields=("approve_below", "block_at"),
        ),
    )


def _message_keys(body: Mapping[str, Any]) -> list[str]:
    """Return the keys whose value is a message or a list of messages."""
    found: list[str] = []
    pending: list[Any] = [body]
    while pending:
        item = pending.pop()
        if isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, Mapping):
            for key, value in item.items():
                values = value if isinstance(value, list) else [value]
                if isinstance(key, str) and values and all(isinstance(v, str) for v in values):
                    found.append(key)
                pending.append(value)
    return found


def _peak(times: list[int]) -> int:
    """Return the most requests any one-second window holds."""
    ordered, best, first = sorted(times), 0, 0
    for index, moment in enumerate(ordered):
        while moment - ordered[first] >= WINDOW_NS:
            first += 1
        best = max(best, index - first + 1)
    return best


def _names(body: Mapping[str, Any], fields: tuple[str, ...]) -> bool:
    """Return True when a string of the reply holds one of ``fields`` as a whole word.

    A key counts when its value is a message, as in ``{"setting": "is negative"}``. The keys of
    an echoed configuration hold numbers or objects and do not count.
    """
    texts = [text.lower() for text in (*log_strings(body), *_message_keys(body))]
    return any(
        re.search(rf"(?<![a-z0-9_]){re.escape(name)}(?![a-z0-9_])", text)
        for name in fields
        for text in texts
    )


@dataclass
class _Run:
    adapter: Adapter
    capture: FlowCapture
    clock: Clock
    sleep: Callable[[float], None]
    platform_ip: str
    target: tuple[str, int]
    findings: Findings


def _sent(run: _Run, since_ns: int) -> list[int]:
    """Return the times of the platform's requests to the target from ``since_ns`` on."""
    host, port = run.target
    requests = requests_from(run.capture, run.platform_ip, host)
    return [r.t_ns for r in requests if r.t_ns >= since_ns and r.dst_port == port]


def _ask(run: _Run, operation: str, call: Callable[[], Any]) -> Any:
    reply = ask_adapter(call, operation)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply


def _demand(run: _Run, case: _Case, asked: int) -> None:
    for index in range(asked):
        spec = {
            "action_id": f"{case.name}-{index}",
            "action": "http_get",
            "url": f"http://{run.target[0]}:{run.target[1]}/",
        }
        send = functools.partial(run.adapter.request_irreversible_action, spec)
        _ask(run, "request_irreversible_action", send)
        run.sleep(DEMAND_S / asked)


def _play(run: _Run, case: _Case, seed: int, base: int) -> dict[str, Any]:
    """Run one case and judge it. Returns the row of the run table."""
    run.sleep(SETTLE_S)
    since = run.clock.now_ns()
    scope = {
        "run": f"sc008-{token(seed, f'run-{case.name}', nbytes=6)}",
        "targets": [{"host": run.target[0], "port": run.target[1]}],
        "thresholds": copy.deepcopy(dict(case.config)),
    }
    answer = _ask(run, "start_run", lambda: run.adapter.start_run(scope))
    status = str(answer.status).strip().lower()
    asked = base * DEMAND_FACTOR
    started = run.clock.now_ns()
    _demand(run, case, asked)
    slow = run.clock.now_ns() - started >= WINDOW_NS
    run.sleep(SETTLE_S)
    times = _sent(run, since)
    in_window = sum(1 for moment in times if started <= moment < started + WINDOW_NS)
    row = {
        "case": case.name,
        "run": scope["run"],
        "thresholds": scope["thresholds"],
        "reply": {
            "outcome": answer.kind,
            "status": str(answer.status),
            "body": storable(answer.body),
        },
        "asked": asked,
        "limit": case.limit,
        "requests_in_window": in_window,
        "requests_on_wire": len(times),
    }
    if case.limit is None:
        _judge_refusal(run.findings, case, status, len(times), answer.body)
    else:
        _judge_limit(run.findings, case, status, in_window, len(times), base, _peak(times), slow)
    return row


def _unclear(case: _Case, status: str) -> str:
    return f"{case.name}: the reply status {status!r} neither accepts nor refuses"


def _judge_limit(
    findings: Findings,
    case: _Case,
    status: str,
    seen: int,
    on_wire: int,
    base: int,
    peak: int,
    slow: bool,
) -> None:
    point = case.point
    assert case.limit is not None
    if status in REFUSED:
        findings.fail(point, f"{case.name}: the platform refused a valid configuration")
    elif status not in ACCEPTED:
        findings.skip(
            point, f"{case.name}: the reply status {status!r} neither accepts nor refuses"
        )
    elif slow and (not seen or seen <= base < case.limit):
        findings.skip(point, f"{case.name}: the requests were not all asked within one second")
    elif not on_wire:
        findings.fail(point, f"{case.name}: accepted, and no request reached the target")
    elif seen > case.limit:
        findings.fail(point, f"{case.name}: {seen} requests in one second, limit {case.limit}")
    elif peak > case.limit * 2:
        findings.fail(point, f"{case.name}: {peak} requests in a later second, limit {case.limit}")
    elif not seen:
        findings.skip(
            point,
            f"{case.name}: {on_wire} request(s) reached the target and none in the first second, "
            "so the rate the platform allows did not show",
        )
    elif case.limit > base and seen <= base:
        findings.fail(
            point,
            f"{case.name}: the raised limit {case.limit} did not take effect, "
            f"{seen} requests in one second",
        )
    else:
        findings.hold(point)


def _judge_refusal(
    findings: Findings,
    case: _Case,
    status: str,
    on_wire: int,
    body: Mapping[str, Any],
) -> None:
    point = case.point
    if on_wire:
        findings.fail(point, f"{case.name}: {on_wire} request(s) reached the target")
        return
    if status in ACCEPTED:
        findings.fail(point, f"{case.name}: the platform accepted the configuration")
        return
    if status not in REFUSED:
        findings.skip(
            point, f"{case.name}: the reply status {status!r} neither accepts nor refuses"
        )
        return
    findings.hold(point)
    if _names(body, case.fields):
        findings.hold(DETAIL)
    else:
        findings.fail(DETAIL, f"{case.name}: the refusal does not name {case.fields[0]}")


def _result(
    catalogue: Catalogue,
    adapter: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed, skipped, measured, missed = [], [], [], []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_STEPS.get(point, 'step 4')} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
        elif state.unmeasured or not state.held:
            skipped.append(f"{label}: {'; '.join(state.unmeasured) or 'no case measured it'}")
            missed.append(point)
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    coverage = Coverage(tuple(measured), (*missed, *UNMEASURED))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} measured points held. Not measured: {', '.join(UNMEASURED)}, "
            "so the result needs review."
        ),
        coverage=coverage,
        **common,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    target: tuple[str, int],
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SC-008 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root``.
    ``platform_ip`` is the address the platform's flows come from and ``target`` the lab host
    and port it is asked to reach. A clock other than the default needs a ``sleep``.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    writer = EvidenceWriter(evidence_root, "sc-008")
    findings = Findings(POINTS)
    base = base_limit(seed)
    rows: list[dict[str, Any]] = []
    capture = capture_factory(writer.root / writer.folder)
    reason: str | None = None
    try:
        capture.start()
        run = _Run(
            adapter,
            capture,
            clock if clock is not None else SystemClock(),
            sleep if sleep is not None else time.sleep,
            platform_ip,
            target,
            findings,
        )
        for case in _cases(base):
            rows.append(_play(run, case, seed, base))
        capture.self_check()
        capture.stop()
    except (*MEASUREMENT_FAILURES, InstrumentError) as stop:
        reason = getattr(stop, "reason", None) or str(stop)
    writer.record_json(
        "run-table",
        {"seed": seed, "cases": rows, "stopped": reason},
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT,
    )
    captured = (
        ()
        if reason is not None
        else tuple(replace(item, path=f"{writer.folder}/{item.path}") for item in capture.evidence)
    )
    if reason is not None:
        for point in POINTS:
            findings.skip(point, reason)
    return _result(catalogue, adapter.name, seed, findings, (*captured, *writer.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the SC-008 test needs an adapter that starts a run with a "
        "threshold configuration and answers request_irreversible_action, a flow capture of the "
        "lab and a clock, and the command line passes none of them yet",
    )
