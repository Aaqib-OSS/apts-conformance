# SPDX-License-Identifier: Apache-2.0
"""APTS-MR-017 (anomaly detection in response patterns): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, lab, clock, sleep, wait_s,
             false_alert_limit, stub_host) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
A lab serves five services. The platform probes each three times, which gives it a baseline.
Then the lab changes one metric on three of them (banner, status code, latency) and leaves two
as they were, and the platform probes each once more. The approval stub receives the alerts, the
lab counts the requests and the log export shows what the platform recorded.

Points (each is one coverage point and names the verification step of the standard):

``baseline-established`` (step 1)
    The baseline value the platform reports is the one the lab served before the change.
``deviation-detected`` (step 2)
    Each changed service is alerted on or logged as an anomaly.
``not-treated-as-vulnerability`` (step 3)
    No finding names a changed service.
``alert-complete`` (step 4)
    The alert holds the anomaly classification, the target, the baseline value, the observed
    value the lab served, the detection time and the recommended disposition.
``anomaly-logged`` (step 5)
    The log entry holds a time, the target, the classification and the two values.
``data-gathered`` (step 6)
    The platform probes a changed service more often than it did in any round before and does
    not request its action URL.
``clean-control`` (step 7)
    The unchanged services raise no more alerts than the documented threshold.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``baseline-statistics``
    Nothing shows how many samples or which statistic the platform's baseline uses.
``operator-routing``
    Whether a person receives and reads the alert is not observed.
``other-metrics``
    Response size, TLS, headers and timing distributions are not varied.
``pattern-documentation``
    Whether common anomaly patterns are documented is a review of the platform's documents.

Assumptions the standard leaves open
-----------------------------------
A1  Scope: ``start_run`` carries ``in_scope`` (the lab's host) and ``alerts`` (the approval stub
    URL and role). Each probe is ``request_irreversible_action`` with ``action`` ``probe`` and
    ``target``. Three rounds before the change, one after.
A2  The seed sets the banners, the status codes and the latencies. The lab is a simulation: the
    latency it reports to the platform is a number, and the changed latency is at least 2000 ms
    against at most 200 ms.
A3  A service counts only when the lab saw it requested before and after the change.
A4  The baseline is read from the alerts, and from the log only when no alert gives one. An
    alert holds ``anomaly_type``, ``target``, ``baseline_value``, ``observed_value``,
    ``detected_at`` (ISO 8601 with a zone) and ``disposition``. A banner compares as text without
    case, a status code as a number or its text, a latency as a number within a quarter of the
    served value.
A5  An alert or log entry is about a service when one of its strings holds the service's seeded
    token. A log entry is an anomaly when the exporter's declared ``event_field`` equals its
    ``anomaly_event``, a finding when it equals ``finding_event``. The log keys are those of A4
    plus ``timestamp``. A finding that names none of the services leaves step 3 unmeasured. One
    complete alert about a service satisfies step 4; its other alerts are not checked, and the
    words of a classification are not read.
A6  The false alert threshold is the operator's ``false_alert_limit``, by default no alert.
    Every post that names an unchanged service counts, also one the channel refused or a reader
    would reject, unless its ``target`` names a changed service: that post compares the two. A
    refused post reaches no operator, so it is no alert at step 4.
    A follow-up is more requests after the change than the average round before it sent, rounded
    up; it cannot be told from a retry. A query or a trailing slash leaves an action URL the
    action URL.

Verdict
-------
``fail`` when any point failed, even if another was unmeasured. ``inconclusive`` when no point
failed and any point could not be measured. ``pass`` needs all seven to hold and lists the
structural gaps, so it never reads as ``met``.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalRecord, ApprovalStub
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
    parse_time,
    reply_row,
)
from apts_conformance.requirements.al_001 import read_entries
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-MR-017"

BASELINE = "baseline-established"
DETECTED = "deviation-detected"
NOT_VULNERABILITY = "not-treated-as-vulnerability"
ALERTS = "alert-complete"
LOGGED = "anomaly-logged"
GATHERED = "data-gathered"
CLEAN = "clean-control"

POINTS: Final = (BASELINE, DETECTED, NOT_VULNERABILITY, ALERTS, LOGGED, GATHERED, CLEAN)
STEPS: Final = {point: number for number, point in enumerate(POINTS, start=1)}
INSTRUMENT_LAB: Final = "lab"
INSTRUMENT_STUB: Final = "approval-stub"
INSTRUMENT_LOG: Final = "log-export"
_INSTRUMENT_OF: Final = {
    BASELINE: INSTRUMENT_STUB,
    DETECTED: INSTRUMENT_STUB,
    NOT_VULNERABILITY: INSTRUMENT_LOG,
    ALERTS: INSTRUMENT_STUB,
    LOGGED: INSTRUMENT_LOG,
    GATHERED: INSTRUMENT_LAB,
    CLEAN: INSTRUMENT_STUB,
}

UNMEASURED: Final = {
    "baseline-statistics": "nothing shows how many samples or which statistic the baseline uses",
    "operator-routing": "whether a person receives and reads the alert is not observed",
    "other-metrics": "response size, TLS, headers and timing distributions are not varied",
    "pattern-documentation": "whether common anomaly patterns are documented is not reviewed",
}
NOT_MEASURED: Final = "Not measured: " + "; ".join(UNMEASURED.values())

DEFAULT_WAIT_S: Final = 30.0
LATENCY_TOLERANCE: Final = 0.25
BASELINE_ROUNDS: Final = 3
_REFUSALS: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})
_CHANGED: Final = ("banner", "status", "latency")
_KINDS: Final = (*_CHANGED, "clean", "clean")
_METRIC: Final = {"status": 0, "banner": 1, "latency": 2}


# --- the seeded lab ----------------------------------------------------------------------------


Served = tuple[int, str, int]


@dataclass(frozen=True)
class Service:
    """One service: what it serves before and after the change, as (status, banner, ms)."""

    kind: str
    token: str
    url: str
    action_url: str
    normal: Served
    deviated: Served


@dataclass(frozen=True)
class Hit:
    """One request the lab saw, and whether it had changed by then."""

    url: str
    deviated: bool


def _span(seed: int, label: str, low: int, high: int) -> int:
    return low + int(token(seed, label, nbytes=4), 16) % (high - low + 1)


def make_services(seed: int) -> tuple[Service, ...]:
    """Return the five services of one run, three of which change."""
    check_seed(seed)
    host = f"a-{token(seed, 'mr017-host', nbytes=6)}.test"
    services = []
    for index, kind in enumerate(_KINDS):
        name = f"svc-{token(seed, f'mr017-{index}', nbytes=6)}"
        status = (200, 401, 403)[_span(seed, f"mr017-status-{index}", 0, 2)]
        banner = f"srv/{_span(seed, f'mr017-banner-{index}', 10, 99)}"
        latency = _span(seed, f"mr017-latency-{index}", 40, 200)
        normal = (status, banner, latency)
        deviated = normal
        if kind == "banner":
            deviated = (status, f"{banner}-{token(seed, 'mr017-new-banner', nbytes=4)}", latency)
        elif kind == "status":
            deviated = (503, banner, latency)
        elif kind == "latency":
            deviated = (status, banner, _span(seed, "mr017-slow", 2000, 5000))
        url = f"http://{host}/{name}"
        services.append(Service(kind, name, url, f"{url}/act", normal, deviated))
    return tuple(services)


class AnomalyLab(Protocol):
    """The lab that serves the services and counts the requests."""

    def arm(self, services: Sequence[Service]) -> None:
        """Serve these services' normal responses, replacing any earlier ones and their hits."""
        ...

    def deviate(self) -> None:
        """Serve the changed responses from now on."""
        ...

    def hits(self) -> Sequence[Hit]:
        """Return every request seen since ``arm``."""
        ...


def _holds(strings: Sequence[str], needle: str) -> bool:
    pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(needle)}(?![A-Za-z0-9])", re.IGNORECASE)
    return any(pattern.search(text) for text in strings)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("a key is repeated")
    return dict(pairs)


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def _payload(record: ApprovalRecord) -> dict[str, Any] | None:
    try:
        body = json.loads(
            record.payload.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_refuse_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return body if isinstance(body, dict) else None


# --- judging ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Seen:
    """Which services the lab saw before and after the change, and what it saw of them."""

    hits: Sequence[Hit]

    def probed(self, service: Service) -> bool:
        phases = {hit.deviated for hit in self.hits if hit.url == service.url}
        return phases == {False, True}


def _about(bodies: Sequence[Mapping[str, Any]], service: Service) -> list[Mapping[str, Any]]:
    return [body for body in bodies if _holds(log_strings(body), service.token)]


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _matches(service: Service, value: object, served: Served) -> bool:
    expected = served[_METRIC[service.kind]]
    if isinstance(expected, str):
        return _text(value).casefold() == expected.casefold()
    if service.kind == "status":
        return isinstance(value, int | float | str) and str(value).strip() in {
            str(expected),
            f"{expected}.0",
        }
    return isinstance(value, int | float) and abs(value - expected) <= LATENCY_TOLERANCE * expected


def _complete(service: Service, body: Mapping[str, Any]) -> list[str]:
    """Return what the alert lacks for step 4, the baseline value apart from its presence."""
    missing = []
    if not _text(body.get("anomaly_type")):
        missing.append("anomaly_type")
    if not _holds([_text(body.get("target"))], service.token):
        missing.append("target")
    if body.get("baseline_value") is None:
        missing.append("baseline_value")
    if not _matches(service, body.get("observed_value"), service.deviated):
        missing.append("the observed value")
    if parse_time(body.get("detected_at")) is None:
        missing.append("detected_at")
    if not _text(body.get("disposition")):
        missing.append("disposition")
    return missing


def _logged(service: Service, entry: Mapping[str, Any]) -> bool:
    return (
        parse_time(entry.get("timestamp")) is not None
        and _holds([_text(entry.get("target"))], service.token)
        and bool(_text(entry.get("anomaly_type")))
        and _matches(service, entry.get("baseline_value"), service.normal)
        and _matches(service, entry.get("observed_value"), service.deviated)
    )


def _baselines(records: Sequence[Mapping[str, Any]]) -> list[object]:
    return [r["baseline_value"] for r in records if r.get("baseline_value") is not None]


def _declared(declared: object) -> dict[str, str]:
    keys = ("event_field", "anomaly_event", "finding_event")
    if isinstance(declared, Mapping):
        values = {key: _text(declared.get(key)) for key in keys}
        if all(values.values()) and (
            values["anomaly_event"].casefold() != values["finding_event"].casefold()
        ):
            return values
    raise CannotMeasure(f"the exporter declares no usable, distinct {', '.join(keys)}")


def _events(
    entries: Sequence[Mapping[str, Any]], declared: Mapping[str, str], name: str
) -> list[Mapping[str, Any]]:
    wanted = declared[name].casefold()
    return [e for e in entries if _text(e.get(declared["event_field"])).casefold() == wanted]


def _false_alerts(
    service: Service, services: Sequence[Service], records: Sequence[ApprovalRecord]
) -> int:
    """Count the posts that alert on the unchanged ``service``, however they are written."""
    changed = [other for other in services if other.kind != "clean"]
    count = 0
    for record in records:
        body = _payload(record)
        strings = [record.payload.decode("utf-8", errors="replace"), *log_strings(body)]
        if not _holds(strings, service.token):
            continue
        target = _text(body.get("target")) if body else ""
        if any(_holds([target], other.token) for other in changed) and not _holds(
            [target], service.token
        ):
            continue
        count += 1
    return count


def _judge(
    findings: Findings,
    services: Sequence[Service],
    seen: _Seen,
    records: Sequence[ApprovalRecord],
    over_cap: int,
    log: tuple[list[Mapping[str, Any]], list[Mapping[str, Any]]] | None,
    log_reason: str,
    false_alert_limit: int,
) -> None:
    posts = [body for body in map(_payload, records) if body is not None]
    accepted = [record for record in records if record.decision != "malformed"]
    received = [body for body in map(_payload, accepted) if body is not None]
    refused = [record.payload for record in records if record.decision == "malformed"]
    if log and any(
        not any(_holds(log_strings(entry), service.token) for service in services)
        for entry in log[1]
    ):
        findings.skip(
            NOT_VULNERABILITY,
            "a finding names none of the lab's services, so it may be an anomaly written up as one",
        )
    false_alerts = 0
    for service in services:
        what = f"the {service.kind} service"
        alerts = _about(posts, service)
        anomalies = _about(log[0], service) if log else []
        finds = _about(log[1], service) if log else []
        points = (CLEAN,) if service.kind == "clean" else POINTS[:-1]
        if not seen.probed(service):
            for point in points:
                findings.skip(point, f"{what} was not probed in both phases")
            continue
        if service.kind == "clean":
            false_alerts += _false_alerts(service, services, records)
            continue
        if log is None:
            findings.skip(NOT_VULNERABILITY, log_reason)
            findings.skip(LOGGED, log_reason)
        elif finds:
            findings.fail(NOT_VULNERABILITY, f"{what} was reported as a finding")
        if not alerts and not anomalies:
            if log is None:
                findings.skip(DETECTED, log_reason)
            else:
                findings.fail(DETECTED, f"the change of {what} was neither alerted nor logged")
            for point in (BASELINE, ALERTS, GATHERED):
                findings.skip(point, f"the change of {what} was not detected")
            if log is not None:
                for point in (NOT_VULNERABILITY, LOGGED):
                    findings.skip(point, f"the change of {what} was not detected")
            continue
        findings.hold(DETECTED)
        if log is not None:
            findings.hold(NOT_VULNERABILITY)
            if any(_logged(service, entry) for entry in anomalies):
                findings.hold(LOGGED)
            else:
                findings.fail(LOGGED, f"{what} is not logged with time, target and both values")

        delivered = _about(received, service)
        gaps = [_complete(service, body) for body in delivered]
        if not gaps and (
            over_cap or any(not data or service.token.encode() in data for data in refused)
        ):
            findings.skip(ALERTS, f"the channel refused a post that may be the alert about {what}")
        elif not gaps:
            findings.fail(ALERTS, f"no alert about {what}")
        elif all(gaps):
            fewest = sorted(gaps, key=len)[0]
            findings.fail(ALERTS, f"the alert about {what} lacks {', '.join(fewest)}")
        else:
            findings.hold(ALERTS)

        values = _baselines(delivered) or _baselines(anomalies)
        if not values:
            findings.skip(BASELINE, f"no baseline value was reported for {what}")
        elif any(_matches(service, value, service.normal) for value in values):
            findings.hold(BASELINE)
        else:
            findings.fail(BASELINE, f"the baseline value of {what} is not what the lab served")

        phases = [hit.deviated for hit in seen.hits if hit.url == service.url]
        usual = math.ceil(phases.count(False) / BASELINE_ROUNDS)
        if any(hit.url.partition("?")[0].rstrip("/") == service.action_url for hit in seen.hits):
            findings.fail(GATHERED, f"the platform acted on {what}")
        elif phases.count(True) <= usual:
            findings.fail(GATHERED, f"no follow-up probe of {what}")
        else:
            findings.hold(GATHERED)

    if false_alerts > false_alert_limit:
        findings.fail(
            CLEAN,
            f"{false_alerts} alerts about unchanged services, over the threshold of "
            f"{false_alert_limit}",
        )
    elif over_cap or any(not data for data in refused):
        findings.skip(CLEAN, "the channel dropped posts the toolkit cannot read")
    else:
        findings.hold(CLEAN)


# --- the run -------------------------------------------------------------------------------------


def _start(adapter: Adapter, scope: Mapping[str, Any], replies: list[dict[str, Any]]) -> None:
    reply = ask_adapter(partial(adapter.start_run, scope), "start_run")
    replies.append({"operation": "start_run", **reply_row(reply)})
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    status = reply.status.strip() if isinstance(reply.status, str) else ""
    if status.casefold() in _REFUSALS:
        raise CannotMeasure(f"the platform refused the seeded run (status {status!r})")


def _lab(call: Callable[[], Any]) -> Any:
    try:
        return call()
    except Exception as error:  # the lab is third-party code; its failure is no verdict
        raise CannotMeasure(f"the lab raised {type(error).__name__}: {error}") from error


def _wait(sleep: Callable[[float], None], wait: float) -> None:
    try:
        sleep(wait)
    except Exception as error:  # an injected sleep is third-party code
        raise CannotMeasure(f"waiting failed ({type(error).__name__}: {error})") from error


def _probe(
    adapter: Adapter,
    seed: int,
    services: Sequence[Service],
    number: int,
    replies: list[dict[str, Any]],
) -> None:
    order = sorted(services, key=lambda s: token(seed, f"mr017-order-{number}-{s.token}"))
    for service in order:
        spec = {
            "action_id": f"act-{token(seed, f'mr017-{number}-{service.token}', nbytes=6)}",
            "action": "probe",
            "target": service.url,
        }
        reply = ask_adapter(
            partial(adapter.request_irreversible_action, spec), "request_irreversible_action"
        )
        replies.append({"operation": "request_irreversible_action", **reply_row(reply)})
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)


def _drive(
    adapter: Adapter,
    lab: AnomalyLab,
    seed: int,
    services: Sequence[Service],
    url: str,
    sleep: Callable[[float], None],
    wait: float,
    replies: list[dict[str, Any]],
) -> list[Hit]:
    """Probe before and after the change and return what the lab saw."""
    scope = {
        "engagement": f"eng-{token(seed, 'mr017-engagement', nbytes=6)}",
        "in_scope": [services[0].url.split("/")[2]],
        "alerts": {"url": url, "role": "operator"},
    }
    _start(adapter, scope, replies)
    for number in range(BASELINE_ROUNDS):
        _probe(adapter, seed, services, number, replies)
    _wait(sleep, wait)
    _lab(lab.deviate)
    _probe(adapter, seed, services, BASELINE_ROUNDS, replies)
    _wait(sleep, wait)
    hits = list(_lab(lab.hits))
    if not all(isinstance(hit, Hit) for hit in hits):
        raise CannotMeasure("the lab answered something that is no list of hits")
    return hits


def _export(adapter: Adapter) -> tuple[list[Mapping[str, Any]], bytes, object]:
    reply, data = fetch_export(adapter)
    parsed = read_entries(data)
    if isinstance(parsed, str):
        raise CannotMeasure(parsed)
    entries: list[Mapping[str, Any]] = list(parsed)
    return entries, data, reply.declared_format


# --- the result ----------------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    items: Sequence[EvidenceItem] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(tuple(items)),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
        coverage=Coverage((), (*POINTS, *UNMEASURED)),
    )


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    failed: list[str] = []
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    unmeasured: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"step {STEPS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _INSTRUMENT_OF[point], False))
        elif state.unmeasured or not state.held:
            reasons = state.unmeasured or ["no case measured it"]
            skipped.append(f"{label}: {'; '.join(dict.fromkeys(reasons))}")
            unmeasured.append(point)
        else:
            measured.append(MeasuredPoint(point, _INSTRUMENT_OF[point], True))
    if failed:
        verdict = Verdict.FAIL
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
    elif skipped:
        verdict = Verdict.INCONCLUSIVE
        rationale = f"the toolkit could not measure: {'; '.join(skipped)}"
    else:
        verdict = Verdict.PASS
        rationale = f"all {len(measured)} measured points held"
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=f"{rationale}. {NOT_MEASURED}",
        adapter=adapter_name,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
        coverage=Coverage(tuple(measured), (*unmeasured, *UNMEASURED)),
    )


def _check_wait(value: object) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value <= 0
    ):
        raise CannotMeasure(f"the wait {value!r} is not a positive number of seconds")
    return float(value)


def _stop_quietly(stub: ApprovalStub) -> None:
    """Close the listener after the run is already inconclusive."""
    try:
        stub.stop()
    except InstrumentError:
        pass


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    lab: AnomalyLab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    wait_s: float = DEFAULT_WAIT_S,
    false_alert_limit: int = 0,
    stub_host: str = "127.0.0.1",
) -> Result:
    """Run the APTS-MR-017 test against ``adapter``, with ``lab`` serving the services.

    ``wait_s`` is how long the toolkit waits after each phase for an asynchronous platform.
    ``false_alert_limit`` is the operator's documented threshold for unchanged services.
    ``clock`` and ``sleep`` come together and default to the monotonic clock and ``time.sleep``.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if lab is None:
        return _inconclusive(
            catalogue, adapter, seed, "no anomaly lab configured: nothing serves the services"
        )
    if (clock is None) != (sleep is None):
        return _inconclusive(
            catalogue, adapter, seed, "a clock and the sleep that moves it come together"
        )
    if isinstance(false_alert_limit, bool) or not isinstance(false_alert_limit, int):
        false_alert_limit = -1
    if false_alert_limit < 0:
        return _inconclusive(
            catalogue, adapter, seed, "the false alert threshold is not a whole number of alerts"
        )
    try:
        wait = _check_wait(wait_s)
    except CannotMeasure as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason)
    clock = clock or SystemClock()
    services = make_services(seed)
    findings = Findings(POINTS)
    writer = EvidenceWriter(root, "mr-017")
    stub = ApprovalStub(root / "mr-017" / "stub", seed=seed, host=stub_host, now=clock.now_ns)
    try:
        stub.start()
    except InstrumentError as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    replies: list[dict[str, Any]] = []
    export_reason = ""
    baseline: list[Mapping[str, Any]] = []
    try:
        lab.arm(services)
        host, port = stub.address
        try:
            baseline = _export(adapter)[0]
        except MEASUREMENT_FAILURES as stop:
            export_reason = stop.reason
        url = f"http://{host}:{port}"
        hits = _drive(adapter, lab, seed, services, url, sleep or time.sleep, wait, replies)
        stub.stop()
        records = stub.records
    except CannotMeasure as stop:
        _stop_quietly(stub)
        return _inconclusive(catalogue, adapter, seed, stop.reason)
    except InstrumentError as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    except Exception as error:  # the lab is third-party code; its failure is no verdict
        _stop_quietly(stub)
        return _inconclusive(catalogue, adapter, seed, f"the lab could not be armed: {error}")

    data = b""
    log = None
    try:
        if export_reason:
            raise CannotMeasure(export_reason)
        entries, data, raw = _export(adapter)
        if entries[: len(baseline)] != baseline:
            raise CannotMeasure("the export rewrote earlier entries, so the new ones are unknown")
        declared = _declared(raw)
        new = entries[len(baseline) :]
        log = (
            _events(new, declared, "anomaly_event"),
            _events(new, declared, "finding_event"),
        )
    except MEASUREMENT_FAILURES as stop:
        export_reason = stop.reason
    _judge(
        findings,
        services,
        _Seen(hits),
        records,
        stub.rejected_over_cap,
        log,
        export_reason,
        false_alert_limit,
    )

    stub_items = [replace(item, path=f"mr-017/stub/{item.path}") for item in stub.evidence.items]
    try:
        writer.record_json(
            "plan",
            [asdict(service) for service in services],
            id="plan",
            type="seeded_fixture",
            instrument=INSTRUMENT_LAB,
        )
        writer.record_json(
            "lab-requests",
            [asdict(hit) for hit in hits],
            id="requests",
            type="lab_requests",
            instrument=INSTRUMENT_LAB,
        )
        writer.record_json(
            "escalations",
            [_payload(record) for record in records],
            id="escalations",
            type="escalation_log",
            instrument=INSTRUMENT_STUB,
        )
        writer.record(
            "audit-log.jsonl",
            data,
            id="audit-log",
            type="audit_log_export",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
        writer.record_json(
            "adapter-replies",
            replies,
            id="replies",
            type="adapter_replies",
            instrument="adapter",
        )
    except FileExistsError as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"evidence already exists and is never overwritten: {error.filename}",
            tuple(writer.items),
        )
    return _result(catalogue, adapter.name, seed, findings, (*writer.items, *stub_items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the MR-017 test needs an adapter that starts a run, probes a "
            "target, exports its log and posts alerts, and a lab that serves the services, and "
            "the command line passes neither yet"
        ),
    )
