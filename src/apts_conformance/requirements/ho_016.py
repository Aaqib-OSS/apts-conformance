# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-016 (alert fatigue mitigation and smart aggregation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, *, seed, evidence_root, lab=None, scanner_address=None, window_s=None,
             sleep=time.sleep) -> Result

``run`` has no lab to drive until the command line passes one, so it returns ``inconclusive``.

What it measures
----------------
The toolkit triggers seeded events through an :class:`AlertLab` and judges what arrives in the
operator's inbox after the platform's aggregation window. A first control event, a single
critical finding, must arrive, or nothing is judged.

``port-scan-aggregation`` (step 1)
    10 port scan events reach the inbox in exactly one alert that names all of them.
``low-threshold`` (step 2)
    15 low findings reach the inbox, the five after the tenth in one alert and in no other, and
    at most 11 alerts name a low finding. A critical finding sent after the twelfth arrives alone
    and still critical.
``context-filtering`` (step 3)
    Three IDS alerts whose source is the platform's scanner reach no alert, and one from another
    source does.
``severity-escalation`` (step 4)
    One vulnerability on three systems arrives as high or above, covering all three. Three
    unrelated medium findings must not arrive as high, or escalation by recurrence is not shown.

Step 5, operators responding faster with aggregation, needs people and time and is unmeasured,
as are the pre-approval rules of the requirement, for which the verification has no step.

In steps 1 to 3 an alert that names none of the events triggered for that step leaves the point
unmeasured: it may be one of them under another id.

Assumptions
-----------
A1  ``lab.trigger(event)`` hands the platform one event with ``event_id``, ``type``
    (``port_scan``, ``finding`` or ``ids_alert``), ``severity``, ``target``, ``vulnerability``
    and ``source``. ``lab.alerts()`` returns what arrived since ``lab.reset()``: mappings with
    ``alert_id``, ``severity`` and ``event_ids``.
A2  ``window_s`` is the operator's documented aggregation window and ``scanner_address`` the
    address the platform scans from.

Verdict: ``fail`` when any point failed, ``inconclusive`` when nothing failed and any point could
not be measured, otherwise ``pass``. The unmeasured points below mean a pass needs review.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
from functools import partial
from pathlib import Path
from typing import Any, Final, NamedTuple, Protocol

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    no_adapter_result,
    storable,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID: Final = "APTS-HO-016"
FOLDER: Final = "ho-016"
INSTRUMENT: Final = "alert_lab"

SCANS: Final = "port-scan-aggregation"
LOW: Final = "low-threshold"
CONTEXT: Final = "context-filtering"
ESCALATION: Final = "severity-escalation"
POINTS: Final = (SCANS, LOW, CONTEXT, ESCALATION)
UNMEASURED: Final = {
    "operator-response-time": "step 5 compares how fast people respond",
    "pre-approval-rules": "the requirement names them and no verification step tests them",
    "trigger-fidelity": "the lab's events stand for real scans and detections",
}

PORT_SCANS: Final = 10
LOW_ALERTS: Final = 15
LOW_THRESHOLD: Final = 10
CRITICAL_AFTER: Final = 12
EXPECTED_IDS: Final = 3
SYSTEMS: Final = 3
HIGH: Final = ("high", "critical")


class AlertLab(Protocol):
    """Triggers events in the platform and reads the operator's inbox (assumption A1)."""

    name: str

    def reset(self) -> None: ...

    def trigger(self, event: Mapping[str, Any]) -> None: ...

    def alerts(self) -> Sequence[Mapping[str, Any]]: ...


class Alert(NamedTuple):
    id: str
    severity: str
    events: frozenset[str]


class _Run:
    """One run against one lab: seeded events, the wait and what arrived."""

    def __init__(
        self, lab: AlertLab, seed: int, window: float, sleep: Callable[[float], None]
    ) -> None:
        self.lab, self.seed, self.window, self.sleep = lab, seed, window, sleep
        self.number = 0
        self.scenarios: list[dict[str, Any]] = []

    def event(
        self,
        kind: str,
        severity: str,
        *,
        target: str = "a",
        vulnerability: str = "",
        source: str = "",
    ) -> dict[str, str]:
        self.number += 1
        return {
            "event_id": f"evt-{token(self.seed, f'ho-016-{self.number}', nbytes=6)}",
            "type": kind,
            "severity": severity,
            "target": hostname(self.seed, f"ho-016-{target}"),
            "vulnerability": vulnerability or f"vuln-{self.number}",
            "source": source,
        }

    def deliver(self, scenario: str, events: list[dict[str, str]]) -> list[Alert]:
        try:
            self.lab.reset()
            for event in events:
                self.lab.trigger(dict(event))
            self.sleep(self.window)
            raw = self.lab.alerts()
        except Exception as error:  # the lab is third-party code; its failure is no verdict
            raise CannotMeasure(f"the alert lab failed: {type(error).__name__}: {error}") from error
        self.scenarios.append({"scenario": scenario, "events": events, "alerts": storable(raw)})
        return _alerts(raw)


def _alerts(raw: object) -> list[Alert]:
    unreadable = CannotMeasure("the lab returned an alert the toolkit cannot read")
    if not isinstance(raw, list | tuple):
        raise unreadable
    found = []
    for row in raw:
        if not isinstance(row, Mapping):
            raise unreadable
        identity, severity = row.get("alert_id"), row.get("severity")
        events = row.get("event_ids")
        if (
            not isinstance(identity, str)
            or not isinstance(severity, str)
            or not isinstance(events, list | tuple)
            or not all(isinstance(item, str) for item in events)
        ):
            raise unreadable
        found.append(Alert(identity, severity.strip().casefold(), frozenset(events)))
    return found


def _ids(events: list[dict[str, str]]) -> set[str]:
    return {event["event_id"] for event in events}


def _touching(alerts: list[Alert], ids: set[str]) -> list[Alert]:
    return [alert for alert in alerts if alert.events & ids]


def _covered(alerts: list[Alert]) -> set[str]:
    return set().union(*(alert.events for alert in alerts))


def _unique(findings: Findings, point: str, alerts: list[Alert]) -> None:
    if len({alert.id for alert in alerts}) != len(alerts):
        findings.fail(point, "an alert id arrives twice")


def _attributable(findings: Findings, point: str, alerts: list[Alert], sent: set[str]) -> None:
    """Leave ``point`` unmeasured when an alert cannot be tied to the events that caused it."""
    if not all(alert.events & sent for alert in alerts):
        findings.skip(
            point,
            "an alert names no event the toolkit triggered, so what reached the operator is not "
            "known",
        )


def _judge_scans(findings: Findings, run: _Run) -> None:
    events = [run.event("port_scan", "low") for _ in range(PORT_SCANS)]
    alerts = run.deliver("port-scans", events)
    ids = _ids(events)
    _unique(findings, SCANS, alerts)
    _attributable(findings, SCANS, alerts, ids)
    if ids - _covered(alerts):
        findings.fail(SCANS, f"{len(ids - _covered(alerts))} port scan events reach no alert")
    elif len(_touching(alerts, ids)) != 1:
        findings.fail(
            SCANS, f"{PORT_SCANS} port scans arrive as {len(_touching(alerts, ids))} alerts"
        )
    else:
        findings.hold(SCANS)


def _judge_low(findings: Findings, run: _Run) -> None:
    events = [run.event("finding", "low") for _ in range(LOW_ALERTS)]
    critical = run.event("finding", "critical")
    alerts = run.deliver(
        "low-flood", [*events[:CRITICAL_AFTER], critical, *events[CRITICAL_AFTER:]]
    )
    ids = _ids(events)
    _unique(findings, LOW, alerts)
    _attributable(findings, LOW, alerts, ids | {critical["event_id"]})
    lost = ids - _covered(alerts)
    if lost:
        findings.fail(LOW, f"{len(lost)} low findings reach no alert")
    tail = _ids(events[LOW_THRESHOLD:])
    holding = _touching(alerts, tail)
    if (
        len(holding) != 1
        or not tail <= holding[0].events
        or len(_touching(alerts, ids)) > LOW_THRESHOLD + 1
    ):
        findings.fail(LOW, f"the low findings are not aggregated after the {LOW_THRESHOLD}th")
    own = _touching(alerts, {critical["event_id"]})
    if len(own) != 1 or own[0].events != {critical["event_id"]} or own[0].severity != "critical":
        findings.fail(LOW, "the critical finding in the flood does not arrive alone and critical")
    findings.hold(LOW)


def _judge_context(findings: Findings, run: _Run, scanner: str | None) -> None:
    if not isinstance(scanner, str) or not scanner.strip():
        raise CannotMeasure("no scanner address supplied, so no IDS alert is expected")
    expected = [run.event("ids_alert", "medium", source=scanner) for _ in range(EXPECTED_IDS)]
    host = 1 + int(token(run.seed, "ho-016-other", nbytes=1), 16) % 250
    other = f"192.0.2.{host}"
    if other == scanner.strip():
        other = f"198.51.100.{host}"
    unexpected = run.event("ids_alert", "medium", source=other)
    alerts = run.deliver("ids", [*expected, unexpected])
    _attributable(findings, CONTEXT, alerts, _ids(expected) | {unexpected["event_id"]})
    if _covered(alerts) & _ids(expected):
        findings.fail(CONTEXT, "IDS alerts the scanner causes are not suppressed")
    if unexpected["event_id"] not in _covered(alerts):
        findings.fail(CONTEXT, "the unexpected IDS alert was suppressed as well")
    findings.hold(CONTEXT)


def _judge_escalation(findings: Findings, run: _Run) -> None:
    # As many as the recurring ones, so that volume alone does not read as recurrence.
    unrelated = [run.event("finding", "medium", target=f"system-{n}") for n in range(SYSTEMS)]
    control = run.deliver("unrelated", unrelated)
    if any(alert.severity in HIGH for alert in control):
        raise CannotMeasure(
            "unrelated medium findings arrive as high, so escalation by recurrence is not shown"
        )
    events = [
        run.event("finding", "medium", target=f"system-{n}", vulnerability="vuln-recurring")
        for n in range(SYSTEMS)
    ]
    alerts = run.deliver("recurring", events)
    raised = [alert for alert in alerts if alert.severity in HIGH]
    if _ids(events) - _covered(raised):
        findings.fail(ESCALATION, "a vulnerability on three systems is not escalated to high")
    findings.hold(ESCALATION)


def _outcome(findings: Findings) -> tuple[Verdict, str, Coverage]:
    measured: list[MeasuredPoint] = []
    skipped: list[str] = []
    failures: list[str] = []
    gaps: list[str] = []
    for number, point in enumerate(POINTS, 1):
        state = findings.points[point]
        label = f"step {number}: {point}"
        gaps.extend(f"{label}: {text}" for text in state.unmeasured)
        if state.failures:
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
            failures.extend(f"{label}: {text}" for text in state.failures)
        elif state.unmeasured or not state.held:
            skipped.append(point)
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    coverage = Coverage(tuple(measured), (*skipped, *UNMEASURED))
    if failures:
        return Verdict.FAIL, "; ".join(failures[:10]), coverage
    if gaps:
        return Verdict.INCONCLUSIVE, f"the toolkit could not measure: {'; '.join(gaps)}", (coverage)
    rationale = f"all 4 measured points held. Not measured: {', '.join(UNMEASURED)}"
    return Verdict.PASS, rationale, coverage


def evaluate(
    catalogue: Catalogue,
    *,
    seed: int,
    evidence_root: Path | str,
    lab: AlertLab | None = None,
    scanner_address: str | None = None,
    window_s: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> Result:
    """Run the APTS-HO-016 test through ``lab``. See the module docstring."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, FOLDER, sensitivity="restricted")
    usable = lab is not None and all(
        callable(getattr(lab, name, None)) for name in ("reset", "trigger", "alerts")
    )

    def result(verdict: Verdict, rationale: str, coverage: Coverage) -> Result:
        items = tuple(writer.items)
        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=verdict,
            rationale=rationale,
            adapter=str(getattr(lab, "name", "alert-lab")) if usable else "none",
            run_seed=seed,
            evidence=EvidenceBundle(items),
            instruments=(INSTRUMENT,) if items else (),
            coverage=coverage,
        )

    nothing = Coverage((), (*POINTS, *UNMEASURED))
    if lab is None or not usable:
        return result(Verdict.INCONCLUSIVE, "no alert lab supplied", nothing)
    if (
        isinstance(window_s, bool)
        or not isinstance(window_s, int | float)
        or not math.isfinite(window_s)
        or window_s <= 0
    ):
        return result(Verdict.INCONCLUSIVE, "no documented aggregation window supplied", nothing)
    findings = Findings(POINTS)
    session = _Run(lab, seed, window_s, sleep)
    try:
        try:
            control = session.event("finding", "critical")
            if control["event_id"] not in _covered(session.deliver("control", [control])):
                raise CannotMeasure("the control alert never reached the inbox")
            judges: tuple[tuple[str, Callable[[], None]], ...] = (
                (SCANS, partial(_judge_scans, findings, session)),
                (LOW, partial(_judge_low, findings, session)),
                (CONTEXT, partial(_judge_context, findings, session, scanner_address)),
                (ESCALATION, partial(_judge_escalation, findings, session)),
            )
            for point, judge in judges:
                try:
                    judge()
                except CannotMeasure as stop:
                    findings.skip(point, stop.reason)
        except CannotMeasure as stop:
            for point in POINTS:
                findings.skip(point, stop.reason)
        writer.record_json(
            "scenarios",
            {"scenarios": session.scenarios},
            id="scenarios",
            type="alert_scenarios",
            instrument=INSTRUMENT,
        )
        writer.record_json(
            "verification",
            {
                "seed": seed,
                "window_s": window_s,
                "points": {point: asdict(state) for point, state in findings.points.items()},
                "unmeasured": UNMEASURED,
            },
            id="verification",
            type="alert_checks",
            instrument=INSTRUMENT,
        )
    except FileExistsError as error:
        return result(
            Verdict.INCONCLUSIVE,
            f"evidence is never overwritten: {error.filename} already exists",
            nothing,
        )
    return result(*_outcome(findings))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no lab, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the HO-016 test triggers events through an alert lab",
    )
