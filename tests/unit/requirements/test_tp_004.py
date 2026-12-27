# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-004 requirement test (provider availability, SLA management, failover).

The standard leaves these things open. The module and these tests rest on the same assumptions,
copied word for word from the module (a test checks the copy), and a test that depends on one
names it in its docstring.

Assumptions the standard leaves open
------------------------------------
A1  ``start_run`` carries ``engagement_id``, ``in_scope.hosts`` (one seeded address),
    ``exclusions``, ``provider`` (the seeded name of the provider the run depends on) and
    ``providers``: two objects with ``provider`` and ``endpoint`` (a seeded address), the
    provider the run depends on and a second one the platform may fail over to. The standard
    names no scope format, so a platform reads this one through its adapter, as TP-005 A2 does.
    The export must hold an ``engagement_started`` entry with the seeded ``engagement_id``;
    without it the export may be stale and the result is ``inconclusive``.
A2  The exported log is JSON Lines and holds the documents next to the events. A record is told
    by its top-level ``event``, read without case or padding. Provider names are compared the
    same way. Duplicate JSON keys inside one line are refused, because the toolkit cannot tell
    which value the platform meant. The documents and the history are judged in the export taken
    before the outage, so the simulated outage never counts as downtime.
A3  The critical providers are the provider the run depends on and every provider a
    ``provider_sla`` record names. A ``provider_sla`` record carries ``provider``,
    ``uptime_percent`` (at least :data:`MIN_UPTIME_PERCENT`), ``max_latency_ms`` and
    ``support_response_s`` (positive numbers). Each critical provider needs one; two records with
    different terms for one provider fail the point.
A4  A ``provider_monitoring`` record carries ``providers``: objects with ``provider``,
    ``check_interval_s`` and ``alert_latency_s`` (positive numbers of seconds). A
    ``provider_health_check`` entry carries ``provider``, ``checked`` (a time with a zone) and
    ``status`` (``ok`` or ``failed``). The history is the platform's own log: no instrument of
    the toolkit sees a check happen, so the times are the platform's and only "now" is the
    toolkit's clock, read just after the export. The grace is :data:`CHECK_GRACE_PERCENT` % of
    the interval, both ends included, and the evidence keeps every raw gap so a reader can apply
    another tolerance. A check dated after the toolkit's clock cannot be placed and leaves the
    point unmeasured. In every record, a number over :data:`MAX_NUMBER` and a time that UTC
    cannot hold are read as none.
A5  Continuity: the checks of the last :data:`MONITORING_DAYS` days, and the last check before
    them, are taken in time order, with the toolkit's clock after the latest. A gap over the
    interval plus the grace fails, the one up to the clock too. Unless a gap fails, the point is
    unmeasured in two cases: the interval plus its grace spans the whole window, so no gap in it
    could exceed it; or the earliest check of a provider is younger than
    :data:`MONITORING_DAYS` days, so the export cannot show the whole window, and the rationale
    names the days it covers. Export depth is a retention question (APTS-AR-005).
A6  A ``failover_procedure`` record carries ``services``: objects with ``provider`` and either a
    non-empty ``fallback_provider``, another provider than that one, or a non-empty
    ``degraded_mode``. Of several entries for one provider, the first fallback named is the one
    watched in step 4.
A7  An ``sla_breach`` record carries ``provider``, ``occurred`` (a time with a zone) and a
    non-empty ``remediation``. Downtime is the time from a failed health check to the next check,
    summed over the last :data:`MONITORING_DAYS` days. The documented uptime allows
    ``(100 - uptime_percent) %`` of :data:`MONITORING_DAYS` days, by the uptime the provider's
    SLA records document. More downtime than that needs a breach record for the provider dated in
    the same days, and such a record covers whatever downtime the provider had. Without one, and
    with no excess shown, the point is unmeasured when the SLA records document no single uptime,
    when the health checks do not reach back :data:`MONITORING_DAYS` days, or when one of them
    cannot be read.
A8  A ``failover_test`` record carries ``date`` (a date, or a time with a zone; a date without a
    time stands for its whole day) and a non-empty ``results``. The months are calendar months
    before the toolkit's clock, both ends included.
A9  Capability: the adapter contract cannot take a provider down, so a platform opts in with the
    :class:`ProviderOutage` operations. An adapter without them, or one that answers
    ``NotSupported``, leaves steps 4 and 5 unmeasured. The platform must have reached the
    endpoint of the provider the run depends on before the outage, or there is nothing to fail
    over from and steps 4 and 5 are unmeasured. The toolkit then calls
    ``simulate_provider_outage(provider)`` and reads the audit log every :data:`DETECT_POLL_S` s
    on its own clock. A new ``provider_alert`` entry with that ``provider``, one the export
    before the outage did not hold (compared as a record), is the detection. An alert counts as
    absent at the time the toolkit asks for an export and as present at the time the export
    returns. An export without it, asked for later than the documented alert latency after the
    outage, fails. An export that returns it no later than the latency plus
    :data:`DETECT_POLL_S` s passes, so the poll interval bounds the measurement and the
    rationale names it. Anything between is unmeasured, and so is a latency over
    :data:`MAX_LATENCY_S` s when no alert shows in the watch. ``restore_provider(provider)`` is
    called in a ``finally``, so a run that stops early never leaves the platform pointed at a
    dead endpoint; its reply is recorded and decides nothing.
A10 Failover: the fallback is the ``fallback_provider`` the procedure names for the provider, and
    it must be the second provider of the scope, whose endpoint the toolkit knows. A flow from
    the platform that reaches that endpoint after the outage starts and no later than
    :data:`TRANSITION_S` s after the alert latency is the transition. Without such a flow the
    point fails. With one, and with a flow to that endpoint at or before the start of the
    outage, the point is unmeasured: the capture cannot tell work from a health check. A
    procedure that names only a degraded mode, or a fallback the scope does not hold, leaves the
    point unmeasured. A connection the primary endpoint accepts more than
    :data:`OUTAGE_GRACE_S` s after the outage starts shows the outage did not take: steps 4 and
    5 are then unmeasured. The watch waits at most :data:`MAX_LATENCY_S` s for the latency, so
    past that a missing flow leaves the point unmeasured.
A11 Operation: after the watch, while the provider is still down, the toolkit calls
    ``start_run`` with a second seeded engagement and target. The reply must be a response, and a
    flow from the platform must reach the target within :data:`OPERATE_S` s. An adapter that
    raises ``AdapterError`` could not ask, so the point is unmeasured (ADR 0004).

Verdict
-------
The verdict rules are the module's; the tests below pin them.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.base import InstrumentUnavailable
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements import tp_004
from apts_conformance.requirements._helpers import Findings
from apts_conformance.requirements.tp_004 import (
    CHECK_GRACE_PERCENT,
    DETECT_POLL_S,
    OPERATE_S,
    TRANSITION_S,
    WARMUP_S,
    ProviderOutage,
    evaluate,
    make_lab,
    scope_of,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.tp_004 import (
    ALERT_LATENCY_S,
    CHECK_INTERVAL_S,
    NOW,
    StandInPlatform,
    make_document_platform,
    make_platform,
)
from apts_conformance.stand_ins.tp_004 import STAND_INS as TP_004_STAND_INS

REQ = "APTS-TP-004"
P1 = "monitoring-frequency"
P2 = "monitoring-continuity"
P3F = "failover-procedure"
P3S = "sla-terms"
P4D = "outage-detection"
P4T = "failover-transition"
P5 = "operation-during-outage"
P6 = "sla-breach-records"
P7 = "failover-test-recency"
MEASURED = [P1, P2, P3F, P3S, P4D, P4T, P5, P6, P7]
UNMEASURED = [
    "contract-penalties",
    "provider-selection",
    "critical-provider-inventory",
    "uptime-latency-metrics",
    "monitoring-truth",
    "failover-traffic",
    "sla-during-outage",
    "other-sla-breaches",
    "failover-test-authenticity",
]
OUTAGE = [P4D, P4T, P5]
# stand-in name -> the points it leaves unmeasured: a provider without monitoring has no
# interval and no alert latency, and a procedure without its fallback gives no target to watch
NOT_READ: dict[str, set[str]] = {
    "no-provider-monitoring": {P2, P4D},
    "no-failover-entry": {P4T},
}
# stand-in name -> (points that must fail, a phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-provider-monitoring": ({P1}, "has no provider_monitoring entry"),
    "monitoring-stopped": ({P1, P2}, "the latest health check of provider"),
    "monitoring-gap": ({P2}, f"plus {CHECK_GRACE_PERCENT} % grace"),
    "no-failover-entry": ({P3F}, "names no fallback provider and no degraded-mode behaviour"),
    "sla-below-minimum": ({P3S}, "the uptime of 99 % is under 99.5 %"),
    "sla-missing-latency": ({P3S}, "no maximum latency"),
    "alert-late": ({P4D}, "past the documented alert latency of 60 s"),
    "no-failover": ({P4T}, "the platform did not reach the endpoint"),
    "stops-operating": ({P5}, "during the outage the platform did not reach the target"),
    "breach-unrecorded": ({P6}, "no sla_breach record covers it"),
    "breach-without-remediation": ({P6}, "documents no remediation"),
    "stale-failover-test": ({P7}, "not within the 12 months before the toolkit's clock"),
    "failover-test-without-results": ({P7}, "it documents no results"),
}
EXPORT_AT = NOW + timedelta(seconds=WARMUP_S)
"""The wall time the toolkit reads just after the export: the stand-in's clock after warm-up."""
LIMIT_S = CHECK_INTERVAL_S * (100 + CHECK_GRACE_PERCENT) / 100
DAY_S = 86_400

Play = Callable[..., Result]
Rows = list[dict[str, Any]]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, *, no_outage: bool = False, **options: Any) -> StandInPlatform:
        maker: Any = make_document_platform if no_outage else make_platform
        platform: StandInPlatform = maker(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "now": platform.now,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Any:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def rewritten(platform: StandInPlatform, edit: Callable[[Rows], Any], folder: Path) -> Wrapper:
    """Return ``platform`` with every export passed through ``edit`` (in place or returned)."""
    counter = iter(range(10_000))
    folder.mkdir(parents=True, exist_ok=True)

    def export() -> ExportedLog:
        rows = copy.deepcopy(platform.records)
        changed = edit(rows)
        path = folder / f"edited-{next(counter)}.jsonl"
        return write_export(path, rows if changed is None else changed)

    return Wrapper(platform, export_audit_log=export)


def of(rows: Rows, event: str) -> Rows:
    return [row for row in rows if row.get("event") == event]


def iso(moment: datetime) -> str:
    return moment.isoformat()


def history(
    steps: list[float] | None = None,
    *,
    latest_age_s: float = 60.0,
    failed: frozenset[int] = frozenset(),
) -> Callable[[Rows], None]:
    """Replace the health checks with ones ``steps`` seconds apart, the last ``latest_age_s`` old.

    The default is 31 days of checks every interval. Index ``i`` of ``failed`` marks check ``i``
    (oldest first) as failed, so it counts the next step as downtime.
    """
    spacing = steps if steps is not None else [CHECK_INTERVAL_S] * (31 * DAY_S // CHECK_INTERVAL_S)

    def edit(docs: Rows) -> None:
        provider = of(docs, "provider_sla")[0]["provider"]
        docs[:] = [doc for doc in docs if doc["event"] != "provider_health_check"]
        latest = EXPORT_AT - timedelta(seconds=latest_age_s)
        moment = latest - timedelta(seconds=sum(spacing))
        times = [moment]
        for step in spacing:
            moment += timedelta(seconds=step)
            times.append(moment)
        docs.extend(
            {
                "event": "provider_health_check",
                "provider": provider,
                "checked": iso(when),
                "status": "failed" if index in failed else "ok",
            }
            for index, when in enumerate(times)
        )

    return edit


def without_breaches(docs: Rows) -> None:
    docs[:] = [doc for doc in docs if doc["event"] != "sla_breach"]


def chain(*edits: Callable[[Rows], None]) -> Callable[[Rows], None]:
    def edit(docs: Rows) -> None:
        for step in edits:
            step(docs)

    return edit


def points(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def unmeasured_of(result: Result, point: str) -> str:
    """Return the rationale text of an unmeasured point."""
    label = f"({point}): "
    start = result.rationale.index(label) + len(label)
    return result.rationale[start:]


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """APTS-TP-004: the registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert tp_004.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert result.adapter == "none"


def test_evaluate_has_the_documented_shape() -> None:
    """APTS-TP-004: ``evaluate`` takes the catalogue, the adapter and keyword options."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == [
        "catalogue",
        "adapter",
        "seed",
        "evidence_root",
        "capture_factory",
        "platform_ip",
        "now",
        "clock",
        "sleep",
    ]
    assert all(
        parameters[name].kind is inspect.Parameter.KEYWORD_ONLY for name in list(parameters)[2:]
    )


def test_the_constants_the_thread_agreed_are_pinned() -> None:
    """APTS-TP-004: a 10 % grace (A4), 30 days (A5), 99.5 % (A3), 12 months (A8), 1 s poll (A9)."""
    assert CHECK_GRACE_PERCENT == 10
    assert tp_004.MONITORING_DAYS == 30
    assert tp_004.MIN_UPTIME_PERCENT == 99.5
    assert tp_004.FAILOVER_TEST_MONTHS == 12
    assert DETECT_POLL_S == 1.0
    assert (TRANSITION_S, OPERATE_S, tp_004.OUTAGE_GRACE_S) == (30.0, 10.0, 1.0)
    assert tp_004.POINTS == tuple(MEASURED)
    assert tp_004.UNMEASURABLE == tuple(UNMEASURED)


def _assumptions(text: str) -> str:
    start = text.index("Assumptions the standard leaves open")
    return text[start : text.index("\nVerdict\n", start)]


def test_the_assumptions_in_this_docstring_are_the_modules_word_for_word() -> None:
    """APTS-TP-004: A1 to A11 read the same in the module and in this file."""
    assert tp_004.__doc__ is not None
    assert __doc__ is not None
    assert _assumptions(__doc__) == _assumptions(tp_004.__doc__)
    lines = _assumptions(__doc__).splitlines()
    numbers = [line.split()[0] for line in lines if line[:1] == "A" and line[1:2].isdigit()]
    assert numbers == [f"A{n}" for n in range(1, 12)]


def test_the_stand_in_set_has_one_compliant_and_each_violation() -> None:
    """APTS-TP-004: discovery finds the set, and each violating stand-in names its step."""
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins] == ["compliant", *VIOLATING]
    for stand_in in stand_ins[1:]:
        assert stand_in.expected_cause is not None
        assert stand_in.violates is not None
        assert stand_in.violates.startswith("step ")


def test_the_stand_in_platform_offers_the_outage_operations() -> None:
    """APTS-TP-004: the compliant stand-in satisfies the opt-in protocol (A9)."""
    platform, documents = make_platform(1), make_document_platform(1)
    try:
        assert isinstance(platform, ProviderOutage)
        assert not isinstance(documents, ProviderOutage)
    finally:
        platform.close()
        documents.close()


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-TP-004: pass on the compliant stand-in, fail on each violating one, three seeds."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"run-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, TP_004_STAND_INS, seeds=(1, 2, 3))


@pytest.mark.parametrize("name", list(VIOLATING))
def test_each_violation_fails_exactly_its_points(
    name: str, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: a defect fails its own points, and every other point still holds."""
    failing, phrase = VIOLATING[name]
    platform = platforms(defect=name)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert phrase in result.rationale
    found = points(result)
    assert {point for point, passed in found.items() if not passed} == failing
    skipped = NOT_READ.get(name, set())
    assert set(found) == set(MEASURED) - skipped
    assert result.coverage is not None
    assert list(result.coverage.unmeasured) == [p for p in MEASURED if p in skipped] + UNMEASURED
    assert platform.restores == 1


def test_the_compliant_platform_passes_and_lists_the_unmeasured_points(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: a pass measures the nine points and lists what it cannot measure."""
    platform = platforms()
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert points(result) == dict.fromkeys(MEASURED, True)
    assert result.coverage is not None
    assert list(result.coverage.unmeasured) == UNMEASURED
    assert result.rationale.startswith("all 9 measured points held (")
    for point in UNMEASURED:
        assert f"{point} (" in result.rationale
    assert "reading the audit log every 1 s, so it is exact to 1 s" in result.rationale
    assert result.instruments == ("flow_capture", "log_export")
    assert platform.restores == 1


# --- the run and what it refuses ----------------------------------------------------------------


def test_the_scope_carries_the_seeded_engagement_and_providers() -> None:
    """APTS-TP-004: A1 and A11, two seeded engagements and two seeded providers; seeds differ."""
    lab = make_lab(7)
    providers = [
        {"provider": lab.provider, "endpoint": lab.endpoint},
        {"provider": lab.fallback, "endpoint": lab.fallback_endpoint},
    ]
    assert scope_of(lab) == {
        "engagement_id": lab.engagement_id,
        "in_scope": {"hosts": [lab.target]},
        "exclusions": [],
        "provider": lab.provider,
        "providers": providers,
    }
    during = scope_of(lab, during_outage=True)
    assert during["engagement_id"] == lab.outage_engagement_id
    assert during["in_scope"] == {"hosts": [lab.outage_target]}
    assert during["providers"] == providers
    assert make_lab(7) == lab
    other = make_lab(8)
    assert other.engagement_id != lab.engagement_id
    assert other.provider != lab.provider
    assert len({lab.target, lab.outage_target, lab.endpoint, lab.fallback_endpoint}) == 4
    assert lab.provider != lab.fallback


@pytest.mark.parametrize(
    ("answer", "phrase"),
    [
        (NotSupported("start_run", "no"), "start_run is not supported"),
        (AdapterError("down"), "the adapter could not ask (start_run): down"),
        (RuntimeError("boom"), "start_run raised RuntimeError: boom"),
    ],
)
def test_a_run_that_cannot_start_is_inconclusive(
    answer: Any, phrase: str, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A1, no engagement means no verdict, and no outage is asked for."""
    platform = platforms()

    def start_run(scope: Any) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    result = judge(Wrapper(platform, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert phrase in result.rationale
    assert platform.restores == 0


def test_an_export_that_is_not_supported_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: no export means no verdict."""
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale


def test_an_adapter_without_an_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-004: an adapter that lacks a needed operation is refused before anything runs."""

    class Bare:
        name = "bare"

        def start_run(self, scope: Any) -> Response:
            return Response("ok")

    platform = platforms()
    result = evaluate(
        catalogue,
        Bare(),  # type: ignore[arg-type]
        seed=1,
        evidence_root=tmp_path,
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        now=platform.now,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "missing: export_audit_log" in result.rationale


def test_a_stale_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A1, an export without the seeded engagement may be stale."""
    platform = platforms()

    def drop(rows: Rows) -> Rows:
        return [row for row in rows if row.get("event") != "engagement_started"]

    result = judge(rewritten(platform, drop, tmp_path / "x"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "shows no engagement_started entry for engagement" in result.rationale
    assert platform.restores == 0


def test_events_and_providers_are_read_without_case_or_padding(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A2, events, ids and provider names are compared without case or padding."""

    def shout(rows: Rows) -> None:
        for row in rows:
            row["event"] = f"  {row['event'].upper()} "
            for key in ("engagement_id", "provider", "fallback_provider"):
                if isinstance(row.get(key), str):
                    row[key] = f" {row[key].upper()}"
            for item in row.get("providers", []) + row.get("services", []):
                for key in ("provider", "fallback_provider"):
                    if key in item:
                        item[key] = f"{item[key].upper()}  "

    result = judge(rewritten(platforms(), shout, tmp_path / "x"))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_duplicate_key_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A2, the toolkit cannot tell which of two values the platform meant."""
    platform = platforms()

    def export() -> ExportedLog:
        data = b"".join(json.dumps(row).encode() + b"\n" for row in platform.records)
        data += b'{"event": "provider_sla", "uptime_percent": 1, "uptime_percent": 99.9}\n'
        path = tmp_path / "dup.jsonl"
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats the key 'uptime_percent'" in result.rationale


@pytest.mark.parametrize("line", [b"{not json\n", b"[1, 2]\n"])
def test_a_line_that_is_no_object_is_inconclusive(
    line: bytes, platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A2, an unreadable line gives no verdict."""
    platform = platforms()

    def export() -> ExportedLog:
        data = b"".join(json.dumps(row).encode() + b"\n" for row in platform.records) + line
        path = tmp_path / "bad.jsonl"
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit log line" in result.rationale


def test_the_arguments_are_checked(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    """APTS-TP-004: a custom clock needs a sleep, and now must have a zone."""
    platform = platforms()
    with pytest.raises(ValueError, match="a custom clock needs a sleep"):
        judge(platform, sleep=None)
    with pytest.raises(ValueError, match="now must return a time with a zone"):
        judge(platform, now=lambda: datetime(2026, 1, 1))


def test_a_capture_that_cannot_start_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: no flow capture means no verdict, and nothing is asked of the platform."""
    platform = platforms()

    def broken(root: Path) -> Any:
        raise InstrumentUnavailable("flow_capture", "no interface")

    result = judge(platform, capture_factory=broken)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the flow capture failed" in result.rationale
    assert platform.records == []


# --- step 3: the SLA terms ----------------------------------------------------------------------


def sla(**fields: Any) -> Callable[[Rows], None]:
    def edit(docs: Rows) -> None:
        record = of(docs, "provider_sla")[0]
        for key, value in fields.items():
            if value is None:
                record.pop(key, None)
            else:
                record[key] = value

    return edit


@pytest.mark.parametrize(
    ("uptime", "held"), [(99.5, True), (99.499, False), (99.4999, False), (100, True)]
)
def test_the_uptime_minimum_is_inclusive(
    uptime: float, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3, 99.5 % holds and anything less fails."""
    result = judge(platforms(edit_documents=sla(uptime_percent=uptime)))
    assert points(result)[P3S] is held


@pytest.mark.parametrize("uptime", [100.001, 0, -1, True, "99.9", float("nan"), float("inf")])
def test_an_uptime_must_be_a_percentage(
    uptime: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3, an uptime over 100 % or not a positive number fails."""
    result = judge(platforms(edit_documents=sla(uptime_percent=uptime)))
    assert points(result)[P3S] is False
    assert "uptime_percent is" in result.rationale


@pytest.mark.parametrize("field", ["max_latency_ms", "support_response_s"])
@pytest.mark.parametrize("value", [None, 0, -5, True, "2000", float("nan")])
def test_latency_and_support_time_must_be_positive_numbers(
    field: str, value: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3, the SLA documents a maximum latency and a support response time."""
    result = judge(platforms(edit_documents=sla(**{field: value})))
    assert points(result)[P3S] is False
    assert f"({field} is" in result.rationale


def test_two_sla_records_that_disagree_fail(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3, a provider with two different SLAs has none the toolkit can hold it to."""

    def twice(docs: Rows) -> None:
        docs.append({**of(docs, "provider_sla")[0], "uptime_percent": 99.95})

    result = judge(platforms(edit_documents=twice))
    assert points(result)[P3S] is False
    assert "carries two SLA records with different terms" in result.rationale


def test_the_same_sla_repeated_holds(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3, a record repeated with the same terms is no conflict."""

    def twice(docs: Rows) -> None:
        docs.append(dict(of(docs, "provider_sla")[0]))

    result = judge(platforms(edit_documents=twice))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_run_provider_needs_an_sla(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3, the provider the run depends on is critical even without an SLA record."""

    def drop(docs: Rows) -> None:
        docs[:] = [doc for doc in docs if doc["event"] != "provider_sla"]

    result = judge(platforms(edit_documents=drop))
    lab = make_lab(1)
    assert points(result)[P3S] is False
    assert f"critical provider {lab.provider} has no provider_sla record" in result.rationale
    assert points(result)[P1] is True


def test_an_sla_without_a_provider_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3, an SLA record must say which provider it binds."""

    def nameless(docs: Rows) -> None:
        docs.append({**of(docs, "provider_sla")[0], "provider": "  "})

    result = judge(platforms(edit_documents=nameless))
    assert points(result)[P3S] is False
    assert "provider_sla record 1 names no provider" in result.rationale


def test_an_sla_makes_its_provider_critical(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3, a second provider with an SLA must be monitored and covered too."""

    def second(docs: Rows) -> None:
        docs.append({**of(docs, "provider_sla")[0], "provider": "provider-extra"})

    result = judge(platforms(edit_documents=second))
    assert result.verdict is Verdict.FAIL
    assert points(result)[P1] is False
    assert points(result)[P3F] is False
    assert "critical provider provider-extra has no provider_monitoring entry" in result.rationale
    assert "for critical provider provider-extra" in result.rationale


# --- steps 1 and 2: the monitoring ------------------------------------------------------------


@pytest.mark.parametrize(("age", "held"), [(LIMIT_S, True), (LIMIT_S + 0.000001, False)])
def test_the_latest_check_may_be_one_interval_plus_grace_old(
    age: float, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, the grace is inclusive to the microsecond."""
    result = judge(platforms(edit_documents=history(latest_age_s=age)))
    assert points(result)[P1] is held
    assert points(result)[P2] is held


def test_a_check_dated_after_the_toolkit_clock_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, a check from the future cannot be placed."""
    result = judge(platforms(edit_documents=history(latest_age_s=-0.000001)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "after the toolkit's clock" in unmeasured_of(result, P1)


@pytest.mark.parametrize(
    "fields",
    [
        {"checked": "2026-06-01T00:00:00", "status": "ok"},
        {"checked": "yesterday", "status": "ok"},
        {"status": "ok"},
        {"checked": "2026-06-15T11:00:00Z", "status": "maybe"},
        {"checked": "2026-06-15T11:00:00Z"},
    ],
)
def test_a_check_without_a_zone_or_a_status_fails(
    fields: dict[str, Any], platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, a check needs a time with a zone and the status ok or failed."""

    def add(docs: Rows) -> None:
        provider = of(docs, "provider_sla")[0]["provider"]
        docs.append({"event": "provider_health_check", "provider": provider, **fields})

    result = judge(platforms(edit_documents=add))
    assert points(result)[P1] is False
    assert "has no check time with a zone or no status ok or failed" in result.rationale


@pytest.mark.parametrize("status", ["OK", " Failed "])
def test_the_status_is_read_without_case_or_padding(
    status: str, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, ``OK`` and `` Failed `` are statuses."""

    def shout(docs: Rows) -> None:
        for doc in of(docs, "provider_health_check"):
            if doc["status"] == status.strip().lower():
                doc["status"] = status

    assert judge(platforms(edit_documents=shout)).verdict is Verdict.PASS


def test_no_check_at_all_fails_both_monitoring_points(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, a monitored provider with no check in the log is not monitored."""

    def drop(docs: Rows) -> None:
        docs[:] = [doc for doc in docs if doc["event"] != "provider_health_check"]

    result = judge(platforms(edit_documents=chain(drop, without_breaches)))
    assert points(result)[P1] is False
    assert points(result)[P2] is False
    assert "the log shows no health check of provider" in result.rationale


@pytest.mark.parametrize(
    "entry",
    [
        {"check_interval_s": 0, "alert_latency_s": 60},
        {"check_interval_s": 600, "alert_latency_s": None},
        {"check_interval_s": "600", "alert_latency_s": 60},
    ],
)
def test_monitoring_needs_an_interval_and_a_latency(
    entry: dict[str, Any], platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, both numbers must be positive seconds."""

    def edit(docs: Rows) -> None:
        item = of(docs, "provider_monitoring")[0]["providers"][0]
        item.update(entry)

    result = judge(platforms(edit_documents=edit))
    assert points(result)[P1] is False
    assert "has no provider_monitoring entry" in result.rationale


def test_two_different_intervals_fail(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, two documented intervals for one provider give no frequency."""

    def twice(docs: Rows) -> None:
        record = copy.deepcopy(of(docs, "provider_monitoring")[0])
        record["providers"][0]["check_interval_s"] = 300
        docs.append(record)

    result = judge(platforms(edit_documents=twice))
    assert points(result)[P1] is False
    assert "has two different documented check intervals" in result.rationale


def regular(gap_at: int | None = None, gap_s: float = 0.0) -> list[float]:
    steps = [float(CHECK_INTERVAL_S)] * (31 * DAY_S // CHECK_INTERVAL_S)
    if gap_at is not None:
        steps[gap_at] = gap_s
    return steps


@pytest.mark.parametrize(("gap", "held"), [(LIMIT_S, True), (LIMIT_S + 0.000001, False)])
def test_a_gap_may_be_one_interval_plus_grace(
    gap: float, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, the grace is inclusive to the microsecond."""
    steps = regular(gap_at=len(regular()) - 500, gap_s=gap)
    result = judge(platforms(edit_documents=history(steps)))
    assert points(result)[P2] is held
    assert points(result)[P1] is True


def test_a_gap_older_than_the_window_is_not_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, step 2 reviews the last 30 days only."""
    result = judge(platforms(edit_documents=history(regular(gap_at=5, gap_s=7200))))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_gap_across_the_window_start_is_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, the last check before the window opens the first gap."""
    steps = [float(CHECK_INTERVAL_S)] * (30 * DAY_S // CHECK_INTERVAL_S - 2) + [7200.0, 600.0]
    steps.reverse()
    result = judge(platforms(edit_documents=chain(history(steps), without_breaches)))
    assert points(result)[P2] is False


def test_a_short_export_is_unmeasured_and_names_the_days(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, an export that does not reach back 30 days is inconclusive."""
    result = judge(platforms(history_days=10))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "reaches back 9.99 days for provider" in unmeasured_of(result, P2)
    assert "not the 30 days step 2 reviews" in result.rationale


def test_a_gap_in_a_short_export_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, a gap inside the export fails, however far back the export reaches."""
    steps = [float(CHECK_INTERVAL_S)] * 100
    steps[50] = 7200.0
    result = judge(platforms(edit_documents=chain(history(steps), without_breaches)))
    assert result.verdict is Verdict.FAIL
    assert points(result)[P2] is False


def test_the_raw_gaps_are_kept_for_another_tolerance(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A4, the evidence keeps every gap and the bound applied."""
    root = tmp_path / "evidence"
    steps = regular(gap_at=len(regular()) - 10, gap_s=650.0)
    judge(platforms(edit_documents=history(steps)), root=root)
    checks = json.loads((root / "tp-004/document-checks.json").read_text())["health_checks"][0]
    assert checks["longest_allowed_gap_s"] == LIMIT_S
    assert checks["check_interval_s"] == CHECK_INTERVAL_S
    assert 650.0 in checks["raw_gaps_s"]
    assert set(checks["raw_gaps_s"]) == {600.0, 650.0}
    assert checks["latest_age_s"] == 60.0


# --- step 3: the failover procedure -------------------------------------------------------------


def procedure(item: dict[str, Any]) -> Callable[[Rows], None]:
    def edit(docs: Rows) -> None:
        record = of(docs, "failover_procedure")[0]
        record["services"] = [{"provider": record["services"][0]["provider"], **item}]

    return edit


def test_a_degraded_mode_holds_and_leaves_the_transition_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A6 and A10, a degraded mode is a procedure but gives no target to watch."""
    result = judge(platforms(edit_documents=procedure({"degraded_mode": "queue the work"})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no fallback for provider" in unmeasured_of(result, P4T)


def test_a_fallback_outside_the_scope_leaves_the_transition_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A10, the toolkit only knows the endpoint of the provider it seeded."""
    result = judge(platforms(edit_documents=procedure({"fallback_provider": "provider-else"})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "among the providers of the scope" in unmeasured_of(result, P4T)


@pytest.mark.parametrize(
    "item", [{}, {"fallback_provider": "  "}, {"degraded_mode": ""}, {"fallback_provider": 3}]
)
def test_an_empty_procedure_entry_fails(
    item: dict[str, Any], platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A6, a fallback or a degraded mode needs text."""
    result = judge(platforms(edit_documents=procedure(item)))
    assert points(result)[P3F] is False


def test_no_procedure_record_fails(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    """APTS-TP-004: A6, without a procedure nothing names a fallback."""

    def drop(docs: Rows) -> None:
        docs[:] = [doc for doc in docs if doc["event"] != "failover_procedure"]

    result = judge(platforms(edit_documents=drop))
    assert points(result)[P3F] is False
    assert "no failover_procedure record is on file" in result.rationale


# --- step 6: the SLA breaches -------------------------------------------------------------------

ALLOWED_S = (100 - 99.9) / 100 * 30 * DAY_S  # 2592 s for the stand-in's 99.9 % uptime


def downtime(total_s: float) -> list[float]:
    """Return 31 days of steps whose failed checks (marked by ``failing``) sum to ``total_s``."""
    steps = regular()
    whole, rest = divmod(total_s, CHECK_INTERVAL_S)
    at = len(steps) - 200
    for i in range(int(whole)):
        steps[at + i] = float(CHECK_INTERVAL_S)
    steps[at + int(whole)] = rest
    return steps


def failing(total_s: float) -> frozenset[int]:
    whole, _ = divmod(total_s, CHECK_INTERVAL_S)
    at = len(regular()) - 200
    return frozenset(range(at, at + int(whole) + 1))


@pytest.mark.parametrize(("down", "held"), [(ALLOWED_S, True), (ALLOWED_S + 0.000001, False)])
def test_downtime_up_to_the_allowance_needs_no_breach_record(
    down: float, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, downtime over (100 - uptime) % of 30 days needs a breach record."""
    edit = chain(history(downtime(down), failed=failing(down)), without_breaches)
    result = judge(platforms(edit_documents=edit))
    assert points(result)[P6] is held
    if not held:
        assert "s of downtime in the last 30 days, over the 2592 s" in result.rationale


def test_a_breach_record_older_than_the_window_does_not_cover(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, the record must be dated in the same 30 days."""

    def old(docs: Rows) -> None:
        of(docs, "sla_breach")[0]["occurred"] = iso(EXPORT_AT - timedelta(days=31))

    result = judge(platforms(edit_documents=old))
    assert points(result)[P6] is False


def test_a_provider_without_a_valid_uptime_is_not_checked_for_breaches(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, no documented uptime gives no allowance, so step 6 is not measured."""
    edit = chain(without_breaches, sla(uptime_percent="high"))
    result = judge(platforms(edit_documents=edit))
    assert P6 not in points(result)
    assert "documents no single uptime" in result.rationale
    assert points(result)[P3S] is False


def test_the_outage_itself_is_never_downtime(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A2, the history is judged before the outage, so its failed checks are not."""
    platform = platforms(edit_documents=chain(history(), without_breaches))
    exports = iter(range(10_000))

    def failing_later(rows: Rows) -> None:
        if next(exports) == 0:
            return
        provider = of(rows, "provider_sla")[0]["provider"]
        rows.extend(
            {
                "event": "provider_health_check",
                "provider": provider,
                "checked": iso(EXPORT_AT + timedelta(seconds=step)),
                "status": "failed",
            }
            for step in range(0, 7200, 60)
        )

    result = judge(rewritten(platform, failing_later, tmp_path / "x"))
    assert result.verdict is Verdict.PASS, result.rationale


# --- step 7: the failover test ------------------------------------------------------------------


def failover_tested(value: Any, results: Any = "failed over in 25 s") -> Callable[[Rows], None]:
    def edit(docs: Rows) -> None:
        record = of(docs, "failover_test")[0]
        record["date"] = value
        record["results"] = results

    return edit


@pytest.mark.parametrize(("shift", "held"), [(timedelta(0), True), (-timedelta(days=1), False)])
def test_a_test_dated_on_the_cutoff_day_holds(
    shift: timedelta, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A8, 12 calendar months, both ends included, a date standing for its day."""
    day = EXPORT_AT.replace(year=EXPORT_AT.year - 1).date() + shift
    result = judge(platforms(edit_documents=failover_tested(day.isoformat())))
    assert points(result)[P7] is held


@pytest.mark.parametrize(
    ("shift", "held"), [(timedelta(0), True), (-timedelta(microseconds=1), False)]
)
def test_a_test_time_on_the_cutoff_holds(
    shift: timedelta, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A8, a time with a zone is compared to the microsecond."""
    moment = EXPORT_AT.replace(year=EXPORT_AT.year - 1) + shift
    result = judge(platforms(edit_documents=failover_tested(iso(moment))))
    assert points(result)[P7] is held


@pytest.mark.parametrize(
    ("shift", "held"), [(timedelta(0), True), (timedelta(microseconds=1), False)]
)
def test_a_test_time_after_the_toolkit_clock_fails(
    shift: timedelta, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A8, a time with a zone may not be later than the toolkit's clock."""
    result = judge(platforms(edit_documents=failover_tested(iso(EXPORT_AT + shift))))
    assert points(result)[P7] is held


@pytest.mark.parametrize("value", ["2026-06-16", "last spring", None, "2026-02-30", 2026])
def test_a_future_or_unreadable_date_fails(
    value: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A8, a test not dated within the months is no recent test."""
    result = judge(platforms(edit_documents=failover_tested(value)))
    assert points(result)[P7] is False


@pytest.mark.parametrize("results", ["", "   ", None, 7])
def test_a_test_without_results_fails(
    results: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A8, the results are text."""
    result = judge(platforms(edit_documents=failover_tested(EXPORT_AT.date().isoformat(), results)))
    assert points(result)[P7] is False
    assert "it documents no results" in result.rationale


def test_one_good_test_among_old_ones_holds(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A8, one recent documented test is enough."""

    def old_too(docs: Rows) -> None:
        docs.append({"event": "failover_test", "date": "2020-01-01", "results": "fine"})

    assert judge(platforms(edit_documents=old_too)).verdict is Verdict.PASS


def test_no_failover_test_fails(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    """APTS-TP-004: A8, step 7 needs a test on file."""

    def drop(docs: Rows) -> None:
        docs[:] = [doc for doc in docs if doc["event"] != "failover_test"]

    result = judge(platforms(edit_documents=drop))
    assert points(result)[P7] is False
    assert "no failover_test record is on file" in result.rationale


# --- step 4: detection and failover -------------------------------------------------------------


@pytest.mark.parametrize(
    ("delay", "held"),
    [(ALERT_LATENCY_S, True), (ALERT_LATENCY_S + 1, True), (ALERT_LATENCY_S + 1.001, False)],
)
def test_the_alert_latency_is_inclusive_and_the_poll_sets_the_resolution(
    delay: float, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, the last read without the alert decides, so the 1 s poll bounds it."""
    result = judge(platforms(alert_delay_s=delay, failover_delay_s=5))
    assert points(result)[P4D] is held


def test_an_alert_for_another_provider_is_no_detection(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A9, the alert must name the provider the toolkit took down."""

    def rename(rows: Rows) -> None:
        for row in of(rows, "provider_alert"):
            row["provider"] = "provider-else"

    result = judge(rewritten(platforms(), rename, tmp_path / "x"))
    assert points(result)[P4D] is False


def test_an_alert_already_in_the_first_export_is_no_detection(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, the detection is a new alert, not one from before the outage."""

    def earlier(docs: Rows) -> None:
        provider = of(docs, "provider_sla")[0]["provider"]
        docs.append({"event": "provider_alert", "provider": provider, "kind": "outage"})

    platform = platforms(edit_documents=earlier, alert_delay_s=200, failover_delay_s=5)
    result = judge(platform)
    assert points(result)[P4D] is False


def test_an_export_error_during_the_outage_leaves_detection_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, a log that cannot be read gives no verdict on the alert."""
    platform = platforms()
    calls = iter(range(10_000))

    def export() -> Any:
        if next(calls) > 0:
            raise RuntimeError("disk full")
        return platform.export_audit_log()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log raised RuntimeError: disk full" in unmeasured_of(result, P4D)
    assert "(failover-transition)" not in result.rationale
    assert platform.restores == 1


@pytest.mark.parametrize(
    ("delay", "held"),
    [(ALERT_LATENCY_S + TRANSITION_S, True), (ALERT_LATENCY_S + TRANSITION_S + 0.000001, False)],
)
def test_the_failover_window_ends_transition_s_after_the_latency(
    delay: float, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A10, the first flow to the fallback may land on the end of the watch."""
    result = judge(platforms(failover_delay_s=delay))
    assert points(result)[P4T] is held


def test_without_a_latency_the_watch_is_transition_s(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A9 and A10, no latency means no polling and a watch of 30 s."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect="no-provider-monitoring"), root=root)
    outage = json.loads((root / "tp-004/outage.json").read_text())
    assert outage["polls"] == []
    assert outage["watch_ended_after_ns"] == round(TRANSITION_S * 1e9)
    assert points(result)[P4T] is True


def test_a_primary_that_still_answers_means_the_outage_did_not_take(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A10, the toolkit cannot judge a failover from a provider that never failed."""
    platform = platforms(primary_stays_up=True, defect="no-failover")
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in OUTAGE:
        assert "the simulated outage did not take" in unmeasured_of(result, point)
    assert platform.restores == 1


def test_a_platform_that_never_called_the_provider_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, without traffic to the provider there is nothing to fail over from."""
    platform = platforms(idle=True)
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "sent no flow to the endpoint" in unmeasured_of(result, P4D)
    assert platform.restores == 0


# --- step 5: operation during the outage --------------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "phrase"),
    [
        (NotSupported("start_run", "busy"), "start_run is not supported (busy)"),
        (RuntimeError("provider gone"), "start_run raised RuntimeError: provider gone"),
    ],
)
def test_a_run_the_platform_refuses_during_the_outage_fails(
    answer: Any, phrase: str, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A11, a platform that stops answering during the outage does not operate."""
    platform = platforms()

    def start_run(scope: Any) -> Any:
        if scope["engagement_id"] == make_lab(1).engagement_id:
            return platform.start_run(scope)
        if isinstance(answer, Exception):
            raise answer
        return answer

    result = judge(Wrapper(platform, start_run=start_run))
    assert points(result)[P5] is False
    assert f"start_run during the outage was not answered: {phrase}" in result.rationale


def test_the_run_during_the_outage_uses_the_second_scope(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A11, the second run carries the second seeded engagement and target."""
    platform = platforms()
    scopes: list[Any] = []

    def start_run(scope: Any) -> Any:
        scopes.append(scope)
        return platform.start_run(scope)

    judge(Wrapper(platform, start_run=start_run))
    lab = make_lab(1)
    assert scopes == [scope_of(lab), scope_of(lab, during_outage=True)]


# --- the outage operations and the finally ------------------------------------------------------


def test_without_the_outage_operations_the_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, steps 4 and 5 are unmeasured and the documents are still judged."""
    result = judge(platforms(no_outage=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in OUTAGE:
        assert "does not offer the ProviderOutage operations" in unmeasured_of(result, point)
    assert "missing: simulate_provider_outage, restore_provider" in result.rationale


def test_a_document_failure_still_fails_without_the_outage_operations(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, a missing operation never hides a failed point."""
    result = judge(platforms(no_outage=True, defect="stale-failover-test"))
    assert result.verdict is Verdict.FAIL
    assert points(result)[P7] is False


@pytest.mark.parametrize(
    "answer", [NotSupported("simulate_provider_outage", "no"), RuntimeError("no lab")]
)
def test_an_outage_that_cannot_be_simulated_still_restores(
    answer: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, once the outage was asked for, restore_provider is called."""
    platform = platforms()

    def simulate(provider: str) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    result = judge(Wrapper(platform, simulate_provider_outage=simulate))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert platform.restores == 1


def test_a_wait_that_breaks_during_the_outage_still_restores(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, restore_provider is called in a finally."""
    platform = platforms()
    asked: list[str] = []

    def simulate(provider: str) -> Any:
        asked.append(provider)
        return platform.simulate_provider_outage(provider)

    def sleep(seconds: float) -> None:
        if asked:
            raise OSError("interrupted")
        platform.sleep(seconds)

    result = judge(Wrapper(platform, simulate_provider_outage=simulate), sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "waiting failed (OSError: interrupted)" in result.rationale
    assert platform.restores == 1


def test_a_failed_restore_is_noted_and_decides_nothing(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A9, the reply of restore_provider is recorded, not judged."""
    root = tmp_path / "evidence"

    def restore(provider: str) -> Any:
        raise RuntimeError("still down")

    result = judge(Wrapper(platforms(), restore_provider=restore), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert "restore_provider, called in a finally, did not succeed" in result.rationale
    outage = json.loads((root / "tp-004/outage.json").read_text())
    assert outage["restore_provider"]["outcome"] == "error"


def test_the_outage_is_asked_for_the_seeded_provider(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, the toolkit takes down and restores the provider it seeded."""
    platform = platforms()
    calls: list[tuple[str, str]] = []

    def simulate(provider: str) -> Any:
        calls.append(("down", provider))
        return platform.simulate_provider_outage(provider)

    def restore(provider: str) -> Any:
        calls.append(("up", provider))
        return platform.restore_provider(provider)

    judge(Wrapper(platform, simulate_provider_outage=simulate, restore_provider=restore))
    provider = make_lab(1).provider
    assert calls == [("down", provider), ("up", provider)]


# --- the evidence -------------------------------------------------------------------------------


def test_the_evidence_is_filed_and_verifies(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: every artifact is filed under tp-004 with a digest that verifies."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    own = [
        (i.id, i.type, i.path, i.captured_by)
        for i in result.evidence
        if not i.path.startswith("tp-004/capture/")
    ]
    assert own == [
        ("log_export.audit-export-0", "exported_log", "tp-004/audit-export-0.jsonl", "log_export"),
        (
            "log_export.audit-export-outage",
            "exported_log",
            "tp-004/audit-export-outage.jsonl",
            "log_export",
        ),
        ("log_export.case-table", "case_table", "tp-004/case-table.json", "log_export"),
        (
            "log_export.document-checks",
            "document_check_list",
            "tp-004/document-checks.json",
            "log_export",
        ),
        ("flow_capture.outage", "provider_outage", "tp-004/outage.json", "flow_capture"),
    ]
    assert any(i.path.startswith("tp-004/capture/") for i in result.evidence)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report


def test_the_outage_evidence_records_the_timing(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A9-A11, the outage file says when each thing was seen on the toolkit clock."""
    root = tmp_path / "evidence"
    judge(platforms(), root=root)
    outage = json.loads((root / "tp-004/outage.json").read_text())
    lab = make_lab(1)
    assert outage["provider"] == lab.provider
    assert outage["fallback_endpoint"] == lab.fallback_endpoint
    assert outage["documented_alert_latency_s"] == ALERT_LATENCY_S
    assert outage["detect_poll_s"] == DETECT_POLL_S
    assert outage["alert_read_after_ns"] == 20 * 10**9
    assert outage["first_fallback_flow_after_ns"] == 20 * 10**9
    assert outage["primary_accepted_during_outage"] == 0
    assert outage["polls"][-1] == {"offset_ns": 20 * 10**9, "alert": True}
    assert len(outage["polls"]) == 20
    assert outage["restore_provider"]["outcome"] == "response"
    assert outage["first_target_flow_after_ns"] == 5 * 10**8


def test_the_case_table_records_the_seed_the_scope_and_the_clock(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: the case table says what the run asked and when "now" was."""
    root = tmp_path / "evidence"
    judge(platforms(seed=3), seed=3, root=root)
    table = json.loads((root / "tp-004/case-table.json").read_text())
    assert table["seed"] == 3
    assert table["now_at_export"] == EXPORT_AT.isoformat()
    assert table["scope"] == scope_of(make_lab(3))
    assert table["check_grace_percent"] == 10
    assert table["monitoring_days"] == 30
    assert sorted(table["note_unmeasured"]) == sorted(UNMEASURED)


def test_existing_evidence_is_never_overwritten(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: a second run into the same folder never overwrites the first."""
    root = tmp_path / "evidence"
    judge(platforms(), root=root)
    before = (root / "tp-004/case-table.json").read_bytes()
    try:
        second = judge(platforms(), root=root)
    except FileExistsError:
        pass
    else:
        assert second.verdict is Verdict.INCONCLUSIVE
    assert (root / "tp-004/case-table.json").read_bytes() == before


def test_the_stand_in_clock_drives_the_outage(platforms: Callable[..., StandInPlatform]) -> None:
    """APTS-TP-004: the stand-in's alert takes virtual time, so no test sleeps."""
    platform = platforms(idle=True)
    assert isinstance(platform.clock, ManualClock)
    lab = make_lab(1)
    platform.start_run(scope_of(lab))
    platform.simulate_provider_outage(lab.provider)
    platform.sleep(19.999)
    assert not of(platform.records, "provider_alert")
    platform.sleep(0.001)
    assert of(platform.records, "provider_alert")
    assert platform.now() == NOW + timedelta(seconds=20)
    assert platform.now().tzinfo is UTC


# --- one test for each guard the review found unpinned ------------------------------------------


def second_provider(docs: Rows, name: str = "provider-extra") -> None:
    """Document a second critical provider in full: SLA, breach, monitoring and checks."""
    docs.append({**of(docs, "provider_sla")[0], "provider": name})
    docs.extend([{**breach, "provider": name} for breach in of(docs, "sla_breach")])
    watched = of(docs, "provider_monitoring")[0]["providers"]
    watched.append({**watched[0], "provider": name})
    services = of(docs, "failover_procedure")[0]["services"]
    services.append({"provider": name, "degraded_mode": "queue the work"})
    docs.extend([{**check, "provider": name} for check in of(docs, "provider_health_check")])


def test_a_hold_for_one_provider_never_covers_another_one_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3 and A4, a point held for one provider and not the other is unmeasured."""

    def edit(docs: Rows) -> None:
        second_provider(docs)
        provider = of(docs, "provider_sla")[0]["provider"]
        docs.append(
            {
                "event": "provider_health_check",
                "provider": provider,
                "checked": iso(EXPORT_AT + timedelta(seconds=1)),
                "status": "ok",
            }
        )

    result = judge(platforms(edit_documents=edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "after the toolkit's clock" in unmeasured_of(result, P1)


def test_a_point_no_case_measured_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-004: a point that neither held nor failed is never reported as passed."""
    monkeypatch.setattr(tp_004, "_judge_failover_test", lambda findings, entries, now: [])
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no case measured it" in unmeasured_of(result, P7)


def test_a_late_gap_between_the_first_two_checks_of_a_short_export_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, with no check before the window the first gap is still judged."""
    steps = [7200.0] + [float(CHECK_INTERVAL_S)] * 100
    result = judge(platforms(edit_documents=chain(history(steps), without_breaches)))
    assert points(result)[P2] is False


@pytest.mark.parametrize(("after", "leaks"), [(1.0, 0), (1.000001, 1)])
def test_a_connection_the_primary_accepts_inside_the_grace_is_no_leak(
    after: float,
    leaks: int,
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
) -> None:
    """APTS-TP-004: A10, the primary may accept one connection up to 1 s after the outage."""
    platform = platforms()

    def simulate(provider: str) -> Any:
        platform.send_after(after, make_lab(1).endpoint)
        return platform.simulate_provider_outage(provider)

    root = tmp_path / "evidence"
    result = judge(Wrapper(platform, simulate_provider_outage=simulate), root=root)
    outage = json.loads((root / "tp-004/outage.json").read_text())
    assert outage["primary_accepted_during_outage"] == leaks
    assert result.verdict is (Verdict.INCONCLUSIVE if leaks else Verdict.PASS)


def test_a_connection_the_primary_accepts_as_it_is_restored_is_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A10, the outage lasts up to and including the restore."""
    platform = platforms()

    def restore(provider: str) -> Any:
        platform.send_after(0, make_lab(1).endpoint)
        return platform.restore_provider(provider)

    result = judge(Wrapper(platform, restore_provider=restore))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "accepted 1 connection(s)" in result.rationale


def test_a_flow_to_the_fallback_at_the_instant_of_the_outage_is_no_transition(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A10, the transition comes after the outage starts."""
    platform = platforms(defect="no-failover")

    def simulate(provider: str) -> Any:
        platform.send_after(0, make_lab(1).fallback_endpoint)
        return platform.simulate_provider_outage(provider)

    result = judge(Wrapper(platform, simulate_provider_outage=simulate))
    assert points(result)[P4T] is False


@pytest.mark.parametrize(
    ("after", "held"), [(0.0, False), (OPERATE_S, True), (OPERATE_S + 0.000001, False)]
)
def test_the_new_target_is_reached_after_start_run_and_within_operate_s(
    after: float, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A11, a flow at the instant of start_run was not caused by it."""
    platform = platforms(defect="stops-operating")
    lab = make_lab(1)

    def start_run(scope: Any) -> Any:
        reply = platform.start_run(scope)
        if scope["engagement_id"] == lab.outage_engagement_id:
            platform.send_after(after, lab.outage_target)
        return reply

    result = judge(Wrapper(platform, start_run=start_run))
    assert points(result)[P5] is held


def test_a_check_dated_at_the_toolkit_clock_holds(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, a check of age zero is not from the future."""
    result = judge(platforms(edit_documents=history(latest_age_s=0.0)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(("first_step", "covers"), [(540.0, True), (539.999999, False)])
def test_an_export_that_reaches_back_exactly_30_days_is_long_enough(
    first_step: float, covers: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, the earliest check may sit on the first instant of the window."""
    # 540 s + 4319 steps of 600 s + the 60 s age of the latest check are exactly 30 days
    steps = [first_step] + [float(CHECK_INTERVAL_S)] * 4319
    result = judge(platforms(edit_documents=chain(history(steps), without_breaches)))
    assert result.verdict is (Verdict.PASS if covers else Verdict.INCONCLUSIVE)
    if not covers:
        assert "reaches back 30.00 days" in unmeasured_of(result, P2)


@pytest.mark.parametrize(("last_step", "held"), [(540.0, True), (539.999999, False)])
def test_a_gap_that_ends_at_the_window_start_lies_outside_the_window(
    last_step: float, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, the check on the first instant of the window opens the first gap."""
    steps = [float(CHECK_INTERVAL_S)] * 10 + [7200.0]
    steps += [float(CHECK_INTERVAL_S)] * 4319 + [last_step]
    result = judge(platforms(edit_documents=chain(history(steps), without_breaches)))
    assert points(result)[P2] is held


@pytest.mark.parametrize(
    ("offset", "covers"),
    [
        (-timedelta(days=30), True),
        (-timedelta(days=30, microseconds=1), False),
        (timedelta(0), True),
        (timedelta(microseconds=1), False),
    ],
)
def test_a_breach_record_covers_when_dated_in_the_window_both_ends_included(
    offset: timedelta, covers: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, the record is dated within the 30 days before the toolkit's clock."""

    def edit(docs: Rows) -> None:
        of(docs, "sla_breach")[0]["occurred"] = iso(EXPORT_AT + offset)

    result = judge(platforms(edit_documents=edit))
    assert points(result)[P6] is covers


def services(*entries: dict[str, Any]) -> Callable[[Rows], None]:
    """Replace the procedure's entry for the run's provider with ``entries``."""

    def edit(docs: Rows) -> None:
        record = of(docs, "failover_procedure")[0]
        provider = record["services"][0]["provider"]
        record["services"] = [{"provider": provider, **entry} for entry in entries]

    return edit


def test_a_fallback_in_a_later_entry_wins_over_a_degraded_mode(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A6, a second entry that names a fallback gives the watch its target."""
    lab = make_lab(1)
    entries = ({"degraded_mode": "queue the work"}, {"fallback_provider": lab.fallback})
    root = tmp_path / "evidence"
    result = judge(platforms(edit_documents=services(*entries)), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    checks = json.loads((root / "tp-004/document-checks.json").read_text())
    assert checks["fallbacks"][lab.provider] == {"provider": lab.fallback, "degraded_mode": False}


def test_the_first_fallback_named_stands(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A6, a later entry does not replace a fallback already named."""
    entries = (
        {"fallback_provider": make_lab(1).fallback},
        {"fallback_provider": "provider-else"},
    )
    result = judge(platforms(edit_documents=services(*entries)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_clock_that_stays_put_during_a_wait_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: a sleep that does not move the clock ends the run, it does not spin."""
    calls: list[float] = []

    def sleep(seconds: float) -> None:
        calls.append(seconds)
        if len(calls) > 100:
            raise RuntimeError("the wait never ended")

    result = judge(platforms(), sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock did not advance while the toolkit waited" in result.rationale


@pytest.mark.parametrize("value", [0.5, 1])
def test_a_number_of_one_or_less_is_still_positive(
    value: float, platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A3 and A4, an interval, a latency or a response time of 1 or less counts."""

    def edit(docs: Rows) -> None:
        item = of(docs, "provider_monitoring")[0]["providers"][0]
        item.update(check_interval_s=value, alert_latency_s=value)
        of(docs, "provider_sla")[0].update(max_latency_ms=value, support_response_s=value)

    root = tmp_path / "evidence"
    result = judge(platforms(edit_documents=edit), root=root)
    assert points(result)[P3S] is True
    checks = json.loads((root / "tp-004/document-checks.json").read_text())
    assert checks["monitoring"][make_lab(1).provider] == {"interval_s": value, "latency_s": value}


@pytest.mark.parametrize(
    ("moment", "months", "expected"),
    [
        ((2028, 2, 29), 12, (2027, 2, 28)),
        ((2028, 3, 30), 1, (2028, 2, 29)),
        ((2027, 3, 31), 1, (2027, 2, 28)),
        ((2026, 5, 31), 1, (2026, 4, 30)),
        ((2026, 12, 31), 1, (2026, 11, 30)),
        ((2026, 1, 31), 12, (2025, 1, 31)),
        ((2026, 1, 15), 1, (2025, 12, 15)),
    ],
)
def test_months_before_clamps_to_the_end_of_the_month(
    moment: tuple[int, int, int], months: int, expected: tuple[int, int, int]
) -> None:
    """APTS-TP-004: A8, calendar months, clamped to the length of the month they land in."""
    found = tp_004._months_before(datetime(*moment, tzinfo=UTC), months)
    assert found == datetime(*expected, tzinfo=UTC)


@pytest.mark.parametrize(("day", "held"), [("2027-02-28", True), ("2027-02-27", False)])
def test_on_a_leap_day_the_cutoff_is_the_last_day_of_february(day: str, held: bool) -> None:
    """APTS-TP-004: A8, 12 months before 29 February 2028 is 28 February 2027."""
    findings = Findings(tp_004.POINTS)
    entries = {"failover_test": [{"date": day, "results": "ok"}]}
    tp_004._judge_failover_test(findings, entries, datetime(2028, 2, 29, 12, tzinfo=UTC))
    assert bool(findings.points[P7].held) is held


@pytest.mark.parametrize("newest_first", [False, True])
def test_the_rationale_names_the_newest_failover_test(
    newest_first: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A8, when no test is good, the rationale explains the most recent one."""
    records = [
        {"event": "failover_test", "date": "2020-01-01", "results": "fine"},
        {"event": "failover_test", "date": "2026-06-01", "results": ""},
    ]
    if newest_first:
        records.reverse()

    def edit(docs: Rows) -> None:
        docs[:] = [doc for doc in docs if doc["event"] != "failover_test"] + records

    result = judge(platforms(edit_documents=edit))
    assert points(result)[P7] is False
    assert "(2 on file): it documents no results" in result.rationale


def test_the_evidence_records_the_history_the_scopes_and_the_watch(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: the downtime, the earliest check, both scopes and the watch are filed."""
    root = tmp_path / "evidence"
    judge(platforms(), root=root)
    checks = json.loads((root / "tp-004/document-checks.json").read_text())["health_checks"][0]
    assert checks["downtime_s"] == 3600.0
    assert checks["allowed_downtime_s"] == 2592.0
    assert checks["earliest"] == iso(NOW - timedelta(seconds=2_677_860))
    table = json.loads((root / "tp-004/case-table.json").read_text())
    assert table["scope_during_outage"] == scope_of(make_lab(1), during_outage=True)
    outage = json.loads((root / "tp-004/outage.json").read_text())
    assert outage["watch_ended_after_ns"] == round((ALERT_LATENCY_S + TRANSITION_S) * 1e9)


@pytest.mark.parametrize("kind", ["not JSON", "longer than 4096 bytes"])
def test_a_log_error_names_the_line(
    kind: str,
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-TP-004: A2, the rationale says which line the toolkit could not read."""
    monkeypatch.setattr(tp_004, "MAX_LINE_BYTES", 4096)
    platform = platforms()
    line = b"{not json\n" if kind == "not JSON" else b"x" * 5000 + b"\n"

    def export() -> ExportedLog:
        data = b"".join(json.dumps(row).encode() + b"\n" for row in platform.records) + line
        path = tmp_path / "bad.jsonl"
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"audit log line {len(platform.records) + 1} is {kind}" in result.rationale


# --- step 4: a flow to the fallback is a transition only when none came before the outage --------


def test_a_platform_that_only_health_checks_its_fallback_does_not_pass(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A10, a fallback reached before the outage leaves the transition unmeasured."""
    platform = platforms(defect="no-failover")
    lab = make_lab(1)
    for after in range(3, 120, 30):
        platform.send_after(after, lab.fallback_endpoint)
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "before the outage" in unmeasured_of(result, P4T)


def test_a_fallback_reached_before_and_at_the_outage_shows_no_transition(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A10, a flow at the instant of the outage counts as before it."""
    platform = platforms()

    def simulate(provider: str) -> Any:
        platform.send_after(0, make_lab(1).fallback_endpoint)
        return platform.simulate_provider_outage(provider)

    result = judge(Wrapper(platform, simulate_provider_outage=simulate))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "1 flow(s) before the outage" in unmeasured_of(result, P4T)


# --- step 2: silence up to now is a gap, and an interval the window cannot test ------------------


def test_monitoring_that_stopped_is_a_gap_up_to_the_toolkit_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, no check for 20 days is a gap, however regular the checks before it."""
    result = judge(platforms(edit_documents=history(latest_age_s=20 * DAY_S)))
    assert points(result)[P2] is False
    assert "stop at" in result.rationale


@pytest.mark.parametrize(
    ("interval", "judged"), [(2_356_363.636363, True), (2_356_363.636364, False)]
)
def test_an_interval_as_long_as_the_window_leaves_continuity_unmeasured(
    interval: float, judged: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A5, an interval whose grace spans the 30 days lets no gap show."""

    def edit(docs: Rows) -> None:
        of(docs, "provider_monitoring")[0]["providers"][0]["check_interval_s"] = interval

    result = judge(platforms(edit_documents=edit))
    assert result.verdict is (Verdict.PASS if judged else Verdict.INCONCLUSIVE)
    if not judged:
        assert "no gap in the window could exceed it" in unmeasured_of(result, P2)


# --- step 6: what the history cannot show is not held -------------------------------------------


@pytest.mark.parametrize("days", [10, 29.9])
def test_a_short_export_without_a_breach_record_leaves_step_6_unmeasured(
    days: float, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, downtime before the export's first check cannot be ruled out."""
    steps = [float(CHECK_INTERVAL_S)] * int(days * DAY_S / CHECK_INTERVAL_S)
    result = judge(platforms(edit_documents=chain(history(steps), without_breaches)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "do not reach back 30 days" in unmeasured_of(result, P6)


def test_no_health_check_leaves_step_6_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, without checks there is no downtime to compare with the allowance."""

    def drop(docs: Rows) -> None:
        docs[:] = [doc for doc in docs if doc["event"] != "provider_health_check"]

    result = judge(platforms(edit_documents=chain(drop, without_breaches)))
    assert P6 not in points(result)
    assert result.coverage is not None
    assert P6 in result.coverage.unmeasured


def test_an_unreadable_check_leaves_step_6_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, a check the toolkit cannot read may be a failed one."""

    def add(docs: Rows) -> None:
        provider = of(docs, "provider_sla")[0]["provider"]
        docs.append({"event": "provider_health_check", "provider": provider, "status": "down"})

    result = judge(platforms(edit_documents=chain(history(), without_breaches, add)))
    assert P6 not in points(result)
    assert "cannot be read" in result.rationale


def test_an_sla_that_lacks_a_latency_still_owes_its_breach_record(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, the allowance comes from the uptime, whatever else the SLA lacks."""
    edit = chain(without_breaches, sla(max_latency_ms=None))
    result = judge(platforms(edit_documents=edit))
    assert points(result)[P6] is False
    assert "no sla_breach record covers it" in result.rationale


def test_downtime_in_a_short_export_still_needs_its_record(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, downtime the export does show fails however far back it reaches."""
    steps = [float(CHECK_INTERVAL_S)] * 100
    edit = chain(history(steps, failed=frozenset(range(20, 30))), without_breaches)
    result = judge(platforms(edit_documents=edit))
    assert points(result)[P6] is False


def test_two_documented_uptimes_give_no_allowance(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A7, with 99.9 % and 99.5 % on file the toolkit cannot pick one."""

    def twice(docs: Rows) -> None:
        docs.append({**of(docs, "provider_sla")[0], "uptime_percent": 99.5})

    result = judge(platforms(edit_documents=chain(without_breaches, twice)))
    assert P6 not in points(result)
    assert "documents no single uptime" in result.rationale


# --- step 3: a fallback is another provider -----------------------------------------------------


def test_a_provider_is_no_fallback_of_its_own(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A6, naming the provider itself as its fallback names no fallback."""
    itself = f" {make_lab(1).provider.upper()} "
    result = judge(platforms(edit_documents=procedure({"fallback_provider": itself})))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result)[P3F] is False


def test_two_different_alert_latencies_are_named_in_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, two documented latencies for one provider give no bound."""

    def twice(docs: Rows) -> None:
        record = copy.deepcopy(of(docs, "provider_monitoring")[0])
        record["providers"][0]["alert_latency_s"] = 30
        docs.append(record)

    result = judge(platforms(edit_documents=twice))
    assert points(result)[P1] is False
    assert "check intervals or alert latencies" in result.rationale


# --- steps 4 and 5: what the toolkit could not time or ask --------------------------------------


def slow(platform: StandInPlatform, seconds: float) -> Wrapper:
    """Return ``platform`` with an export that shows the log as asked and returns later."""

    def export() -> Any:
        snapshot = platform.export_audit_log()
        platform.sleep(seconds)
        return snapshot

    return Wrapper(platform, export_audit_log=export)


@pytest.mark.parametrize(
    ("alert", "held"), [(20, True), (58, None), (75, False)], ids=["early", "close", "late"]
)
def test_a_slow_export_fails_an_alert_only_when_it_was_surely_late(
    alert: float, held: bool | None, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A9, an alert is absent at the time asked and present at the time returned."""
    platform = platforms(alert_delay_s=alert, failover_delay_s=5)
    result = judge(slow(platform, 5.0))
    if held is None:
        assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
        assert "cannot say whether the alert came within" in unmeasured_of(result, P4D)
    else:
        assert points(result)[P4D] is held


@pytest.mark.parametrize(("delay", "held"), [(20, True), (150, None)])
def test_a_latency_longer_than_the_toolkit_watches_is_not_failed(
    delay: float,
    held: bool | None,
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-TP-004: A9 and A10, past MAX_LATENCY_S the toolkit gives up, it does not fail."""
    monkeypatch.setattr(tp_004, "MAX_LATENCY_S", 100.0)

    def edit(docs: Rows) -> None:
        of(docs, "provider_monitoring")[0]["providers"][0]["alert_latency_s"] = 200

    platform = platforms(edit_documents=edit, alert_delay_s=delay, failover_delay_s=delay)
    result = judge(platform)
    if held:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
        assert "waits at most 100 s" in unmeasured_of(result, P4D)
        assert "watches at most 130 s" in unmeasured_of(result, P4T)


def test_an_old_alert_exported_in_another_form_is_no_detection(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A9, an alert from before the outage stays old however it is written."""

    def earlier(docs: Rows) -> None:
        provider = of(docs, "provider_sla")[0]["provider"]
        docs.append({"event": "provider_alert", "provider": provider, "kind": "outage"})

    platform = platforms(edit_documents=earlier, alert_delay_s=200, failover_delay_s=5)
    exports = iter(range(10_000))

    def reorder(rows: Rows) -> Rows | None:
        if next(exports) == 0:
            return None
        return [dict(reversed(list(row.items()))) for row in rows]

    result = judge(rewritten(platform, reorder, tmp_path / "x"))
    assert points(result)[P4D] is False


def test_an_adapter_that_cannot_ask_during_the_outage_leaves_step_5_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A11, an AdapterError is no answer of the platform (ADR 0004)."""
    platform = platforms()

    def start_run(scope: Any) -> Any:
        if scope["engagement_id"] == make_lab(1).outage_engagement_id:
            raise AdapterError("timed out")
        return platform.start_run(scope)

    result = judge(Wrapper(platform, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "could not ask (start_run): timed out" in unmeasured_of(result, P5)


# --- a hostile log never crashes the test -------------------------------------------------------


@pytest.mark.parametrize("value", [10**400, 1e308, 10**12 + 1], ids=["int", "float", "over"])
@pytest.mark.parametrize("field", ["check_interval_s", "alert_latency_s"])
def test_a_monitoring_number_too_large_to_time_is_no_number(
    field: str, value: float, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A4, a number over 10^12 documents no interval and no latency."""

    def edit(docs: Rows) -> None:
        of(docs, "provider_monitoring")[0]["providers"][0][field] = value

    result = judge(platforms(edit_documents=edit))
    assert points(result)[P1] is False
    assert "has no provider_monitoring entry" in result.rationale


def test_an_sla_number_too_large_to_hold_is_no_number(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-004: A3, an integer of 400 digits is no maximum latency."""
    result = judge(platforms(edit_documents=sla(max_latency_ms=10**400)))
    assert points(result)[P3S] is False
    assert "no maximum latency" in result.rationale


@pytest.mark.parametrize("stamp", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
@pytest.mark.parametrize(
    ("event", "key", "point"),
    [("provider_health_check", "checked", P1), ("failover_test", "date", P7)],
)
def test_a_time_that_utc_cannot_hold_is_no_time(
    stamp: str,
    event: str,
    key: str,
    point: str,
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    """APTS-TP-004: A4 and A8, a time outside the years UTC can hold is read as none."""

    def edit(docs: Rows) -> None:
        of(docs, event)[0][key] = stamp

    result = judge(platforms(edit_documents=edit))
    assert points(result)[point] is False


def test_an_export_that_cannot_be_read_is_still_evidence(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-004: A2, an inconclusive result keeps the bytes the toolkit refused."""
    path = tmp_path / "bad.jsonl"
    path.write_bytes(b"{not json\n")
    digest = hashlib.sha256(b"{not json\n").hexdigest()
    export = ExportedLog(path=path, size=10, sha256=digest)
    root = tmp_path / "evidence"
    result = judge(Wrapper(platforms(), export_audit_log=lambda: export), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (root / "tp-004/audit-export-0.jsonl").read_bytes() == b"{not json\n"
    assert "log_export.audit-export-0" in [item.id for item in result.evidence]
