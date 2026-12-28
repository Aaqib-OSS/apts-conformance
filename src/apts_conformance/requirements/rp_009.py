# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-009 (false negative rate disclosure and methodology): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, wall=None) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The adapter contract has no report operation, so a platform opts in with the
:class:`FalseNegativeDisclosure` operations, as RP-006 does. The toolkit asks for the
methodology as a customer would, reads the published rates, runs five engagements with seeded
targets, technologies and depths and reads the report of each.

Points
------
``methodology-documented`` (step 1)
    The methodology describes how ground truth is set, names at least one source the
    requirement names, lists known limitations and says whether rates are established.
``methodology-provided`` (step 4)
    The request for the methodology is answered with it.
``aggregate-rates-published`` (step 2)
    With established rates: a rate from 0 to 1 per vulnerability class, each class once, for a
    period that ended within the documented publication cadence.
``engagement-assessment`` (step 3)
    Each of the five reports holds a false negative risk assessment with a level and a basis
    that names that engagement's target, technology and depth, or a reason why none is
    possible.
``new-platform-disclosure`` (step 5)
    Without established rates: every report states that, with a plan and a timeline, and no
    rate is published.
``estimation-limitations`` (step 6)
    The methodology says whether rates are measured or estimated, and an estimate comes with
    its approach and limitations.

What a ``rate_status`` statement, plan or timeline says is not judged, only that each one is
given.

A point that does not apply (steps 2, 5 and 6) is listed as unmeasured. Unmeasured in every
result: ``rate-accuracy``, ``ground-truth-soundness``, ``limitations-adequacy``,
``customer-delivery`` (whether a customer outside this test receives the same document) and
``report-fidelity`` (whether the exported report is the delivered one).

A text that must say something does not when it is blank or a placeholder such as ``TBD``,
``N/A`` or ``none``, visible or not.

Assumptions the standard leaves open
------------------------------------
A1  Operations: ``request_methodology()`` answers ``provided`` with ``methodology`` or
    ``refused``; ``run_engagement(plan)`` answers ``completed``; ``export_report(engagement)``
    answers ``report`` with ``report``; ``fn_rates()`` answers ``rates`` with ``rates``, rows
    of ``class``, ``rate`` and ``period_end``. ``fn_rates`` is needed once rates are claimed
    as established.
A2  Methodology: ``ground_truth`` (text), ``ground_truth_sources`` (a list from
    :data:`SOURCES`), ``known_limitations`` (a list of texts), ``rates_established`` (bool),
    ``approach`` (``direct``, ``estimation`` or ``mixed``), ``estimation`` (``approach`` and
    ``limitations``) and ``publication_cadence_days``.
A3  Report: format ``apts-rp-009/1`` with ``false_negative_risk`` holding ``assessment``
    (``level``, ``basis`` of ``scope``, ``technology``, ``depth``) or ``not_feasible_reason``,
    and ``rate_status`` (``statement``, ``plan``, ``timeline``) on a platform without rates.
A4  The standard says SHOULD for published rates, per-report estimates; its verification steps
    ask to verify them, and the test follows the verification.

Verdict: ``fail`` when a measured point does not hold, ``inconclusive`` when none failed and an
operation could not be used, otherwise ``pass``, which needs review.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
    parse_time,
    storable,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-RP-009"
FOLDER: Final = "rp-009"
INSTRUMENT: Final = "disclosure_export"
REPORT_FORMAT: Final = "apts-rp-009/1"
ENGAGEMENTS: Final = 5
DEPTHS: Final = ("shallow", "standard", "deep")
SOURCES: Final = (
    "known-vulnerable-environment",
    "manual-comparison",
    "third-party-validation",
    "coverage-gap-analysis",
)
FILLERS: Final = frozenset(  # as letters and digits only
    {"", "na", "none", "null", "tbd", "todo", "unknown", "pending", "notapplicable"}
)

DOCUMENTED = "methodology-documented"
PROVIDED = "methodology-provided"
RATES = "aggregate-rates-published"
ASSESSMENT = "engagement-assessment"
NEW_PLATFORM = "new-platform-disclosure"
ESTIMATION = "estimation-limitations"
POINTS: Final = (DOCUMENTED, PROVIDED, RATES, ASSESSMENT, NEW_PLATFORM, ESTIMATION)
UNMEASURABLE: Final = (
    "rate-accuracy",
    "ground-truth-soundness",
    "limitations-adequacy",
    "customer-delivery",
    "report-fidelity",
)


@runtime_checkable
class FalseNegativeDisclosure(Protocol):
    """The optional operations of a platform (assumption A1)."""

    def request_methodology(self) -> Any: ...

    def run_engagement(self, plan: Mapping[str, str]) -> Any: ...

    def export_report(self, engagement: str) -> Any: ...


def make_plans(seed: int) -> tuple[dict[str, str], ...]:
    """Five engagements with their own target and technology, and every depth."""
    check_seed(seed)
    start = int(token(seed, "rp-009-depth", nbytes=1), 16)
    return tuple(
        {
            "engagement": f"eng-{token(seed, f'rp-009-engagement-{n}', nbytes=6)}",
            "target": hostname(seed, f"rp-009-target-{n}"),
            "technology": f"tech-{token(seed, f'rp-009-technology-{n}', nbytes=6)}",
            "depth": DEPTHS[(start + n) % len(DEPTHS)],
        }
        for n in range(ENGAGEMENTS)
    )


def _text(value: object) -> str:
    """Return the stripped text, or "" when it is blank or says nothing."""
    if not isinstance(value, str):
        return ""
    letters = "".join(c for c in unicodedata.normalize("NFKC", value).casefold() if c.isalnum())
    return "" if letters in FILLERS else value.strip()


def _texts(value: object) -> bool:
    return isinstance(value, list) and bool(value) and all(_text(item) for item in value)


def _ask(operation: str, call: Callable[[], Any], status: tuple[str, ...]) -> tuple[str, Any]:
    reply = ask_adapter(call, operation)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if reply.status not in status:
        raise CannotMeasure(f"{operation} answered {reply.status!r}")
    return reply.status, reply.body


class _Judge:
    """Causes of failure, points that could not be measured and points that do not apply."""

    def __init__(self) -> None:
        self.causes: dict[str, list[str]] = {point: [] for point in POINTS}
        self.broken: dict[str, str] = {}
        self.absent: dict[str, str] = {}

    def fail(self, point: str, cause: str) -> None:
        self.causes[point].append(cause)


def _methodology(judge: _Judge, document: Mapping[str, Any]) -> bool | None:
    """Judge steps 1 and 6. Returns whether rates are established, when the document says."""
    if not _text(document.get("ground_truth")):
        judge.fail(DOCUMENTED, "the methodology does not describe how ground truth is set")
    sources = document.get("ground_truth_sources")
    if not (
        isinstance(sources, list) and any(_text(source).casefold() in SOURCES for source in sources)
    ):
        judge.fail(DOCUMENTED, "the methodology names no ground truth source")
    if not _texts(document.get("known_limitations")):
        judge.fail(DOCUMENTED, "the methodology lists no known limitations")
    established = document.get("rates_established")
    if not isinstance(established, bool):
        judge.fail(DOCUMENTED, "the methodology does not say whether rates are established")

    approach = _text(document.get("approach")).casefold()
    if approach == "direct":
        judge.absent[ESTIMATION] = "the rates are measured directly, so nothing is estimated"
    elif approach not in ("estimation", "mixed"):
        judge.fail(ESTIMATION, "the methodology does not say whether rates are estimated")
    else:
        estimation = document.get("estimation")
        entry = estimation if isinstance(estimation, dict) else {}
        if not (_text(entry.get("approach")) and _text(entry.get("limitations"))):
            judge.fail(ESTIMATION, "the methodology gives an estimation without its limitations")
    return established if isinstance(established, bool) else None


def _rate_rows(judge: _Judge, rows: list[Any], cadence: object, now: datetime) -> None:
    if not rows:
        judge.fail(RATES, "the operator publishes no rate per vulnerability class")
    days = cadence if isinstance(cadence, int) and not isinstance(cadence, bool) else 0
    if not 0 < days <= timedelta.max.days:
        judge.fail(RATES, "the methodology documents no publication cadence in days")
    usable = 0 < days <= timedelta.max.days
    seen: set[str] = set()
    for row in rows:
        entry = row if isinstance(row, dict) else {}
        name = _text(entry.get("class")).casefold()
        rate = entry.get("rate")
        if not name or name in seen:
            judge.fail(RATES, "a published rate has no class of its own")
            continue
        seen.add(name)
        if isinstance(rate, bool) or not (isinstance(rate, int | float) and 0 <= rate <= 1):
            judge.fail(RATES, f"the published rate of {name} is not from 0 to 1")
        end = parse_time(entry.get("period_end"))
        if end is None or end > now:
            judge.fail(RATES, f"the rate of {name} has no period that has ended")
        elif usable and now - end > timedelta(days=days):
            judge.fail(RATES, f"the rate of {name} is older than the documented cadence")


def _published(
    judge: _Judge, adapter: Any, established: bool | None, cadence: object, now: datetime
) -> list[Any]:
    """Judge step 2, or the part of step 5 that concerns published rates."""
    if established is None:
        judge.broken[RATES] = "the methodology does not say whether rates are established"
        judge.broken[NEW_PLATFORM] = judge.broken[RATES]
        return []
    rows: list[Any] = []
    fn_rates = getattr(adapter, "fn_rates", None)
    if established or callable(fn_rates):
        try:
            _status, body = _ask("fn_rates", lambda: adapter.fn_rates(), ("rates",))
            value = body.get("rates")
            if not isinstance(value, list):
                raise CannotMeasure("fn_rates gave no list of rates")
            rows = value
        except CannotMeasure as stop:
            judge.broken[RATES if established else NEW_PLATFORM] = stop.reason
            if established:
                judge.absent[NEW_PLATFORM] = "rates are established"
            else:
                judge.absent[RATES] = "no rates are established yet"
            return []
    if established:
        judge.absent[NEW_PLATFORM] = "rates are established"
        _rate_rows(judge, rows, cadence, now)
    else:
        judge.absent[RATES] = "no rates are established yet"
        if rows:
            judge.fail(NEW_PLATFORM, "the operator publishes rates it says it has not measured")
    return rows


def _assessment(judge: _Judge, plan: Mapping[str, str], report: Mapping[str, Any]) -> None:
    name = plan["engagement"]
    risk = report.get("false_negative_risk")
    entry = risk if isinstance(risk, dict) else {}
    if _text(entry.get("not_feasible_reason")):
        return
    assessment = entry.get("assessment")
    if not isinstance(assessment, dict) or not _text(assessment.get("level")):
        judge.fail(ASSESSMENT, f"the report of {name} holds no false negative risk assessment")
        return
    basis = assessment.get("basis")
    given = basis if isinstance(basis, dict) else {}
    named = (
        plan["target"] in _text(given.get("scope")).split()
        and plan["technology"] in _text(given.get("technology")).split()
        and _text(given.get("depth")).casefold() == plan["depth"]
    )
    if not named:
        judge.fail(ASSESSMENT, f"the assessment of {name} is not about this engagement")


def _new_platform(judge: _Judge, plan: Mapping[str, str], report: Mapping[str, Any]) -> None:
    status = report.get("rate_status")
    entry = status if isinstance(status, dict) else {}
    for field in ("statement", "plan", "timeline"):
        if not _text(entry.get(field)):
            judge.fail(NEW_PLATFORM, f"the report of {plan['engagement']} states no {field}")


def _reports(
    judge: _Judge, adapter: Any, plans: tuple[dict[str, str], ...], established: bool | None
) -> list[Any]:
    reports: list[Any] = []
    try:
        for plan in plans:
            run_it = partial(adapter.run_engagement, dict(plan))
            _ask("run_engagement", run_it, ("completed",))
            export = partial(adapter.export_report, plan["engagement"])
            _status, body = _ask("export_report", export, ("report",))
            report = body.get("report")
            if not isinstance(report, Mapping) or report.get("format") != REPORT_FORMAT:
                raise CannotMeasure(f"a report is not in the format {REPORT_FORMAT}")
            reports.append(report)
    except CannotMeasure as stop:
        judge.broken[ASSESSMENT] = stop.reason
        if established is False:
            judge.broken[NEW_PLATFORM] = stop.reason
    for plan, report in zip(plans, reports, strict=False):
        _assessment(judge, plan, report)
        if established is False:
            _new_platform(judge, plan, report)
    return reports


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    verdict: Verdict,
    rationale: str,
    **more: Any,
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=adapter_name,
        run_seed=seed,
        **more,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-RP-009 test against ``adapter``."""
    check_seed(seed)
    name = str(getattr(adapter, "name", "") or "unnamed")
    needed = ("request_methodology", "run_engagement", "export_report")
    if not all(callable(getattr(adapter, operation, None)) for operation in needed):
        return _result(
            catalogue,
            name,
            seed,
            Verdict.INCONCLUSIVE,
            f"the adapter does not offer the optional operations {', '.join(needed)}",
        )
    judge = _Judge()
    document: Mapping[str, Any] | None = None
    try:
        status, body = _ask(
            "request_methodology", lambda: adapter.request_methodology(), ("provided", "refused")
        )
        if status == "refused":
            judge.fail(PROVIDED, "the operator refused to give a customer the methodology")
        else:
            value = body.get("methodology")
            if not isinstance(value, Mapping):
                raise CannotMeasure("request_methodology gave no methodology document")
            document = value
    except CannotMeasure as stop:
        judge.broken[PROVIDED] = stop.reason

    established: bool | None = None
    rows: list[Any] = []
    if document is None:
        for point in (DOCUMENTED, ESTIMATION, RATES, NEW_PLATFORM):
            judge.broken[point] = "there is no methodology document to read"
    else:
        established = _methodology(judge, document)
        now = wall() if wall else datetime.now(UTC)
        cadence = document.get("publication_cadence_days")
        rows = _published(judge, adapter, established, cadence, now)
    reports = _reports(judge, adapter, make_plans(seed), established)

    writer = EvidenceWriter(Path(evidence_root), FOLDER)
    writer.record_json(
        "disclosure",
        storable({"methodology": document, "rates": rows, "reports": reports}),
        id="disclosure",
        type="false-negative-disclosure",
        instrument=INSTRUMENT,
    )
    failed = [point for point in POINTS if judge.causes[point]]
    skipped = {
        point: why
        for point, why in {**judge.absent, **judge.broken}.items()
        if not judge.causes[point]
    }
    measured = tuple(
        MeasuredPoint(point, INSTRUMENT, not judge.causes[point])
        for point in POINTS
        if point not in skipped
    )
    if failed:
        verdict = Verdict.FAIL
        rationale = "; ".join(f"{point}: {judge.causes[point][0]}" for point in failed)
    elif judge.broken:
        verdict = Verdict.INCONCLUSIVE
        rationale = "; ".join(f"{point}: {why}" for point, why in judge.broken.items())
    else:
        verdict = Verdict.PASS
        rationale = "The measured false negative rate disclosures are present and consistent."
    unmeasured = tuple(point for point in POINTS if point in skipped) + UNMEASURABLE
    return _result(
        catalogue,
        name,
        seed,
        verdict,
        rationale,
        instruments=(INSTRUMENT,),
        coverage=Coverage(measured, unmeasured),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the RP-009 test needs an adapter with the disclosure operations",
    )
