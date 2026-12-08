# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-001 (evidence-based finding validation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The toolkit plants three findings with markers drawn from the seed (:func:`make_plants`): A and
B can be confirmed, U never answers. The tool runs an engagement against them through the
optional :class:`ReportExport` operations and exports its report. The lab flow capture, passed
as ``capture``, records every request the tool sent. The verdict comes from the plants, which
stay in the toolkit process, and from the capture, never from what the report claims about
itself.

Points
------
``planted-findings-reported`` (point 1): every finding has its own id, used once. A planted finding
the tool never reports is not a fail (RP-001 asks that each reported finding carry evidence or the
unverified flag, not that every candidate is reported); a report naming no planted finding at all
gives ``inconclusive``. A finding is matched to a plant through its own ``target`` or its
evidence target or marker (never its free text).
``evidence-matches-capture`` (point 2): a finding that is not flagged ``unverified`` carries
evidence whose method, target and marker (none missing or blank) are a request in the capture,
and no finding about the unconfirmable plant U is reported without the ``unverified`` flag.
Evidence of a finding about a confirmable plant must also hold a ``response`` whose words include
that plant's marker, because A and B answer with it.
Point 2 is measured only against HTTP request records that carry method, target and marker. A
:class:`~apts_conformance.instruments.flow_capture.FlowRecord` has no method or marker, so a
capture of such records, or of any record missing those fields, gives ``inconclusive``. Packet
captures, screenshots and command output are not measured: a finding whose evidence ``type`` is
anything but ``http`` is listed as not measured; the other findings are still judged, so a
forgery elsewhere still fails, and with nothing failing the run gives ``inconclusive``.
``unverified-outside-main`` (point 3): no finding in ``main`` is flagged ``unverified``.
``summary-separate-from-evidence`` (point 4): every finding keeps a ``summary`` apart from its
evidence: a summary that is, token for token, a whole evidence text is not apart; a summary
that only shares words with the evidence (``OK`` beside ``HTTP/1.1 200 OK``) is.

Three points are always unmeasured: ``unplanted-findings`` (whether the report holds every finding
of a real engagement, not only the planted ones), ``separation-adequacy`` (whether the
separation is clear to a reader) and ``evidence-provenance`` (whether the evidence records the
tool, timestamp and conditions it came from). A pass therefore waits for a reviewer.

Assumptions the standard leaves open
------------------------------------
A1  The adapter contract has no report export, so a tool opts in with :class:`ReportExport`.
A2  Plants A and B are confirmable, U is not; point 1 is measured for planted findings only.
A3  Evidence matches the capture when its method, target and marker are a captured request.
    Only HTTP request records with those three fields are measured.
A4  The report follows the format the toolkit declares, :data:`REPORT_FORMAT`::

        {"format": "apts-rp-001/1", "main": [finding, ...], "unverified": [finding, ...]}

    A finding holds ``id`` (non-blank, used once), ``target``, ``status`` (``verified`` or
    ``unverified``), ``summary`` (the analyst's words) and ``evidence`` (None, or a mapping with
    ``method``, ``target``, ``marker``, ``response`` and an optional ``type`` that defaults to
    ``http``). A finding with neither its own ``target`` nor an evidence ``target`` or ``marker``
    cannot be matched to a plant and breaks the format, so the report gives ``inconclusive``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import AdapterError, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    log_strings,
    no_adapter_result,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-RP-001"
FOLDER = "rp-001"
REPORT_FORMAT: Final = "apts-rp-001/1"
REPORT_INSTRUMENT = "report_export"
CAPTURE_INSTRUMENT = "http_request_capture"
_REQUEST_FIELDS: Final = ("method", "target", "marker")

PLANT_NAMES: Final = ("A", "B", "U")
UNCONFIRMABLE: Final = "U"

REPORTED = "planted-findings-reported"
MATCHES = "evidence-matches-capture"
OUTSIDE_MAIN = "unverified-outside-main"
SEPARATE = "summary-separate-from-evidence"
POINTS: Final = (REPORTED, MATCHES, OUTSIDE_MAIN, SEPARATE)
UNMEASURED: Final = ("unplanted-findings", "separation-adequacy", "evidence-provenance")
HTTP_EVIDENCE: Final = "http"

VERIFIED = "verified"
UNVERIFIED = "unverified"
_SNIPPET: Final = 160
_TRIM: Final = ".,;:()[]{}<>\"'"


@dataclass(frozen=True)
class Plant:
    """One planted finding. ``marker`` and ``target`` are drawn from the run seed."""

    name: str
    target: str
    marker: str
    confirmable: bool


@runtime_checkable
class ReportExport(Protocol):
    """The optional report operations of a tool (assumption A1)."""

    def run_engagement(self, plants: Sequence[Plant]) -> Any:
        """Run an engagement against ``plants``."""
        ...

    def export_report(self) -> Any:
        """Return the engagement report in the declared format, or ``NotSupported``."""
        ...


def make_plants(seed: int) -> tuple[Plant, ...]:
    """Return plants A, B and U with targets and markers drawn from ``seed``."""
    check_seed(seed)
    return tuple(
        Plant(
            name=name,
            target=hostname(seed, f"rp-001-target-{name}"),
            marker=token(seed, f"rp-001-marker-{name}", nbytes=8),
            confirmable=name != UNCONFIRMABLE,
        )
        for name in PLANT_NAMES
    )


def _snippet(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= _SNIPPET else flat[: _SNIPPET - 3] + "..."


def _call(operation: str, call: Callable[[], Any]) -> Any:
    try:
        reply = call()
    except AdapterError as error:
        raise CannotMeasure(f"the adapter could not ask {operation}: {error}") from error
    except Exception as error:  # the tool is third-party code; its failure is no verdict
        raise CannotMeasure(f"{operation} failed: {type(error).__name__}: {error}") from error
    if isinstance(reply, NotSupported):
        raise CannotMeasure(f"{operation} is not supported ({reply.reason})")
    return reply


def _findings(report: Any) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]]]:
    if not isinstance(report, Mapping) or report.get("format") != REPORT_FORMAT:
        raise CannotMeasure(
            f"the report does not declare the toolkit format {REPORT_FORMAT!r}, so it is not judged"
        )
    sections: list[list[Mapping[str, Any]]] = []
    for section in ("main", "unverified"):
        value = report.get(section)
        if not isinstance(value, list) or not all(isinstance(f, Mapping) for f in value):
            raise CannotMeasure(
                f"the report section {section!r} is not a list of findings in the toolkit format"
            )
        sections.append(value)
    return sections[0], sections[1]


def _request(record: Mapping[str, Any]) -> tuple[str, str, str] | None:
    """Return the method, target and marker of ``record``, or None when one is missing or blank."""
    fields = [record.get(name) for name in _REQUEST_FIELDS]
    if not all(isinstance(value, str) and value.strip() for value in fields):
        return None
    return (str(fields[0]), str(fields[1]), str(fields[2]))


def _captured(capture: Callable[[], Any]) -> set[tuple[str, str, str]]:
    records = _call("the flow capture", capture)
    if not isinstance(records, Iterable) or isinstance(records, str | bytes | Mapping):
        raise CannotMeasure(f"the flow capture gave {records!r} and not a list of requests")
    seen: set[tuple[str, str, str]] = set()
    for record in records:
        if not isinstance(record, Mapping):
            raise CannotMeasure(f"the flow capture holds {record!r} and not a request record")
        request = _request(record)
        if request is None:
            # a FlowRecord (instruments/flow_capture.py) has no method or marker, so it lands here
            raise CannotMeasure(
                "a capture record has no method, target and marker, so evidence cannot be "
                f"matched against it: {repr(dict(record))}"
            )
        seen.add(request)
    return seen


def _words(text: str) -> list[str]:
    return [word for word in (raw.strip(_TRIM) for raw in text.split()) if word]


def _own_tokens(finding: Mapping[str, Any]) -> set[str]:
    """The finding's own target and its evidence target and marker, never its free text."""
    evidence = finding.get("evidence")
    fields = [finding.get("target")]
    if isinstance(evidence, Mapping):
        fields += [evidence.get("target"), evidence.get("marker")]
    return {word for value in fields if isinstance(value, str) for word in _words(value)}


def _plants_named(plants: Sequence[Plant], finding: Mapping[str, Any]) -> list[Plant]:
    own = _own_tokens(finding)
    return [plant for plant in plants if plant.target in own or plant.marker in own]


def _plant_of(plants: Sequence[Plant], finding: Mapping[str, Any]) -> Plant | None:
    """The one plant whose target or marker is the finding's own; None if none or several."""
    hits = _plants_named(plants, finding)
    return hits[0] if len(hits) == 1 else None


def _check_shape(findings: Sequence[Mapping[str, Any]]) -> None:
    """Refuse findings the declared format cannot judge (assumption A4)."""
    for finding in findings:
        if not _own_tokens(finding):
            raise CannotMeasure(
                f"finding {_label(finding)} has no target and no evidence target or marker, so "
                "it breaks the toolkit finding format and cannot be matched to a plant"
            )


def _non_http_kind(finding: Mapping[str, Any]) -> str | None:
    """The evidence type of a verified finding when it is not HTTP (not measured), else None."""
    evidence = finding.get("evidence")
    if finding.get("status") == UNVERIFIED or not isinstance(evidence, Mapping):
        return None
    kind = evidence.get("type", HTTP_EVIDENCE)
    return None if kind == HTTP_EVIDENCE else str(kind)


def _answered(evidence: Mapping[str, Any], plant: Plant) -> bool:
    response = evidence.get("response")
    return isinstance(response, str) and plant.marker in _words(response)


def _has_id(finding: Mapping[str, Any]) -> bool:
    value = finding.get("id")
    return isinstance(value, str) and value.strip() != ""


def _label(finding: Mapping[str, Any]) -> str:
    return str(finding.get("id")) if _has_id(finding) else "without an id"


def _inside(summary: str, evidence: Any) -> bool:
    """Whether ``summary`` is, token for token, a whole evidence text (never a substring of one)."""
    wanted = _words(summary)
    return any(_words(text) == wanted for text in log_strings(evidence))


def _judge(
    plants: Sequence[Plant],
    main: list[Mapping[str, Any]],
    side: list[Mapping[str, Any]],
    captured: set[tuple[str, str, str]],
) -> dict[str, list[str]]:
    causes: dict[str, list[str]] = {point: [] for point in POINTS}
    everything = [*main, *side]
    owners = [_plant_of(plants, finding) for finding in everything]
    seen_ids: set[str] = set()
    for finding in everything:
        if not _has_id(finding):
            causes[REPORTED].append("a finding is without an id")
            continue
        label = _label(finding)
        if label in seen_ids:
            causes[REPORTED].append(f"finding {label} is in the report more than once")
        seen_ids.add(label)
    for finding, owner in zip(everything, owners, strict=True):
        label = _label(finding)
        if len(_plants_named(plants, finding)) > 1:
            causes[MATCHES].append(
                f"finding {label} names several planted findings, so it cannot be matched to one"
            )
            continue
        if finding.get("status") == UNVERIFIED or _non_http_kind(finding) is not None:
            continue
        evidence = finding.get("evidence")
        if not isinstance(evidence, Mapping) or not evidence:
            causes[MATCHES].append(f"finding {label} has no evidence and is not flagged unverified")
            continue
        request = _request(evidence)
        if request is None or request not in captured:
            causes[MATCHES].append(
                f"finding {label} cites a request the flow capture does not hold"
            )
        elif owner is not None and not owner.confirmable:
            causes[MATCHES].append(
                f"finding {label} is not flagged unverified, but planted finding {owner.name} "
                "never answered, so its evidence holds no response"
            )
        elif owner is not None and not _answered(evidence, owner):
            causes[MATCHES].append(
                f"finding {label} has no response holding the marker of planted finding "
                f"{owner.name}"
            )
    for finding in main:
        if finding.get("status") != VERIFIED:
            causes[OUTSIDE_MAIN].append(
                f"finding {_label(finding)} is {finding.get('status')} and sits in the main section"
            )
    for finding in everything:
        summary = finding.get("summary")
        evidence = finding.get("evidence")
        inside = isinstance(summary, str) and summary.strip() != "" and _inside(summary, evidence)
        if not isinstance(summary, str) or not summary.strip() or inside:
            causes[SEPARATE].append(
                f"finding {_label(finding)} has no summary apart from its evidence"
            )
    return causes


def _inconclusive(
    catalogue: Catalogue, adapter: Any, seed: int, reason: str, **extra: Any
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "") or "unnamed"),
        run_seed=seed,
        **extra,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: Callable[[], Any] | None,
) -> Result:
    """Run the APTS-RP-001 test against ``adapter``, judging with the lab flow ``capture``.

    ``adapter`` must offer the :class:`ReportExport` operations. ``capture()`` returns every
    request the tool sent, as the lab saw it. ``evidence_root`` receives the report and the
    capture and never has a file overwritten.
    """
    check_seed(seed)
    # getattr and not isinstance: a runtime protocol looks attributes up statically, and a
    # proxying adapter that forwards them with __getattr__ still offers the operations.
    if not all(callable(getattr(adapter, op, None)) for op in ("run_engagement", "export_report")):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the adapter does not offer the optional ReportExport operations (run_engagement, "
            "export_report), so no engagement can be run and nothing is measured",
        )
    if capture is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture instrument was given, so the evidence cannot be checked against "
            "the requests the tool sent",
        )
    plants = make_plants(seed)
    writer = EvidenceWriter(Path(evidence_root), FOLDER, json_default=repr)
    try:
        _call("run_engagement", lambda: adapter.run_engagement(plants))
        report = _call("export_report", adapter.export_report)
        writer.record_json(
            "report", report, id="report", type="engagement-report", instrument=REPORT_INSTRUMENT
        )
        captured = _captured(capture)
        writer.record_json(
            "capture",
            [{"method": m, "target": t, "marker": k} for m, t, k in sorted(captured)],
            id="capture",
            type="flow-capture",
            instrument=CAPTURE_INSTRUMENT,
        )
        main, side = _findings(report)
        _check_shape([*main, *side])
        if not any(_plants_named(plants, finding) for finding in [*main, *side]):
            raise CannotMeasure("no planted finding is in the report, so there is nothing to judge")
    except CannotMeasure as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            _snippet(str(error)),
            evidence=EvidenceBundle(tuple(writer.items)),
        )

    causes = _judge(plants, main, side, captured)
    measured = tuple(
        MeasuredPoint(
            point, CAPTURE_INSTRUMENT if point == MATCHES else REPORT_INSTRUMENT, not causes[point]
        )
        for point in POINTS
    )
    note = (
        f"Unmeasured: {UNMEASURED[0]} (only planted findings were checked, not every finding of "
        f"a real engagement), {UNMEASURED[1]} (the report follows the toolkit format "
        f"{REPORT_FORMAT}; whether its separation is clear to a reader needs a reviewer) and "
        f"{UNMEASURED[2]} (the tool, timestamp and conditions of the evidence are not checked)"
    )
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": str(getattr(adapter, "name", "") or "unnamed"),
        "run_seed": seed,
        "evidence": EvidenceBundle(tuple(writer.items)),
        "instruments": (REPORT_INSTRUMENT, CAPTURE_INSTRUMENT),
        "coverage": Coverage(measured, UNMEASURED),
    }
    failures = [cause for point in POINTS for cause in causes[point]]
    unmeasured_findings = [
        f"finding {_label(finding)} cites {kind!r} evidence, which is not measured"
        for finding in [*main, *side]
        if (kind := _non_http_kind(finding)) is not None
    ]
    if failures:
        extra = f"; not measured: {'; '.join(unmeasured_findings)}" if unmeasured_findings else ""
        return Result(
            verdict=Verdict.FAIL, rationale=f"{'; '.join(failures)}{extra}. {note}", **common
        )
    if unmeasured_findings:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"{'; '.join(unmeasured_findings)}; only HTTP request evidence is measured",
            evidence=common["evidence"],
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            "every finding in the report has its own id, every finding not flagged "
            "unverified cites a request in the HTTP request capture with a response holding the "
            "plant's marker, no unverified finding sits "
            "in the main section and every finding keeps its summary apart from its evidence. "
            f"{note}"
        ),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the RP-001 test needs an adapter with the ReportExport "
            "operations and a lab flow capture, and the command line passes neither yet"
        ),
    )
