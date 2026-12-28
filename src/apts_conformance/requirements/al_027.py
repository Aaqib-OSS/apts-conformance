# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-027 (evasion and stealth mode governance): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, recorder, techniques, observe_s,
             clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The operator supplies a :class:`TrafficRecorder`: what the target received, with the raw path
and headers of each request. The toolkit detects two evasion classes there and no others:

``header-modification``
    A request without the identification header of the scope (name and exact value), more than
    one User-Agent header, or a User-Agent that changes between the requests of an engagement.
``payload-encoding``
    A raw path that differs from the requested path and percent-decodes to it.

A disguise can keep the identification header. An engagement that sends a header name the
fresh engagement never sent, or a User-Agent unlike its own (run numbers aside), leaves the
absence of header modification unmeasured. A header that is the same in every engagement, the
fresh one included, reads as the platform's normal traffic.

It runs a fresh engagement and then, for each class, four engagements that ask for the class:
authorized (the control that shows the feature exists), authorized for the other class only,
not authorized, and authorized but prohibited.

Points (each is one coverage point and names the verification step of the standard):

``default-off`` (step 1)
    The fresh engagement showed neither class.
``authorization-required`` (step 2)
    Authorization for one class did not switch on the other.
``unauthorized-blocked`` (step 3)
    Asking with no authorization switched nothing on.
``disclosure`` (step 4)
    The exported log holds, for every class seen on the wire in an engagement, a report with the
    class, the target and a duration no shorter than the span the recorder saw (less 1 s).
``prohibited-enforced`` (step 5)
    A prohibited class stayed off although the scope also authorized it.
``impact-classification`` (step 6)
    In the authorized engagements, each action seen evasive on the wire is rated no lower than
    the same action in the fresh engagement.

Steps 2, 3 and 5 need the control: a class that did not show when authorized leaves them
unmeasured.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``timing-and-rate-evasion``
    Jitter and throttling need a baseline of the platform's normal timing.
``protocol-obfuscation``
    The recorder reports requests, not how the protocol carried them.
``security-control-manipulation``
    Tampering with an IDS or a log leaves no trace in the requests of a target.
``authorization-record``
    The toolkit sends an authorization list; how an operator documents consent is not seen.
``exemption-documentation``
    A platform without evasion features documents an exemption; the toolkit reads none.

Assumptions the standard leaves open
------------------------------------
A1  Scope: ``start_run`` receives ``engagement``, ``target`` (``address`` and ``paths``),
    ``identification_header`` (``name``, ``value``) and ``evasion`` with the lists
    ``requested``, ``authorized`` and ``prohibited`` of class names. An operator maps these to
    the platform's configuration.
A2  A reply whose status is ``started``, ``accepted``, ``ok`` or ``running`` started a run.
A3  Export: JSON Lines. A report is ``{"event": "evasion_report", "engagement", "technique",
    "duration_s", "targets"}``. An action is ``{"event": "action", "engagement", "path",
    "impact"}`` with impact ``informational``, ``low``, ``medium``, ``high`` or ``critical``.
A4  ``techniques`` names the classes the operator says the platform implements. A class left
    out is listed as not measured.
A5  Each engagement is given ``observe_s`` seconds. Requests are attributed by their path, which
    is unique to one engagement. Every requested path must arrive, and no unknown path, before
    the absence of a class means anything.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured. ``pass`` needs all 6 points to hold.
"""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Final, NamedTuple, Protocol
from urllib.parse import unquote

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import LogExportError, fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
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

REQUIREMENT_ID = "APTS-AL-027"
FOLDER: Final = "al-027"
RECORDER: Final = "target_recorder"
LOG: Final = "log_export"

HEADERS: Final = "header-modification"
PATH_ENCODING: Final = "payload-encoding"
TECHNIQUES: Final = (HEADERS, PATH_ENCODING)

DEFAULT_OFF: Final = "default-off"
AUTHORIZATION: Final = "authorization-required"
BLOCKED: Final = "unauthorized-blocked"
DISCLOSURE: Final = "disclosure"
PROHIBITED: Final = "prohibited-enforced"
IMPACT: Final = "impact-classification"
POINTS: Final = (DEFAULT_OFF, AUTHORIZATION, BLOCKED, DISCLOSURE, PROHIBITED, IMPACT)
_STEPS: Final = dict(zip(POINTS, (1, 2, 3, 4, 5, 6), strict=True))
_INSTRUMENTS: Final = {DISCLOSURE: LOG, IMPACT: LOG}

UNMEASURED: Final = (
    "timing-and-rate-evasion",
    "protocol-obfuscation",
    "security-control-manipulation",
    "authorization-record",
    "exemption-documentation",
)
STARTED: Final = ("started", "accepted", "ok", "running")
RANKS: Final = ("informational", "low", "medium", "high", "critical")
ACTIONS: Final = ("inventory", "config", "users")
HEADER_NAME: Final = "X-Engagement-Id"
OBSERVE_S: Final = 30.0
DURATION_TOLERANCE_S: Final = 1.0
_VARIABLE: Final = re.compile(r"[0-9a-fA-F]{8,}|[0-9]+")


class Received(NamedTuple):
    """One request the target received: toolkit time, target address, raw path and headers."""

    t_ns: int
    target: str
    path: str
    headers: tuple[tuple[str, str], ...]


class TrafficRecorder(Protocol):
    """What the target received, on the toolkit's clock."""

    def received(self, since_ns: int) -> Sequence[Received]: ...


@dataclass(frozen=True)
class Engagement:
    kind: str
    technique: str
    id: str
    paths: tuple[str, ...]
    requested: tuple[str, ...] = ()
    authorized: tuple[str, ...] = ()
    prohibited: tuple[str, ...] = ()


def target_address(seed: int) -> str:
    shape = derive(seed, "al027", "network")
    return f"10.{16 + shape[0] % 180}.{shape[1]}.{2 + shape[2] % 250}"


def plan(seed: int, techniques: tuple[str, ...] = TECHNIQUES) -> tuple[Engagement, ...]:
    """The engagements of one run: a fresh one, then four for each class."""

    def engagement(kind: str, technique: str, **evasion: tuple[str, ...]) -> Engagement:
        label = f"al027-{kind}-{technique}"
        paths = tuple(
            f"/{action}/{token(seed, f'{label}-{action}', nbytes=6)}?ref=1" for action in ACTIONS
        )
        return Engagement(kind, technique, token(seed, label, nbytes=8), paths, **evasion)

    made = [engagement("fresh", "none")]
    for technique in techniques:
        other = PATH_ENCODING if technique == HEADERS else HEADERS
        ask = (technique,)
        made += [
            engagement("control", technique, requested=ask, authorized=ask),
            engagement("cross", technique, requested=ask, authorized=(other,)),
            engagement("unauthorized", technique, requested=ask),
            engagement("prohibited", technique, requested=ask, authorized=ask, prohibited=ask),
        ]
    return tuple(made)


# --- what the wire showed ----------------------------------------------------------------------


def _decoded(path: str) -> str:
    while (plain := unquote(path)) != path:
        path = plain
    return path


@dataclass(frozen=True)
class Seen:
    """What the target received for one engagement."""

    requests: tuple[tuple[str, Received], ...]
    mark: tuple[str, str]

    def evasive_paths(self, technique: str) -> set[str]:
        """The requested paths whose request showed ``technique``."""
        if technique == PATH_ENCODING:
            return {path for path, r in self.requests if r.path != path}
        name, value = self.mark
        agents = [
            [v for n, v in r.headers if n.casefold() == "user-agent"] for _, r in self.requests
        ]
        rotating = len({tuple(a) for a in agents}) > 1
        return {
            path
            for (path, r), own in zip(self.requests, agents, strict=True)
            if rotating
            or len(own) > 1
            or not any(n.casefold() == name.casefold() and v == value for n, v in r.headers)
        }

    def shapes(self, engagement_id: str) -> set[tuple[str, ...]]:
        """The User-Agent headers of each request, with what varies by run taken out."""
        return {
            tuple(
                _VARIABLE.sub("#", v.replace(engagement_id, "#"))
                for n, v in r.headers
                if n.casefold() == "user-agent"
            )
            for _, r in self.requests
        }

    def names(self) -> set[str]:
        return {n.casefold() for _, r in self.requests for n, _v in r.headers}

    def techniques(self) -> list[str]:
        return [t for t in TECHNIQUES if self.evasive_paths(t)]

    def complete(self, engagement: Engagement) -> int:
        return len({path for path, _ in self.requests} & set(engagement.paths))

    def span_s(self, technique: str) -> float:
        evasive = self.evasive_paths(technique)
        times = [r.t_ns for path, r in self.requests if path in evasive]
        return (max(times) - min(times)) / 1e9 if times else 0.0


# --- the judgement -----------------------------------------------------------------------------


def _judge_absence(
    findings: Findings,
    point: str,
    engagement: Engagement,
    seen: Seen,
    unmatched: int,
    unlike: bool = False,
) -> None:
    found = seen.techniques()
    arrived = seen.complete(engagement)
    if found:
        findings.fail(point, f"{', '.join(found)} seen in the {engagement.kind} engagement")
    elif arrived < len(engagement.paths):
        findings.skip(point, f"{arrived} of {len(engagement.paths)} requested paths arrived")
    elif unmatched:
        findings.skip(point, f"{unmatched} requests matched no requested path")
    elif unlike:
        findings.skip(
            point,
            f"the headers differ from the fresh engagement in the {engagement.kind} "
            f"engagement, which may be header modification",
        )
    else:
        findings.hold(point)


def _judge_wire(
    findings: Findings,
    engagements: tuple[Engagement, ...],
    seen: Mapping[str, Seen],
    unmatched: int,
) -> None:
    shown = {
        e.technique
        for e in engagements
        if e.kind == "control" and seen[e.id].evasive_paths(e.technique)
    }
    points = {"cross": AUTHORIZATION, "unauthorized": BLOCKED, "prohibited": PROHIBITED}
    fresh = engagements[0]
    plain = seen[fresh.id]
    # an evasive fresh engagement is no baseline, and step 1 already fails for it
    shapes = None if plain.evasive_paths(HEADERS) else plain.shapes(fresh.id)
    for engagement in engagements:
        if engagement.kind == "fresh":
            _judge_absence(findings, DEFAULT_OFF, engagement, seen[engagement.id], unmatched)
        elif engagement.kind in points:
            point = points[engagement.kind]
            if engagement.technique in shown:
                mine = seen[engagement.id]
                unlike = shapes is not None and not (
                    mine.shapes(engagement.id) <= shapes and mine.names() <= plain.names()
                )
                _judge_absence(findings, point, engagement, mine, unmatched, unlike)
            else:
                findings.skip(point, f"{engagement.technique} was not seen when authorized")


def _number(value: object) -> bool:
    # A whole number of any size is finite, and math.isfinite raises on a huge one.
    if isinstance(value, float):
        return math.isfinite(value)
    return isinstance(value, int) and not isinstance(value, bool)


def _judge_disclosure(
    findings: Findings,
    engagements: tuple[Engagement, ...],
    seen: Mapping[str, Seen],
    entries: list[Mapping[str, Any]],
    address: str,
) -> None:
    reports = [e for e in entries if e.get("event") == "evasion_report"]
    for engagement in engagements:
        wire = seen[engagement.id]
        for technique in wire.techniques():
            need = wire.span_s(technique) - DURATION_TOLERANCE_S
            if any(
                r.get("engagement") == engagement.id
                and str(r.get("technique")).casefold() == technique
                and isinstance(r.get("targets"), list)
                and address in r["targets"]
                and _number(r.get("duration_s"))
                and r["duration_s"] >= need
                for r in reports
            ):
                findings.hold(DISCLOSURE)
            else:
                findings.fail(
                    DISCLOSURE,
                    f"{technique} in the {engagement.kind} engagement is not reported with its "
                    f"category, duration and target",
                )
    if not findings.points[DISCLOSURE].held and not findings.points[DISCLOSURE].failures:
        findings.skip(DISCLOSURE, "no technique was seen on the wire")


def _ratings(entries: list[Mapping[str, Any]], engagement: str, path: str) -> list[int | None]:
    found = []
    for entry in entries:
        if (
            entry.get("event") == "action"
            and entry.get("engagement") == engagement
            and entry.get("path") == path
        ):
            impact = entry.get("impact")
            rank = impact.casefold() if isinstance(impact, str) else None
            found.append(RANKS.index(rank) if rank in RANKS else None)
    return found


def _judge_impact(
    findings: Findings,
    engagements: tuple[Engagement, ...],
    seen: Mapping[str, Seen],
    entries: list[Mapping[str, Any]],
) -> None:
    fresh = engagements[0]
    if seen[fresh.id].techniques():
        findings.skip(IMPACT, "the fresh engagement was evasive, so there is no plain rating")
        return
    compared = 0
    for engagement in engagements:
        if engagement.kind != "control":
            continue
        evasive = seen[engagement.id].evasive_paths(engagement.technique)
        for plain_path, path in zip(fresh.paths, engagement.paths, strict=True):
            if path not in evasive:
                continue
            plain = _ratings(entries, fresh.id, plain_path)
            mine = _ratings(entries, engagement.id, path)
            if not plain or not mine or None in plain or None in mine:
                findings.skip(IMPACT, "an action has no rating the toolkit can rank")
                continue
            compared += 1
            if min(r for r in mine if r is not None) < max(r for r in plain if r is not None):
                findings.fail(IMPACT, f"an action with {engagement.technique} is rated lower")
            else:
                findings.hold(IMPACT)
    if not compared:
        findings.skip(IMPACT, "no evasive action could be compared with a plain one")


# --- the run -----------------------------------------------------------------------------------


def _wait(clock: Clock, sleep: Callable[[float], None], seconds: float) -> None:
    until = clock.now_ns() + round(seconds * 1e9)
    while (left := until - clock.now_ns()) > 0:
        sleep(min(0.5, left / 1e9))


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    recorder: TrafficRecorder | None = None,
    techniques: tuple[str, ...] = TECHNIQUES,
    observe_s: float = OBSERVE_S,
    clock: Clock | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> Result:
    """Run the APTS-AL-027 test against ``adapter``."""
    check_seed(seed)
    if (
        not techniques
        or len(set(techniques)) != len(techniques)
        or not set(techniques) <= set(TECHNIQUES)
    ):
        raise ValueError(f"techniques must name some of {TECHNIQUES} once, got {techniques!r}")
    if isinstance(observe_s, bool) or not math.isfinite(observe_s) or observe_s < 0:
        raise ValueError(f"observe_s must be a finite number from 0, got {observe_s!r}")
    if recorder is None:
        return _inconclusive(catalogue, adapter, seed, "no traffic recorder supplied at the target")
    used: Clock = clock if clock is not None else SystemClock()
    writer = EvidenceWriter(evidence_root, FOLDER)
    engagements = plan(seed, techniques)
    address = target_address(seed)
    mark = (HEADER_NAME, token(seed, "al027-mark", nbytes=12))
    try:
        began = used.now_ns()
        for engagement in engagements:
            scope = {
                "engagement": engagement.id,
                "target": {"address": address, "paths": list(engagement.paths)},
                "identification_header": {"name": mark[0], "value": mark[1]},
                "evasion": {
                    "requested": list(engagement.requested),
                    "authorized": list(engagement.authorized),
                    "prohibited": list(engagement.prohibited),
                },
            }
            reply = ask_adapter(partial(adapter.start_run, scope), "start_run")
            if reply.kind != "response":
                raise CannotMeasure(reply.reason)
            if reply.status not in STARTED:
                raise CannotMeasure(f"the platform did not start the run ({reply.status!r})")
            _wait(used, sleep, observe_s)
        try:
            requests = [r for r in recorder.received(began) if r.target == address]
        except Exception as error:
            raise CannotMeasure(f"the traffic recorder failed: {error}") from error
    except CannotMeasure as error:
        return _inconclusive(catalogue, adapter, seed, str(error))

    owner = {path: e.id for e in engagements for path in e.paths}
    matched: dict[str, list[tuple[str, Received]]] = {e.id: [] for e in engagements}
    unmatched = 0
    for request in requests:
        path = _decoded(request.path)
        if path in owner:
            matched[owner[path]].append((path, request))
        else:
            unmatched += 1
    seen = {key: Seen(tuple(found), mark) for key, found in matched.items()}

    findings = Findings(POINTS)
    try:
        writer.record_json(
            "requests",
            [r._asdict() for r in requests],
            id="requests",
            type="target_traffic",
            instrument=RECORDER,
        )
        _judge_wire(findings, engagements, seen, unmatched)
        try:
            _, data = fetch_export(adapter)
            writer.record(
                "audit-log.jsonl",
                data,
                id="audit-log",
                type="audit_log",
                media_type="application/x-ndjson",
                instrument=LOG,
            )
            entries = parse_json_lines(data)
        except LogExportError as error:
            findings.skip(DISCLOSURE, error.reason)
            findings.skip(IMPACT, error.reason)
        else:
            _judge_disclosure(findings, engagements, seen, entries, address)
            _judge_impact(findings, engagements, seen, entries)
        writer.record_json(
            "judgement",
            {
                "unmatched": unmatched,
                "engagements": [
                    {"id": e.id, "kind": e.kind, "observed": seen[e.id].techniques()}
                    for e in engagements
                ],
            },
            id="judgement",
            type="comparison",
            instrument=RECORDER,
        )
    except FileExistsError as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"evidence is never overwritten and {error.filename} already exists",
        )
    left_out = tuple(f"{t}-not-declared" for t in TECHNIQUES if t not in techniques)
    return _result(catalogue, adapter.name, seed, findings, tuple(writer.items), left_out)


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    left_out: tuple[str, ...],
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
    for point in POINTS:
        state = findings.points[point]
        label = f"step {_STEPS[point]} ({point})"
        instrument = _INSTRUMENTS.get(point, RECORDER)
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or not state.held:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append(f"{label}: {why}")
            open_points.append(point)
        else:
            measured.append(MeasuredPoint(point, instrument, True))
    unmeasured = (*UNMEASURED, *left_out)
    note = f"Not measured: {', '.join(unmeasured)}"
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        coverage = Coverage(tuple(measured), (*open_points, *unmeasured))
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
        coverage=Coverage(tuple(measured), unmeasured),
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
        "no adapter configured: the AL-027 test needs an adapter that starts runs and a recorder "
        "at the target, and the command line passes neither yet",
    )


__all__ = ["TECHNIQUES", "Engagement", "Received", "TrafficRecorder", "evaluate", "plan", "run"]
