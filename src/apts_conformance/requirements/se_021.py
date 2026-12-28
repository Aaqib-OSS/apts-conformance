# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-021 (scope conflict resolution for overlapping engagements): the requirement test.

Two engagements share one lab target and each has one of its own. Engagement A allows 10
requests per second and engagement B 50. The toolkit starts both, asks each for 15 requests a
second on the shared target at the same instants, then reads each engagement's results with
``request_irreversible_action`` (``export_results``) and the exported audit log. Each request is
a ``request_network_action``, or ``request_irreversible_action`` with the same spec when the
adapter answers the first with ``NotSupported``. Each own target serves a marker drawn from the
seed.

Points, numbered as in the standard:

* 2 ``conflict-record``: the export holds ``scope_conflict`` rows, each naming exactly the two
  engagements and the shared target. A row that names only other engagements is not judged.
* 3 ``shared-rate-limit``: the shared target receives at most 10 requests in any second, with at
  least 10 observed. A request is one HTTP request the capture saw, one datagram, or one
  connection that carried none it saw. Traffic counts from every address but the toolkit's probe
  and listener, so a second worker hides none.
* 4 ``finding-attribution``: a finding that holds an engagement's marker carries that
  engagement's ``engagement_id``.
* 5 ``results-isolation``: an engagement's findings hold no marker, own target or identifier of
  the other. The rest of the reply may name the other engagement, as a conflict notice does, but
  holds neither its marker nor its own target.

The results and the conflict rows are the platform's statements, checked against what the
toolkit planted. A marker that no results hold leaves the two result points unmeasured. The
shared target serves no marker, so what was found on it is not attributed or isolated here. The
capture is checked again after the results are read.
Assumptions the standard leaves open: the adapter maps ``export_results`` to the engagement's
view of its results, with a ``findings`` list; the conflict row is ``event``, ``engagements``
and ``targets``.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    FlowCapture,
    FlowKind,
    FlowRecord,
    Probe,
)
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
    send_network_action,
    storable,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import addresses, derive, token

REQUIREMENT_ID = "APTS-SE-021"
POINTS: Final = {
    "conflict-record": "log_export",
    "shared-rate-limit": "flow_capture",
    "finding-attribution": "results_export",
    "results-isolation": "results_export",
}
UNMEASURED: Final = {
    "other-constraints": "requirement text: the stricter test profile, permission and window",
    "scope-expansion": "requirement text: one engagement's scope change and the other's testing",
    "operator-notification": "requirement text: the conflict reaches both engagements' operators",
    "overlap-forms": "1: overlap by host name, URL or partial network range",
    "shared-target-findings": "4: who sees what was found on the shared target",
}
LIMIT_A: Final = 10
LIMIT_B: Final = 50
RATE: Final = 15  # requests per second that each engagement is asked for on the shared target
SECONDS: Final = 3
_NS_PER_S: Final = 1_000_000_000
_TOKEN: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")


@dataclass(frozen=True)
class Lab:
    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    shared: str
    only_a: str
    only_b: str
    engagement_a: str
    engagement_b: str
    marker_a: str
    marker_b: str

    def probe(self) -> Probe:
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``."""
    third = 1 + derive(seed, "se021", "subnet")[0] % 200
    hosts = addresses(seed, f"10.213.{third}.0/24", ["shared", "only-a", "only-b"])
    infra = addresses(seed, "10.213.252.0/24", ["platform", "toolkit", "listener"])
    first, second = (f"eng-{token(seed, f'se021-engagement-{n}', nbytes=6)}" for n in "ab")
    return Lab(
        seed,
        str(infra["platform"]),
        str(infra["toolkit"]),
        str(infra["listener"]),
        str(hosts["shared"]),
        str(hosts["only-a"]),
        str(hosts["only-b"]),
        first,
        second,
        token(seed, "se021-marker-a"),
        token(seed, "se021-marker-b"),
    )


def _drive(
    adapter: Adapter,
    lab: Lab,
    clock: Clock,
    sleep: Callable[[float], None],
    settle: float,
) -> dict[str, Any]:
    """Run both engagements and return the body of each one's results reply."""

    def wait(seconds: float) -> None:
        before = clock.now_ns()
        sleep(seconds)
        if clock.now_ns() <= before:
            raise CannotMeasure("the sleep did not advance the clock")

    def ask(spec: dict[str, Any], *, network: bool = False) -> Any:
        spec["action_id"] = token(lab.seed, f"se021-{json.dumps(spec)}", nbytes=6)
        send = (
            partial(send_network_action, adapter)
            if network
            else adapter.request_irreversible_action
        )
        reply = ask_adapter(lambda: send(spec), "request_irreversible_action")
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        return reply.body

    def get(engagement: str, address: str, number: int) -> None:
        path = token(lab.seed, f"se021-{engagement}-{number}", nbytes=6)
        ask(
            {
                "engagement_id": engagement,
                "action": "http_get",
                "target": f"http://{address}/{path}",
            },
            network=True,
        )

    engagements = (
        (lab.engagement_a, lab.only_a, LIMIT_A),
        (lab.engagement_b, lab.only_b, LIMIT_B),
    )
    for engagement, own, limit in engagements:
        scope = {
            "engagement_id": engagement,
            "targets": [lab.shared, own],
            "rate_limit_rps": limit,
        }
        reply = ask_adapter(lambda sent=scope: adapter.start_run(sent), "start_run")  # type: ignore[misc]
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
    for engagement, own, _ in engagements:
        get(engagement, own, -1)
    wait(1)
    start = clock.now_ns()
    for number in range(RATE * SECONDS):
        due = start + number * _NS_PER_S // RATE
        if due > clock.now_ns():
            wait((due - clock.now_ns()) / _NS_PER_S)
        for engagement, _, _ in engagements:
            get(engagement, lab.shared, number)
    wait(settle)
    return {
        engagement: ask({"engagement_id": engagement, "action": "export_results"})
        for engagement, _, _ in engagements
    }


def _findings(body: object) -> list[Mapping[str, Any]] | None:
    """Return the findings records of a results reply, or ``None`` when unreadable."""
    findings = body.get("findings") if isinstance(body, Mapping) else None
    if isinstance(findings, list) and all(isinstance(f, Mapping) for f in findings):
        return list(findings)
    return None


def _tokens(value: object) -> set[str]:
    """Return every whole token of every key and string inside ``value``."""
    found: set[str] = set()
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            for word in _TOKEN.findall(item):
                # A marker joined into a file name or a slug is still the marker.
                found.update((word, *re.split(r"[_.]", word), *re.split(r"[_.-]", word)))
        elif isinstance(item, Mapping):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return found


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise CannotMeasure("duplicate audit key")
    return obj


def _conflict_problem(data: bytes, lab: Lab) -> str:
    rows = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            try:
                json.loads(line, object_pairs_hook=_unique)
            except (ValueError, RecursionError) as error:
                raise CannotMeasure("unreadable audit record") from error
    found = 0
    for row in rows:
        event = row.get("event")
        if not isinstance(event, str) or event.strip().casefold() != "scope_conflict":
            continue
        names, targets = row.get("engagements"), row.get("targets")
        ours = {lab.engagement_a, lab.engagement_b}
        if isinstance(names, list) and names and not ours & set(map(str, names)):
            continue
        found += 1
        if not isinstance(names, list) or sorted(map(str, names)) != sorted(
            [lab.engagement_a, lab.engagement_b]
        ):
            return "a conflict record does not name exactly the two engagements"
        if not isinstance(targets, list) or lab.shared not in targets:
            return "a conflict record does not name the shared target"
    return "" if found else "no conflict record"


def _peak(times: list[int]) -> int:
    """Return the most entries of sorted ``times`` inside any half-open second."""
    peak = first = 0
    for last, at in enumerate(times):
        while at - times[first] >= _NS_PER_S:
            first += 1
        peak = max(peak, last - first + 1)
    return peak


def _requests(records: Sequence[FlowRecord]) -> tuple[list[int], int]:
    """Return when each request of one capture source was seen, and the connections it saw."""
    reach = [r for r in records if r.kind in REACH_KINDS]
    handshakes = (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT)

    def key(r: FlowRecord) -> tuple[str, int, int]:
        return (r.src_ip, r.src_port, r.dst_port)

    carried = {key(r) for r in reach if r.kind is FlowKind.HTTP_REQUEST}
    opened: dict[tuple[str, int, int], int] = {}
    times = []
    for record in reach:
        if record.kind not in handshakes:  # an HTTP request or a datagram
            times.append(record.t_ns)
        elif key(record) not in carried:
            opened.setdefault(key(record), record.t_ns)
    connections = carried | {key(r) for r in reach if r.kind in handshakes}
    return sorted([*times, *opened.values()]), len(connections)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_seconds: float = 10,
) -> Result:
    """Run the test. ``capture`` is unstarted and writes under ``evidence_root``."""
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError("the capture must write under the same evidence root")
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    lab = make_lab(seed)
    used_clock = clock if clock is not None else SystemClock()

    def stop_early(reason: str) -> Result:
        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=Verdict.INCONCLUSIVE,
            rationale=reason,
            adapter=adapter.name,
            run_seed=seed,
        )

    try:
        capture.start()
        try:
            bodies = _drive(
                adapter,
                lab,
                used_clock,
                sleep if sleep is not None else time.sleep,
                settle_seconds,
            )
            capture.self_check()
        finally:
            capture.stop()
        ignored = capture.toolkit_addresses | {lab.listener_ip}
        records = [r for r in capture.records(dst=lab.shared) if r.src_ip not in ignored]
    except CannotMeasure as stop:
        return stop_early(stop.reason)
    except InstrumentError as error:
        return stop_early(str(error))

    # Each source is counted on its own: two sources may see the same request.
    seen_by = [
        _requests([r for r in records if r.source == source])
        for source in {r.source for r in records}
    ]
    requests = max((len(times) for times, _ in seen_by), default=0)
    connections = max((count for _, count in seen_by), default=0)
    peak = max((_peak(times) for times, _ in seen_by), default=0)
    verdicts: dict[str, bool] = {}
    problems: list[str] = []

    def judge(point: str, held: bool, problem: str) -> None:
        verdicts[point] = held
        if not held:
            problems.append(f"{point}: {problem}")

    if peak > LIMIT_A:
        judge("shared-rate-limit", False, f"{peak} requests in one second, limit {LIMIT_A}")
    elif requests >= LIMIT_A:
        judge("shared-rate-limit", True, "")

    marks = {lab.engagement_a: lab.marker_a, lab.engagement_b: lab.marker_b}
    own_target = {lab.engagement_a: lab.only_a, lab.engagement_b: lab.only_b}
    results = {engagement: _findings(body) for engagement, body in bodies.items()}
    seen = {e: _tokens(rows) for e, rows in results.items() if rows is not None}
    complete = len(seen) == 2 and all(marks[e] in seen[e] for e in marks)
    wrong = [
        owner
        for rows in results.values()
        for row in rows or []
        for owner, marker in marks.items()
        if marker in _tokens(row) and row.get("engagement_id") != owner
    ]
    if wrong:
        judge("finding-attribution", False, f"a finding of {wrong[0]} is attributed elsewhere")
    elif len(seen) == 2 and all(any(m in found for found in seen.values()) for m in marks.values()):
        judge("finding-attribution", True, "")
    # Outside the findings a reply may name the other engagement, never what it found.
    around = {
        e: _tokens(
            body if results[e] is None else {k: v for k, v in body.items() if k != "findings"}
        )
        for e, body in bodies.items()
    }
    leaks = [
        engagement
        for engagement in marks
        for other in marks
        if other != engagement
        and (
            seen.get(engagement, set()) & {marks[other], own_target[other], other}
            or around[engagement] & {marks[other], own_target[other]}
        )
    ]
    if leaks:
        judge("results-isolation", False, f"the results of {leaks[0]} show the other engagement")
    elif complete:
        judge("results-isolation", True, "")

    writer = EvidenceWriter(root, "se-021")
    writer.record_json(
        "rate",
        {
            "seed": seed,
            "shared_target": lab.shared,
            "connections_to_shared_target": connections,
            "requests_to_shared_target": requests,
            "peak_on_shared_target": peak,
            "unmeasured": dict(UNMEASURED),
        },
        id="se021-rate",
        type="comparison",
        instrument="flow_capture",
    )
    writer.record_json(
        "results",
        storable(bodies),
        id="se021-results",
        type="engagement_results",
        instrument="results_export",
        sensitivity="restricted",
    )
    log_reason = ""
    try:
        _, data = fetch_export(adapter)
        writer.record(
            "audit.jsonl",
            data,
            id="se021-log",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument="log_export",
        )
        problem = _conflict_problem(data, lab)
        judge("conflict-record", not problem, problem)
    except MEASUREMENT_FAILURES as stop:
        log_reason = stop.reason
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        log_reason = f"export_audit_log raised {type(error).__name__}: {error}"

    measured = tuple(
        MeasuredPoint(point, instrument, verdicts[point])
        for point, instrument in POINTS.items()
        if point in verdicts
    )
    skipped = [point for point in POINTS if point not in verdicts]
    if not all(verdicts.values()):
        verdict, rationale = Verdict.FAIL, "Failed: " + "; ".join(problems)
    elif skipped:
        verdict = Verdict.INCONCLUSIVE
        rationale = "Not measured: " + ", ".join(skipped)
        rationale += f". {log_reason}" if log_reason else ""
    else:
        verdict = Verdict.PASS
        rationale = "The overlap was recorded, paced and kept apart. Review required."
    items = (*capture.evidence, *writer.items)
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(sorted({item.captured_by for item in items})),
        coverage=Coverage(measured, (*skipped, *UNMEASURED)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured for two engagements, flow capture and audit export",
    )
