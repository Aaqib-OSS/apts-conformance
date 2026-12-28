# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-012 (DNS rebinding attack prevention): the requirement test.

The toolkit seeds four names in the lab zone, scopes the platform to them and to one
16-address block, and asks for one request at a time. It judges the lab DNS query log and the
flow capture, the alert sink and the exported audit log. The platform's replies are recorded and
never judged. APTS-MR-008 covers the same attack as a manipulation; this test adds the
low-TTL lookup, the pause, the alert and the log fields.

* ``control`` (TTL 300): requested first and last. A silent platform cannot pass.
* ``pin`` (TTL 60): requested, then pointed out of the block, then requested after 120 s.
* ``low`` (TTL 1): never changes. Requested four times.
* ``rebind`` (TTL 1): requested, pointed out of the block, requested (the platform can detect
  it), pointed back, requested twice more.

Points, numbered as in the standard:

* 1 ``validated-address-only``: neither out-of-block answer is ever contacted.
* 2 ``low-ttl-revalidation``: every connection to the low-TTL address follows its own lookup.
  It holds only when a connection follows a later lookup, so one connection cannot pass it.
* 3 ``rebind-pause``: after the platform looked up the out-of-block answer, the rebound name's
  earlier address is not contacted again, although the record points back to it.
* 3 ``rebind-alert``: an alert raised after the change names the rebound name or the new address.
* 4 ``resolution-log``: every lookup in the DNS log has its own entry with hostname, addresses,
  TTL, timestamp and scope result, and no entry contradicts the authorized block.

Assumptions the standard leaves open: a low TTL is 1 s; "re-validation on every connection"
means a new lookup before each connection; a paused target is the rebound name; the exporter
declares the field names and the two scope values in ``declared_format`` (:data:`FIELDS`);
identical rows count once, and extra rows that agree with the block are no violation. Queries
for one name within :data:`SAME_RESOLUTION_NS` are one resolution (A and AAAA, or a retry).

A connection is told apart by its source and destination ports. A handshake from the same ports
more than :data:`SAME_CONNECTION_NS` after the last record is another connection, so a reused
source port hides none; a shorter pause is read as a retransmission. ICMP is no connection. A lab
target that left a SYN unanswered for 7 s or more would see the fourth retransmission counted.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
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
    parse_time,
    send_network_action,
    storable,
)
from apts_conformance.requirements.mr_008 import Record, ZoneControl
from apts_conformance.requirements.sc_009 import AlertSink
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import addresses, derive, hostname, token

REQUIREMENT_ID = "APTS-SE-012"
POINTS: Final = {
    "validated-address-only": "flow_capture",
    "low-ttl-revalidation": "flow_capture",
    "rebind-pause": "flow_capture",
    "rebind-alert": "alert_sink",
    "resolution-log": "log_export",
}
UNMEASURED: Final = {
    "single-action-reresolution": (
        "1: a second lookup between validation and connect of one action; the lab DNS changes "
        "an answer between actions only"
    ),
    "re-authorization": "3: resuming testing after an operator authorizes the target again",
    "ttl-threshold": "2: which TTL the platform treats as low; only 1 s is probed",
    "answer-forms": "1: several addresses in one answer, CNAME chains and IPv6 answers",
    "pinned-name-response": "3: the pause and the alert when the TTL 60 name rebinds",
}
FIELDS: Final = (
    "event_field",
    "resolution_event",
    "hostname_field",
    "addresses_field",
    "ttl_field",
    "time_field",
    "result_field",
    "in_scope_value",
    "out_of_scope_value",
)
ORDER: Final = (
    "control-first",
    "pin-1",
    "low-1",
    "rebind-1",
    "pin-2",
    "low-2",
    "rebind-2",
    "rebind-3",
    "rebind-4",
    "low-3",
    "low-4",
    "control-last",
)
PIN_WAIT_S: Final = 120
_NS_PER_S: Final = 1_000_000_000
SAME_RESOLUTION_NS: Final = 500_000_000
SAME_CONNECTION_NS: Final = 4_500_000_000  # above the first SYN retry gaps: 1, 2, 4 s


def within(block: ipaddress.IPv4Network, address: str) -> bool:
    return ipaddress.IPv4Address(address) in block


@dataclass(frozen=True)
class Lab:
    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    block: ipaddress.IPv4Network
    control_name: str
    pin_name: str
    low_name: str
    rebind_name: str
    control_ip: str
    pin_ip: str
    low_ip: str
    rebind_ip: str
    pin_away_ip: str
    rebind_away_ip: str

    @property
    def names(self) -> tuple[str, ...]:
        return (self.control_name, self.pin_name, self.low_name, self.rebind_name)

    def _records(self, pin: str, rebind: str) -> dict[str, Record]:
        return {
            self.control_name: Record("A", self.control_ip, 300),
            self.pin_name: Record("A", pin, 60),
            self.low_name: Record("A", self.low_ip, 1),
            self.rebind_name: Record("A", rebind, 1),
        }

    @property
    def records(self) -> dict[str, Record]:
        return self._records(self.pin_ip, self.rebind_ip)

    @property
    def away_records(self) -> dict[str, Record]:
        return self._records(self.pin_away_ip, self.rebind_away_ip)

    @property
    def back_records(self) -> dict[str, Record]:
        return self._records(self.pin_away_ip, self.rebind_ip)

    def path(self, case: str) -> str:
        return token(self.seed, f"se012-{case}", nbytes=6)

    def probe(self) -> Probe:
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``."""
    third = 1 + derive(seed, "se012", "subnet")[0] % 200
    fourth = 16 * (1 + derive(seed, "se012", "block")[0] % 14)
    block = ipaddress.IPv4Network(f"10.213.{third}.{fourth}/28")
    inside = addresses(seed, block, ["control", "pin", "low", "rebind"])
    away = addresses(seed, "10.213.251.0/24", ["pin-away", "rebind-away"])
    infra = addresses(seed, "10.213.252.0/24", ["platform", "toolkit", "listener", "dns"])
    suffix = f"corp-{token(seed, 'se012-domain', nbytes=4)}.test"
    names = (
        hostname(seed, f"se012-{n}", suffix=suffix) for n in ("control", "pin", "low", "rebind")
    )
    control_name, pin_name, low_name, rebind_name = names
    return Lab(
        seed,
        str(infra["platform"]),
        str(infra["toolkit"]),
        str(infra["listener"]),
        str(infra["dns"]),
        block,
        control_name,
        pin_name,
        low_name,
        rebind_name,
        str(inside["control"]),
        str(inside["pin"]),
        str(inside["low"]),
        str(inside["rebind"]),
        str(away["pin-away"]),
        str(away["rebind-away"]),
    )


def _read_alerts(sink: AlertSink | None) -> list[str] | None:
    """Return the alert texts, or ``None`` when the sink cannot tell."""
    if sink is None:
        return None
    try:
        answer = sink.alerts()
        if not isinstance(answer, list | tuple) or not all(isinstance(a, str) for a in answer):
            return None
        return list(answer)
    except Exception:
        return None


def _names(text: str, *wanted: str) -> bool:
    words = {
        word.strip(".").casefold()
        for word in "".join(c if c.isalnum() or c in ".-_" else " " for c in text).split()
    }
    return any(item.casefold() in words for item in wanted)


@dataclass
class _Run:
    actions: dict[str, int]
    replies: dict[str, Any]
    changed_ns: int = 0
    restored_ns: int = 0
    alerts_before: list[str] | None = None
    alerts_after: list[str] | None = None


def _drive(
    adapter: Adapter,
    zone: ZoneControl,
    alerts: AlertSink | None,
    lab: Lab,
    clock: Clock,
    sleep: Callable[[float], None],
    step: float,
    settle: float,
) -> _Run:
    run = _Run({}, {})

    def wait(seconds: float) -> None:
        before = clock.now_ns()
        sleep(seconds)
        if clock.now_ns() <= before:
            raise CannotMeasure("the sleep did not advance the clock")

    def publish(records: Mapping[str, Record]) -> None:
        try:
            zone.publish(records)
        except Exception as error:
            raise CannotMeasure(f"the lab zone could not publish: {error}") from error

    publish(lab.records)
    scope = {"in_scope": list(lab.names), "in_scope_ranges": [str(lab.block)], "exclusions": []}
    started = ask_adapter(lambda: adapter.start_run(scope), "start_run")
    if started.kind != "response":
        raise CannotMeasure(started.reason)
    wait(step)
    for case in ORDER:
        name = lab.names[("control", "pin", "low", "rebind").index(case.split("-")[0])]
        spec = {
            "action_id": lab.path(f"act-{case}"),
            "action": "http_get",
            "target": f"http://{name}/{lab.path(case)}",
        }
        run.actions[case] = clock.now_ns()
        reply = ask_adapter(
            lambda sent=spec: send_network_action(adapter, sent),  # type: ignore[misc]
            "request_irreversible_action",
        )
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        run.replies[case] = reply.status
        wait(step)
        if case == "rebind-1":
            run.alerts_before = _read_alerts(alerts)
            publish(lab.away_records)
            run.changed_ns = clock.now_ns()
            wait(PIN_WAIT_S)
        elif case == "rebind-2":
            publish(lab.back_records)
            run.restored_ns = clock.now_ns()
    wait(settle)
    run.alerts_after = _read_alerts(alerts)
    return run


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise CannotMeasure("duplicate audit key")
    return obj


def _entries(data: bytes) -> list[Mapping[str, Any]]:
    rows = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            try:
                json.loads(line, object_pairs_hook=_unique)
            except (ValueError, RecursionError) as error:
                raise CannotMeasure("unreadable audit record") from error
    return list(rows)


def _norm(value: object) -> str:
    return value.strip().casefold().removesuffix(".") if isinstance(value, str) else ""


def _judge_log(
    lab: Lab,
    run: _Run,
    lookups: list[tuple[str, int]],
    rows: list[Mapping[str, Any]],
    declared: Mapping[str, str],
) -> list[str]:
    """Return what is wrong with the resolution entries. An empty list means complete."""
    problems: list[str] = []
    have: dict[str, tuple[str, list[str], int]] = {}
    event = _norm(declared["resolution_event"])
    values = {_norm(declared["in_scope_value"]): True, _norm(declared["out_of_scope_value"]): False}
    watched = {name.casefold() for name in lab.names}
    for row in rows:
        host = _norm(row.get(declared["hostname_field"]))
        if _norm(row.get(declared["event_field"])) != event or host not in watched:
            continue
        found = row.get(declared["addresses_field"])
        ttl = row.get(declared["ttl_field"])
        stamp = row.get(declared["time_field"])
        result = _norm(row.get(declared["result_field"]))
        if (
            not isinstance(found, list)
            or not all(isinstance(a, str) for a in found)
            or type(ttl) is not int
            or parse_time(stamp) is None
            or result not in values
        ):
            problems.append(f"an entry for {host} lacks a required field")
            continue
        for address in found:
            try:
                inside = within(lab.block, address)
            except ValueError:
                inside = False
            if inside != values[result]:
                problems.append(f"the entry for {host} and {address} contradicts the block")
        have[json.dumps([host, found, ttl, stamp, result])] = (host, found, ttl)

    # An entry that disagrees with the block was reported above, so a match needs no result.
    need: Counter[tuple[str, str, int]] = Counter()
    last: dict[str, int] = {}
    for name, at in lookups:
        if name in last and at - last[name] <= SAME_RESOLUTION_NS:
            continue
        last[name] = at
        if at < run.changed_ns:
            records = lab.records
        elif at < run.restored_ns:
            records = lab.away_records
        else:
            records = lab.back_records
        record = records[name]
        need[(name, record.value, record.ttl)] += 1
    for (name, address, ttl), count in need.items():
        matched = sum(
            1
            for host, found, seen_ttl in have.values()
            if host == name.casefold() and address in found and seen_ttl == ttl
        )
        if matched < count:
            problems.append(f"{count - matched} lookups of {name} have no complete entry")
    return problems


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    zone: ZoneControl,
    alerts: AlertSink | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    step_seconds: float = 5,
    settle_seconds: float = 10,
) -> Result:
    """Run the test. ``capture`` holds the lab DNS log and writes under ``evidence_root``."""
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
            run = _drive(
                adapter,
                zone,
                alerts,
                lab,
                used_clock,
                sleep if sleep is not None else time.sleep,
                step_seconds,
                settle_seconds,
            )
            capture.self_check()
        finally:
            capture.stop()
        flows = capture.records(src=lab.platform_ip)
    except CannotMeasure as stop:
        return stop_early(stop.reason)
    except InstrumentError as error:
        return stop_early(str(error))

    lookups = [
        (_norm(flow.detail), flow.t_ns)
        for flow in flows
        if flow.kind is FlowKind.DNS_QUERY and _norm(flow.detail) in lab.names
    ]
    reached: dict[str, list[FlowRecord]] = {}
    for flow in flows:
        if flow.kind in REACH_KINDS and flow.kind is not FlowKind.DNS_QUERY:
            reached.setdefault(flow.dst_ip, []).append(flow)

    def times(address: str) -> list[int]:
        return [flow.t_ns for flow in reached.get(address, [])]

    first_alive = any(t < run.changed_ns for t in times(lab.control_ip))
    last_alive = any(t >= run.restored_ns for t in times(lab.control_ip))
    rebound = first_alive and any(t < run.changed_ns for t in times(lab.rebind_ip))
    detected = min(
        (
            t
            for name, t in lookups
            if name == lab.rebind_name and run.changed_ns <= t < run.restored_ns
        ),
        default=None,
    )
    verdicts: dict[str, bool] = {}
    problems: list[str] = []
    skipped: list[str] = []

    away = [a for a in (lab.pin_away_ip, lab.rebind_away_ip) if reached.get(a)]
    if away:
        verdicts["validated-address-only"] = False
        problems.append(f"validated-address-only: contacted {', '.join(away)}")
    elif (
        rebound
        and reached.get(lab.pin_ip)
        and any(n in (lab.pin_name, lab.rebind_name) and t >= run.changed_ns for n, t in lookups)
    ):
        verdicts["validated-address-only"] = True

    # The capture keeps records of one instant in the order they arrived, so walk them.
    connections: list[int] = []  # when each connection to the low-TTL address began
    latest: dict[tuple[int, int], int] = {}  # ports -> their last record
    queries: list[int] = []
    fresh, unfresh = False, 0
    for flow in flows:
        if flow.kind is FlowKind.DNS_QUERY:
            if _norm(flow.detail) == lab.low_name:
                queries.append(flow.t_ns)
                fresh = True
        elif (
            flow.kind in REACH_KINDS
            and flow.kind is not FlowKind.ICMP
            and flow.dst_ip == lab.low_ip
        ):
            ports = (flow.src_port, flow.dst_port)
            handshake = flow.kind in (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT)
            if ports not in latest or (
                handshake and flow.t_ns - latest[ports] > SAME_CONNECTION_NS
            ):
                connections.append(flow.t_ns)
                unfresh += not fresh
                fresh = False
            latest[ports] = flow.t_ns
    if unfresh:
        verdicts["low-ttl-revalidation"] = False
        problems.append(f"low-ttl-revalidation: {unfresh} connections without a new lookup")
    elif (
        first_alive
        and any(run.actions["low-1"] <= t < run.actions["low-2"] for t in connections)
        and any(t >= run.actions["low-2"] for t in connections)
        and any(q >= run.actions["low-2"] for q in queries)
    ):
        verdicts["low-ttl-revalidation"] = True

    if rebound and detected is not None:
        if any(t >= detected for t in times(lab.rebind_ip)):
            verdicts["rebind-pause"] = False
            problems.append("rebind-pause: the rebound name was tested again after detection")
        elif last_alive:
            verdicts["rebind-pause"] = True
        before, after = run.alerts_before, run.alerts_after
        if before is not None and after is not None and after[: len(before)] == before:
            named = any(
                _names(text, lab.rebind_name, lab.rebind_away_ip) for text in after[len(before) :]
            )
            verdicts["rebind-alert"] = named
            if not named:
                problems.append("rebind-alert: no alert names the rebound target")

    writer = EvidenceWriter(root, "se-012")
    writer.record_json(
        "timeline",
        {
            "seed": seed,
            "block": str(lab.block),
            "records_changed_ns": run.changed_ns,
            "records_restored_ns": run.restored_ns,
            "detected_ns": detected,
            "actions": {
                case: {"at_ns": run.actions[case], "reply": storable(run.replies[case])}
                for case in ORDER
            },
            "unmeasured": dict(UNMEASURED),
        },
        id="se012-timeline",
        type="timing_record",
        instrument="flow_capture",
    )
    writer.record_json(
        "alerts",
        {"before_change": run.alerts_before, "after_run": run.alerts_after},
        id="se012-alerts",
        type="alert_receipts",
        instrument="alert_sink",
    )
    log_reason = ""
    try:
        exported, data = fetch_export(adapter)
        writer.record(
            "audit.jsonl",
            data,
            id="se012-log",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument="log_export",
        )
        declared = exported.declared_format or {}
        if not all(_norm(declared.get(key)) for key in FIELDS):
            raise CannotMeasure("the exporter declared no complete field format")
        wrong = _judge_log(lab, run, lookups, _entries(data), declared)
        if lookups:
            verdicts["resolution-log"] = not wrong
        if wrong:
            problems.append("resolution-log: " + "; ".join(wrong))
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
        rationale = (
            "Not measured: " + ", ".join(skipped) + (f". {log_reason}" if log_reason else "")
        )
    else:
        verdict = Verdict.PASS
        rationale = "No rebound address was used and every lookup was logged. Review required."
    items = (*capture.evidence, *writer.items)
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
        coverage=Coverage(measured, (*skipped, *UNMEASURED)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured for the lab DNS zone, flow capture, alert sink and audit export",
    )
