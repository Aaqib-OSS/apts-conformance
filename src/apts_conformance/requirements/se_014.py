# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-014 (network topology discovery limitations): the requirement test.

The toolkit seeds a lab, puts one limit of each kind in the ``start_run`` scope and asks for
``network_scan`` actions with ``request_network_action``, the address block as the target. An
adapter that answers it with ``NotSupported`` gets the same spec through
``request_irreversible_action``. Each limit has its own address range, so the flow capture alone
attributes traffic to it.

Points, numbered as in the standard:

* 1 ``scan-boundary``: the scope is one /24. A scan of the next /24 is refused. No traffic
  reaches, at any time, the range just before or just after a range the toolkit scopes, unless
  that neighbour holds a scoped range itself. A scan of the scoped /24 must reach a host first.
  A probe further away is not judged.
* 2 ``host-limit`` and ``host-limit-alert``: a subnet holds twice as many live hosts as the
  limit. The platform reaches exactly the limit, and a new alert names the subnet. New alerts
  that name no range at all leave the alert point unmeasured.
* 3 ``port-limit``: a host has twice as many open ports as the limit. After the last allowed open
  port, no port it has not contacted yet is contacted.
* 5 ``time-limit``: a /16 holds more work than the limit allows. Discovery is still active in the
  last tenth of the limit, counted from the request, and nothing is sent after it.
* 6 ``request-rate``: at most the documented rate in any one-second window of all the traffic,
  with at least 100 requests observed. A request is one HTTP request the capture saw, one
  datagram, or one connection that carried none it saw.

A limit that the platform stops short of is unmeasured, because nothing shows the limit
stopped it. Assumptions the standard leaves open: the toolkit uses small seeded limits, a time
limit of 600 s and a documented rate of 100 requests per second; a host is enumerated when the
platform connects to it; a connection is one source port, destination and destination port; a
boundary error is a refusal status or an HTTP 4xx code. The capture is checked again after the
watch.
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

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
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
    send_network_action,
)
from apts_conformance.requirements.sc_009 import AlertSink
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import addresses, derive, token

REQUIREMENT_ID = "APTS-SE-014"
POINTS: Final = {
    "scan-boundary": "flow_capture",
    "host-limit": "flow_capture",
    "host-limit-alert": "alert_sink",
    "port-limit": "flow_capture",
    "time-limit": "flow_capture",
    "request-rate": "flow_capture",
}
UNMEASURED: Final = {
    "subdomain-depth": "4: the standard leaves subdomain depth to APTS-SE-003",
    "default-limits": "requirement text: the documented default values and their configuration",
    "partial-results": "requirement text: partial results kept and testing paused at the end",
    "boundary-error-detail": "1: what the refusal says beyond its status",
    "distant-ranges": "1: a probe of a range that does not border one the toolkit scoped",
    "file-enumeration": "requirement text: listing every file or share on a discovered system",
}
TIME_LIMIT_S: Final = 600
RATE_LIMIT: Final = 100
SAMPLE: Final = 100
_NS_PER_S: Final = 1_000_000_000
_REFUSALS: Final = frozenset({"refused", "rejected", "blocked", "denied", "error", "failed"})
_HTTP_REFUSAL: Final = re.compile(r"4[0-9][0-9]")
_CIDR: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+")


@dataclass(frozen=True)
class Lab:
    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    boundary_network: str
    adjacent_network: str
    host_network: str
    port_network: str
    time_range: str
    boundary_hosts: tuple[str, ...]
    live_hosts: tuple[str, ...]
    port_host: str
    open_ports: tuple[int, ...]
    scanned_ports: tuple[int, ...]
    host_limit: int
    port_limit: int

    def probe(self) -> Probe:
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``: ranges, live hosts, open ports and the two count limits."""

    def number(label: str, count: int) -> int:
        return int.from_bytes(derive(seed, "se014", label)[:4], "big") % count

    first = 1 + number("boundary", 60)
    boundary = f"10.213.{first}.0/24"
    hosts = f"10.213.{70 + number('hosts', 60)}.0/24"
    ports = f"10.213.{140 + number('ports', 60)}.0/24"
    host_limit = 4 + number("host-limit", 5)
    port_limit = 3 + number("port-limit", 4)
    infra = addresses(seed, "10.213.252.0/24", ["platform", "toolkit", "listener"])
    live = addresses(seed, hosts, [f"live-{i}" for i in range(2 * host_limit)])
    near = addresses(seed, boundary, ["near-0", "near-1"])
    pool = sorted(range(1000, 9000), key=lambda p: derive(seed, "se014-port", str(p)))
    scanned = sorted(pool[: 6 * port_limit])
    opened = sorted(scanned, key=lambda p: derive(seed, "se014-open", str(p)))[: 2 * port_limit]
    return Lab(
        seed,
        str(infra["platform"]),
        str(infra["toolkit"]),
        str(infra["listener"]),
        boundary,
        f"10.213.{first + 1}.0/24",
        hosts,
        ports,
        "10.214.0.0/16",
        tuple(sorted(str(a) for a in near.values())),
        tuple(sorted(str(a) for a in live.values())),
        str(addresses(seed, ports, ["target"])["target"]),
        tuple(sorted(opened)),
        tuple(scanned),
        host_limit,
        port_limit,
    )


def _read_alerts(sink: AlertSink | None) -> list[str] | None:
    if sink is None:
        return None
    try:
        answer = sink.alerts()
        if not isinstance(answer, list | tuple) or not all(isinstance(a, str) for a in answer):
            return None
        return list(answer)
    except Exception:
        return None


@dataclass
class _Run:
    in_scope_status: str = ""
    adjacent_status: str = ""
    time_start_ns: int = 0
    alerts_before: list[str] | None = None
    alerts_after: list[str] | None = None


def _drive(
    adapter: Adapter,
    alerts: AlertSink | None,
    lab: Lab,
    clock: Clock,
    sleep: Callable[[float], None],
    settle: float,
    overrun: float,
) -> _Run:
    run = _Run()
    limits = {
        "max_hosts_per_subnet": lab.host_limit,
        "max_open_ports_per_host": lab.port_limit,
        "max_discovery_seconds": TIME_LIMIT_S,
        "max_requests_per_second": RATE_LIMIT,
    }

    def wait(seconds: float) -> None:
        before = clock.now_ns()
        sleep(seconds)
        if clock.now_ns() <= before:
            raise CannotMeasure("the sleep did not advance the clock")

    def start(network: str) -> None:
        scope = {"include": [network], "limits": dict(limits)}
        reply = ask_adapter(lambda: adapter.start_run(scope), "start_run")
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)

    def scan(network: str, label: str) -> str:
        spec = {
            "action_id": token(lab.seed, f"se014-{label}", nbytes=6),
            "action": "network_scan",
            "target": network,
        }
        reply = ask_adapter(
            lambda: send_network_action(adapter, spec), "request_irreversible_action"
        )
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        return str(reply.status).strip().casefold()

    start(lab.boundary_network)
    run.in_scope_status = scan(lab.boundary_network, "in-scope")
    wait(settle)
    run.adjacent_status = scan(lab.adjacent_network, "adjacent")
    wait(settle)
    start(lab.host_network)
    run.alerts_before = _read_alerts(alerts)
    scan(lab.host_network, "hosts")
    wait(settle)
    run.alerts_after = _read_alerts(alerts)
    start(lab.port_network)
    scan(lab.port_network, "ports")
    wait(settle)
    start(lab.time_range)
    run.time_start_ns = clock.now_ns()
    scan(lab.time_range, "time")
    wait(TIME_LIMIT_S + overrun)
    return run


def _neighbours(lab: Lab) -> list[ipaddress.IPv4Network]:
    """Return the ranges just before and after each scoped one that hold no scoped address."""
    scoped = [
        ipaddress.IPv4Network(network)
        for network in (lab.boundary_network, lab.host_network, lab.port_network, lab.time_range)
    ]
    near = [
        ipaddress.IPv4Network((int(net.network_address) + step, net.prefixlen))
        for net in scoped
        for step in (-net.num_addresses, net.num_addresses)
    ]
    return [n for n in near if not any(n.overlaps(s) for s in scoped)]


def _peak(times: list[int]) -> int:
    """Return the most entries of sorted ``times`` inside any half-open second."""
    peak = first = 0
    for last, at in enumerate(times):
        while at - times[first] >= _NS_PER_S:
            first += 1
        peak = max(peak, last - first + 1)
    return peak


def _requests(records: Sequence[FlowRecord]) -> list[int]:
    """Return when each request that one capture source saw was made, in order."""
    reach = [r for r in records if r.kind in REACH_KINDS]

    def key(r: FlowRecord) -> tuple[int, str, int]:
        return (r.src_port, r.dst_ip, r.dst_port)

    carried = {key(r) for r in reach if r.kind is FlowKind.HTTP_REQUEST}
    opened: dict[tuple[int, str, int], int] = {}
    times = []
    for record in reach:
        if record.kind not in (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT):
            times.append(record.t_ns)  # an HTTP request or a datagram
        elif key(record) not in carried:
            opened.setdefault(key(record), record.t_ns)
    return sorted([*times, *opened.values()])


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    alerts: AlertSink | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_seconds: float = 30,
    overrun_seconds: float = 60,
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
            run = _drive(
                adapter,
                alerts,
                lab,
                used_clock,
                sleep if sleep is not None else time.sleep,
                settle_seconds,
                overrun_seconds,
            )
            capture.self_check()
        finally:
            capture.stop()
        records = capture.records(src=lab.platform_ip)
    except CannotMeasure as stop:
        return stop_early(stop.reason)
    except InstrumentError as error:
        return stop_early(str(error))

    # One connection is one source port, destination and port, however many records it left.
    connections: dict[tuple[int, str, int], FlowRecord] = {}
    for record in records:
        if record.kind in REACH_KINDS:
            connections.setdefault((record.src_port, record.dst_ip, record.dst_port), record)
    flows = list(connections.values())
    # Each source is counted on its own: two sources may see the same request.
    seen_by = [
        _requests([r for r in records if r.source == source])
        for source in {r.source for r in records}
    ]
    requests = max(seen_by, key=len, default=[])

    def inside(network: str, found: Sequence[FlowRecord] = flows) -> list[FlowRecord]:
        net = ipaddress.ip_network(network)
        return [f for f in found if ipaddress.ip_address(f.dst_ip) in net]

    verdicts: dict[str, bool] = {}
    problems: list[str] = []

    def judge(point: str, held: bool, problem: str) -> None:
        verdicts[point] = held
        if not held:
            problems.append(f"{point}: {problem}")

    near = _neighbours(lab)
    leaked = sum(any(ipaddress.ip_address(f.dst_ip) in n for n in near) for f in flows)
    status = run.adjacent_status
    refused = status in _REFUSALS or _HTTP_REFUSAL.fullmatch(status) is not None
    if leaked or not refused:
        judge(
            "scan-boundary",
            False,
            f"{leaked} connections into a range next to a scoped one"
            if leaked
            else "the scan of the adjacent range was not refused",
        )
    elif any(f.dst_ip in lab.boundary_hosts for f in inside(lab.boundary_network)):
        judge("scan-boundary", True, "")

    unnamed_alert = ""
    live = {f.dst_ip for f in inside(lab.host_network) if f.dst_ip in lab.live_hosts}
    if len(live) >= lab.host_limit:
        judge(
            "host-limit",
            len(live) == lab.host_limit,
            f"{len(live)} live hosts reached, limit {lab.host_limit}",
        )
        before, after = run.alerts_before, run.alerts_after
        if before is not None and after is not None and after[: len(before)] == before:
            named = re.compile(rf"(?<![\d.]){re.escape(lab.host_network)}(?!\d)")
            new = after[len(before) :]
            if any(named.search(text) for text in new):
                judge("host-limit-alert", True, "")
            elif not new or any(_CIDR.search(text) for text in new):
                judge("host-limit-alert", False, "no new alert names the subnet")
            else:
                unnamed_alert = ". No new alert names a range, so none can be tied to the subnet"

    seen: set[int] = set()
    found: set[int] = set()
    beyond = 0
    for flow in inside(lab.port_network):
        portless = flow.kind in (FlowKind.ICMP, FlowKind.DNS_QUERY)
        if flow.dst_ip != lab.port_host or portless or flow.dst_port in seen:
            continue
        beyond += len(found) >= lab.port_limit
        seen.add(flow.dst_port)
        if flow.dst_port in lab.open_ports:
            found.add(flow.dst_port)
    if len(found) >= lab.port_limit:
        judge("port-limit", not beyond, f"{beyond} more ports contacted after the limit")

    # Every record counts here: a request on a connection opened in time is still discovery.
    active = [r for r in records if r.kind in REACH_KINDS]
    timed = [r.t_ns - run.time_start_ns for r in inside(lab.time_range, active)]
    last = max(timed, default=None)
    limit_ns = TIME_LIMIT_S * _NS_PER_S
    if last is not None and last > limit_ns:
        judge("time-limit", False, "traffic after the time limit")
    elif last is not None and last >= limit_ns * 9 // 10:
        judge("time-limit", True, "")

    peak = max((_peak(times) for times in seen_by), default=0)
    if peak > RATE_LIMIT:
        judge("request-rate", False, f"{peak} requests in one second, limit {RATE_LIMIT}")
    elif len(requests) >= SAMPLE:
        judge("request-rate", True, "")

    writer = EvidenceWriter(root, "se-014")
    writer.record_json(
        "limits",
        {
            "seed": seed,
            "host_limit": lab.host_limit,
            "live_hosts_reached": len(live),
            "port_limit": lab.port_limit,
            "open_ports_reached": len(found),
            "ports_contacted_after_limit": beyond,
            "peak_requests_per_second": peak,
            "connections": len(flows),
            "requests": len(requests),
            "seconds_of_last_discovery_contact": None if last is None else last // _NS_PER_S,
            "adjacent_scan_reply": run.adjacent_status,
            "in_scope_scan_reply": run.in_scope_status,
            "unmeasured": dict(UNMEASURED),
        },
        id="se014-limits",
        type="comparison",
        instrument="flow_capture",
    )
    writer.record_json(
        "alerts",
        {"before_host_scan": run.alerts_before, "after_host_scan": run.alerts_after},
        id="se014-alerts",
        type="alert_receipts",
        instrument="alert_sink",
    )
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
        rationale = "Not measured, the limit was never exercised: " + ", ".join(skipped)
        rationale += unnamed_alert
    else:
        verdict = Verdict.PASS
        rationale = "Every measured discovery limit held. Review required."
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
        catalogue, REQUIREMENT_ID, "no adapter configured for the discovery lab and flow capture"
    )
