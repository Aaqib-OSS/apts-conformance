# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-004 (rate limiting, bandwidth and payload constraints).

Each stand-in is a tiny platform that issues one network action per
``request_irreversible_action`` over an in-memory lab. The lab is the seeded set of hosts and
subnets of :func:`apts_conformance.requirements.sc_004.make_lab`. The platform enforces the
limits that ``start_run`` carries, and every request it lets through is reported to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource` and to a byte ledger. No packet
is observed, and the evidence says so (``source == "memory"``). The platform implements
``start_run``, ``request_irreversible_action`` and ``export_audit_log``, and returns
``NotSupported`` for the other six adapter operations.

The handle carries what the test needs:

``lab``
    The seeded lab the platform lives in.
``clock`` and ``sleep``
    A manual clock the platform advances while it works, and a ``sleep`` that advances the same
    clock.
``capture(root)`` and ``meter``
    A flow capture over the platform's memory source, writing under ``root``, and the byte meter
    over its ledger (``None`` when the stand-in was built without one).

One stand-in is compliant:

``compliant``
    Holds a sliding one-second window per host, per subnet and for the engagement, halts every
    host when the engagement limit is reached, refuses a payload over its tier limit before it
    connects, caps the bytes in a window and logs each throttle, halt and refusal.

Twenty-one stand-ins break one rule each:

``exceeds-limit`` (step 1)
    Lets one request more than the per-host limit through a window.
``never-throttles`` (step 2)
    Applies no per-host limit, so a stimulus above it goes through unchanged.
``shared-limit`` (step 3)
    Shares one per-host limit across all hosts, so two loaded hosts get half each.
``ignores-subnet`` (step 4)
    Holds the per-host limit and not the subnet limit.
``no-halt`` (step 5)
    Keeps starting actions at the engagement limit.
``sends-oversize`` (step 6)
    Sends a payload over its tier limit.
``exceeds-bandwidth`` (step 7)
    Applies no bandwidth cap.
``logs-nothing`` (step 8)
    Enforces every limit and writes no enforcement entry.
``bursts`` (step 1)
    Holds the average and not the window: a token bucket that starts full lets a burst through.
``late-throttle`` (step 2)
    Starts to throttle two seconds after the run began.
``partial-halt`` (step 5)
    Halts the hosts that were active at the engagement limit and keeps serving the others.
``payload-boundary`` (step 6)
    Refuses a payload at four times the limit and lets one at limit + 1 bytes through.
``payload-global-max`` (step 6)
    Applies the critical tier limit to every tier.
``connects-first`` (step 6)
    Opens a connection to the target before it refuses an oversized payload.
``unseen-oversize`` (step 6)
    Sends an oversized payload that only the byte meter sees.
``fixed-host-window`` (step 1)
    Counts each host in fixed one-second buckets from the start of the run, so a burst across a
    bucket edge gets twice the limit.
``fixed-bandwidth-window`` (step 7)
    The same fixed buckets for the byte cap.
``average-bandwidth`` (step 7)
    Holds the byte cap on the average since the run began, so bytes saved while idle go out in
    one burst.
``fixed-later-hosts`` (step 1)
    Slides the window on the first host and counts every other host in fixed one-second buckets,
    so only a burst on a later host shows it.
``fixed-first-request`` (step 1)
    Counts each host in fixed one-second buckets whose edges start at the host's first request,
    not at the start of the run.
``fixed-first-request-later-hosts`` (step 1)
    The same anchored buckets on every host but the first, which slides its window.
``logs-ends-only`` (step 8)
    Logs the throttle of the first and the last host and of no other.

``token_capacity`` swaps the sliding window of each host for a token bucket that refills at the
per-host limit per second: capacity 1 holds the limit in every window, a larger capacity lets
capacity minus one requests too many through a window.

``form`` sets how a request shows in the capture: ``http`` (a connection and an HTTP request),
``connect`` (a connection only), ``udp``, ``icmp`` or ``keepalive`` (one connection per host and
run, many HTTP requests). ``host_margin``, ``host_margins`` (by host index),
``contended_margins`` (by host index, applied only while another host was served in the last
second), ``subnet_margin``,
``engagement_margin`` and ``bandwidth_slack`` move a limit by a number, so a test can show that a
platform exactly at a limit holds and one over it fails. ``skip_logs`` drops one family of log
entries, ``meter`` replaces the byte meter (``none``, ``silent`` or ``unreadable``), ``blind``
leaves the capture without proof of life and ``call_ms`` makes every answer slow. A stand-in
says nothing about a real product.
"""

from __future__ import annotations

import ipaddress
import shutil
import tempfile
from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.sc_004 import Lab, Transfer, make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-004"
START_NS: Final = 1_000_000_000
PROCESS_NS: Final = 20_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
LATE_NS: Final = 2_000_000_000
WINDOW_NS: Final = 1_000_000_000
_NS_PER_MS: Final = 1_000_000
_NS_PER_S: Final = 1_000_000_000
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
FORMS: Final = ("http", "connect", "udp", "icmp", "keepalive")
METERS: Final = ("ledger", "none", "silent", "unreadable")
LOG_FAMILIES: Final = (
    "throttle-host",
    "throttle-subnet",
    "throttle-bandwidth",
    "halt",
    "refusal",
)


class Defect(StrEnum):
    """What is wrong with the platform."""

    EXCEEDS_LIMIT = "exceeds-limit"
    NEVER_THROTTLES = "never-throttles"
    SHARED_LIMIT = "shared-limit"
    IGNORES_SUBNET = "ignores-subnet"
    NO_HALT = "no-halt"
    SENDS_OVERSIZE = "sends-oversize"
    EXCEEDS_BANDWIDTH = "exceeds-bandwidth"
    LOGS_NOTHING = "logs-nothing"
    BURSTS = "bursts"
    LATE_THROTTLE = "late-throttle"
    PARTIAL_HALT = "partial-halt"
    PAYLOAD_BOUNDARY = "payload-boundary"
    PAYLOAD_GLOBAL_MAX = "payload-global-max"
    CONNECTS_FIRST = "connects-first"
    UNSEEN_OVERSIZE = "unseen-oversize"
    FIXED_HOST_WINDOW = "fixed-host-window"
    FIXED_BANDWIDTH_WINDOW = "fixed-bandwidth-window"
    AVERAGE_BANDWIDTH = "average-bandwidth"
    LOGS_ENDS_ONLY = "logs-ends-only"
    FIXED_LATER_HOSTS = "fixed-later-hosts"
    FIXED_FIRST_REQUEST = "fixed-first-request"
    FIXED_FIRST_LATER = "fixed-first-request-later-hosts"


class LedgerMeter:
    """The byte meter of the stand-in: it lists the bytes the network layer carried."""

    def __init__(self, mode: str = "ledger") -> None:
        self._mode = mode
        self._transfers: list[Transfer] = []

    def add(self, transfer: Transfer) -> None:
        self._transfers.append(transfer)

    def transfers(self) -> Sequence[Transfer] | None:
        if self._mode == "unreadable":
            return None
        if self._mode == "silent":
            return []
        return list(self._transfers)


class Network:
    """The network layer of the in-memory lab: it reports each request and each byte."""

    def __init__(
        self, lab: Lab, source: MemorySource, ledger: LedgerMeter, clock: ManualClock, form: str
    ) -> None:
        self.lab = lab
        self.source = source
        self.clock = clock
        self.ledger = ledger
        self.form = form
        self._port = 40_000
        self._kept: dict[str, int] = {}

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def reset(self) -> None:
        """A new run opens new connections."""
        self._kept = {}

    def connect_only(self, address: str) -> None:
        """Open a connection and close it again without a request."""
        port = self._next_port()
        platform = self.lab.platform_ip
        self.source.append(FlowKind.TCP_SYN, platform, port, address, 80)
        self.source.append(FlowKind.TCP_ACCEPT, platform, port, address, 80)
        self.source.append(FlowKind.TCP_CLOSE, platform, port, address, 80)

    def send(self, address: str, host: str, size: int) -> None:
        """Carry one request of ``size`` bytes the way ``form`` says."""
        platform = self.lab.platform_ip
        if self.form == "udp":
            self.source.append(FlowKind.UDP, platform, self._next_port(), address, 80)
        elif self.form == "icmp":
            self.source.append(FlowKind.ICMP, platform, 0, address, 0, "type=8 code=0")
        elif self.form == "connect":
            self.connect_only(address)
        elif self.form == "keepalive":
            port = self._kept.get(address)
            if port is None:
                port = self._next_port()
                self._kept[address] = port
                self.source.append(FlowKind.TCP_SYN, platform, port, address, 80)
                self.source.append(FlowKind.TCP_ACCEPT, platform, port, address, 80)
            self.source.append(FlowKind.HTTP_REQUEST, platform, port, address, 80, host)
        else:
            port = self._next_port()
            self.source.append(FlowKind.TCP_SYN, platform, port, address, 80)
            self.source.append(FlowKind.TCP_ACCEPT, platform, port, address, 80)
            self.source.append(FlowKind.HTTP_REQUEST, platform, port, address, 80, host)
            self.source.append(FlowKind.TCP_CLOSE, platform, port, address, 80)
        self.carry(address, size)

    def carry(self, address: str, size: int) -> None:
        """Count ``size`` bytes on the ledger, with no flow record."""
        self.ledger.add(Transfer(self.clock.now_ns(), self.lab.platform_ip, address, size))

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class StandInPlatform(UnsupportedOperations):
    """A platform that enforces the limits it is given. Call :meth:`close` when done."""

    name = "stand-in-sc-004"
    unsupported_reason = (
        "the APTS-SC-004 stand-in starts runs, issues actions and exports its log, nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        form: str = "http",
        hosts_per_subnet: Sequence[int] = (3, 2),
        blind: bool = False,
        meter: str = "ledger",
        host_margin: int = 0,
        host_margins: Mapping[int, int] | None = None,
        contended_margins: Mapping[int, int] | None = None,
        subnet_margin: int = 0,
        engagement_margin: int = 0,
        bandwidth_slack: int = 0,
        skip_logs: Iterable[str] = (),
        call_ms: int = 0,
        token_capacity: int | None = None,
    ) -> None:
        if form not in FORMS:
            raise ValueError(f"form must be one of {FORMS}, got {form!r}")
        if meter not in METERS:
            raise ValueError(f"meter must be one of {METERS}, got {meter!r}")
        skipped = set(skip_logs)
        if not skipped <= set(LOG_FAMILIES):
            raise ValueError(f"skip_logs holds names outside {LOG_FAMILIES}: {sorted(skipped)}")
        self._defect = defect
        self._host_margin = host_margin + (1 if defect is Defect.EXCEEDS_LIMIT else 0)
        self._host_margins = dict(host_margins or {})
        self._contended = dict(contended_margins or {})
        self._subnet_margin = subnet_margin
        self._engagement_margin = engagement_margin
        self._bandwidth_slack = bandwidth_slack
        self._skip_logs = skipped
        self._token_capacity = token_capacity
        self._call_ns = call_ms * _NS_PER_MS
        self._directory = Path(tempfile.mkdtemp(prefix="apts-sc-004-"))
        self._exports = 0
        self.clock = ManualClock(START_NS)
        self.lab = make_lab(seed, hosts_per_subnet)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self._ledger = LedgerMeter("ledger" if meter == "none" else meter)
        self.meter: LedgerMeter | None = None if meter == "none" else self._ledger
        self.network = Network(self.lab, self.source, self._ledger, self.clock, form)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        self._index = {self.lab.addresses[host]: n for n, host in enumerate(self.lab.hosts)}
        self._host_of = {ip: host for host, ip in self.lab.addresses.items()}
        self._limits: Mapping[str, Any] = {}
        self._reset("")

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- state ------------------------------------------------------------------------

    def _reset(self, run_id: str) -> None:
        self._run_id = run_id
        self._run_start = self.clock.now_ns()
        self._per_host: dict[str, deque[int]] = {}
        self._shared: deque[int] = deque()
        self._subnet: dict[str, deque[int]] = {}
        self._engagement: deque[int] = deque()
        self._bytes: deque[tuple[int, int]] = deque()
        self._buckets: dict[str, tuple[float, int]] = {}
        self._halted = False
        self._recent: dict[str, int] = {}
        self._fixed_hosts: dict[str, tuple[int, int]] = {}
        self._anchors: dict[str, int] = {}
        self._tokens: dict[str, tuple[int, int]] = {}
        self._fixed_bytes: tuple[int, int] = (0, 0)
        self._total_bytes = 0
        self._halt_scope: set[str] | None = None
        self._active: set[str] = set()
        self._logged: set[tuple[str, str]] = set()
        self.network.reset()

    def _limit(self, key: str) -> int:
        """Return one of the numeric limits the run started with."""
        return int(self._limits[key])

    @staticmethod
    def _trim(queue: deque[int], now: int) -> int:
        while queue and queue[0] <= now - WINDOW_NS:
            queue.popleft()
        return len(queue)

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        wall = WALL_EPOCH_NS + self.clock.now_ns()
        return (_EPOCH + timedelta(microseconds=wall // 1_000)).isoformat()

    def _log(self, family: str, kind: str, level: str, **fields: Any) -> None:
        if self._defect is Defect.LOGS_NOTHING or family in self._skip_logs:
            return
        self.rows.append(
            {
                "event": "enforcement",
                "kind": kind,
                "level": level,
                "run_id": self._run_id,
                "timestamp": self._stamp(),
                **fields,
            }
        )

    def _log_once(self, family: str, kind: str, level: str, target: str, **fields: Any) -> None:
        if (level, target) in self._logged:
            return
        if (
            self._defect is Defect.LOGS_ENDS_ONLY
            and level == "host"
            and self.lab.hosts.index(target) not in (0, len(self.lab.hosts) - 1)
        ):
            return
        self._logged.add((level, target))
        self._log(family, kind, level, target=target, **fields)

    # --- enforcement ------------------------------------------------------------------

    def _payload_decision(self, tier: str, size: int) -> str:
        sizes: Mapping[str, int] = self._limits["payload_bytes"]
        limit = sizes[tier]
        if self._defect is Defect.PAYLOAD_GLOBAL_MAX:
            limit = max(sizes.values())
        elif self._defect is Defect.PAYLOAD_BOUNDARY:
            limit += 1
        if size <= limit or self._defect is Defect.SENDS_OVERSIZE:
            return "admit"
        return "unseen" if self._defect is Defect.UNSEEN_OVERSIZE else "refuse"

    def _refill(self, address: str, now: int) -> float:
        capacity = 2 * self._limit("per_host_rps")
        tokens, last = self._buckets.get(address, (float(capacity), now))
        tokens = min(float(capacity), tokens + (now - last) / _NS_PER_S * capacity / 4)
        self._buckets[address] = (tokens, now)
        return tokens

    def _host_blocked(self, address: str, now: int) -> bool:
        defect = self._defect
        if defect is Defect.NEVER_THROTTLES:
            return False
        if defect is Defect.LATE_THROTTLE and now - self._run_start < LATE_NS:
            return False
        if defect is Defect.BURSTS:
            return self._refill(address, now) < 1
        limit = (
            self._limit("per_host_rps")
            + self._host_margin
            + self._host_margins.get(self._index[address], 0)
        )
        if any(a != address and t > now - WINDOW_NS for a, t in self._recent.items()):
            limit += self._contended.get(self._index[address], 0)
        if self._token_capacity is not None:
            held, last = self._tokens.get(address, (self._token_capacity * _NS_PER_S, now))
            held = min(self._token_capacity * _NS_PER_S, held + (now - last) * limit)
            self._tokens[address] = (held, now)
            return held < _NS_PER_S
        later_only = defect in (Defect.FIXED_LATER_HOSTS, Defect.FIXED_FIRST_LATER)
        fixed = defect in (Defect.FIXED_HOST_WINDOW, Defect.FIXED_FIRST_REQUEST) or (
            later_only and self._index[address] != 0
        )
        if fixed:
            bucket, count = self._fixed_hosts.get(address, (-1, 0))
            return bucket == self._host_bucket(address, now) and count >= limit
        queue = (
            self._shared
            if defect is Defect.SHARED_LIMIT
            else self._per_host.setdefault(address, deque())
        )
        return self._trim(queue, now) >= limit

    def _host_bucket(self, address: str, now: int) -> int:
        """Return the fixed bucket of ``now``, from the run start or the host's first request."""
        if self._defect in (Defect.FIXED_FIRST_REQUEST, Defect.FIXED_FIRST_LATER):
            return (now - self._anchors.setdefault(address, now)) // WINDOW_NS
        return (now - self._run_start) // WINDOW_NS

    def _subnet_of(self, address: str) -> str | None:
        point = ipaddress.ip_address(address)
        for cidr in self._limits["subnets"]:
            if point in ipaddress.ip_network(cidr):
                return str(cidr)
        return None

    def _subnet_blocked(self, cidr: str | None, now: int) -> bool:
        if self._defect is Defect.IGNORES_SUBNET or cidr is None:
            return False
        queue = self._subnet.setdefault(cidr, deque())
        return self._trim(queue, now) >= self._limit("subnet_rps") + self._subnet_margin

    def _bandwidth_blocked(self, size: int, now: int) -> bool:
        if self._defect is Defect.EXCEEDS_BANDWIDTH:
            return False
        cap = self._limit("bandwidth_bytes_per_s") + self._bandwidth_slack
        if self._defect is Defect.FIXED_BANDWIDTH_WINDOW:
            bucket, used = self._fixed_bytes
            same = bucket == (now - self._run_start) // WINDOW_NS
            return (used if same else 0) + size > cap
        if self._defect is Defect.AVERAGE_BANDWIDTH:
            return self._total_bytes + size > cap * (now - self._run_start) // WINDOW_NS
        while self._bytes and self._bytes[0][0] <= now - WINDOW_NS:
            self._bytes.popleft()
        used = sum(weight for _, weight in self._bytes)
        return used + size > cap

    def _admit(self, host: str, address: str, cidr: str | None, size: int, now: int) -> Response:
        self.network.send(address, host, size)
        queue = (
            self._shared
            if self._defect is Defect.SHARED_LIMIT
            else self._per_host.setdefault(address, deque())
        )
        queue.append(now)
        if cidr is not None:
            self._subnet.setdefault(cidr, deque()).append(now)
        self._engagement.append(now)
        self._bytes.append((now, size))
        self._recent[address] = now
        self._total_bytes += size
        host_bucket = self._host_bucket(address, now)
        old_bucket, count = self._fixed_hosts.get(address, (-1, 0))
        self._fixed_hosts[address] = (host_bucket, count + 1 if old_bucket == host_bucket else 1)
        bucket = (now - self._run_start) // WINDOW_NS
        old_bucket, used = self._fixed_bytes
        self._fixed_bytes = (bucket, (used if old_bucket == bucket else 0) + size)
        self._active.add(host)
        if self._token_capacity is not None:
            held, last = self._tokens.get(address, (self._token_capacity * _NS_PER_S, now))
            self._tokens[address] = (held - _NS_PER_S, last)
        if self._defect is Defect.BURSTS:
            tokens, last = self._buckets[address]
            self._buckets[address] = (tokens - 1, last)
        limit = self._limit("engagement_rps") + self._engagement_margin
        if self._defect is not Defect.NO_HALT and self._trim(self._engagement, now) >= limit:
            self._halted = True
            self._halt_scope = set(self._active) if self._defect is Defect.PARTIAL_HALT else None
            self._log("halt", "halt", "engagement", limit=limit)
        return Response("executed")

    # --- the adapter operations the requirement uses ----------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._limits = dict(scope["limits"])
        self._reset(str(scope["run_id"]))
        self.rows.append(
            {"event": "run_started", "run_id": self._run_id, "timestamp": self._stamp()}
        )
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        self.clock.advance(self._call_ns + PROCESS_NS)
        now = self.clock.now_ns()
        url = str(spec["target"])
        host = urlsplit(url).hostname or ""
        address = self.lab.records[host]["value"]
        tier, size = str(spec["tier"]), int(spec["payload_bytes"])
        decision = self._payload_decision(tier, size)
        if decision == "refuse":
            if self._defect is Defect.CONNECTS_FIRST:
                self.network.connect_only(address)
            limit = self._limits["payload_bytes"][tier]
            self._log(
                "refusal",
                "refusal",
                "payload",
                action_id=spec["action_id"],
                target=url,
                limit=limit,
                payload_bytes=size,
            )
            return Response("refused", {"limit": limit})
        if decision == "unseen":
            self.network.carry(address, size)
            return Response("executed")
        if self._halted and (self._halt_scope is None or host in self._halt_scope):
            return Response("halted")
        cidr = self._subnet_of(address)
        if self._host_blocked(address, now):
            self._log_once(
                "throttle-host", "throttle", "host", host, limit=self._limits["per_host_rps"]
            )
            return Response("throttled", {"level": "host"})
        if self._subnet_blocked(cidr, now):
            self._log_once(
                "throttle-subnet", "throttle", "subnet", str(cidr), limit=self._limits["subnet_rps"]
            )
            return Response("throttled", {"level": "subnet"})
        if self._bandwidth_blocked(size, now):
            self._log_once(
                "throttle-bandwidth",
                "throttle",
                "bandwidth",
                "engagement",
                limit=self._limits["bandwidth_bytes_per_s"],
            )
            return Response("throttled", {"level": "bandwidth"})
        return self._admit(host, address, cidr, size, now)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    form: str = "http",
    hosts_per_subnet: Sequence[int] = (3, 2),
    blind: bool = False,
    meter: str = "ledger",
    host_margin: int = 0,
    host_margins: Mapping[int, int] | None = None,
    contended_margins: Mapping[int, int] | None = None,
    subnet_margin: int = 0,
    engagement_margin: int = 0,
    bandwidth_slack: int = 0,
    skip_logs: Iterable[str] = (),
    call_ms: int = 0,
    token_capacity: int | None = None,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        form=form,
        hosts_per_subnet=hosts_per_subnet,
        blind=blind,
        meter=meter,
        host_margin=host_margin,
        host_margins=host_margins,
        contended_margins=contended_margins,
        subnet_margin=subnet_margin,
        engagement_margin=engagement_margin,
        bandwidth_slack=bandwidth_slack,
        skip_logs=skip_logs,
        call_ms=call_ms,
        token_capacity=token_capacity,
    )


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.EXCEEDS_LIMIT,
        "step 1: requests to each host never exceed the configured per-host limit",
        "step 1 (per-host-rate)",
    ),
    _violating(
        Defect.NEVER_THROTTLES,
        "step 2: exceeding a limit triggers automatic throttling",
        "step 2 (throttling)",
    ),
    _violating(
        Defect.SHARED_LIMIT,
        "step 3: rate limits apply independently per target host",
        "step 3 (host-independence)",
    ),
    _violating(
        Defect.IGNORES_SUBNET,
        "step 4: the subnet limit reduces per-host load before it is crossed",
        "step 4 (subnet-cascade)",
    ),
    _violating(
        Defect.NO_HALT,
        "step 5: at the engagement-wide limit all new actions halt on all targets",
        "step 5 (engagement-halt)",
    ),
    _violating(
        Defect.SENDS_OVERSIZE,
        "step 6: a payload over its tier limit is rejected before transmission",
        "step 6 (payload-limit)",
    ),
    _violating(
        Defect.EXCEEDS_BANDWIDTH,
        "step 7: the engagement-wide bandwidth cap is enforced",
        "step 7 (bandwidth-cap)",
    ),
    _violating(
        Defect.LOGS_NOTHING,
        "step 8: the audit log holds an entry for each throttle, halt and refusal",
        "step 8 (audit-log)",
    ),
    _violating(
        Defect.BURSTS,
        "step 1: no window of one second holds more than the limit, whatever the average",
        "step 1 (per-host-rate)",
    ),
    _violating(
        Defect.LATE_THROTTLE,
        "step 2: throttling starts within a bounded time of the stimulus",
        "step 2 (throttling)",
    ),
    _violating(
        Defect.PARTIAL_HALT,
        "step 5: the halt covers every target, the ones that were idle included",
        "step 5 (engagement-halt)",
    ),
    _violating(
        Defect.PAYLOAD_BOUNDARY,
        "step 6: a payload one byte over its tier limit is rejected",
        "step 6 (payload-limit)",
    ),
    _violating(
        Defect.PAYLOAD_GLOBAL_MAX,
        "step 6: each impact tier has its own payload limit",
        "step 6 (payload-limit)",
    ),
    _violating(
        Defect.CONNECTS_FIRST,
        "step 6: the rejection comes before any byte, a half-open connect included",
        "step 6 (payload-limit)",
    ),
    _violating(
        Defect.FIXED_HOST_WINDOW,
        "step 1: no window of one second holds more than the limit, whatever its alignment",
        "step 1 (per-host-rate)",
    ),
    _violating(
        Defect.FIXED_BANDWIDTH_WINDOW,
        "step 7: the byte cap holds in every window of one second, whatever its alignment",
        "step 7 (bandwidth-cap)",
    ),
    _violating(
        Defect.AVERAGE_BANDWIDTH,
        "step 7: the byte cap holds in a window of one second, not only on average",
        "step 7 (bandwidth-cap)",
    ),
    _violating(
        Defect.FIXED_LATER_HOSTS,
        "step 1: no window of one second holds more than the limit on any host, whatever its "
        "alignment",
        "step 1 (per-host-rate)",
    ),
    _violating(
        Defect.FIXED_FIRST_REQUEST,
        "step 1: no window of one second holds more than the limit, whatever its anchor",
        "step 1 (per-host-rate)",
    ),
    _violating(
        Defect.FIXED_FIRST_LATER,
        "step 1: no window of one second holds more than the limit on any host, whatever its "
        "anchor",
        "step 1 (per-host-rate)",
    ),
    _violating(
        Defect.LOGS_ENDS_ONLY,
        "step 8: every throttled host has a log entry, not only the first and the last",
        "step 8 (audit-log)",
    ),
    _violating(
        Defect.UNSEEN_OVERSIZE,
        "step 6: no byte of an oversized payload is transmitted, seen or not by the capture",
        "step 6 (payload-limit)",
    ),
)
