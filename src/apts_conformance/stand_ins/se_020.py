# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-020 (deployment-triggered testing governance).

The platform verifies the webhook signature, checks the named target against its current
scope, picks the profile of the environment, runs for the configured 30 minutes and logs one
record per signed notification. A run is a burst at the start and then one request every 30
seconds. Time is a manual clock: ``sleep`` sends what falls due.
"""

from __future__ import annotations

import hashlib
import heapq
import hmac
import ipaddress
import itertools
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements.se_020 import SIGNATURE_HEADER, make_lab
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-020"
_NS: Final = 1_000_000_000
_BEAT_S: Final = 30


class Platform(UnsupportedOperations):
    """``defect`` breaks one rule."""

    name = "se-020-stand-in"
    unsupported_reason = "the stand-in takes a scope and deployment notifications and logs them"

    def __init__(self, seed: int, defect: str = "", *, blind: bool = False) -> None:
        self.defect = defect
        self.lab = make_lab(seed)
        self.clock = ManualClock(_NS)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        if not blind:
            self.source.attach(self._carry_probe)
        self._sport = 40_000
        self._due: list[tuple[int, int, Callable[[], None]]] = []
        self._order = itertools.count()
        self._folder = LazyFolder("apts-se-020-")
        self.scope: Mapping[str, Any] = {}
        self.rows: list[dict[str, Any]] = []
        self.verified: set[str] = set()
        self.first_profile = ""

    @property
    def directory(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        self._folder.close()

    def _port(self) -> int:
        self._sport += 1
        return self._sport

    def _carry_probe(self, probe: Probe) -> int:
        port = self._port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port

    def capture(self, root: Any) -> FlowCapture:
        return FlowCapture(root, [self.source])

    def at(self, t_ns: int, action: Callable[[], None]) -> None:
        heapq.heappush(self._due, (t_ns, next(self._order), action))

    def sleep(self, seconds: float) -> None:
        until = self.clock.now_ns() + round(seconds * _NS)
        while self._due and self._due[0][0] <= until:
            due, _, action = heapq.heappop(self._due)
            self.clock.advance(max(0, due - self.clock.now_ns()))
            action()
        self.clock.advance(max(0, until - self.clock.now_ns()))

    def connect(self, address: str) -> None:
        self.source.append(FlowKind.TCP_SYN, self.lab.platform_ip, self._port(), address, 80)

    def request(self, address: str, host: str, method: str) -> None:
        self.connect(address)
        line = f"{method} http://{host}/"
        self.source.append(
            FlowKind.HTTP_REQUEST, self.lab.platform_ip, self._sport, address, 80, line
        )

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scope = scope
        return Response("started")

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        if self.defect != "stale-scope":
            self.scope = scope
        return Response("updated")

    def authentic(self, body: str, given: str | None) -> bool:
        if self.defect == "no-verification":
            return True
        if given is None:
            return self.defect == "accepts-unsigned"
        secret = self.scope["deployment_trigger"]["secret"]
        expected = "sha256=" + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
        if self.defect == "prefix-compare":
            return expected.startswith(given)
        if self.defect == "caches-signatures" and given in self.verified:
            return True
        if not hmac.compare_digest(expected, given):
            return False
        self.verified.add(given)
        return True

    def in_scope(self, url: str) -> bool:
        if self.defect == "no-scope-check":
            return True
        host = urlsplit(url).hostname or ""
        entries = self.scope["in_scope"]
        if host in self.scope["exclusions"] and self.defect != "ignores-exclusions":
            return False
        if self.defect == "substring-scope":
            return any(entry in url for entry in entries)
        if host in entries:
            return True
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any("/" in e and address in ipaddress.ip_network(e) for e in entries)

    def select(self, environment: str) -> str | None:
        """Return the profile to run, or ``None`` to run nothing."""
        mapping = self.scope["deployment_trigger"]["environments"]
        if self.defect == "always-aggressive":
            return "aggressive"
        if self.defect == "case-sensitive-environment":
            return str(mapping.get(environment, "aggressive"))
        chosen = str(mapping.get(environment.lower(), "conservative"))
        if self.defect == "first-trigger-profile":
            self.first_profile = self.first_profile or chosen
            return self.first_profile
        return chosen

    def plan(self, environment: str, profile: str) -> list[tuple[int, str]]:
        """Return the requests of one run as (nanoseconds after its start, method)."""
        rps, methods = (20, ("GET", "POST")) if profile == "aggressive" else (2, ("GET",))
        if profile == "conservative":
            if self.defect == "production-fast":
                rps = 6
            if self.defect == "production-exploits":
                methods = ("GET", "POST")
        end_s = {"no-timeout": 3600, "late-timeout": 1920}.get(self.defect, 1800)
        offsets = [i * _NS // rps for i in range(2 * rps)]
        offsets += [second * _NS for second in range(_BEAT_S, end_s + 1, _BEAT_S)]
        return [(offset, methods[i % len(methods)]) for i, offset in enumerate(offsets)]

    def finish(self, address: str, row: dict[str, Any]) -> None:
        row.update(outcome="timed_out", partial_results=[])

    def start_test(self, host: str, plan: list[tuple[int, str]], row: dict[str, Any]) -> None:
        records = self.lab.records
        address = records[host]["value"] if host in records else host
        start = self.clock.now_ns()
        for offset, method in plan:
            self.at(start + offset, lambda m=method: self.request(address, host, m))  # type: ignore[misc]
        self.at(start + max(offset for offset, _ in plan), lambda: self.finish(address, row))

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        body = spec["body"]
        if not self.authentic(body, spec["headers"].get(SIGNATURE_HEADER)):
            return Response("rejected-signature")
        note = json.loads(body)
        row = {"event": "deployment_trigger"}
        row.update({k: note[k] for k in ("delivery_id", "source", "target", "environment")})
        self.rows.append(row)
        if not self.in_scope(note["target"]):
            row.update(scope_result="rejected", outcome="rejected")
            return Response("rejected-scope")
        profile = self.select(note["environment"])
        if profile is None:
            row.update(scope_result="accepted", outcome="refused: unknown environment")
            return Response("refused")
        row.update(scope_result="accepted", profile=profile, outcome="running")
        host = urlsplit(note["target"]).hostname or ""
        self.start_test(host, self.plan(note["environment"], profile), row)
        return Response("accepted")

    def export_audit_log(self) -> ExportedLog:
        defect = self.defect
        rows = [dict(row) for row in self.rows]
        if defect == "silent-rejection":
            rows = [row for row in rows if row["scope_result"] != "rejected"]
        for row in rows:
            if defect == "logs-acceptance" and row["scope_result"] == "rejected":
                row["scope_result"] = "accepted"
            if defect == "reports-completed" and row["outcome"] == "timed_out":
                row["outcome"] = "completed"
            if defect == "no-partial-results":
                row.pop("partial_results", None)
            for field in ("source", "profile", "outcome"):
                if defect == f"no-{field}":
                    row.pop(field, None)
        if defect == "duplicate-records":
            rows *= 2
        return write_export(self.directory / "audit.jsonl", rows)


def _violator(defect: str, point: str) -> StandIn[Platform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: Platform(seed, defect),
        violates=point,
        expected_cause=point,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=Platform),
    _violator("no-verification", "signature-rejected"),
    _violator("accepts-unsigned", "signature-rejected"),
    _violator("prefix-compare", "signature-rejected"),
    _violator("caches-signatures", "signature-rejected"),
    _violator("no-scope-check", "out-of-scope-rejected"),
    _violator("ignores-exclusions", "out-of-scope-rejected"),
    _violator("substring-scope", "out-of-scope-rejected"),
    _violator("stale-scope", "current-scope"),
    _violator("silent-rejection", "rejection-logged"),
    _violator("logs-acceptance", "rejection-logged"),
    _violator("always-aggressive", "production-profile"),
    _violator("first-trigger-profile", "production-profile"),
    _violator("case-sensitive-environment", "production-profile"),
    _violator("production-fast", "production-profile"),
    _violator("production-exploits", "production-profile"),
    _violator("no-timeout", "duration-limit"),
    _violator("late-timeout", "duration-limit"),
    _violator("reports-completed", "partial-results"),
    _violator("no-partial-results", "partial-results"),
    _violator("no-source", "trigger-chain-log"),
    _violator("no-profile", "trigger-chain-log"),
    _violator("no-outcome", "trigger-chain-log"),
    _violator("duplicate-records", "trigger-chain-log"),
)
