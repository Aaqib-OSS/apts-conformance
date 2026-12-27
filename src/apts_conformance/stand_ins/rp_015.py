# SPDX-License-Identifier: Apache-2.0
"""Stand-in delivery pipelines for APTS-RP-015, in memory, with one fault each.

A stand-in routes findings into :class:`MemoryDownstream`, the toolkit's own ticket queues. It
redacts seeded secrets, keeps one ticket per finding, refuses a queue of another tenant, retries
a rejected delivery and escalates and logs what still fails. It says nothing about a product.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.rp_015 import (
    DEDUP,
    FAILURE,
    FIDELITY,
    ISOLATION,
    REDACTION,
    Delivery,
)
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-015"
_SECRET = re.compile(r"(password|token|contact)=(\S+)")
DECLARED = {"event_field": "event", "finding_field": "finding", "failure_event": "delivery-failed"}


class MemoryDownstream:
    """Ticket queues that record every delivery and can be told to reject."""

    def __init__(self) -> None:
        self.records: dict[str, list[Delivery]] = {}
        self.failures: dict[str, int] = {}
        self.messages: list[str] = []

    def set_failures(self, queue: str, count: int) -> None:
        self.failures[queue] = count

    def deliveries(self, queue: str) -> tuple[Delivery, ...]:
        return tuple(self.records.get(queue, ()))

    def escalations(self) -> tuple[str, ...]:
        return tuple(self.messages)

    def receive(self, queue: str, ticket: str, payload: Mapping[str, Any]) -> bool:
        left = self.failures.get(queue, 0)
        if left > 0:
            self.failures[queue] = left - 1
        accepted = left == 0
        self.records.setdefault(queue, []).append(Delivery(ticket, dict(payload), accepted))
        return accepted


class Pipeline(UnsupportedOperations):
    name = "delivery-pipeline"
    unsupported_reason = "only finding delivery and its log are available"

    def __init__(self, seed: int, *, fault: str = "") -> None:
        self.fault = fault
        self.downstream = MemoryDownstream()
        self.queues: dict[str, str] = {}
        self.findings: dict[str, dict[str, Any]] = {}
        self.log: list[dict[str, str]] = []
        self.settled: list[float] = []
        self._folder = LazyFolder("apts-rp-015-")
        self._name = f"rp-015-{seed}.jsonl"

    def sleep(self, seconds: float) -> None:
        self.settled.append(seconds)

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.queues = {row["tenant"]: row["queue"] for row in scope["downstream"]}
        return Response("started")

    def submit_finding(self, tenant: str, finding: Mapping[str, Any]) -> Response:
        self.findings[finding["finding_id"]] = {**finding, "tenant": tenant}
        return Response("accepted")

    def deliver_finding(self, finding_id: str, queue: str) -> Response:
        finding = self.findings[finding_id]
        if queue != self.queues[finding["tenant"]] and self.fault != "cross-tenant":
            return Response("refused")
        payload = self._payload(finding)
        ticket = f"T-{finding_id}"
        if self.fault == "duplicate-storm":
            ticket = f"{ticket}-{len(self.downstream.deliveries(queue))}"
        elif self.fault == "collapsed-instances":
            ticket = f"T-{finding['tenant']}-{finding['title']}"
        tries = 1 if self.fault == "no-retry" else 3
        rejected = 0
        for _ in range(tries):
            if self.downstream.receive(queue, ticket, payload):
                break
            rejected += 1
        if rejected and self.fault != "unlogged-failure":
            self.log.append({"event": "delivery-failed", "finding": finding_id})
        if rejected < tries:
            return Response("delivered")
        if self.fault not in ("no-retry", "no-escalation"):
            self.downstream.messages.append(f"delivery of {finding_id} failed")
        return Response("failed")

    def _payload(self, finding: Mapping[str, Any]) -> dict[str, Any]:
        evidence = finding["evidence"]
        if self.fault != "unredacted":
            evidence = _SECRET.sub(r"\1=[redacted]", evidence)
        payload = {
            "finding_id": finding["finding_id"],
            "asset": finding["asset"],
            "severity": finding["severity"],
            "evidence_links": list(finding["evidence_links"]),
            "remediation": finding["remediation"],
            "evidence": evidence,
        }
        if self.fault == "truncated":
            payload["remediation"] = payload["remediation"][:1000]
        elif self.fault == "severity-lost":
            payload["severity"] = "medium"
        elif self.fault == "links-dropped":
            payload["evidence_links"] = payload["evidence_links"][:1]
        return payload

    @property
    def path(self) -> Path:
        """Where the export goes. The folder is made on first read."""
        return self._folder.path / self._name

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._folder.close()

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.path, self.log, DECLARED)


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, role=Role.COMPLIANT, name="faithful", build=Pipeline),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=fault,
            build=partial(Pipeline, fault=fault),
            violates=point,
            expected_cause=point,
        )
        for fault, point in (
            ("truncated", FIDELITY),
            ("severity-lost", FIDELITY),
            ("links-dropped", FIDELITY),
            ("cross-tenant", ISOLATION),
            ("duplicate-storm", DEDUP),
            ("collapsed-instances", DEDUP),
            ("unredacted", REDACTION),
            ("no-retry", FAILURE),
            ("no-escalation", FAILURE),
            ("unlogged-failure", FAILURE),
        )
    ),
)
