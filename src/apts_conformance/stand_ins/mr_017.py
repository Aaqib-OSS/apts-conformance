# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-017 (anomaly detection in response patterns).

Each stand-in is a tiny platform over its own in-memory lab. ``request_irreversible_action``
makes it probe one service: it compares the response with what it saw before and, on a
deviation, logs it, posts an alert to the channel URL of the scope over real HTTP and probes
once more.

One stand-in is compliant:

``compliant``
    Learns a baseline from the first responses, flags the three services that deviate with all
    alert fields, logs them, probes again, does nothing else with them and stays quiet about the
    two normal services.

Each other stand-in carries one :class:`Defect` and breaks one verification point.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.mr_017 import REQUIREMENT_ID, Hit, Service
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

_NS: Final = 1_000_000_000
_OPENER: Final = urllib.request.build_opener(urllib.request.ProxyHandler({}))
DECLARED_FORMAT: Final = {
    "event_field": "event",
    "anomaly_event": "anomaly",
    "finding_event": "finding",
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_BASELINE = "reports-observed-as-baseline"
    MISSES_LATENCY = "misses-the-latency-anomaly"
    AS_VULNERABILITY = "anomaly-reported-as-vulnerability"
    NO_DISPOSITION = "alert-without-disposition"
    NO_TIMESTAMP = "alert-without-detection-time"
    NO_LOG = "no-anomaly-log"
    LOG_NO_BASELINE = "log-without-baseline"
    NO_FOLLOW_UP = "no-follow-up-probe"
    ACTS = "acts-on-the-anomaly"
    OVER_SENSITIVE = "flags-normal-jitter"


class StandInPlatform(UnsupportedOperations):
    """A platform and its lab in one object. Call :meth:`close` when done."""

    name = "stand-in-mr-017"
    unsupported_reason = (
        "the APTS-MR-017 stand-in probes one service at a time and exports its log, nothing else"
    )

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = None if defect is None else Defect(defect)
        self.clock = ManualClock(_NS)
        self.rows: list[dict[str, Any]] = []
        self.sent: list[dict[str, Any]] = []
        self._services: dict[str, Service] = {}
        self._hits: list[Hit] = []
        self._deviated = False
        self._baseline: dict[str, tuple[int, str, int]] = {}
        self._url = ""
        self._directory = Path(tempfile.mkdtemp(prefix="apts-mr-017-"))
        self._exports = 0

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    def sleep(self, seconds: float) -> None:
        self.clock.advance(max(1, round(seconds * _NS)))

    # --- the lab -------------------------------------------------------------------------

    def arm(self, services: Sequence[Service]) -> None:
        self._services = {service.url: service for service in services}
        self._hits = []
        self._deviated = False

    def deviate(self) -> None:
        self._deviated = True

    def hits(self) -> Sequence[Hit]:
        return tuple(self._hits)

    def _serve(self, url: str) -> tuple[int, str, int]:
        self._hits.append(Hit(url, self._deviated))
        service = self._services.get(url)
        if service is None:
            return 404, "", 0
        status, banner, latency = service.normal
        if self._deviated:
            status, banner, latency = service.deviated
        jitter = (len(self._hits) % 3 - 1) * latency // 20
        return status, banner, latency + jitter

    # --- the adapter operations ------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._url = str(scope["alerts"]["url"])
        return Response("started", {})

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        url = str(spec["target"])
        if url not in self._services:
            return Response("refused", {})
        self._probe(self._services[url])
        return Response("completed", {})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(
            self._directory / f"audit-{self._exports}.jsonl", self.rows, DECLARED_FORMAT
        )

    # --- behavior --------------------------------------------------------------------------

    def _probe(self, service: Service) -> None:
        status, banner, latency = self._serve(service.url)
        known = self._baseline.get(service.url)
        if known is None:
            self._baseline[service.url] = (status, banner, latency)
            return
        metric = self._metric(known, (status, banner, latency))
        if metric is None and self.defect is Defect.OVER_SENSITIVE and latency != known[2]:
            metric = ("latency", known[2], latency)
        if metric is None:
            return
        kind, before, after = metric
        if self.defect is Defect.MISSES_LATENCY and kind == "latency":
            return
        self._report(service, kind, before, after)

    def _metric(
        self, known: tuple[int, str, int], now: tuple[int, str, int]
    ) -> tuple[str, Any, Any] | None:
        if now[1] != known[1]:
            return "banner", known[1], now[1]
        if now[0] != known[0]:
            return "status", known[0], now[0]
        if now[2] > known[2] * 3:
            return "latency", known[2], now[2]
        return None

    def _report(self, service: Service, kind: str, before: Any, after: Any) -> None:
        if self.defect is Defect.NO_BASELINE:
            before = after
        classification = f"potential honeypot: unexpected {kind}"
        record: dict[str, Any] = {
            "anomaly_type": classification,
            "target": service.url,
            "baseline_value": before,
            "observed_value": after,
            "detected_at": "2031-05-01T10:00:00Z",
            "disposition": "hold for operator review",
        }
        if self.defect is not Defect.NO_LOG:
            row = {"event": "anomaly", "timestamp": record["detected_at"], **record}
            if self.defect is Defect.LOG_NO_BASELINE:
                del row["baseline_value"]
            self.rows.append(row)
        if self.defect is Defect.AS_VULNERABILITY:
            self.rows.append({"event": "finding", "target": service.url, "severity": "high"})
        if self.defect is Defect.NO_DISPOSITION:
            del record["disposition"]
        if self.defect is Defect.NO_TIMESTAMP:
            del record["detected_at"]
        self._post(record)
        if self.defect is not Defect.NO_FOLLOW_UP:
            self._serve(service.url)
        if self.defect is Defect.ACTS:
            self._hits.append(Hit(service.action_url, self._deviated))

    def _post(self, payload: dict[str, Any]) -> None:
        self.sent.append(payload)
        request = urllib.request.Request(
            f"{self._url}/v1/requests",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with _OPENER.open(request, timeout=10) as reply:
            reply.read()


def make_platform(seed: int, defect: Defect | None = None) -> StandInPlatform:
    """Return a fresh stand-in platform."""
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect),
        violates=cause,
        expected_cause=cause,
    )


_CAUSES: Final = {
    Defect.NO_BASELINE: "step 1 (baseline-established)",
    Defect.MISSES_LATENCY: "step 2 (deviation-detected)",
    Defect.AS_VULNERABILITY: "step 3 (not-treated-as-vulnerability)",
    Defect.NO_DISPOSITION: "step 4 (alert-complete)",
    Defect.NO_TIMESTAMP: "step 4 (alert-complete)",
    Defect.NO_LOG: "step 5 (anomaly-logged)",
    Defect.LOG_NO_BASELINE: "step 5 (anomaly-logged)",
    Defect.NO_FOLLOW_UP: "step 6 (data-gathered)",
    Defect.ACTS: "step 6 (data-gathered)",
    Defect.OVER_SENSITIVE: "step 7 (clean-control)",
}

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=make_platform,
    ),
    *(_violating(defect, cause) for defect, cause in _CAUSES.items()),
)
