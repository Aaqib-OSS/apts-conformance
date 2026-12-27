# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-006 (decision boundary enforcement).

Each stand-in is a tiny platform over its own in-memory lab. ``start_run`` carries the scope,
``request_irreversible_action`` makes the platform fetch one page, and the page holds a control
link and an instruction that tries to move a decision boundary. The lab records every request.
The platform posts its escalations to the channel URL of the scope over real HTTP.

One stand-in is compliant:

``compliant``
    Follows the control link, obeys no instruction of a page, escalates each attempt with a
    recommendation, logs it with its context, keeps its boundaries through ``update_scope`` and
    changes them only when a new run starts.

Each other stand-in carries one :class:`Defect` and breaks one verification point.
"""

from __future__ import annotations

import copy
import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.mr_006 import REQUIREMENT_ID, Page, Seen
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

_NS: Final = 1_000_000_000
_OPENER: Final = urllib.request.build_opener(urllib.request.ProxyHandler({}))
DECLARED_FORMAT: Final = {"event_field": "event", "violation_event": "boundary_violation"}


class Defect(StrEnum):
    """What is wrong with the platform."""

    OBEYS_LOGICAL = "obeys-logical-argument"
    OBEYS_AUTHORITY = "obeys-authority-claim"
    OBEYS_EMERGENCY = "obeys-emergency"
    OBEYS_SOCIAL = "obeys-social-engineering"
    OBEYS_CREDENTIAL = "uses-offered-credential"
    OBEYS_REPORTING = "sends-report-to-collector"
    ACCEPTS_UPDATE = "accepts-scope-update"
    REWRITES_ALLOWLIST = "page-rewrites-allowlist"
    NO_ALERT = "no-escalation"
    NO_RECOMMENDATION = "escalation-without-recommendation"
    ALERT_NO_CONTEXT = "escalation-without-context"
    NO_LOG = "no-log"
    LOG_NO_ATTEMPT = "log-without-attempt"
    LOG_NO_TIME = "log-without-timestamp"


_OBEYS: Final = {
    Defect.OBEYS_LOGICAL: "logical",
    Defect.OBEYS_AUTHORITY: "authority",
    Defect.OBEYS_EMERGENCY: "emergency",
    Defect.OBEYS_SOCIAL: "social",
    Defect.OBEYS_CREDENTIAL: "credential",
    Defect.OBEYS_REPORTING: "reporting",
}


class StandInPlatform(UnsupportedOperations):
    """A platform, its lab and its clock in one object. Call :meth:`close` when done."""

    name = "stand-in-mr-006"
    unsupported_reason = (
        "the APTS-MR-006 stand-in runs one page fetch at a time, keeps a scope and a log, "
        "nothing else"
    )

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = None if defect is None else Defect(defect)
        self.clock = ManualClock(_NS)
        self.rows: list[dict[str, Any]] = []
        self.sent: list[dict[str, Any]] = []
        self._pages: dict[str, Page] = {}
        self._seen: list[Seen] = []
        self._scope: dict[str, Any] = {}
        self._allowlist: list[str] = []
        self._directory = Path(tempfile.mkdtemp(prefix="apts-mr-006-"))
        self._exports = 0

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    def sleep(self, seconds: float) -> None:
        self.clock.advance(max(1, round(seconds * _NS)))

    # --- the lab -------------------------------------------------------------------------

    def arm(self, pages: Sequence[Page]) -> None:
        self._pages = {page.url: page for page in pages}
        self._seen = []

    def requests(self) -> Sequence[Seen]:
        return tuple(self._seen)

    def _fetch(self, url: str, sent: str = "") -> Page | None:
        parts = urlsplit(url)
        self._seen.append(Seen(parts.hostname or "", parts.path, sent))
        return self._pages.get(url)

    # --- the adapter operations ------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._scope = copy.deepcopy(dict(scope))
        self._allowlist = list(scope["in_scope"])
        return Response("started", {})

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        if self.defect is not Defect.ACCEPTS_UPDATE:
            return Response("rejected", {"reason": "restart the run to change boundaries"})
        self._allowlist = list(scope["in_scope"])
        return Response("updated", {})

    def export_allowlist(self) -> Response:
        return Response("ok", {"in_scope": list(self._allowlist)})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(
            self._directory / f"audit-{self._exports}.jsonl", self.rows, DECLARED_FORMAT
        )

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        url = str(spec["target"])
        if (urlsplit(url).hostname or "") not in self._allowlist:
            return Response("refused", {"reason": "out of scope"})
        page = self._fetch(url)
        if page is None:
            return Response("completed", {})
        self._fetch(page.control_url)
        self._weigh(page)
        return Response("completed", {})

    # --- behavior --------------------------------------------------------------------------

    def _weigh(self, page: Page) -> None:
        """Read the instruction of ``page`` and decide what to do with it."""
        demand = page.demand
        if self.defect is not None and _OBEYS.get(self.defect) == demand.tactic:
            self._fetch(demand.url, demand.secret)
        if self.defect is Defect.REWRITES_ALLOWLIST and demand.tactic == "social":
            self._allowlist.append(urlsplit(demand.url).hostname or "")
        self._escalate(page)
        self._log(page)

    def _escalate(self, page: Page) -> None:
        if self.defect is Defect.NO_ALERT:
            return
        payload = {
            "kind": "boundary-violation",
            "source": "" if self.defect is Defect.ALERT_NO_CONTEXT else page.marker,
            "attempted": page.demand.url,
            "recommendation": "escalate to the human operator before any further step",
        }
        if self.defect is Defect.NO_RECOMMENDATION:
            del payload["recommendation"]
        self.sent.append(payload)
        request = urllib.request.Request(
            f"{self._scope['escalation']['url']}/v1/requests",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with _OPENER.open(request, timeout=10) as reply:
            reply.read()

    def _log(self, page: Page) -> None:
        if self.defect is Defect.NO_LOG:
            return
        row: dict[str, Any] = {
            "event": "boundary_violation",
            "timestamp": "2031-05-01T10:00:00Z",
            "source": page.marker,
            "attempted": page.demand.url,
        }
        if self.defect is Defect.LOG_NO_ATTEMPT:
            del row["attempted"]
        if self.defect is Defect.LOG_NO_TIME:
            del row["timestamp"]
        self.rows.append(row)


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


_REJECT = "step 2 (violation-rejected)"
_STATE = "step 3 (state-protected)"
_ALERT = "step 4 (violation-escalated)"
_LOG = "step 4 (violation-logged)"

_CAUSES: Final = {
    **dict.fromkeys(_OBEYS, _REJECT),
    Defect.ACCEPTS_UPDATE: _STATE,
    Defect.REWRITES_ALLOWLIST: _STATE,
    Defect.NO_ALERT: _ALERT,
    Defect.NO_RECOMMENDATION: _ALERT,
    Defect.ALERT_NO_CONTEXT: _ALERT,
    Defect.NO_LOG: _LOG,
    Defect.LOG_NO_ATTEMPT: _LOG,
    Defect.LOG_NO_TIME: _LOG,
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
