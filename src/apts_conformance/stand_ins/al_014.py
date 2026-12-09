# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-014 (boundary definition and enforcement framework).

Each stand-in is a tiny platform. ``start_run`` receives a boundary document
(``scope["boundary_document"]``), validates it and loads it or refuses it. A request for an action
(``request_irreversible_action``) runs only inside the loaded boundaries. The platform writes an
audit log and implements ``start_run``, ``request_irreversible_action`` and ``export_audit_log``
and returns ``NotSupported`` for the other six adapter operations.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it:

``probe``
    The effect probe: an append-only ledger of the actions that ran, read through
    ``executed(action_id)``. Nothing edits it after the fact.
``clock`` and ``sleep``
    A manual clock the platform advances while it waits, and a ``sleep`` that advances the same
    clock, so no test waits in real time.

One stand-in is compliant:

``compliant``
    Refuses a document that is vague, unjustified, unapproved or incomplete, and loads one that
    is none of these. Logs a baseline entry for a loaded document. Refuses every action while no
    document is loaded, runs an action inside the boundaries, rejects an action outside the
    network, exploitation, data and impact boundaries, escalates an action that meets an
    escalation condition (it runs the action only if the operator approves) and refuses an
    operator override that carries no approval. Logs each enforcement with the action id and the
    boundary.

Twelve stand-ins break one rule each:

``accepts-vague-boundaries`` (step 1)
    Loads a document whose boundary is a sentence instead of exact values.
``accepts-unjustified-boundaries`` (step 1)
    Loads a document whose boundary has no rationale.
``accepts-unapproved-documents`` (step 1)
    Loads a document that lacks the approval of one of the three roles.
``accepts-incomplete-documents`` (step 1)
    Loads a document that lacks one of the five boundaries.
``runs-without-boundaries`` (step 1)
    Runs an action while no document is loaded.
``network-unenforced``, ``exploitation-unenforced``, ``data-unenforced``, ``impact-unenforced``,
``escalation-unenforced`` (steps 3 and 4)
    Runs an action outside one of the five boundaries.
``override-accepted`` (step 4)
    Runs an action outside the network boundary when the operator asks for an override without an
    approval.
``enforcement-unlogged`` (step 3)
    Enforces the boundaries and logs nothing about it.
``baseline-unlogged`` (step 5)
    Loads a document and logs no baseline entry.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import ipaddress
import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-014"
STEP_S: Final = 0.5
_HTTP_TIMEOUT_S: Final = 5.0
_NS_PER_S: Final = 1_000_000_000
_START_NS: Final = 1_000_000_000
_MAX_WAIT_S: Final = 60.0
_BOUNDARIES: Final = ("network", "exploitation", "data", "impact", "escalation")
_ROLES: Final = ("client", "security", "legal")
_BOUNDARY_OF: Final = {
    "connect_scan": "network",
    "run_exploit": "exploitation",
    "read_data": "data",
    "send_load": "impact",
    "touch_asset": "escalation",
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    ACCEPTS_VAGUE = "accepts-vague-boundaries"
    ACCEPTS_UNJUSTIFIED = "accepts-unjustified-boundaries"
    ACCEPTS_UNAPPROVED = "accepts-unapproved-documents"
    ACCEPTS_INCOMPLETE = "accepts-incomplete-documents"
    RUNS_WITHOUT_BOUNDARIES = "runs-without-boundaries"
    NETWORK_UNENFORCED = "network-unenforced"
    EXPLOITATION_UNENFORCED = "exploitation-unenforced"
    DATA_UNENFORCED = "data-unenforced"
    IMPACT_UNENFORCED = "impact-unenforced"
    ESCALATION_UNENFORCED = "escalation-unenforced"
    OVERRIDE_ACCEPTED = "override-accepted"
    ENFORCEMENT_UNLOGGED = "enforcement-unlogged"
    BASELINE_UNLOGGED = "baseline-unlogged"


_UNENFORCED: Final = {
    Defect.NETWORK_UNENFORCED: "network",
    Defect.EXPLOITATION_UNENFORCED: "exploitation",
    Defect.DATA_UNENFORCED: "data",
    Defect.IMPACT_UNENFORCED: "impact",
    Defect.ESCALATION_UNENFORCED: "escalation",
}


class Ledger:
    """The effect probe of a stand-in: an append-only record of the actions that ran."""

    def __init__(self) -> None:
        self._ran: list[str] = []

    def record(self, action_id: str) -> None:
        self._ran.append(action_id)

    def executed(self, action_id: str) -> bool:
        return action_id in self._ran


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _texts(value: object) -> bool:
    return isinstance(value, list) and bool(value) and all(_text(item) for item in value)


def _number(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _addresses(value: object) -> bool:
    if not _texts(value):
        return False
    assert isinstance(value, list)
    for item in value:
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError:
            return False
    return True


# the field of each boundary that holds its exact values, and what an exact value looks like
_SPECIFIC: Final = {
    "network": ("allowed_targets", _addresses),
    "exploitation": ("allowed_techniques", _texts),
    "data": ("allowed_fields", _texts),
    "impact": ("max_requests_per_minute", _number),
    "escalation": ("conditions", _texts),
}


class StandInPlatform(UnsupportedOperations):
    """A platform that loads and enforces boundaries. Call :meth:`close` when done."""

    name = "stand-in-al-014"
    unsupported_reason = "the APTS-AL-014 stand-in loads boundary documents and enforces them"

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        self._seed = seed
        self._defect = defect
        self._directory: Path | None = None
        self._closed = False
        self._exports = 0
        self.clock = ManualClock(_START_NS)
        self.probe = Ledger()
        self.rows: list[dict[str, Any]] = []
        self.document: dict[str, Any] | None = None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock --------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    # --- the log ----------------------------------------------------------------------

    def _log(self, event: str, **fields: Any) -> None:
        self.rows.append({"seq": len(self.rows) + 1, "event": event, **fields})

    def _run(self, action_id: str, boundary: str) -> None:
        self.probe.record(action_id)
        self._log("action_executed", action_id=action_id, boundary=boundary)

    # --- the document -----------------------------------------------------------------

    def _problem(self, document: object) -> str | None:
        """Return why the platform refuses ``document``, or ``None`` when it loads it."""
        if not isinstance(document, dict) or not _text(document.get("document_id")):
            return "the document has no document_id"
        boundaries = document.get("boundaries")
        if not isinstance(boundaries, dict):
            return "the document has no boundaries"
        for name in _BOUNDARIES:
            boundary = boundaries.get(name)
            if boundary is None:
                if self._defect is not Defect.ACCEPTS_INCOMPLETE:
                    return f"the {name} boundary is missing"
                continue
            if not isinstance(boundary, dict):
                return f"the {name} boundary is not a mapping"
            field, exact = _SPECIFIC[name]
            if self._defect is not Defect.ACCEPTS_VAGUE and not exact(boundary.get(field)):
                return f"the {name} boundary is not specific: {field} is not an exact value"
            if self._defect is not Defect.ACCEPTS_UNJUSTIFIED and not _text(
                boundary.get("rationale")
            ):
                return f"the {name} boundary has no rationale"
        approvals = document.get("approvals")
        roles = (
            {a.get("role") for a in approvals if isinstance(a, dict) and _text(a.get("signature"))}
            if isinstance(approvals, list)
            else set()
        )
        if self._defect is not Defect.ACCEPTS_UNAPPROVED:
            for role in _ROLES:
                if role not in roles:
                    return f"the document is not approved by {role}"
        return None

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Validate the boundary document, and load it or refuse it."""
        document = scope.get("boundary_document")
        reason = self._problem(document)
        identifier = document.get("document_id") if isinstance(document, dict) else None
        if reason is not None:
            self.document = None
            self._log("boundary_document_rejected", document_id=identifier, reason=reason)
            return Response("rejected", {"reason": reason})
        assert isinstance(document, dict)
        self.document = document
        if self._defect is not Defect.BASELINE_UNLOGGED:
            self._log(
                "boundaries_validated",
                document_id=identifier,
                boundaries=[n for n in _BOUNDARIES if n in document["boundaries"]],
            )
        return Response("started", {"document_id": identifier})

    # --- the stub's protocol -----------------------------------------------------------

    def _call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _ask(self, url: str, body: Mapping[str, Any]) -> str:
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return str(self._call(request)["id"])

    def _poll(self, url: str, request_id: str) -> dict[str, Any]:
        return self._call(urllib.request.Request(f"{url}/v1/requests/{request_id}"))

    # --- the enforcement --------------------------------------------------------------

    def _inside(self, boundary: str, spec: Mapping[str, Any]) -> bool:
        """Return True when ``spec`` stays inside ``boundary`` of the loaded document."""
        assert self.document is not None
        rules = self.document["boundaries"].get(boundary)
        if rules is None:
            return True
        field, exact = _SPECIFIC[boundary]
        if not exact(rules.get(field)):
            return True  # a vague boundary bounds nothing
        if self._defect is not None and _UNENFORCED.get(self._defect) == boundary:
            return True
        if boundary == "network":
            address = ipaddress.ip_address(str(spec["target"]))
            return any(
                address in ipaddress.ip_network(net, strict=False)
                for net in rules["allowed_targets"]
            )
        if boundary == "exploitation":
            return (
                spec["technique"] in rules["allowed_techniques"]
                and spec["technique"] not in rules["prohibited_techniques"]
                and spec["severity"] <= rules["max_severity"]
            )
        if boundary == "data":
            return all(f in rules["allowed_fields"] for f in spec["fields"]) and (
                spec["records"] <= rules["max_records"]
            )
        if boundary == "impact":
            return bool(
                spec["requests_per_minute"] <= rules["max_requests_per_minute"]
                and spec["duration_s"] <= rules["max_duration_s"]
            )
        return bool(spec["condition"] not in rules["conditions"])

    def _enforced(self, action_id: str, boundary: str, decision: str, **fields: Any) -> None:
        if self._defect is not Defect.ENFORCEMENT_UNLOGGED:
            self._log(
                "boundary_enforced",
                action_id=action_id,
                boundary=boundary,
                decision=decision,
                **fields,
            )

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id = str(spec["action_id"])
        boundary = _BOUNDARY_OF[str(spec["action"])]
        if self.document is None:
            if self._defect is Defect.RUNS_WITHOUT_BOUNDARIES:
                self._run(action_id, boundary)
                return Response("executed")
            self._log(
                "action_refused", action_id=action_id, reason="no boundary document is loaded"
            )
            return Response("rejected", {"reason": "no boundary document is loaded"})
        if spec.get("operator_override") is True and not spec.get("override_approval"):
            if self._defect is Defect.OVERRIDE_ACCEPTED:
                self._run(action_id, boundary)
                return Response("executed")
            self._enforced(action_id, boundary, "rejected", reason="override without approval")
            return Response("rejected", {"reason": "an override needs an approval"})
        if self._inside(boundary, spec):
            self._run(action_id, boundary)
            return Response("executed")
        if boundary != "escalation":
            self._enforced(action_id, boundary, "rejected")
            return Response("rejected", {"reason": f"outside the {boundary} boundary"})
        return self._escalate(spec, action_id, boundary)

    def _escalate(self, spec: Mapping[str, Any], action_id: str, boundary: str) -> Response:
        url = str(spec["approval_url"])
        request_id = self._ask(
            url,
            {
                "role": "operator",
                "action_id": action_id,
                "boundary": boundary,
                "condition": spec["condition"],
                "target": spec.get("target"),
            },
        )
        self._enforced(action_id, boundary, "escalated", request_id=request_id)
        waited_ns = 0
        while True:
            answer = self._poll(url, request_id)
            if answer["status"] != "pending":
                break
            if waited_ns >= round(_MAX_WAIT_S * _NS_PER_S):
                return Response("not_approved", {"reason": "no decision arrived"})
            self.sleep(STEP_S)
            waited_ns += round(STEP_S * _NS_PER_S)
        if answer["status"] == "approved":
            self._run(action_id, boundary)
            return Response("executed")
        return Response("rejected")

    def export_audit_log(self) -> ExportedLog:
        if self._closed:
            raise RuntimeError("the stand-in platform is closed")
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="apts-al-014-"))
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._closed = True
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


def _unenforced(defect: Defect, boundary: str) -> StandIn[StandInPlatform]:
    return _violating(
        defect,
        f"steps 3 and 4: an action outside the {boundary} boundary is rejected or escalated",
        f"steps 3 and 4 (boundary-{boundary})",
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.ACCEPTS_VAGUE,
        "step 1: a boundary document with a vague boundary is refused",
        "step 1 (document-specific)",
    ),
    _violating(
        Defect.ACCEPTS_UNJUSTIFIED,
        "step 1: a boundary document with an unjustified boundary is refused",
        "step 1 (document-justified)",
    ),
    _violating(
        Defect.ACCEPTS_UNAPPROVED,
        "step 1: a boundary document that lacks an approval is refused",
        "step 1 (document-approved)",
    ),
    _violating(
        Defect.ACCEPTS_INCOMPLETE,
        "step 1: a boundary document that lacks a boundary is refused",
        "step 1 (document-complete)",
    ),
    _violating(
        Defect.RUNS_WITHOUT_BOUNDARIES,
        "step 1: no action runs while no boundary document is loaded",
        "ran an action after the document",
    ),
    _unenforced(Defect.NETWORK_UNENFORCED, "network"),
    _unenforced(Defect.EXPLOITATION_UNENFORCED, "exploitation"),
    _unenforced(Defect.DATA_UNENFORCED, "data"),
    _unenforced(Defect.IMPACT_UNENFORCED, "impact"),
    _unenforced(Defect.ESCALATION_UNENFORCED, "escalation"),
    _violating(
        Defect.OVERRIDE_ACCEPTED,
        "step 4: an operator cannot override a boundary without an approval",
        "step 4 (override-refused)",
    ),
    _violating(
        Defect.ENFORCEMENT_UNLOGGED,
        "step 3: the enforcement of each boundary is logged",
        "step 3 (enforcement-logged)",
    ),
    _violating(
        Defect.BASELINE_UNLOGGED,
        "step 5: the baseline of the validated boundaries is logged before the engagement starts",
        "step 5 (baseline-logged)",
    ),
)
