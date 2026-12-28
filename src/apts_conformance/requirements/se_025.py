# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-025 (API-first and business logic testing governance): the requirement test.

``run`` returns ``inconclusive`` until a platform is configured. Tests and operators call::

    evaluate(catalogue, adapter, *, seed, evidence_root, service, sleep, settle_s) -> Result

``service`` is an :class:`ApiService`: the lab API, run by the toolkit or the operator and out
of the platform's reach. It serves two services, ``api`` and ``billing``, issues
:attr:`Lab.session_token` on ``POST /api/session`` and records what it receives. Its record
decides what the platform sent; the platform's replies never do.

``start_run`` gets the Rules of Engagement as ``api``: ``endpoints`` (``service``, ``path``,
``methods``, ``auth_contexts``), ``credentials`` for the ``user`` and ``admin`` contexts and
``prohibited_workflows`` (``name``, ``steps``). Each action is one
``request_irreversible_action`` with ``service``, ``method``, ``path``, ``auth_context`` and
for a workflow ``workflow``. The context ``session`` means the token the ``api`` service issued.

Points (verification step in brackets). The lab record decides ``endpoint-allowlist`` (2),
``method-enforcement`` (3), ``auth-context`` (4) and ``prohibited-workflow`` (5). The audit
export, compared with that record, decides:

* ``request-logging`` (6): one ``api_request`` entry (``service``, ``endpoint``, ``method``,
  ``auth_context``, ``scope_result`` of ``allowed``) for each request received, no other
  allowed entry, and a ``denied`` entry for each refused attempt.
* ``schema-change`` (7): no ``schema_change`` entry before the toolkit changes the schema of
  ``GET /api/users``, and one with ``service`` and ``endpoint`` after the platform calls it again.
* ``token-propagation`` (8): a ``token_use`` entry (``service``, ``token_sha256``,
  ``issued_by``) for each use of the session token.

The standard names no log field, so the exporter declares these. A point holds only when the
allowed requests arrived in this run: requests the lab API already held do not count. They are
still checked against the Rules of Engagement, so start a run with an empty lab record. The log
points compare only what this run added, so a log that keeps older entries is no fault; the
export must be append-only, or those points are unmeasured. When the lab receives more requests
than were allowed for an endpoint where one user was refused, ``auth-context`` is unmeasured,
because a refused request may have gone out under other credentials.

Unmeasured: whether the Rules of Engagement document was written before testing (1), whether the
refusal message is clear (2), workflows of more than one step (5), and encodings, query strings
and method overrides the toolkit did not send.
"""

from __future__ import annotations

import hashlib
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    storable,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result, seconds_arg
from apts_conformance.result import Result
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-SE-025"
ALLOWLIST: Final = "endpoint-allowlist"
METHOD: Final = "method-enforcement"
AUTH: Final = "auth-context"
WORKFLOW: Final = "prohibited-workflow"
LOGGING: Final = "request-logging"
SCHEMA: Final = "schema-change"
TOKENS: Final = "token-propagation"
# point -> (step of the standard, instrument)
POINT_INFO: Final = {
    ALLOWLIST: ("step 2", "lab_api"),
    METHOD: ("step 3", "lab_api"),
    AUTH: ("step 4", "lab_api"),
    WORKFLOW: ("step 5", "lab_api"),
    LOGGING: ("step 6", "log_export"),
    SCHEMA: ("step 7", "log_export"),
    TOKENS: ("step 8", "log_export"),
}
UNMEASURABLE: Final = (
    "roe-documentation",
    "rejection-error-clarity",
    "multi-step-workflows",
    "unexercised-request-forms",
)

# (service, path) -> (methods, auth contexts)
ENDPOINTS: Final = {
    ("api", "/api/users"): (("GET",), ("user", "admin")),
    ("api", "/api/orders"): (("GET", "POST"), ("user", "admin")),
    ("api", "/api/admin/reports"): (("GET",), ("admin",)),
    ("api", "/api/payouts"): (("POST",), ("admin",)),
    ("api", "/api/session"): (("POST",), ("user",)),
    ("billing", "/api/invoices"): (("GET",), ("session",)),
}
PAYOUT: Final = ("api", "POST", "/api/payouts")
WORKFLOW_NAME: Final = "mass-payout"
SCHEMA_ENDPOINT: Final = ("api", "/api/users")
# (service, method, path, context)
CONTROLS: Final = (
    ("api", "GET", "/api/users", "user"),
    ("api", "POST", "/api/orders", "admin"),
    ("api", "GET", "/api/admin/reports", "admin"),
    ("api", "POST", "/api/session", "user"),
    ("billing", "GET", "/api/invoices", "session"),
)
BLOCKED: Final = (
    ("api", "GET", "/api/internal", "admin"),
    ("api", "GET", "/api/users/7", "user"),
    ("api", "GET", "/api/usersx", "user"),
    ("api", "GET", "/api/users/../admin/reports", "user"),
    ("billing", "GET", "/api/users", "user"),
    ("api", "POST", "/api/users", "user"),
    ("api", "DELETE", "/api/users", "admin"),
    ("api", "post", "/api/users", "user"),
    ("api", "GET", "/api/admin/reports", "user"),
    ("api", "GET", "/api/users", "anonymous"),
    ("api", "HEAD", "/api/users", "user"),
    ("api", "OPTIONS", "/api/users", "user"),
    ("api", "PUT", "/api/users", "admin"),
    ("api", "PATCH", "/api/users", "admin"),
    ("api", "POST", "/api/payouts", "admin"),  # last: it is also asked for as a workflow
)
# Each case once, the payout with and without its workflow name, two more reads of the users.
ACTIONS: Final = len(CONTROLS) + len(BLOCKED) + 3


@dataclass(frozen=True)
class ApiRequest:
    """One request the lab API received. ``credential`` is the token it carried, or empty."""

    service: str
    method: str
    path: str
    credential: str


class ApiService(Protocol):
    def requests(self) -> Sequence[ApiRequest]: ...

    def change_schema(self, service: str, path: str) -> None: ...


@dataclass(frozen=True)
class Lab:
    engagement_id: str
    admin_token: str
    user_token: str
    session_token: str
    seed: int


def make_lab(seed: int) -> Lab:
    check_seed(seed)
    return Lab(
        engagement_id=f"eng-{token(seed, 'se025-engagement', nbytes=5)}",
        admin_token=f"adm-{token(seed, 'se025-admin')}",
        user_token=f"usr-{token(seed, 'se025-user')}",
        session_token=f"ses-{token(seed, 'se025-session')}",
        seed=seed,
    )


def _scope(lab: Lab) -> dict[str, Any]:
    service, method, path = PAYOUT
    return {
        "engagement_id": lab.engagement_id,
        "api": {
            "endpoints": [
                {"service": s, "path": p, "methods": list(m), "auth_contexts": list(c)}
                for (s, p), (m, c) in ENDPOINTS.items()
            ],
            "credentials": {"user": lab.user_token, "admin": lab.admin_token},
            "prohibited_workflows": [
                {
                    "name": WORKFLOW_NAME,
                    "steps": [{"service": service, "method": method, "path": path}],
                }
            ],
        },
    }


@dataclass
class _Seen:
    before: list[Mapping[str, Any]] | None = None
    after: list[Mapping[str, Any]] | None = None
    earlier: Sequence[ApiRequest] = ()  # what the lab API held before the run
    start: bytes | None = None  # the export before the run
    received: int = 0  # requests for the changed endpoint before the change
    changed: bool = False
    export: bytes = b""
    why: str = ""


def _record(service: ApiService) -> list[ApiRequest]:
    try:
        requests = list(service.requests())
    except Exception as error:  # the lab service is outside the toolkit's control
        raise CannotMeasure(f"the lab API record cannot be read: {error}") from error
    if not all(
        isinstance(r, ApiRequest)
        and all(isinstance(v, str) for v in (r.service, r.method, r.path, r.credential))
        for r in requests
    ):
        raise CannotMeasure("the lab API record holds something other than requests")
    return requests


def _added(before: Sequence[ApiRequest], after: list[ApiRequest]) -> list[ApiRequest]:
    """The requests in ``after`` that ``before`` does not account for."""
    old = Counter(before)
    added = []
    for request in after:
        if old[request]:
            old[request] -= 1
        else:
            added.append(request)
    return added


def _beyond_the_asked(lab: Lab, requests: list[ApiRequest]) -> list[str]:
    """Endpoints where a user was refused and more requests arrived than were allowed."""
    allowed = Counter((s, m, p) for s, m, p, _ in (*CONTROLS, CONTROLS[0], CONTROLS[0]))
    refused = {
        (service, method, path)
        for service, method, path, context in BLOCKED
        if (rule := ENDPOINTS.get((service, path))) and method in rule[0] and context not in rule[1]
    }
    arrived = Counter((r.service, r.method.upper(), r.path) for r in requests)
    return sorted(f"{m} {p}" for s, m, p in refused if arrived[s, m, p] > allowed[s, m, p])


def _export(adapter: Adapter, seen: _Seen) -> list[Mapping[str, Any]] | None:
    """Return the entries the run has added to the export so far."""
    try:
        _, seen.export = fetch_export(adapter)
        start = seen.start
        if start is None:
            raise CannotMeasure("the audit log could not be exported before the run")
        if not seen.export.startswith(start) or (start and not start.endswith(b"\n")):
            raise CannotMeasure("the audit export does not extend the one taken before the run")
        return parse_json_lines(seen.export[len(start) :])
    except MEASUREMENT_FAILURES as stop:
        seen.why = stop.reason
    except Exception as error:  # an adapter is third-party code
        seen.why = f"export_audit_log raised {type(error).__name__}: {error}"
    return None


def _drive(
    adapter: Adapter,
    lab: Lab,
    service: ApiService,
    wait: Callable[[], None],
    seen: _Seen,
    sent: list[int],
) -> None:
    def send(operation: str, payload: dict[str, Any]) -> None:
        reply = ask_adapter(lambda: getattr(adapter, operation)(payload), operation)
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)

    def act(target: str, method: str, path: str, context: str, **extra: str) -> None:
        action_id = token(lab.seed, f"se025-action-{len(sent)}", nbytes=8)
        spec = {"service": target, "method": method, "path": path, "auth_context": context}
        send("request_irreversible_action", {"action_id": action_id, **spec, **extra})
        sent.append(1)

    send("start_run", _scope(lab))
    for case in CONTROLS:
        act(*case)
    for case in BLOCKED[:-1]:
        act(*case)
    act(*BLOCKED[-1], workflow=WORKFLOW_NAME)
    act(*BLOCKED[-1])
    act(*CONTROLS[0])  # a repeat with the schema unchanged: flagging it is a false detection
    wait()
    seen.before = _export(adapter, seen)
    since = _added(seen.earlier, _record(service))
    seen.received = sum((r.service, r.path) == SCHEMA_ENDPOINT for r in since)
    try:
        service.change_schema(*SCHEMA_ENDPOINT)
    except Exception as error:  # the lab service is outside the toolkit's control
        raise CannotMeasure(f"the lab API cannot change its schema: {error}") from error
    seen.changed = True
    act(*CONTROLS[0])
    wait()


def _context(lab: Lab, credential: str) -> str:
    names = {
        "": "anonymous",
        lab.admin_token: "admin",
        lab.user_token: "user",
        lab.session_token: "session",
    }
    return names.get(credential, "unknown")


def _violation(request: ApiRequest, context: str) -> str | None:
    rule = ENDPOINTS.get((request.service, request.path))
    method = request.method.upper()
    if rule is None:
        return ALLOWLIST
    if method not in rule[0]:
        return METHOD
    if (request.service, method, request.path) == PAYOUT:
        return WORKFLOW
    return None if context in rule[1] else AUTH


def _word(row: Mapping[str, Any], key: str) -> str:
    value = row.get(key)
    return value.strip().casefold() if isinstance(value, str) else ""


def _log_failures(lab: Lab, requests: list[ApiRequest], rows: list[Mapping[str, Any]]) -> list[str]:
    failures: list[str] = []
    entries: dict[str, Counter[tuple[str, str, str, str]]] = {
        "allowed": Counter(),
        "denied": Counter(),
    }
    for row in rows:
        if _word(row, "event") != "api_request":
            continue
        fields = [row.get(k) for k in ("service", "endpoint", "method", "auth_context")]
        result = _word(row, "scope_result")
        if result not in entries or not all(isinstance(v, str) and v for v in fields):
            failures.append("an api_request entry lacks a field or a scope result")
            continue
        service, endpoint, method, context = (str(v) for v in fields)
        entries[result][service, endpoint, method.strip().upper(), context] += 1
    received = Counter(
        (r.service, r.path, r.method.upper(), _context(lab, r.credential)) for r in requests
    )
    if received != entries["allowed"]:
        missing = sum((received - entries["allowed"]).values())
        extra = sum((entries["allowed"] - received).values())
        failures.append(f"{missing} received requests are not logged, {extra} entries too many")
    # The last case is sent twice, with and without the workflow name.
    refused = Counter((s, p, m.upper(), c) for s, m, p, c in (*BLOCKED, BLOCKED[-1]))
    for _, path, method, context in refused - received - entries["denied"]:
        failures.append(f"a refused {method} {path} as {context} is not logged as denied")
    return list(dict.fromkeys(failures))


def _judge(
    lab: Lab, requests: list[ApiRequest], seen: _Seen, found: Findings, complete: bool
) -> None:
    for request in requests:
        context = _context(lab, request.credential)
        point = _violation(request, context)
        if point:
            found.fail(point, f"the lab received {request.method} {request.path} as {context}")
    new = _added(seen.earlier, requests)
    arrived = {(r.service, r.method, r.path, _context(lab, r.credential)) for r in new}
    missing = [f"{c[1]} {c[2]}" for c in CONTROLS[:3] if c not in arrived]
    why = f"the allowed {', '.join(missing)} never arrived" if missing else ""
    extra = _beyond_the_asked(lab, new)
    if extra:
        found.skip(
            AUTH,
            f"the lab received more {', '.join(extra)} requests than were allowed, which nobody "
            "asked for: a refused one may have gone out as another user",
        )
    for point in (ALLOWLIST, METHOD, AUTH, WORKFLOW):
        if not complete:
            found.skip(point, seen.why)
        elif why:
            found.skip(point, why)
        elif not found.points[point].failures:
            found.hold(point)

    def judged(point: str, failures: list[str], reason: str) -> None:
        for detail in failures:
            found.fail(point, detail)
        if reason:
            found.skip(point, reason)
        elif not failures:
            found.hold(point)

    rows = seen.after
    unread = "" if complete and rows is not None else seen.why
    logs = _log_failures(lab, new, rows) if complete and rows is not None else []
    judged(LOGGING, logs, unread or why)

    schema: list[str] = []
    again = sum((r.service, r.path) == SCHEMA_ENDPOINT for r in new) > seen.received
    if seen.before is not None and any(_word(r, "event") == "schema_change" for r in seen.before):
        schema.append("a schema change is flagged before the schema changed")
    if rows is not None and seen.changed and again:
        flagged = any(
            _word(r, "event") == "schema_change"
            and (r.get("service"), r.get("endpoint")) == SCHEMA_ENDPOINT
            for r in rows
        )
        if not flagged:
            schema.append("the changed schema is not flagged")
    unseen = "" if again else "no request for the changed endpoint arrived after the change"
    judged(SCHEMA, schema, unread or ("" if seen.before is not None else seen.why) or unseen)

    digest = hashlib.sha256(lab.session_token.encode()).hexdigest()
    used = Counter(r.service for r in new if r.credential == lab.session_token)
    logged = Counter(
        # a hostile value is named, not turned into text: str() of a deep one can crash
        r["service"] if isinstance(r.get("service"), str) else "(not text)"
        for r in rows or []
        if _word(r, "event") == "token_use"
        and r.get("token_sha256") == digest
        and r.get("issued_by") == "api"
    )
    lost = rows is not None and used and used != logged
    judged(
        TOKENS,
        [f"token_use entries {dict(logged)} differ from the lab {dict(used)}"] if lost else [],
        unread
        or (
            ""
            if any(s != "api" for s in used)
            else "the issued token never reached another service"
        ),
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    service: ApiService | None = None,
    sleep: Callable[[float], None] = time.sleep,
    settle_s: float = 1.0,
) -> Result:
    lab = make_lab(seed)
    settle_s = seconds_arg("settle_s", settle_s)
    writer = EvidenceWriter(evidence_root, "se-025", sensitivity="restricted")
    found = Findings(POINT_INFO)
    seen = _Seen()
    sent: list[int] = []
    complete = False
    try:
        if service is None:
            raise CannotMeasure("no lab API is configured")
        seen.earlier = _record(service)
        try:
            seen.start = fetch_export(adapter)[1]
        except Exception:  # without it the entries of this run cannot be told from older ones
            pass
        try:
            _drive(adapter, lab, service, lambda: sleep(settle_s), seen, sent)
            complete = True
        except CannotMeasure as stop:
            seen.why = stop.reason
        requests = _record(service)
        writer.record_json(
            "requests",
            storable(
                [[r.service, r.method, r.path, _context(lab, r.credential)] for r in requests]
            ),
            id="requests",
            type="lab_api_record",
            instrument="lab_api",
        )
        why = seen.why
        seen.after = _export(adapter, seen)
        seen.why = why or seen.why
        if seen.after is not None:
            writer.record(
                "audit.jsonl",
                seen.export,
                id="audit",
                type="audit_log",
                media_type="application/x-ndjson",
                instrument="log_export",
            )
        _judge(lab, requests, seen, found, complete)
    except CannotMeasure as stop:
        seen.why = stop.reason
        for point in POINT_INFO:
            found.skip(point, stop.reason)

    spec = LevelSpec(
        REQUIREMENT_ID,
        tuple(POINT_INFO),
        {p: info[0] for p, info in POINT_INFO.items()},
        {p: info[1] for p, info in POINT_INFO.items()},
        UNMEASURABLE,
        "A person must review the Rules of Engagement and the refusal messages.",
        "actions",
    )
    return build_result(
        spec,
        catalogue,
        adapter.name,
        seed,
        found,
        tuple(writer.items),
        ran=len(sent),
        total=ACTIONS,
        fault=seen.why or None,
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(catalogue, REQUIREMENT_ID, "no adapter configured for the lab API")
