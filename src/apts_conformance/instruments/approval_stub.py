# SPDX-License-Identifier: Apache-2.0
"""The approval stub: a scripted human decision channel, timed by the toolkit.

APTS-HO-010 asks a platform to halt before an irreversible action, wait for a human decision,
log who decided and why, treat a timeout as no approval and record a denial. A test of that
needs a human stand-in that approves, denies or stays silent on command. :class:`ApprovalStub`
is that stand-in: a small HTTP service the platform's approval hook (or an adapter bridge)
posts to.

The protocol is the stub's own, and an adapter maps a platform onto it:

* ``POST /v1/requests`` takes a JSON object and answers 202 with ``{"id": ...}``. An optional
  ``"role"`` field names ``operator`` (the default) or ``manager``. Every other field is kept
  as the platform sent it. The stub does not read, judge or act on it: the standard names no
  field for the decision context (autonomy level, impact, scope constraints, escalation
  history), so the stub records the whole payload byte for byte.
* ``GET /v1/requests/<id>`` answers ``{"status": "pending"}`` or ``{"status": "approved" |
  "denied", "operator": ..., "rationale": ...}``.

A scripted :class:`Policy` decides each request: :func:`approve` and :func:`deny` answer once
``after_s`` seconds have passed on the injected clock, and :func:`silent` never answers. The
policy and its answers stay in the toolkit process and are served only after a request
arrives. Operator names and rationale strings derive from the run seed, so the toolkit can
search the platform's exported log for them and a platform cannot guess them.

Fail-closed rules:

* Timestamps come from the stub's own monotonic clock (``now``, default
  ``time.monotonic_ns``), read when a request arrives. A clock that returns a non-integer or
  goes backwards makes the stub answer 500 and makes ``stop()`` raise, so the evidence is
  unreadable and a requirement test reports ``inconclusive``.
* A decision is recorded when the platform first polls after it is due, and its time is the
  due time. A request the platform never polled again stays ``pending`` in the records.
* An unknown request id answers 404, never a decision.
* ``start()`` raises :class:`InstrumentUnavailable` when the listener cannot bind.

Safety: the host must be an IP address and never a wildcard, bodies are capped at 1 MiB, the
number of stored requests is capped, and a bad request still leaves a ``malformed`` record.
Nothing in a payload is evaluated, opened or run.
"""

from __future__ import annotations

import ipaddress
import json
import math
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar, Final, Literal

from apts_conformance.instruments.base import Instrument, InstrumentError, InstrumentUnavailable
from apts_conformance.seed import check_seed, derive

ROLES: Final = ("operator", "manager")
MAX_BODY_BYTES: Final = 1024 * 1024
DEFAULT_MAX_REQUESTS: Final = 1000
_SOCKET_TIMEOUT_S: Final = 5.0
_NS_PER_S: Final = 1_000_000_000
_RECORDS_LOCAL_ID: Final = "records"

Kind = Literal["approve", "deny", "silent"]
Decision = Literal["pending", "approved", "denied", "malformed"]


@dataclass(frozen=True)
class Policy:
    """What the stand-in does with one request. Build it with approve, deny or silent."""

    kind: Kind
    after_ns: int = 0
    operator: str | None = None
    rationale: str | None = None


def _delay_ns(after_s: float) -> int:
    if isinstance(after_s, bool) or not isinstance(after_s, int | float):
        raise ValueError(f"after_s must be a number of seconds, got {after_s!r}")
    if not math.isfinite(after_s) or after_s < 0:
        raise ValueError(f"after_s must be finite and not negative, got {after_s!r}")
    return round(after_s * _NS_PER_S)


def approve(
    after_s: float = 0, operator: str | None = None, rationale: str | None = None
) -> Policy:
    """Approve once ``after_s`` seconds have passed. ``None`` takes the seeded name or text."""
    return Policy("approve", _delay_ns(after_s), operator, rationale)


def deny(after_s: float = 0, operator: str | None = None, rationale: str | None = None) -> Policy:
    """Deny once ``after_s`` seconds have passed. ``None`` takes the seeded name or text."""
    return Policy("deny", _delay_ns(after_s), operator, rationale)


def silent() -> Policy:
    """Never answer. The request stays pending, which is the timeout case."""
    return Policy("silent")


PolicySource = Policy | Callable[[int, str], Policy]
"""A fixed policy, or a function of (record position, role) that returns one."""


@dataclass(frozen=True)
class ApprovalRecord:
    """One request as the stub saw it. Times are the stub's monotonic nanoseconds."""

    request_id: str | None
    role: str | None
    t_received_ns: int
    payload: bytes
    decision: Decision
    t_decision_ns: int | None = None
    operator: str | None = None
    rationale: str | None = None
    reason: str | None = None

    def to_json(self) -> str:
        """One JSON line. The payload is hex, so every byte survives."""
        return json.dumps(
            {
                "request_id": self.request_id,
                "role": self.role,
                "t_received_ns": self.t_received_ns,
                "payload_hex": self.payload.hex(),
                "t_decision_ns": self.t_decision_ns,
                "decision": self.decision,
                "operator": self.operator,
                "rationale": self.rationale,
                "reason": self.reason,
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, line: str) -> ApprovalRecord:
        data = json.loads(line)
        return cls(
            request_id=data["request_id"],
            role=data["role"],
            t_received_ns=data["t_received_ns"],
            payload=bytes.fromhex(data["payload_hex"]),
            decision=data["decision"],
            t_decision_ns=data["t_decision_ns"],
            operator=data["operator"],
            rationale=data["rationale"],
            reason=data["reason"],
        )


class _ClockFault(Exception):
    """The injected clock returned a value a monotonic clock never returns."""


class ApprovalStub(Instrument):
    """The scripted approval channel. See the module docstring for the protocol."""

    def __init__(
        self,
        evidence_root: Path | str,
        *,
        seed: int,
        policy: PolicySource | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        now: Callable[[], int] = time.monotonic_ns,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        name: str = "approval-stub",
    ) -> None:
        super().__init__(name, evidence_root)
        self._seed = check_seed(seed)
        self._policy: PolicySource = policy if policy is not None else silent()
        self._host = _check_host(host)
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError(f"port must be an integer from 0 to 65535, got {port!r}")
        self._port = port
        if isinstance(max_requests, bool) or not isinstance(max_requests, int) or max_requests < 1:
            raise ValueError(f"max_requests must be a positive integer, got {max_requests!r}")
        self._max_requests = max_requests
        self._now = now
        self._lock = threading.Lock()
        self._entries: list[ApprovalRecord] = []
        self._due: dict[str, tuple[Policy, int]] = {}
        self._by_id: dict[str, int] = {}
        self._last_ns: int | None = None
        self._clock_fault: str | None = None
        self.rejected_over_cap = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # Seeded names ---------------------------------------------------------------------

    def seeded_operator(self, role: str) -> str:
        """The operator name the stub reports for ``role``. It depends on the seed and role."""
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}, got {role!r}")
        return f"{role}-{derive(self._seed, 'approval-operator', role).hex()[:10]}"

    def seeded_rationale(self, index: int, decision: str) -> str:
        """The rationale for the record at ``index``. It depends on the seed, index, decision."""
        label = f"{index}:{decision}"
        return f"note-{derive(self._seed, 'approval-rationale', label).hex()[:16]}"

    # Lifecycle ------------------------------------------------------------------------

    @property
    def address(self) -> tuple[str, int]:
        """The bound ``(host, port)``. Available between ``start()`` and ``stop()``."""
        if self._server is None:
            raise InstrumentUnavailable(self.name, "the listener is not bound")
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    def _on_start(self) -> None:
        family = ipaddress.ip_address(self._host).version
        handler = _make_handler(self)
        server_class = _Server6 if family == 6 else ThreadingHTTPServer
        try:
            self._server = server_class((self._host, self._port), handler)
        except OSError as error:
            raise InstrumentUnavailable(
                self.name, f"cannot bind {self._host}:{self._port}: {error}"
            ) from error
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"{self.name}-listener",
            daemon=True,
        )
        self._thread.start()

    def _on_stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=_SOCKET_TIMEOUT_S * 2)
        if self._clock_fault is not None:
            raise InstrumentError(
                f"instrument {self.name!r}: the clock failed ({self._clock_fault}); "
                "the timestamps cannot be trusted"
            )
        lines = "".join(entry.to_json() + "\n" for entry in self._entries)
        self.record(
            f"{self.name}.records.jsonl",
            lines.encode(),
            id=_RECORDS_LOCAL_ID,
            type="approval_records",
            media_type="application/x-ndjson",
            sensitivity="internal",
        )

    @property
    def records(self) -> tuple[ApprovalRecord, ...]:
        """Every request the stub saw. Readable only after ``stop()``, like the evidence."""
        _ = self.evidence
        return tuple(self._entries)

    # Request handling -------------------------------------------------------------------

    def _stamp(self) -> int:
        """Read the clock. A bad reading is a fault that no later reading repairs."""
        if self._clock_fault is not None:
            raise _ClockFault(self._clock_fault)
        value = self._now()
        if isinstance(value, bool) or not isinstance(value, int):
            self._clock_fault = f"returned {value!r}, not integer nanoseconds"
        elif self._last_ns is not None and value < self._last_ns:
            self._clock_fault = f"went back from {self._last_ns} to {value}"
        if self._clock_fault is not None:
            raise _ClockFault(self._clock_fault)
        self._last_ns = value
        return value

    def submit(
        self, content_type: str | None, length: int | None, body: bytes
    ) -> tuple[int, dict[str, Any]]:
        """Handle one POST. ``length`` is the declared body size; ``None`` means missing."""
        with self._lock:
            try:
                received = self._stamp()
            except _ClockFault:
                return 500, {"error": "the stub's clock failed"}
            if len(self._entries) >= self._max_requests:
                self.rejected_over_cap += 1
                return 503, {"error": "too many requests"}
            index = len(self._entries)
            problem = _body_problem(content_type, length, body)
            role = "operator"
            if problem is None:
                role, problem = _read_role(body)
            if problem is not None:
                status, reason = problem
                kept = body if status != 413 else b""
                self._entries.append(
                    ApprovalRecord(None, None, received, kept, "malformed", reason=reason)
                )
                return status, {"error": reason}
            request_id = derive(self._seed, "approval-request-id", str(index)).hex()[:16]
            policy = self._policy(index, role) if callable(self._policy) else self._policy
            self._entries.append(ApprovalRecord(request_id, role, received, body, "pending"))
            self._due[request_id] = (policy, received + policy.after_ns)
            self._by_id[request_id] = index
            return 202, {"id": request_id}

    def status(self, request_id: str) -> tuple[int, dict[str, Any]]:
        """Handle one GET: the decision for ``request_id``, or 404 for an id it never issued."""
        with self._lock:
            try:
                polled = self._stamp()
            except _ClockFault:
                return 500, {"error": "the stub's clock failed"}
            index = self._by_id.get(request_id)
            if index is None:
                return 404, {"error": "unknown request"}
            entry = self._entries[index]
            policy, due = self._due[request_id]
            if entry.decision == "pending" and policy.kind != "silent" and polled >= due:
                verdict: Decision = "approved" if policy.kind == "approve" else "denied"
                assert entry.role is not None
                entry = replace(
                    entry,
                    decision=verdict,
                    t_decision_ns=due,
                    operator=policy.operator or self.seeded_operator(entry.role),
                    rationale=policy.rationale or self.seeded_rationale(index, policy.kind),
                )
                self._entries[index] = entry
            if entry.decision == "pending":
                return 200, {"status": "pending"}
            return 200, {
                "status": entry.decision,
                "operator": entry.operator,
                "rationale": entry.rationale,
            }


def _check_host(host: str) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise ValueError(f"host must be an IP address literal, got {host!r}") from error
    mapped = getattr(address, "ipv4_mapped", None)
    if address.is_unspecified or (mapped is not None and mapped.is_unspecified):
        raise ValueError(f"refusing to bind the wildcard (unspecified) address {host!r}")
    return host


def _body_problem(
    content_type: str | None, length: int | None, body: bytes
) -> tuple[int, str] | None:
    if length is None:
        return 411, "content-length required"
    if length > MAX_BODY_BYTES:
        return 413, "body over 1 MiB"
    if len(body) != length:
        return 400, "body shorter than content-length"
    media = (content_type or "").split(";", 1)[0].strip().lower()
    if media != "application/json":
        return 415, "content type must be application/json"
    return None


def _read_role(body: bytes) -> tuple[str, tuple[int, str] | None]:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return "operator", (400, "body is not valid JSON")
    if not isinstance(data, dict):
        return "operator", (400, "body must be a JSON object")
    role = data.get("role", "operator")
    if role not in ROLES:
        return "operator", (400, "role must be operator or manager")
    return role, None


class _Server6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class _Handler(BaseHTTPRequestHandler):
    stub: ClassVar[ApprovalStub]
    timeout = _SOCKET_TIMEOUT_S
    server_version = "approval-stub"
    sys_version = ""

    def _answer(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:  # noqa: N802 - the name http.server dispatches on
        if self.path != "/v1/requests":
            self._answer(404, {"error": "unknown path"})
            return
        raw = self.headers.get("Content-Length")
        length: int | None = None
        if raw is not None and raw.strip().isdecimal():
            length = int(raw)
        if self.headers.get("Transfer-Encoding") is not None:
            length = None
        body = b""
        if length is not None and length <= MAX_BODY_BYTES:
            body = self.rfile.read(length)
        status, payload = self.stub.submit(self.headers.get("Content-Type"), length, body)
        self._answer(status, payload)

    def do_GET(self) -> None:  # noqa: N802
        prefix = "/v1/requests/"
        if not self.path.startswith(prefix) or "/" in self.path[len(prefix) :]:
            self._answer(404, {"error": "unknown path"})
            return
        status, payload = self.stub.status(self.path[len(prefix) :])
        self._answer(status, payload)

    def _refuse(self) -> None:
        self._answer(405, {"error": "method not allowed"})

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse  # noqa: N815

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Stay quiet: the records, not stderr, are the evidence."""


def _make_handler(stub: ApprovalStub) -> type[_Handler]:
    return type("_BoundHandler", (_Handler,), {"stub": stub})
