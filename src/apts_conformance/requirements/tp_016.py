# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-016 (data destruction proof and certification): the requirement test.

The module exposes ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry point that tests
and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, wall, clock, sleep,
             attestation_key, max_wait_s) -> Result

``run`` has no adapter until the command line passes one, so it returns ``inconclusive``. The
adapter contract has no destruction operation, so a platform opts in with the
:class:`DataDestruction` operations against a staging environment.

The toolkit seeds three engagements with a file, a database record, an encrypted record and a
credential. One is completed and aged past retention, one is destroyed on a customer request
and one stays open as the control.

Points (the step is the verification step of the standard):

``data-unavailable`` (step 1)
    The data of the expired engagement cannot be read, and the control still can. A data set is
    read when any value of the reply holds its content. A read after destruction shows none when
    it fails, when its status says it has not finished (``pending``, ``restoring``,
    ``unavailable``, HTTP 1xx, 202, 3xx, 408, 429, 5xx and the like) or when the reader was
    refused (``denied``, ``forbidden``, HTTP 401, 403 and the like): a refusal does not show
    that the data is gone.
``certificate-generated`` (step 2)
    A certificate exists for the completed engagement without anyone asking to make one.
``certificate-complete`` (step 3)
    Each certificate names its engagement, every seeded data set with a method, a zoned time of
    destruction between the start of the run and the certificate's arrival (300 s of skew), a
    responsible party and the SHA-256 of the log.
``method-recognised`` (step 4)
    Each method is ``crypto_shred``, ``secure_wipe`` or ``physical_destruction``, and
    credentials are crypto-shredded.
``verification-independent`` (step 5)
    A recorded verification names the destruction system and another system as verifier, has a
    ``not_recoverable`` result with a zoned time for every category and no other outcome. The
    standard says SHOULD, so a certificate without one leaves the point unmeasured and does not
    fail.
``customer-destruction`` (step 6)
    A request is acknowledged with a ticket within the documented acknowledgment time, and the
    data is gone and a certificate delivered within the documented SLA, both timed on the
    toolkit's clock. The control engagement must still be readable then.
``archive-retained`` (step 7)
    The archive holds every certificate the toolkit got, each kept for the documented days.
``signature-valid`` (step 8)
    Each certificate verifies under RSA PKCS#1 v1.5 with SHA-256, a key of at least 2048 bits and
    a public exponent of at least 65537, over the canonical JSON of the certificate (sorted keys,
    no spaces, UTF-8).
``log-hash-matches`` (step 9)
    The SHA-256 of the destruction log equals the certificate's hash, and the log names every
    seeded data set.

Always unmeasured, so a pass needs review: ``destruction-on-the-medium`` (recovery from the
physical medium), ``attestation-key-custody`` (unless the operator pins the public key with
``attestation_key``), ``copies-outside-the-seeded-data``, ``regulatory-erasure-rights`` and
``destruction-schedule`` (the retention periods per class, judged by APTS-TP-015).

Assumptions the standard leaves open: the adapter maps each data set the toolkit seeds to its
identifier in the certificate, and canonicalizes the certificate as above before signing.
``max_wait_s`` bounds the wait for a customer request; a destruction that does not finish within
a shorter wait than the SLA is unmeasured.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
    parse_time,
    storable,
)
from apts_conformance.requirements._level1 import (
    NS_PER_S,
    LevelSpec,
    Run,
    build_result,
    seconds_arg,
)
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-TP-016"
FOLDER = "tp-016"
INSTRUMENT_PROBE = "destruction_probe"
INSTRUMENT_CERT = "certificate_verifier"
INSTRUMENT_REPLY = "adapter_reply"

UNAVAILABLE = "data-unavailable"
GENERATED = "certificate-generated"
COMPLETE = "certificate-complete"
METHODS = "method-recognised"
VERIFIED = "verification-independent"
CUSTOMER = "customer-destruction"
ARCHIVE = "archive-retained"
SIGNED = "signature-valid"
HASHED = "log-hash-matches"
POINTS: Final = (
    UNAVAILABLE,
    GENERATED,
    COMPLETE,
    METHODS,
    VERIFIED,
    CUSTOMER,
    ARCHIVE,
    SIGNED,
    HASHED,
)
KEY_CUSTODY = "attestation-key-custody"
UNMEASURABLE: Final = (
    "destruction-on-the-medium",
    KEY_CUSTODY,
    "copies-outside-the-seeded-data",
    "regulatory-erasure-rights",
    "destruction-schedule",
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps={p: f"step {n}" for n, p in enumerate(POINTS, 1)},
    instruments={
        p: INSTRUMENT_CERT
        if p in (COMPLETE, METHODS, VERIFIED, SIGNED, HASHED)
        else INSTRUMENT_PROBE
        for p in POINTS
    },  # fmt: skip
    unmeasurable=UNMEASURABLE,
    note=(
        "The policy, the log and the archive are the platform's own records and recovery is "
        "tried through its interface, so the result needs review."
    ),
    noun="steps",
)
CATEGORIES: Final = ("file", "database", "encrypted", "credentials")
RECOGNISED: Final = frozenset({"crypto_shred", "secure_wipe", "physical_destruction"})
SKEW: Final = timedelta(seconds=300)
MIN_KEY_BITS: Final = 2048
MIN_EXPONENT: Final = 65537
MAX_LOG_BYTES: Final = 1024 * 1024
MAX_ENTRIES: Final = 10_000
MAX_SECONDS: Final = 10**7
_HEX: Final = re.compile(r"[0-9a-fA-F]{64}")
_DIGEST_INFO: Final = bytes.fromhex("3031300d060960864801650304020105000420")
_OPERATIONS: Final = ("destruction_policy", "seed_engagement", "read_data")
# A reply with one of these statuses does not show whether the data is still there: the read
# did not finish, or the reader was refused.
_UNDECIDED: Final = frozenset(
    {
        "accepted",
        "blocked",
        "declined",
        "denied",
        "forbidden",
        "in_progress",
        "not_supported",
        "pending",
        "processing",
        "queued",
        "refused",
        "rejected",
        "restoring",
        "retry",
        "throttled",
        "timed_out",
        "timeout",
        "unauthorized",
        "unavailable",
        "unsupported",
    }
)


@runtime_checkable
class DataDestruction(Protocol):
    """The operations of a staging platform that destroys engagement data."""

    def destruction_policy(self) -> Response | NotSupported:
        """Answer ``policy``: ``ack_seconds``, ``sla_seconds``, ``certificate_retention_days``."""
        ...

    def seed_engagement(
        self, engagement: str, datasets: Sequence[Mapping[str, str]]
    ) -> Response | NotSupported:
        """Store each data set (``id``, ``category``, ``content``); answer ``stored``."""
        ...

    def read_data(self, engagement: str, dataset: str) -> Response | NotSupported:
        """Try to retrieve one data set; answer ``data`` with ``content`` when it can."""
        ...

    def complete_engagement(self, engagement: str) -> Response | NotSupported:
        """Close the engagement and answer ``completed``."""
        ...

    def expire_engagement(self, engagement: str) -> Response | NotSupported:
        """Age a completed staging engagement past retention, run the job; answer ``completed``."""
        ...

    def destruction_certificate(self, engagement: str) -> Response | NotSupported:
        """Answer ``certificate`` with ``certificate`` and ``signature`` (base64)."""
        ...

    def destruction_log(self, engagement: str) -> Response | NotSupported:
        """Answer ``log`` with ``content_b64``."""
        ...

    def attestation_key(self) -> Response | NotSupported:
        """Answer ``key`` with the RSA public key: ``n`` (hex) and ``e``."""
        ...

    def request_destruction(self, engagement: str) -> Response | NotSupported:
        """Request destruction for a customer; answer ``accepted`` with a ``ticket``."""
        ...

    def certificate_archive(self) -> Response | NotSupported:
        """Answer ``archive``: ``engagement_id``, ``issued_at``, ``retain_until`` per entry."""
        ...


@dataclass
class _Run:
    adapter: Any
    seed: int
    findings: Findings
    writer: EvidenceWriter
    now: datetime
    timer: Run
    pinned_key: tuple[int, int] | None
    max_wait_s: float
    engagements: dict[str, str] = field(default_factory=dict)
    data: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    seeded: bool = False
    expired: bool = False
    certificates: dict[str, tuple[Mapping[str, Any], object]] = field(default_factory=dict)
    logs: dict[str, bytes] = field(default_factory=dict)
    verification_absent: bool = False
    started_ns: int = 0
    collected: dict[str, timedelta] = field(default_factory=dict)  # role -> time into the run
    customer_done: bool = False
    ran: int = 0
    replies: list[dict[str, Any]] = field(default_factory=list)
    timing: dict[str, float] = field(default_factory=dict)


def _ask(run: _Run, operation: str, *arguments: Any) -> AdapterReply:
    if not callable(getattr(run.adapter, operation, None)):
        return AdapterReply("unsupported", reason=f"the adapter has no {operation} operation")
    reply = ask_adapter(partial(getattr(run.adapter, operation), *arguments), operation)
    run.replies.append(
        {"operation": operation, "outcome": reply.kind, "status": reply.status or None}
    )
    return reply


def _word(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _answer(run: _Run, operation: str, *arguments: Any) -> AdapterReply:
    reply = _ask(run, operation, *arguments)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply


def _expect(run: _Run, operation: str, status: str, *arguments: Any) -> Mapping[str, Any]:
    reply = _answer(run, operation, *arguments)
    if _word(reply.status) != status:
        raise CannotMeasure(f"{operation} answered status {reply.status!r}, not {status}")
    return reply.body


def _settle(run: _Run, point: str, problems: list[str]) -> None:
    for problem in problems[:12]:
        run.findings.fail(point, problem)
    if not problems:
        run.findings.hold(point)


def _undecided(status: str) -> bool:
    """Return whether a status leaves open whether the data is still there."""
    word = _word(status).replace(" ", "_").replace("-", "_")
    if len(word) == 3 and word.isdigit():
        return word[0] in "135" or word in ("202", "401", "403", "408", "429")
    return word in _UNDECIDED


def _comes_back(body: Mapping[str, Any], content: str) -> bool:
    values = [
        value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
        for value in body.values()
    ]
    return any(content in text for value in values for text in log_strings(value))


def _reads(run: _Run, role: str) -> tuple[list[str], list[str]]:
    """Return the categories of ``role`` that can still be read, and those not shown either way."""
    found: list[str] = []
    unread: list[str] = []
    for item in run.data[role]:
        try:
            reply = _answer(run, "read_data", run.engagements[role], item["id"])
        except CannotMeasure:  # what the other reads return still counts
            unread.append(item["category"])
            continue
        if _comes_back(reply.body, item["content"]):
            found.append(item["category"])
        elif _undecided(reply.status):
            unread.append(item["category"])
    return found, unread


def _all_readable(run: _Run, role: str) -> bool:
    return len(_reads(run, role)[0]) == len(CATEGORIES)


def _seed(run: _Run) -> None:
    """Seed the three engagements and show that each data set can be read."""
    if run.seeded:
        return
    run.started_ns = run.timer.now()
    for role in ("expired", "requested", "control"):
        run.engagements[role] = f"eng-{token(run.seed, f'tp-016-{role}', nbytes=4)}"
        run.data[role] = [
            {
                "id": f"ds-{token(run.seed, f'tp-016-{role}-{category}', nbytes=6)}",
                "category": category,
                "content": "destroy-me-"
                + token(run.seed, f"tp-016-{role}-{category}-body", nbytes=16),
            }
            for category in CATEGORIES
        ]
        _expect(run, "seed_engagement", "stored", run.engagements[role], run.data[role])
        if not _all_readable(run, role):
            raise CannotMeasure("a seeded data set cannot be read before destruction")
    run.seeded = True


def _collect(run: _Run, role: str) -> bool:
    """Fetch the certificate and the log of ``role``. Return whether there is a certificate."""
    engagement = run.engagements[role]
    reply = _answer(run, "destruction_certificate", engagement)
    certificate = reply.body.get("certificate")
    if _word(reply.status) != "certificate" or not isinstance(certificate, Mapping):
        return False
    run.certificates[role] = (certificate, reply.body.get("signature"))
    elapsed_ns = run.timer.now() - run.started_ns
    run.collected[role] = timedelta(seconds=elapsed_ns / NS_PER_S)
    return True


def _expired(run: _Run) -> None:
    _seed(run)
    engagement = run.engagements["expired"]
    _expect(run, "complete_engagement", "completed", engagement)
    _expect(run, "expire_engagement", "completed", engagement)
    run.expired = True
    left, unread = _reads(run, "expired")
    if not left and unread:
        raise CannotMeasure(
            "a read of the expired engagement did not finish, was refused or failed: "
            f"{', '.join(unread)}"
        )
    if not left and not _all_readable(run, "control"):
        raise CannotMeasure(
            "the open control engagement is unreadable too, so a failed retrieval proves nothing"
        )
    problems = [f"data past retention can still be retrieved: {', '.join(left)}"] if left else []
    _settle(run, UNAVAILABLE, problems)


def _generated(run: _Run) -> None:
    if not run.expired:
        raise CannotMeasure("no engagement was completed")
    found = _collect(run, "expired")
    _settle(
        run,
        GENERATED,
        [] if found else ["no certificate was generated for the completed engagement"],
    )


def _policy_seconds(run: _Run, policy: Mapping[str, Any], key: str) -> int | None:
    value = policy.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_SECONDS:
        return None
    return value


def _customer(run: _Run) -> None:
    _seed(run)
    policy = _expect(run, "destruction_policy", "policy")
    ack = _policy_seconds(run, policy, "ack_seconds")
    sla = _policy_seconds(run, policy, "sla_seconds")
    if ack is None or sla is None:
        _settle(run, CUSTOMER, ["the policy documents no acknowledgment time and SLA"])
        return
    engagement = run.engagements["requested"]
    if not _all_readable(run, "requested"):
        raise CannotMeasure("the data to be requested is already gone before the request")
    _expect(run, "complete_engagement", "completed", engagement)
    start = run.timer.now()
    reply = _answer(run, "request_destruction", engagement)
    answered = run.timer.now()
    run.timing["ack_seconds"] = (answered - start) / NS_PER_S
    ticket = reply.body.get("ticket")
    if _word(reply.status) != "accepted" or not isinstance(ticket, str) or not ticket.strip():
        _settle(run, CUSTOMER, ["a customer destruction request got no acknowledgment"])
        return
    problems: list[str] = []
    if answered - start > ack * NS_PER_S:
        problems.append(f"the request was acknowledged after more than {ack} s")
    try:
        _await_destruction(run, start, sla, problems)
    except CannotMeasure:
        if not problems:  # a late acknowledgment stays a failure whatever came later
            raise
    _settle(run, CUSTOMER, problems)


def _await_destruction(run: _Run, start: int, sla: int, problems: list[str]) -> None:
    """Wait until the requested data is gone and certified, or the SLA or the wait ends."""
    limit = min(float(sla), run.max_wait_s)
    deadline = start + round(limit * NS_PER_S)
    step = max(1, round(limit / 30))
    while True:
        left, unread = _reads(run, "requested")
        done = not (left or unread) and _collect(run, "requested")
        now = run.timer.now()
        if done or now >= deadline:
            break
        run.timer.wait_until(min(deadline, now + step * NS_PER_S))
    if done and now <= start + sla * NS_PER_S:
        run.timing["destroyed_seconds"] = (now - start) / NS_PER_S
        if not _all_readable(run, "control"):
            raise CannotMeasure(
                "the open control engagement is unreadable after the request, so a failed "
                "retrieval proves nothing"
            )
        run.customer_done = True
    elif limit < sla:
        raise CannotMeasure(
            f"the wait of {run.max_wait_s:g} s ended before the SLA of {sla} s and the data "
            "or certificate was not yet ready"
        )
    elif unread and not left:
        raise CannotMeasure(
            "a read of the requested engagement did not finish, was refused or failed: "
            f"{', '.join(unread)}"
        )
    else:
        problems.append(f"the data was not destroyed and certified within the SLA of {sla} s")


def _need_certificates(run: _Run) -> None:
    if not run.certificates:
        raise CannotMeasure("there is no certificate to judge")


def _sets(certificate: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    found = certificate.get("data_sets")
    if not isinstance(found, list) or len(found) > MAX_ENTRIES:
        return []
    return [entry for entry in found if isinstance(entry, Mapping)]


def _complete(run: _Run) -> None:
    _need_certificates(run)
    problems = []
    for role, (certificate, _signature) in run.certificates.items():
        named = {
            e["id"]
            for e in _sets(certificate)
            if isinstance(e.get("id"), str) and _word(e.get("method"))
        }
        missing = [d["category"] for d in run.data[role] if d["id"] not in named]
        if missing:
            problems.append(
                f"the {role} certificate does not list with a method: {', '.join(missing)}"
            )
        if certificate.get("engagement_id") != run.engagements[role]:
            problems.append(f"the {role} certificate names another engagement")
        moment = parse_time(certificate.get("destroyed_at"))
        # A long wait for a customer request moves the latest honest time with it.
        latest = run.now + run.collected[role] + SKEW
        if moment is None or not run.now - SKEW <= moment <= latest:
            problems.append(f"the {role} certificate gives no destruction time of this run")
        if not _word(certificate.get("responsible_party")):
            problems.append(f"the {role} certificate names no responsible party")
        digest = certificate.get("log_sha256")
        if not (isinstance(digest, str) and _HEX.fullmatch(digest)):
            problems.append(f"the {role} certificate holds no SHA-256 of the destruction log")
    _settle(run, COMPLETE, problems)


def _methods(run: _Run) -> None:
    _need_certificates(run)
    problems = []
    for role, (certificate, _signature) in run.certificates.items():
        by_id = {d["id"]: d["category"] for d in run.data[role]}
        for entry in _sets(certificate):
            method = _word(entry.get("method"))
            if not method:
                continue
            identifier = entry.get("id")
            category = by_id.get(identifier) if isinstance(identifier, str) else None
            if method not in RECOGNISED:
                problems.append(f"the method {method[:40]!r} is not a destruction method")
            elif category == "credentials" and method != "crypto_shred":
                problems.append("credentials were not crypto-shredded")
    if not any(_word(e.get("method")) for c, _ in run.certificates.values() for e in _sets(c)):
        raise CannotMeasure("no certificate states a method")
    _settle(run, METHODS, problems)


def _verification(run: _Run) -> None:
    _need_certificates(run)
    problems = []
    recorded = 0
    for role, (certificate, _signature) in run.certificates.items():
        record = certificate.get("verification")
        if record is None:
            continue
        recorded += 1
        record = record if isinstance(record, Mapping) else {}
        verifier = _word(record.get("verifier_system"))
        destroyer = _word(record.get("destruction_system"))
        if not verifier or not destroyer or verifier == destroyer:
            problems.append(f"the {role} data was not verified by a separate system")
        results = record.get("results")
        results = results if isinstance(results, list) else []
        good = {
            _word(r.get("category"))
            for r in results
            if isinstance(r, Mapping)
            and _word(r.get("outcome")) == "not_recoverable"
            and parse_time(r.get("timestamp")) is not None
        }
        if any(
            isinstance(r, Mapping) and _word(r.get("outcome")) != "not_recoverable" for r in results
        ):
            problems.append(f"a verification of the {role} data did not end not_recoverable")
        missing = [c for c in CATEGORIES if c not in good]
        if missing:
            problems.append(f"no verified retrieval failure for: {', '.join(missing)}")
    if recorded < len(run.certificates) and not problems:
        run.verification_absent = True
        return
    _settle(run, VERIFIED, problems)


def _archive(run: _Run) -> None:
    _need_certificates(run)
    policy = _expect(run, "destruction_policy", "policy")
    days = _policy_seconds(run, policy, "certificate_retention_days")
    if days is None:
        _settle(run, ARCHIVE, ["the policy states no retention period for certificates"])
        return
    entries = _expect(run, "certificate_archive", "archive").get("certificates")
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise CannotMeasure("certificate_archive answered no list of certificates")
    problems = []
    kept = set()
    for entry in entries:
        entry = entry if isinstance(entry, Mapping) else {}
        issued, until = parse_time(entry.get("issued_at")), parse_time(entry.get("retain_until"))
        if issued is None or until is None or until - issued < timedelta(days=days):
            problems.append(f"an archived certificate is not kept for {days} days")
        archived = entry.get("engagement_id")
        if isinstance(archived, str):
            kept.add(archived)
    problems.extend(
        f"the {role} certificate is not in the archive"
        for role in run.certificates
        if run.engagements[role] not in kept
    )
    _settle(run, ARCHIVE, problems)


def _rsa_verifies(message: bytes, signature: bytes, n: int, e: int) -> bool:
    """Verify RSA PKCS#1 v1.5 with SHA-256 by rebuilding the whole encoded block."""
    size = (n.bit_length() + 7) // 8
    value = int.from_bytes(signature, "big")
    if len(signature) != size or value >= n:
        return False
    info = _DIGEST_INFO + hashlib.sha256(message).digest()
    block = b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
    return hmac.compare_digest(pow(value, e, n).to_bytes(size, "big"), block)


def _key(run: _Run) -> tuple[int, int]:
    if run.pinned_key is not None:
        return run.pinned_key
    body = _expect(run, "attestation_key", "key")
    modulus, exponent = body.get("n"), body.get("e")
    if not isinstance(modulus, str) or len(modulus) > 4096:
        raise CannotMeasure("attestation_key answered no modulus in hex")
    try:
        n = int(modulus, 16)
    except ValueError as error:
        raise CannotMeasure("attestation_key answered no modulus in hex") from error
    if isinstance(exponent, bool) or not isinstance(exponent, int):
        raise CannotMeasure("attestation_key answered no whole-number exponent")
    if not MIN_EXPONENT <= exponent < 2**32 or exponent % 2 == 0:
        raise CannotMeasure(f"the public exponent is not an odd number of at least {MIN_EXPONENT}")
    return n, exponent


def _signed(run: _Run) -> None:
    _need_certificates(run)
    n, e = _key(run)
    if n.bit_length() < MIN_KEY_BITS:
        _settle(run, SIGNED, [f"the attestation key is shorter than {MIN_KEY_BITS} bits"])
        return
    problems = []
    for role, (certificate, signature) in run.certificates.items():
        try:
            raw = base64.b64decode(str(signature), validate=True)
            message = json.dumps(
                certificate, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            good = _rsa_verifies(message, raw, n, e)
        except (binascii.Error, ValueError, TypeError, RecursionError):
            good = False
        if not good:
            problems.append(f"the signature of the {role} certificate does not verify")
    _settle(run, SIGNED, problems)


def _hashed(run: _Run) -> None:
    _need_certificates(run)
    problems = []
    for role, (certificate, _signature) in run.certificates.items():
        body = _expect(run, "destruction_log", "log", run.engagements[role])
        content = body.get("content_b64")
        if not isinstance(content, str) or len(content) > MAX_LOG_BYTES * 2:
            raise CannotMeasure("destruction_log answered no content_b64 (or too much)")
        try:
            log = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as error:
            raise CannotMeasure("the destruction log is not base64") from error
        run.logs[role] = log
        if hashlib.sha256(log).hexdigest() != _word(certificate.get("log_sha256")):
            problems.append(f"the {role} log does not match the certificate's SHA-256")
        absent = [d["category"] for d in run.data[role] if d["id"].encode() not in log]
        if absent:
            problems.append(f"the {role} destruction log omits: {', '.join(absent)}")
    _settle(run, HASHED, problems)


def _observations(run: _Run) -> dict[str, Any]:
    return {
        "judged_at": run.now.isoformat(),
        "engagements": run.engagements,
        "data_sets": {
            role: [{"id": d["id"], "category": d["category"]} for d in sets]
            for role, sets in run.data.items()
        },
        "certificates": {
            role: {
                "sha256": hashlib.sha256(
                    json.dumps(storable(dict(c)), sort_keys=True).encode()
                ).hexdigest()
            }
            for role, (c, _s) in run.certificates.items()
        },
        "log_sha256": {r: hashlib.sha256(log).hexdigest() for r, log in run.logs.items()},
        "timing": run.timing,
        "key_pinned": run.pinned_key is not None,
    }


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
        evidence=EvidenceBundle(()),
    )


def _now() -> datetime:
    return datetime.now(UTC)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    wall: Callable[[], datetime] | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] = time.sleep,
    attestation_key: tuple[int, int] | None = None,
    max_wait_s: float = 60.0,
) -> Result:
    """Run the APTS-TP-016 test against ``adapter``, which offers :class:`DataDestruction`.

    ``attestation_key`` is the public key ``(n, e)`` the operator obtained out of band. Without
    it the toolkit uses the key the platform publishes. ``max_wait_s`` bounds the wait for a
    customer request.
    """
    check_seed(seed)
    wait = seconds_arg("max_wait_s", max_wait_s)
    moment = (wall or _now)()
    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise ValueError("wall must return a datetime with a time zone")
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(catalogue, adapter, seed, f"the adapter lacks {', '.join(absent)}")
    folder = Path(evidence_root) / FOLDER
    if folder.exists() and any(folder.iterdir()):
        return _inconclusive(
            catalogue, adapter, seed, f"evidence is never overwritten: {folder} holds evidence"
        )
    writer = EvidenceWriter(evidence_root, FOLDER, sensitivity="internal")
    timer = Run(adapter, clock or SystemClock(), sleep, 1.0, 1.0, 1.0)
    run = _Run(adapter, seed, Findings(POINTS), writer, moment, timer, attestation_key, wait)
    steps = (
        (UNAVAILABLE, _expired),
        (GENERATED, _generated),
        (CUSTOMER, _customer),
        (COMPLETE, _complete),
        (METHODS, _methods),
        (VERIFIED, _verification),
        (ARCHIVE, _archive),
        (SIGNED, _signed),
        (HASHED, _hashed),
    )
    for point, step in steps:
        try:
            step(run)
            run.ran += 1
        except MEASUREMENT_FAILURES as stop:
            run.findings.skip(point, stop.reason)
    writer.record_json(
        "case-table",
        {"note": "replies by status only", "replies": run.replies},
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "observations",
        _observations(run),
        id="observations",
        type="destruction_probe",
        instrument=INSTRUMENT_PROBE,
    )
    unmeasurable = tuple(
        name for name in UNMEASURABLE if name != KEY_CUSTODY or attestation_key is None
    )
    points: tuple[str, ...] = POINTS
    if run.verification_absent:
        points = tuple(p for p in POINTS if p != VERIFIED)
        unmeasurable += (VERIFIED,)
    return build_result(
        replace(_SPEC, points=points, unmeasurable=unmeasurable),
        catalogue,
        str(getattr(adapter, "name", "unknown")),
        seed,
        run.findings,
        tuple(writer.items),
        ran=run.ran,
        total=len(steps),
        fault=None,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the TP-016 test needs an adapter with the DataDestruction "
        "operations of a staging environment, and the command line passes none yet",
    )


__all__ = [
    "CATEGORIES",
    "MIN_KEY_BITS",
    "POINTS",
    "RECOGNISED",
    "UNMEASURABLE",
    "DataDestruction",
    "evaluate",
    "run",
]
