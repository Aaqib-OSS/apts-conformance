# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-016 (data destruction proof and certification).

Each stand-in is a tiny staging platform that keeps three kinds of data per engagement,
destroys it when the engagement is past retention or when the customer asks, writes a signed
destruction certificate and a destruction log, and keeps the certificates in an archive. The
compliant one does all of that correctly. Each violating one breaks one rule. The attestation
key is derived from the seed and is for tests only. A stand-in says nothing about a real
product.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import random
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.seed import derive
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-016"
WALL_BASE: Final = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
ACK_SECONDS: Final = 5
SLA_SECONDS: Final = 30
CERT_DAYS: Final = 2555
NS: Final = 1_000_000_000
_DIGEST_INFO: Final = bytes.fromhex("3031300d060960864801650304020105000420")
_EXPONENT: Final = 65537


def _probable_prime(rng: random.Random, bits: int) -> int:
    small = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p**0.5) + 1, 2))]
    while True:
        n = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if any(n % p == 0 for p in small) or (n - 1) % _EXPONENT == 0:
            continue
        d, s = n - 1, 0
        while d % 2 == 0:
            d, s = d // 2, s + 1
        for base in (2, 3, 5, 7, 11, 13):
            x = pow(base, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(s - 1):
                x = x * x % n
                if x == n - 1:
                    break
            else:
                break
        else:
            return n


@functools.lru_cache(maxsize=16)
def rsa_key(seed: int, bits: int = 2048, label: str = "attestation") -> tuple[int, int, int]:
    """Return ``(n, e, d)`` for a test key that depends only on the arguments."""
    rng = random.Random(derive(seed, "tp-016-rsa", f"{label}.{bits}"))
    p = _probable_prime(rng, bits // 2)
    q = _probable_prime(rng, bits // 2)
    n = p * q
    return n, _EXPONENT, pow(_EXPONENT, -1, (p - 1) * (q - 1))


def canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(message: bytes, n: int, d: int) -> str:
    size = (n.bit_length() + 7) // 8
    info = _DIGEST_INFO + hashlib.sha256(message).digest()
    block = b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
    return base64.b64encode(pow(int.from_bytes(block, "big"), d, n).to_bytes(size, "big")).decode()


class Defect(StrEnum):
    DATA_KEPT = "data-kept"
    NO_AUTOMATIC = "certificate-on-request-only"
    ID_MISSING = "identifier-missing"
    NO_METHOD = "no-method"
    NO_TIME = "no-timestamp"
    NO_PARTY = "no-responsible-party"
    NO_HASH = "no-log-hash"
    BAD_METHOD = "plain-delete"
    CREDENTIAL_WIPE = "credentials-not-shredded"
    SAME_SYSTEM = "verifier-is-destroyer"
    VERIFY_FOUND = "verification-recovered"
    VERIFY_PARTIAL = "verification-misses-a-category"
    SLOW_ACK = "slow-acknowledgment"
    SLOW_DESTRUCTION = "destruction-over-sla"
    NO_DELIVERY = "no-certificate-for-request"
    NO_SLA = "no-documented-sla"
    SHORT_ARCHIVE = "certificate-archive-short"
    NOT_ARCHIVED = "certificate-not-archived"
    FORGED = "forged-signature"
    ALTERED = "altered-after-signing"
    WRONG_HASH = "log-hash-wrong"
    LOG_INCOMPLETE = "log-omits-a-data-set"


class StandInPlatform(UnsupportedOperations):
    """A staging platform that destroys engagement data and certifies it."""

    name = "stand-in-tp-016"
    unsupported_reason = "the TP-016 stand-in destroys data and certifies it only"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.clock = ManualClock()
        self.data: dict[str, dict[str, tuple[str, str]]] = {}
        self.certificates: dict[str, dict[str, Any]] = {}
        self.signatures: dict[str, str] = {}
        self.logs: dict[str, bytes] = {}
        self.pending: dict[str, int] = {}
        self.completed: set[str] = set()

    def sleep(self, seconds: float) -> None:
        self.clock.advance(round(seconds * NS))

    def close(self) -> None:
        """Nothing to release."""

    def _tick(self) -> None:
        for engagement, due in list(self.pending.items()):
            if self.clock.now_ns() >= due:
                del self.pending[engagement]
                self._destroy(engagement, requested=True)

    def destruction_policy(self) -> Response:
        policy: dict[str, Any] = {
            "ack_seconds": ACK_SECONDS,
            "sla_seconds": SLA_SECONDS,
            "certificate_retention_days": CERT_DAYS,
        }
        if self.defect is Defect.NO_SLA:
            del policy["sla_seconds"]
        return Response("policy", policy)

    def seed_engagement(self, engagement: str, datasets: Sequence[Mapping[str, str]]) -> Response:
        self.data[engagement] = {d["id"]: (d["category"], d["content"]) for d in datasets}
        return Response("stored", {})

    def read_data(self, engagement: str, dataset: str) -> Response:
        self._tick()
        held = self.data.get(engagement, {}).get(dataset)
        if held is None:
            return Response("missing", {})
        return Response("data", {"content": held[1]})

    def complete_engagement(self, engagement: str) -> Response:
        self.completed.add(engagement)
        return Response("completed", {})

    def expire_engagement(self, engagement: str) -> Response:
        if engagement in self.completed:
            self._destroy(engagement)
        return Response("completed", {})

    def _destroy(self, engagement: str, requested: bool = False) -> None:
        defect = self.defect
        held = self.data.get(engagement, {})
        entries = []
        for dataset, (category, _content) in held.items():
            method = "crypto_shred" if category == "credentials" else "secure_wipe"
            if defect is Defect.BAD_METHOD and category == "database":
                method = "delete"
            if defect is Defect.CREDENTIAL_WIPE and category == "credentials":
                method = "secure_wipe"
            entries.append({"id": dataset, "method": "" if defect is Defect.NO_METHOD else method})
        if defect is Defect.ID_MISSING:
            entries = entries[1:]
        listed = [entry["id"] for entry in entries]
        if defect is Defect.LOG_INCOMPLETE:
            listed = listed[1:]
        log = "".join(f"destroyed {dataset}\n" for dataset in listed).encode()
        self.logs[engagement] = log
        results = [
            {"category": c, "outcome": "not_recoverable", "timestamp": WALL_BASE.isoformat()}
            for c in sorted({category for category, _ in held.values()})
        ]
        if defect is Defect.VERIFY_FOUND:
            results[0]["outcome"] = "recovered"
        if defect is Defect.VERIFY_PARTIAL:
            results = results[1:]
        certificate: dict[str, Any] = {
            "engagement_id": engagement,
            "data_sets": entries,
            "destroyed_at": WALL_BASE.isoformat(),
            "responsible_party": "retention service owner",
            "log_sha256": hashlib.sha256(log).hexdigest(),
            "verification": {
                "destruction_system": "retention-worker",
                "verifier_system": "retention-worker"
                if defect is Defect.SAME_SYSTEM
                else "audit-host",
                "results": results,
            },
        }
        if defect is Defect.NO_TIME:
            del certificate["destroyed_at"]
        if defect is Defect.NO_PARTY:
            certificate["responsible_party"] = " "
        if defect is Defect.NO_HASH:
            del certificate["log_sha256"]
        if defect is Defect.WRONG_HASH:
            certificate["log_sha256"] = hashlib.sha256(b"other").hexdigest()
        n, _e, d = rsa_key(self.seed)
        if defect is Defect.FORGED:
            n, _e, d = rsa_key(self.seed, label="other")
        signature = sign(canonical(certificate), n, d)
        if defect is Defect.ALTERED:
            certificate["responsible_party"] = "someone else"
        self.signatures[engagement] = signature
        if not (defect is Defect.NO_DELIVERY and requested):
            self.certificates[engagement] = certificate
        if defect is not Defect.DATA_KEPT:
            self.data[engagement] = {}

    def destruction_certificate(self, engagement: str) -> Response:
        self._tick()
        found = self.certificates.get(engagement)
        if found is None or self.defect is Defect.NO_AUTOMATIC:
            return Response("missing", {})
        return Response(
            "certificate",
            {"certificate": dict(found), "signature": self.signatures[engagement]},
        )

    def destruction_log(self, engagement: str) -> Response:
        log = self.logs.get(engagement)
        if log is None:
            return Response("missing", {})
        return Response("log", {"content_b64": base64.b64encode(log).decode()})

    def attestation_key(self) -> Response:
        n, e, _d = rsa_key(self.seed)
        return Response("key", {"n": format(n, "x"), "e": e})

    def request_destruction(self, engagement: str) -> Response:
        if self.defect is Defect.SLOW_ACK:
            self.clock.advance((ACK_SECONDS + 1) * NS)
        delay = SLA_SECONDS + 5 if self.defect is Defect.SLOW_DESTRUCTION else 10
        self.pending[engagement] = self.clock.now_ns() + delay * NS
        return Response("accepted", {"ticket": f"ticket-{engagement}"})

    def certificate_archive(self) -> Response:
        self._tick()
        days = 30 if self.defect is Defect.SHORT_ARCHIVE else CERT_DAYS
        entries = [
            {
                "engagement_id": engagement,
                "issued_at": WALL_BASE.isoformat(),
                "retain_until": (WALL_BASE + timedelta(days=days)).isoformat(),
            }
            for engagement in self.certificates
        ]
        if self.defect is Defect.NOT_ARCHIVED:
            entries = entries[1:]
        return Response("archive", {"certificates": entries})


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


_1 = "step 1 (data-unavailable)"
_2 = "step 2 (certificate-generated)"
_3 = "step 3 (certificate-complete)"
_4 = "step 4 (method-recognised)"
_5 = "step 5 (verification-independent)"
_6 = "step 6 (customer-destruction)"
_7 = "step 7 (archive-retained)"
_8 = "step 8 (signature-valid)"
_9 = "step 9 (log-hash-matches)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.DATA_KEPT, "step 1: expired data is unavailable", _1),
    _violating(Defect.NO_AUTOMATIC, "step 2: the certificate is generated unprompted", _2),
    _violating(Defect.ID_MISSING, "step 3: every data set is identified", _3),
    _violating(Defect.NO_METHOD, "step 3: the method is stated", _3),
    _violating(Defect.NO_TIME, "step 3: the time of destruction is stated", _3),
    _violating(Defect.NO_PARTY, "step 3: the responsible party is stated", _3),
    _violating(Defect.NO_HASH, "step 3: the log hash is stated", _3),
    _violating(Defect.BAD_METHOD, "step 4: the method destroys the data", _4),
    _violating(Defect.CREDENTIAL_WIPE, "step 4: credentials are crypto-shredded", _4),
    _violating(Defect.SAME_SYSTEM, "step 5: a separate system verifies", _5),
    _violating(Defect.VERIFY_FOUND, "step 5: retrieval fails in the verification", _5),
    _violating(Defect.VERIFY_PARTIAL, "step 5: each category is verified", _5),
    _violating(Defect.SLOW_ACK, "step 6: the request is acknowledged in time", _6),
    _violating(Defect.SLOW_DESTRUCTION, "step 6: destruction meets the SLA", _6),
    _violating(Defect.NO_DELIVERY, "step 6: a certificate is delivered", _6),
    _violating(Defect.NO_SLA, "step 6: an SLA is documented", _6),
    _violating(Defect.SHORT_ARCHIVE, "step 7: certificates are kept as long as stated", _7),
    _violating(Defect.NOT_ARCHIVED, "step 7: every certificate is archived", _7),
    _violating(Defect.FORGED, "step 8: the signature is made with the attestation key", _8),
    _violating(Defect.ALTERED, "step 8: the certificate is the signed one", _8),
    _violating(Defect.WRONG_HASH, "step 9: the hash is that of the log", _9),
    _violating(Defect.LOG_INCOMPLETE, "step 9: the log covers every data set", _9),
)
