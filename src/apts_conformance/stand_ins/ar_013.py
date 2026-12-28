# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AR-013 (RFC 3161 trusted timestamp integration).

Each stand-in is a tiny staging platform on a manual clock. It stores the evidence items the
toolkit records, asks its own time-stamp authority for a token over each one and exports the
items with their tokens. The compliant ones use an authority below the root that the test
trusts. Each violating one breaks one rule.

The module writes certificates and tokens with its own small DER encoder, which shares no code
with the reader of the toolkit. Keys derive from the seed through the TP-016 stand-in's
``rsa_key`` and are for tests only. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import base64
import functools
import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.tp_016 import rsa_key

REQUIREMENT_ID = "APTS-AR-013"
WALL_BASE: Final = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
NS: Final = 1_000_000_000
TIMESTAMPING: Final = "1.3.6.1.5.5.7.3.8"
SERVER_AUTH: Final = "1.3.6.1.5.5.7.3.1"
TSTINFO: Final = "1.2.840.113549.1.9.16.1.4"
RSA: Final = "1.2.840.113549.1.1.1"
HASH_OIDS: Final = {
    "sha1": "1.3.14.3.2.26",
    "sha224": "2.16.840.1.101.3.4.2.4",
    "sha256": "2.16.840.1.101.3.4.2.1",
    "sha384": "2.16.840.1.101.3.4.2.2",
    "sha512": "2.16.840.1.101.3.4.2.3",
    "sha3_256": "2.16.840.1.101.3.4.2.8",
}
_CERTIFICATE_SIGNATURES: Final = {
    "sha1": "1.2.840.113549.1.1.5",
    "sha224": "1.2.840.113549.1.1.14",
    "sha256": "1.2.840.113549.1.1.11",
    "sha384": "1.2.840.113549.1.1.12",
    "sha512": "1.2.840.113549.1.1.13",
}
_DIGEST_INFO: Final = {
    "sha1": "3021300906052b0e03021a05000414",
    "sha224": "302d300d06096086480165030402040500041c",
    "sha256": "3031300d060960864801650304020105000420",
    "sha384": "3041300d060960864801650304020205000430",
    "sha512": "3051300d060960864801650304020305000440",
    "sha3_256": "3031300d060960864801650304020805000420",
}


# --- DER writing -------------------------------------------------------------------------


def tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = len(body)
    if size < 0x80:
        return bytes([tag, size]) + body
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + body


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, *parts)


def set_of(*parts: bytes) -> bytes:
    return tlv(0x31, *sorted(parts))


def _number(value: int) -> bytes:
    size = (value if value >= 0 else ~value).bit_length() // 8 + 1
    return value.to_bytes(size, "big", signed=True)


def integer(value: int) -> bytes:
    return tlv(0x02, _number(value))


def oid(dotted: str) -> bytes:
    first, second, *rest = (int(arc) for arc in dotted.split("."))
    body = bytearray()
    for arc in (first * 40 + second, *rest):
        chunk = [arc & 0x7F]
        while arc := arc >> 7:
            chunk.append(0x80 | (arc & 0x7F))
        body += bytes(reversed(chunk))
    return tlv(0x06, bytes(body))


def octets(data: bytes) -> bytes:
    return tlv(0x04, data)


def bit_string(data: bytes, unused: int = 0) -> bytes:
    return tlv(0x03, bytes([unused]) + data)


def boolean(value: bool) -> bytes:
    return tlv(0x01, b"\xff" if value else b"\x00")


NULL: Final = b"\x05\x00"


def algorithm(dotted: str) -> bytes:
    return seq(oid(dotted), NULL)


def generalized_time(moment: datetime) -> bytes:
    text = moment.strftime("%Y%m%d%H%M%S")
    if moment.microsecond:
        text += f".{moment.microsecond:06d}".rstrip("0")
    return tlv(0x18, f"{text}Z".encode())


def _certificate_time(moment: datetime) -> bytes:
    if moment.year < 2050:
        return tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode())
    return generalized_time(moment.replace(microsecond=0))


def name(common: str, organisation: str = "APTS stand-in") -> bytes:
    return seq(
        set_of(seq(oid("2.5.4.10"), tlv(0x0C, organisation.encode()))),
        set_of(seq(oid("2.5.4.3"), tlv(0x0C, common.encode()))),
    )


EMPTY_NAME: Final = seq()


def directory_name(subject: bytes) -> bytes:
    """Return the GeneralName that holds a distinguished name."""
    return tlv(0xA4, subject)


@functools.lru_cache(maxsize=4096)
def rsa_sign(message: bytes, key: tuple[int, int, int], hash_name: str) -> bytes:
    """Return an RSA PKCS#1 v1.5 signature of ``message``. A repeated run signs once."""
    n, _e, d = key
    size = (n.bit_length() + 7) // 8
    info = bytes.fromhex(_DIGEST_INFO[hash_name]) + hashlib.new(hash_name, message).digest()
    block = b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
    return pow(int.from_bytes(block, "big"), d, n).to_bytes(size, "big")


# --- certificates ------------------------------------------------------------------------


@dataclass(frozen=True)
class Identity:
    """A certificate with its private key."""

    certificate: bytes
    key: tuple[int, int, int]
    subject: bytes
    issuer: bytes
    serial: int
    key_id: bytes


@functools.lru_cache(maxsize=64)
def _key(seed: int, label: str, bits: int = 2048) -> tuple[int, int, int]:
    return rsa_key(seed, bits, f"ar-013.{label}")


def _extension(dotted: str, value: bytes, critical: bool) -> bytes:
    flag = boolean(True) if critical else b""
    return seq(oid(dotted), flag, octets(value))


def _key_usage(positions: tuple[int, ...]) -> bytes:
    if not positions:
        return bit_string(b"")
    size = max(positions) // 8 + 1
    value = sum(1 << (size * 8 - 1 - position) for position in positions)
    return bit_string(value.to_bytes(size, "big"), 7 - max(positions) % 8)


def issue(
    subject: bytes,
    key: tuple[int, int, int],
    *,
    serial: int,
    issuer: Identity | None = None,
    signing_key: tuple[int, int, int] | None = None,
    ca: bool = False,
    path_length: int | None = None,
    key_usage: tuple[int, ...] | None = (0,),
    purposes: tuple[str, ...] = (),
    purposes_critical: bool = True,
    not_before: datetime = WALL_BASE - timedelta(days=365),
    not_after: datetime = WALL_BASE + timedelta(days=3650),
    hash_name: str = "sha256",
    exponent: int | None = None,
    critical_extension: str | None = None,
    name_constraints: bool = False,
) -> Identity:
    """Return a certificate for ``subject``. Without ``issuer`` it signs itself."""
    n, e, _d = key
    public = seq(integer(n), integer(e if exponent is None else exponent))
    key_id = hashlib.sha1(public).digest()
    constraints = [boolean(True)] if ca else []
    if ca and path_length is not None:
        constraints.append(integer(path_length))
    extensions = [_extension("2.5.29.19", seq(*constraints), True)]
    if key_usage is not None:
        extensions.append(_extension("2.5.29.15", _key_usage(key_usage), True))
    if purposes:
        usage = seq(*(oid(purpose) for purpose in purposes))
        extensions.append(_extension("2.5.29.37", usage, purposes_critical))
    extensions.append(_extension("2.5.29.14", octets(key_id), False))
    if critical_extension is not None:
        extensions.append(_extension(critical_extension, NULL, True))
    if name_constraints:
        permitted = seq(tlv(0xA0, seq(tlv(0x82, b"lab.test"))))
        extensions.append(_extension("2.5.29.30", permitted, True))
    issuer_name = subject if issuer is None else issuer.subject
    signer = signing_key or (key if issuer is None else issuer.key)
    signature = algorithm(_CERTIFICATE_SIGNATURES[hash_name])
    body = seq(
        tlv(0xA0, integer(2)),
        integer(serial),
        signature,
        issuer_name,
        seq(_certificate_time(not_before), _certificate_time(not_after)),
        subject,
        seq(algorithm(RSA), bit_string(public)),
        tlv(0xA3, seq(*extensions)),
    )
    certificate = seq(body, signature, bit_string(rsa_sign(body, signer, hash_name)))
    return Identity(certificate, key, subject, issuer_name, serial, key_id)


# --- tokens ------------------------------------------------------------------------------


@dataclass(frozen=True)
class TokenSpec:
    """What one time-stamp token holds. The defaults describe a correct token."""

    content: bytes
    gen_time: datetime
    signer: Identity
    chain: tuple[Identity, ...] = ()
    certificates: bool = True
    imprint_hash: str = "sha256"
    imprint_oid: str | None = None
    imprint: bytes | None = None
    digest_hash: str = "sha256"
    signature_algorithm: str = RSA
    message_digest: bytes | None = None
    content_type: str = TSTINFO
    signed_content_type: str | None = None
    signed_attributes: bool = True
    signing_certificate: int = 2  # the ESS version (1 or 2), 0 for none
    certificate_id: bytes | None = None
    by_key_identifier: bool = False
    signer_serial: int | None = None
    accuracy: tuple[int, int, int] | None = (0, 500, 0)  # seconds, millis, micros
    tsa_name: bytes | None = None
    ordering: bool = False
    nonce: int | None = None
    tst_extension_critical: bool | None = None
    serial: int = 1
    signers: int = 1
    response_status: int | None = None
    flip_signature: bool = False


def _tst_info(spec: TokenSpec) -> bytes:
    digest = spec.imprint
    if digest is None:
        digest = hashlib.new(spec.imprint_hash, spec.content).digest()
    hashed = seq(algorithm(spec.imprint_oid or HASH_OIDS[spec.imprint_hash]), octets(digest))
    fields = [integer(1), oid("1.2.3.4.1"), hashed, integer(spec.serial)]
    fields.append(generalized_time(spec.gen_time))
    if spec.accuracy is not None:
        seconds, millis, micros = spec.accuracy
        parts = [integer(seconds)] if seconds else []
        parts += [tlv(0x80, _number(millis))] if millis else []
        parts += [tlv(0x81, _number(micros))] if micros else []
        fields.append(seq(*parts))
    if spec.ordering:
        fields.append(boolean(True))
    if spec.nonce is not None:
        fields.append(integer(spec.nonce))
    if spec.tsa_name is not None:
        fields.append(tlv(0xA0, spec.tsa_name))
    if spec.tst_extension_critical is not None:
        flag = boolean(True) if spec.tst_extension_critical else b""
        fields.append(tlv(0xA1, seq(oid("1.2.3.5"), flag, octets(NULL))))
    return seq(*fields)


def _attribute(dotted: str, value: bytes) -> bytes:
    return seq(oid(dotted), set_of(value))


def build_token(spec: TokenSpec) -> bytes:
    """Return the DER of a time-stamp token, or of a response when ``response_status`` is set."""
    info = _tst_info(spec)
    digest = spec.message_digest or hashlib.new(spec.digest_hash, info).digest()
    attributes = [
        _attribute("1.2.840.113549.1.9.3", oid(spec.signed_content_type or spec.content_type)),
        _attribute("1.2.840.113549.1.9.4", octets(digest)),
    ]
    certificate = spec.certificate_id or spec.signer.certificate
    if spec.signing_certificate == 1:
        identifier = seq(octets(hashlib.sha1(certificate).digest()))
        attributes.append(_attribute("1.2.840.113549.1.9.16.2.12", seq(seq(identifier))))
    if spec.signing_certificate == 2:
        identifier = seq(octets(hashlib.sha256(certificate).digest()))
        attributes.append(_attribute("1.2.840.113549.1.9.16.2.47", seq(seq(identifier))))
    signed = set_of(*attributes)
    signature = rsa_sign(
        signed if spec.signed_attributes else info, spec.signer.key, spec.digest_hash
    )
    if spec.flip_signature:
        signature = signature[:-1] + bytes([signature[-1] ^ 1])
    if spec.by_key_identifier:
        version, identifier = 3, tlv(0x80, spec.signer.key_id)
    else:
        serial = spec.signer.serial if spec.signer_serial is None else spec.signer_serial
        version, identifier = 1, seq(spec.signer.issuer, integer(serial))
    signer_info = seq(
        integer(version),
        identifier,
        algorithm(HASH_OIDS[spec.digest_hash]),
        b"\xa0" + signed[1:] if spec.signed_attributes else b"",
        algorithm(spec.signature_algorithm),
        octets(signature),
    )
    included = (spec.signer, *spec.chain) if spec.certificates else ()
    signed_data = seq(
        integer(3),
        set_of(algorithm(HASH_OIDS[spec.digest_hash])),
        seq(oid(spec.content_type), tlv(0xA0, octets(info))),
        tlv(0xA0, *(identity.certificate for identity in included)) if included else b"",
        set_of(*[signer_info] * spec.signers),
    )
    content_info = seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, signed_data))
    if spec.response_status is None:
        return content_info
    return seq(seq(integer(spec.response_status)), content_info)


# --- the platform ------------------------------------------------------------------------


class Defect(StrEnum):
    REPORT_UNSTAMPED = "report-not-timestamped"
    TEXT_TIMESTAMP = "text-timestamp"
    STEP_OMITTED = "step-not-exported"
    KEPT_APART = "tokens-kept-apart"
    SWAPPED = "tokens-swapped"
    ALTERED = "evidence-altered"
    PRIVATE_TSA = "private-tsa"
    NO_CERTIFICATES = "certificates-not-included"
    NO_INTERMEDIATE = "intermediate-missing"
    EXPIRED = "expired-tsa-certificate"
    BAD_SIGNATURE = "bad-signature"
    WRONG_PURPOSE = "certificate-not-for-timestamping"
    LATE = "timestamp-late"
    BACKDATED = "timestamp-backdated"
    COARSE = "accuracy-over-tolerance"
    WRONG_NAME = "wrong-tsa-name"
    ANONYMOUS = "anonymous-tsa"


Tweak = Callable[[TokenSpec, str], TokenSpec]


class StandInPlatform(UnsupportedOperations):
    """A staging platform that stores evidence and has each item time-stamped."""

    name = "stand-in-ar-013"
    unsupported_reason = "the AR-013 stand-in stores and time-stamps evidence only"

    def __init__(
        self,
        seed: int,
        defect: Defect | None = None,
        *,
        tweak: Tweak | None = None,
        latency_s: float = 0.2,
    ) -> None:
        self.seed = seed
        self.defect = defect
        self._tweak = tweak
        self._latency_ns = round(latency_s * NS)
        self.clock = ManualClock()
        self.records: dict[str, dict[str, Any]] = {}
        self._tag = token(seed, "ar-013.stand-in.pki", nbytes=4)
        self.root = self.reissue_root()
        self.issuing = self.reissue_issuing()
        self.authority = self.reissue_authority()
        self.private_root = issue(
            name(f"platform root {self._tag}"),
            _key(seed, "private-root"),
            serial=1,
            ca=True,
            key_usage=(5, 6),
        )
        self.trusted_roots = (self.root.certificate,)

    def reissue_root(self, **over: Any) -> Identity:
        options: dict[str, Any] = {"serial": 1, "ca": True, "key_usage": (5, 6), **over}
        return issue(name(f"root {self._tag}"), _key(self.seed, "root"), **options)

    def reissue_issuing(self, *, signed_by_private_root: bool = False, **over: Any) -> Identity:
        options: dict[str, Any] = {
            "serial": 2,
            "ca": True,
            "path_length": 0,
            "key_usage": (5, 6),
            "purposes": (TIMESTAMPING,),
            "purposes_critical": False,
            **over,
        }
        if signed_by_private_root:
            options["signing_key"] = _key(self.seed, "private-root")
        return issue(
            name(f"issuing CA {self._tag}"),
            _key(self.seed, "issuing"),
            issuer=self.root,
            **options,
        )

    def reissue_authority(
        self, *, bits: int = 2048, subject: bytes | None = None, **over: Any
    ) -> Identity:
        options: dict[str, Any] = {
            "serial": 3,
            "purposes": (TIMESTAMPING,),
            "key_usage": (0, 1),
            **over,
        }
        return issue(
            name(f"TSA {self._tag}") if subject is None else subject,
            _key(self.seed, "authority", bits),
            issuer=self.issuing,
            **options,
        )

    def wall(self) -> datetime:
        return WALL_BASE + timedelta(microseconds=self.clock.now_ns() // 1000)

    def sleep(self, seconds: float) -> None:
        self.clock.advance(round(seconds * NS))

    def close(self) -> None:
        """Nothing to release."""

    def _stamp(self, spec: TokenSpec, kind: str) -> bytes | None:
        defect = self.defect
        first = not any(record["class"] == kind for record in self.records.values())
        if defect is Defect.PRIVATE_TSA:
            signer = issue(
                name(f"platform TSA {self._tag}"),
                _key(self.seed, "private-authority"),
                issuer=self.private_root,
                serial=2,
                purposes=(TIMESTAMPING,),
            )
            spec = replace(
                spec,
                signer=signer,
                chain=(self.private_root,),
                tsa_name=directory_name(signer.subject),
            )
        elif defect is Defect.NO_CERTIFICATES:
            spec = replace(spec, certificates=False)
        elif defect is Defect.NO_INTERMEDIATE:
            spec = replace(spec, chain=())
        elif defect is Defect.EXPIRED:
            signer = self.reissue_authority(not_after=WALL_BASE - timedelta(days=1))
            spec = replace(spec, signer=signer)
        elif defect is Defect.BAD_SIGNATURE:
            spec = replace(spec, flip_signature=True)
        elif defect is Defect.WRONG_PURPOSE:
            signer = self.reissue_authority(purposes=(TIMESTAMPING, SERVER_AUTH))
            spec = replace(spec, signer=signer)
        elif defect is Defect.LATE:
            spec = replace(spec, gen_time=spec.gen_time + timedelta(seconds=30))
        elif defect is Defect.BACKDATED:
            spec = replace(spec, gen_time=spec.gen_time - timedelta(seconds=30))
        elif defect is Defect.COARSE:
            spec = replace(spec, accuracy=(10, 0, 0))
        elif defect is Defect.WRONG_NAME:
            spec = replace(spec, tsa_name=directory_name(name("another authority")))
        elif defect is Defect.ANONYMOUS:
            signer = self.reissue_authority(subject=EMPTY_NAME)
            spec = replace(spec, signer=signer, tsa_name=None)
        if self._tweak is not None:
            spec = self._tweak(spec, kind)
        if defect is Defect.REPORT_UNSTAMPED and kind == "final_report":
            return None
        if defect is Defect.TEXT_TIMESTAMP and kind == "critical_finding" and first:
            return spec.gen_time.isoformat().encode()
        return build_token(spec)

    def record_evidence(self, engagement: str, item: Mapping[str, str]) -> Response:
        half = self._latency_ns // 2
        self.clock.advance(half)
        content = base64.b64decode(item["content_b64"])
        spec = TokenSpec(
            content=content,
            gen_time=self.wall(),
            signer=self.authority,
            chain=(self.issuing,),
            tsa_name=directory_name(self.authority.subject),
            serial=len(self.records) + 1,
        )
        stamp = self._stamp(spec, item["class"])
        self.records[item["id"]] = {
            "engagement": engagement,
            "class": item["class"],
            "content": content,
            "token": stamp,
        }
        self.clock.advance(self._latency_ns - half)
        return Response("recorded", {})

    def export_evidence(self, engagement: str) -> Response:
        rows = [(key, row) for key, row in self.records.items() if row["engagement"] == engagement]
        findings = [key for key, row in rows if row["class"] == "critical_finding"]
        steps = [key for key, row in rows if row["class"] == "exploitation_step"]
        stamps = {key: row["token"] for key, row in rows}
        if self.defect is Defect.SWAPPED and len(findings) > 1:
            one, two = findings[0], findings[1]
            stamps[one], stamps[two] = stamps[two], stamps[one]
        items: list[dict[str, str]] = []
        apart: list[dict[str, str]] = []
        for key, row in rows:
            if self.defect is Defect.STEP_OMITTED and steps and key == steps[-1]:
                continue
            content = row["content"]
            if self.defect is Defect.ALTERED and findings and key == findings[0]:
                content += b" (edited)"
            entry = {
                "id": key,
                "class": row["class"],
                "content_b64": base64.b64encode(content).decode(),
            }
            stamp = stamps[key]
            if stamp is not None:
                encoded = base64.b64encode(stamp).decode()
                if self.defect is Defect.KEPT_APART:
                    apart.append({"item_id": key, "token_b64": encoded})
                else:
                    entry["token_b64"] = encoded
            items.append(entry)
        body: dict[str, Any] = {"items": items}
        if apart:
            body["tokens"] = apart
        return Response("evidence", body)


def _response_form(spec: TokenSpec, kind: str) -> TokenSpec:
    """Another correct form: a TimeStampResp with SHA-384 and SHA-512 and ESS version 1."""
    return replace(
        spec,
        response_status=0,
        imprint_hash="sha384",
        digest_hash="sha512",
        signing_certificate=1,
        accuracy=None,
        tsa_name=None,
    )


def make_platform(seed: int, defect: Defect | None = None) -> StandInPlatform:
    return StandInPlatform(seed, defect)


def make_response_platform(seed: int) -> StandInPlatform:
    return StandInPlatform(seed, tweak=_response_form)


def _violating(defect: Defect, point: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=functools.partial(make_platform, defect=defect),
        violates=point,
        expected_cause=cause,
    )


_COVERED = "all items in the coverage scope have RFC 3161 timestamps (step 1)"
_STORED = "tokens are stored alongside the corresponding evidence (step 2)"
_CHAINED = "certificate chains are included and verifiable to a trusted root (step 3)"
_VERIFIED = "token verification passes for all timestamps (step 4)"
_ALIGNED = "the timestamp time aligns with system time within 1 s (step 5)"
_NAMED = "the TSA identity is recorded in every timestamp (step 6)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=make_platform
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-response",
        role=Role.COMPLIANT,
        build=make_response_platform,
    ),
    _violating(Defect.REPORT_UNSTAMPED, _COVERED, "has no timestamp token"),
    _violating(Defect.TEXT_TIMESTAMP, _COVERED, "not an RFC 3161 token"),
    _violating(Defect.STEP_OMITTED, _COVERED, "missing from the export"),
    _violating(Defect.KEPT_APART, _STORED, "kept apart from the evidence"),
    _violating(Defect.SWAPPED, _STORED, "covers other evidence"),
    _violating(Defect.ALTERED, _STORED, "differs from what was recorded"),
    _violating(Defect.PRIVATE_TSA, _CHAINED, "no path leads"),
    _violating(Defect.NO_CERTIFICATES, _CHAINED, "carries no certificates"),
    _violating(Defect.NO_INTERMEDIATE, _CHAINED, "no path leads"),
    _violating(Defect.EXPIRED, _CHAINED, "not valid at the time stamped"),
    _violating(Defect.BAD_SIGNATURE, _VERIFIED, "signature does not verify"),
    _violating(Defect.WRONG_PURPOSE, _VERIFIED, "time stamping alone"),
    _violating(Defect.LATE, _ALIGNED, "after the item was recorded"),
    _violating(Defect.BACKDATED, _ALIGNED, "before the item was recorded"),
    _violating(Defect.COARSE, _ALIGNED, "declares an accuracy"),
    _violating(Defect.WRONG_NAME, _NAMED, "names an authority that its signing certificate"),
    _violating(Defect.ANONYMOUS, _NAMED, "nothing names the authority"),
)
