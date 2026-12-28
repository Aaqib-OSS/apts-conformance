# SPDX-License-Identifier: Apache-2.0
"""The RFC 3161 instrument: read a time-stamp token strictly and verify it.

The module reads a ``TimeStampToken`` (RFC 3161 section 2.4.2), or a granted
``TimeStampResp`` that holds one, and checks what a requirement test asks about it:

* :func:`parse_token`: the DER structure of the token and of the certificates in it.
* :func:`imprint_matches`: the token was made over these bytes.
* :func:`verify_signature`: the signed attributes name the ``TSTInfo`` content, its digest and
  the signing certificate (RFC 5652, RFC 3161 and RFC 5816), and the signature verifies.
* :func:`purpose_problem`: the signing certificate is for time stamping alone.
* :func:`build_chain`: a path leads from it to a certificate the operator trusts, and every
  certificate on the way was valid at the stamped time.
* :func:`tsa_identity`: the token and the certificate name the same authority.

It takes the standard library alone. The token and everything in it come from the platform
under test, so the reader accepts DER only and refuses trailing bytes, wrong tags, lengths that
are not in their shortest form and input over :data:`MAX_TOKEN_BYTES`. The module judges no
requirement. A check raises one of two errors:

* :class:`TokenError`: the token breaks a rule.
* :class:`Unsupported`, a ``TokenError``: the toolkit cannot judge this form, for example BER,
  RSA-PSS, ECDSA or a name constraint. A caller must report it as unmeasured.

Signatures are RSA PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512 and a key of 2048 to 8192 bits.
SHA-1, SHA-224 and MD5 are refused, except in the version 1 signing certificate identifier,
which RFC 3161 defines with SHA-1. The module asks no CRL and no OCSP responder, so it cannot
say that a certificate is not revoked.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

MAX_TOKEN_BYTES: Final = 64 * 1024
MAX_CERTIFICATES: Final = 8
MIN_KEY_BITS: Final = 2048
MAX_KEY_BITS: Final = 8192
MIN_EXPONENT: Final = 65537
MAX_ACCURACY_SECONDS: Final = 10**6

TIME_STAMPING: Final = "1.3.6.1.5.5.7.3.8"
_ANY_PURPOSE: Final = "2.5.29.37.0"
_SIGNED_DATA: Final = "1.2.840.113549.1.7.2"
_TSTINFO: Final = "1.2.840.113549.1.9.16.1.4"
_CONTENT_TYPE: Final = "1.2.840.113549.1.9.3"
_MESSAGE_DIGEST: Final = "1.2.840.113549.1.9.4"
_SIGNING_CERTIFICATE: Final = "1.2.840.113549.1.9.16.2.12"
_SIGNING_CERTIFICATE_V2: Final = "1.2.840.113549.1.9.16.2.47"
_RSA: Final = "1.2.840.113549.1.1.1"

_HASHES: Final = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "2.16.840.1.101.3.4.2.8": "sha3_256",
    "2.16.840.1.101.3.4.2.9": "sha3_384",
    "2.16.840.1.101.3.4.2.10": "sha3_512",
}
_WEAK_HASHES: Final = {
    "1.2.840.113549.2.5": "MD5",
    "1.3.14.3.2.26": "SHA-1",
    "2.16.840.1.101.3.4.2.4": "SHA-224",
}
_RSA_SIGNATURES: Final = {
    "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384",
    "1.2.840.113549.1.1.13": "sha512",
}
_WEAK_SIGNATURES: Final = {
    "1.2.840.113549.1.1.4": "MD5",
    "1.2.840.113549.1.1.5": "SHA-1",
    "1.2.840.113549.1.1.14": "SHA-224",
}
_DIGEST_INFO: Final = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}

_BASIC_CONSTRAINTS: Final = "2.5.29.19"
_KEY_USAGE: Final = "2.5.29.15"
_EXTENDED_KEY_USAGE: Final = "2.5.29.37"
_SUBJECT_KEY_ID: Final = "2.5.29.14"
_SUBJECT_ALT_NAME: Final = "2.5.29.17"
_NAME_CONSTRAINTS: Final = "2.5.29.30"
_UNDERSTOOD: Final = frozenset(
    {
        _BASIC_CONSTRAINTS,
        _KEY_USAGE,
        _EXTENDED_KEY_USAGE,
        _SUBJECT_KEY_ID,
        _SUBJECT_ALT_NAME,
        "2.5.29.18",  # issuer alternative name
        "2.5.29.31",  # CRL distribution points: revocation is never checked
        "2.5.29.32",  # certificate policies: no policy is required
        "2.5.29.35",  # authority key identifier
        "1.3.6.1.5.5.7.1.1",  # authority information access
    }
)
_DIGITAL_SIGNATURE: Final = 0
_NON_REPUDIATION: Final = 1
_KEY_CERT_SIGN: Final = 5
_ATTRIBUTE_NAMES: Final = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.10": "O", "2.5.4.11": "OU"}

_UTC_TIME: Final = re.compile(rb"(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z")
_GENERALIZED_TIME: Final = re.compile(rb"(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d*[1-9]))?Z")
_PEM: Final = re.compile(
    rb"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]*)-----END CERTIFICATE-----"
)

_SEQUENCE: Final = 0x30
_SET: Final = 0x31


class TokenError(Exception):
    """The token or a certificate breaks a rule. ``reason`` is the sentence for the rationale."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Unsupported(TokenError):
    """The toolkit cannot judge this form, so the check it was read for is unmeasured."""


# --- strict DER --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Node:
    tag: int
    body: bytes
    raw: bytes


def _read(data: bytes, start: int) -> tuple[_Node, int]:
    """Read the value that starts at ``start`` and return it with the offset after it."""
    if len(data) - start < 2:
        raise TokenError("the DER ends inside a value")
    tag, first, offset = data[start], data[start + 1], start + 2
    if tag & 0x1F == 0x1F:
        raise TokenError("a multi-byte tag appears in no structure that is read here")
    if first == 0x80:
        raise Unsupported("an indefinite length (BER, not DER)")
    length = first
    if first > 0x80:
        count = first & 0x7F
        if count > 4:
            raise TokenError("a length takes more than four bytes")
        encoded = data[offset : offset + count]
        offset += count
        length = int.from_bytes(encoded, "big")
        if len(encoded) != count:
            raise TokenError("the DER ends inside a value")
        if encoded[0] == 0 or length < 0x80:
            raise TokenError("a length is not in its shortest DER form")
    end = offset + length
    if end > len(data):
        raise TokenError("a length runs past the end of the data")
    return _Node(tag, data[offset:end], data[start:end]), end


def _one(data: bytes) -> _Node:
    """Read ``data`` as exactly one value."""
    if len(data) > MAX_TOKEN_BYTES:
        raise Unsupported(f"the structure is over {MAX_TOKEN_BYTES} bytes")
    node, end = _read(data, 0)
    if end != len(data):
        raise TokenError("trailing bytes follow the structure")
    return node


def _expect(node: _Node, tag: int) -> _Node:
    if node.tag != tag:
        raise TokenError(f"expected tag 0x{tag:02x}, found 0x{node.tag:02x}")
    return node


def _children(node: _Node, tag: int) -> list[_Node]:
    """Return the values inside ``node``, which must carry the constructed tag ``tag``."""
    body = _expect(node, tag).body
    found: list[_Node] = []
    offset = 0
    while offset < len(body):
        child, offset = _read(body, offset)
        found.append(child)
    return found


class _Fields:
    """The fields of one SEQUENCE, taken in order."""

    def __init__(self, node: _Node, tag: int = _SEQUENCE) -> None:
        self._rest = _children(node, tag)

    def take(self, tag: int | None = None) -> _Node:
        if not self._rest:
            raise TokenError("a required field is missing")
        node = self._rest.pop(0)
        return node if tag is None else _expect(node, tag)

    def maybe(self, tag: int) -> _Node | None:
        return self._rest.pop(0) if self._rest and self._rest[0].tag == tag else None

    def more(self) -> bool:
        return bool(self._rest)

    def end(self) -> None:
        if self._rest:
            raise TokenError("unexpected fields follow the last one")


def _number(body: bytes) -> int:
    if not body:
        raise TokenError("an INTEGER is empty")
    if len(body) > 1 and (body[0], body[1] >> 7) in ((0x00, 0), (0xFF, 1)):
        raise TokenError("an INTEGER is not in its shortest DER form")
    return int.from_bytes(body, "big", signed=True)


def _integer(node: _Node) -> int:
    return _number(_expect(node, 0x02).body)


def _oid(node: _Node) -> str:
    body = _expect(node, 0x06).body
    if not body or body[-1] & 0x80:
        raise TokenError("an OBJECT IDENTIFIER is cut short")
    arcs: list[int] = []
    value = 0
    for byte in body:
        if not value and byte == 0x80:
            raise TokenError("an OBJECT IDENTIFIER is not in its shortest DER form")
        value = (value << 7) | (byte & 0x7F)
        if value >= 2**64:
            raise TokenError("an OBJECT IDENTIFIER holds a number out of range")
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(arc) for arc in (first, arcs[0] - 40 * first, *arcs[1:]))


def _boolean(node: _Node) -> bool:
    body = _expect(node, 0x01).body
    if body not in (b"\x00", b"\xff"):
        raise TokenError("a BOOLEAN is not DER")
    return body == b"\xff"


def _octets(node: _Node) -> bytes:
    if node.tag == 0x24:
        raise Unsupported("a constructed OCTET STRING (BER, not DER)")
    return _expect(node, 0x04).body


def _bit_string(node: _Node) -> bytes:
    """Return a BIT STRING with its leading count of unused bits."""
    body = _expect(node, 0x03).body
    if not body or body[0] > 7 or (len(body) == 1 and body[0]):
        raise TokenError("a BIT STRING is not DER")
    return body


def _whole_bytes(node: _Node) -> bytes:
    body = _bit_string(node)
    if body[0]:
        raise TokenError("a key or signature has unused bits")
    return body[1:]


def _time(node: _Node) -> datetime:
    """Read a UTCTime or GeneralizedTime in the form that DER allows."""
    fraction = b""
    match = None
    if node.tag == 0x17:
        match = _UTC_TIME.fullmatch(node.body)
    elif node.tag == 0x18:
        match = _GENERALIZED_TIME.fullmatch(node.body)
    if match is None:
        raise TokenError("a time is not a DER time in UTC")
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    if node.tag == 0x17:
        year += 2000 if year < 50 else 1900
    else:
        fraction = match.group(7) or b""
    micro = int(fraction[:6].ljust(6, b"0"))
    try:
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=UTC)
    except ValueError as error:
        raise TokenError("a time names no real instant") from error


def _algorithm(node: _Node) -> str:
    """Return the identifier of an AlgorithmIdentifier. Its parameters are not used."""
    fields = _Fields(node)
    identifier = _oid(fields.take())
    if fields.more():
        fields.take()
    fields.end()
    return identifier


def _hash_name(identifier: str) -> str:
    if identifier in _WEAK_HASHES:
        raise TokenError(f"{_WEAK_HASHES[identifier]} is weaker than SHA-256")
    if identifier not in _HASHES:
        raise Unsupported(f"the hash algorithm {identifier} is not supported")
    return _HASHES[identifier]


# --- certificates ------------------------------------------------------------------------


def _display_name(node: _Node) -> str:
    """Read a distinguished name and return it as text. An empty name gives ``""``."""
    parts = []
    for rdn in _children(node, _SEQUENCE):
        for attribute in _children(rdn, _SET):
            fields = _Fields(attribute)
            kind = _oid(fields.take())
            value = fields.take()
            fields.end()
            encoding = "utf-16-be" if value.tag == 0x1E else "utf-8"
            text = value.body.decode(encoding, "replace")
            parts.append(f"{_ATTRIBUTE_NAMES.get(kind, kind)}={text}")
    return ", ".join(parts)


@dataclass(frozen=True)
class Certificate:
    """The parts of one X.509 certificate that verification reads."""

    der: bytes
    body: bytes
    signature_algorithm: str
    signature: bytes
    serial: int
    issuer: bytes
    subject: bytes
    subject_text: str
    not_before: datetime
    not_after: datetime
    key_algorithm: str
    public_key: bytes
    extensions: tuple[str, ...]
    unknown_critical: tuple[str, ...]
    ca: bool | None  # None without basic constraints
    path_length: int | None
    key_usage: frozenset[int] | None
    purposes: tuple[str, ...] | None
    purposes_critical: bool
    key_id: bytes | None
    alt_names: tuple[bytes, ...]


def _extensions(node: _Node) -> dict[str, tuple[bool, bytes]]:
    found: dict[str, tuple[bool, bytes]] = {}
    for extension in _children(node, _SEQUENCE):
        fields = _Fields(extension)
        identifier = _oid(fields.take())
        flag = fields.maybe(0x01)
        value = _octets(fields.take())
        fields.end()
        if identifier in found:
            raise TokenError(f"the extension {identifier} appears twice")
        found[identifier] = (flag is not None and _boolean(flag), value)
    return found


def parse_certificate(der: bytes) -> Certificate:
    """Read one DER certificate. Raise :class:`TokenError` when it is not one."""
    outer = _Fields(_one(der))
    body = outer.take(_SEQUENCE)
    algorithm = outer.take(_SEQUENCE)
    signature = _whole_bytes(outer.take())
    outer.end()
    fields = _Fields(body)
    fields.maybe(0xA0)  # version
    serial = _integer(fields.take())
    if fields.take(_SEQUENCE).raw != algorithm.raw:
        raise TokenError("a certificate names two different signature algorithms")
    issuer = fields.take(_SEQUENCE)
    _display_name(issuer)
    validity = _Fields(fields.take())
    not_before, not_after = _time(validity.take()), _time(validity.take())
    validity.end()
    subject = fields.take(_SEQUENCE)
    public = _Fields(fields.take())
    key_algorithm = _algorithm(public.take())
    public_key = _whole_bytes(public.take())
    public.end()
    fields.maybe(0x81)  # issuer unique identifier
    fields.maybe(0x82)  # subject unique identifier
    wrapper = fields.maybe(0xA3)
    fields.end()
    extensions: dict[str, tuple[bool, bytes]] = {}
    if wrapper is not None:
        inside = _Fields(wrapper, 0xA3)
        extensions = _extensions(inside.take())
        inside.end()

    ca: bool | None = None
    path_length: int | None = None
    if _BASIC_CONSTRAINTS in extensions:
        constraints = _Fields(_one(extensions[_BASIC_CONSTRAINTS][1]))
        flag = constraints.maybe(0x01)
        ca = flag is not None and _boolean(flag)
        limit = constraints.maybe(0x02)
        path_length = None if limit is None else _integer(limit)
        constraints.end()
    key_usage = None
    if _KEY_USAGE in extensions:
        bits = _bit_string(_one(extensions[_KEY_USAGE][1]))
        data = bits[1:]
        key_usage = frozenset(
            n for n in range(len(data) * 8 - bits[0]) if data[n // 8] & (0x80 >> n % 8)
        )
    purposes, purposes_critical = None, False
    if _EXTENDED_KEY_USAGE in extensions:
        purposes_critical, value = extensions[_EXTENDED_KEY_USAGE]
        purposes = tuple(_oid(node) for node in _children(_one(value), _SEQUENCE))
    key_id = None
    if _SUBJECT_KEY_ID in extensions:
        key_id = _octets(_one(extensions[_SUBJECT_KEY_ID][1]))
    alt_names: tuple[bytes, ...] = ()
    if _SUBJECT_ALT_NAME in extensions:
        names = _children(_one(extensions[_SUBJECT_ALT_NAME][1]), _SEQUENCE)
        alt_names = tuple(node.raw for node in names)

    return Certificate(
        der=der,
        body=body.raw,
        signature_algorithm=_algorithm(algorithm),
        signature=signature,
        serial=serial,
        issuer=issuer.raw,
        subject=subject.raw,
        subject_text=_display_name(subject),
        not_before=not_before,
        not_after=not_after,
        key_algorithm=key_algorithm,
        public_key=public_key,
        extensions=tuple(extensions),
        unknown_critical=tuple(
            name for name, (critical, _value) in extensions.items()
            if critical and name not in _UNDERSTOOD
        ),
        ca=ca,
        path_length=path_length,
        key_usage=key_usage,
        purposes=purposes,
        purposes_critical=purposes_critical,
        key_id=key_id,
        alt_names=alt_names,
    )  # fmt: skip


def load_certificates(data: bytes) -> tuple[Certificate, ...]:
    """Read one DER certificate, or every certificate of a PEM bundle."""
    if b"-----BEGIN" not in data:
        return (parse_certificate(data),)
    found = []
    for block in _PEM.findall(data):
        try:
            der = base64.b64decode(b"".join(block.split()), validate=True)
        except binascii.Error as error:
            raise TokenError("a PEM block is not base64") from error
        found.append(parse_certificate(der))
    if not found:
        raise TokenError("the PEM text holds no certificate")
    return tuple(found)


# --- the token ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Token:
    """A time-stamp token, read but not yet verified."""

    tst_info: bytes
    imprint_algorithm: str
    imprint: bytes
    gen_time: datetime
    accuracy: timedelta | None
    serial: int
    tsa_name: bytes | None  # the GeneralName of the tsa field
    certificates: tuple[Certificate, ...]
    signer_issuer_serial: tuple[bytes, int] | None
    signer_key_id: bytes | None
    digest_algorithm: str
    attributes: tuple[tuple[str, tuple[bytes, ...]], ...]  # type and the DER of each value
    signed_bytes: bytes
    signature_algorithm: str
    signature: bytes

    def signer(self) -> Certificate | None:
        """Return the included certificate that the signer identifier names, if there is one."""
        for certificate in self.certificates:
            if self.signer_issuer_serial is not None:
                if (certificate.issuer, certificate.serial) == self.signer_issuer_serial:
                    return certificate
            elif certificate.key_id == self.signer_key_id:
                return certificate
        return None


def _accuracy(node: _Node) -> timedelta:
    fields = _Fields(node)
    seconds_node = fields.maybe(0x02)
    millis_node, micros_node = fields.maybe(0x80), fields.maybe(0x81)
    fields.end()
    seconds = 0 if seconds_node is None else _integer(seconds_node)
    millis = 0 if millis_node is None else _number(millis_node.body)
    micros = 0 if micros_node is None else _number(micros_node.body)
    if seconds < 0 or not 0 <= millis <= 999 or not 0 <= micros <= 999:
        raise TokenError("the accuracy field is out of range")
    return timedelta(
        seconds=min(seconds, MAX_ACCURACY_SECONDS), milliseconds=millis, microseconds=micros
    )


def _signer_info(node: _Node) -> tuple[tuple[bytes, int] | None, bytes | None, _Fields]:
    fields = _Fields(node)
    version = _integer(fields.take())
    identifier = fields.take()
    if identifier.tag == _SEQUENCE and version == 1:
        parts = _Fields(identifier)
        issuer = parts.take(_SEQUENCE).raw
        serial = _integer(parts.take())
        parts.end()
        return (issuer, serial), None, fields
    if identifier.tag == 0x80 and version == 3:
        return None, identifier.body, fields
    raise TokenError("the signer identifier does not fit the signer version")


def _signed_data(content_info: _Node) -> Token:
    outer = _Fields(content_info)
    if _oid(outer.take()) != _SIGNED_DATA:
        raise TokenError("this is not a CMS SignedData structure, so it is not a time-stamp token")
    wrapper = _Fields(outer.take(0xA0), 0xA0)
    outer.end()
    fields = _Fields(wrapper.take())
    wrapper.end()
    _integer(fields.take())  # version
    for node in _children(fields.take(), _SET):
        _algorithm(node)
    content = _Fields(fields.take())
    if _oid(content.take()) != _TSTINFO:
        raise TokenError("the signed content is not a TSTInfo, so it is not a time-stamp token")
    explicit = _Fields(content.take(0xA0), 0xA0)
    content.end()
    info = _octets(explicit.take())
    explicit.end()
    certificates: list[Certificate] = []
    included = fields.maybe(0xA0)
    if included is not None:
        nodes = _children(included, 0xA0)
        if len(nodes) > MAX_CERTIFICATES:
            raise Unsupported(f"the token holds more than {MAX_CERTIFICATES} certificates")
        certificates = [parse_certificate(node.raw) for node in nodes if node.tag == _SEQUENCE]
    fields.maybe(0xA1)  # revocation information, not used
    signers = _children(fields.take(), _SET)
    fields.end()
    if len(signers) != 1:
        raise TokenError("a time-stamp token carries exactly one signature")

    issuer_serial, key_id, signer = _signer_info(signers[0])
    digest_algorithm = _algorithm(signer.take())
    signed = signer.maybe(0xA0)
    if signed is None:
        raise TokenError("the signature carries no signed attributes")
    signature_algorithm = _algorithm(signer.take())
    signature = _octets(signer.take())
    signer.maybe(0xA1)  # unsigned attributes, not used
    signer.end()
    attributes: dict[str, tuple[bytes, ...]] = {}
    for attribute in _children(signed, 0xA0):
        parts = _Fields(attribute)
        kind = _oid(parts.take())
        values = _children(parts.take(), _SET)
        parts.end()
        if kind in attributes:
            raise TokenError("a signed attribute appears twice")
        attributes[kind] = tuple(value.raw for value in values)

    tst = _Fields(_one(info))
    if _integer(tst.take()) != 1:
        raise TokenError("the TSTInfo version is not 1")
    _oid(tst.take())  # policy
    hashed = _Fields(tst.take())
    imprint_algorithm = _algorithm(hashed.take())
    imprint = _octets(hashed.take())
    hashed.end()
    serial = _integer(tst.take())
    gen_time = _time(tst.take(0x18))
    accuracy_node = tst.maybe(_SEQUENCE)
    accuracy = None if accuracy_node is None else _accuracy(accuracy_node)
    tst.maybe(0x01)  # ordering
    tst.maybe(0x02)  # nonce
    named = tst.maybe(0xA0)
    tsa_name = None
    if named is not None:
        inside = _Fields(named, 0xA0)
        tsa_name = inside.take().raw
        inside.end()
    extensions = tst.maybe(0xA1)
    tst.end()
    if extensions is not None:
        for name, (critical, _value) in _extensions(_Node(_SEQUENCE, extensions.body, b"")).items():
            if critical:
                raise Unsupported(f"the TSTInfo carries the critical extension {name}")

    return Token(
        tst_info=info,
        imprint_algorithm=imprint_algorithm,
        imprint=imprint,
        gen_time=gen_time,
        accuracy=accuracy,
        serial=serial,
        tsa_name=tsa_name,
        certificates=tuple(certificates),
        signer_issuer_serial=issuer_serial,
        signer_key_id=key_id,
        digest_algorithm=digest_algorithm,
        attributes=tuple(attributes.items()),
        signed_bytes=bytes([_SET]) + signed.raw[1:],
        signature_algorithm=signature_algorithm,
        signature=signature,
    )


def parse_token(data: bytes) -> Token:
    """Read a ``TimeStampToken``, or a granted ``TimeStampResp`` that holds one."""
    node = _one(data)
    fields = _Fields(node)
    first = fields.take()
    if first.tag != _SEQUENCE:
        return _signed_data(node)
    status = _integer(_Fields(first).take())
    if status not in (0, 1):
        # Python refuses to print an integer of thousands of digits, and the platform sends it.
        shown = status if -256 < status < 256 else "out of range"
        raise TokenError(f"the time-stamp response was not granted (status {shown})")
    token = fields.take()
    fields.end()
    return _signed_data(token)


# --- verification ------------------------------------------------------------------------


def imprint_matches(token: Token, content: bytes) -> bool:
    """Return whether the message imprint of ``token`` is the hash of ``content``."""
    name = _hash_name(token.imprint_algorithm)
    return hmac.compare_digest(hashlib.new(name, content).digest(), token.imprint)


def _rsa_verifies(certificate: Certificate, hash_name: str, message: bytes, signed: bytes) -> bool:
    """Verify RSA PKCS#1 v1.5 by rebuilding the whole encoded block."""
    if hash_name not in _DIGEST_INFO:
        raise Unsupported(f"an RSA signature with {hash_name} is not supported")
    if certificate.key_algorithm != _RSA:
        raise Unsupported(f"the key algorithm {certificate.key_algorithm} is not RSA")
    fields = _Fields(_one(certificate.public_key))
    n, e = _integer(fields.take()), _integer(fields.take())
    fields.end()
    if n <= 0 or n.bit_length() < MIN_KEY_BITS:
        raise TokenError(f"an RSA key is shorter than {MIN_KEY_BITS} bits")
    if n.bit_length() > MAX_KEY_BITS:
        raise Unsupported(f"an RSA key is longer than {MAX_KEY_BITS} bits")
    if not MIN_EXPONENT <= e < 2**32 or e % 2 == 0:
        raise Unsupported(f"an RSA public exponent is not an odd number from {MIN_EXPONENT}")
    size = (n.bit_length() + 7) // 8
    value = int.from_bytes(signed, "big")
    if len(signed) != size or value >= n:
        return False
    info = _DIGEST_INFO[hash_name] + hashlib.new(hash_name, message).digest()
    block = b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
    return hmac.compare_digest(pow(value, e, n).to_bytes(size, "big"), block)


def _signature_hash(identifier: str, digest: str | None) -> str:
    """Return the hash of a signature algorithm. ``rsaEncryption`` takes it from ``digest``."""
    if identifier in _WEAK_SIGNATURES:
        raise TokenError(f"a signature uses {_WEAK_SIGNATURES[identifier]}, weaker than SHA-256")
    if identifier in _RSA_SIGNATURES:
        return _RSA_SIGNATURES[identifier]
    if identifier == _RSA and digest is not None:
        return digest
    raise Unsupported(
        f"the signature algorithm {identifier} is not supported (only RSA PKCS#1 v1.5 is)"
    )


def _value(token: Token, kind: str, label: str) -> _Node:
    values = dict(token.attributes).get(kind, ())
    if len(values) != 1:
        raise TokenError(f"the signature lacks one {label} attribute")
    return _one(values[0])


def _check_signing_certificate(token: Token, signer: Certificate) -> None:
    present = dict(token.attributes)
    if _SIGNING_CERTIFICATE not in present and _SIGNING_CERTIFICATE_V2 not in present:
        raise TokenError(
            "the signature does not name its signing certificate (RFC 3161 and RFC 5816)"
        )
    for version, kind in ((1, _SIGNING_CERTIFICATE), (2, _SIGNING_CERTIFICATE_V2)):
        if kind not in present:
            continue
        outer = _Fields(_value(token, kind, "signing certificate"))
        listed = _children(outer.take(), _SEQUENCE)
        outer.maybe(_SEQUENCE)  # policies
        outer.end()
        if not listed:
            raise TokenError("the signing certificate attribute names no certificate")
        first = _Fields(listed[0])  # RFC 5816: the first one is the signer's
        name = "sha1"
        if version == 2:
            algorithm = first.maybe(_SEQUENCE)
            name = "sha256" if algorithm is None else _hash_name(_algorithm(algorithm))
        digest = _octets(first.take())
        first.maybe(_SEQUENCE)  # issuer and serial
        first.end()
        if digest != hashlib.new(name, signer.der).digest():
            raise TokenError(
                "the signed certificate identifier does not match the signing certificate"
            )


def verify_signature(token: Token, signer: Certificate) -> None:
    """Check that ``signer`` signed this ``TSTInfo``. Raise :class:`TokenError` when not."""
    digest = _hash_name(token.digest_algorithm)
    if _oid(_value(token, _CONTENT_TYPE, "content type")) != _TSTINFO:
        raise TokenError("the signed content type is not TSTInfo")
    signed_digest = _octets(_value(token, _MESSAGE_DIGEST, "message digest"))
    if signed_digest != hashlib.new(digest, token.tst_info).digest():
        raise TokenError("the signed message digest does not match the TSTInfo")
    _check_signing_certificate(token, signer)
    name = _signature_hash(token.signature_algorithm, digest)
    if not _rsa_verifies(signer, name, token.signed_bytes, token.signature):
        raise TokenError("the token signature does not verify")


def purpose_problem(certificate: Certificate) -> str | None:
    """Return why ``certificate`` may not sign time stamps, or ``None`` when it may."""
    if certificate.purposes != (TIME_STAMPING,) or not certificate.purposes_critical:
        return (
            "the signing certificate lacks a critical extended key usage of time stamping alone "
            "(RFC 3161 section 2.3)"
        )
    usage = certificate.key_usage
    if usage is not None and (not usage or usage - {_DIGITAL_SIGNATURE, _NON_REPUDIATION}):
        return "the key usage of the signing certificate is not limited to signing"
    if certificate.ca:
        return "the signing certificate is a CA certificate"
    return None


def _label(certificate: Certificate) -> str:
    return f"the certificate {certificate.subject_text[:80]!r}"


def _check_valid(certificate: Certificate, at: datetime) -> None:
    if not certificate.not_before <= at <= certificate.not_after:
        raise TokenError(f"{_label(certificate)} was not valid at the time stamped")


def _check_understood(certificate: Certificate) -> None:
    if _NAME_CONSTRAINTS in certificate.extensions:
        raise Unsupported(f"{_label(certificate)} carries name constraints")
    if certificate.unknown_critical:
        raise Unsupported(
            f"{_label(certificate)} carries the critical extension "
            f"{certificate.unknown_critical[0]}"
        )


def _check_issuer(issuer: Certificate, below: int) -> None:
    """Check that ``issuer`` may sign a certificate with ``below`` CA certificates under it."""
    if not issuer.ca:
        raise TokenError(f"{_label(issuer)} is not a CA certificate")
    if issuer.key_usage is not None and _KEY_CERT_SIGN not in issuer.key_usage:
        raise TokenError(f"{_label(issuer)} may not sign certificates")
    if issuer.path_length is not None and below > issuer.path_length:
        raise TokenError(f"{_label(issuer)} allows a shorter path length")
    if issuer.purposes is not None and not {TIME_STAMPING, _ANY_PURPOSE} & set(issuer.purposes):
        raise TokenError(f"{_label(issuer)} is restricted to other purposes than time stamping")


def _check_signed_by(child: Certificate, parent: Certificate) -> None:
    name = _signature_hash(child.signature_algorithm, None)
    if not _rsa_verifies(parent, name, child.body, child.signature):
        raise TokenError(f"{_label(child)} is not signed by {_label(parent)}")


def build_chain(
    signer: Certificate,
    pool: Sequence[Certificate],
    anchors: Sequence[Certificate],
    at: datetime,
) -> tuple[Certificate, ...]:
    """Return a path from ``signer`` through ``pool`` to one of ``anchors``, valid at ``at``.

    A certificate that is itself an anchor needs no path. Revocation is not checked. The search
    goes breadth first and follows each certificate of ``pool`` once, on its shortest path. So
    the work grows with the square of the number of certificates, whatever the token holds.
    """
    _check_valid(signer, at)
    _check_understood(signer)
    if any(signer.der == anchor.der for anchor in anchors):
        return (signer,)
    failures: list[TokenError] = []
    paths: deque[tuple[Certificate, ...]] = deque([(signer,)])
    reached = {signer.der}
    while paths:
        path = paths.popleft()
        current = path[-1]
        # RFC 5280 section 6.1: a self-issued certificate does not count against a limit.
        below = sum(link.issuer != link.subject for link in path[1:])
        for anchor in anchors:
            if anchor.subject != current.issuer:
                continue
            try:
                _check_valid(anchor, at)
                _check_understood(anchor)
                if anchor.ca is not None:  # an old root has no basic constraints
                    _check_issuer(anchor, below)
                _check_signed_by(current, anchor)
            except TokenError as error:
                failures.append(error)
                continue
            return (*path, anchor)
        for candidate in pool:
            if candidate.subject != current.issuer or candidate.der in reached:
                continue
            try:
                _check_valid(candidate, at)
                _check_understood(candidate)
                _check_issuer(candidate, below)
                _check_signed_by(current, candidate)
            except TokenError as error:
                failures.append(error)
                continue
            reached.add(candidate.der)
            paths.append((*path, candidate))
    for failure in failures:
        if isinstance(failure, Unsupported):
            raise failure
    if failures:
        raise failures[0]
    raise TokenError("no path leads from the signing certificate to a trusted root")


def tsa_identity(token: Token, signer: Certificate) -> str:
    """Return the name of the authority that the token and its certificate record.

    The optional ``tsa`` field, when present, must be one of the names of the signing
    certificate (RFC 3161 section 2.4.2). Without it the certificate carries the identity.
    """
    if token.tsa_name is not None:
        directory = b""
        if token.tsa_name[:1] == b"\xa4":
            directory = _one(token.tsa_name).body
        if directory != signer.subject and token.tsa_name not in signer.alt_names:
            raise TokenError(
                "the token names an authority that its signing certificate does not name"
            )
    if not signer.subject_text and not signer.alt_names:
        raise TokenError("nothing names the authority: the signing certificate has no name")
    return signer.subject_text or "subject alternative name"


__all__ = [
    "MAX_CERTIFICATES",
    "MAX_KEY_BITS",
    "MAX_TOKEN_BYTES",
    "MIN_EXPONENT",
    "MIN_KEY_BITS",
    "TIME_STAMPING",
    "Certificate",
    "Token",
    "TokenError",
    "Unsupported",
    "build_chain",
    "imprint_matches",
    "load_certificates",
    "parse_certificate",
    "parse_token",
    "purpose_problem",
    "tsa_identity",
    "verify_signature",
]
