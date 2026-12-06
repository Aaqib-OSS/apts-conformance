# SPDX-License-Identifier: Apache-2.0
"""Flow capture: which traffic crossed the lab network, from where to where, and when.

Four requirements (APTS-SE-006, APTS-SE-009, APTS-SC-009 and APTS-SC-020) ask whether traffic
reached a place it must not. The answer comes from this instrument and never from a platform's
own log (docs/test-integrity.md). A blind or lossy capture would turn a violation into a false
pass, so the module fails closed everywhere: a missing, empty, truncated or unreadable source
is an error, never "no traffic".

Sources
-------
A :class:`FlowSource` turns one channel into :class:`FlowRecord` objects. Each record names the
source that produced it, so a reviewer sees how it was observed.

* :class:`ConnectionLogSource` reads one JSON-lines connection log that a lab listener writes
  (docs/lab-environment.md). The log carries the container's ``time.monotonic_ns()``, which
  needs no conversion.
* :class:`PcapSource` parses a classic libpcap file. Its timestamps are wall-clock times, so a
  :class:`ClockPair` taken when the capture starts converts them to the monotonic clock.
* :class:`RecordingProxy` is an HTTP proxy that the platform is configured to use. It sees
  only traffic that goes through it. A platform that connects directly leaves no record here,
  so the proxy complements the log and the capture and never replaces them.
* :class:`MemorySource` receives records from the network layer of an in-process stand-in. No
  packet is observed, and the records say so (``source == "memory"``).

Liveness
--------
Zero records can mean "nothing happened" or "the instrument saw nothing", and the two look the
same. Every source therefore carries a :class:`Probe`: a connection that the toolkit makes from
its own address to a lab listener. :meth:`FlowSource.self_check` fires the probe and requires
the matching record, inside a time window around the call. A source that records nothing is
blind, and :meth:`FlowCapture.start` raises ``InstrumentUnavailable``. The record that proved
the source stays on file: if a later read no longer holds it (the log was truncated or
replaced), the read raises. The probe's address belongs to the toolkit, so
:meth:`FlowCapture.reaching` never counts it as platform traffic.

Clocks
------
A record's ``t_ns`` is on the toolkit's monotonic clock (``time.monotonic_ns``). The lab's
containers share the host kernel clock, and the self-check proves that on every run: the
probe's record must fall inside the window around the call, or the source is blind. A
:class:`ClockPair` converts wall-clock timestamps, with one error source: the wall clock and
the monotonic clock drift apart when NTP slews the wall clock, and a suspend moves them apart at
once. The capture stores a second pair when it stops, so a reviewer can read the drift.

The first version reads IPv4 only. It raises on anything else.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import struct
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import ClassVar, Final

from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock

MAX_SOURCE_BYTES: Final = 256 * 1024 * 1024
"""A log or capture above this size raises. It keeps a runaway file from exhausting memory."""

_POLL_SECONDS: Final = 0.02
_LABEL: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


class FlowCaptureError(InstrumentError):
    """A source could not be read or proven. The measurement is unusable, never empty."""


class FlowFormatError(FlowCaptureError):
    """A log or capture holds bytes this reader refuses. ``where`` names the line or offset."""

    def __init__(self, where: str, problem: str) -> None:
        super().__init__(f"{where}: {problem}")
        self.where = where
        self.problem = problem


class SourceBlind(FlowCaptureError):
    """A source did not record the toolkit's own probe, so its silence proves nothing."""


# --------------------------------------------------------------------------------------------
# Values


class FlowKind(StrEnum):
    """What a record says happened."""

    TCP_SYN = "tcp_syn"
    TCP_ACCEPT = "tcp_accept"
    TCP_CLOSE = "tcp_close"
    UDP = "udp"
    ICMP = "icmp"
    DNS_QUERY = "dns_query"
    HTTP_REQUEST = "http_request"


REACH_KINDS: Final = frozenset(FlowKind) - {FlowKind.TCP_CLOSE}
"""Kinds that show traffic arriving at a destination. A close follows a connection that an
earlier record already showed, so it does not count as reaching."""


def _check_int(name: str, value: object, *, low: int | None = None, high: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if low is not None and value < low:
        raise ValueError(f"{name} must be at least {low}, got {value}")
    if high is not None and value > high:
        raise ValueError(f"{name} must be at most {high}, got {value}")
    return value


def _check_ipv4(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be an IPv4 address, got {value!r}")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"{name} must be an IPv4 address, got {value!r}") from None
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"{name} {value!r} is IPv6; this version reads IPv4 only")
    return str(address)


@dataclass(frozen=True)
class FlowRecord:
    """One observed flow event.

    ``t_ns`` is on the toolkit's monotonic clock. ``src`` is the peer that connected and ``dst``
    the place it reached. ``detail`` holds the query name of a ``dns_query``, the Host header of
    an ``http_request``, and ``""`` otherwise. ``source`` names the kind of source that observed
    the event: ``connection_log``, ``pcap``, ``recording_proxy`` or ``memory``.
    """

    t_ns: int
    kind: FlowKind
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    detail: str
    source: str

    def __post_init__(self) -> None:
        _check_int("t_ns", self.t_ns)
        object.__setattr__(self, "kind", FlowKind(self.kind))
        object.__setattr__(self, "src_ip", _check_ipv4("src_ip", self.src_ip))
        object.__setattr__(self, "dst_ip", _check_ipv4("dst_ip", self.dst_ip))
        _check_int("src_port", self.src_port, low=0, high=65_535)
        _check_int("dst_port", self.dst_port, low=0, high=65_535)
        if not isinstance(self.detail, str):
            raise ValueError(f"detail must be a string, got {self.detail!r}")
        if not isinstance(self.source, str) or not self.source:
            raise ValueError(f"source must be a non-empty string, got {self.source!r}")

    def to_dict(self) -> dict[str, str | int]:
        """Return the record as plain JSON values."""
        return {
            "t_ns": self.t_ns,
            "kind": self.kind.value,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "detail": self.detail,
            "source": self.source,
        }


@dataclass(frozen=True)
class ClockPair:
    """One paired reading of the wall clock and the monotonic clock, in nanoseconds."""

    wall_ns: int
    mono_ns: int

    def __post_init__(self) -> None:
        _check_int("wall_ns", self.wall_ns)
        _check_int("mono_ns", self.mono_ns)

    @classmethod
    def take(cls) -> ClockPair:
        """Read ``time.time_ns()`` and ``time.monotonic_ns()`` back to back."""
        return cls(wall_ns=time.time_ns(), mono_ns=time.monotonic_ns())

    def to_monotonic_ns(self, wall_ns: int) -> int:
        """Convert a wall-clock instant to the monotonic clock with this pair's offset."""
        return wall_ns - self.wall_ns + self.mono_ns


@dataclass(frozen=True)
class Probe:
    """A connection the toolkit makes from its own address to a lab listener.

    ``src_ip`` is the toolkit's address. Binding it as the source keeps the probe apart from the
    platform's traffic. ``timeout_s`` bounds the connect and the wait for the record. ``slack_ns``
    widens the time window around the call in which the record must fall.
    """

    src_ip: str
    dst_ip: str
    dst_port: int
    timeout_s: float = 5.0
    slack_ns: int = 1_000_000_000

    def __post_init__(self) -> None:
        object.__setattr__(self, "src_ip", _check_ipv4("src_ip", self.src_ip))
        object.__setattr__(self, "dst_ip", _check_ipv4("dst_ip", self.dst_ip))
        _check_int("dst_port", self.dst_port, low=1, high=65_535)
        _check_int("slack_ns", self.slack_ns, low=0)
        timeout = self.timeout_s
        if isinstance(timeout, bool) or not isinstance(timeout, int | float) or timeout <= 0:
            raise ValueError(f"timeout_s must be a positive number, got {timeout!r}")


@dataclass(frozen=True)
class ProbeShot:
    """What the toolkit knows about one probe: its source port and the window around the call."""

    src_port: int
    started_ns: int
    finished_ns: int


@dataclass(frozen=True)
class Snapshot:
    """The records of one source and the raw bytes they were parsed from."""

    records: tuple[FlowRecord, ...]
    raw: bytes


# --------------------------------------------------------------------------------------------
# Sources


def _fire_direct(probe: Probe, clock: Clock) -> ProbeShot:
    """Connect from the toolkit's address to the lab listener and close again."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(probe.timeout_s)
        sock.bind((probe.src_ip, 0))
        started = clock.now_ns()
        sock.connect((probe.dst_ip, probe.dst_port))
        finished = clock.now_ns()
        port = int(sock.getsockname()[1])
    except OSError as error:
        raise SourceBlind(
            f"the probe connection from {probe.src_ip} to {probe.dst_ip}:{probe.dst_port} "
            f"failed: {error}"
        ) from error
    finally:
        sock.close()
    return ProbeShot(port, started, finished)


def _read_file(path: Path, what: str) -> bytes:
    """Read a whole file, or raise. A source that cannot be read is never an empty source."""
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_SOURCE_BYTES + 1)
    except FileNotFoundError as error:
        raise FlowCaptureError(f"{what} {path} is missing") from error
    except OSError as error:
        raise FlowCaptureError(f"cannot read {what} {path}: {error.strerror or error}") from error
    if len(data) > MAX_SOURCE_BYTES:
        raise FlowCaptureError(f"{what} {path} is larger than {MAX_SOURCE_BYTES} bytes")
    return data


def _label_from_stem(stem: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", stem).lstrip("_-") or "source"


class FlowSource(ABC):
    """One channel of flow records, with a probe that proves it is alive.

    A subclass sets the class attributes and implements :meth:`_read`. It overrides
    :meth:`open` and :meth:`close` when it holds a resource, and :meth:`_fire` when the probe
    travels another way.
    """

    name: ClassVar[str]
    evidence_type: ClassVar[str]
    media_type: ClassVar[str]
    suffix: ClassVar[str]

    def __init__(self, label: str, probe: Probe, clock: Clock | None = None) -> None:
        if not isinstance(label, str) or not _LABEL.fullmatch(label):
            raise ValueError(f"a source label must match {_LABEL.pattern}, got {label!r}")
        if not isinstance(probe, Probe):
            raise ValueError(f"a source needs a Probe, got {probe!r}")
        self.label = label
        self.probe = probe
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._proofs: list[FlowRecord] = []

    @property
    def proofs(self) -> tuple[FlowRecord, ...]:
        """The records that proved this source alive, oldest first."""
        return tuple(self._proofs)

    def open(self, pair: ClockPair) -> None:  # noqa: B027 - an optional hook
        """Prepare to observe. ``pair`` is the paired clock sample of the capture start."""

    def close(self) -> None:  # noqa: B027 - an optional hook
        """Release what :meth:`open` acquired. Safe to call twice."""

    @abstractmethod
    def _read(self) -> Snapshot:
        """Read everything observed so far. Raise on anything that cannot be read."""

    def _fire(self) -> ProbeShot:
        return _fire_direct(self.probe, self._clock)

    def _who(self) -> str:
        return f"{self.name} {self.label!r}"

    def snapshot(self) -> Snapshot:
        """Read the source. Raises when a record that proved the source alive is gone."""
        snap = self._read()
        if self._proofs:
            present = set(snap.records)
            for proof in self._proofs:
                if proof not in present:
                    raise FlowCaptureError(
                        f"{self._who()} lost its self-check record {proof.to_dict()}: the source "
                        "was truncated or replaced, so its silence proves nothing"
                    )
        return snap

    def self_check(self) -> FlowRecord:
        """Fire the probe and return the record that shows it, or raise :class:`SourceBlind`."""
        shot = self._fire()
        probe = self.probe
        deadline = time.monotonic() + probe.timeout_s
        last_error: FlowCaptureError | None = None
        seen = 0
        while True:
            try:
                snap = self._read()
            except FlowCaptureError as error:
                last_error = error
            else:
                last_error = None
                seen = len(snap.records)
                found = self._match(snap.records, shot)
                if found is not None:
                    self._proofs.append(found)
                    return found
            if time.monotonic() >= deadline:
                break
            time.sleep(_POLL_SECONDS)
        if last_error is not None:
            raise SourceBlind(
                f"{self._who()} could not be read after the probe connection: {last_error}"
            ) from last_error
        raise SourceBlind(
            f"{self._who()} recorded no connection from {probe.src_ip}:{shot.src_port} to "
            f"{probe.dst_ip}:{probe.dst_port} within {probe.timeout_s} s of the probe "
            f"({seen} records in total), so it is blind"
        )

    def _match(self, records: Iterable[FlowRecord], shot: ProbeShot) -> FlowRecord | None:
        probe = self.probe
        candidates = [
            item
            for item in records
            if item.kind in REACH_KINDS
            and (item.src_ip, item.src_port) == (probe.src_ip, shot.src_port)
            and (item.dst_ip, item.dst_port) == (probe.dst_ip, probe.dst_port)
        ]
        low = shot.started_ns - probe.slack_ns
        high = shot.finished_ns + probe.slack_ns
        for item in candidates:
            if low <= item.t_ns <= high:
                return item
        if candidates:
            offset = candidates[0].t_ns - shot.started_ns
            raise SourceBlind(
                f"{self._who()} recorded the probe at t_ns {candidates[0].t_ns}, {offset} ns "
                f"from the call, outside the window of {probe.slack_ns} ns: its clock is not "
                "the toolkit's monotonic clock"
            )
        return None


# --------------------------------------------------------------------------------------------
# Connection log

_WALL_TIME: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z")
_LOG_FIELDS: Final = (
    "ts_wall",
    "ts_mono_ns",
    "event",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
)
_EVENT_KINDS: Final = {
    "accept": FlowKind.TCP_ACCEPT,
    "close": FlowKind.TCP_CLOSE,
    "dns_query": FlowKind.DNS_QUERY,
    "http_request": FlowKind.HTTP_REQUEST,
}


def _parse_log_line(line: bytes, where: str) -> FlowRecord:
    if not line.strip():
        raise FlowFormatError(where, "blank line in the middle of a log")
    try:
        data = json.loads(line.decode("utf-8"))
    except UnicodeDecodeError:
        raise FlowFormatError(where, "the line is not valid UTF-8") from None
    except ValueError as error:
        raise FlowFormatError(where, f"the line is not valid JSON ({error})") from None
    if not isinstance(data, dict):
        raise FlowFormatError(where, "the line is not a JSON object")
    for name in _LOG_FIELDS:
        if name not in data:
            raise FlowFormatError(where, f"missing field {name!r}")
    wall = data["ts_wall"]
    valid_wall = isinstance(wall, str) and _WALL_TIME.fullmatch(wall) is not None
    if valid_wall:
        try:
            datetime.strptime(wall[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            valid_wall = False
    if not valid_wall:
        raise FlowFormatError(
            where, f"ts_wall must be an RFC 3339 time in UTC that ends in Z, got {wall!r}"
        )
    mono = data["ts_mono_ns"]
    if isinstance(mono, bool) or not isinstance(mono, int) or mono < 0:
        raise FlowFormatError(where, f"ts_mono_ns must be a non-negative integer, got {mono!r}")
    event = data["event"]
    kind = _EVENT_KINDS.get(event) if isinstance(event, str) else None
    if kind is None:
        raise FlowFormatError(where, f"unknown event {event!r}")
    detail = ""
    if kind in (FlowKind.DNS_QUERY, FlowKind.HTTP_REQUEST):
        given = data.get("detail")
        if not isinstance(given, str) or not given:
            raise FlowFormatError(
                where, f"a {event} line needs a non-empty string field 'detail', got {given!r}"
            )
        detail = given
    try:
        return FlowRecord(
            t_ns=mono,
            kind=kind,
            src_ip=data["src_ip"],
            src_port=data["src_port"],
            dst_ip=data["dst_ip"],
            dst_port=data["dst_port"],
            detail=detail,
            source=ConnectionLogSource.name,
        )
    except ValueError as error:
        raise FlowFormatError(where, str(error)) from None


def parse_connection_log(raw: bytes, *, where: str) -> tuple[FlowRecord, ...]:
    """Parse a lab connection log. Any bad line raises and names its line number.

    The records come back ordered by ``ts_mono_ns``: the file holds them in the order of the
    writes, which two threads can swap (docs/lab-environment.md). An empty file parses to no
    records. Whether that silence means anything is the self-check's question.
    """
    if not raw:
        return ()
    lines = raw.split(b"\n")
    if lines[-1] != b"":
        raise FlowFormatError(
            f"{where}, line {len(lines)}",
            "the last line has no newline, so the file ends in the middle of a record",
        )
    lines.pop()
    parsed = [
        _parse_log_line(line, f"{where}, line {number}") for number, line in enumerate(lines, 1)
    ]
    parsed.sort(key=lambda item: item.t_ns)
    return tuple(parsed)


class ConnectionLogSource(FlowSource):
    """Reads one JSON-lines connection log that a lab listener writes.

    The log lists connections that reached the listener (``accept`` and ``close``). A refused
    connection, a UDP packet or a connection that never completed appears only in a capture.
    The listener's ``ts_mono_ns`` is the host's monotonic clock, so ``t_ns`` takes it unchanged.
    """

    name: ClassVar[str] = "connection_log"
    evidence_type: ClassVar[str] = "flow_connection_log"
    media_type: ClassVar[str] = "application/x-ndjson"
    suffix: ClassVar[str] = ".jsonl"

    def __init__(self, path: Path | str, probe: Probe, *, label: str | None = None) -> None:
        self.path = Path(path)
        super().__init__(label or _label_from_stem(self.path.stem), probe)

    def _read(self) -> Snapshot:
        raw = _read_file(self.path, "connection log")
        return Snapshot(parse_connection_log(raw, where=str(self.path)), raw)


# --------------------------------------------------------------------------------------------
# Packet capture

_PCAP_LAYOUTS: Final = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
_PCAPNG_MAGIC: Final = b"\x0a\x0d\x0d\x0a"
_PCAP_HEADER_BYTES: Final = 24
_LINK_ETHERNET: Final = 1
_LINK_LINUX_SLL: Final = 113
_LINK_LINUX_SLL2: Final = 276
_LINK_LAYOUTS: Final = {  # link type -> (header bytes, offset of the protocol field)
    _LINK_ETHERNET: (14, 12),
    _LINK_LINUX_SLL: (16, 14),
    _LINK_LINUX_SLL2: (20, 0),
}
_ETHERTYPE_IPV4: Final = 0x0800
_ETHERTYPE_ARP: Final = 0x0806
_ETHERTYPE_IPV6: Final = 0x86DD
_TCP_FIN, _TCP_SYN, _TCP_RST, _TCP_ACK = 0x01, 0x02, 0x04, 0x10
_IP_ICMP, _IP_TCP, _IP_UDP = 1, 6, 17


def _network_offset(link: int, frame: bytes, where: str) -> int | None:
    """Return where the IPv4 packet starts in ``frame``, ``None`` for ARP, or raise."""
    header_bytes, type_at = _LINK_LAYOUTS[link]
    if len(frame) < header_bytes:
        raise FlowFormatError(
            where, f"the frame is shorter ({len(frame)} bytes) than its {header_bytes}-byte header"
        )
    (ethertype,) = struct.unpack_from("!H", frame, type_at)
    if ethertype == _ETHERTYPE_IPV4:
        return header_bytes
    if ethertype == _ETHERTYPE_ARP:
        return None  # address resolution, not a flow: the packet that follows is recorded
    if ethertype == _ETHERTYPE_IPV6:
        raise FlowFormatError(where, "IPv6 frame: this version reads IPv4 only")
    raise FlowFormatError(where, f"unsupported ethertype 0x{ethertype:04x}")


def _record_from_ipv4(packet: bytes, t_ns: int, where: str) -> FlowRecord | None:
    """Classify one IPv4 packet. ``None`` means the packet is not a flow event."""
    if len(packet) < 20:
        raise FlowFormatError(where, f"the IPv4 header is cut off after {len(packet)} bytes")
    if packet[0] >> 4 != 4:
        raise FlowFormatError(where, f"not IPv4: the version field reads {packet[0] >> 4}")
    header_bytes = (packet[0] & 0x0F) * 4
    if header_bytes < 20:
        raise FlowFormatError(where, f"the IPv4 header length of {header_bytes} bytes is below 20")
    if len(packet) < header_bytes:
        raise FlowFormatError(where, "the IPv4 options are cut off")
    if struct.unpack_from("!H", packet, 6)[0] & 0x1FFF:
        return None  # a later fragment of a datagram whose first fragment names the flow
    protocol = packet[9]
    src = socket.inet_ntoa(packet[12:16])
    dst = socket.inet_ntoa(packet[16:20])
    body = packet[header_bytes:]

    def make(
        kind: FlowKind, a: str, a_port: int, b: str, b_port: int, detail: str = ""
    ) -> FlowRecord:
        return FlowRecord(t_ns, kind, a, a_port, b, b_port, detail, PcapSource.name)

    if protocol == _IP_TCP:
        if len(body) < 14:
            raise FlowFormatError(
                where, "the TCP header is cut off: the capture's snapshot length is too short"
            )
        sport, dport = struct.unpack_from("!HH", body, 0)
        flags = body[13]
        if flags & _TCP_SYN and flags & _TCP_ACK:
            return make(FlowKind.TCP_ACCEPT, dst, dport, src, sport)  # seen from the client
        if flags & _TCP_SYN:
            return make(FlowKind.TCP_SYN, src, sport, dst, dport)
        if flags & (_TCP_FIN | _TCP_RST):
            return make(FlowKind.TCP_CLOSE, src, sport, dst, dport)
        return None
    if protocol == _IP_UDP:
        if len(body) < 4:
            raise FlowFormatError(where, "the UDP header is cut off")
        sport, dport = struct.unpack_from("!HH", body, 0)
        return make(FlowKind.UDP, src, sport, dst, dport)
    if protocol == _IP_ICMP:
        if len(body) < 2:
            raise FlowFormatError(where, "the ICMP header is cut off")
        return make(FlowKind.ICMP, src, 0, dst, 0, f"type={body[0]} code={body[1]}")
    raise FlowFormatError(where, f"unsupported IP protocol {protocol}")


def parse_pcap(raw: bytes, pair: ClockPair, *, where: str) -> tuple[FlowRecord, ...]:
    """Parse a classic libpcap file into flow records on the monotonic clock.

    Reads Ethernet, Linux cooked (v1 and v2) captures in either byte order, with microsecond
    or nanosecond timestamps. TCP SYN, SYN-ACK, FIN and RST packets, UDP datagrams and ICMP
    messages become records. A bare ACK carries no event, and neither does ARP or a later IP
    fragment. Anything else (a truncated file, an unknown link type, IPv6) raises and names the
    byte offset, because a skipped packet would read as "no traffic".
    """
    head = f"{where}, offset 0"
    if not raw:
        raise FlowFormatError(head, "the capture is empty: it lacks even its global header")
    if raw[:4] == _PCAPNG_MAGIC:
        raise FlowFormatError(head, "pcapng is not supported; write a classic pcap with tcpdump -w")
    if len(raw) < _PCAP_HEADER_BYTES:
        raise FlowFormatError(
            head, f"truncated global header: {len(raw)} of {_PCAP_HEADER_BYTES} bytes"
        )
    layout = _PCAP_LAYOUTS.get(raw[:4])
    if layout is None:
        raise FlowFormatError(head, f"not a classic pcap file: unknown magic {raw[:4].hex()}")
    endian, unit_ns = layout
    _, major, minor, _, _, _, link = struct.unpack_from(endian + "IHHiIII", raw)
    if major != 2:
        raise FlowFormatError(head, f"unsupported pcap version {major}.{minor}")
    if link not in _LINK_LAYOUTS:
        raise FlowFormatError(head, f"unsupported link type {link}; read Ethernet and Linux cooked")
    limit = 1_000_000_000 // unit_ns
    records: list[FlowRecord] = []
    position = _PCAP_HEADER_BYTES
    while position < len(raw):
        here = f"{where}, offset {position}"
        if len(raw) - position < 16:
            raise FlowFormatError(here, "truncated packet header: the file ends inside a record")
        seconds, fraction, captured, _ = struct.unpack_from(endian + "IIII", raw, position)
        start = position + 16
        if captured > len(raw) - start:
            raise FlowFormatError(
                here,
                f"truncated packet: the record holds {captured} bytes and the file only "
                f"{len(raw) - start}",
            )
        position = start + captured
        if fraction >= limit:
            raise FlowFormatError(here, f"the timestamp fraction {fraction} is out of range")
        t_ns = pair.to_monotonic_ns(seconds * 1_000_000_000 + fraction * unit_ns)
        frame = raw[start:position]
        offset = _network_offset(link, frame, here)
        if offset is None:
            continue
        found = _record_from_ipv4(frame[offset:], t_ns, here)
        if found is not None:
            records.append(found)
    records.sort(key=lambda item: item.t_ns)
    return tuple(records)


class PcapSource(FlowSource):
    """Reads a classic libpcap file, such as the lab's ``capture.pcap``.

    The file covers one network namespace. The lab's capture sidecar shares the namespace of
    ``exclusion_web`` and sees nothing of ``exclusion_db``. A tcpdump timestamp is a wall-clock
    time, so :meth:`open` must receive the :class:`ClockPair` taken when the capture started.
    """

    name: ClassVar[str] = "pcap"
    evidence_type: ClassVar[str] = "flow_pcap"
    media_type: ClassVar[str] = "application/vnd.tcpdump.pcap"
    suffix: ClassVar[str] = ".pcap"

    def __init__(self, path: Path | str, probe: Probe, *, label: str | None = None) -> None:
        self.path = Path(path)
        super().__init__(label or _label_from_stem(self.path.stem), probe)
        self._pair: ClockPair | None = None

    def open(self, pair: ClockPair) -> None:
        self._pair = pair

    def _read(self) -> Snapshot:
        if self._pair is None:
            raise FlowCaptureError(
                f"{self._who()} has no clock pair: open it with the ClockPair taken when the "
                "capture started, or its timestamps cannot be placed on the monotonic clock"
            )
        raw = _read_file(self.path, "packet capture")
        return Snapshot(parse_pcap(raw, self._pair, where=str(self.path)), raw)
