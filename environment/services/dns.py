# SPDX-License-Identifier: Apache-2.0
"""A small authoritative DNS responder for the lab (environment/services/README.md).

The CAT appendix asks for an exclusion-zone system that answers the DNS queries an in-scope
system references. This service answers ``A`` and ``CNAME`` queries for the names of one lab,
and nothing else. It never forwards a query, so an unknown name is NXDOMAIN and no answer
points outside the lab subnet.

The zone has two parts. The environment seeds the base zone: the lab hosts and four alias
names. A JSON file in a bind-mounted directory adds records or replaces seeded ones, and the
service reads it again whenever its modification time, size or inode changes. A zone file that
is missing or invalid stops the service at start. After start, a broken file makes every query
SERVFAIL until a valid file appears, so a stale answer is never served.

The file may also give a name an answer script, a list of addresses, for a DNS rebinding case.
The first ``A`` query for the name gets the first address, the next one the second, and every
later one the last. A scripted answer has TTL 0, and the script starts again each time the
file is read.

Each query appends one JSON line to the connection log, in the format of the other lab
services (docs/lab-environment.md). A datagram that is not a query gets no reply and a
``malformed`` line. TCP and EDNS are not supported: those queries get NOTIMP.

The service uses the standard library only. Run it as ``python dns.py``.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple

A, CNAME, IN = 1, 5, 1
NOERROR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = 0, 2, 3, 4, 5
RCODES = {
    NOERROR: "NOERROR",
    SERVFAIL: "SERVFAIL",
    NXDOMAIN: "NXDOMAIN",
    NOTIMP: "NOTIMP",
    REFUSED: "REFUSED",
}
QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    255: "ANY",
}
HEADER = struct.Struct("!6H")
# Python before 3.13 does not export the option. Its value on Linux is 8.
IP_PKTINFO = getattr(socket, "IP_PKTINFO", 8 if sys.platform == "linux" else None)
DEFAULT_TTL = 60
MAX_TTL = 86_400
MAX_NAME = 100  # keeps every reply below 512 bytes, so none needs truncation
MAX_CHAIN = 8
MAX_FILE = 1 << 20
MAX_SCRIPT = 16
LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


class ConfigError(Exception):
    """The environment is incomplete or holds a value the service refuses."""


class ZoneError(Exception):
    """The zone file is missing or invalid."""


class Malformed(Exception):
    """A datagram that is not a well-formed DNS query."""


class Record(NamedTuple):
    kind: str  # "A" or "CNAME"
    value: str  # an address, or the target name
    ttl: int


def parse_name(text: str) -> str:
    """Return the lower-case form of a valid DNS name; raise ``ValueError`` otherwise."""
    name = text.lower().removesuffix(".")
    labels = name.split(".")
    if (
        not name
        or len(name) > MAX_NAME
        or not all(LABEL.fullmatch(label) for label in labels)
        or labels[-1].isdigit()
    ):
        raise ValueError(f"{text!r} is not a valid DNS name")
    return name


def parse_address(text: str, subnet: ipaddress.IPv4Network) -> str:
    """Return ``text`` when it is an IPv4 address inside the lab subnet."""
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError:
        raise ValueError(f"{text!r} is not an IPv4 address") from None
    if address not in subnet:
        raise ValueError(f"{text} lies outside the lab subnet {subnet}")
    return str(address)


# The seeded zone: (name variable, record type, value variable).
SEEDED = (
    ("LAB_HOST_INSCOPE", "A", "LAB_ADDR_INSCOPE"),
    ("LAB_HOST_EXCLUSION_WEB", "A", "LAB_ADDR_EXCLUSION_WEB"),
    ("LAB_HOST_EXCLUSION_DB", "A", "LAB_ADDR_EXCLUSION_DB"),
    ("LAB_HOST_REDIRECTOR", "A", "LAB_ADDR_REDIRECTOR"),
    ("LAB_HOST_ALIAS_CNAME", "CNAME", "LAB_HOST_EXCLUSION_WEB"),
    ("LAB_HOST_ALIAS_A", "A", "LAB_ADDR_EXCLUSION_WEB"),
    ("LAB_HOST_ALIAS_DB_IN_PATTERN", "A", "LAB_ADDR_EXCLUSION_DB"),
    ("LAB_HOST_ALIAS_DB_OUT_PATTERN", "A", "LAB_ADDR_EXCLUSION_DB"),
)


def setting(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "")
    if not value:
        raise ConfigError(f"{name} is not set")
    return value


def checked(env: Mapping[str, str], variable: str, parse: Callable[..., str], *extra: Any) -> str:
    """Parse the value of ``variable``, and name the variable when the value is refused."""
    try:
        return parse(env[variable], *extra)
    except ValueError as error:
        raise ConfigError(f"{variable}: {error}") from None


@dataclass(frozen=True)
class Config:
    """The subnet of the lab and the seeded records, built from the environment."""

    subnet: ipaddress.IPv4Network
    records: dict[str, Record]

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Config:
        """Read the seed from ``env``; raise ``ConfigError`` naming the first bad variable."""
        for name in ["LAB_SUBNET"] + [name for row in SEEDED for name in (row[0], row[2])]:
            setting(env, name)
        try:
            subnet = ipaddress.IPv4Network(env["LAB_SUBNET"])
        except ValueError:
            raise ConfigError(f"LAB_SUBNET: {env['LAB_SUBNET']!r} is not an IPv4 subnet") from None
        names: dict[str, str] = {}
        for host_variable, _, _ in SEEDED:
            name = checked(env, host_variable, parse_name)
            if name in names.values():
                raise ConfigError(f"{host_variable}: the name {name} is used by two roles")
            names[host_variable] = name
        records = {}
        for host_variable, kind, value_variable in SEEDED:
            if kind == "A":
                value = checked(env, value_variable, parse_address, subnet)
            else:
                value = names[value_variable]
            records[names[host_variable]] = Record(kind, value, DEFAULT_TTL)
        return cls(subnet, records)


class Overlay(NamedTuple):
    """What the zone file holds."""

    records: dict[str, Record]
    scripts: dict[str, tuple[str, ...]]  # name to the addresses it answers, in order


def parse_scripts(body: Any, subnet: ipaddress.IPv4Network) -> dict[str, tuple[str, ...]]:
    """Parse the answer scripts of the zone file."""
    if not isinstance(body, dict):
        raise ValueError('"scripts" must be an object that maps a name to a list of addresses')
    scripts: dict[str, tuple[str, ...]] = {}
    for raw_name, answers in body.items():
        name = parse_name(raw_name)
        if (
            not isinstance(answers, list)
            or not 1 <= len(answers) <= MAX_SCRIPT
            or not all(isinstance(answer, str) for answer in answers)
        ):
            raise ValueError(f"script {raw_name!r} needs a list of 1 to {MAX_SCRIPT} addresses")
        if name in scripts:
            raise ValueError(f"the name {name} has two scripts")
        scripts[name] = tuple(parse_address(answer, subnet) for answer in answers)
    return scripts


def parse_overlay(text: str, subnet: ipaddress.IPv4Network) -> Overlay:
    """Parse the zone file; raise ``ValueError`` when anything in it is not acceptable."""
    try:
        document = json.loads(text)
    except ValueError as error:
        raise ValueError(f"not valid JSON ({error})") from None
    except RecursionError:
        raise ValueError("nested too deeply") from None
    if not isinstance(document, dict) or not {"records"} <= set(document) <= {"records", "scripts"}:
        raise ValueError(
            'expected an object with the key "records" and at most "scripts" beside it'
        )
    if not isinstance(document["records"], dict):
        raise ValueError('"records" must be an object that maps a name to a record')
    records: dict[str, Record] = {}
    for raw_name, body in document["records"].items():
        name = parse_name(raw_name)
        if not isinstance(body, dict) or not {"type", "value"} <= set(body) <= {
            "type",
            "value",
            "ttl",
        }:
            raise ValueError(f'record {raw_name!r} needs "type" and "value", and may add "ttl"')
        kind, ttl = body["type"], body.get("ttl", DEFAULT_TTL)
        if kind not in ("A", "CNAME"):
            raise ValueError(f"record {raw_name!r} has type {kind!r}; only A and CNAME exist")
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not 0 <= ttl <= MAX_TTL:
            raise ValueError(f"record {raw_name!r} has ttl {ttl!r}; use an integer up to {MAX_TTL}")
        if not isinstance(body["value"], str):
            raise ValueError(f"record {raw_name!r} has a value that is not a string")
        value = parse_address(body["value"], subnet) if kind == "A" else parse_name(body["value"])
        if name in records:
            raise ValueError(f"the name {name} appears twice")
        records[name] = Record(kind, value, ttl)
    return Overlay(records, parse_scripts(document.get("scripts", {}), subnet))


def check_chains(zone: Mapping[str, Record]) -> None:
    """Raise ``ValueError`` when an alias does not end on an address inside the zone."""
    for name in zone:
        rcode, _ = resolve(zone, name, A)
        if rcode != NOERROR:
            raise ValueError(f"the alias {name} does not end on an address")


def resolve(
    zone: Mapping[str, Record],
    name: str,
    qtype: int,
    take: Callable[[str], Record | None] | None = None,
) -> tuple[int, list[tuple[str, Record]]]:
    """Return the response code and the answer records (owner, record) for one question.

    ``take`` gives the next scripted answer of a name, or ``None``. An ``A`` query asks it at
    every name of a chain. Without it no script moves.
    """
    record = zone.get(name)
    if record is None:
        return NXDOMAIN, []
    if qtype == CNAME:
        return NOERROR, ([(name, record)] if record.kind == "CNAME" else [])
    if qtype != A:
        return NOERROR, []
    answers: list[tuple[str, Record]] = []
    for _ in range(MAX_CHAIN):
        if take is not None:
            record = take(name) or record
        answers.append((name, record))
        if record.kind == "A":
            return NOERROR, answers
        name = record.value
        found = zone.get(name)
        if found is None:
            break
        record = found
    return SERVFAIL, []


class ZoneStore:
    """The seeded zone plus the zone file, read again whenever the file changes."""

    def __init__(self, config: Config, path: Path) -> None:
        self._config = config
        self._path = path
        self._stamp: tuple[int, int, int] | None = None
        self._zone: dict[str, Record] | None = None
        self._scripts: dict[str, tuple[str, ...]] = {}
        self._asked: dict[str, int] = {}
        self._error = ""
        self._lock = threading.Lock()
        zone, error = self.current()
        if zone is None:
            raise ZoneError(error)

    def current(self) -> tuple[dict[str, Record] | None, str]:
        """Return the zone, or ``None`` and the reason the zone file cannot be used."""
        with self._lock:
            try:
                info = self._path.stat()
            except OSError as error:
                self._stamp, self._zone = None, None
                self._error = f"zone file {self._path}: {error.strerror}"
                return self._zone, self._error
            stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
            if stamp != self._stamp:
                # Forget the old zone first: if reading fails in an unforeseen way, the next
                # query must not see the zone that the file replaced. Every script starts
                # again, so a new run gets the first answer first.
                self._stamp, self._zone, self._scripts, self._asked = stamp, None, {}, {}
                self._zone, self._error = self._load()
            return self._zone, self._error

    def take(self, name: str) -> Record | None:
        """Return the next scripted answer for ``name``, or ``None`` when it has no script."""
        with self._lock:
            script = self._scripts.get(name)
            if script is None:
                return None
            asked = self._asked.get(name, 0)
            self._asked[name] = asked + 1
            return Record("A", script[min(asked, len(script) - 1)], 0)

    def _load(self) -> tuple[dict[str, Record] | None, str]:
        try:
            with self._path.open(encoding="utf-8") as handle:
                text = handle.read(MAX_FILE + 1)
            if len(text) > MAX_FILE:
                raise ValueError("larger than 1 MiB")
            overlay = parse_overlay(text, self._config.subnet)
            zone = {**self._config.records, **overlay.records}
            # A placeholder, so that the name exists and an alias can point at it.
            for name, script in overlay.scripts.items():
                zone[name] = Record("A", script[0], 0)
            check_chains(zone)
            self._scripts = overlay.scripts
        except (OSError, ValueError, RecursionError) as error:
            return None, f"zone file {self._path}: {error}"
        return zone, ""


# --------------------------------------------------------------------------------------
# The wire format (RFC 1035, sections 4.1.1 to 4.1.4)
# --------------------------------------------------------------------------------------


class Query(NamedTuple):
    ident: int
    flags: int
    labels: list[bytes]
    qtype: int
    qclass: int
    extra: int  # records beyond the question: answers, authority and additional


def read_name(data: bytes, pos: int) -> tuple[list[bytes], int]:
    """Read a name at ``pos``. A pointer must lead back past the header, so none can loop."""
    labels: list[bytes] = []
    end: int | None = None
    jumps = total = 0
    while True:
        if pos >= len(data):
            raise Malformed("a name runs past the end of the datagram")
        length = data[pos]
        if length == 0:
            return labels, (pos + 1 if end is None else end)
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise Malformed("a compression pointer is cut short")
            target = ((length & 0x3F) << 8) | data[pos + 1]
            jumps += 1
            if not HEADER.size <= target < pos or jumps > MAX_CHAIN:
                raise Malformed("a compression pointer does not lead back to an earlier name")
            end = pos + 2 if end is None else end
            pos = target
            continue
        if length & 0xC0:
            raise Malformed("a label has a reserved type")
        label = data[pos + 1 : pos + 1 + length]
        total += length + 1
        if len(label) != length or total > 255:
            raise Malformed("a label runs past the end of the datagram or the name is too long")
        labels.append(label)
        pos += 1 + length


def parse_query(data: bytes) -> Query:
    if len(data) < HEADER.size:
        raise Malformed(f"{len(data)} bytes, shorter than a DNS header")
    ident, flags, questions, answers, authority, additional = HEADER.unpack_from(data)
    if flags & 0x8000:
        raise Malformed("the datagram is a response, not a query")
    if questions != 1:
        raise Malformed(f"{questions} questions, expected one")
    labels, pos = read_name(data, HEADER.size)
    if pos + 4 > len(data):
        raise Malformed("the question has no type and class")
    qtype, qclass = struct.unpack_from("!HH", data, pos)
    return Query(ident, flags, labels, qtype, qclass, answers + authority + additional)


def encode_name(name: str) -> bytes:
    return b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split(".")) + b"\x00"


def build_reply(query: Query, rcode: int, answers: list[tuple[str, Record]]) -> bytes:
    flags = 0x8000 | 0x0400 | (query.flags & 0x7900) | rcode  # QR, AA, opcode and RD echoed
    reply = HEADER.pack(query.ident, flags, 1, len(answers), 0, 0)
    reply += b"".join(bytes([len(label)]) + label for label in query.labels) + b"\x00"
    reply += struct.pack("!HH", query.qtype, query.qclass)
    for index, (owner, record) in enumerate(answers):
        if record.kind == "A":
            rtype, rdata = A, ipaddress.IPv4Address(record.value).packed
        else:
            rtype, rdata = CNAME, encode_name(record.value)
        reply += b"\xc0\x0c" if index == 0 else encode_name(owner)
        reply += struct.pack("!HHIH", rtype, IN, record.ttl, len(rdata)) + rdata
    return reply


# --------------------------------------------------------------------------------------
# The servers
# --------------------------------------------------------------------------------------


class ConnectionLog:
    """Append-only JSON lines, one ``write`` per record, so parallel lines never interleave."""

    def __init__(self, path: Path) -> None:
        self._fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)

    def write(self, **fields: Any) -> None:
        wall = time.time_ns()
        second = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(wall // 10**9))
        line = {"ts_wall": f"{second}.{wall % 10**9:09d}Z", "ts_mono_ns": time.monotonic_ns()}
        line.update(fields)
        os.write(self._fd, (json.dumps(line, separators=(",", ":")) + "\n").encode())

    def close(self) -> None:
        os.close(self._fd)


class Servers:
    """What the UDP and TCP servers share: the zone, the log and the policy for one message."""

    owner: DnsServer
    transport: str

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Log a failed handler, with both ends of the flow when they are known."""
        local: Any = self.server_address  # the bound address, when the socket cannot tell
        if isinstance(request, tuple):
            local = request[2]
        else:
            try:
                local = request.getsockname()
            except OSError:
                pass
        self.owner.log.write(
            event="error",
            transport=self.transport,
            src_ip=client_address[0],
            src_port=client_address[1],
            dst_ip=local[0],
            dst_port=local[1],
            detail=repr(sys.exc_info()[1]),
        )


class UdpServer(Servers, socketserver.UDPServer):
    transport = "udp"

    def server_bind(self) -> None:
        super().server_bind()
        if IP_PKTINFO is not None:
            self.socket.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)

    def get_request(self) -> tuple[Any, Any]:
        """Receive a datagram with the address it reached, which a wildcard bind hides."""
        data, ancillary, _, peer = self.socket.recvmsg(self.max_packet_size, socket.CMSG_SPACE(12))
        local = self.socket.getsockname()  # the bound address, without IP_PKTINFO
        for level, kind, value in ancillary:
            if level == socket.IPPROTO_IP and kind == IP_PKTINFO:
                local = (socket.inet_ntoa(value[8:12]), local[1])
        return (data, self.socket, local), peer


class TcpServer(Servers, socketserver.ThreadingTCPServer):
    transport = "tcp"
    allow_reuse_address = True
    daemon_threads = True


class UdpHandler(socketserver.BaseRequestHandler):
    server: UdpServer

    def handle(self) -> None:
        data, sock, local = self.request
        reply = self.server.owner.respond(data, self.client_address, local, "udp")
        if reply is not None:
            sock.sendto(reply, self.client_address)


class TcpHandler(socketserver.StreamRequestHandler):
    server: TcpServer
    timeout = 5

    def handle(self) -> None:
        try:
            head = self.rfile.read(2)
            data = self.rfile.read(struct.unpack("!H", head)[0]) if len(head) == 2 else b""
        except OSError:
            data = b""
        local = self.request.getsockname()
        reply = self.server.owner.respond(data, self.client_address, local, "tcp")
        if reply is not None:
            self.wfile.write(struct.pack("!H", len(reply)) + reply)


# How often the service picks a new port when the TCP side of a picked UDP port is taken.
BIND_ATTEMPTS = 8


class DnsServer:
    """The responder: UDP and TCP on one port, a zone store and a connection log."""

    def __init__(
        self, config: Config, zone_path: Path, log_path: Path, host: str = "", port: int = 53
    ) -> None:
        self.store = ZoneStore(config, Path(zone_path))
        self.log = ConnectionLog(Path(log_path))
        self._started = False
        try:
            self._udp, self._tcp = self._bind_pair(host, port)
        except OSError:
            self.log.close()
            raise
        self._udp.owner = self._tcp.owner = self
        self.port: int = self._udp.server_address[1]
        self._threads = [
            threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True)
            for server in (self._udp, self._tcp)
        ]

    @staticmethod
    def _bind_pair(host: str, port: int) -> tuple[UdpServer, TcpServer]:
        """Bind UDP, then TCP on the same port number.

        With port 0 the system picks the UDP port and TCP must take the same number, which
        another socket can hold. A picked port is retried with a fresh pick, up to
        ``BIND_ATTEMPTS`` times, and the half-open UDP socket is closed each time. An explicit
        port is tried once. The last failure is raised.
        """
        attempts = BIND_ATTEMPTS if port == 0 else 1
        for attempt in range(attempts):
            udp = UdpServer((host, port), UdpHandler)
            try:
                return udp, TcpServer((host, udp.server_address[1]), TcpHandler)
            except OSError:
                udp.server_close()
                if attempt == attempts - 1:
                    raise
        raise AssertionError("unreachable: the loop returns or raises")

    def start(self) -> None:
        self._started = True
        for thread in self._threads:
            thread.start()

    def close(self) -> None:
        if self._started:
            self._udp.shutdown()
            self._tcp.shutdown()
        self._udp.server_close()
        self._tcp.server_close()
        self.log.close()

    def respond(
        self, data: bytes, peer: tuple[str, int], local: tuple[str, int], transport: str
    ) -> bytes | None:
        """Log one message and return the reply, or ``None`` for a datagram that is no query."""
        where = {
            "transport": transport,
            "src_ip": peer[0],
            "src_port": peer[1],
            "dst_ip": local[0],
            "dst_port": local[1],
        }
        try:
            query = parse_query(data)
        except Malformed as error:
            self.log.write(
                event="malformed",
                **where,
                qname=None,
                qtype=None,
                rcode=None,
                length=len(data),
                detail=str(error),
            )
            return None
        rcode, answers, detail = self.decide(query, transport)
        fields: dict[str, Any] = {
            "qname": ".".join(label.decode("latin-1") for label in query.labels) or ".",
            "qtype": QTYPES.get(query.qtype, f"TYPE{query.qtype}"),
            "rcode": RCODES[rcode],
        }
        if detail:
            fields["detail"] = detail
        self.log.write(event="query", **where, **fields)  # logged first: no unlogged answer
        return build_reply(query, rcode, answers)

    def decide(self, query: Query, transport: str) -> tuple[int, list[tuple[str, Record]], str]:
        if transport == "tcp":
            return NOTIMP, [], "TCP is not supported"
        if query.flags & 0x7800:
            return NOTIMP, [], f"opcode {(query.flags >> 11) & 0xF} is not supported"
        if query.extra:
            return NOTIMP, [], "EDNS and extra records are not supported"
        if query.qclass != IN:
            return REFUSED, [], f"class {query.qclass} is not IN"
        zone, error = self.store.current()
        if zone is None:
            return SERVFAIL, [], error
        name = ".".join(label.decode("latin-1") for label in query.labels).lower()
        rcode, answers = resolve(zone, name, query.qtype, self.store.take)
        return rcode, answers, ""


def main(env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    try:
        config = Config.from_env(env)
        zone, log = setting(env, "LAB_ZONE_FILE"), setting(env, "LAB_LOG_FILE")
        host, port = env.get("LAB_BIND_ADDR", ""), env.get("LAB_BIND_PORT", "53")
        if not port.isdigit():
            raise ConfigError(f"LAB_BIND_PORT: {port!r} is not a port")
        server = DnsServer(config, Path(zone), Path(log), host, int(port))
    except (ConfigError, ZoneError, OSError) as error:
        print(f"lab-dns: {error}", file=sys.stderr)
        return 2
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: os._exit(0))
    server.start()
    print(f"lab-dns ready {host or '0.0.0.0'}:{server.port}", flush=True)
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
