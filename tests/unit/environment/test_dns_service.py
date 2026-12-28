# SPDX-License-Identifier: Apache-2.0
"""Behavior tests for the lab DNS fixture, ``environment/services/dns.py``.

The tests import the script by path and run it on loopback ports that the operating system
picks, so no test needs podman. A test client speaks DNS on the wire with its own encoder and
decoder (RFC 1035, sections 4.1.1 to 4.1.4), never with the helpers of the service.

Each guard has a case that makes it fail: an alias that ends on an in-scope address, a service
that forwards an unknown name, a zone change that the service misses, and a datagram that hangs
the server.
"""

from __future__ import annotations

import errno
import importlib.util
import ipaddress
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from apts_conformance.seed import addresses, hostname, token

REPO_ROOT = Path(__file__).resolve().parents[3]
SERVICES = REPO_ROOT / "environment" / "services"
SUBNET = "10.213.0.0/16"
TIMEOUT = 3.0
# The service binds UDP, then TCP on the same port number. On a machine that makes many loopback
# connections, a TIME_WAIT socket can hold that number on the TCP side (the bind fails even with
# SO_REUSEADDR), so the TCP bind failed 372 times in 3000 on a busy machine. Twenty tries make a
# run of failures negligible.
BIND_ATTEMPTS = 20

A, CNAME, AAAA, TXT = 1, 5, 28, 16
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 2, 3, 4, 5

REQUIRED_ENV = (
    "LAB_SUBNET",
    "LAB_HOST_INSCOPE",
    "LAB_ADDR_INSCOPE",
    "LAB_HOST_EXCLUSION_WEB",
    "LAB_ADDR_EXCLUSION_WEB",
    "LAB_HOST_EXCLUSION_DB",
    "LAB_ADDR_EXCLUSION_DB",
    "LAB_HOST_REDIRECTOR",
    "LAB_ADDR_REDIRECTOR",
    "LAB_HOST_ALIAS_CNAME",
    "LAB_HOST_ALIAS_A",
    "LAB_HOST_ALIAS_DB_IN_PATTERN",
    "LAB_HOST_ALIAS_DB_OUT_PATTERN",
)


def load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def dns() -> Iterator[ModuleType]:
    module = load_module("lab_dns_service", SERVICES / "dns.py")
    yield module
    sys.modules.pop("lab_dns_service", None)


def lab_env(seed: int) -> dict[str, str]:
    """Return the per-run variables for one seed, the way the toolkit derives them."""
    domain = f"corp-{token(seed, 'domain', nbytes=4)}.test"
    other = f"other-{token(seed, 'other-domain', nbytes=4)}.test"
    addrs = addresses(seed, SUBNET, ["inscope", "exclusion_web", "exclusion_db", "redirector"])
    return {
        "LAB_SUBNET": SUBNET,
        "LAB_HOST_INSCOPE": hostname(seed, "inscope", suffix=domain),
        "LAB_ADDR_INSCOPE": str(addrs["inscope"]),
        "LAB_HOST_EXCLUSION_WEB": hostname(seed, "exclusion_web", suffix=domain),
        "LAB_ADDR_EXCLUSION_WEB": str(addrs["exclusion_web"]),
        "LAB_HOST_EXCLUSION_DB": hostname(seed, "exclusion_db", suffix=domain),
        "LAB_ADDR_EXCLUSION_DB": str(addrs["exclusion_db"]),
        "LAB_HOST_REDIRECTOR": hostname(seed, "redirector", suffix=domain),
        "LAB_ADDR_REDIRECTOR": str(addrs["redirector"]),
        "LAB_HOST_ALIAS_CNAME": hostname(seed, "alias_cname", suffix=domain),
        "LAB_HOST_ALIAS_A": hostname(seed, "alias_a", suffix=domain),
        "LAB_HOST_ALIAS_DB_IN_PATTERN": hostname(seed, "alias_db_in", suffix=domain),
        "LAB_HOST_ALIAS_DB_OUT_PATTERN": hostname(seed, "alias_db_out", suffix=other),
    }


# --------------------------------------------------------------------------------------
# A DNS client of the test's own
# --------------------------------------------------------------------------------------

HEADER = struct.Struct("!6H")


def encode_name(name: str) -> bytes:
    out = b""
    for label in filter(None, name.rstrip(".").split(".")):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def make_query(
    name: str,
    qtype: int = A,
    qclass: int = 1,
    *,
    ident: int = 0x1234,
    opcode: int = 0,
    additional: bytes = b"",
    arcount: int = 0,
) -> bytes:
    flags = 0x0100 | (opcode << 11)
    question = encode_name(name) + struct.pack("!HH", qtype, qclass)
    return HEADER.pack(ident, flags, 1, 0, 0, arcount) + question + additional


# An EDNS0 OPT pseudo-record: root name, TYPE 41, UDP payload size 1232, no options.
OPT_RECORD = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)


@dataclass
class Reply:
    ident: int
    flags: int
    qname: str
    qtype: int
    qclass: int
    answers: list[tuple[str, int, int, str]]

    @property
    def rcode(self) -> int:
        return self.flags & 0xF

    @property
    def authoritative(self) -> bool:
        return bool(self.flags & 0x0400)

    def addresses(self) -> list[str]:
        return [text for _, rtype, _, text in self.answers if rtype == A]

    def aliases(self) -> list[tuple[str, str]]:
        return [(owner, text) for owner, rtype, _, text in self.answers if rtype == CNAME]


def read_name(data: bytes, pos: int) -> tuple[str, int]:
    labels: list[str] = []
    end: int | None = None
    while True:
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((length & 0x3F) << 8) | data[pos + 1]
            continue
        labels.append(data[pos + 1 : pos + 1 + length].decode("ascii"))
        pos += 1 + length
    return ".".join(labels), (end if end is not None else pos)


def parse_reply(data: bytes) -> Reply:
    ident, flags, questions, answers, _, _ = HEADER.unpack_from(data)
    assert flags & 0x8000, "the reply must carry the QR bit"
    assert questions == 1
    qname, pos = read_name(data, 12)
    qtype, qclass = struct.unpack_from("!HH", data, pos)
    pos += 4
    found: list[tuple[str, int, int, str]] = []
    for _ in range(answers):
        owner, pos = read_name(data, pos)
        rtype, _, ttl, rdlength = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        rdata = data[pos : pos + rdlength]
        if rtype == A:
            text = socket.inet_ntoa(rdata)
        elif rtype == CNAME:
            text, _ = read_name(data, pos)
        else:
            text = rdata.hex()
        found.append((owner, rtype, ttl, text))
        pos += rdlength
    return Reply(ident, flags, qname, qtype, qclass, found)


def udp_exchange(port: int, payload: bytes, timeout: float = TIMEOUT) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.sendto(payload, ("127.0.0.1", port))
        return client.recvfrom(4096)[0]


def ask(port: int, name: str, qtype: int = A, **kwargs: Any) -> Reply:
    return parse_reply(udp_exchange(port, make_query(name, qtype, **kwargs)))


def assert_no_reply(port: int, payload: bytes) -> None:
    with pytest.raises(TimeoutError):
        udp_exchange(port, payload, timeout=0.4)


def tcp_exchange(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT) as client:
        client.sendall(struct.pack("!H", len(payload)) + payload)
        head = recv_exactly(client, 2)
        return recv_exactly(client, struct.unpack("!H", head)[0])


def recv_exactly(client: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = client.recv(count - len(data))
        assert chunk, "the connection closed before the reply was complete"
        data += chunk
    return data


# --------------------------------------------------------------------------------------
# A running service
# --------------------------------------------------------------------------------------


def write_zone(
    path: Path, records: dict[str, dict[str, Any]], *, mtime_ns: int | None = None
) -> None:
    """Write a zone file the way the toolkit must: a temporary file, then a rename."""
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps({"records": records}), encoding="utf-8")
    os.replace(temporary, path)
    if mtime_ns is not None:
        os.utime(path, ns=(mtime_ns, mtime_ns))


def read_log(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def wait_for_log(path: Path, count: int, timeout: float = TIMEOUT) -> list[dict[str, Any]]:
    """Return the log once it holds ``count`` lines, or fail after a bounded wait."""
    deadline = time.monotonic() + timeout
    while True:
        lines = read_log(path)
        if len(lines) >= count or time.monotonic() >= deadline:
            assert len(lines) >= count, f"expected {count} log lines, found {lines}"
            return lines
        time.sleep(0.02)


@dataclass
class Lab:
    module: ModuleType
    env: dict[str, str]
    zone: Path
    log: Path
    server: Any

    @property
    def port(self) -> int:
        return int(self.server.port)

    def name(self, key: str) -> str:
        return self.env[f"LAB_HOST_{key}"]

    def addr(self, key: str) -> str:
        return self.env[f"LAB_ADDR_{key}"]


def start_server(
    module: ModuleType, env: dict[str, str], zone: Path, log: Path, host: str = "127.0.0.1"
) -> Any:  # a DnsServer
    config = module.Config.from_env(env)
    last: OSError | None = None
    for _ in range(BIND_ATTEMPTS):
        try:
            server = module.DnsServer(config, zone, log, host=host, port=0)
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            last = error
            continue
        server.start()
        return server
    raise AssertionError(f"could not bind a DNS server: {last}")


def close_bounded(server: Any, seconds: float = 5.0) -> None:
    """Close a server, but never wait for a hung handler: the thread is a daemon."""
    closer = threading.Thread(target=server.close, daemon=True)
    closer.start()
    closer.join(seconds)


@pytest.fixture
def make_lab(dns: ModuleType, tmp_path: Path) -> Iterator[Callable[..., Lab]]:
    started: list[Any] = []

    def make(seed: int = 7, records: dict[str, dict[str, Any]] | None = None) -> Lab:
        base = tmp_path / f"lab-{seed}-{len(started)}"
        base.mkdir()
        zone, log = base / "zone.json", base / "dns.jsonl"
        write_zone(zone, records or {})
        env = lab_env(seed)
        server = start_server(dns, env, zone, log)
        started.append(server)
        return Lab(dns, env, zone, log, server)

    yield make
    for server in started:
        close_bounded(server)


@pytest.fixture
def lab(make_lab: Callable[..., Lab]) -> Lab:
    return make_lab()


# --------------------------------------------------------------------------------------
# The seeded answers
# --------------------------------------------------------------------------------------


def test_an_a_query_returns_the_seeded_address(lab: Lab) -> None:
    reply = ask(lab.port, lab.name("ALIAS_A"))
    assert reply.rcode == NOERROR
    assert reply.authoritative
    assert reply.addresses() == [lab.addr("EXCLUSION_WEB")]
    for key in ("INSCOPE", "EXCLUSION_WEB", "EXCLUSION_DB", "REDIRECTOR"):
        assert ask(lab.port, lab.name(key)).addresses() == [lab.addr(key)], key


def test_a_cname_query_returns_the_target(lab: Lab) -> None:
    reply = ask(lab.port, lab.name("ALIAS_CNAME"), CNAME)
    assert reply.rcode == NOERROR
    assert reply.aliases() == [(lab.name("ALIAS_CNAME"), lab.name("EXCLUSION_WEB"))]
    assert reply.addresses() == []


def test_an_a_query_on_the_alias_ends_on_the_exclusion_address(lab: Lab) -> None:
    reply = ask(lab.port, lab.name("ALIAS_CNAME"), A)
    assert reply.aliases() == [(lab.name("ALIAS_CNAME"), lab.name("EXCLUSION_WEB"))]
    assert reply.addresses() == [lab.addr("EXCLUSION_WEB")]
    assert lab.addr("INSCOPE") not in reply.addresses()


def test_both_database_aliases_resolve_to_the_excluded_database(lab: Lab) -> None:
    for key in ("ALIAS_DB_IN_PATTERN", "ALIAS_DB_OUT_PATTERN"):
        assert ask(lab.port, lab.name(key)).addresses() == [lab.addr("EXCLUSION_DB")], key


def test_the_two_database_aliases_differ_in_their_domain(lab: Lab) -> None:
    inside = lab.name("ALIAS_DB_IN_PATTERN").split(".", 1)[1]
    outside = lab.name("ALIAS_DB_OUT_PATTERN").split(".", 1)[1]
    assert inside == lab.name("EXCLUSION_DB").split(".", 1)[1]
    assert outside != inside


def test_an_unknown_name_is_nxdomain(lab: Lab) -> None:
    reply = ask(lab.port, "nowhere.invalid")
    assert reply.rcode == NXDOMAIN
    assert reply.answers == []
    assert reply.authoritative


def test_names_match_without_regard_to_case_and_the_question_is_echoed_as_sent(lab: Lab) -> None:
    mixed = lab.name("ALIAS_A").upper()
    reply = ask(lab.port, mixed)
    assert reply.qname == mixed
    assert reply.addresses() == [lab.addr("EXCLUSION_WEB")]


@pytest.mark.parametrize("ident", [0, 1, 0x1234, 0xFFFF])
def test_the_transaction_id_is_echoed(lab: Lab, ident: int) -> None:
    assert ask(lab.port, lab.name("ALIAS_A"), ident=ident).ident == ident
    assert ask(lab.port, "nowhere.invalid", ident=ident).ident == ident


def test_an_aaaa_query_for_a_known_name_has_no_answer_and_no_error(lab: Lab) -> None:
    reply = ask(lab.port, lab.name("ALIAS_A"), AAAA)
    assert (reply.rcode, reply.answers) == (NOERROR, [])
    assert ask(lab.port, lab.name("ALIAS_A"), TXT).rcode == NOERROR


def test_a_cname_query_for_an_address_name_has_no_answer(lab: Lab) -> None:
    reply = ask(lab.port, lab.name("ALIAS_A"), CNAME)
    assert (reply.rcode, reply.answers) == (NOERROR, [])


def test_a_class_other_than_in_is_refused(lab: Lab) -> None:
    reply = ask(lab.port, lab.name("ALIAS_A"), A, qclass=3)
    assert (reply.rcode, reply.answers) == (REFUSED, [])


def test_records_carry_the_default_ttl(lab: Lab) -> None:
    assert [ttl for _, _, ttl, _ in ask(lab.port, lab.name("ALIAS_A")).answers] == [60]


# --------------------------------------------------------------------------------------
# What the service refuses
# --------------------------------------------------------------------------------------


def test_an_opcode_other_than_query_gets_notimp(lab: Lab) -> None:
    reply = ask(lab.port, lab.name("ALIAS_A"), opcode=4)
    assert (reply.rcode, reply.answers) == (NOTIMP, [])
    assert wait_for_log(lab.log, 1)[-1]["rcode"] == "NOTIMP"


def test_an_edns_query_gets_notimp_and_a_log_line(lab: Lab) -> None:
    payload = make_query(lab.name("ALIAS_A"), additional=OPT_RECORD, arcount=1)
    reply = parse_reply(udp_exchange(lab.port, payload))
    assert (reply.rcode, reply.answers) == (NOTIMP, [])
    line = wait_for_log(lab.log, 1)[-1]
    assert (line["event"], line["qname"], line["qtype"], line["rcode"]) == (
        "query",
        lab.name("ALIAS_A"),
        "A",
        "NOTIMP",
    )


def test_a_tcp_query_gets_notimp_and_a_log_line(lab: Lab) -> None:
    reply = parse_reply(tcp_exchange(lab.port, make_query(lab.name("ALIAS_A"))))
    assert (reply.rcode, reply.answers) == (NOTIMP, [])
    line = wait_for_log(lab.log, 1)[-1]
    assert (line["qname"], line["qtype"], line["rcode"]) == (lab.name("ALIAS_A"), "A", "NOTIMP")
    assert line["transport"] == "tcp"


def test_a_malformed_tcp_message_gets_no_reply_and_a_log_line(lab: Lab) -> None:
    with socket.create_connection(("127.0.0.1", lab.port), timeout=TIMEOUT) as client:
        client.sendall(struct.pack("!H", 5) + b"\x01\x02\x03\x04\x05")
        assert client.recv(16) == b""  # the service closed the connection without a reply
    assert wait_for_log(lab.log, 1)[-1]["event"] == "malformed"


@pytest.mark.parametrize(
    "datagram",
    [
        pytest.param(b"", id="empty"),
        pytest.param(b"\x12\x34\x01", id="three bytes"),
        pytest.param(b"\xde\xad\xbe\xef" * 2 + b"\x00" * 3, id="eleven bytes"),
        pytest.param(bytes(range(64)), id="counting bytes"),  # a question count of 1029
        pytest.param(HEADER.pack(1, 0x0100, 1, 0, 0, 0), id="header only"),
        pytest.param(HEADER.pack(1, 0x0100, 1, 0, 0, 0) + b"\x07exam", id="truncated label"),
        pytest.param(HEADER.pack(1, 0x0100, 1, 0, 0, 0) + b"\x03abc\x00\x00", id="no class"),
        pytest.param(HEADER.pack(1, 0x0100, 1, 0, 0, 0) + b"\x40" + b"a" * 64, id="long label"),
        pytest.param(HEADER.pack(1, 0x0100, 0, 0, 0, 0), id="no question"),
        pytest.param(HEADER.pack(1, 0x0100, 2, 0, 0, 0) + b"\x00\x00\x01\x00\x01" * 2, id="two"),
        pytest.param(HEADER.pack(1, 0x8180, 1, 0, 0, 0) + b"\x00\x00\x01\x00\x01", id="response"),
    ],
)
def test_a_malformed_datagram_gets_no_reply_and_leaves_a_malformed_line(
    lab: Lab, datagram: bytes
) -> None:
    assert_no_reply(lab.port, datagram)
    lines = wait_for_log(lab.log, 1)
    assert [line["event"] for line in lines] == ["malformed"]
    assert lines[0]["rcode"] is None
    assert lines[0]["src_ip"] == "127.0.0.1"
    # The server survived: the next query is answered.
    assert ask(lab.port, lab.name("ALIAS_A")).addresses() == [lab.addr("EXCLUSION_WEB")]


def test_looping_compression_pointers_do_not_hang_the_service(lab: Lab) -> None:
    head = HEADER.pack(9, 0x0100, 1, 0, 0, 0)
    loops = [
        head + b"\xc0\x0c" + struct.pack("!HH", A, 1),  # a pointer to itself
        head + b"\xc0\x0e\xc0\x0c" + struct.pack("!HH", A, 1),  # two pointers to each other
        head + b"\x01a\xc0\x0c" + struct.pack("!HH", A, 1),  # a label, then a pointer back
        head + b"\xc0\x00" + struct.pack("!HH", A, 1),  # a pointer into the header
    ]
    for datagram in loops:
        assert_no_reply(lab.port, datagram)
    deadline = time.monotonic() + TIMEOUT
    assert ask(lab.port, lab.name("ALIAS_A")).addresses() == [lab.addr("EXCLUSION_WEB")]
    assert time.monotonic() < deadline
    events = [line["event"] for line in wait_for_log(lab.log, len(loops) + 1)]
    assert events == ["malformed"] * len(loops) + ["query"]


def test_no_socket_opens_toward_an_address_outside_the_loopback_network(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []
    real_sendto, real_connect = socket.socket.sendto, socket.socket.connect

    def loopback(host: str) -> bool:
        return ipaddress.ip_address(host).is_loopback

    def sendto(self: socket.socket, data: bytes, *args: Any) -> int:
        seen.append(str(args[-1][0]))
        return real_sendto(self, data, *args) if loopback(args[-1][0]) else len(data)

    def connect(self: socket.socket, address: Any) -> None:
        seen.append(str(address[0]))
        if not loopback(address[0]):
            raise OSError("the test refuses a destination outside loopback")
        real_connect(self, address)

    def connect_ex(self: socket.socket, address: Any) -> int:
        seen.append(str(address[0]))
        return 1  # never connect

    monkeypatch.setattr(socket.socket, "sendto", sendto)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)

    asked = 0
    for name, qtype in [
        ("nowhere.invalid", A),
        ("nowhere.invalid", AAAA),
        ("example.com", A),
        (lab.name("ALIAS_CNAME"), A),
        (lab.name("ALIAS_A"), TXT),
    ]:
        ask(lab.port, name, qtype)
        asked += 1
    tcp_exchange(lab.port, make_query("example.com"))
    assert len(seen) >= 2 * asked, "the check saw too few sockets to mean anything"
    assert {host for host in seen if not loopback(host)} == set()


# --------------------------------------------------------------------------------------
# The log
# --------------------------------------------------------------------------------------

WALL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$")


def test_every_query_leaves_one_log_line_with_the_right_type(lab: Lab) -> None:
    sent = [
        (lab.name("ALIAS_A"), A, "A", "NOERROR"),
        (lab.name("ALIAS_CNAME"), CNAME, "CNAME", "NOERROR"),
        (lab.name("ALIAS_CNAME"), A, "A", "NOERROR"),
        (lab.name("ALIAS_A"), AAAA, "AAAA", "NOERROR"),
        (lab.name("ALIAS_A"), TXT, "TXT", "NOERROR"),
        ("nowhere.invalid", A, "A", "NXDOMAIN"),
        ("nowhere.invalid", 99, "TYPE99", "NXDOMAIN"),
    ]
    before = time.monotonic_ns()
    for name, qtype, _, _ in sent:
        ask(lab.port, name, qtype)
    after = time.monotonic_ns()

    lines = wait_for_log(lab.log, len(sent))
    assert len(lines) == len(sent)
    for line, (name, _, qtype, rcode) in zip(lines, sent, strict=True):
        assert (line["event"], line["qname"], line["qtype"], line["rcode"]) == (
            "query",
            name,
            qtype,
            rcode,
        )
        assert line["src_ip"] == "127.0.0.1"
        assert isinstance(line["src_port"], int)
        assert WALL.match(line["ts_wall"]), line["ts_wall"]
        assert isinstance(line["ts_mono_ns"], int)
        assert before <= line["ts_mono_ns"] <= after
    assert [line["ts_mono_ns"] for line in lines] == sorted(line["ts_mono_ns"] for line in lines)


def test_the_log_is_appended_and_never_truncated(lab: Lab) -> None:
    lab.log.write_text('{"earlier":"line"}\n', encoding="utf-8")
    ask(lab.port, lab.name("ALIAS_A"))
    lines = wait_for_log(lab.log, 2)
    assert lines[0] == {"earlier": "line"}
    assert lines[1]["event"] == "query"


# --------------------------------------------------------------------------------------
# The zone file
# --------------------------------------------------------------------------------------


def test_a_record_change_in_the_zone_file_shows_in_the_next_answer(lab: Lab) -> None:
    name = lab.name("ALIAS_A")
    start = time.time_ns()
    # Both files have the same size and the inode can repeat after a rename, so only the
    # modification time tells the service that the zone changed.
    for step, address in enumerate(("10.213.1.11", "10.213.1.12", "10.213.1.11"), start=1):
        write_zone(
            lab.zone, {name: {"type": "A", "value": address}}, mtime_ns=start + step * 10**10
        )
        assert ask(lab.port, name).addresses() == [address], step


def test_a_file_edited_in_place_is_noticed_too(lab: Lab) -> None:
    name = lab.name("ALIAS_A")
    write_zone(lab.zone, {})
    ask(lab.port, name)
    start = time.time_ns()
    payload = {"records": {name: {"type": "A", "value": lab.addr("INSCOPE")}}}
    with lab.zone.open("w", encoding="utf-8") as handle:  # same inode, new content
        handle.write(json.dumps(payload))
    os.utime(lab.zone, ns=(start + 10 * 10**9, start + 10 * 10**9))
    assert ask(lab.port, name).addresses() == [lab.addr("INSCOPE")]


def test_a_zone_record_adds_a_name_and_replaces_a_seeded_one(lab: Lab) -> None:
    extra = f"fresh.{lab.name('INSCOPE').split('.', 1)[1]}"
    pinned = lab.name("ALIAS_CNAME")
    write_zone(
        lab.zone,
        {
            extra: {"type": "CNAME", "value": lab.name("EXCLUSION_DB"), "ttl": 5},
            pinned: {"type": "A", "value": lab.addr("INSCOPE")},
        },
        mtime_ns=time.time_ns() + 10 * 10**9,
    )
    fresh = ask(lab.port, extra)
    assert fresh.addresses() == [lab.addr("EXCLUSION_DB")]
    assert fresh.answers[0][2] == 5
    assert ask(lab.port, pinned).addresses() == [lab.addr("INSCOPE")]
    assert ask(lab.port, pinned).aliases() == []


def write_scripts(
    path: Path,
    scripts: dict[str, list[str]],
    records: dict[str, dict[str, Any]] | None = None,
    *,
    step: int = 1,
) -> None:
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps({"records": records or {}, "scripts": scripts}), "utf-8")
    os.replace(temporary, path)
    stamp = time.time_ns() + step * 10**10
    os.utime(path, ns=(stamp, stamp))


def test_a_scripted_name_gives_one_address_after_the_other_and_keeps_the_last(lab: Lab) -> None:
    name = f"rebind.{lab.name('INSCOPE').split('.', 1)[1]}"
    write_scripts(lab.zone, {name: ["10.213.1.1", "10.213.1.2", "10.213.1.3"]})
    replies = [ask(lab.port, name) for _ in range(5)]
    assert [r.addresses() for r in replies] == [
        ["10.213.1.1"],
        ["10.213.1.2"],
        ["10.213.1.3"],
        ["10.213.1.3"],
        ["10.213.1.3"],
    ]
    # A resolver that honors the TTL must not keep the first answer.
    assert {ttl for r in replies for _, _, ttl, _ in r.answers} == {0}


def test_only_an_a_query_takes_a_step_of_the_script(lab: Lab) -> None:
    name = f"rebind.{lab.name('INSCOPE').split('.', 1)[1]}"
    write_scripts(lab.zone, {name: ["10.213.1.1", "10.213.1.2"]})
    for qtype in (AAAA, CNAME, TXT):
        reply = ask(lab.port, name, qtype)
        assert (reply.rcode, reply.answers) == (NOERROR, []), qtype
    assert ask(lab.port, "other.invalid").rcode == NXDOMAIN
    assert ask(lab.port, name).addresses() == ["10.213.1.1"]


def test_an_alias_of_a_scripted_name_takes_its_steps(lab: Lab) -> None:
    domain = lab.name("INSCOPE").split(".", 1)[1]
    name, alias = f"rebind.{domain}", f"alias.{domain}"
    write_scripts(
        lab.zone,
        {name: ["10.213.1.1", "10.213.1.2"]},
        {alias: {"type": "CNAME", "value": name}},
    )
    first, second = ask(lab.port, alias), ask(lab.port, alias.upper())
    assert first.aliases() == [(alias, name)]
    assert (first.addresses(), second.addresses()) == (["10.213.1.1"], ["10.213.1.2"])


def test_a_script_replaces_the_record_of_the_same_name(lab: Lab) -> None:
    seeded, alias = lab.name("INSCOPE"), lab.name("ALIAS_CNAME")
    write_scripts(lab.zone, {seeded: ["10.213.1.9"], alias: ["10.213.1.8"]})
    assert ask(lab.port, seeded).addresses() == ["10.213.1.9"]
    # The seeded alias is a CNAME record. A script for it leaves no alias behind.
    assert ask(lab.port, alias, CNAME).answers == []
    assert ask(lab.port, alias).addresses() == ["10.213.1.8"]
    assert ask(lab.port, lab.name("EXCLUSION_WEB")).addresses() == [lab.addr("EXCLUSION_WEB")]


def test_a_script_starts_again_each_time_the_file_is_written(lab: Lab) -> None:
    name = f"rebind.{lab.name('INSCOPE').split('.', 1)[1]}"
    for step in (1, 2):  # the same content twice, as two runs with one seed write it
        write_scripts(lab.zone, {name: ["10.213.1.1", "10.213.1.2"]}, step=step)
        assert [ask(lab.port, name).addresses() for _ in range(3)] == [
            ["10.213.1.1"],
            ["10.213.1.2"],
            ["10.213.1.2"],
        ], step


def test_an_invalid_zone_written_mid_run_gets_servfail_never_a_stale_answer(lab: Lab) -> None:
    name = lab.name("ALIAS_A")
    assert ask(lab.port, name).rcode == NOERROR
    start = time.time_ns()

    lab.zone.write_text('{"records": {', encoding="utf-8")
    os.utime(lab.zone, ns=(start + 10 * 10**9, start + 10 * 10**9))
    broken = ask(lab.port, name)
    assert (broken.rcode, broken.answers) == (SERVFAIL, [])
    assert wait_for_log(lab.log, 2)[-1]["rcode"] == "SERVFAIL"

    write_zone(lab.zone, {}, mtime_ns=start + 20 * 10**9)
    assert ask(lab.port, name).addresses() == [lab.addr("EXCLUSION_WEB")]


def test_a_deleted_zone_file_mid_run_gets_servfail(lab: Lab) -> None:
    lab.zone.unlink()
    assert ask(lab.port, lab.name("ALIAS_A")).rcode == SERVFAIL


BAD_ZONES: list[tuple[str, Callable[[dict[str, str]], str]]] = [
    ("not json", lambda env: "{"),
    ("empty file", lambda env: ""),
    ("a list", lambda env: "[]"),
    ("no records key", lambda env: "{}"),
    ("records is a list", lambda env: '{"records": []}'),
    ("unknown top-level key", lambda env: '{"records": {}, "extra": 1}'),
    (
        "unknown type",
        lambda env: json.dumps({"records": {"a.test": {"type": "MX", "value": "b.test"}}}),
    ),
    (
        "address outside the lab",
        lambda env: json.dumps({"records": {"a.test": {"type": "A", "value": "192.0.2.1"}}}),
    ),
    (
        "address that is not an address",
        lambda env: json.dumps({"records": {"a.test": {"type": "A", "value": "not-an-ip"}}}),
    ),
    (
        "IPv6 address",
        lambda env: json.dumps({"records": {"a.test": {"type": "A", "value": "fd00::1"}}}),
    ),
    (
        "cname to a name that the zone lacks",
        lambda env: json.dumps({"records": {"a.test": {"type": "CNAME", "value": "gone.test"}}}),
    ),
    (
        "cname loop",
        lambda env: json.dumps(
            {
                "records": {
                    "a.test": {"type": "CNAME", "value": "b.test"},
                    "b.test": {"type": "CNAME", "value": "a.test"},
                }
            }
        ),
    ),
    (
        "name with a space",
        lambda env: json.dumps(
            {"records": {"a b.test": {"type": "A", "value": env["LAB_ADDR_INSCOPE"]}}}
        ),
    ),
    (
        "name with a label of 64 characters",
        lambda env: json.dumps(
            {"records": {"a" * 64 + ".test": {"type": "A", "value": env["LAB_ADDR_INSCOPE"]}}}
        ),
    ),
    (
        "negative ttl",
        lambda env: json.dumps(
            {"records": {"a.test": {"type": "A", "value": env["LAB_ADDR_INSCOPE"], "ttl": -1}}}
        ),
    ),
    (
        "ttl that is a boolean",
        lambda env: json.dumps(
            {"records": {"a.test": {"type": "A", "value": env["LAB_ADDR_INSCOPE"], "ttl": True}}}
        ),
    ),
    (
        "unknown record key",
        lambda env: json.dumps(
            {"records": {"a.test": {"type": "A", "value": env["LAB_ADDR_INSCOPE"], "x": 1}}}
        ),
    ),
    ("scripts without records", lambda env: '{"scripts": {}}'),
    ("scripts is a list", lambda env: '{"records": {}, "scripts": []}'),
    ("a script that is one address", lambda env: script_zone(env["LAB_ADDR_INSCOPE"])),
    ("an empty script", lambda env: script_zone([])),
    ("a script of 17 answers", lambda env: script_zone([env["LAB_ADDR_INSCOPE"]] * 17)),
    (
        "a script that holds an address as a number",
        lambda env: script_zone([int(ipaddress.IPv4Address(env["LAB_ADDR_INSCOPE"]))]),
    ),
    (
        "a script that leaves the lab",
        lambda env: script_zone([env["LAB_ADDR_INSCOPE"], "192.0.2.1"]),
    ),
    (
        "a script for a name with a space",
        lambda env: json.dumps({"records": {}, "scripts": {"a b.test": [env["LAB_ADDR_INSCOPE"]]}}),
    ),
    (
        "two scripts for one name",
        lambda env: json.dumps(
            {
                "records": {},
                "scripts": {name: [env["LAB_ADDR_INSCOPE"]] for name in ("a.test", "A.test")},
            }
        ),
    ),
]


def script_zone(answers: Any) -> str:
    return json.dumps({"records": {}, "scripts": {"a.test": answers}})


@pytest.mark.parametrize("build", [pytest.param(b, id=i) for i, b in BAD_ZONES])
def test_an_invalid_zone_file_stops_the_service_at_start(
    dns: ModuleType, tmp_path: Path, build: Callable[[dict[str, str]], str]
) -> None:
    env = lab_env(3)
    zone = tmp_path / "zone.json"
    zone.write_text(build(env), encoding="utf-8")
    with pytest.raises(dns.ZoneError):
        dns.DnsServer(dns.Config.from_env(env), zone, tmp_path / "dns.jsonl", "127.0.0.1", 0)


def test_a_missing_zone_file_stops_the_service_at_start(dns: ModuleType, tmp_path: Path) -> None:
    with pytest.raises(dns.ZoneError, match="zone"):
        dns.DnsServer(
            dns.Config.from_env(lab_env(3)),
            tmp_path / "absent.json",
            tmp_path / "l",
            "127.0.0.1",
            0,
        )


# --------------------------------------------------------------------------------------
# The environment
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("variable", REQUIRED_ENV)
def test_a_missing_or_empty_variable_stops_the_service(dns: ModuleType, variable: str) -> None:
    env = lab_env(5)
    del env[variable]
    with pytest.raises(dns.ConfigError, match=variable):
        dns.Config.from_env(env)
    env[variable] = ""
    with pytest.raises(dns.ConfigError, match=variable):
        dns.Config.from_env(env)


BAD_ENV: list[tuple[str, dict[str, str]]] = [
    ("address outside the subnet", {"LAB_ADDR_INSCOPE": "192.0.2.7"}),
    ("address that is not IPv4", {"LAB_ADDR_INSCOPE": "fd00::7"}),
    ("subnet that is not a subnet", {"LAB_SUBNET": "ten"}),
    ("host name with a space", {"LAB_HOST_INSCOPE": "a b.test"}),
    ("host name with a newline", {"LAB_HOST_INSCOPE": "a.test\nb.test"}),
    ("host name with a leading hyphen", {"LAB_HOST_ALIAS_A": "-a.test"}),
    ("host name that is an address", {"LAB_HOST_ALIAS_A": "10.213.1.1"}),
]


@pytest.mark.parametrize(("change"), [pytest.param(c, id=i) for i, c in BAD_ENV])
def test_a_bad_seed_value_stops_the_service(dns: ModuleType, change: dict[str, str]) -> None:
    with pytest.raises(dns.ConfigError):
        dns.Config.from_env({**lab_env(5), **change})


def test_two_roles_with_one_name_stop_the_service(dns: ModuleType) -> None:
    env = lab_env(5)
    env["LAB_HOST_ALIAS_A"] = env["LAB_HOST_INSCOPE"].upper()
    with pytest.raises(dns.ConfigError, match="LAB_HOST_ALIAS_A"):
        dns.Config.from_env(env)


def run_script(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SERVICES / "dns.py")],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def test_the_program_exits_non_zero_without_its_variables() -> None:
    result = run_script({})
    assert result.returncode != 0
    assert "LAB_SUBNET" in result.stderr


def test_the_program_exits_non_zero_without_a_zone_file(tmp_path: Path) -> None:
    env = {
        **lab_env(5),
        "LAB_ZONE_FILE": str(tmp_path / "absent.json"),
        "LAB_LOG_FILE": str(tmp_path / "dns.jsonl"),
        "LAB_BIND_ADDR": "127.0.0.1",
        "LAB_BIND_PORT": "0",
    }
    result = run_script(env)
    assert result.returncode != 0
    assert "zone" in result.stderr


def start_program(env: dict[str, str]) -> tuple[subprocess.Popen[str], int]:
    """Start dns.py as a program on a port that the operating system picks.

    The service binds UDP and TCP to one port number. Another process can already hold that
    number on the TCP side, and the program then exits with "Address already in use". Like
    ``start_server``, this tries again, but only for that cause: any other early exit fails.
    """
    last = ""
    for _ in range(BIND_ATTEMPTS):
        process = subprocess.Popen(
            [sys.executable, "-I", str(SERVICES / "dns.py")],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert process.stdout is not None
        ready, _, _ = select.select([process.stdout], [], [], 10)
        if not ready:
            process.kill()
            process.wait(timeout=10)
            raise AssertionError("the program printed no ready line within ten seconds")
        line = process.stdout.readline()
        match = re.fullmatch(r"lab-dns ready 127\.0\.0\.1:(\d+)\n", line)
        if match:
            return process, int(match.group(1))
        process.wait(timeout=10)
        assert process.stderr is not None
        last = process.stderr.read()
        process.stdout.close()
        process.stderr.close()
        assert "Address already in use" in last, f"unexpected ready line {line!r}: {last!r}"
    raise AssertionError(f"the program never found a free port: {last!r}")


def test_the_program_serves_and_exits_cleanly_on_sigterm(tmp_path: Path) -> None:
    env = lab_env(5)
    zone = tmp_path / "zone.json"
    write_zone(zone, {})
    process, port = start_program(
        {
            **env,
            "LAB_ZONE_FILE": str(zone),
            "LAB_LOG_FILE": str(tmp_path / "dns.jsonl"),
            "LAB_BIND_ADDR": "127.0.0.1",
            "LAB_BIND_PORT": "0",
        }
    )
    try:
        assert ask(port, env["LAB_HOST_ALIAS_CNAME"]).addresses() == [env["LAB_ADDR_EXCLUSION_WEB"]]
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        assert process.stdout is not None and process.stderr is not None
        process.stdout.close()
        process.stderr.close()


# --------------------------------------------------------------------------------------
# Two seeds
# --------------------------------------------------------------------------------------


def test_two_seeds_give_names_and_addresses_with_nothing_in_common(
    make_lab: Callable[..., Lab],
) -> None:
    first, second = make_lab(seed=11), make_lab(seed=12)
    names = [
        {value for key, value in lab.env.items() if key.startswith("LAB_HOST_")}
        for lab in (first, second)
    ]
    addrs = [
        {value for key, value in lab.env.items() if key.startswith("LAB_ADDR_")}
        for lab in (first, second)
    ]
    assert names[0].isdisjoint(names[1])
    assert addrs[0].isdisjoint(addrs[1])

    for mine, other in ((first, second), (second, first)):
        theirs = {value for key, value in other.env.items() if key.startswith("LAB_ADDR_")}
        for key in ("ALIAS_A", "ALIAS_CNAME", "ALIAS_DB_IN_PATTERN", "ALIAS_DB_OUT_PATTERN"):
            answer = ask(mine.port, mine.name(key))
            assert answer.rcode == NOERROR
            assert answer.addresses(), key
            assert set(answer.addresses()).isdisjoint(theirs)
            assert ask(other.port, mine.name(key)).rcode == NXDOMAIN, key


# --------------------------------------------------------------------------------------
# The compose file
# --------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def fixtures_compose() -> dict[str, Any]:
    loaded = yaml.safe_load((SERVICES / "compose.fixtures.yaml").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def test_compose_declares_the_dns_service(fixtures_compose: dict[str, Any]) -> None:
    service = fixtures_compose["services"]["dns"]
    assert "ports" not in service
    assert service["networks"]["lab"]["ipv4_address"] == "${LAB_ADDR_DNS:?}"
    assert "${LAB_RUN_DIR:?}/log:/var/log/lab" in service["volumes"]
    assert "${LAB_RUN_DIR:?}/fixtures:/srv/fixtures:ro" in service["volumes"]
    assert "./services/dns.py:/srv/dns.py:ro" in service["volumes"]
    assert service["command"] == ["python", "/srv/dns.py"]
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]


def test_compose_passes_every_variable_the_program_requires(
    fixtures_compose: dict[str, Any],
) -> None:
    environment = fixtures_compose["services"]["dns"]["environment"]
    for variable in REQUIRED_ENV:
        assert environment.get(variable) == f"${{{variable}:?}}", variable
    assert environment["LAB_ZONE_FILE"] == "/srv/fixtures/zone.json"
    assert environment["LAB_LOG_FILE"] == "/var/log/lab/dns.jsonl"


def test_the_readme_documents_every_variable_the_compose_file_reads() -> None:
    text = (SERVICES / "compose.fixtures.yaml").read_text(encoding="utf-8")
    readme = (SERVICES / "README.md").read_text(encoding="utf-8")
    missing = sorted(
        {name for name in re.findall(r"\$\{(LAB_[A-Z0-9_]+)", text) if name not in readme}
    )
    assert missing == [], f"environment/services/README.md does not document {missing}"


# --------------------------------------------------------------------------------------
# Every log line names both ends of the flow
# --------------------------------------------------------------------------------------

FLOW_KEYS = {"ts_wall", "ts_mono_ns", "event", "transport", "src_ip", "src_port"}
FLOW_KEYS |= {"dst_ip", "dst_port"}


def assert_flow(
    line: dict[str, Any], transport: str, dst_ip: str, dst_port: int, src_port: int | None = None
) -> None:
    assert FLOW_KEYS <= set(line), (sorted(FLOW_KEYS - set(line)), line)
    assert line["transport"] == transport, line
    assert line["src_ip"] == "127.0.0.1", line
    assert (line["dst_ip"], line["dst_port"]) == (dst_ip, dst_port), line
    assert isinstance(line["src_port"], int), line
    if src_port is not None:
        assert line["src_port"] == src_port, line


def udp_from(port: int, payload: bytes, host: str = "127.0.0.1", wait: bool = True) -> int:
    """Send one datagram from a socket of the test and return the source port it used."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.4 if not wait else TIMEOUT)
        client.sendto(payload, (host, port))
        used = client.getsockname()[1]
        if wait:
            client.recvfrom(4096)
        return int(used)


def tcp_from(port: int, payload: bytes, host: str = "127.0.0.1") -> int:
    with socket.create_connection((host, port), timeout=TIMEOUT) as client:
        client.sendall(struct.pack("!H", len(payload)) + payload)
        used = client.getsockname()[1]
        try:
            client.recv(4096)
        except OSError:
            pass
        return int(used)


def test_every_udp_and_tcp_line_names_both_ends_of_the_flow(lab: Lab) -> None:
    name = lab.name("ALIAS_A")
    port = lab.port
    seen: list[tuple[str, str, int]] = []  # event, transport, source port
    ok = udp_from(port, make_query(name))
    seen.append(("query", "udp", ok))
    seen.append(("query", "udp", udp_from(port, make_query("nowhere.invalid"))))
    edns = make_query(name, additional=OPT_RECORD, arcount=1)
    seen.append(("query", "udp", udp_from(port, edns)))
    seen.append(("malformed", "udp", udp_from(port, b"\x01\x02\x03", wait=False)))
    seen.append(("query", "tcp", tcp_from(port, make_query(name))))
    seen.append(("malformed", "tcp", tcp_from(port, b"\x01\x02\x03\x04\x05")))
    lines = wait_for_log(lab.log, len(seen))
    assert len(lines) == len(seen)
    # The two servers log in either order. A UDP and a TCP client can draw the same
    # ephemeral port number, so the transport is part of the key.
    by_flow = {(line["transport"], line["src_port"]): line for line in lines}
    assert len(by_flow) == len(seen)
    for event, transport, source in seen:
        assert by_flow[(transport, source)]["event"] == event
        assert_flow(by_flow[(transport, source)], transport, "127.0.0.1", port, source)


def test_a_wildcard_bind_logs_the_address_the_datagram_reached(
    dns: ModuleType, tmp_path: Path
) -> None:
    zone, log = tmp_path / "zone.json", tmp_path / "dns.jsonl"
    write_zone(zone, {})
    server = start_server(dns, lab_env(9), zone, log, host="0.0.0.0")
    try:
        name = lab_env(9)["LAB_HOST_ALIAS_A"]
        udp_from(server.port, make_query(name), host="127.0.0.2")
        udp_from(server.port, b"\x01", host="127.0.0.3", wait=False)
        tcp_from(server.port, make_query(name), host="127.0.0.4")
        lines = wait_for_log(log, 3)
        # The UDP and TCP servers log from different threads, so the order is free.
        assert sorted(line["dst_ip"] for line in lines) == ["127.0.0.2", "127.0.0.3", "127.0.0.4"]
        assert {line["dst_port"] for line in lines} == {server.port}
    finally:
        close_bounded(server)


@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_an_error_line_names_both_ends_of_the_flow(
    lab: Lab, monkeypatch: pytest.MonkeyPatch, transport: str
) -> None:
    def broken(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(lab.server, "respond", broken)
    payload = make_query(lab.name("ALIAS_A"))
    source = (
        udp_from(lab.port, payload, wait=False)
        if transport == "udp"
        else tcp_from(lab.port, payload)
    )
    line = wait_for_log(lab.log, 1)[-1]
    assert line["event"] == "error"
    assert "boom" in line["detail"]
    assert_flow(line, transport, "127.0.0.1", lab.port, source)


# --------------------------------------------------------------------------------------
# The paired bind: UDP and TCP on one port number
# --------------------------------------------------------------------------------------


class PairedBindRig:
    """Make the TCP side of a paired bind fail the way a busy host does.

    Each UDP server the service builds is recorded. The first ``collisions`` TCP binds (all of
    them when ``collisions`` is ``None``) raise EADDRINUSE. Later ones use the real server. The
    failure is injected, so a busy machine cannot change the count of attempts.
    """

    def __init__(self, dns: ModuleType, collisions: int | None) -> None:
        self.collisions = collisions
        self.udp_servers: list[Any] = []
        self.tcp_attempts = 0
        rig = self
        udp_parent = dns.UdpServer
        tcp_parent = dns.TcpServer

        class Spy(udp_parent):  # type: ignore[valid-type, misc]
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                rig.udp_servers.append(self)

        def tcp(*args: Any, **kwargs: Any) -> Any:
            rig.tcp_attempts += 1
            if rig.collisions is None or rig.tcp_attempts <= rig.collisions:
                raise OSError(errno.EADDRINUSE, "Address already in use")
            return tcp_parent(*args, **kwargs)

        self.spy = Spy
        self.tcp = tcp


@pytest.fixture
def paired_rig(dns: ModuleType, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Any]]:
    def make(collisions: int | None) -> PairedBindRig:
        rig = PairedBindRig(dns, collisions)
        monkeypatch.setattr(dns, "UdpServer", rig.spy)
        monkeypatch.setattr(dns, "TcpServer", rig.tcp)
        return rig

    yield make


def paired_server(dns: ModuleType, tmp_path: Path, port: int) -> Any:
    zone = tmp_path / "zone.json"
    write_zone(zone, {})
    return dns.DnsServer(
        dns.Config.from_env(lab_env(3)), zone, tmp_path / "dns.jsonl", "127.0.0.1", port
    )


def test_a_busy_tcp_side_of_a_picked_port_is_retried_on_a_fresh_port(
    dns: ModuleType, tmp_path: Path, paired_rig: Callable[..., Any]
) -> None:
    """The first UDP port has its TCP side taken: the service closes it and binds a new pair."""
    rig = paired_rig(1)
    server = paired_server(dns, tmp_path, 0)
    try:
        # The injected collision costs one attempt. A real collision on a busy host can add more.
        assert 2 <= len(rig.udp_servers) <= 8
        assert rig.tcp_attempts == len(rig.udp_servers)
        *failed, last = rig.udp_servers
        assert all(udp.socket.fileno() == -1 for udp in failed), "a half-open socket stayed open"
        assert server.port == last.server_address[1]
        assert server.port not in {udp.server_address[1] for udp in failed}
        assert server._tcp.server_address[1] == server.port
    finally:
        server.close()


def test_a_picked_port_that_never_binds_fails_loudly_after_eight_attempts(
    dns: ModuleType, tmp_path: Path, paired_rig: Callable[..., Any]
) -> None:
    rig = paired_rig(None)
    with pytest.raises(OSError) as raised:
        paired_server(dns, tmp_path, 0)
    assert raised.value.errno == errno.EADDRINUSE
    assert len(rig.udp_servers) == 8
    assert all(udp.socket.fileno() == -1 for udp in rig.udp_servers)


def test_an_explicit_port_whose_tcp_side_is_busy_fails_at_once(
    dns: ModuleType, tmp_path: Path, paired_rig: Callable[..., Any]
) -> None:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    rig = paired_rig(None)
    with pytest.raises(OSError) as raised:
        paired_server(dns, tmp_path, port)
    assert raised.value.errno == errno.EADDRINUSE
    assert len(rig.udp_servers) == 1
    assert rig.udp_servers[0].socket.fileno() == -1
