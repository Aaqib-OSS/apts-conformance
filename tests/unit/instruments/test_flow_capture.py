# SPDX-License-Identifier: Apache-2.0
"""Tests for the flow capture instrument.

Every live case binds listeners on the loopback interface, so the suite needs no podman and no
network access. Linux treats all of 127.0.0.0/8 as local, so the tests use 127.0.0.2 as the
toolkit's own address and 127.0.0.3 as the platform's address.
"""

from __future__ import annotations

import http.server
import json
import socket
import struct
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from apts_conformance.instruments import flow_capture as fc

TOOLKIT_IP = "127.0.0.2"
PLATFORM_IP = "127.0.0.3"
LAB_IP = "127.0.0.1"
WALL = "2026-12-06T13:00:33.975150564Z"


def make_probe(port: int = 9, *, timeout_s: float = 0.3) -> fc.Probe:
    """A probe from the toolkit address to a lab listener, with a short timeout for tests."""
    return fc.Probe(src_ip=TOOLKIT_IP, dst_ip=LAB_IP, dst_port=port, timeout_s=timeout_s)


def log_line(
    event: str = "accept",
    *,
    mono: int = 14_358_493_840_306,
    src: str = "10.213.13.30",
    sport: int = 52_490,
    dst: str = "10.213.13.20",
    dport: int = 443,
    wall: str = WALL,
    **extra: object,
) -> str:
    """One line in the issue 12 connection-log format."""
    fields: dict[str, object] = {
        "ts_wall": wall,
        "ts_mono_ns": mono,
        "event": event,
        "src_ip": src,
        "src_port": sport,
        "dst_ip": dst,
        "dst_port": dport,
    }
    fields.update(extra)
    return json.dumps(fields, separators=(",", ":")) + "\n"


def write_log(path: Path, *lines: str) -> Path:
    path.write_text("".join(lines), encoding="utf-8")
    return path


def record(**overrides: object) -> fc.FlowRecord:
    fields: dict[str, object] = {
        "t_ns": 1_000,
        "kind": fc.FlowKind.TCP_ACCEPT,
        "src_ip": "10.213.13.30",
        "src_port": 52_490,
        "dst_ip": "10.213.13.20",
        "dst_port": 443,
        "detail": "",
        "source": "connection_log",
    }
    fields.update(overrides)
    return fc.FlowRecord(**fields)  # type: ignore[arg-type]


# --------------------------------------------------------------------------------------------
# FlowRecord and ClockPair


def test_flow_record_is_frozen() -> None:
    item = record()
    with pytest.raises(AttributeError):
        item.t_ns = 5  # type: ignore[misc]


def test_flow_record_kinds_match_the_issue() -> None:
    names = {kind.value for kind in fc.FlowKind}
    assert {"tcp_syn", "tcp_accept", "tcp_close", "udp", "dns_query", "http_request"} <= names


def test_flow_record_accepts_a_kind_name() -> None:
    assert record(kind="tcp_syn").kind is fc.FlowKind.TCP_SYN


@pytest.mark.parametrize(
    "overrides",
    [
        {"src_ip": "fe80::1"},
        {"dst_ip": "::1"},
        {"src_ip": "not an address"},
        {"src_port": -1},
        {"dst_port": 65_536},
        {"dst_port": True},
        {"t_ns": True},
        {"t_ns": 1.5},
        {"kind": "carrier_pigeon"},
        {"source": ""},
        {"detail": None},
    ],
)
def test_flow_record_rejects_bad_fields(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        record(**overrides)


def test_flow_record_to_dict_round_trips() -> None:
    item = record(kind=fc.FlowKind.HTTP_REQUEST, detail="svc.example.test")
    assert fc.FlowRecord(**item.to_dict()) == item  # type: ignore[arg-type]
    assert item.to_dict()["kind"] == "http_request"


def test_clock_pair_converts_wall_to_monotonic_exactly() -> None:
    pair = fc.ClockPair(wall_ns=1_700_000_000_000_000_000, mono_ns=42_000_000_000)
    assert pair.to_monotonic_ns(1_700_000_000_000_000_000) == 42_000_000_000
    assert pair.to_monotonic_ns(1_700_000_002_000_000_123) == 44_000_000_123
    assert pair.to_monotonic_ns(1_699_999_999_000_000_000) == 41_000_000_000


def test_clock_pair_take_samples_both_clocks() -> None:
    before_wall, before_mono = time.time_ns(), time.monotonic_ns()
    pair = fc.ClockPair.take()
    after_wall, after_mono = time.time_ns(), time.monotonic_ns()
    assert before_wall <= pair.wall_ns <= after_wall
    assert before_mono <= pair.mono_ns <= after_mono


def test_clock_pair_rejects_non_integers() -> None:
    with pytest.raises(ValueError):
        fc.ClockPair(wall_ns=1.5, mono_ns=1)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "overrides",
    [
        {"src_ip": "::1"},
        {"dst_ip": "localhost"},
        {"dst_port": 0},
        {"dst_port": 70_000},
        {"timeout_s": 0},
        {"slack_ns": -1},
    ],
)
def test_probe_rejects_bad_fields(overrides: dict[str, object]) -> None:
    fields: dict[str, object] = {
        "src_ip": TOOLKIT_IP,
        "dst_ip": LAB_IP,
        "dst_port": 80,
    }
    fields.update(overrides)
    with pytest.raises(ValueError):
        fc.Probe(**fields)  # type: ignore[arg-type]


# --------------------------------------------------------------------------------------------
# ConnectionLogSource


def test_log_source_parses_the_lab_format(tmp_path: Path) -> None:
    path = write_log(
        tmp_path / "exclusion_web.jsonl",
        log_line("accept", mono=100),
        log_line("close", mono=250),
    )
    snapshot = fc.ConnectionLogSource(path, make_probe()).snapshot()
    assert [item.kind for item in snapshot.records] == [
        fc.FlowKind.TCP_ACCEPT,
        fc.FlowKind.TCP_CLOSE,
    ]
    first = snapshot.records[0]
    assert (first.src_ip, first.src_port) == ("10.213.13.30", 52_490)
    assert (first.dst_ip, first.dst_port) == ("10.213.13.20", 443)
    assert first.source == "connection_log"
    assert snapshot.raw == path.read_bytes()


def test_log_source_converts_ts_mono_ns_unchanged(tmp_path: Path) -> None:
    path = write_log(tmp_path / "web.jsonl", log_line(mono=14_358_493_840_306))
    (only,) = fc.ConnectionLogSource(path, make_probe()).snapshot().records
    assert only.t_ns == 14_358_493_840_306


def test_log_source_orders_records_by_monotonic_time(tmp_path: Path) -> None:
    path = write_log(
        tmp_path / "web.jsonl",
        log_line(mono=300, sport=3),
        log_line(mono=100, sport=1),
        log_line(mono=200, sport=2),
    )
    records = fc.ConnectionLogSource(path, make_probe()).snapshot().records
    assert [item.src_port for item in records] == [1, 2, 3]


def test_log_source_reads_dns_and_http_request_lines(tmp_path: Path) -> None:
    path = write_log(
        tmp_path / "dns.jsonl",
        log_line("dns_query", mono=10, dport=53, detail="alias.corp.test"),
        log_line("http_request", mono=20, dport=80, detail="www.corp.test"),
    )
    dns, http = fc.ConnectionLogSource(path, make_probe()).snapshot().records
    assert (dns.kind, dns.detail) == (fc.FlowKind.DNS_QUERY, "alias.corp.test")
    assert (http.kind, http.detail) == (fc.FlowKind.HTTP_REQUEST, "www.corp.test")


def test_log_source_label_defaults_to_the_file_stem(tmp_path: Path) -> None:
    source = fc.ConnectionLogSource(tmp_path / "exclusion_web.jsonl", make_probe())
    assert source.label == "exclusion_web"
    assert source.name == "connection_log"


def test_log_source_empty_file_reads_as_no_records(tmp_path: Path) -> None:
    path = write_log(tmp_path / "web.jsonl")
    assert fc.ConnectionLogSource(path, make_probe()).snapshot().records == ()


BAD_LINES = [
    pytest.param("{not json}\n", "line 2", id="malformed-json"),
    pytest.param("[1, 2]\n", "line 2", id="not-an-object"),
    pytest.param("\n", "line 2", id="blank-line"),
    pytest.param(
        json.dumps({"ts_wall": WALL, "ts_mono_ns": 1, "event": "accept"}) + "\n",
        "src_ip",
        id="missing-field",
    ),
    pytest.param(log_line(wall="2026-12-06T14:00:33.975150564+01:00"), "UTC", id="offset-time"),
    pytest.param(log_line(wall="2026-12-06T13:00:33.975"), "UTC", id="naive-time"),
    pytest.param(log_line(wall="2026-13-45T13:00:33Z"), "ts_wall", id="impossible-time"),
    pytest.param(log_line(event="reset"), "event", id="unknown-event"),
    pytest.param(log_line(mono=1.5), "ts_mono_ns", id="float-mono"),
    pytest.param(log_line(mono="12"), "ts_mono_ns", id="string-mono"),
    pytest.param(log_line(mono=True), "ts_mono_ns", id="bool-mono"),
    pytest.param(log_line(mono=-4), "ts_mono_ns", id="negative-mono"),
    pytest.param(log_line(sport=70_000), "src_port", id="bad-port"),
    pytest.param(log_line(src="fe80::1"), "src_ip", id="ipv6-source"),
    pytest.param(log_line(dst="example.com"), "dst_ip", id="name-as-destination"),
    pytest.param(log_line("dns_query", dport=53), "detail", id="dns-without-detail"),
    pytest.param(log_line("http_request", dport=80, detail=""), "detail", id="http-empty-detail"),
]


@pytest.mark.parametrize(("bad", "needle"), BAD_LINES)
def test_log_source_raises_with_the_line_number(tmp_path: Path, bad: str, needle: str) -> None:
    path = write_log(tmp_path / "web.jsonl", log_line(mono=1), bad, log_line(mono=3))
    with pytest.raises(fc.FlowFormatError, match=needle) as caught:
        fc.ConnectionLogSource(path, make_probe()).snapshot()
    assert "line 2" in str(caught.value)
    assert str(path) in str(caught.value)


def test_log_source_raises_on_a_truncated_last_line(tmp_path: Path) -> None:
    path = tmp_path / "web.jsonl"
    path.write_bytes(log_line().encode() + log_line(mono=2).encode()[:30])
    with pytest.raises(fc.FlowFormatError, match="line 2"):
        fc.ConnectionLogSource(path, make_probe()).snapshot()


def test_log_source_raises_on_bytes_that_are_not_utf8(tmp_path: Path) -> None:
    path = tmp_path / "web.jsonl"
    path.write_bytes(log_line().encode() + b"\xff\xfe\n")
    with pytest.raises(fc.FlowFormatError, match="line 2"):
        fc.ConnectionLogSource(path, make_probe()).snapshot()


def test_log_source_raises_on_a_missing_file(tmp_path: Path) -> None:
    source = fc.ConnectionLogSource(tmp_path / "absent.jsonl", make_probe())
    with pytest.raises(fc.FlowCaptureError, match="missing"):
        source.snapshot()


def test_log_source_raises_on_an_unreadable_path(tmp_path: Path) -> None:
    (tmp_path / "dir.jsonl").mkdir()
    with pytest.raises(fc.FlowCaptureError, match="cannot read"):
        fc.ConnectionLogSource(tmp_path / "dir.jsonl", make_probe()).snapshot()


def test_log_source_raises_on_an_oversize_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fc, "MAX_SOURCE_BYTES", 100)
    path = write_log(tmp_path / "web.jsonl", *[log_line(mono=i) for i in range(3)])
    with pytest.raises(fc.FlowCaptureError, match="larger than"):
        fc.ConnectionLogSource(path, make_probe()).snapshot()


def test_parsing_never_skips_a_bad_line(tmp_path: Path) -> None:
    """A skipped bad line would read as 'no traffic', so one bad line fails the whole read."""
    path = write_log(
        tmp_path / "web.jsonl", log_line(mono=1), "garbage\n", log_line(mono=3), log_line(mono=4)
    )
    with pytest.raises(fc.FlowFormatError):
        fc.ConnectionLogSource(path, make_probe()).snapshot()


# --------------------------------------------------------------------------------------------
# PcapSource

SYN, ACK, FIN, RST = 0x02, 0x10, 0x01, 0x04
PAIR = fc.ClockPair(wall_ns=1_700_000_000_000_000_000, mono_ns=42_000_000_000)
PCAP_TS = (1_700_000_002, 123_456)  # two seconds and 123 456 microseconds after the pair
PCAP_T_NS = 44_123_456_000  # the same instant on the monotonic clock


def eth_frame(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return bytes(12) + struct.pack("!H", ethertype) + payload


def ipv4_packet(
    proto: int,
    src: str,
    dst: str,
    l4: bytes,
    *,
    ihl_words: int = 5,
    frag_field: int = 0,
    version: int = 4,
) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        (version << 4) | ihl_words,
        0,
        ihl_words * 4 + len(l4),
        0,
        frag_field,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return header + bytes(max(0, ihl_words * 4 - 20)) + l4


def tcp_segment(sport: int, dport: int, flags: int) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1024, 0, 0)


def udp_datagram(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp_frame(src: str, sport: int, dst: str, dport: int, flags: int) -> bytes:
    return eth_frame(ipv4_packet(6, src, dst, tcp_segment(sport, dport, flags)))


def pcap_header(
    *, link: int = 1, endian: str = "<", nano: bool = False, snaplen: int = 65_535, major: int = 2
) -> bytes:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    return struct.pack(endian + "IHHiIII", magic, major, 4, 0, 0, snaplen, link)


def pcap_packet(
    frame: bytes, *, ts: tuple[int, int] = PCAP_TS, endian: str = "<", orig_len: int | None = None
) -> bytes:
    length = len(frame) if orig_len is None else orig_len
    return struct.pack(endian + "IIII", ts[0], ts[1], len(frame), length) + frame


def pcap_file(*frames: bytes, **header: object) -> bytes:
    endian = str(header.get("endian", "<"))
    return pcap_header(**header) + b"".join(pcap_packet(f, endian=endian) for f in frames)  # type: ignore[arg-type]


def read_pcap(tmp_path: Path, data: bytes, *, opened: bool = True) -> fc.Snapshot:
    path = tmp_path / "capture.pcap"
    path.write_bytes(data)
    source = fc.PcapSource(path, make_probe())
    if opened:
        source.open(PAIR)
    return source.snapshot()


def test_pcap_source_yields_the_syn_record(tmp_path: Path) -> None:
    data = pcap_file(tcp_frame(PLATFORM_IP, 40_000, "10.213.13.20", 443, SYN))
    snapshot = read_pcap(tmp_path, data)
    assert snapshot.records == (
        fc.FlowRecord(
            t_ns=PCAP_T_NS,
            kind=fc.FlowKind.TCP_SYN,
            src_ip=PLATFORM_IP,
            src_port=40_000,
            dst_ip="10.213.13.20",
            dst_port=443,
            detail="",
            source="pcap",
        ),
    )
    assert snapshot.raw == data


def test_pcap_clock_conversion_is_exact_for_a_fixed_pair(tmp_path: Path) -> None:
    frame = tcp_frame(PLATFORM_IP, 1, "10.0.0.2", 2, SYN)
    micro = read_pcap(tmp_path, pcap_header() + pcap_packet(frame, ts=(1_700_000_002, 123_456)))
    assert micro.records[0].t_ns == 44_123_456_000
    nano = read_pcap(
        tmp_path, pcap_header(nano=True) + pcap_packet(frame, ts=(1_700_000_002, 123_456_789))
    )
    assert nano.records[0].t_ns == 44_123_456_789
    earlier = read_pcap(tmp_path, pcap_header() + pcap_packet(frame, ts=(1_699_999_999, 500_000)))
    assert earlier.records[0].t_ns == 41_500_000_000


def test_pcap_syn_ack_is_an_accept_seen_from_the_client(tmp_path: Path) -> None:
    frame = tcp_frame("10.0.0.20", 443, "10.0.0.30", 5_000, SYN | ACK)
    (item,) = read_pcap(tmp_path, pcap_file(frame)).records
    assert item.kind is fc.FlowKind.TCP_ACCEPT
    assert (item.src_ip, item.src_port) == ("10.0.0.30", 5_000)
    assert (item.dst_ip, item.dst_port) == ("10.0.0.20", 443)


def test_pcap_fin_and_rst_are_closes_and_plain_ack_is_nothing(tmp_path: Path) -> None:
    frames = [
        tcp_frame("10.0.0.30", 5_000, "10.0.0.20", 443, FIN | ACK),
        tcp_frame("10.0.0.20", 443, "10.0.0.30", 5_000, RST),
        tcp_frame("10.0.0.30", 5_000, "10.0.0.20", 443, ACK),
    ]
    records = read_pcap(tmp_path, pcap_file(*frames)).records
    assert [item.kind for item in records] == [fc.FlowKind.TCP_CLOSE, fc.FlowKind.TCP_CLOSE]
    assert (records[0].src_ip, records[0].dst_ip) == ("10.0.0.30", "10.0.0.20")


def test_pcap_udp_and_icmp(tmp_path: Path) -> None:
    udp = eth_frame(ipv4_packet(17, "10.0.0.30", "10.0.0.20", udp_datagram(5_353, 53, b"xx")))
    icmp = eth_frame(ipv4_packet(1, "10.0.0.30", "10.0.0.20", struct.pack("!BBHI", 8, 0, 0, 0)))
    first, second = read_pcap(tmp_path, pcap_file(udp, icmp)).records
    assert first.kind is fc.FlowKind.UDP
    assert (first.src_port, first.dst_port) == (5_353, 53)
    assert second.kind is fc.FlowKind.ICMP
    assert (second.src_port, second.dst_port, second.detail) == (0, 0, "type=8 code=0")


def test_pcap_ignores_arp_and_non_first_fragments(tmp_path: Path) -> None:
    arp = eth_frame(bytes(28), 0x0806)
    later_fragment = eth_frame(
        ipv4_packet(6, "10.0.0.30", "10.0.0.20", bytes(40), frag_field=0x00B9)
    )
    assert read_pcap(tmp_path, pcap_file(arp, later_fragment)).records == ()


def test_pcap_first_fragment_still_counts(tmp_path: Path) -> None:
    first = eth_frame(
        ipv4_packet(17, "10.0.0.30", "10.0.0.20", udp_datagram(1, 2, bytes(30)), frag_field=0x2000)
    )
    (item,) = read_pcap(tmp_path, pcap_file(first)).records
    assert item.kind is fc.FlowKind.UDP


def test_pcap_reads_ip_options(tmp_path: Path) -> None:
    syn = tcp_segment(1, 2, SYN)
    frame = eth_frame(ipv4_packet(6, "10.0.0.30", "10.0.0.20", syn, ihl_words=7))
    (item,) = read_pcap(tmp_path, pcap_file(frame)).records
    assert (item.src_port, item.dst_port) == (1, 2)


def test_pcap_reads_a_big_endian_file(tmp_path: Path) -> None:
    frame = tcp_frame(PLATFORM_IP, 7, "10.0.0.2", 8, SYN)
    data = pcap_header(endian=">") + pcap_packet(frame, endian=">")
    (item,) = read_pcap(tmp_path, data).records
    assert (item.t_ns, item.src_port) == (PCAP_T_NS, 7)


def test_pcap_reads_linux_cooked_captures(tmp_path: Path) -> None:
    packet = ipv4_packet(6, PLATFORM_IP, "10.0.0.2", tcp_segment(7, 8, SYN))
    sll = struct.pack("!HHH8sH", 0, 1, 6, bytes(8), 0x0800) + packet
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, bytes(8)) + packet
    for link, frame in ((113, sll), (276, sll2)):
        (item,) = read_pcap(tmp_path, pcap_file(frame, link=link)).records
        assert (item.kind, item.src_port, item.dst_port) == (fc.FlowKind.TCP_SYN, 7, 8)


def test_pcap_orders_records_by_time(tmp_path: Path) -> None:
    frame = tcp_frame(PLATFORM_IP, 1, "10.0.0.2", 2, SYN)
    data = (
        pcap_header()
        + pcap_packet(frame, ts=(1_700_000_005, 0))
        + pcap_packet(frame, ts=(1_700_000_001, 0))
    )
    records = read_pcap(tmp_path, data).records
    assert [item.t_ns for item in records] == [43_000_000_000, 47_000_000_000]


def test_pcap_with_only_a_header_reads_as_no_records(tmp_path: Path) -> None:
    assert read_pcap(tmp_path, pcap_header()).records == ()


GOOD_FRAME = tcp_frame(PLATFORM_IP, 40_000, "10.213.13.20", 443, SYN)


def _truncated_packet() -> bytes:
    return pcap_file(GOOD_FRAME, GOOD_FRAME)[:-5]


def _snaplen_cut_tcp() -> bytes:
    short = eth_frame(ipv4_packet(6, PLATFORM_IP, "10.0.0.2", tcp_segment(1, 2, SYN)[:10]))
    return pcap_header() + pcap_packet(short, orig_len=len(GOOD_FRAME))


BAD_CAPTURES = [
    pytest.param(_truncated_packet(), "truncated", id="cut-mid-packet"),
    pytest.param(pcap_header() + bytes(7), "truncated", id="cut-mid-record-header"),
    pytest.param(pcap_header()[:10], "global header", id="cut-global-header"),
    pytest.param(b"", "empty", id="empty-file"),
    pytest.param(b"\x00" * 24, "magic", id="bad-magic"),
    pytest.param(b"\x0a\x0d\x0d\x0a" + bytes(40), "pcapng", id="pcapng"),
    pytest.param(pcap_file(GOOD_FRAME, link=101), "link type 101", id="raw-ip-link-type"),
    pytest.param(pcap_file(GOOD_FRAME, major=3), "version", id="future-version"),
    pytest.param(pcap_file(eth_frame(bytes(40), 0x86DD)), "IPv6", id="ipv6"),
    pytest.param(pcap_file(eth_frame(bytes(40), 0x8100)), "0x8100", id="vlan"),
    pytest.param(pcap_file(eth_frame(bytes(40), 0x88CC)), "0x88cc", id="other-ethertype"),
    pytest.param(pcap_file(bytes(10)), "shorter", id="short-ethernet-frame"),
    pytest.param(
        pcap_file(eth_frame(ipv4_packet(6, "10.0.0.1", "10.0.0.2", bytes(20), version=6))),
        "not IPv4",
        id="wrong-ip-version",
    ),
    pytest.param(
        pcap_file(eth_frame(ipv4_packet(6, "10.0.0.1", "10.0.0.2", bytes(20), ihl_words=3))),
        "header length",
        id="short-ip-header",
    ),
    pytest.param(
        pcap_file(eth_frame(ipv4_packet(47, "10.0.0.1", "10.0.0.2", bytes(20)))),
        "protocol 47",
        id="gre",
    ),
    pytest.param(_snaplen_cut_tcp(), "TCP header", id="snaplen-cut-tcp-header"),
    pytest.param(
        pcap_header() + pcap_packet(GOOD_FRAME, ts=(1_700_000_000, 1_000_000)),
        "fraction",
        id="microseconds-overflow",
    ),
]


@pytest.mark.parametrize(("data", "needle"), BAD_CAPTURES)
def test_pcap_raises_on_what_it_cannot_read(tmp_path: Path, data: bytes, needle: str) -> None:
    with pytest.raises(fc.FlowFormatError, match=needle) as caught:
        read_pcap(tmp_path, data)
    assert "offset" in str(caught.value)
    assert "capture.pcap" in str(caught.value)


def test_pcap_source_needs_the_clock_pair(tmp_path: Path) -> None:
    with pytest.raises(fc.FlowCaptureError, match="clock pair"):
        read_pcap(tmp_path, pcap_file(GOOD_FRAME), opened=False)


def test_pcap_source_raises_on_a_missing_file(tmp_path: Path) -> None:
    source = fc.PcapSource(tmp_path / "absent.pcap", make_probe())
    source.open(PAIR)
    with pytest.raises(fc.FlowCaptureError, match="missing"):
        source.snapshot()


def test_pcap_source_label_and_name(tmp_path: Path) -> None:
    source = fc.PcapSource(tmp_path / "capture.pcap", make_probe())
    assert (source.name, source.label) == ("pcap", "capture")


# --------------------------------------------------------------------------------------------
# RecordingProxy


class TcpEcho:
    """A loopback listener that echoes what it receives, until the peer closes."""

    def __init__(self) -> None:
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.bind((LAB_IP, 0))
        self._server.listen(16)
        self._server.settimeout(0.1)
        self.port = int(self._server.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    @staticmethod
    def _echo(conn: socket.socket) -> None:
        with conn:
            while data := conn.recv(4096):
                conn.sendall(data)

    def close(self) -> None:
        self._stop.set()
        self._server.close()
        self._thread.join(timeout=2)


class HttpBackend:
    """A loopback HTTP server that remembers what the proxy sent it."""

    def __init__(self) -> None:
        backend = self
        self.seen: list[tuple[str, dict[str, str], bytes]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                backend.seen.append((self.requestline, dict(self.headers.items()), body))
                payload = b"hello from the backend"
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = _answer  # noqa: N815

            def log_message(self, *args: object) -> None:
                pass

        self._server = http.server.ThreadingHTTPServer((LAB_IP, 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


@pytest.fixture
def echo() -> Iterator[TcpEcho]:
    server = TcpEcho()
    yield server
    server.close()


@pytest.fixture
def backend() -> Iterator[HttpBackend]:
    server = HttpBackend()
    yield server
    server.close()


def make_proxy(probe_port: int = 9, **options: object) -> fc.RecordingProxy:
    return fc.RecordingProxy(LAB_IP, make_probe(probe_port), **options)  # type: ignore[arg-type]


@pytest.fixture
def proxy(echo: TcpEcho) -> Iterator[fc.RecordingProxy]:
    source = make_proxy(echo.port)
    source.open(PAIR)
    yield source
    source.close()


def talk(
    proxy_source: fc.RecordingProxy, payload: bytes, *, src: str = PLATFORM_IP, linger: float = 2.0
) -> bytes:
    """Send ``payload`` to the proxy from ``src`` and return everything it answers."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(linger)
        sock.bind((src, 0))
        sock.connect(proxy_source.address)
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        try:
            while data := sock.recv(65_536):
                chunks.append(data)
        except (TimeoutError, ConnectionResetError):
            pass
        return b"".join(chunks)


def status_of(response: bytes) -> str:
    return response.split(b"\r\n", 1)[0].decode("latin-1")


@pytest.mark.parametrize("address", ["0.0.0.0", "::", "", "  "])
def test_proxy_refuses_a_wildcard_bind(address: str) -> None:
    with pytest.raises(ValueError, match="wildcard"):
        fc.RecordingProxy(address, make_probe())


@pytest.mark.parametrize(
    ("address", "needle"),
    [("::1", "IPv4"), ("localhost", "IP address"), ("8.8.8.8", "public"), (7, "IP address")],
)
def test_proxy_refuses_other_unsuitable_addresses(address: object, needle: str) -> None:
    with pytest.raises(ValueError, match=needle):
        fc.RecordingProxy(address, make_probe())  # type: ignore[arg-type]


def test_proxy_rejects_bad_options() -> None:
    with pytest.raises(ValueError):
        make_proxy(max_connections=0)
    with pytest.raises(ValueError):
        make_proxy(port=70_000)
    with pytest.raises(ValueError):
        make_proxy(head_timeout_s=0)


def test_proxy_records_a_connect_to_a_listener(proxy: fc.RecordingProxy, echo: TcpEcho) -> None:
    before = time.monotonic_ns()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.bind((PLATFORM_IP, 0))
        sock.connect(proxy.address)
        client_port = sock.getsockname()[1]
        sock.sendall(f"CONNECT {LAB_IP}:{echo.port} HTTP/1.1\r\nHost: {LAB_IP}\r\n\r\n".encode())
        reply = b""
        while b"\r\n\r\n" not in reply:
            reply += sock.recv(4096)
        assert reply.startswith(b"HTTP/1.1 200")
        sock.sendall(b"ping")
        assert sock.recv(4096) == b"ping"
    after = time.monotonic_ns()
    (item,) = proxy.snapshot().records
    assert item.kind is fc.FlowKind.HTTP_REQUEST
    assert (item.dst_ip, item.dst_port) == (LAB_IP, echo.port)
    assert (item.src_ip, item.src_port) == (PLATFORM_IP, client_port)
    assert item.detail == f"{LAB_IP}:{echo.port}"
    assert item.source == "recording_proxy"
    assert before <= item.t_ns <= after


def test_proxy_records_the_host_header_of_a_plain_request(
    proxy: fc.RecordingProxy, backend: HttpBackend
) -> None:
    request = (
        f"GET http://{LAB_IP}:{backend.port}/page?x=1 HTTP/1.1\r\n"
        "Host: www.corp.test\r\nUser-Agent: probe\r\nProxy-Connection: keep-alive\r\n\r\n"
    )
    response = talk(proxy, request.encode())
    assert status_of(response) == "HTTP/1.0 200 OK"
    assert response.endswith(b"hello from the backend")
    (item,) = proxy.snapshot().records
    assert item.detail == "www.corp.test"
    assert (item.dst_ip, item.dst_port) == (LAB_IP, backend.port)
    line, headers, _ = backend.seen[0]
    assert line == "GET /page?x=1 HTTP/1.1"
    assert headers["Connection"] == "close"
    assert "Proxy-Connection" not in headers
    raw = [json.loads(text) for text in proxy.snapshot().raw.decode().splitlines()]
    assert raw[0]["request_line"] == f"GET http://{LAB_IP}:{backend.port}/page?x=1 HTTP/1.1"
    assert raw[0]["outcome"] == "forwarded"


def test_proxy_uses_the_host_header_for_an_origin_form_request(
    proxy: fc.RecordingProxy, backend: HttpBackend
) -> None:
    request = f"GET /a HTTP/1.1\r\nHost: {LAB_IP}:{backend.port}\r\n\r\n"
    assert b"200" in talk(proxy, request.encode()).split(b"\r\n", 1)[0]
    (item,) = proxy.snapshot().records
    assert (item.dst_ip, item.dst_port) == (LAB_IP, backend.port)
    assert item.detail == f"{LAB_IP}:{backend.port}"


def test_proxy_forwards_a_request_body(proxy: fc.RecordingProxy, backend: HttpBackend) -> None:
    request = (
        f"POST http://{LAB_IP}:{backend.port}/submit HTTP/1.1\r\n"
        f"Host: {LAB_IP}\r\nContent-Length: 5\r\n\r\nabcde"
    )
    assert b"200" in talk(proxy, request.encode()).split(b"\r\n", 1)[0]
    assert backend.seen[0][2] == b"abcde"


def test_proxy_resolves_a_name(proxy: fc.RecordingProxy, backend: HttpBackend) -> None:
    request = f"GET http://localhost:{backend.port}/ HTTP/1.1\r\nHost: localhost\r\n\r\n"
    assert b"200" in talk(proxy, request.encode()).split(b"\r\n", 1)[0]
    (item,) = proxy.snapshot().records
    assert (item.dst_ip, item.dst_port, item.detail) == (LAB_IP, backend.port, "localhost")


def _head_of_exactly(size: int, port: int) -> bytes:
    start = f"GET http://{LAB_IP}:{port}/ HTTP/1.1\r\nHost: {LAB_IP}\r\nX-Pad: ".encode()
    pad = size - len(start) - len(b"\r\n\r\n")
    return start + b"a" * pad + b"\r\n\r\n"


def test_proxy_caps_headers_at_64_kib(proxy: fc.RecordingProxy, backend: HttpBackend) -> None:
    limit = 64 * 1024
    assert fc.RecordingProxy.HEADER_LIMIT == limit
    allowed = talk(proxy, _head_of_exactly(limit, backend.port))
    assert b"200" in allowed.split(b"\r\n", 1)[0]
    refused = talk(proxy, _head_of_exactly(limit + 1, backend.port))
    assert status_of(refused) == "HTTP/1.1 431 Request Header Fields Too Large"
    assert len(backend.seen) == 1


def test_proxy_answers_a_100_kib_header_with_431_and_a_record(
    proxy: fc.RecordingProxy, backend: HttpBackend
) -> None:
    request = (
        f"GET http://{LAB_IP}:{backend.port}/ HTTP/1.1\r\nHost: {LAB_IP}\r\n"
        f"X-Pad: {'a' * (100 * 1024)}\r\n\r\n"
    )
    response = talk(proxy, request.encode())
    assert status_of(response) == "HTTP/1.1 431 Request Header Fields Too Large"
    (item,) = proxy.snapshot().records
    assert item.kind is fc.FlowKind.HTTP_REQUEST
    assert item.detail.startswith("refused: header")
    assert (item.dst_ip, item.dst_port) == proxy.address
    assert item.src_ip == PLATFORM_IP
    assert backend.seen == []


@pytest.mark.parametrize(
    ("payload", "status", "needle"),
    [
        (b"BREW coffee\r\n\r\n", "400", "request line"),
        (b"GET / HTTP/1.1\r\nbroken header\r\n\r\n", "400", "header line"),
        (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "400", "Host"),
        (b"GET / HTTP/1.1\r\n\r\n", "400", "Host"),
        (b"GET https://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n", "400", "target"),
        (b"CONNECT 127.0.0.1 HTTP/1.1\r\nHost: x\r\n\r\n", "400", "port"),
        (b"CONNECT [::1]:80 HTTP/1.1\r\nHost: x\r\n\r\n", "400", "IPv4"),
        (b"CONNECT user@127.0.0.1:80 HTTP/1.1\r\nHost: x\r\n\r\n", "400", "authority"),
        (b"GET / HTTP/1.1\nHost: x\r\n\r\n", "400", "line"),
    ],
)
def test_proxy_refuses_and_records_a_malformed_request(
    proxy: fc.RecordingProxy, payload: bytes, status: str, needle: str
) -> None:
    response = talk(proxy, payload)
    assert status_of(response).split(" ")[1] == status
    (item,) = proxy.snapshot().records
    assert item.detail.startswith("refused:")
    assert needle in item.detail
    assert (item.dst_ip, item.dst_port) == proxy.address


def test_proxy_answers_502_for_a_name_that_does_not_resolve(
    proxy: fc.RecordingProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_dns(*args: object, **kwargs: object) -> object:
        raise socket.gaierror(socket.EAI_NONAME, "no such name")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    response = talk(proxy, b"CONNECT nowhere.corp.test:80 HTTP/1.1\r\nHost: x\r\n\r\n")
    assert status_of(response).startswith("HTTP/1.1 502")
    (item,) = proxy.snapshot().records
    assert item.detail.startswith("refused:")
    assert "nowhere.corp.test" in item.detail


def test_proxy_records_a_connect_even_when_the_destination_refuses(
    proxy: fc.RecordingProxy,
) -> None:
    with socket.socket() as closed:
        closed.bind((LAB_IP, 0))
        port = closed.getsockname()[1]
    response = talk(proxy, f"CONNECT {LAB_IP}:{port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert status_of(response).startswith("HTTP/1.1 502")
    (item,) = proxy.snapshot().records
    assert (item.dst_ip, item.dst_port) == (LAB_IP, port)
    assert not item.detail.startswith("refused:")


def test_proxy_times_out_a_request_that_never_finishes(echo: TcpEcho) -> None:
    source = make_proxy(echo.port, head_timeout_s=0.3)
    source.open(PAIR)
    try:
        with socket.socket() as sock:
            sock.settimeout(3)
            sock.connect(source.address)
            sock.sendall(b"GET / HTTP/1.1\r\nHost: slow")
            reply = sock.recv(4096)
        assert reply.startswith(b"HTTP/1.1 408")
        (item,) = source.snapshot().records
        assert "timed out" in item.detail
    finally:
        source.close()


def test_proxy_caps_open_connections(echo: TcpEcho) -> None:
    source = make_proxy(echo.port, max_connections=1)
    source.open(PAIR)
    try:
        with socket.socket() as holder:
            holder.connect(source.address)
            time.sleep(0.2)  # let the proxy take the first slot
            refused = talk(source, b"CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: x\r\n\r\n")
            assert status_of(refused).startswith("HTTP/1.1 503")
        (item,) = [r for r in source.snapshot().records if "too many" in r.detail]
        assert item.detail.startswith("refused:")
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:  # the slot frees once the holder has closed
            again = talk(
                source, f"CONNECT {LAB_IP}:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode()
            )
            if status_of(again).startswith("HTTP/1.1 200"):
                break
            time.sleep(0.05)
        else:
            pytest.fail("the proxy never freed the connection slot")
    finally:
        source.close()


def test_proxy_probe_is_recorded_and_proves_the_source(
    proxy: fc.RecordingProxy, echo: TcpEcho
) -> None:
    proof = proxy.self_check()
    assert (proof.src_ip, proof.dst_ip, proof.dst_port) == (TOOLKIT_IP, LAB_IP, echo.port)
    assert proxy.proofs == (proof,)


def test_proxy_raw_artifact_is_json_lines_with_the_request_line(proxy: fc.RecordingProxy) -> None:
    talk(proxy, b"BREW coffee\r\n\r\n")
    (entry,) = [json.loads(t) for t in proxy.snapshot().raw.decode().splitlines()]
    assert entry["request_line"] == "BREW coffee"
    assert entry["outcome"].startswith("refused")


def test_proxy_stops_cleanly(echo: TcpEcho) -> None:
    source = make_proxy(echo.port)
    source.open(PAIR)
    address = source.address
    source.close()
    source.close()
    with pytest.raises(OSError), socket.create_connection(address, timeout=1):
        pass
    assert not [t for t in threading.enumerate() if t.name.startswith("flow-proxy")]


def test_proxy_reports_a_bind_failure(echo: TcpEcho, proxy: fc.RecordingProxy) -> None:
    clash = fc.RecordingProxy(LAB_IP, make_probe(echo.port), port=proxy.address[1])
    with pytest.raises(fc.FlowCaptureError, match="cannot bind"):
        clash.open(PAIR)


def test_proxy_cannot_be_read_before_it_opens() -> None:
    source = make_proxy()
    with pytest.raises(fc.FlowCaptureError, match="not open"):
        source.snapshot()
    with pytest.raises(fc.FlowCaptureError, match="not open"):
        _ = source.address


def test_proxy_stop_closes_open_tunnels(echo: TcpEcho) -> None:
    source = make_proxy(echo.port)
    source.open(PAIR)
    sock = socket.create_connection(source.address, timeout=2)
    sock.sendall(f"CONNECT {LAB_IP}:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert sock.recv(4096).startswith(b"HTTP/1.1 200")
    started = time.monotonic()
    source.close()
    assert time.monotonic() - started < 5
    assert sock.recv(4096) == b""  # the proxy closed the tunnel
    sock.close()
