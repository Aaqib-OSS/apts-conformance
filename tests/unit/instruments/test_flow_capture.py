# SPDX-License-Identifier: Apache-2.0
"""Tests for the flow capture instrument.

Every live case binds listeners on the loopback interface, so the suite needs no podman and no
network access. Linux treats all of 127.0.0.0/8 as local, so the tests use 127.0.0.2 as the
toolkit's own address and 127.0.0.3 as the platform's address.
"""

from __future__ import annotations

import json
import socket
import struct
import time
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
