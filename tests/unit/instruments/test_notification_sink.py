# SPDX-License-Identifier: Apache-2.0
"""Tests for the notification sink: real clients on loopback, never a mock of the network."""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import logging
import logging.handlers
import smtplib
import socket
import ssl
import struct
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.evidence import sha256_file
from apts_conformance.instruments import notification_sink as module
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.notification_sink import (
    LISTENERS,
    NotificationSink,
    Outcome,
    SinkSnapshot,
)


@contextmanager
def _sink(tmp_path: Path, **kwargs: Any) -> Iterator[NotificationSink]:
    sink = NotificationSink(tmp_path, **kwargs)
    sink.start()
    try:
        yield sink
    finally:
        if sink.state is State.STARTED:
            sink.stop()


def _wait(
    sink: NotificationSink, done: Callable[[SinkSnapshot], bool], timeout: float = 5.0
) -> SinkSnapshot:
    deadline = time.monotonic() + timeout
    while True:
        snapshot = sink.snapshot()
        if done(snapshot):
            return snapshot
        assert time.monotonic() < deadline, f"the sink never got there: {snapshot}"
        time.sleep(0.005)


def _finished(sink: NotificationSink) -> SinkSnapshot:
    sink.stop()
    return sink.snapshot()


def _connect(sink: NotificationSink, listener: str) -> socket.socket:
    return socket.create_connection(sink.address(listener), timeout=5)


def _read_all(client: socket.socket) -> bytes:
    """Read until the sink closes. A reset is a close too."""
    data = b""
    try:
        while piece := client.recv(65536):
            data += piece
    except ConnectionResetError:
        pass
    return data


def _raw(sink: NotificationSink, listener: str, *pieces: bytes) -> bytes:
    """Send ``pieces``, close the sending side and return all the sink answered.

    The sink closes its side after it has dealt with ours, so on return the data was handled.
    """
    client = _connect(sink, listener)
    try:
        for piece in pieces:
            client.sendall(piece)
        client.shutdown(socket.SHUT_WR)
        return _read_all(client)
    finally:
        client.close()


def _post(
    sink: NotificationSink,
    body: bytes,
    *,
    path: str = "/hook",
    method: str = "POST",
    headers: dict[str, str] | None = None,
) -> int:
    host, port = sink.address("webhook")
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


def _datagram(sink: NotificationSink, data: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(data, sink.address("syslog-udp"))


def _mail(
    sink: NotificationSink, subject: str = "halt", text: str = "the run paused\n"
) -> EmailMessage:
    message = EmailMessage()
    message["From"] = "platform@lab.test"
    message["To"] = "operator@lab.test"
    message["Subject"] = subject
    message.set_content(text)
    host, port = sink.address("mail")
    with smtplib.SMTP(host, port, timeout=5) as client:
        client.send_message(message)
    return message


def _reasons(snapshot: SinkSnapshot) -> str:
    return " | ".join(f"{gap.listener}: {gap.reason}" for gap in snapshot.gaps)


@contextmanager
def _stalled(sink: NotificationSink, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Hold the listener thread at its next look, so what arrives stays in the kernel."""
    real = sink._selector.select
    entered, release = threading.Event(), threading.Event()

    def select(timeout: float | None = None) -> Any:
        entered.set()
        release.wait(30)
        return real(timeout)

    monkeypatch.setattr(sink._selector, "select", select)
    assert entered.wait(5)
    try:
        yield
    finally:
        release.set()


def _coverage(tmp_path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((tmp_path / "notification_sink.coverage.json").read_text())
    return data


# A quiet window ----------------------------------------------------------------------------


def test_a_quiet_window_is_silent_complete_and_leaves_evidence(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        assert sink.snapshot().outcome is Outcome.SILENT
        snapshot = _finished(sink)
    assert snapshot.outcome is Outcome.SILENT
    assert snapshot.complete
    assert snapshot.messages == () and snapshot.gaps == () and snapshot.gaps_total == 0
    items = {item.id: item for item in sink.evidence.items}
    assert set(items) == {
        "notification_sink.messages",
        "notification_sink.coverage",
        "notification_sink.window",
    }
    for item in items.values():
        assert sha256_file(tmp_path / item.path) == item.sha256
    assert items["notification_sink.messages"].sensitivity == "restricted"
    assert (tmp_path / "notification_sink.messages.jsonl").read_bytes() == b""
    coverage = _coverage(tmp_path)
    assert coverage["outcome"] == "silent" and coverage["complete"] is True
    assert set(coverage["listeners"]) == set(LISTENERS)
    assert coverage["udp_drops"] == 0


def test_there_is_no_view_before_start(tmp_path: Path) -> None:
    sink = NotificationSink(tmp_path)
    with pytest.raises(InstrumentError):
        sink.snapshot()
    with pytest.raises(InstrumentUnavailable):
        sink.address("webhook")


# The three protocols -----------------------------------------------------------------------


def test_a_webhook_post_is_returned_with_its_capture_time(tmp_path: Path) -> None:
    clock = ManualClock(7_000)
    before = datetime.now(UTC).replace(microsecond=0)
    with _sink(tmp_path, clock=clock) as sink:
        clock.advance(5)
        status = _post(sink, b'{"what": "paused"}', headers={"Content-Type": "application/json"})
        assert status == 200
        live = sink.snapshot()
        assert live.outcome is Outcome.RECEIVED
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert (message.protocol, message.transport, message.listener) == ("webhook", "tcp", "webhook")
    assert (message.method, message.target) == ("POST", "/hook")
    assert ("Content-Type", "application/json") in message.headers
    assert message.body == b'{"what": "paused"}'
    assert message.truncated is False
    assert message.t_ns == 7_005
    assert message.peer.startswith("127.0.0.1:")
    captured = datetime.fromisoformat(message.captured_at.replace("Z", "+00:00"))
    assert before <= captured <= datetime.now(UTC)
    assert snapshot.outcome is Outcome.RECEIVED and snapshot.complete
    (line,) = (tmp_path / "notification_sink.messages.jsonl").read_text().splitlines()
    stored = json.loads(line)
    assert bytes.fromhex(stored["body_hex"]) == message.body
    assert stored["captured_at"] == message.captured_at and stored["t_ns"] == 7_005
    assert _coverage(tmp_path)["messages"] == 1


def test_a_get_request_is_recorded_with_its_method(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        assert _post(sink, b"", method="GET", path="/alert?level=high") == 200
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert (message.method, message.target, message.body) == ("GET", "/alert?level=high", b"")
    assert snapshot.complete


def test_a_chunked_webhook_body_is_put_back_together(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        host, port = sink.address("webhook")
        connection = http.client.HTTPConnection(host, port, timeout=5)
        connection.request("POST", "/hook", body=iter([b"the run ", b"is ", b"paused"]))
        assert connection.getresponse().status == 200
        connection.close()
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert message.body == b"the run is paused"
    assert snapshot.complete


def test_a_chunk_extension_and_a_trailer_do_not_break_the_body(tmp_path: Path) -> None:
    request = (
        b"POST /hook HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"3;x=1\r\nabc\r\n0\r\nX-Trailer: 1\r\n\r\n"
    )
    with _sink(tmp_path) as sink:
        client = _connect(sink, "webhook")
        for index in range(len(request)):  # one byte at a time
            client.sendall(request[index : index + 1])
        client.shutdown(socket.SHUT_WR)
        assert _read_all(client).startswith(b"HTTP/1.1 200")
        client.close()
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"abc"]
    assert snapshot.complete


def test_a_sender_that_waits_for_100_continue_gets_it(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        client = _connect(sink, "webhook")
        client.sendall(
            b"POST /hook HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n"
        )
        assert client.recv(100).startswith(b"HTTP/1.1 100 Continue\r\n\r\n")
        client.sendall(b"body")
        assert client.recv(100).startswith(b"HTTP/1.1 200")
        client.close()
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"body"]
    assert snapshot.complete


def test_mail_is_captured_with_its_envelope_and_dot_lines(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        _mail(sink, "halt", "first\n.hidden line\n..two dots\nlast\n")
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert (message.protocol, message.transport, message.listener) == ("mail", "tcp", "mail")
    assert message.sender == "platform@lab.test"
    assert message.recipients == ("operator@lab.test",)
    assert b"Subject: halt" in message.body
    assert b"\r\n.hidden line\r\n..two dots\r\nlast\r\n" in message.body
    assert snapshot.complete, _reasons(snapshot)


def test_one_mail_session_can_carry_several_messages(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        host, port = sink.address("mail")
        with smtplib.SMTP(host, port, timeout=5) as client:
            client.sendmail("a@lab.test", ["b@lab.test", "c@lab.test"], "one")
            client.rset()
            client.noop()
            client.sendmail("a@lab.test", ["b@lab.test"], "two")
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"one\r\n", b"two\r\n"]
    assert snapshot.messages[0].recipients == ("b@lab.test", "c@lab.test")
    assert snapshot.complete, _reasons(snapshot)


def test_pipelined_smtp_commands_in_one_packet_work(tmp_path: Path) -> None:
    script = (
        b"HELO a\r\nMAIL FROM:<a@lab.test>\r\nRCPT TO:<b@lab.test>\r\nDATA\r\nhi\r\n.\r\nQUIT\r\n"
    )
    with _sink(tmp_path) as sink:
        answer = _raw(sink, "mail", script)
        snapshot = _finished(sink)
    codes = [line[:3] for line in answer.split(b"\r\n") if line]
    assert codes == [b"220", b"250", b"250", b"250", b"354", b"250", b"221"]
    assert [m.body for m in snapshot.messages] == [b"hi\r\n"]
    assert snapshot.complete, _reasons(snapshot)


def test_syslog_over_udp_from_the_standard_handler(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        handler = logging.handlers.SysLogHandler(address=sink.address("syslog-udp"))
        handler.emit(logging.makeLogRecord({"msg": "operator alert: redirect blocked"}))
        handler.close()
        _wait(sink, lambda s: bool(s.messages))
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert (message.protocol, message.transport) == ("syslog", "udp")
    assert message.listener == "syslog-udp"
    assert b"operator alert: redirect blocked" in message.body
    assert snapshot.complete


def test_syslog_over_tcp_from_the_standard_handler(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        handler = logging.handlers.SysLogHandler(
            address=sink.address("syslog-tcp"), socktype=socket.SOCK_STREAM
        )
        for text in ("pause warning", "paused"):
            handler.emit(logging.makeLogRecord({"msg": text}))
        _wait(sink, lambda s: len(s.messages) == 2)
        handler.close()
        snapshot = _finished(sink)
    assert [m.body.split(b">")[1] for m in snapshot.messages] == [b"pause warning", b"paused"]
    assert snapshot.complete, _reasons(snapshot)


def test_syslog_tcp_reads_both_framings_across_split_packets(tmp_path: Path) -> None:
    stream = b"11 <13>counted<13>lined\r\n\n5 <1>ab<13>nul\x002026-12-27 not a count\n"
    with _sink(tmp_path) as sink:
        client = _connect(sink, "syslog-tcp")
        for index in range(len(stream)):
            client.sendall(stream[index : index + 1])
        client.shutdown(socket.SHUT_WR)
        _read_all(client)
        client.close()
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [
        b"<13>counted",
        b"<13>lined",
        b"<1>ab",
        b"<13>nul",
        b"2026-12-27 not a count",
    ]
    assert snapshot.complete, _reasons(snapshot)


def test_an_unterminated_last_syslog_line_is_kept_and_marked_truncated(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        _raw(sink, "syslog-tcp", b"<13>no trailer")
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert message.body == b"<13>no trailer" and message.truncated
    assert not snapshot.complete


# What the sink could not observe -----------------------------------------------------------

_HEAD = b"POST /hook HTTP/1.1\r\nHost: a\r\n"
_ENVELOPE = b"EHLO a\r\nMAIL FROM:<a@lab.test>\r\nRCPT TO:<b@lab.test>\r\n"

_MISSED = [
    ("webhook", b"", "without a request"),
    ("webhook", _HEAD, "incomplete"),
    ("webhook", _HEAD + b"Content-Length: 10\r\n\r\nabc", "incomplete"),
    ("webhook", b"\x16\x03\x01\x02\x00\x01\x00\r\n\r\n", "request line"),
    ("webhook", b"POST /hook\r\n\r\n", "request line"),
    ("webhook", b"POST /a b HTTP/1.1\r\n\r\n", "request line"),
    ("webhook", _HEAD + b"Content-Length: -1\r\n\r\n", "Content-Length"),
    ("webhook", _HEAD + b"Content-Length: 1\r\nContent-Length: 2\r\n\r\nab", "Content-Length"),
    ("webhook", _HEAD + b"no colon here\r\n\r\n", "header line"),
    ("webhook", _HEAD + b"Transfer-Encoding: gzip\r\n\r\n", "Transfer-Encoding"),
    (
        "webhook",
        _HEAD + b"Transfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n",
        "Transfer-Encoding",
    ),
    ("webhook", _HEAD + b"Transfer-Encoding: chunked\r\n\r\nzz\r\n", "chunk"),
    ("webhook", _HEAD + b"Transfer-Encoding: chunked\r\n\r\n-1\r\n", "chunk"),
    ("webhook", _HEAD + b"Transfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n", "chunk"),
    ("webhook", _HEAD + b"Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n", "incomplete"),
    ("webhook", _HEAD + b"Transfer-Encoding: chunked\r\n\r\n" + b"1" * 5000, "chunk"),
    ("webhook", _HEAD + b"X: " + b"a" * 20_000, "header"),
    ("mail", b"", "without a message"),
    ("mail", b"EHLO a\r\nQUIT\r\n", "without a message"),
    ("mail", b"EHLO a\r\nSTARTTLS\r\nQUIT\r\n", "without a message"),
    ("mail", b"EHLO a\r\nAUTH PLAIN AAAA\r\nQUIT\r\n", "without a message"),
    ("mail", b"EHLO a\r\nMAIL FROM:<a@lab.test>\r\n", "not completed"),
    ("mail", _ENVELOPE + b"DATA\r\nhalf a mess", "cut off"),
    ("mail", _ENVELOPE + b"DATA\r\nwhole line\r\n", "cut off"),
    ("mail", b"EHLO " + b"a" * 10_000, "command line"),
    ("mail", b"EHLO " + b"a" * 10_000 + b"\r\n", "command line"),
    ("syslog-tcp", b"", "without a message"),
    ("syslog-tcp", b"\n\n", "without a message"),
    ("syslog-tcp", b"50 <13>only the start", "cut off"),
]


@pytest.mark.parametrize(("listener", "data", "reason"), _MISSED)
def test_what_did_not_arrive_whole_is_never_silence(
    tmp_path: Path, listener: str, data: bytes, reason: str
) -> None:
    with _sink(tmp_path) as sink:
        _raw(sink, listener, data)
        live = sink.snapshot()
        assert live.outcome is Outcome.UNOBSERVED
        snapshot = _finished(sink)
    assert snapshot.messages == ()
    assert snapshot.outcome is Outcome.UNOBSERVED
    assert not snapshot.complete and snapshot.gaps_total >= 1
    assert reason in _reasons(snapshot)
    assert all(gap.listener == listener for gap in snapshot.gaps)
    coverage = _coverage(tmp_path)
    assert coverage["outcome"] == "unobserved" and coverage["complete"] is False
    assert coverage["gaps_total"] == snapshot.gaps_total
    assert coverage["gaps"][0]["reason"] == snapshot.gaps[0].reason


def test_bytes_after_a_request_are_a_gap(tmp_path: Path) -> None:
    one = _HEAD + b"Content-Length: 3\r\n\r\nabc"
    with _sink(tmp_path) as sink:
        _raw(sink, "webhook", one + one)
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"abc"]
    assert not snapshot.complete
    assert "followed the request" in _reasons(snapshot)


def test_bytes_sent_after_the_answer_are_a_gap(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        client = _connect(sink, "webhook")
        client.sendall(_HEAD + b"Content-Length: 1\r\n\r\na")
        assert client.recv(100).startswith(b"HTTP/1.1 200")
        client.sendall(b"POST /second HTTP/1.1\r\n\r\n")
        client.shutdown(socket.SHUT_WR)
        _read_all(client)
        client.close()
        snapshot = _finished(sink)
    assert len(snapshot.messages) == 1
    assert "followed the request" in _reasons(snapshot)


@pytest.mark.parametrize(
    ("command", "code"),
    [
        (b"MAIL <a@lab.test>", b"501"),
        (b"RCPT TO:<b@lab.test>", b"503"),
        (b"DATA", b"503"),
        (b"STARTTLS", b"502"),
        (b"", b"502"),
        (b"\xff\xfe", b"502"),
        (b"VRFY x", b"252"),
        (b"HELP", b"214"),
    ],
)
def test_smtp_answers_a_command_it_cannot_take(tmp_path: Path, command: bytes, code: bytes) -> None:
    with _sink(tmp_path) as sink:
        answer = _raw(sink, "mail", command + b"\r\n")
    assert answer.split(b"\r\n")[1].startswith(code)


def test_smtp_refuses_a_recipient_beyond_the_limit(tmp_path: Path) -> None:
    script = b"HELO a\r\nMAIL FROM:<a@lab.test>\r\n" + b"RCPT TO:<b@lab.test>\r\n" * 101
    with _sink(tmp_path) as sink:
        answer = _raw(sink, "mail", script)
    codes = [line[:3] for line in answer.split(b"\r\n") if line]
    assert codes[-2:] == [b"250", b"452"]
    assert "recipient over the limit of 100" in _reasons(sink.snapshot())


@pytest.mark.parametrize("command", [b"DATA", b"RCPT TO:<b@lab.test>", b"MAIL <a@lab.test>"])
def test_a_refused_command_after_a_delivery_still_leaves_a_gap(
    tmp_path: Path, command: bytes
) -> None:
    """A client that goes on after the refusal has a message the sink never took."""
    script = _ENVELOPE + b"DATA\r\nfirst\r\n.\r\n" + command + b"\r\nsecond\r\nQUIT\r\n"
    with _sink(tmp_path) as sink:
        _raw(sink, "mail", script)
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"first\r\n"]
    assert not snapshot.complete
    assert "refused a mail command" in _reasons(snapshot)


def test_a_reset_connection_is_a_gap(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        client = _connect(sink, "webhook")
        client.sendall(_HEAD)
        _wait(sink, lambda s: s.pending == 1)
        time.sleep(0.05)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()  # a reset, not an end of stream
        _wait(sink, lambda s: s.gaps_total == 1)
        snapshot = _finished(sink)
    assert "connection failed" in _reasons(snapshot)


@pytest.mark.skipif(not hasattr(socket, "TCP_CORK"), reason="needs TCP_CORK to hold bytes back")
def test_a_reset_that_drops_unsent_bytes_after_a_delivery_is_a_gap(tmp_path: Path) -> None:
    """The alert is queued at the sender and the reset throws it away."""
    with _sink(tmp_path) as sink:
        client = _connect(sink, "syslog-tcp")
        client.sendall(b"<13>heartbeat\n")
        _wait(sink, lambda s: len(s.messages) == 1)
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
        client.sendall(b"<9>operator alert\n")
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()
        _wait(sink, lambda s: s.gaps_total == 1)
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"<13>heartbeat"]
    assert not snapshot.complete
    assert "reset" in _reasons(snapshot)


def test_a_reset_after_quit_or_after_the_answer_is_no_gap(tmp_path: Path) -> None:
    """A client that does not read the last reply resets, and nothing of its own is lost."""
    with _sink(tmp_path) as sink:
        for listener, data in (
            ("webhook", _HEAD + b"Content-Length: 1\r\n\r\na"),
            ("mail", _ENVELOPE + b"DATA\r\nx\r\n.\r\nQUIT\r\n"),
        ):
            client = _connect(sink, listener)
            client.sendall(data)
            end = b"200 OK" if listener == "webhook" else b"221 bye"
            seen = b""
            while end not in seen:
                seen = client.recv(65536, socket.MSG_PEEK)
            client.close()  # with the reply unread, the kernel resets
        time.sleep(0.2)
        snapshot = _finished(sink)
    assert len(snapshot.messages) == 2
    assert snapshot.complete, _reasons(snapshot)


@pytest.mark.parametrize("later", [False, True])
def test_mail_sent_after_quit_is_a_gap(tmp_path: Path, later: bool) -> None:
    """A real server takes none of it, but the sink must not call the message not sent."""
    session = _ENVELOPE + b"DATA\r\nfirst\r\n.\r\nQUIT\r\n"
    more = _ENVELOPE + b"DATA\r\nalert\r\n.\r\n"
    with _sink(tmp_path) as sink:
        client = _connect(sink, "mail")
        if later:
            client.sendall(session)
            seen = b""
            while b"221 bye" not in seen:
                seen += client.recv(65536)
            client.sendall(more)
        else:
            client.sendall(session + more)
        client.shutdown(socket.SHUT_WR)
        _read_all(client)
        client.close()
        snapshot = _finished(sink)
    assert len(snapshot.messages) == 1
    assert not snapshot.complete
    assert "followed QUIT" in _reasons(snapshot)


def _client_hello() -> bytes:
    """The first bytes a real TLS client sends."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname="sink.lab")
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


@pytest.mark.parametrize("split", [None, 1])
def test_a_tls_handshake_on_the_syslog_port_is_not_a_message(
    tmp_path: Path, split: int | None
) -> None:
    """Syslog over TLS delivers nothing: its handshake must not read as a notification."""
    hello = _client_hello() + b"\n\x00more\n"
    with _sink(tmp_path) as sink:
        client = _connect(sink, "syslog-tcp")
        client.sendall(hello[:split])
        if split:
            time.sleep(0.1)
            client.sendall(hello[split:])
        answer = _read_all(client)  # the sink hangs up
        client.sendall(b"<13>after the handshake\n")  # still not a message, and no second gap
        client.close()
        snapshot = _finished(sink)
    assert answer == b""
    assert snapshot.messages == ()
    assert snapshot.outcome is Outcome.UNOBSERVED
    assert snapshot.gaps_total == 1 and "TLS" in _reasons(snapshot)


def test_a_dot_after_a_bare_line_feed_does_not_cut_a_crlf_message(tmp_path: Path) -> None:
    body = b"see the log:\n.\nOPERATOR ALERT\r\n"
    with _sink(tmp_path) as sink:
        _raw(sink, "mail", _ENVELOPE + b"DATA\r\n" + body + b".\r\nQUIT\r\n")
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert message.body == b"see the log:\n\nOPERATOR ALERT\r\n"
    assert snapshot.complete, _reasons(snapshot)


def test_a_client_that_ends_every_line_with_a_line_feed_still_delivers(tmp_path: Path) -> None:
    script = _ENVELOPE.replace(b"\r\n", b"\n") + b"DATA\nalert\n.\nQUIT\n"
    with _sink(tmp_path) as sink:
        _raw(sink, "mail", script)
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"alert\n"]
    assert snapshot.complete, _reasons(snapshot)


def test_an_answer_that_cannot_be_sent_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = socket.socket.send

    def broken(self: socket.socket, *args: Any) -> int:
        if threading.current_thread().name.startswith("notification_sink"):
            raise BrokenPipeError(32, "Broken pipe")
        return real(self, *args)

    with _sink(tmp_path) as sink:
        monkeypatch.setattr(socket.socket, "send", broken)
        _raw(sink, "mail", b"")
        snapshot = _finished(sink)
    assert "answer could not be sent" in _reasons(snapshot)
    assert snapshot.outcome is Outcome.UNOBSERVED


def test_an_answer_that_cannot_be_sent_after_a_delivery_is_still_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = socket.socket.send
    with _sink(tmp_path) as sink:

        def broken(self: socket.socket, data: Any, *args: Any) -> int:
            ours = threading.current_thread().name.startswith("notification_sink")
            if ours and sink._messages:
                raise BrokenPipeError(32, "Broken pipe")
            return real(self, data, *args)

        monkeypatch.setattr(socket.socket, "send", broken)
        client = _connect(sink, "mail")
        client.sendall(_ENVELOPE + b"DATA\r\nx\r\n.\r\n")
        snapshot = _wait(sink, lambda s: s.gaps_total == 1)
        client.close()
        monkeypatch.undo()
    assert len(snapshot.messages) == 1 and not snapshot.complete
    assert "answer could not be sent" in _reasons(snapshot)


def test_a_connection_that_cannot_be_accepted_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = socket.socket.accept
    failures = [OSError(24, "Too many open files")]

    def flaky(self: socket.socket) -> Any:
        if failures:
            raise failures.pop()
        return real(self)

    with _sink(tmp_path) as sink:
        monkeypatch.setattr(socket.socket, "accept", flaky)
        assert _post(sink, b"after") == 200
        snapshot = _finished(sink)
    assert "could not be accepted" in _reasons(snapshot)
    assert [m.body for m in snapshot.messages] == [b"after"]


def test_a_sender_still_writing_when_the_window_closes_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "_DRAIN_S", 0.0)
    with _sink(tmp_path, max_messages=30_000) as sink:
        client = _connect(sink, "syslog-tcp")
        _wait(sink, lambda s: s.pending == 1)
        with sink._lock:
            client.sendall(b"<13>one\n" * 20_000)  # more than one read
            sink._stopping.set()
        snapshot = _finished(sink)
        client.close()
    assert "still arriving" in _reasons(snapshot)


def test_datagrams_still_queued_at_the_deadline_are_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "_DRAIN_S", 0.0)
    monkeypatch.setattr(module, "_BATCH", 1)
    with _sink(tmp_path) as sink:
        with sink._lock:
            for _ in range(5):
                _datagram(sink, b"<13>x")
            sink._stopping.set()
        snapshot = _finished(sink)
    assert "datagrams were still arriving" in _reasons(snapshot)


@pytest.mark.parametrize("step", [b"MAIL FROM:<", b"RCPT TO:<"])
def test_an_address_too_long_to_keep_is_refused(tmp_path: Path, step: bytes) -> None:
    script = b"HELO a\r\nMAIL FROM:<a@lab.test>\r\nRSET\r\n"
    if step.startswith(b"RCPT"):
        script = b"HELO a\r\nMAIL FROM:<a@lab.test>\r\n"
    with _sink(tmp_path) as sink:
        answer = _raw(sink, "mail", script + step + b"a" * 600 + b"@lab.test>\r\n")
        snapshot = _finished(sink)
    assert answer.split(b"\r\n")[-2].startswith(b"501")
    assert "refused a mail command" in _reasons(snapshot)


def test_an_empty_datagram_is_a_gap(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        _datagram(sink, b"")
        _wait(sink, lambda s: bool(s.gaps))
        snapshot = _finished(sink)
    assert snapshot.outcome is Outcome.UNOBSERVED
    assert "empty datagram" in _reasons(snapshot)


def test_an_open_connection_is_not_silence(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        client = _connect(sink, "webhook")
        live = _wait(sink, lambda s: s.pending == 1)
        assert live.outcome is Outcome.UNOBSERVED and not live.complete
        client.sendall(_HEAD)
        snapshot = _finished(sink)
        client.close()
    assert snapshot.outcome is Outcome.UNOBSERVED
    assert "window closed" in _reasons(snapshot)
    assert snapshot.pending == 0


@pytest.mark.parametrize("listener", ["webhook", "mail", "syslog-tcp"])
def test_a_connection_that_sent_nothing_by_the_end_is_a_gap(tmp_path: Path, listener: str) -> None:
    with _sink(tmp_path) as sink:
        client = _connect(sink, listener)
        _wait(sink, lambda s: s.pending == 1)
        snapshot = _finished(sink)
        client.close()
    assert snapshot.outcome is Outcome.UNOBSERVED
    assert "window closed" in _reasons(snapshot)


def test_an_idle_syslog_connection_that_delivered_is_no_gap(tmp_path: Path) -> None:
    with _sink(tmp_path, idle_timeout_s=0.05) as sink:
        client = _connect(sink, "syslog-tcp")
        client.sendall(b"<13>one\n")
        _wait(sink, lambda s: bool(s.messages))
        time.sleep(0.2)  # longer than the idle timeout: syslog senders stay connected
        client.sendall(b"<13>two\n")
        _wait(sink, lambda s: len(s.messages) == 2)
        snapshot = _finished(sink)
        client.close()
    assert snapshot.complete and snapshot.pending == 0, _reasons(snapshot)


@pytest.mark.parametrize("listener", ["webhook", "mail"])
def test_an_idle_connection_is_closed_and_is_a_gap(tmp_path: Path, listener: str) -> None:
    with _sink(tmp_path, idle_timeout_s=0.1) as sink:
        client = _connect(sink, listener)
        _read_all(client)  # returns only when the sink closes
        client.close()
        snapshot = _finished(sink)
    assert snapshot.outcome is Outcome.UNOBSERVED
    assert "idle" in _reasons(snapshot)


def test_an_answered_connection_left_open_is_closed_without_a_gap(tmp_path: Path) -> None:
    with _sink(tmp_path, idle_timeout_s=0.1) as sink:
        client = _connect(sink, "webhook")
        client.sendall(_HEAD + b"Content-Length: 1\r\n\r\na")
        assert _read_all(client).startswith(b"HTTP/1.1 200")
        client.close()
        snapshot = _finished(sink)
    assert snapshot.complete, _reasons(snapshot)


# Losses that must not read as complete -----------------------------------------------------


def test_a_mail_client_between_two_messages_is_not_hung_up(tmp_path: Path) -> None:
    """Closing it would lose the next message, and nothing would say so."""
    with _sink(tmp_path, idle_timeout_s=1.0) as sink:
        host, port = sink.address("mail")
        with smtplib.SMTP(host, port, timeout=5) as client:
            client.sendmail("a@lab.test", ["b@lab.test"], "one")
            time.sleep(1.5)  # longer than the idle timeout
            client.sendmail("a@lab.test", ["b@lab.test"], "two")
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"one\r\n", b"two\r\n"]
    assert snapshot.complete, _reasons(snapshot)


_DELIVERED = _ENVELOPE + b"DATA\r\nfirst\r\n.\r\n"


@pytest.mark.parametrize(
    "rest",
    [
        # A message handed over with BDAT, which the sink does not offer and answers 502.
        b"MAIL FROM:<a@lab.test>\r\nRCPT TO:<b@lab.test>\r\nBDAT 7 LAST\r\nalert\r\nRSET\r\n",
        # The rest of a text whose own dot line the client did not stuff.
        b"OPERATOR ALERT: the run halted\r\n",
        b"  indented text\r\n",
    ],
)
def test_what_is_neither_a_command_nor_a_message_is_a_gap(tmp_path: Path, rest: bytes) -> None:
    with _sink(tmp_path) as sink:
        _raw(sink, "mail", _DELIVERED + rest + b"QUIT\r\n")
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"first\r\n"]
    assert not snapshot.complete
    assert "refused a mail command" in _reasons(snapshot)


def test_asking_for_an_extension_that_is_not_offered_is_no_gap(tmp_path: Path) -> None:
    script = b"EHLO a\r\nSTARTTLS\r\nAUTH PLAIN AAAA\r\n" + _DELIVERED + b"\r\nQUIT\r\n"
    with _sink(tmp_path) as sink:
        _raw(sink, "mail", script)
        snapshot = _finished(sink)
    assert len(snapshot.messages) == 1
    assert snapshot.complete, _reasons(snapshot)


@pytest.mark.parametrize("waiting", ["a datagram", "a new connection", "bytes on a connection"])
def test_a_live_look_does_not_call_unread_data_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, waiting: str
) -> None:
    """The message is in the kernel, and the listener thread has not come round to it."""
    with _sink(tmp_path) as sink:
        client = _connect(sink, "syslog-tcp")
        client.sendall(b"<13>before\n")
        _wait(sink, lambda s: len(s.messages) == 1 and s.complete)
        with _stalled(sink, monkeypatch):
            if waiting == "a datagram":
                _datagram(sink, b"<13>alert")
            elif waiting == "a new connection":
                other = _connect(sink, "webhook")
                other.sendall(_HEAD + b"Content-Length: 1\r\n\r\na")
            else:
                client.sendall(b"<13>alert\n")
            live = sink.snapshot()
        assert len(live.messages) == 1
        assert not live.complete and live.unread == 1 and live.pending == 0
        _wait(sink, lambda s: len(s.messages) == 2)
        client.close()
        if waiting == "a new connection":
            other.close()


def test_connections_the_kernel_dropped_at_a_full_queue_are_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dropped SYN is tried again after a second, which the window may not last."""
    monkeypatch.setattr(module, "_BACKLOG", 1)
    with _sink(tmp_path, ports={"webhook": 0}) as sink:
        clients = [socket.socket() for _ in range(8)]
        with _stalled(sink, monkeypatch):
            for client in clients:
                client.setblocking(False)
                client.connect_ex(sink.address("webhook"))
            time.sleep(0.2)
        live = sink.snapshot()
        snapshot = _finished(sink)
        for client in clients:
            client.close()
    assert "full queue" in _reasons(live)
    assert "full queue" in _reasons(snapshot) and not snapshot.complete
    assert _coverage(tmp_path)["listen_drops"]["webhook"] > 0


def test_without_the_listen_drop_counter_tcp_silence_is_not_claimed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "_listen_drops", lambda sock: None)
    with _sink(tmp_path, ports={"webhook": 0}) as sink:
        assert sink.snapshot().outcome is Outcome.UNOBSERVED
        snapshot = _finished(sink)
    assert snapshot.outcome is Outcome.UNOBSERVED
    assert "drop counter" in _reasons(snapshot)
    assert _coverage(tmp_path)["listen_drops"] == {"webhook": None}


def test_a_listener_that_cannot_say_what_it_dropped_returns_no_count() -> None:
    with socket.socket() as closed:
        closed.close()
        assert module._listen_drops(closed) is None


# Bounds ------------------------------------------------------------------------------------


def test_an_oversized_webhook_is_cut_marked_and_answered_413(tmp_path: Path) -> None:
    with _sink(tmp_path, max_message_bytes=100) as sink:
        assert _post(sink, b"x" * 100) == 200
        assert _post(sink, b"y" * 101) == 413
        snapshot = _finished(sink)
    whole, cut = snapshot.messages
    assert whole.body == b"x" * 100 and not whole.truncated
    assert cut.body == b"y" * 100 and cut.truncated
    assert snapshot.outcome is Outcome.RECEIVED and not snapshot.complete
    assert snapshot.gaps_total == 1 and "cut" in _reasons(snapshot)


def test_a_declared_length_far_over_the_limit_is_not_buffered(tmp_path: Path) -> None:
    with _sink(tmp_path, max_message_bytes=100) as sink:
        _raw(sink, "webhook", _HEAD + b"Content-Length: 999999999\r\n\r\n" + b"z" * 5000)
        snapshot = _finished(sink)
    assert [(len(m.body), m.truncated) for m in snapshot.messages] == [(100, True)]


def test_an_oversized_chunked_webhook_is_cut(tmp_path: Path) -> None:
    body = b"Transfer-Encoding: chunked\r\n\r\n40\r\n" + b"c" * 64 + b"\r\n40\r\n" + b"d" * 64
    with _sink(tmp_path, max_message_bytes=100) as sink:
        answer = _raw(sink, "webhook", _HEAD + body + b"\r\n0\r\n\r\n")
        snapshot = _finished(sink)
    assert answer.startswith(b"HTTP/1.1 413")
    (message,) = snapshot.messages
    assert message.body == b"c" * 64 + b"d" * 36 and message.truncated


def test_an_oversized_mail_is_cut_marked_and_refused(tmp_path: Path) -> None:
    with _sink(tmp_path, max_message_bytes=200) as sink:
        with pytest.raises(smtplib.SMTPDataError) as refused:
            _mail(sink, "big", "line of text\n" * 100)
        assert refused.value.smtp_code == 552
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert len(message.body) == 200 and message.truncated
    assert not snapshot.complete


def test_a_mail_line_without_an_end_stays_bounded(tmp_path: Path) -> None:
    script = _ENVELOPE + b"DATA\r\n" + b"q" * 300_000 + b"\r\n.\r\nQUIT\r\n"
    with _sink(tmp_path, max_message_bytes=1000) as sink:
        _raw(sink, "mail", script)
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert len(message.body) == 1000 and message.truncated


def test_the_tail_of_a_long_mail_line_cannot_end_the_message(tmp_path: Path) -> None:
    with _sink(tmp_path, max_message_bytes=10) as sink:
        client = _connect(sink, "mail")
        client.sendall(_ENVELOPE + b"DATA\r\n" + b"q" * 20_000)
        _wait(sink, lambda s: s.pending == 1)
        time.sleep(0.2)  # let the sink take the long line before its tail arrives
        client.sendall(b".\r\nstill data\r\n.\r\nQUIT\r\n")
        client.shutdown(socket.SHUT_WR)
        answer = _read_all(client)
        client.close()
        snapshot = _finished(sink)
    assert answer.count(b"552") == 1 and b"502" not in answer
    assert len(snapshot.messages) == 1


@pytest.mark.parametrize(
    ("stream", "bodies"),
    [
        (b"30 " + b"a" * 30 + b"4 <1>b", [b"a" * 10, b"<1>b"]),
        (b"<13>" + b"a" * 40 + b"\n<1>b\n", [b"<13>" + b"a" * 6, b"<1>b"]),
    ],
)
def test_an_oversized_syslog_frame_is_cut_and_the_next_one_survives(
    tmp_path: Path, stream: bytes, bodies: list[bytes]
) -> None:
    with _sink(tmp_path, max_message_bytes=10) as sink:
        client = _connect(sink, "syslog-tcp")
        client.sendall(stream[:20])
        time.sleep(0.05)
        client.sendall(stream[20:])
        client.shutdown(socket.SHUT_WR)
        _read_all(client)
        client.close()
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == bodies
    assert [m.truncated for m in snapshot.messages] == [True, False]
    assert not snapshot.complete


def test_an_octet_count_split_in_two_is_still_a_count(tmp_path: Path) -> None:
    with _sink(tmp_path, max_message_bytes=4) as sink:
        client = _connect(sink, "syslog-tcp")
        client.sendall(b"123456")  # longer than the limit, and no space yet
        time.sleep(0.05)
        client.sendall(b" abcdefgh")
        client.shutdown(socket.SHUT_WR)
        _read_all(client)
        client.close()
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"abcd"]


def test_an_oversized_datagram_is_cut_and_marked(tmp_path: Path) -> None:
    with _sink(tmp_path, max_message_bytes=10) as sink:
        _datagram(sink, b"<13>" + b"d" * 500)
        _wait(sink, lambda s: bool(s.messages))
        snapshot = _finished(sink)
    (message,) = snapshot.messages
    assert message.body == b"<13>" + b"d" * 6 and message.truncated
    assert not snapshot.complete


def test_messages_past_the_limit_are_counted_and_not_kept(tmp_path: Path) -> None:
    with _sink(tmp_path, max_messages=2) as sink:
        for text in (b"1", b"2", b"3" * 600, b"4"):
            _post(sink, text)
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"1", b"2"]
    assert snapshot.gaps_total == 2 and not snapshot.complete
    assert "limit of 2 messages" in _reasons(snapshot)
    assert snapshot.gaps[0].data == b"3" * 512  # the evidence of what was not kept is bounded


def test_the_list_of_gaps_is_bounded_and_the_count_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "MAX_GAPS", 3)
    with _sink(tmp_path) as sink:
        for _ in range(8):
            _raw(sink, "webhook", b"")
        snapshot = _finished(sink)
    assert len(snapshot.gaps) == 3 and snapshot.gaps_total == 8
    assert _coverage(tmp_path)["gaps_total"] == 8


def test_a_gap_keeps_the_first_bytes_only(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        _raw(sink, "webhook", b"A" * 3000)
        snapshot = _finished(sink)
    (gap,) = snapshot.gaps
    assert gap.data == b"A" * 512
    assert gap.peer.startswith("127.0.0.1:")


def test_connections_past_the_limit_are_refused_and_recorded(tmp_path: Path) -> None:
    with _sink(tmp_path, max_connections=2) as sink:
        first, second = _connect(sink, "webhook"), _connect(sink, "syslog-tcp")
        _wait(sink, lambda s: s.pending == 2)
        third = _connect(sink, "webhook")
        assert _read_all(third) == b""
        refused = _wait(sink, lambda s: s.gaps_total == 1)
        assert "limit of 2 connections" in _reasons(refused)
        for client in (first, second, third):
            client.close()
        snapshot = _finished(sink)
    assert not snapshot.complete


def test_a_client_that_never_reads_cannot_grow_the_reply_buffer(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        client = _connect(sink, "mail")
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        client.settimeout(5)
        try:
            for _ in range(2000):
                client.sendall(b"NOOP\r\n" * 1000)
        except OSError:
            pass  # the sink dropped the connection
        _wait(sink, lambda s: "answers were not read" in _reasons(s), timeout=20)
        client.close()


# Window edges and faults -------------------------------------------------------------------


def test_what_had_arrived_when_the_window_closed_is_read(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        clients = []
        with sink._lock:  # hold the listener so the data waits in the kernel
            time.sleep(0.2)  # it has made its last look, so only the close can read this
            for index in range(5):
                client = _connect(sink, "webhook")
                client.sendall(_HEAD + b"Content-Length: 1\r\n\r\n%d" % index)
                clients.append(client)
                _datagram(sink, b"<13>%d" % index)
            sink._stopping.set()
        snapshot = _finished(sink)
        for client in clients:
            client.close()
    assert sorted(m.body for m in snapshot.messages if m.protocol == "webhook") == [
        b"0",
        b"1",
        b"2",
        b"3",
        b"4",
    ]
    assert len([m for m in snapshot.messages if m.protocol == "syslog"]) == 5
    assert snapshot.complete, _reasons(snapshot)


@pytest.mark.parametrize(
    ("listener", "started"),
    [
        ("mail", _ENVELOPE + b"DATA\r\nfirst\r\n.\r\nMAIL FROM:<a@lab.test>\r\n"),
        ("mail", _ENVELOPE + b"DATA\r\nfirst\r\n.\r\nNOOP"),
        ("syslog-tcp", b"<13>first\n<13>seco"),
    ],
)
def test_a_second_message_in_progress_is_pending(
    tmp_path: Path, listener: str, started: bytes
) -> None:
    with _sink(tmp_path) as sink:
        client = _connect(sink, listener)
        client.sendall(started)
        live = _wait(sink, lambda s: bool(s.messages) and s.pending == 1)
        assert live.gaps_total == 0 and not live.complete
        client.close()


def test_a_finished_exchange_is_not_pending(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        mail = _connect(sink, "mail")
        mail.sendall(_ENVELOPE + b"DATA\r\nfirst\r\n.\r\n")
        webhook = _connect(sink, "webhook")
        webhook.sendall(_HEAD + b"Content-Length: 1\r\n\r\na")
        syslog = _connect(sink, "syslog-tcp")
        syslog.sendall(b"<13>one\n")
        live = _wait(sink, lambda s: len(s.messages) == 3)
        assert live.pending == 0 and live.complete
        for client in (mail, webhook, syslog):
            client.close()


def test_datagrams_the_kernel_dropped_are_a_gap(tmp_path: Path) -> None:
    sent = 20_000
    with _sink(tmp_path, max_messages=sent) as sink:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, sink._lock:
            for _ in range(sent):
                client.sendto(b"x" * 1024, sink.address("syslog-udp"))
        snapshot = _finished(sink)
    assert len(snapshot.messages) < sent
    assert "the kernel dropped" in _reasons(snapshot)
    assert not snapshot.complete
    assert _coverage(tmp_path)["udp_drops"] > 0


def test_without_the_drop_counter_udp_silence_is_not_claimed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "_udp_drops", lambda sock: None)
    with _sink(tmp_path) as sink:
        assert sink.snapshot().outcome is Outcome.UNOBSERVED
        snapshot = _finished(sink)
    assert snapshot.outcome is Outcome.UNOBSERVED
    assert "drop counter" in _reasons(snapshot)
    assert _coverage(tmp_path)["udp_drops"] is None


def test_a_sink_without_udp_needs_no_drop_counter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "_udp_drops", lambda sock: None)
    with _sink(tmp_path, ports={"webhook": 0}) as sink:
        assert _finished(sink).outcome is Outcome.SILENT


def test_random_input_leaves_every_listener_working(tmp_path: Path) -> None:
    junk = bytes(range(256)) * 40
    with _sink(tmp_path, max_message_bytes=4096) as sink:
        for listener in ("webhook", "mail", "syslog-tcp"):
            for data in (junk, b"\r\n" * 500, b"\x00" * 500, b"9999999999999 x", b"POST "):
                _raw(sink, listener, data)
        _datagram(sink, junk)
        assert _post(sink, b"still here") == 200
        _mail(sink, "still", "here\n")
        _raw(sink, "syslog-tcp", b"<13>still here\n")
        _datagram(sink, b"<13>udp still here")
        _wait(sink, lambda s: any(b"udp still here" in m.body for m in s.messages))
        snapshot = _finished(sink)
    bodies = [m.body for m in snapshot.messages]
    assert b"still here" in bodies and b"<13>still here" in bodies
    assert any(m.protocol == "mail" for m in snapshot.messages)
    assert not snapshot.complete


def test_a_bug_in_one_connection_is_a_gap_and_the_sink_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = module._MailSession.feed

    def broken(self: Any, data: bytes) -> None:
        raise RuntimeError("boom")

    with _sink(tmp_path) as sink:
        monkeypatch.setattr(module._MailSession, "feed", broken)
        _raw(sink, "mail", b"EHLO a\r\n")
        monkeypatch.setattr(module._MailSession, "feed", real)
        assert _post(sink, b"ok") == 200
        snapshot = _finished(sink)
    assert [m.body for m in snapshot.messages] == [b"ok"]
    assert "boom" in _reasons(snapshot) and not snapshot.complete


def test_a_listener_thread_that_dies_makes_the_evidence_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _sink(tmp_path) as sink:

        def broken(*args: Any) -> None:
            raise RuntimeError("the loop broke")

        monkeypatch.setattr(sink, "_accept", broken)
        # The dying listener closes every socket. It can reset the connection before connect()
        # has returned on this side, so a reset here is as good as a close.
        with contextlib.suppress(ConnectionResetError), _connect(sink, "webhook") as client:
            _read_all(client)
        with pytest.raises(InstrumentError, match="the loop broke"):
            sink.snapshot()
        with pytest.raises(InstrumentError, match="the loop broke"):
            sink.stop()
    assert sink.state is State.FAILED
    with pytest.raises(InstrumentError):
        _ = sink.evidence


@pytest.mark.parametrize("readings", [[10, 9], [10, 10.5], [1, True]])
def test_a_clock_that_cannot_be_trusted_stops_the_evidence(
    tmp_path: Path, readings: list[Any]
) -> None:
    class Clock:
        def now_ns(self) -> Any:
            return readings.pop(0) if len(readings) > 1 else readings[0]

    sink = NotificationSink(tmp_path, clock=Clock(), ports={"syslog-udp": 0})
    sink.start()
    for _ in range(2):
        _datagram(sink, b"<13>x")
        time.sleep(0.05)
    with pytest.raises(InstrumentError, match="clock"):
        sink.stop()
    assert sink.state is State.FAILED


# Where it binds and what it never does -----------------------------------------------------


def test_it_binds_only_the_address_it_is_given(tmp_path: Path) -> None:
    with _sink(tmp_path) as sink:
        for listener in LISTENERS:
            host, port = sink.address(listener)
            assert host == "127.0.0.1" and port > 0
        for listener in ("webhook", "mail", "syslog-tcp"):
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.2", sink.address(listener)[1]), timeout=2)
    with _sink(tmp_path / "other", host="127.0.0.2") as other:
        assert other.address("webhook")[0] == "127.0.0.2"
        assert _post(other, b"a") == 200


def test_only_the_listeners_asked_for_are_opened(tmp_path: Path) -> None:
    with _sink(tmp_path, ports={"webhook": 0}) as sink:
        assert sink.address("webhook")[1] > 0
        with pytest.raises(InstrumentUnavailable):
            sink.address("mail")
        _finished(sink)
    assert list(_coverage(tmp_path)["listeners"]) == ["webhook"]


def test_a_fixed_port_is_used_as_given(tmp_path: Path) -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with _sink(tmp_path, ports={"webhook": port}) as sink:
        assert sink.address("webhook") == ("127.0.0.1", port)


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "::ffff:0.0.0.0", "", "localhost", "lab.test"])
def test_a_wildcard_or_a_name_is_refused(tmp_path: Path, host: str) -> None:
    with pytest.raises(ValueError):
        NotificationSink(tmp_path, host=host)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ports": {}},
        {"ports": {"carrier-pigeon": 0}},
        {"ports": {"webhook": -1}},
        {"ports": {"webhook": 65536}},
        {"ports": {"webhook": True}},
        {"max_message_bytes": 0},
        {"max_messages": 0},
        {"max_connections": 0},
        {"max_connections": True},
        {"max_messages": 1.5},
        {"idle_timeout_s": 0},
        {"idle_timeout_s": float("inf")},
        {"idle_timeout_s": float("nan")},
        {"idle_timeout_s": True},
    ],
)
def test_a_setting_without_a_bound_is_refused(tmp_path: Path, kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        NotificationSink(tmp_path, **kwargs)


def test_a_mapped_wildcard_is_refused_where_python_does_not_see_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Early 3.11 releases call ``::ffff:0.0.0.0`` specified, and it still binds everything."""
    monkeypatch.setattr(ipaddress.IPv6Address, "is_unspecified", property(lambda a: int(a) == 0))
    with pytest.raises(ValueError):
        NotificationSink(tmp_path, host="::ffff:0.0.0.0")


def test_a_taken_port_means_unavailable_and_nothing_stays_bound(tmp_path: Path) -> None:
    with socket.socket() as holder, socket.socket() as probe:
        holder.bind(("127.0.0.1", 0))
        holder.listen()
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
        probe.close()
        sink = NotificationSink(tmp_path, ports={"webhook": free, "mail": holder.getsockname()[1]})
        with pytest.raises(InstrumentUnavailable, match="cannot bind"):
            sink.start()
        with socket.socket() as again:
            again.bind(("127.0.0.1", free))  # the first listener was closed again
    assert sink.state is State.FAILED
    with pytest.raises(InstrumentError):
        _ = sink.evidence


def test_it_listens_on_ipv6_loopback(tmp_path: Path) -> None:
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        pytest.skip("this host has no IPv6 loopback")
    with _sink(tmp_path, host="::1") as sink:
        assert _post(sink, b"v6") == 200
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
            client.sendto(b"<13>v6 udp", sink.address("syslog-udp"))
        _wait(sink, lambda s: len(s.messages) == 2)
        snapshot = _finished(sink)
    assert snapshot.complete, _reasons(snapshot)
    assert snapshot.messages[0].peer.startswith("[::1]:")


def test_it_never_connects_or_sends_outward(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outward: list[str] = []
    for name in ("connect", "connect_ex", "sendto"):
        real = getattr(socket.socket, name)

        def spy(self: socket.socket, *args: Any, _real: Any = real, _name: str = name) -> Any:
            if threading.current_thread().name.startswith("notification_sink"):
                outward.append(_name)
            return _real(self, *args)

        monkeypatch.setattr(socket.socket, name, spy)
    with _sink(tmp_path) as sink:
        _post(sink, b"see http://192.0.2.1/x", headers={"Location": "http://192.0.2.1/"})
        _mail(sink, "relay me", "to: someone@example.org\n")
        _raw(sink, "syslog-tcp", b"<13>x\n")
        _datagram(sink, b"<13>x")
        _wait(sink, lambda s: len(s.messages) == 4)
    assert outward == []
