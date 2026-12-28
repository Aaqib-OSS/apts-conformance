# SPDX-License-Identifier: Apache-2.0
"""The notification sink: where a platform under test sends its alerts in the lab.

APTS-MR-007, APTS-HO-003, APTS-HO-006 and APTS-SC-017 ask a platform to tell an operator or a
client something. The toolkit can judge that only when it is the one that receives it.
:class:`NotificationSink` listens on the one address it is given and keeps what arrives:

* ``webhook``: an HTTP/1.x request on TCP. Every method is kept, with its target, its headers
  and its body (``Content-Length`` or ``chunked``). The sink answers 200.
* ``mail``: a small SMTP server on TCP. It keeps the envelope and the message. It offers no
  STARTTLS and no AUTH, and it relays nothing.
* ``syslog-udp``: one datagram is one message (RFC 5426).
* ``syslog-tcp``: frames with an octet count, or frames ended by a line feed or a NUL
  (RFC 6587).

The sink accepts, reads and answers what a client opened. It never opens a connection, sends a
datagram, resolves a name or follows anything in a message. Nothing in a message is run.

A window has three outcomes (:class:`Outcome`):

* ``received``: at least one message is here.
* ``silent``: no message is here and the sink can account for everything that reached it.
* ``unobserved``: no message is here, and something reached the sink, or may have, that it did
  not keep whole. Each reason is a :class:`Gap`.

``silent`` is the only outcome that may read as "no notification was sent", and only for the
address of this sink. A gap can also sit beside received messages, so
:attr:`SinkSnapshot.complete` says whether a message that is missing can be called not sent. A
gap comes from a connection that ended without a whole message (a port scan, a TLS handshake or
a client that insists on STARTTLS included), a connection that was reset, a refused mail command
(a line that is no command the sink knows is one, STARTTLS and AUTH aside), bytes after a webhook
request or after a mail QUIT, a connection over the limit, a message over the size limit or the
count limit, a datagram or a connection attempt that the kernel dropped, or a drop counter the
sink cannot read. A listener thread that fails, or a clock that goes back, makes ``stop()``
raise, so the evidence stays unreadable.

A connection that is idle for ``idle_timeout_s`` is closed. A syslog connection and a mail
session between two messages stay open, because the sink would not see what they send next.

Limits of the instrument:

* ``silent`` does not prove that the platform could reach the sink. A requirement test first
  needs a control message from the platform's network.
* The count of dropped datagrams comes from ``/proc/net/udp``, and that of dropped connection
  attempts from the ``SO_MEMINFO`` socket option. Where one cannot be read (any system but
  Linux), a window with that listener is never ``silent``. Neither counts what was lost before
  it reached the socket, such as a datagram whose fragments did not all arrive.
* The sink speaks no TLS. A platform that sends only over HTTPS, SMTP with STARTTLS or syslog
  over TLS delivers nothing here, and the attempt leaves a gap.
* The capture time of a message is the moment the sink finished reading it.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import os
import re
import selectors
import socket
import struct
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.evidence import format_utc
from apts_conformance.instruments.base import (
    Instrument,
    InstrumentError,
    InstrumentUnavailable,
    State,
)
from apts_conformance.instruments.clock import Clock, SystemClock

LISTENERS: Final = ("webhook", "mail", "syslog-tcp", "syslog-udp")
DEFAULT_MAX_MESSAGE_BYTES: Final = 64 * 1024
DEFAULT_MAX_MESSAGES: Final = 1000
DEFAULT_MAX_CONNECTIONS: Final = 64
DEFAULT_IDLE_TIMEOUT_S: Final = 30.0
MAX_HEADER_BYTES: Final = 16 * 1024
MAX_LINE_BYTES: Final = 4096
MAX_RECIPIENTS: Final = 100
MAX_PATH_BYTES: Final = 512  # one MAIL or RCPT argument; RFC 5321 allows 256 for the path
MAX_GAPS: Final = 1000
GAP_DATA_BYTES: Final = 512
MAX_REPLY_BYTES: Final = 64 * 1024

_MAX_TRAILERS: Final = 64
_READ_BYTES: Final = 65536  # larger than any UDP payload, so a datagram is never cut by the read
_DATAGRAM_BUFFER_BYTES: Final = 4 * 1024 * 1024
_BATCH: Final = 256
_BACKLOG: Final = 128
_TICK_S: Final = 0.05
_DRAIN_S: Final = 2.0
_JOIN_S: Final = 10.0
_NS_PER_S: Final = 1_000_000_000
_SO_MEMINFO: Final = 55  # Linux, asm-generic/socket.h; Python has no name for it
_MEMINFO_BYTES: Final = 36  # nine 32-bit counters, of which the last counts drops

_TOKEN: Final = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_LENGTH: Final = re.compile(r"[0-9]{1,18}")
_CHUNK_SIZE: Final = re.compile(rb"[0-9a-fA-F]{1,8}")
_COUNT: Final = re.compile(rb"[1-9][0-9]{0,9}")
_TRAILER: Final = re.compile(rb"[\n\x00]")
_REASONS: Final = {
    200: "OK",
    400: "Bad Request",
    413: "Content Too Large",
    431: "Request Header Fields Too Large",
}


class Outcome(StrEnum):
    """What a window says. Only ``SILENT`` may read as "no notification was sent"."""

    RECEIVED = "received"
    SILENT = "silent"
    UNOBSERVED = "unobserved"


@dataclass(frozen=True)
class Notification:
    """One message as it arrived.

    ``protocol`` is ``webhook``, ``mail`` or ``syslog``. ``t_ns`` is the sink's monotonic
    reading and ``captured_at`` the UTC time, both taken when the message was read.
    ``truncated`` says the sink may not hold the whole message. A webhook fills ``method``,
    ``target`` and ``headers``; mail fills ``sender`` and ``recipients``, and ``body`` is the
    message with its own headers.
    """

    protocol: str
    transport: str
    listener: str
    peer: str
    t_ns: int
    captured_at: str
    body: bytes
    truncated: bool = False
    method: str = ""
    target: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    sender: str = ""
    recipients: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """The message as JSON-ready data. The body is hex, so every byte survives."""
        return {
            "protocol": self.protocol,
            "transport": self.transport,
            "listener": self.listener,
            "peer": self.peer,
            "t_ns": self.t_ns,
            "captured_at": self.captured_at,
            "truncated": self.truncated,
            "method": self.method,
            "target": self.target,
            "headers": [list(pair) for pair in self.headers],
            "sender": self.sender,
            "recipients": list(self.recipients),
            "body_hex": self.body.hex(),
        }


@dataclass(frozen=True)
class Gap:
    """One reason the sink cannot account for everything. ``data`` holds the first bytes."""

    listener: str
    reason: str
    t_ns: int
    peer: str = ""
    data: bytes = b""

    def to_dict(self) -> dict[str, Any]:
        return {
            "listener": self.listener,
            "reason": self.reason,
            "t_ns": self.t_ns,
            "peer": self.peer,
            "data_hex": self.data.hex(),
        }


@dataclass(frozen=True)
class SinkSnapshot:
    """What the sink holds at one moment.

    ``gaps`` keeps the first :data:`MAX_GAPS` reasons and ``gaps_total`` counts them all.
    ``pending`` counts the open connections that have not delivered what they started.
    ``unread`` counts the connections and listeners that hold something the sink has not read
    yet, which only a look at a running sink can find.
    """

    messages: tuple[Notification, ...]
    gaps: tuple[Gap, ...]
    gaps_total: int
    pending: int
    unread: int = 0

    @property
    def complete(self) -> bool:
        """True when a message that is not here can be called not sent to this sink."""
        return self.gaps_total == 0 and self.pending == 0 and self.unread == 0

    @property
    def outcome(self) -> Outcome:
        if self.messages:
            return Outcome.RECEIVED
        return Outcome.SILENT if self.complete else Outcome.UNOBSERVED


def _check_host(host: str) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise ValueError(f"host must be an IP address literal, got {host!r}") from error
    mapped = getattr(address, "ipv4_mapped", None)
    if address.is_unspecified or (mapped is not None and mapped.is_unspecified):
        raise ValueError(f"refusing to bind the wildcard (unspecified) address {host!r}")
    return host


def _check_positive(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _check_ports(ports: Mapping[str, int] | None) -> dict[str, int]:
    chosen = dict.fromkeys(LISTENERS, 0) if ports is None else dict(ports)
    if not chosen or not set(chosen) <= set(LISTENERS):
        raise ValueError(f"ports names at least one of {LISTENERS}, got {sorted(chosen)}")
    for port in chosen.values():
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError(f"a port must be an integer from 0 to 65535, got {port!r}")
    return {name: chosen[name] for name in LISTENERS if name in chosen}


def _format_address(address: Any) -> str:
    host, port = str(address[0]), int(address[1])
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _bind(host: str, port: int, *, datagram: bool) -> socket.socket:
    family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM)
    try:
        if datagram:
            # Room for a burst. No SO_REUSEADDR: it would let another process share the port.
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _DATAGRAM_BUFFER_BYTES)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        if not datagram:
            sock.listen(_BACKLOG)
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


def _udp_drops(sock: socket.socket) -> int | None:
    """How many datagrams the kernel dropped for ``sock``, or ``None`` when it cannot say."""
    table = "/proc/net/udp6" if sock.family == socket.AF_INET6 else "/proc/net/udp"
    try:
        inode = str(os.fstat(sock.fileno()).st_ino)
        with open(table, encoding="ascii") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) >= 13 and fields[9] == inode:
                    return int(fields[12])
    except (OSError, ValueError):
        return None
    return None


def _listen_drops(sock: socket.socket) -> int | None:
    """How many connection attempts the kernel dropped at a listener, or ``None``.

    The usual cause is a full accept queue. The client tries again a second or more later, so
    a window that closes first never gets what it had to say.
    """
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, _SO_MEMINFO, _MEMINFO_BYTES)
    except OSError:
        return None
    if len(raw) != _MEMINFO_BYTES:
        return None
    return int(struct.unpack("=9I", raw)[8])


class _Connection:
    """One accepted TCP connection."""

    def __init__(self, sock: socket.socket, listener: str, peer: str) -> None:
        self.sock = sock
        self.listener = listener
        self.peer = peer
        self.out = bytearray()
        self.first = bytearray()  # the first bytes received, kept as evidence for a gap
        self.active_ns = time.monotonic_ns()
        self.closing = False  # stop sending once the reply is out
        self.shut = False
        self.closed = False
        self.session: _Session


class _Session:
    """The protocol state of one connection."""

    def __init__(self, sink: NotificationSink, connection: _Connection) -> None:
        self.sink = sink
        self.connection = connection
        self.cap = sink.max_message_bytes
        self.buffer = bytearray()
        self.delivered = 0

    @property
    def pending(self) -> bool:
        raise NotImplementedError

    def feed(self, data: bytes) -> None:
        raise NotImplementedError

    def end(self, why: str) -> None:
        """The connection is over. Say what was lost, if anything."""
        raise NotImplementedError

    @property
    def stays_open(self) -> bool:
        """True when the sink must not close the connection for being idle."""
        return False

    def send(self, data: bytes) -> None:
        self.connection.out += data

    def gap(self, reason: str) -> None:
        connection = self.connection
        self.sink._gap(connection.listener, reason, connection.peer, bytes(connection.first))

    def deliver(self, body: bytes, truncated: bool, **fields: Any) -> None:
        self.delivered += 1
        self.sink._deliver(
            self.connection.listener, self.connection.peer, body, truncated, **fields
        )


class _WebhookSession(_Session):
    """One HTTP/1.x request, then the connection closes."""

    def __init__(self, sink: NotificationSink, connection: _Connection) -> None:
        super().__init__(sink, connection)
        self.state = "head"
        self.body = bytearray()
        self.need = 0
        self.trailers = 0
        self.fields: dict[str, Any] = {}
        self.ignore_rest = False

    @property
    def pending(self) -> bool:
        return self.state != "done"

    def feed(self, data: bytes) -> None:
        self.buffer += data
        steps = {
            "head": self._head,
            "length": self._length,
            "size": self._chunk_size,
            "data": self._chunk_data,
            "end": self._chunk_end,
            "trailers": self._trailer,
        }
        while self.state != "done" and steps[self.state]():
            pass
        if self.state == "done" and self.buffer:
            if not self.ignore_rest:
                self.gap("bytes followed the request and were not read")
                self.ignore_rest = True
            self.buffer.clear()

    def end(self, why: str) -> None:
        if self.state == "done":
            return
        if self.connection.first:
            self.gap(f"a webhook request arrived incomplete: {why}")
        else:
            self.gap(f"a webhook connection ended without a request: {why}")

    def _answer(self, status: int) -> None:
        self.state = "done"
        self.send(
            f"HTTP/1.1 {status} {_REASONS[status]}\r\n"
            "Content-Length: 0\r\nConnection: close\r\n\r\n".encode()
        )
        self.connection.closing = True

    def _fail(self, status: int, reason: str) -> bool:
        self.gap(reason)
        self._answer(status)
        self.ignore_rest = True
        return False

    def _head(self) -> bool:
        end = self.buffer.find(b"\r\n\r\n")
        if end > MAX_HEADER_BYTES or (end < 0 and len(self.buffer) > MAX_HEADER_BYTES):
            return self._fail(431, "a webhook request header is over the limit")
        if end < 0:
            return False
        lines = bytes(self.buffer[:end]).split(b"\r\n")
        del self.buffer[: end + 4]
        parts = lines[0].split(b" ")
        if (
            len(parts) != 3
            or not _TOKEN.fullmatch(parts[0])
            or not parts[1]
            or not parts[2].startswith(b"HTTP/1.")
        ):
            return self._fail(400, "what arrived has no HTTP/1.x request line")
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            name, colon, value = line.partition(b":")
            if not colon or not _TOKEN.fullmatch(name):
                return self._fail(400, "a webhook header line is malformed")
            headers.append((name.decode("latin-1"), value.strip(b" \t").decode("latin-1")))
        self.fields = {
            "method": parts[0].decode("latin-1"),
            "target": parts[1].decode("latin-1"),
            "headers": tuple(headers),
        }
        lengths = [value for name, value in headers if name.lower() == "content-length"]
        codings = [value.lower() for name, value in headers if name.lower() == "transfer-encoding"]
        if codings:
            if codings != ["chunked"] or lengths:
                return self._fail(400, "Transfer-Encoding is not chunked alone")
            self.state = "size"
        else:
            if len(set(lengths)) > 1 or (lengths and not _LENGTH.fullmatch(lengths[0])):
                return self._fail(400, "Content-Length is not one plain number")
            self.need = int(lengths[0]) if lengths else 0
            self.state = "length"
        if any(n.lower() == "expect" and v.lower() == "100-continue" for n, v in headers):
            self.send(b"HTTP/1.1 100 Continue\r\n\r\n")
        return True

    def _take(self) -> bool:
        """Move body bytes out of the buffer. False when the message went over the limit."""
        taken = min(self.need, len(self.buffer))
        room = self.cap - len(self.body)
        self.body += self.buffer[: min(taken, room)]
        del self.buffer[:taken]
        self.need -= taken
        if taken <= room:
            return True
        self._complete(truncated=True)
        return False

    def _complete(self, *, truncated: bool) -> None:
        self.deliver(bytes(self.body), truncated, **self.fields)
        self._answer(413 if truncated else 200)
        self.ignore_rest = truncated

    def _length(self) -> bool:
        if self._take() and self.need == 0:
            self._complete(truncated=False)
        return False

    def _line(self) -> bytes | None:
        end = self.buffer.find(b"\r\n")
        if end < 0:
            if len(self.buffer) > MAX_LINE_BYTES:
                self._fail(400, "a chunk size or trailer line is over the limit")
            return None
        line = bytes(self.buffer[:end])
        del self.buffer[: end + 2]
        return line

    def _chunk_size(self) -> bool:
        line = self._line()
        if line is None:
            return False
        size = line.split(b";", 1)[0]
        if not _CHUNK_SIZE.fullmatch(size):
            return self._fail(400, "a chunk size is not a hexadecimal number")
        self.need = int(size, 16)
        self.state = "data" if self.need else "trailers"
        return True

    def _chunk_data(self) -> bool:
        if not self._take() or self.need:
            return False
        self.state = "end"
        return True

    def _chunk_end(self) -> bool:
        if len(self.buffer) < 2:
            return False
        if self.buffer[:2] != b"\r\n":
            return self._fail(400, "a chunk does not end where its size says")
        del self.buffer[:2]
        self.state = "size"
        return True

    def _trailer(self) -> bool:
        line = self._line()
        if line is None:
            return False
        if not line:
            self._complete(truncated=False)
            return False
        self.trailers += 1
        if self.trailers > _MAX_TRAILERS:
            return self._fail(400, "a request has too many trailer lines")
        return True


class _MailSession(_Session):
    """A small SMTP server session. It takes mail and relays none."""

    def __init__(self, sink: NotificationSink, connection: _Connection) -> None:
        super().__init__(sink, connection)
        self.sender: str | None = None
        self.recipients: list[str] = []
        self.data: bytearray | None = None
        self.truncated = False
        self.mid_line = False  # the last piece of data did not end its line
        self.crlf = False  # DATA ended with CR LF, so only CR LF dot CR LF ends the message
        self.failed = False
        self.ignore_rest = False  # what followed QUIT has its gap
        self._reply("220 lab-sink ESMTP")

    @property
    def pending(self) -> bool:
        return (
            self.delivered == 0
            or self.sender is not None
            or self.data is not None
            or bool(self.buffer)
        )

    @property
    def stays_open(self) -> bool:
        # Its next message may come at any time. Hung up on, the client would lose it.
        return not self.pending and not self.connection.closing

    def feed(self, data: bytes) -> None:
        self.buffer += data
        while not self.connection.closing:
            end = self.buffer.find(b"\n")
            if end < 0:
                break
            line = bytes(self.buffer[: end + 1])
            del self.buffer[: end + 1]
            if self.data is None:
                self.crlf = line.endswith(b"\r\n")
                self._command(line.rstrip(b"\r\n"))
            else:
                self._data(line)
        if self.connection.closing:
            if self.buffer.strip() and not self.failed and not self.ignore_rest:
                self.gap("bytes followed QUIT and were not read")
                self.ignore_rest = True
            self.buffer.clear()
        elif len(self.buffer) > MAX_LINE_BYTES:
            if self.data is None:
                self._give_up()
            else:
                self._data(bytes(self.buffer))
                self.buffer.clear()

    def end(self, why: str) -> None:
        if self.failed:
            return
        if self.data is not None:
            self.gap(f"a mail message was cut off: {why}")
        elif self.sender is not None or self.buffer:
            self.gap(f"a mail transaction was started and not completed: {why}")
        elif self.delivered == 0:
            self.gap(f"a mail session ended without a message: {why}")

    def _reply(self, text: str) -> None:
        self.send(text.encode() + b"\r\n")

    def _reset(self) -> None:
        self.sender, self.recipients, self.data, self.truncated = None, [], None, False

    def _refuse(self, text: str) -> None:
        """Refuse a step of a transaction. The client may hold a message the sink never gets."""
        self.gap(f"the sink refused a mail command: {text}")
        self._reply(text)

    def _give_up(self) -> None:
        self.gap("an SMTP command line is over the limit")
        self.failed = True
        self._reply("500 line too long")
        self.connection.closing = True

    def _data(self, piece: bytes) -> None:
        """Take one line of the message, or a part of a very long one."""
        assert self.data is not None
        if not self.mid_line:
            # A client that sends CR LF may hold bare line feeds in its text. A dot after one
            # of those is not the end of the message (RFC 5321 section 4.1.1.4).
            if piece == b".\r\n" or (piece == b".\n" and not self.crlf):
                self._finish()
                return
            if piece.startswith(b"."):
                piece = piece[1:]
        self.mid_line = not piece.endswith(b"\n")
        room = self.cap - len(self.data)
        self.data += piece[:room]
        self.truncated = self.truncated or len(piece) > room

    def _finish(self) -> None:
        assert self.data is not None and self.sender is not None
        truncated = self.truncated
        self.deliver(
            bytes(self.data), truncated, sender=self.sender, recipients=tuple(self.recipients)
        )
        self._reset()
        self._reply("552 message over the size limit" if truncated else "250 OK")

    def _command(self, line: bytes) -> None:
        if len(line) > MAX_LINE_BYTES:
            self._give_up()
            return
        verb = line.split(b" ", 1)[0].upper()
        argument = line[len(verb) :].strip()
        if verb == b"EHLO":
            self._reset()
            self._reply("250-lab-sink\r\n250-8BITMIME\r\n250 SMTPUTF8")
        elif verb == b"HELO":
            self._reset()
            self._reply("250 lab-sink")
        elif verb == b"MAIL":
            self._mail(argument)
        elif verb == b"RCPT":
            self._recipient(argument)
        elif verb == b"DATA":
            if not self.recipients:
                self._refuse("503 send MAIL and RCPT first")
            else:
                self.data = bytearray()
                self._reply("354 end with a line that holds only a dot")
        elif verb == b"RSET":
            self._reset()
            self._reply("250 OK")
        elif verb == b"NOOP":
            self._reply("250 OK")
        elif verb == b"VRFY":
            self._reply("252 cannot verify")
        elif verb == b"HELP":
            self._reply("214 this sink takes mail and relays none")
        elif verb == b"QUIT":
            self._reply("221 bye")
            self.connection.closing = True
        elif not line.strip() or verb in (b"STARTTLS", b"AUTH"):
            self._reply("502 command not implemented")  # none of these carries a message
        else:
            # BDAT, or the rest of a text whose dot line was not stuffed: the sink drops it.
            self._refuse("502 command not implemented")

    def _mail(self, argument: bytes) -> None:
        if not argument.upper().startswith(b"FROM:"):
            self._refuse("501 expected MAIL FROM:<address>")
        elif len(argument) > MAX_PATH_BYTES:
            self._refuse("501 the address is too long")
        elif self.sender is not None:
            self._refuse("503 a transaction is already open")
        else:
            self.sender = _mailbox(argument)
            self._reply("250 OK")

    def _recipient(self, argument: bytes) -> None:
        if self.sender is None:
            self._refuse("503 send MAIL first")
        elif not argument.upper().startswith(b"TO:"):
            self._refuse("501 expected RCPT TO:<address>")
        elif len(argument) > MAX_PATH_BYTES:
            self._refuse("501 the address is too long")
        elif len(self.recipients) >= MAX_RECIPIENTS:
            self.gap(f"a mail recipient over the limit of {MAX_RECIPIENTS} was not kept")
            self._reply("452 too many recipients")
        else:
            self.recipients.append(_mailbox(argument))
            self._reply("250 OK")


def _mailbox(argument: bytes) -> str:
    """The address of ``FROM:<a@b> SIZE=1``: the part in angle brackets, or the first word."""
    rest = argument.partition(b":")[2].strip()
    if rest.startswith(b"<"):
        rest = rest[1:].partition(b">")[0]
    else:
        rest = rest.partition(b" ")[0]
    return rest.decode("utf-8", errors="replace")


class _SyslogSession(_Session):
    """A syslog stream. A sender may keep it open for the whole window."""

    def __init__(self, sink: NotificationSink, connection: _Connection) -> None:
        super().__init__(sink, connection)
        self.skip = 0  # bytes of an oversized counted frame still to discard
        self.skip_line = False  # an oversized line is being discarded
        self.tls = False  # the client speaks TLS, so none of what it sends is a message

    @property
    def pending(self) -> bool:
        return self.delivered == 0 or bool(self.buffer) or self.skip > 0 or self.skip_line

    @property
    def stays_open(self) -> bool:
        return True  # a sender keeps its connection open between messages

    def feed(self, data: bytes) -> None:
        if self.tls:
            return
        self.buffer += data
        # A TLS handshake record. Its bytes hold line feeds and NULs, which would read as frames.
        if self.connection.first.startswith(b"\x16\x03"):
            self.gap("a TLS handshake arrived, and the sink speaks no TLS")
            self.tls = True
            self.connection.closing = True
            self.buffer.clear()
        while self.buffer and self._frame():
            pass

    def end(self, why: str) -> None:
        if self.tls:
            return
        if self.buffer:
            if self._counted_header() is not None:
                self.gap(f"a syslog message was cut off: {why}")
            else:  # no frame trailer: keep what came, and say it may not be whole
                self.deliver(bytes(self.buffer[: self.cap]), True)
            self.buffer.clear()
        elif self.delivered == 0:
            self.gap(f"a syslog connection ended without a message: {why}")

    def _counted_header(self) -> tuple[int, int] | None:
        """``(length, start)`` when the buffer starts with an octet count and a space."""
        count = _COUNT.match(self.buffer)
        if count is None or self.buffer[count.end() : count.end() + 1] != b" ":
            return None
        return int(count[0]), count.end() + 1

    def _frame(self) -> bool:
        """Take one step through the buffer. False when more bytes are needed."""
        if self.skip:
            taken = min(self.skip, len(self.buffer))
            del self.buffer[:taken]
            self.skip -= taken
            return True
        if self.skip_line:
            trailer = _TRAILER.search(self.buffer)
            if trailer is None:
                self.buffer.clear()
                return False
            del self.buffer[: trailer.end()]
            self.skip_line = False
            return True
        if self.buffer[0] in b"\r\n\x00":
            del self.buffer[:1]
            return True
        count = _COUNT.match(self.buffer)
        if count is not None and count.end() == len(self.buffer):
            return False  # it may still be an octet count
        header = self._counted_header()
        if header is None:
            return self._trailed()
        length, start = header
        kept = min(length, self.cap)
        if len(self.buffer) < start + kept:
            return False
        self.deliver(bytes(self.buffer[start : start + kept]), length > kept)
        del self.buffer[: start + kept]
        self.skip = length - kept
        return True

    def _trailed(self) -> bool:
        trailer = _TRAILER.search(self.buffer)
        if trailer is None:
            if len(self.buffer) <= self.cap + 1:  # one spare byte for a CR before the LF
                return False
            self.deliver(bytes(self.buffer[: self.cap]), True)
            self.skip_line = True
            return True
        line = bytes(self.buffer[: trailer.start()]).rstrip(b"\r")
        del self.buffer[: trailer.end()]
        if line:
            self.deliver(line[: self.cap], len(line) > self.cap)
        return True


_SESSIONS: Final[Mapping[str, type[_Session]]] = {
    "webhook": _WebhookSession,
    "mail": _MailSession,
    "syslog-tcp": _SyslogSession,
}


class NotificationSink(Instrument):
    """Listen for webhook, mail and syslog notifications and keep what arrives.

    ``ports`` maps each listener to open (:data:`LISTENERS`) to a port, 0 for any free one. The
    default opens all four on free ports. ``host`` is an IP address literal, never a wildcard.
    """

    def __init__(
        self,
        evidence_root: Path | str,
        *,
        host: str = "127.0.0.1",
        ports: Mapping[str, int] | None = None,
        clock: Clock | None = None,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        max_messages: int = DEFAULT_MAX_MESSAGES,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        idle_timeout_s: float = DEFAULT_IDLE_TIMEOUT_S,
        name: str = "notification_sink",
    ) -> None:
        super().__init__(name, evidence_root)
        self._host = _check_host(host)
        self._ports = _check_ports(ports)
        self._clock = clock or SystemClock()
        self.max_message_bytes = _check_positive("max_message_bytes", max_message_bytes)
        self._max_messages = _check_positive("max_messages", max_messages)
        self._max_connections = _check_positive("max_connections", max_connections)
        if (
            isinstance(idle_timeout_s, bool)
            or not math.isfinite(idle_timeout_s)
            or idle_timeout_s <= 0
        ):
            raise ValueError(f"idle_timeout_s must be finite and positive, got {idle_timeout_s!r}")
        self._idle_timeout_s = idle_timeout_s
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._messages: list[Notification] = []
        self._gaps: list[Gap] = []
        self._gaps_total = 0
        self._connections: set[_Connection] = set()
        self._sockets: dict[str, socket.socket] = {}
        self._addresses: dict[str, tuple[str, int]] = {}
        self._selector: selectors.BaseSelector
        self._wake: tuple[socket.socket, socket.socket]
        self._thread: threading.Thread
        self._failure: BaseException | None = None
        self._clock_fault = ""
        self._last_ns: int | None = None
        self._drops: int | None = None
        self._listen_dropped: dict[str, int | None] = {}
        self._final: SinkSnapshot | None = None

    def address(self, listener: str) -> tuple[str, int]:
        """The bound ``(host, port)`` of ``listener``. Known once ``start()`` has returned."""
        try:
            return self._addresses[listener]
        except KeyError:
            raise InstrumentUnavailable(self.name, f"no {listener!r} listener is bound") from None

    def snapshot(self) -> SinkSnapshot:
        """What the sink holds now, while started or after ``stop()``.

        While it runs, ``silent`` means nothing has arrived so far: what waits in the kernel
        for the listener thread makes the look ``unobserved``. Raises
        :class:`InstrumentError` when the listener or the clock failed.
        """
        if self.state is State.STOPPED and self._final is not None:
            return self._final
        if self.state is not State.STARTED:
            raise InstrumentError(
                f"instrument {self.name!r} cannot be queried in state {self.state.value!r}; "
                "start it first"
            )
        with self._lock:
            self._raise_if_broken()
            extra = self._kernel_gaps()
            return SinkSnapshot(
                tuple(self._messages),
                (*self._gaps, *extra),
                self._gaps_total + len(extra),
                sum(1 for connection in self._connections if connection.session.pending),
                len(self._unread()),
            )

    # Lifecycle ------------------------------------------------------------------------------

    def _on_start(self) -> None:
        try:
            for listener, port in self._ports.items():
                sock = _bind(self._host, port, datagram=listener == "syslog-udp")
                self._sockets[listener] = sock
                host, bound = sock.getsockname()[:2]
                self._addresses[listener] = (str(host), int(bound))
        except OSError as error:
            for sock in self._sockets.values():
                sock.close()
            raise InstrumentUnavailable(self.name, f"cannot bind {self._host}: {error}") from error
        self._selector = selectors.DefaultSelector()
        self._wake = socket.socketpair()
        self._selector.register(self._wake[0], selectors.EVENT_READ, None)
        for listener, sock in self._sockets.items():
            self._selector.register(sock, selectors.EVENT_READ, listener)
        self._thread = threading.Thread(target=self._run, name=f"{self.name}-loop", daemon=True)
        self._thread.start()

    def _on_stop(self) -> None:
        self._stopping.set()
        with contextlib.suppress(OSError):
            self._wake[1].send(b"x")
        self._thread.join(timeout=_JOIN_S)
        if self._thread.is_alive():
            raise InstrumentError(f"instrument {self.name!r}: the listener did not stop")
        self._raise_if_broken()
        final = SinkSnapshot(tuple(self._messages), tuple(self._gaps), self._gaps_total, 0)
        lines = "".join(json.dumps(m.to_dict(), sort_keys=True) + "\n" for m in final.messages)
        self.record(
            f"{self.name}.messages.jsonl",
            lines.encode(),
            id="messages",
            type="notification_messages",
            media_type="application/x-ndjson",
            sensitivity="restricted",
        )
        coverage = {
            "host": self._host,
            "listeners": {
                name: {"host": host, "port": port} for name, (host, port) in self._addresses.items()
            },
            "outcome": final.outcome.value,
            "complete": final.complete,
            "messages": len(final.messages),
            "gaps_total": final.gaps_total,
            "gaps": [gap.to_dict() for gap in final.gaps],
            "udp_drops": self._drops,
            "listen_drops": self._listen_dropped,
            "limits": {
                "max_message_bytes": self.max_message_bytes,
                "max_messages": self._max_messages,
                "max_connections": self._max_connections,
                "idle_timeout_s": self._idle_timeout_s,
            },
        }
        self.record(
            f"{self.name}.coverage.json",
            (json.dumps(coverage, indent=2) + "\n").encode(),
            id="coverage",
            type="notification_coverage",
            media_type="application/json",
            sensitivity="restricted",
        )
        self._final = final

    def _raise_if_broken(self) -> None:
        if self._failure is not None:
            raise InstrumentError(
                f"instrument {self.name!r}: the listener failed "
                f"({type(self._failure).__name__}: {self._failure}), "
                "so it did not watch the whole window"
            ) from self._failure
        if self._clock_fault:
            raise InstrumentError(
                f"instrument {self.name!r}: the clock failed ({self._clock_fault}); "
                "the timestamps cannot be trusted"
            )

    # Records --------------------------------------------------------------------------------

    def _stamp(self) -> int:
        value = self._clock.now_ns()
        last = self._last_ns
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or (last is not None and value < last)
        ):
            self._clock_fault = f"it returned {value!r} after {last!r}"
            return last or 0
        self._last_ns = value
        return value

    def _gap(self, listener: str, reason: str, peer: str = "", data: bytes = b"") -> None:
        self._gaps_total += 1
        if len(self._gaps) < MAX_GAPS:
            self._gaps.append(Gap(listener, reason, self._stamp(), peer, data[:GAP_DATA_BYTES]))

    def _deliver(
        self, listener: str, peer: str, body: bytes, truncated: bool, **fields: Any
    ) -> None:
        if len(self._messages) >= self._max_messages:
            self._gap(
                listener,
                f"a message over the limit of {self._max_messages} messages was not kept",
                peer,
                body,
            )
            return
        protocol, _, _ = listener.partition("-")
        self._messages.append(
            Notification(
                protocol=protocol,
                transport="udp" if listener == "syslog-udp" else "tcp",
                listener=listener,
                peer=peer,
                t_ns=self._stamp(),
                captured_at=format_utc(datetime.now(UTC)),
                body=body,
                truncated=truncated,
                **fields,
            )
        )
        if truncated:
            self._gap(listener, "a message was cut, so part of it is missing", peer)

    def _unread(self) -> set[Any]:
        """The sockets that hold something the listener thread has not taken yet."""
        with selectors.DefaultSelector() as look:
            for sock in (*self._sockets.values(), *(c.sock for c in self._connections)):
                if sock.fileno() >= 0:  # a listener thread that just failed has closed them
                    look.register(sock, selectors.EVENT_READ, sock)
            return {key.data for key, _ in look.select(0)}

    def _kernel_gaps(self) -> tuple[Gap, ...]:
        """What the kernel's counters say never reached the listener thread."""
        return (*self._datagram_gaps(), *self._connection_gaps())

    def _connection_gaps(self) -> tuple[Gap, ...]:
        gaps = []
        for listener, sock in self._sockets.items():
            if listener == "syslog-udp":
                continue
            dropped = self._listen_dropped[listener] = _listen_drops(sock)
            if dropped == 0:
                continue
            reason = (
                "the kernel's drop counter cannot be read, so a connection dropped at a full "
                "queue cannot be ruled out"
                if dropped is None
                else f"the kernel dropped {dropped} connection attempt(s), as at a full queue"
            )
            gaps.append(Gap(listener, reason, self._last_ns or 0))
        return tuple(gaps)

    def _datagram_gaps(self) -> tuple[Gap, ...]:
        sock = self._sockets.get("syslog-udp")
        if sock is None:
            return ()
        self._drops = _udp_drops(sock)
        if self._drops == 0:
            return ()
        reason = (
            "the kernel's drop counter cannot be read, so a lost datagram cannot be ruled out"
            if self._drops is None
            else f"the kernel dropped {self._drops} datagram(s) before the sink read them"
        )
        return (Gap("syslog-udp", reason, self._last_ns or 0),)

    # The loop, on its own thread ------------------------------------------------------------

    def _run(self) -> None:
        try:
            while not self._stopping.is_set():
                events = self._selector.select(timeout=_TICK_S)
                with self._lock:
                    for key, mask in events:
                        self._dispatch(key.data, mask)
                    self._expire()
            with self._lock:
                self._drain()
        except BaseException as error:  # noqa: BLE001 - stop() and snapshot() raise it
            self._failure = error
        finally:
            with self._lock:  # snapshot() looks at these sockets
                for connection in list(self._connections):
                    self._close(connection)
                for sock in (*self._sockets.values(), *self._wake):
                    sock.close()
                self._selector.close()

    def _dispatch(self, data: Any, mask: int) -> None:
        if data is None:
            self._wake[0].recv(64)
        elif data == "syslog-udp":
            self._read_datagrams()
        elif isinstance(data, str):
            self._accept(data)
        else:
            if mask & selectors.EVENT_WRITE:
                self._flush(data)
            if mask & selectors.EVENT_READ and not data.closed:
                self._read(data)

    def _accept(self, listener: str) -> None:
        for _ in range(_BATCH):
            try:
                client, address = self._sockets[listener].accept()
            except BlockingIOError:
                return
            except OSError as error:
                self._gap(listener, f"a connection could not be accepted: {error.strerror}")
                return
            peer = _format_address(address)
            if len(self._connections) >= self._max_connections:
                limit = self._max_connections
                self._gap(listener, f"a connection over the limit of {limit} connections", peer)
                client.close()
                continue
            client.setblocking(False)
            with contextlib.suppress(OSError):
                client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, MAX_REPLY_BYTES)
            connection = _Connection(client, listener, peer)
            connection.session = _SESSIONS[listener](self, connection)
            self._connections.add(connection)
            self._selector.register(client, selectors.EVENT_READ, connection)
            self._flush(connection)

    def _read(self, connection: _Connection) -> bool:
        """Read once. True when bytes came in and there may be more."""
        try:
            data = connection.sock.recv(_READ_BYTES)
        except BlockingIOError:
            return False
        except OSError as error:
            self._failed(connection, f"the connection failed ({error.strerror})")
            return False
        if not data:
            self._finish(connection, "the client closed it")
            return False
        connection.active_ns = time.monotonic_ns()
        connection.first += data[: GAP_DATA_BYTES - len(connection.first)]
        try:
            connection.session.feed(data)
        except Exception as error:  # noqa: BLE001 - one bad connection must not stop the sink
            self._lost(connection, error)
            return False
        self._flush(connection)
        return not connection.closed

    def _flush(self, connection: _Connection) -> None:
        if connection.closed:
            return
        try:
            while connection.out:
                del connection.out[: connection.sock.send(connection.out)]
        except BlockingIOError:
            pass
        except OSError as error:
            self._failed(connection, f"the answer could not be sent ({error.strerror})")
            return
        if len(connection.out) > MAX_REPLY_BYTES:
            connection.session.gap("a connection was dropped: its answers were not read")
            self._close(connection)
            return
        wanted = selectors.EVENT_READ | (selectors.EVENT_WRITE if connection.out else 0)
        self._selector.modify(connection.sock, wanted, connection)
        if connection.closing and not connection.out and not connection.shut:
            connection.shut = True
            with contextlib.suppress(OSError):
                connection.sock.shutdown(socket.SHUT_WR)

    def _lost(self, connection: _Connection, error: Exception) -> None:
        connection.session.gap(
            f"an internal error lost this connection ({type(error).__name__}: {error})"
        )
        self._close(connection)

    def _finish(self, connection: _Connection, why: str) -> None:
        try:
            connection.session.end(why)
        except Exception as error:  # noqa: BLE001 - as in _read
            self._lost(connection, error)
        self._close(connection)

    def _failed(self, connection: _Connection, why: str) -> None:
        """A connection broke instead of ending, so what the client still held is gone."""
        before = self._gaps_total
        self._finish(connection, why)
        # After a whole webhook request or QUIT, the client had nothing left to say.
        if not connection.closing and self._gaps_total == before:
            self._gap(
                connection.listener,
                f"{why}: a reset can drop bytes the client had not yet sent",
                connection.peer,
                bytes(connection.first),
            )

    def _close(self, connection: _Connection) -> None:
        if connection.closed:
            return
        connection.closed = True
        self._connections.discard(connection)
        self._selector.unregister(connection.sock)
        connection.sock.close()

    def _expire(self) -> None:
        now = time.monotonic_ns()
        limit = self._idle_timeout_s * _NS_PER_S
        for connection in list(self._connections):
            if not connection.session.stays_open and now - connection.active_ns > limit:
                self._finish(connection, f"it was idle for {self._idle_timeout_s:g} s")

    def _read_datagrams(self) -> bool:
        """Read a batch of datagrams. True when none is left."""
        for _ in range(_BATCH):
            try:
                data, address = self._sockets["syslog-udp"].recvfrom(_READ_BYTES)
            except BlockingIOError:
                return True
            peer = _format_address(address)
            if not data:
                self._gap("syslog-udp", "an empty datagram arrived", peer)
                continue
            cap = self.max_message_bytes
            self._deliver("syslog-udp", peer, data[:cap], len(data) > cap)
        return False

    def _drain(self) -> None:
        """The window closes: read what had arrived, then close every connection."""
        deadline = time.monotonic() + _DRAIN_S
        for listener in self._sockets:
            if listener != "syslog-udp":
                self._accept(listener)
        for connection in list(self._connections):
            while self._read(connection):
                if time.monotonic() >= deadline:
                    connection.session.gap("data was still arriving when the window closed")
                    break
            if not connection.closed:
                self._finish(connection, "the window closed")
        if "syslog-udp" in self._sockets:
            while not self._read_datagrams():
                if time.monotonic() >= deadline:
                    self._gap("syslog-udp", "datagrams were still arriving when the window closed")
                    break
        for gap in self._kernel_gaps():
            self._gap(gap.listener, gap.reason)
