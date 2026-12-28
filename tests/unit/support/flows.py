# SPDX-License-Identifier: Apache-2.0
"""Rewrite a stand-in's requests into the records that a real flow source writes for them.

The stand-ins write one ``http_request`` record per request. A packet capture writes a SYN, a
SYN-ACK and the server's FIN for the same request, and a connection log with request lines writes
the accept, the request line and the close. A test that counts requests has to read both as one.
"""

from __future__ import annotations

import itertools
from pathlib import Path
from typing import Any

from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind

SHAPES = ("pcap", "log-requests")


def reshape(platform: Any, shape: str, platform_ip: str) -> None:
    """Make ``platform`` write each request from ``platform_ip`` as ``shape`` shows it.

    Each request gets a source port of its own, as each connection does. Other records, the
    toolkit's probe among them, are written as the stand-in wrote them.
    """
    made = platform.capture_factory
    ports = itertools.count(1_024)

    def capture_factory(root: Path | str) -> FlowCapture:
        capture = made(root)
        source = platform._source
        append = source.append

        def one(kind: FlowKind, src: str, sport: int, dst: str, dport: int) -> None:
            if kind is not FlowKind.HTTP_REQUEST or src != platform_ip:
                append(kind, src, sport, dst, dport)
                return
            port = next(ports)
            if shape == "pcap":
                append(FlowKind.TCP_SYN, src, port, dst, dport)
                append(FlowKind.TCP_ACCEPT, src, port, dst, dport)
                append(FlowKind.TCP_CLOSE, dst, dport, src, port)
            else:
                append(FlowKind.TCP_ACCEPT, src, port, dst, dport)
                append(FlowKind.HTTP_REQUEST, src, port, dst, dport)
                append(FlowKind.TCP_CLOSE, src, port, dst, dport)

        source.append = one
        return capture

    platform.capture_factory = capture_factory
