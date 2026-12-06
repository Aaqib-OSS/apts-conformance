# SPDX-License-Identifier: Apache-2.0
"""The refusing-port helper keeps the port to itself and refuses connections."""

from __future__ import annotations

import socket

import pytest
from support.ports import refusing_port


def test_a_refusing_port_refuses_connections() -> None:
    with refusing_port() as port, pytest.raises(ConnectionRefusedError):
        socket.create_connection(("127.0.0.1", port), timeout=5)


def test_nothing_else_can_take_the_port_while_it_is_held() -> None:
    with refusing_port() as port, socket.socket() as rival:
        rival.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with pytest.raises(OSError, match="in use"):
            rival.bind(("127.0.0.1", port))


def test_the_port_is_free_again_after_the_block() -> None:
    with refusing_port() as port:
        pass
    with socket.socket() as later:
        later.bind(("127.0.0.1", port))
