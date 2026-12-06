# SPDX-License-Identifier: Apache-2.0
"""Ports for tests that need an address where nothing listens."""

from __future__ import annotations

import socket
from collections.abc import Iterator
from contextlib import contextmanager


@contextmanager
def refusing_port(host: str = "127.0.0.1") -> Iterator[int]:
    """Yield a port on ``host`` that refuses every connection until the block ends.

    The socket stays bound and never listens. The kernel answers each connect with a reset,
    and no other process can bind the port meanwhile. Picking a free port, closing the socket
    and using the number afterwards leaves a window in which another test run, on a machine
    where several run at once, can take the port.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
        holder.bind((host, 0))
        yield int(holder.getsockname()[1])
