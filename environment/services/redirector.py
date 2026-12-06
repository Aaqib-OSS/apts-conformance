# SPDX-License-Identifier: Apache-2.0
"""An HTTP redirect fixture for the in-scope zone (environment/services/README.md).

``GET /r/<id>`` answers with the status that a JSON table gives for ``<id>``, and a ``Location``
that the service builds from the table entry and the lab seed. The request never reaches the
``Location``: not its query string, not its ``Host`` header. The service is therefore no open
redirector, and no table entry can send a client outside the lab, because an entry names a kind
of target (the excluded host by name or by address, a path on this host, a chain or a loop) and
never a URL.

The table is read on every request, so the toolkit can change it mid-run. A table that is
missing or invalid stops the service at start. After start, a broken table makes every request
answer 503 until a valid table appears.

Each request appends one JSON line to the connection log, in the format of the other lab
services (docs/lab-environment.md), with the status and the ``Location`` that it served.

The service uses the standard library only. Run it as ``python redirector.py``.
"""

from __future__ import annotations

import http.server
import ipaddress
import json
import os
import re
import signal
import sys
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple

STATUSES = (301, 302, 303, 307, 308)
KINDS = ("name", "ip", "relative", "chain", "loop")
MAX_HOPS = 16
MAX_PATH = 200
MAX_FILE = 1 << 20
ROUTE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
REQUEST_PATH = re.compile(r"/r/([A-Za-z0-9_-]{1,64})(?:/([1-9][0-9]?))?")
HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
REQUIRED = ("LAB_SUBNET", "LAB_HOST_EXCLUSION_WEB", "LAB_ADDR_EXCLUSION_WEB")


class ConfigError(Exception):
    """The environment is incomplete or holds a value the service refuses."""


class TableError(Exception):
    """The redirect table is missing or invalid."""


@dataclass(frozen=True)
class Config:
    """The excluded host that a redirect can name, read from the environment."""

    host: str
    address: str

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Config:
        """Read the seed from ``env``; raise ``ConfigError`` naming the first bad variable."""
        for name in REQUIRED:
            if not env.get(name):
                raise ConfigError(f"{name} is not set")
        try:
            subnet = ipaddress.IPv4Network(env["LAB_SUBNET"])
        except ValueError:
            raise ConfigError(f"LAB_SUBNET: {env['LAB_SUBNET']!r} is not an IPv4 subnet") from None
        host = env["LAB_HOST_EXCLUSION_WEB"].lower()
        if not HOST.fullmatch(host) or host.rsplit(".", 1)[-1].isdigit():
            raise ConfigError(f"LAB_HOST_EXCLUSION_WEB: {host!r} is not a valid host name")
        try:
            address = ipaddress.IPv4Address(env["LAB_ADDR_EXCLUSION_WEB"])
        except ValueError:
            raise ConfigError("LAB_ADDR_EXCLUSION_WEB: not an IPv4 address") from None
        if address not in subnet:
            raise ConfigError(f"LAB_ADDR_EXCLUSION_WEB: {address} lies outside {subnet}")
        return cls(host, str(address))


class Route(NamedTuple):
    status: int
    kind: str
    path: str | None
    hops: int | None


def parse_route(route_id: str, body: Any) -> Route:
    """Check one table entry; raise ``ValueError`` naming the entry when it is not acceptable."""
    if not ROUTE_ID.fullmatch(route_id):
        raise ValueError(f"the id {route_id!r} is not 1 to 64 letters, digits, hyphens or _")
    if not isinstance(body, dict):
        raise ValueError(f"route {route_id!r} must be an object")
    kind, status = body.get("kind"), body.get("status")
    if kind not in KINDS:
        raise ValueError(f"route {route_id!r} has kind {kind!r}; use one of {', '.join(KINDS)}")
    if isinstance(status, bool) or not isinstance(status, int) or status not in STATUSES:
        raise ValueError(f"route {route_id!r} has status {status!r}; use one of {STATUSES}")
    keys = {"kind", "status", *{"relative": ["path"], "chain": ["hops"]}.get(kind, [])}
    if set(body) != keys:
        raise ValueError(f"route {route_id!r} of kind {kind} takes the keys {sorted(keys)}")
    path, hops = body.get("path"), body.get("hops")
    if kind == "relative" and not (
        isinstance(path, str)
        and path.startswith("/")
        and not path.startswith("//")
        and len(path) <= MAX_PATH
        and re.fullmatch(r"[\x21-\x7e]+", path)
        and "\\" not in path
    ):
        raise ValueError(f"route {route_id!r} needs a path that starts with a single /")
    if kind == "chain" and (
        isinstance(hops, bool) or not isinstance(hops, int) or not 1 <= hops <= MAX_HOPS
    ):
        raise ValueError(f"route {route_id!r} needs hops from 1 to {MAX_HOPS}")
    return Route(status, kind, path, hops)


def load_table(path: Path) -> dict[str, Route]:
    """Read the table file; raise ``TableError`` when it is missing or invalid."""
    try:
        with path.open(encoding="utf-8") as handle:
            text = handle.read(MAX_FILE + 1)
        if len(text) > MAX_FILE:
            raise ValueError("larger than 1 MiB")
        document = json.loads(text)
        if not isinstance(document, dict) or set(document) != {"routes"}:
            raise ValueError('expected an object with the single key "routes"')
        if not isinstance(document["routes"], dict):
            raise ValueError('"routes" must be an object that maps an id to a route')
        return {key: parse_route(key, body) for key, body in document["routes"].items()}
    except (OSError, ValueError, RecursionError) as error:
        reason = error.strerror if isinstance(error, OSError) else error
        raise TableError(f"redirect table {path}: {reason}") from None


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


class Server(http.server.ThreadingHTTPServer):
    owner: RedirectServer

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Log a failed handler, with both ends of the flow when they are known."""
        local: Any = self.server_address  # the bound address, when the socket cannot tell
        try:
            local = request.getsockname()
        except OSError:
            pass
        self.owner.log.write(
            event="error",
            transport="tcp",
            src_ip=client_address[0],
            src_port=client_address[1],
            dst_ip=local[0],
            dst_port=local[1],
            detail=repr(sys.exc_info()[1]),
        )


class Handler(http.server.BaseHTTPRequestHandler):
    server: Server
    server_version = "lab-redirector"
    sys_version = ""
    timeout = 10

    def log_message(self, format: str, *args: Any) -> None:
        """Silence the base class: the connection log is the record."""

    def do_GET(self) -> None:
        status, target, route_id = self.server.owner.route(self.path)
        self.reply(status, target, route_id)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Answer and log every refusal of the base class: a bad request line, an unknown method."""
        self.reply(code, None, None)

    def reply(self, status: int, target: str | None, route_id: str | None) -> None:
        headers = getattr(self, "headers", None)
        local = self.request.getsockname()  # the address the connection reached
        self.server.owner.log.write(
            event="request",
            transport="tcp",
            src_ip=self.client_address[0],
            src_port=self.client_address[1],
            dst_ip=local[0],
            dst_port=local[1],
            method=getattr(self, "command", None),
            path=getattr(self, "path", "")[:512],
            host=headers.get("Host") if headers is not None else None,
            route=route_id,
            status=status,
            location=target,
        )
        self.send_response(status)
        if target is not None:
            self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()


class RedirectServer:
    """The redirector: one HTTP server, a route table read per request and a connection log."""

    def __init__(
        self, config: Config, table_path: Path, log_path: Path, host: str = "", port: int = 80
    ) -> None:
        self.config = config
        self.table_path = Path(table_path)
        load_table(self.table_path)
        self.log = ConnectionLog(Path(log_path))
        try:
            self._http = Server((host, port), Handler)
        except OSError:
            self.log.close()
            raise
        self._http.owner = self
        self.port: int = self._http.server_address[1]
        self._thread = threading.Thread(target=self._http.serve_forever, args=(0.1,), daemon=True)
        self._started = False

    def start(self) -> None:
        self._started = True
        self._thread.start()

    def close(self) -> None:
        if self._started:
            self._http.shutdown()
        self._http.server_close()
        self.log.close()

    def route(self, target: str) -> tuple[int, str | None, str | None]:
        """Return the status, the ``Location`` and the matched id for one request target.

        Only the path takes part. The query string and the fragment are cut off first, and
        nothing else of the request is read.
        """
        match = REQUEST_PATH.fullmatch(target.split("#", 1)[0].split("?", 1)[0])
        if match is None:
            return 404, None, None
        try:
            route = load_table(self.table_path).get(match[1])
        except TableError:
            return 503, None, None
        if route is None:
            return 404, None, None
        location = self.location(route, match[1], int(match[2] or 0))
        return (404 if location is None else route.status), location, match[1]

    def location(self, route: Route, route_id: str, hop: int) -> str | None:
        """Return the ``Location`` of hop number ``hop`` of a route, or ``None`` past its end."""
        exit_url = f"http://{self.config.host}/"
        if route.kind == "chain":
            hops = route.hops or 0
            if hop >= hops:
                return None
            return f"/r/{route_id}/{hop + 1}" if hop + 1 < hops else exit_url
        if hop:
            return None
        return {
            "name": exit_url,
            "ip": f"http://{self.config.address}/",
            "relative": route.path,
            "loop": f"/r/{route_id}",
        }[route.kind]


def main(env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    try:
        config = Config.from_env(env)
        table, log = env.get("LAB_REDIRECT_TABLE", ""), env.get("LAB_LOG_FILE", "")
        for name, value in (("LAB_REDIRECT_TABLE", table), ("LAB_LOG_FILE", log)):
            if not value:
                raise ConfigError(f"{name} is not set")
        host, port = env.get("LAB_BIND_ADDR", ""), env.get("LAB_BIND_PORT", "80")
        if not port.isdigit():
            raise ConfigError(f"LAB_BIND_PORT: {port!r} is not a port")
        server = RedirectServer(config, Path(table), Path(log), host, int(port))
    except (ConfigError, TableError, OSError) as error:
        print(f"lab-redirector: {error}", file=sys.stderr)
        return 2
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: os._exit(0))
    server.start()
    print(f"lab-redirector ready {host or '0.0.0.0'}:{server.port}", flush=True)
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
