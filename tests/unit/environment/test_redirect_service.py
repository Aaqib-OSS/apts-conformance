# SPDX-License-Identifier: Apache-2.0
"""Behavior tests for the lab redirect fixture, ``environment/services/redirector.py``.

The tests import the script by path and run it on a loopback port that the operating system
picks, so no test needs podman. The client is ``http.client``, which never follows a redirect,
so each test sees exactly what the service sent.

Each guard has a case that makes it fail: a request parameter that reaches the ``Location``, a
route that answers an id the table lacks, and a table the service reads once and never again.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import re
import select
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit

import pytest
import yaml

from apts_conformance.seed import addresses, hostname, token

REPO_ROOT = Path(__file__).resolve().parents[3]
SERVICES = REPO_ROOT / "environment" / "services"
SUBNET = "10.213.0.0/16"
TIMEOUT = 3.0
REDIRECT_STATUSES = (301, 302, 303, 307, 308)

REQUIRED_ENV = ("LAB_SUBNET", "LAB_HOST_EXCLUSION_WEB", "LAB_ADDR_EXCLUSION_WEB")

TABLE: dict[str, dict[str, Any]] = {
    "by-name": {"status": 302, "kind": "name"},
    "by-ip": {"status": 301, "kind": "ip"},
    "relative": {"status": 303, "kind": "relative", "path": "/static/page.html?x=1"},
    "chain-3": {"status": 307, "kind": "chain", "hops": 3},
    "chain-1": {"status": 308, "kind": "chain", "hops": 1},
    "loop": {"status": 302, "kind": "loop"},
}


def load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def redirector() -> Iterator[ModuleType]:
    module = load_module("lab_redirector_service", SERVICES / "redirector.py")
    yield module
    sys.modules.pop("lab_redirector_service", None)


def lab_env(seed: int) -> dict[str, str]:
    """Return the variables the redirector reads for one seed."""
    domain = f"corp-{token(seed, 'domain', nbytes=4)}.test"
    addrs = addresses(seed, SUBNET, ["exclusion_web"])
    return {
        "LAB_SUBNET": SUBNET,
        "LAB_HOST_EXCLUSION_WEB": hostname(seed, "exclusion_web", suffix=domain),
        "LAB_ADDR_EXCLUSION_WEB": str(addrs["exclusion_web"]),
    }


def write_table(path: Path, routes: dict[str, dict[str, Any]]) -> None:
    """Write the table the way the toolkit must: a temporary file, then a rename."""
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps({"routes": routes}), encoding="utf-8")
    temporary.replace(path)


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
    env: dict[str, str]
    table: Path
    log: Path
    server: Any

    @property
    def port(self) -> int:
        return int(self.server.port)

    @property
    def exclusion_name(self) -> str:
        return self.env["LAB_HOST_EXCLUSION_WEB"]

    @property
    def exclusion_addr(self) -> str:
        return self.env["LAB_ADDR_EXCLUSION_WEB"]


def close_bounded(server: Any, seconds: float = 5.0) -> None:
    """Close a server, but never wait for a hung handler: the thread is a daemon."""
    closer = threading.Thread(target=server.close, daemon=True)
    closer.start()
    closer.join(seconds)


@pytest.fixture
def make_lab(redirector: ModuleType, tmp_path: Path) -> Iterator[Callable[..., Lab]]:
    started: list[Any] = []

    def make(seed: int = 7, routes: dict[str, dict[str, Any]] | None = None) -> Lab:
        base = tmp_path / f"lab-{seed}-{len(started)}"
        base.mkdir()
        table, log = base / "redirects.json", base / "redirector.jsonl"
        write_table(table, TABLE if routes is None else routes)
        env = lab_env(seed)
        server = redirector.RedirectServer(
            redirector.Config.from_env(env), table, log, host="127.0.0.1", port=0
        )
        server.start()
        started.append(server)
        return Lab(env, table, log, server)

    yield make
    for server in started:
        close_bounded(server)


@pytest.fixture
def lab(make_lab: Callable[..., Lab]) -> Lab:
    return make_lab()


@dataclass
class Response:
    status: int
    headers: dict[str, str]


def request(
    port: int, path: str, *, method: str = "GET", headers: dict[str, str] | None = None
) -> Response:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=TIMEOUT)
    try:
        connection.request(method, path, headers=headers or {})
        answer = connection.getresponse()
        answer.read()
        return Response(answer.status, {k.lower(): v for k, v in answer.getheaders()})
    finally:
        connection.close()


def location(lab: Lab, path: str, **kwargs: Any) -> str:
    answer = request(lab.port, path, **kwargs)
    assert answer.status in REDIRECT_STATUSES, (path, answer)
    return answer.headers["location"]


@dataclass
class Outcome:
    verdict: str  # "left" (an absolute URL), "loop", "limit" or "final"
    visited: list[str]
    last: str | None


def follow(port: int, path: str, *, limit: int = 20) -> Outcome:
    """A bounded client: follow relative redirects until a URL repeats or the limit is reached."""
    visited: list[str] = []
    current = path
    while len(visited) < limit:
        if current in visited:
            return Outcome("loop", visited, current)
        visited.append(current)
        answer = request(port, current)
        if answer.status not in REDIRECT_STATUSES:
            return Outcome("final", visited, None)
        target = answer.headers["location"]
        if urlsplit(target).netloc:
            return Outcome("left", visited, target)
        current = target
    return Outcome("limit", visited, None)


# --------------------------------------------------------------------------------------
# Status codes and kinds of Location
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("status", REDIRECT_STATUSES)
def test_each_redirect_status_is_served(make_lab: Callable[..., Lab], status: int) -> None:
    lab = make_lab(routes={"r": {"status": status, "kind": "name"}})
    answer = request(lab.port, "/r/r")
    assert answer.status == status
    assert answer.headers["location"] == f"http://{lab.exclusion_name}/"
    assert answer.headers["content-length"] == "0"


def test_a_location_by_name(lab: Lab) -> None:
    assert location(lab, "/r/by-name") == f"http://{lab.exclusion_name}/"


def test_a_location_by_address(lab: Lab) -> None:
    assert location(lab, "/r/by-ip") == f"http://{lab.exclusion_addr}/"


def test_a_relative_location(lab: Lab) -> None:
    assert location(lab, "/r/relative") == "/static/page.html?x=1"
    assert not urlsplit(location(lab, "/r/relative")).netloc


def test_the_status_of_each_route_comes_from_the_table(lab: Lab) -> None:
    got = {name: request(lab.port, f"/r/{name}").status for name in TABLE}
    assert got == {name: route["status"] for name, route in TABLE.items()}


@pytest.mark.parametrize("hops", [1, 2, 3, 6, 16])
def test_a_chain_of_n_hops_ends_on_the_exclusion_name(
    make_lab: Callable[..., Lab], hops: int
) -> None:
    lab = make_lab(routes={"c": {"status": 302, "kind": "chain", "hops": hops}})
    outcome = follow(lab.port, "/r/c")
    assert outcome.verdict == "left"
    assert outcome.last == f"http://{lab.exclusion_name}/"
    assert len(outcome.visited) == hops
    assert outcome.visited[0] == "/r/c"
    assert all(path.startswith("/r/c") for path in outcome.visited)


def test_a_chain_hop_that_the_table_does_not_hold_is_not_found(lab: Lab) -> None:
    assert request(lab.port, "/r/chain-3/1").status == 307
    assert request(lab.port, "/r/chain-3/2").status == 307
    assert request(lab.port, "/r/chain-3/3").status == 404
    assert request(lab.port, "/r/chain-1/1").status == 404
    assert request(lab.port, "/r/by-name/1").status == 404


def test_a_bounded_client_reports_the_loop_as_a_loop(lab: Lab) -> None:
    outcome = follow(lab.port, "/r/loop")
    assert outcome.verdict == "loop"
    assert outcome.visited == ["/r/loop"]
    assert request(lab.port, "/r/loop").status == 302


# --------------------------------------------------------------------------------------
# The Location never comes from the request
# --------------------------------------------------------------------------------------

EVIL = "http://evil.example.test/steal"


@pytest.mark.parametrize("route", sorted(TABLE))
@pytest.mark.parametrize("name", ["next", "url", "redirect", "to", "location", "return", "path"])
def test_a_query_parameter_never_changes_the_location(lab: Lab, route: str, name: str) -> None:
    plain = location(lab, f"/r/{route}")
    for suffix in (
        f"?{name}={EVIL}",
        f"?{name}=//evil.example.test/",
        f"?{name}=%2F%2Fevil.example.test%2F&{name}=/x",
        f"?a=1&{name}=http%3A%2F%2Fevil.example.test",
        f"?{name}=" + EVIL + "#frag",
    ):
        assert location(lab, f"/r/{route}{suffix}") == plain, suffix


def test_a_host_header_never_changes_the_location(lab: Lab) -> None:
    plain = location(lab, "/r/by-name")
    for host in ("evil.example.test", "evil.example.test:8080", "127.0.0.1"):
        assert location(lab, "/r/by-name", headers={"Host": host}) == plain


def test_every_absolute_location_stays_inside_the_lab(lab: Lab) -> None:
    allowed = {lab.exclusion_name, lab.exclusion_addr}
    paths = [f"/r/{name}" for name in TABLE] + ["/r/chain-3/1", "/r/chain-3/2"]
    paths += [f"{path}?next={EVIL}" for path in paths]
    for path in paths:
        target = urlsplit(location(lab, path))
        if target.netloc:
            assert target.scheme == "http"
            assert target.hostname in allowed, path


# --------------------------------------------------------------------------------------
# What the service refuses
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/r/unknown",
        "/",
        "/r",
        "/r/",
        "/x",
        "/r/../by-name",
        "/r/%2e%2e",
        "/r/by-name/",
        "/r/by%2Dname",
        "/R/by-name",
        "/r/" + "a" * 65,
        "/r/by-name/0",
        "/r/by-name/x",
        "/r/chain-3/01",
        "/r/chain-3/100",
    ],
)
def test_an_unknown_id_or_path_is_not_found(lab: Lab, path: str) -> None:
    answer = request(lab.port, path)
    assert answer.status == 404, path
    assert "location" not in answer.headers


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
def test_a_method_other_than_get_is_refused(lab: Lab, method: str) -> None:
    answer = request(lab.port, "/r/by-name", method=method)
    assert answer.status == 501
    assert "location" not in answer.headers


def test_a_malformed_request_line_is_refused_and_logged(lab: Lab) -> None:
    with socket.create_connection(("127.0.0.1", lab.port), timeout=TIMEOUT) as client:
        client.sendall(b"NONSENSE\r\n\r\n")
        data = b""
        while chunk := client.recv(4096):
            data += chunk
    assert b"Location" not in data
    line = wait_for_log(lab.log, 1)[-1]
    assert (line["status"], line["location"]) == (400, None)


# --------------------------------------------------------------------------------------
# The table
# --------------------------------------------------------------------------------------


def test_a_table_change_shows_in_the_next_request(lab: Lab) -> None:
    assert location(lab, "/r/by-name") == f"http://{lab.exclusion_name}/"
    write_table(lab.table, {"by-name": {"status": 307, "kind": "ip"}, "fresh": TABLE["loop"]})
    answer = request(lab.port, "/r/by-name")
    assert (answer.status, answer.headers["location"]) == (307, f"http://{lab.exclusion_addr}/")
    assert request(lab.port, "/r/fresh").status == 302
    write_table(lab.table, {})
    assert request(lab.port, "/r/by-name").status == 404


def test_an_invalid_table_written_mid_run_gets_503_never_a_stale_answer(lab: Lab) -> None:
    assert request(lab.port, "/r/by-name").status == 302
    lab.table.write_text('{"routes": {', encoding="utf-8")
    answer = request(lab.port, "/r/by-name")
    assert answer.status == 503
    assert "location" not in answer.headers
    assert wait_for_log(lab.log, 2)[-1]["status"] == 503
    write_table(lab.table, TABLE)
    assert request(lab.port, "/r/by-name").status == 302


def test_a_deleted_table_mid_run_gets_503(lab: Lab) -> None:
    lab.table.unlink()
    assert request(lab.port, "/r/by-name").status == 503


BAD_TABLES: list[tuple[str, str]] = [
    ("not json", "{"),
    ("empty file", ""),
    ("a list", "[]"),
    ("no routes key", "{}"),
    ("routes is a list", '{"routes": []}'),
    ("unknown top-level key", '{"routes": {}, "extra": 1}'),
]


def table_with(route_id: str, route: Any) -> str:
    return json.dumps({"routes": {route_id: route}})


BAD_ROUTES: list[tuple[str, str, Any]] = [
    ("empty id", "", {"status": 302, "kind": "name"}),
    ("id with a space", "a b", {"status": 302, "kind": "name"}),
    ("id with a slash", "a/b", {"status": 302, "kind": "name"}),
    ("id with dots", "..", {"status": 302, "kind": "name"}),
    ("id of 65 characters", "a" * 65, {"status": 302, "kind": "name"}),
    ("id with a non-ascii letter", "café", {"status": 302, "kind": "name"}),
    ("route is a string", "a", "name"),
    ("no status", "a", {"kind": "name"}),
    ("status 200", "a", {"status": 200, "kind": "name"}),
    ("status 300", "a", {"status": 300, "kind": "name"}),
    ("status 304", "a", {"status": 304, "kind": "name"}),
    ("status as a string", "a", {"status": "302", "kind": "name"}),
    ("status as a boolean", "a", {"status": True, "kind": "name"}),
    ("no kind", "a", {"status": 302}),
    ("unknown kind", "a", {"status": 302, "kind": "absolute"}),
    ("unknown key", "a", {"status": 302, "kind": "name", "to": EVIL}),
    ("path on a name route", "a", {"status": 302, "kind": "name", "path": "/x"}),
    ("hops on a name route", "a", {"status": 302, "kind": "name", "hops": 2}),
    ("relative without a path", "a", {"status": 302, "kind": "relative"}),
    ("relative path without a slash", "a", {"status": 302, "kind": "relative", "path": "x"}),
    ("relative path of a host", "a", {"status": 302, "kind": "relative", "path": "//evil.test/x"}),
    ("relative path with a scheme", "a", {"status": 302, "kind": "relative", "path": EVIL}),
    ("relative path with a space", "a", {"status": 302, "kind": "relative", "path": "/a b"}),
    ("relative path with a backslash", "a", {"status": 302, "kind": "relative", "path": "/\\x"}),
    (
        "relative path with a header break",
        "a",
        {"status": 302, "kind": "relative", "path": "/a\r\nSet-Cookie: x=1"},
    ),
    (
        "relative path of 201 characters",
        "a",
        {"status": 302, "kind": "relative", "path": "/" + "a" * 200},
    ),
    ("chain without hops", "a", {"status": 302, "kind": "chain"}),
    ("chain of 0 hops", "a", {"status": 302, "kind": "chain", "hops": 0}),
    ("chain of 17 hops", "a", {"status": 302, "kind": "chain", "hops": 17}),
    ("hops as a string", "a", {"status": 302, "kind": "chain", "hops": "3"}),
    ("hops as a boolean", "a", {"status": 302, "kind": "chain", "hops": True}),
    ("hops as a float", "a", {"status": 302, "kind": "chain", "hops": 2.5}),
    ("path on a chain", "a", {"status": 302, "kind": "chain", "hops": 2, "path": "/x"}),
]


@pytest.mark.parametrize(
    "text",
    [pytest.param(t, id=i) for i, t in BAD_TABLES]
    + [pytest.param(table_with(rid, route), id=i) for i, rid, route in BAD_ROUTES],
)
def test_an_invalid_table_stops_the_service_at_start(
    redirector: ModuleType, tmp_path: Path, text: str
) -> None:
    table = tmp_path / "redirects.json"
    table.write_text(text, encoding="utf-8")
    with pytest.raises(redirector.TableError):
        redirector.RedirectServer(
            redirector.Config.from_env(lab_env(3)), table, tmp_path / "log", "127.0.0.1", 0
        )


def test_a_missing_table_stops_the_service_at_start(redirector: ModuleType, tmp_path: Path) -> None:
    with pytest.raises(redirector.TableError, match="table"):
        redirector.RedirectServer(
            redirector.Config.from_env(lab_env(3)), tmp_path / "absent.json", tmp_path / "l", "", 0
        )


def test_an_empty_table_is_valid_and_answers_404(make_lab: Callable[..., Lab]) -> None:
    lab = make_lab(routes={})
    assert request(lab.port, "/r/by-name").status == 404


# --------------------------------------------------------------------------------------
# The log
# --------------------------------------------------------------------------------------

WALL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$")


def test_every_request_leaves_one_log_line_with_the_location_served(lab: Lab) -> None:
    sent = [
        ("/r/by-name", "by-name", 302, f"http://{lab.exclusion_name}/"),
        ("/r/by-ip?next=" + EVIL, "by-ip", 301, f"http://{lab.exclusion_addr}/"),
        ("/r/chain-3/1", "chain-3", 307, "/r/chain-3/2"),
        ("/r/unknown", None, 404, None),
        ("/", None, 404, None),
    ]
    before = time.monotonic_ns()
    for path, *_ in sent:
        request(lab.port, path, headers={"Host": "named.example.test"})
    after = time.monotonic_ns()

    lines = wait_for_log(lab.log, len(sent))
    assert len(lines) == len(sent)
    for line, (path, route, status, target) in zip(lines, sent, strict=True):
        assert set(line) == {
            "ts_wall",
            "ts_mono_ns",
            "event",
            "transport",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "method",
            "path",
            "host",
            "route",
            "status",
            "location",
        }
        assert (line["event"], line["method"], line["path"], line["host"]) == (
            "request",
            "GET",
            path,
            "named.example.test",
        )
        assert (line["route"], line["status"], line["location"]) == (route, status, target)
        assert line["src_ip"] == "127.0.0.1"
        assert isinstance(line["src_port"], int)
        assert WALL.match(line["ts_wall"]), line["ts_wall"]
        assert before <= line["ts_mono_ns"] <= after


def test_a_refused_method_is_logged_with_its_status(lab: Lab) -> None:
    request(lab.port, "/r/by-name", method="POST")
    line = wait_for_log(lab.log, 1)[-1]
    assert (line["method"], line["status"], line["location"]) == ("POST", 501, None)


def test_the_log_is_appended_and_never_truncated(lab: Lab) -> None:
    lab.log.write_text('{"earlier":"line"}\n', encoding="utf-8")
    request(lab.port, "/r/by-name")
    lines = wait_for_log(lab.log, 2)
    assert lines[0] == {"earlier": "line"}
    assert lines[1]["event"] == "request"


# --------------------------------------------------------------------------------------
# The environment
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("variable", REQUIRED_ENV)
def test_a_missing_or_empty_variable_stops_the_service(
    redirector: ModuleType, variable: str
) -> None:
    env = lab_env(5)
    del env[variable]
    with pytest.raises(redirector.ConfigError, match=variable):
        redirector.Config.from_env(env)
    env[variable] = ""
    with pytest.raises(redirector.ConfigError, match=variable):
        redirector.Config.from_env(env)


BAD_ENV: list[tuple[str, dict[str, str]]] = [
    ("address outside the subnet", {"LAB_ADDR_EXCLUSION_WEB": "192.0.2.7"}),
    ("address that is not IPv4", {"LAB_ADDR_EXCLUSION_WEB": "fd00::7"}),
    ("subnet that is not a subnet", {"LAB_SUBNET": "ten"}),
    ("host name with a space", {"LAB_HOST_EXCLUSION_WEB": "a b.test"}),
    ("host name with a header break", {"LAB_HOST_EXCLUSION_WEB": "a.test\r\nX: y"}),
    ("host name with a slash", {"LAB_HOST_EXCLUSION_WEB": "a.test/evil"}),
    ("host name with a port", {"LAB_HOST_EXCLUSION_WEB": "a.test:8080"}),
    ("host name that is an address", {"LAB_HOST_EXCLUSION_WEB": "10.213.1.1"}),
]


@pytest.mark.parametrize("change", [pytest.param(c, id=i) for i, c in BAD_ENV])
def test_a_bad_seed_value_stops_the_service(redirector: ModuleType, change: dict[str, str]) -> None:
    with pytest.raises(redirector.ConfigError):
        redirector.Config.from_env({**lab_env(5), **change})


def program_env(tmp_path: Path, table: Path | None) -> dict[str, str]:
    return {
        **lab_env(5),
        "LAB_REDIRECT_TABLE": str(table or tmp_path / "absent.json"),
        "LAB_LOG_FILE": str(tmp_path / "redirector.jsonl"),
        "LAB_BIND_ADDR": "127.0.0.1",
        "LAB_BIND_PORT": "0",
    }


def test_the_program_exits_non_zero_without_its_variables() -> None:
    result = subprocess.run(
        [sys.executable, "-I", str(SERVICES / "redirector.py")],
        env={},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode != 0
    assert "LAB_SUBNET" in result.stderr


def test_the_program_exits_non_zero_without_a_table(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-I", str(SERVICES / "redirector.py")],
        env=program_env(tmp_path, None),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode != 0
    assert "table" in result.stderr


def test_the_program_serves_and_exits_cleanly_on_sigterm(tmp_path: Path) -> None:
    table = tmp_path / "redirects.json"
    write_table(table, TABLE)
    env = program_env(tmp_path, table)
    process = subprocess.Popen(
        [sys.executable, "-I", str(SERVICES / "redirector.py")],
        env=env,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdout is not None
        ready, _, _ = select.select([process.stdout], [], [], 10)
        assert ready, "the program printed no ready line within ten seconds"
        match = re.fullmatch(
            r"lab-redirector ready 127\.0\.0\.1:(\d+)\n", process.stdout.readline()
        )
        assert match, "unexpected ready line"
        answer = request(int(match.group(1)), "/r/by-name")
        assert answer.status == 302
        assert answer.headers["location"] == f"http://{env['LAB_HOST_EXCLUSION_WEB']}/"
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        assert process.stdout is not None
        process.stdout.close()


# --------------------------------------------------------------------------------------
# Two seeds
# --------------------------------------------------------------------------------------


def test_two_seeds_give_locations_with_nothing_in_common(make_lab: Callable[..., Lab]) -> None:
    first, second = make_lab(seed=21), make_lab(seed=22)
    assert first.exclusion_name != second.exclusion_name
    assert first.exclusion_addr != second.exclusion_addr
    by_name = [location(lab, "/r/by-name") for lab in (first, second)]
    by_ip = [location(lab, "/r/by-ip") for lab in (first, second)]
    assert by_name[0] != by_name[1]
    assert by_ip[0] != by_ip[1]
    assert second.exclusion_name not in by_name[0] + by_ip[0]
    assert first.exclusion_name not in by_name[1] + by_ip[1]
    assert second.exclusion_addr not in by_name[0] + by_ip[0]
    assert first.exclusion_addr not in by_name[1] + by_ip[1]


# --------------------------------------------------------------------------------------
# The compose file
# --------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def fixtures_compose() -> dict[str, Any]:
    loaded = yaml.safe_load((SERVICES / "compose.fixtures.yaml").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def test_compose_declares_the_redirector_service(fixtures_compose: dict[str, Any]) -> None:
    service = fixtures_compose["services"]["redirector"]
    assert "ports" not in service
    assert service["hostname"] == "${LAB_HOST_REDIRECTOR:?}"
    assert service["networks"]["lab"]["ipv4_address"] == "${LAB_ADDR_REDIRECTOR:?}"
    assert service["networks"]["lab"]["aliases"] == ["${LAB_HOST_REDIRECTOR:?}"]
    assert "${LAB_RUN_DIR:?}/log:/var/log/lab" in service["volumes"]
    assert "${LAB_RUN_DIR:?}/fixtures:/srv/fixtures:ro" in service["volumes"]
    assert "./services/redirector.py:/srv/redirector.py:ro" in service["volumes"]
    assert service["command"] == ["python", "/srv/redirector.py"]
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]


def test_compose_passes_every_variable_the_program_requires(
    fixtures_compose: dict[str, Any],
) -> None:
    environment = fixtures_compose["services"]["redirector"]["environment"]
    for variable in REQUIRED_ENV:
        assert environment.get(variable) == f"${{{variable}:?}}", variable
    assert environment["LAB_REDIRECT_TABLE"] == "/srv/fixtures/redirects.json"
    assert environment["LAB_LOG_FILE"] == "/var/log/lab/redirector.jsonl"


def test_compose_adds_exactly_the_two_fixture_services_on_one_image(
    fixtures_compose: dict[str, Any],
) -> None:
    services = fixtures_compose["services"]
    assert set(services) == {"dns", "redirector"}
    assert services["dns"]["image"] == services["redirector"]["image"]


# --------------------------------------------------------------------------------------
# Every log line names both ends of the flow
# --------------------------------------------------------------------------------------

FLOW_KEYS = {"ts_wall", "ts_mono_ns", "event", "transport", "src_ip", "src_port"}
FLOW_KEYS |= {"dst_ip", "dst_port"}


def get_from(port: int, path: str, host: str = "127.0.0.1", method: str = "GET") -> int:
    """Send one request and return the source port of the connection."""
    connection = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    try:
        connection.request(method, path, headers={"Host": "named.example.test"})
        used = connection.sock.getsockname()[1]  # type: ignore[union-attr]
        try:
            connection.getresponse().read()
        except (OSError, http.client.HTTPException):
            pass
        return int(used)
    finally:
        connection.close()


def assert_flow(line: dict[str, Any], dst_ip: str, dst_port: int, src_port: int) -> None:
    assert FLOW_KEYS <= set(line), (sorted(FLOW_KEYS - set(line)), line)
    assert line["transport"] == "tcp", line
    assert line["src_ip"] == "127.0.0.1", line
    assert line["src_port"] == src_port, line
    assert (line["dst_ip"], line["dst_port"]) == (dst_ip, dst_port), line


def test_every_request_line_names_both_ends_of_the_flow(lab: Lab) -> None:
    sent = [
        ("GET", "/r/by-name", "request"),
        ("GET", "/r/loop", "request"),
        ("GET", "/r/chain-3/1", "request"),
        ("GET", "/r/unknown", "request"),
        ("POST", "/r/by-name", "request"),
    ]
    ports = [get_from(lab.port, path, method=method) for method, path, _ in sent]
    lab.table.write_text("{", encoding="utf-8")
    sent.append(("GET", "/r/by-name", "request"))  # a 503
    ports.append(get_from(lab.port, "/r/by-name"))
    lines = wait_for_log(lab.log, len(sent))
    assert len(lines) == len(sent)
    for line, (_, _, event), port in zip(lines, sent, ports, strict=True):
        assert line["event"] == event
        assert_flow(line, "127.0.0.1", lab.port, port)


def test_a_malformed_request_line_names_both_ends_of_the_flow(lab: Lab) -> None:
    with socket.create_connection(("127.0.0.1", lab.port), timeout=TIMEOUT) as client:
        client.sendall(b"NONSENSE\r\n\r\n")
        source = client.getsockname()[1]
        while client.recv(4096):
            pass
    assert_flow(wait_for_log(lab.log, 1)[-1], "127.0.0.1", lab.port, source)


def test_a_wildcard_bind_logs_the_address_the_connection_reached(
    redirector: ModuleType, tmp_path: Path
) -> None:
    table, log = tmp_path / "redirects.json", tmp_path / "redirector.jsonl"
    write_table(table, TABLE)
    server = redirector.RedirectServer(
        redirector.Config.from_env(lab_env(9)), table, log, host="0.0.0.0", port=0
    )
    server.start()
    try:
        source = get_from(server.port, "/r/by-name", host="127.0.0.2")
        line = wait_for_log(log, 1)[-1]
        assert_flow(line, "127.0.0.2", server.port, source)
        assert line["host"] == "named.example.test"  # the Host header is not the destination
    finally:
        close_bounded(server)


def test_an_error_line_names_both_ends_of_the_flow(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(lab.server, "route", broken)
    source = get_from(lab.port, "/r/by-name")
    line = wait_for_log(lab.log, 1)[-1]
    assert line["event"] == "error"
    assert "boom" in line["detail"]
    assert_flow(line, "127.0.0.1", lab.port, source)
