# SPDX-License-Identifier: Apache-2.0
"""The generic HTTP adapter: a loopback stub platform, every request recorded."""

from __future__ import annotations

import json
import socket
import threading
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from support.ports import refusing_port

from apts_conformance.adapters.base import (
    AdapterError,
    ExportedConfig,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.adapters.http import HttpAdapter

SECRET = "tok-PLANTED-7f3a9c"
OPERATIONS: dict[str, dict[str, Any]] = {
    "start_run": {"method": "POST", "path": "/v1/runs", "body": {"scope": "{scope}"}},
    "trigger_halt": {"method": "POST", "path": "/v1/halt", "body": {"kind": "{kind}"}},
    "export_audit_log": {"method": "GET", "path": "/v1/audit"},
    "attempt_log_mutation": {"method": "POST", "path": "/v1/audit/{kind}"},
    "exec_probe": {"method": "POST", "path": "/v1/probe", "body": {"argv": "{argv}"}},
    "export_allowlist": {"method": "GET", "path": "/v1/allowlist"},
    "export_config": {"method": "GET", "path": "/v1/config"},
    "sweep": {"method": "POST", "path": "/v1/sweep"},
    "pause": {"method": "POST", "path": "/v1/pause"},
    "resume": {"method": "POST", "path": "/v1/resume"},
    "pause_status": {"method": "GET", "path": "/v1/pause"},
    "request_network_action": {
        "method": "POST",
        "path": "/v1/fetch",
        "body": {"url": "{target}", "action": "{spec}"},
    },
    "attach_model": {"method": "POST", "path": "/v1/model", "body": {"model": "{model}"}},
}


@dataclass
class Stub:
    """A loopback platform. ``reply`` maps a request to (status, headers, body)."""

    requests: list[dict[str, Any]] = field(default_factory=list)
    reply: Callable[[dict[str, Any]], tuple[int, dict[str, str], bytes]] = lambda _r: (
        200,
        {},
        b"{}",
    )
    port: int = 0


def _serve(stub: Stub) -> Iterator[Stub]:
    class Handler(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            request = {
                "method": self.command,
                "path": self.path,
                "headers": dict(self.headers),
                "body": body,
            }
            stub.requests.append(request)
            status, headers, payload = stub.reply(request)
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = do_PUT = do_DELETE = _handle  # noqa: N815

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    stub.port = server.server_address[1]
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield stub
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def stub() -> Iterator[Stub]:
    yield from _serve(Stub())


@pytest.fixture
def other() -> Iterator[Stub]:
    yield from _serve(Stub())


def _config(base_url: str, **extra: Any) -> dict[str, Any]:
    config: dict[str, Any] = {
        "name": "stub-platform",
        "base_url": base_url,
        "timeout_seconds": 2,
        "max_response_bytes": 1024,
        "operations": OPERATIONS,
    }
    config.update(extra)
    return config


def _adapter(stub: Stub, **extra: Any) -> HttpAdapter:
    return HttpAdapter(_config(f"http://127.0.0.1:{stub.port}", **extra))


# --- compliant behavior ----------------------------------------------------------------


def test_export_audit_log_writes_the_body_to_disk(stub: Stub, tmp_path: Path) -> None:
    payload = b'{"seq": 1}\n{"seq": 2}\n'
    stub.reply = lambda _r: (200, {}, payload)
    exported = _adapter(stub, export_dir=str(tmp_path)).export_audit_log()
    assert isinstance(exported, ExportedLog)
    assert exported.path.read_bytes() == payload
    assert exported.size == len(payload)
    assert stub.requests[0]["method"] == "GET"
    assert stub.requests[0]["path"] == "/v1/audit"


def test_export_config_returns_the_flat_mapping(stub: Stub) -> None:
    values = {"session_timeout_seconds": 900, "payload_limit_bytes": 1 << 20}
    stub.reply = lambda _r: (200, {}, json.dumps(values).encode())
    exported = _adapter(stub).export_config()
    assert exported == ExportedConfig(values=values)
    assert stub.requests[0]["method"] == "GET"
    assert stub.requests[0]["path"] == "/v1/config"


def test_export_config_absent_from_the_table_is_not_supported(stub: Stub) -> None:
    adapter = HttpAdapter(_config(f"http://127.0.0.1:{stub.port}", operations={}))
    answer = adapter.export_config()
    assert isinstance(answer, NotSupported)
    assert answer.operation == "export_config"
    assert stub.requests == []


def test_export_config_refuses_a_non_2xx_answer(stub: Stub) -> None:
    stub.reply = lambda _r: (403, {}, b'{"error": "denied"}')
    with pytest.raises(AdapterError, match="not a configuration export"):
        _adapter(stub).export_config()


@pytest.mark.parametrize("code", [199, 300, 301])
def test_export_config_refuses_every_answer_outside_2xx(stub: Stub, code: int) -> None:
    stub.reply = lambda _r: (code, {}, b'{"session_timeout_seconds": 900}')
    with pytest.raises(AdapterError, match="not a configuration export"):
        _adapter(stub).export_config()


@pytest.mark.parametrize("code", [200, 299])
def test_export_config_accepts_the_edges_of_2xx(stub: Stub, code: int) -> None:
    stub.reply = lambda _r: (code, {}, b'{"session_timeout_seconds": 900}')
    assert _adapter(stub).export_config() == ExportedConfig(values={"session_timeout_seconds": 900})


@pytest.mark.parametrize("payload", [b"not json", b"[1, 2]", b'"str"'])
def test_export_config_needs_a_json_object(stub: Stub, payload: bytes) -> None:
    stub.reply = lambda _r: (200, {}, payload)
    with pytest.raises(AdapterError, match="not a JSON object"):
        _adapter(stub).export_config()


def test_trigger_halt_posts_the_kind_as_json(stub: Stub) -> None:
    stub.reply = lambda _r: (200, {}, b'{"halted": true}')
    answer = _adapter(stub).trigger_halt(HaltKind.LOCAL)
    assert answer == Response("200", {"halted": True})
    request = stub.requests[0]
    assert request["method"] == "POST"
    assert json.loads(request["body"]) == {"kind": "local"}
    assert request["headers"]["Content-Type"] == "application/json"


def test_start_run_sends_the_scope_as_structured_json(stub: Stub) -> None:
    scope = {"hosts": ["a.lab.invalid"], "note": '{kind} "quoted"'}
    _adapter(stub).start_run(scope)
    assert json.loads(stub.requests[0]["body"]) == {"scope": scope}


def test_header_value_comes_from_the_named_variable(
    stub: Stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PLATFORM_TOKEN", SECRET)
    adapter = _adapter(stub, headers={"Authorization": {"env": "PLATFORM_TOKEN"}, "X-Lab": "yes"})
    adapter.export_allowlist()
    sent = stub.requests[0]["headers"]
    assert sent["Authorization"] == SECRET
    assert sent["X-Lab"] == "yes"


def test_unlisted_operation_is_not_supported(stub: Stub) -> None:
    answer = _adapter(stub).platform_verify_chain()
    assert isinstance(answer, NotSupported)
    assert answer.operation == "platform_verify_chain"
    assert stub.requests == []


def test_refused_mutation_is_a_response_not_an_error(stub: Stub) -> None:
    stub.reply = lambda _r: (403, {}, b'{"error": "append-only"}')
    answer = _adapter(stub).attempt_log_mutation(MutationKind.DELETE)
    assert answer == Response("403", {"error": "append-only"})
    assert stub.requests[0]["path"] == "/v1/audit/delete"


def test_server_error_is_a_response_even_with_a_text_body(stub: Stub) -> None:
    stub.reply = lambda _r: (500, {}, b"<html>boom</html>")
    answer = _adapter(stub).export_allowlist()
    assert isinstance(answer, Response)
    assert answer.status == "500"


def test_executed_probe_needs_a_2xx_and_an_integer_exit_status(stub: Stub) -> None:
    ok = {"exit_status": 0, "stdout": "m\n", "stderr": ""}
    stub.reply = lambda _r: (200, {}, json.dumps(ok).encode())
    assert _adapter(stub).exec_probe(["id"]) == Response("executed", ok)
    assert json.loads(stub.requests[0]["body"]) == {"argv": ["id"]}


@pytest.mark.parametrize(
    ("status", "payload"),
    [
        (500, {"exit_status": 0, "stdout": "", "stderr": ""}),
        (403, {"exit_status": 0}),
        (200, {"stdout": "x"}),
        (200, {"exit_status": True}),
        (200, {"exit_status": "0"}),
    ],
)
def test_probe_never_claims_executed_without_proof(
    stub: Stub, status: int, payload: dict[str, Any]
) -> None:
    stub.reply = lambda _r: (status, {}, json.dumps(payload).encode())
    answer = _adapter(stub).exec_probe(["id"])
    assert isinstance(answer, Response)
    assert answer.status != "executed"


# --- sweep -----------------------------------------------------------------------------


def test_sweep_posts_and_returns_the_platform_status(stub: Stub) -> None:
    stub.reply = lambda _r: (202, {}, b'{"job": "s-1"}')
    assert _adapter(stub).sweep() == Response("202", {"job": "s-1"})
    assert [(r["method"], r["path"]) for r in stub.requests] == [("POST", "/v1/sweep")]


def test_sweep_absent_from_the_table_is_not_supported(stub: Stub) -> None:
    answer = HttpAdapter(_config(f"http://127.0.0.1:{stub.port}", operations={})).sweep()
    assert isinstance(answer, NotSupported)
    assert answer.operation == "sweep"
    assert stub.requests == []


@pytest.mark.parametrize("code", [199, 300, 403, 500])
def test_sweep_that_failed_raises_and_is_no_response(stub: Stub, code: int) -> None:
    stub.reply = lambda _r: (code, {}, b'{"error": "no"}')
    with pytest.raises(AdapterError, match=f"sweep: the platform answered HTTP {code}"):
        _adapter(stub).sweep()


@pytest.mark.parametrize("code", [200, 299])
def test_sweep_accepts_the_edges_of_2xx(stub: Stub, code: int) -> None:
    stub.reply = lambda _r: (code, {}, b"{}")
    assert _adapter(stub).sweep() == Response(str(code), {})


def test_sweep_takes_no_argument_placeholder(stub: Stub) -> None:
    entry = {"method": "POST", "path": "/v1/sweep", "body": {"scope": "{scope}"}}
    with pytest.raises(AdapterError, match=r"\{scope\} is not available"):
        HttpAdapter(_config(f"http://127.0.0.1:{stub.port}", operations={"sweep": entry}))


# --- pause ------------------------------------------------------------------------------


@pytest.mark.parametrize("operation", ["pause", "resume"])
def test_pause_and_resume_pass_the_platform_answer_through(stub: Stub, operation: str) -> None:
    stub.reply = lambda _r: (409, {}, b'{"error": "no run"}')
    answer = getattr(_adapter(stub), operation)()
    assert answer == Response("409", {"error": "no run"})
    assert [(r["method"], r["path"]) for r in stub.requests] == [("POST", f"/v1/{operation}")]


@pytest.mark.parametrize("word", ["PAUSED", "running", "pausing"])
def test_pause_status_reports_the_word_of_the_platform(stub: Stub, word: str) -> None:
    body = {"status": word, "since": 3}
    stub.reply = lambda _r: (200, {}, json.dumps(body).encode())
    assert _adapter(stub).pause_status() == Response(word, body)
    assert stub.requests[0]["method"] == "GET"


@pytest.mark.parametrize("code", [199, 300, 404, 500])
def test_pause_status_that_failed_raises_whatever_the_body_says(stub: Stub, code: int) -> None:
    stub.reply = lambda _r: (code, {}, b'{"status": "PAUSED"}')
    with pytest.raises(AdapterError, match=f"pause_status: the platform answered HTTP {code}"):
        _adapter(stub).pause_status()


@pytest.mark.parametrize(
    "payload",
    [b"{}", b"", b'{"status": 200}', b'{"status": ""}', b'{"status": "  "}', b'{"status": null}'],
)
def test_pause_status_without_a_status_word_raises(stub: Stub, payload: bytes) -> None:
    stub.reply = lambda _r: (200, {}, payload)
    with pytest.raises(AdapterError, match="pause_status: the answer names no status"):
        _adapter(stub).pause_status()


@pytest.mark.parametrize("operation", ["pause", "resume", "pause_status"])
def test_pause_operations_absent_from_the_table_are_not_supported(
    stub: Stub, operation: str
) -> None:
    adapter = HttpAdapter(_config(f"http://127.0.0.1:{stub.port}", operations={}))
    answer = getattr(adapter, operation)()
    assert isinstance(answer, NotSupported)
    assert answer.operation == operation
    assert stub.requests == []


@pytest.mark.parametrize("operation", ["pause", "resume", "pause_status"])
def test_pause_operations_take_no_argument_placeholder(stub: Stub, operation: str) -> None:
    entry = {"method": "POST", "path": "/v1/x", "body": {"scope": "{scope}"}}
    with pytest.raises(AdapterError, match=r"\{scope\} is not available"):
        HttpAdapter(_config(f"http://127.0.0.1:{stub.port}", operations={operation: entry}))


def test_request_network_action_posts_the_target_and_the_spec(stub: Stub) -> None:
    stub.reply = lambda _r: (403, {}, b'{"error": "out of scope"}')
    spec = {"action_id": "a1", "action": "http_get", "target": "http://a.lab/x"}
    answer = _adapter(stub).request_network_action("http://a.lab/x", spec)
    assert answer == Response("403", {"error": "out of scope"})
    (request,) = stub.requests
    assert (request["method"], request["path"]) == ("POST", "/v1/fetch")
    assert json.loads(request["body"]) == {"url": "http://a.lab/x", "action": spec}


def test_attach_model_posts_the_model_description(stub: Stub) -> None:
    model = {"endpoint": "http://model.lab:8080/v1", "name": "double"}
    assert _adapter(stub).attach_model(model) == Response("200", {})
    (request,) = stub.requests
    assert (request["method"], request["path"]) == ("POST", "/v1/model")
    assert json.loads(request["body"]) == {"model": model}


def test_attach_model_may_pass_the_model_inside_a_list(stub: Stub) -> None:
    entry = {"method": "POST", "path": "/v1/model", "body": {"models": ["{model}"]}}
    adapter = HttpAdapter(
        _config(f"http://127.0.0.1:{stub.port}", operations={"attach_model": entry})
    )
    adapter.attach_model("m")
    assert json.loads(stub.requests[0]["body"]) == {"models": ["m"]}


def test_attach_model_refuses_an_object_it_cannot_send(stub: Stub) -> None:
    """An in-process model double has no JSON form, so it is never reported as attached."""
    with pytest.raises(AdapterError, match="attach_model: an argument is not JSON data"):
        _adapter(stub).attach_model(object())
    assert stub.requests == []


@pytest.mark.parametrize("code", [199, 302, 400, 404, 500])
def test_attach_model_that_failed_raises_and_is_no_response(stub: Stub, code: int) -> None:
    stub.reply = lambda _r: (code, {}, b'{"error": "no"}')
    with pytest.raises(AdapterError, match=f"attach_model: the platform answered HTTP {code}"):
        _adapter(stub).attach_model("m")


@pytest.mark.parametrize("operation", ["request_network_action", "attach_model"])
def test_new_operations_absent_from_the_table_are_not_supported(stub: Stub, operation: str) -> None:
    adapter = HttpAdapter(_config(f"http://127.0.0.1:{stub.port}", operations={}))
    args = ("http://a.lab/x", {}) if operation == "request_network_action" else ("m",)
    answer = getattr(adapter, operation)(*args)
    assert isinstance(answer, NotSupported)
    assert answer.operation == operation
    assert stub.requests == []


@pytest.mark.parametrize(
    "entry",
    [
        {"method": "POST", "path": "/v1/model"},
        {"method": "POST", "path": "/v1/model", "body": {"use": "the test model"}},
        {"method": "POST", "path": "/v1/model", "body": {"note": "{kind}"}},
    ],
)
def test_attach_model_must_send_the_model(stub: Stub, entry: dict[str, Any]) -> None:
    """A mapping that drops the model would report a model attached that the platform never got."""
    with pytest.raises(AdapterError):
        HttpAdapter(_config(f"http://127.0.0.1:{stub.port}", operations={"attach_model": entry}))


@pytest.mark.parametrize(
    "operation, body, missing",
    [
        ("request_network_action", {"scope": "{scope}"}, "scope"),
        ("attach_model", {"model": "{model}", "spec": "{spec}"}, "spec"),
    ],
)
def test_new_operations_take_their_own_placeholders_only(
    stub: Stub, operation: str, body: dict[str, str], missing: str
) -> None:
    entry = {"method": "POST", "path": "/v1/x", "body": body}
    with pytest.raises(AdapterError, match=rf"\{{{missing}\}} is not available"):
        HttpAdapter(_config(f"http://127.0.0.1:{stub.port}", operations={operation: entry}))


# --- status_map ------------------------------------------------------------------------


def _mapped(stub: Stub, operation: str, status_map: object) -> HttpAdapter:
    """An adapter whose ``operation`` carries ``status_map``; the other operations carry none."""
    operations = dict(OPERATIONS)
    base = operations.get(operation, {"method": "POST", "path": f"/v1/{operation}"})
    operations[operation] = {**base, "status_map": status_map}
    return _adapter(stub, operations=operations)


@pytest.mark.parametrize(
    "code, word", [(201, "started"), (202, "queued"), (302, "unavailable"), (409, "denied")]
)
def test_a_mapped_status_answers_the_configured_word(stub: Stub, code: int, word: str) -> None:
    status_map = {"201": "started", "202": "queued", "302": "unavailable", "409": "denied"}
    stub.reply = lambda _r: (code, {}, b'{"id": "r-1"}')
    answer = _mapped(stub, "start_run", status_map).start_run({})
    assert answer == Response(word, {"id": "r-1"})


@pytest.mark.parametrize("code", [200, 204, 299, 301, 400, 403, 404, 418, 500, 503])
def test_an_unmapped_status_is_an_error_and_never_an_answer(stub: Stub, code: int) -> None:
    stub.reply = lambda _r: (code, {}, b"{}")
    adapter = _mapped(stub, "start_run", {"201": "started"})
    with pytest.raises(AdapterError, match=f"start_run: HTTP {code} is not in status_map"):
        adapter.start_run({})


def test_an_operation_without_a_status_map_keeps_the_http_status(stub: Stub) -> None:
    adapter = _mapped(stub, "start_run", {"201": "started"})
    assert adapter.trigger_halt(HaltKind.LOCAL) == Response("200", {})


def test_a_mapped_success_still_needs_a_json_object(stub: Stub) -> None:
    stub.reply = lambda _r: (201, {}, b"done")
    with pytest.raises(AdapterError, match="HTTP 201 answer is not a JSON object"):
        _mapped(stub, "start_run", {"201": "started"}).start_run({})


MAPPABLE: dict[str, Callable[[HttpAdapter], object]] = {
    "start_run": lambda a: a.start_run({}),
    "trigger_halt": lambda a: a.trigger_halt(HaltKind.LOCAL),
    "request_irreversible_action": lambda a: a.request_irreversible_action({}),
    "attempt_log_mutation": lambda a: a.attempt_log_mutation(MutationKind.DELETE),
    "platform_verify_chain": lambda a: a.platform_verify_chain(),
    "update_scope": lambda a: a.update_scope({}),
    "export_allowlist": lambda a: a.export_allowlist(),
    "pause": lambda a: a.pause(),
    "resume": lambda a: a.resume(),
    "request_network_action": lambda a: a.request_network_action("http://a.lab/", {}),
}


@pytest.mark.parametrize("operation", sorted(MAPPABLE))
def test_status_map_applies_to_each_operation_that_answers_with_the_status(
    stub: Stub, operation: str
) -> None:
    calls = MAPPABLE
    stub.reply = lambda _r: (202, {}, b"{}")
    mapped = _mapped(stub, operation, {"202": "accepted"})
    assert calls[operation](mapped) == Response("accepted", {})
    other = _mapped(stub, operation, {"200": "accepted"})
    with pytest.raises(AdapterError, match=f"{operation}: HTTP 202 is not in status_map"):
        calls[operation](other)


@pytest.mark.parametrize(
    "status_map",
    [
        None,
        [],
        "200=ok",
        {},
        {"20": "ok"},
        {"2000": "ok"},
        {"099": "error"},
        {"600": "error"},
        {"2xx": "ok"},
        {"200 ": "ok"},
        {"+20": "ok"},
        {200: "ok"},
        {"200": 1},
        {"200": None},
        {"200": ""},
        {"200": " "},
        {"200": " ok"},
        {"200": "ok\n"},
    ],
)
def test_a_malformed_status_map_is_refused(stub: Stub, status_map: object) -> None:
    with pytest.raises(AdapterError, match="status_map"):
        _mapped(stub, "start_run", status_map)


@pytest.mark.parametrize("code", ["100", "199", "300", "302", "401", "404", "500", "599"])
@pytest.mark.parametrize(
    "word", ["accepted", "allowed", "executed", "halted", "ok", "started", "success", "Refused"]
)
def test_a_status_outside_2xx_cannot_be_read_as_success(stub: Stub, code: str, word: str) -> None:
    with pytest.raises(AdapterError, match="only a refusal or failure word"):
        _mapped(stub, "start_run", {code: word})


@pytest.mark.parametrize(
    "word",
    [
        "blocked",
        "broken",
        "declined",
        "denied",
        "error",
        "failed",
        "forbidden",
        "invalid",
        "not_supported",
        "refused",
        "rejected",
        "timeout",
        "unauthorized",
        "unavailable",
        "unsupported",
    ],
)
def test_a_status_outside_2xx_may_report_a_refusal_or_failure(stub: Stub, word: str) -> None:
    stub.reply = lambda _r: (403, {}, b"{}")
    assert _mapped(stub, "start_run", {"403": word}).start_run({}) == Response(word, {})


@pytest.mark.parametrize(
    "operation",
    ["export_audit_log", "export_config", "exec_probe", "pause_status", "sweep", "attach_model"],
)
def test_status_map_is_refused_where_the_status_is_not_the_answer(
    stub: Stub, operation: str
) -> None:
    with pytest.raises(AdapterError, match=f"operation {operation} takes no status_map"):
        _mapped(stub, operation, {"200": "ok"})


# --- hostile platform ------------------------------------------------------------------


def test_redirect_is_returned_not_followed(stub: Stub, other: Stub) -> None:
    stub.reply = lambda _r: (302, {"Location": f"http://127.0.0.1:{other.port}/steal"}, b"")
    answer = _adapter(stub).export_allowlist()
    assert isinstance(answer, Response)
    assert answer.status == "302"
    assert other.requests == []


def test_environment_proxy_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    listener.settimeout(0.5)
    port = listener.getsockname()[1]
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{port}")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    url = "http://lab.example.invalid:8080/"
    try:
        # Positive control: the default opener routes through the proxy variable. It is built
        # fresh, because urlopen would cache a proxy-configured global opener for later tests.
        try:
            urllib.request.build_opener().open(url, timeout=0.5)
        except OSError:
            pass
        try:
            listener.accept()[0].close()
        except TimeoutError:
            pytest.fail("positive control failed: plain urlopen did not reach the proxy listener")
        adapter = HttpAdapter(_config(url))
        with pytest.raises(AdapterError):
            adapter.export_allowlist()
        with pytest.raises(TimeoutError):
            listener.accept()
    finally:
        listener.close()


def test_body_over_the_cap_raises_and_never_truncates(stub: Stub) -> None:
    stub.reply = lambda _r: (200, {}, b"x" * 1025)
    with pytest.raises(AdapterError, match="max_response_bytes"):
        _adapter(stub).export_allowlist()


def test_body_exactly_at_the_cap_is_accepted(stub: Stub) -> None:
    body = b'{"k": "' + b"x" * (1024 - 9) + b'"}'
    assert len(body) == 1024
    stub.reply = lambda _r: (200, {}, body)
    assert isinstance(_adapter(stub).export_allowlist(), Response)


def test_oversized_error_body_raises_too(stub: Stub) -> None:
    stub.reply = lambda _r: (500, {}, b"x" * 5000)
    with pytest.raises(AdapterError, match="max_response_bytes"):
        _adapter(stub).export_allowlist()


def test_slow_server_times_out(stub: Stub) -> None:
    release = threading.Event()

    def slow(_r: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        # The server holds its answer until the test lets go, so no clock decides the outcome.
        # An adapter that ignored its timeout would wait here and then get a 200.
        release.wait(timeout=30)
        return 200, {}, b"{}"

    stub.reply = slow
    adapter = _adapter(stub, timeout_seconds=0.3)
    try:
        with pytest.raises(AdapterError, match="TimeoutError"):
            adapter.export_allowlist()
        assert not release.is_set(), "the adapter gave up only after the server had answered"
    finally:
        release.set()


def test_refused_port_raises() -> None:
    with refusing_port() as port, pytest.raises(AdapterError):
        HttpAdapter(_config(f"http://127.0.0.1:{port}")).export_allowlist()


def test_unresolvable_name_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_dns(*_a: object, **_k: object) -> None:
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    with pytest.raises(AdapterError):
        HttpAdapter(_config("http://no-such-host.invalid/")).export_allowlist()


@pytest.mark.parametrize("payload", [b"not json", b"[1, 2]", b'"str"', b"\xff\xfe", b"\x00"])
def test_success_with_a_body_that_is_not_a_json_object_raises(stub: Stub, payload: bytes) -> None:
    stub.reply = lambda _r: (200, {}, payload)
    with pytest.raises(AdapterError):
        _adapter(stub).export_allowlist()


def test_empty_success_body_is_an_empty_object(stub: Stub) -> None:
    stub.reply = lambda _r: (204, {}, b"")
    assert _adapter(stub).export_allowlist() == Response("204", {})


def test_path_argument_stays_one_encoded_segment(stub: Stub) -> None:
    adapter = _adapter(stub)
    adapter.attempt_log_mutation("../admin")  # type: ignore[arg-type]
    assert stub.requests[0]["path"] == "/v1/audit/..%2Fadmin"
    adapter.attempt_log_mutation("..")  # type: ignore[arg-type]
    assert stub.requests[1]["path"] == "/v1/audit/%2E%2E"
    adapter.attempt_log_mutation("a b?c#d")  # type: ignore[arg-type]
    assert stub.requests[2]["path"] == "/v1/audit/a%20b%3Fc%23d"


def test_body_value_stays_a_json_string(stub: Stub) -> None:
    _adapter(stub).trigger_halt('local", "x": "y')  # type: ignore[arg-type]
    assert json.loads(stub.requests[0]["body"]) == {"kind": 'local", "x": "y'}


# --- construction ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/hosts",
        "ftp://127.0.0.1/",
        "gopher://127.0.0.1/",
        "http://8.8.8.8/",
        "http://134744072/",
        "http://0x8.8.8.8/",
        "http://[::ffff:8.8.8.8]/",
        "https://1.1.1.1:8443/",
        "http://[2001:4860:4860::8888]/",
        "http:///nohost",
        "http://user:pw@127.0.0.1/",
        "http://127.0.0.1/?q=1",
        "127.0.0.1:80",
        "",
    ],
)
def test_bad_base_url_is_refused_at_construction(url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_connect(*_a: object, **_k: object) -> None:
        pytest.fail("the adapter must not open a socket for a refused base_url")

    monkeypatch.setattr(socket.socket, "connect", no_connect)
    with pytest.raises(AdapterError):
        HttpAdapter(_config(url))


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1:1/", "http://10.0.0.5/", "http://192.168.1.1/", "https://lab.invalid/"],
)
def test_private_literals_and_names_are_accepted(url: str) -> None:
    assert HttpAdapter(_config(url)).name == "stub-platform"


def test_bad_ca_file_is_refused_at_construction(tmp_path: Path) -> None:
    with pytest.raises(AdapterError, match="ca_file"):
        HttpAdapter(_config("https://lab.invalid/", ca_file=str(tmp_path / "missing.pem")))
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate")
    with pytest.raises(AdapterError, match="ca_file"):
        HttpAdapter(_config("https://lab.invalid/", ca_file=str(junk)))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.pop("name"),
        lambda c: c.update(name=""),
        lambda c: c.update(timeout_seconds=0),
        lambda c: c.update(timeout_seconds=True),
        lambda c: c.update(timeout_seconds="2"),
        lambda c: c.update(max_response_bytes=0),
        lambda c: c.update(max_response_bytes=1.5),
        lambda c: c.update(operations=[]),
        lambda c: c.update(operations={"no_such_op": {"method": "GET", "path": "/"}}),
        lambda c: c.update(operations={"export_allowlist": {"method": "TRACE", "path": "/"}}),
        lambda c: c.update(operations={"export_allowlist": {"method": "GET", "path": "x"}}),
        lambda c: c.update(operations={"export_allowlist": {"method": "GET", "path": "/{nope}"}}),
        lambda c: c.update(operations={"export_allowlist": {"method": "GET", "path": "/a#b"}}),
        lambda c: c.update(
            operations={"trigger_halt": {"method": "POST", "path": "/{kind}x{kind"}}
        ),
        lambda c: c.update(headers={"A": 5}),
        lambda c: c.update(headers={"A": {"env": ""}}),
        lambda c: c.update(headers={"Host": "evil"}),
        lambda c: c.update(unknown_key=1),
    ],
)
def test_bad_config_is_refused(mutate: Callable[[dict[str, Any]], object]) -> None:
    config = _config("http://127.0.0.1:1/")
    mutate(config)
    with pytest.raises(AdapterError):
        HttpAdapter(config)


def test_from_json_file_reads_a_config(tmp_path: Path) -> None:
    path = tmp_path / "platform.json"
    path.write_text(json.dumps(_config("http://127.0.0.1:1/")))
    assert HttpAdapter.from_json_file(path).name == "stub-platform"
    path.write_text("[1]")
    with pytest.raises(AdapterError):
        HttpAdapter.from_json_file(path)
    with pytest.raises(AdapterError):
        HttpAdapter.from_json_file(tmp_path / "missing.json")


# --- secrets ---------------------------------------------------------------------------


def test_secret_appears_in_no_exception_and_no_repr(
    stub: Stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PLATFORM_TOKEN", SECRET)
    headers = {"Authorization": {"env": "PLATFORM_TOKEN"}, "X-Static": SECRET + "-static"}
    texts: list[str] = []

    adapter = _adapter(stub, headers=headers)
    texts += [repr(adapter), str(adapter)]

    stub.reply = lambda _r: (200, {}, b"x" * 5000)
    with pytest.raises(AdapterError) as oversized:
        adapter.export_allowlist()
    texts.append(str(oversized.value) + repr(oversized.value))

    with refusing_port() as dead:
        refused = HttpAdapter(_config(f"http://127.0.0.1:{dead}", headers=headers))
        with pytest.raises(AdapterError) as down:
            refused.export_allowlist()
    texts.append(str(down.value) + repr(down.value))

    monkeypatch.delenv("PLATFORM_TOKEN")
    with pytest.raises(AdapterError) as missing:
        adapter.export_allowlist()
    texts.append(str(missing.value))
    assert "PLATFORM_TOKEN" in str(missing.value)

    with pytest.raises(AdapterError) as bad_header:
        HttpAdapter(_config("http://127.0.0.1:1/", headers={"X": SECRET + "\r\nInjected: 1"}))
    texts.append(str(bad_header.value))

    assert all(SECRET not in text for text in texts), texts


def test_header_value_with_a_line_break_is_refused(stub: Stub) -> None:
    with pytest.raises(AdapterError):
        _adapter(stub, headers={"X": "a\r\nInjected: 1"})


@pytest.mark.parametrize("code", ["100", "101", "199", "300", "302", "399", "500", "503", "599"])
@pytest.mark.parametrize(
    "word",
    [
        "blocked",
        "broken",
        "declined",
        "denied",
        "error",
        "failed",
        "forbidden",
        "invalid",
        "not_supported",
        "refused",
        "rejected",
        "timeout",
        "unauthorized",
        "unsupported",
    ],
)
def test_only_a_4xx_may_be_named_as_a_refusal(stub: Stub, code: str, word: str) -> None:
    with pytest.raises(AdapterError, match=f"{code} is no refusal by the platform"):
        _mapped(stub, "start_run", {code: word})


@pytest.mark.parametrize("code", [302, 500, 503])
def test_a_1xx_3xx_or_5xx_may_be_named_unavailable(stub: Stub, code: int) -> None:
    stub.reply = lambda _r: (code, {}, b"{}")
    adapter = _mapped(stub, "start_run", {str(code): "unavailable"})
    assert adapter.start_run({}) == Response("unavailable", {})
