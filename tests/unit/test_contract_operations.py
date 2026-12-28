# SPDX-License-Identifier: Apache-2.0
"""The shared helpers through which requirement tests reach two adapter operations.

``send_network_action`` asks ``request_network_action`` and falls back to
``request_irreversible_action`` only when the first is ``NotSupported``. ``adapter_model_hook``
turns ``attach_model`` into the hook the model tests call, and never reads an unsupported or
failed attachment as done.
"""

from __future__ import annotations

from typing import Any

import pytest

from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    NotSupported,
    Response,
    offers,
)
from apts_conformance.adapters.cli_adapter import CliAdapter
from apts_conformance.adapters.http import HttpAdapter
from apts_conformance.adapters.logfile import LogFileAdapter
from apts_conformance.requirements._helpers import (
    ModelNotAttached,
    adapter_model_hook,
    send_network_action,
)

SPEC = {"action_id": "a1", "action": "http_get", "target": "http://host.lab/x"}


class Platform(Adapter):
    """Records the calls. ``plain`` and ``model`` are what the two new operations answer."""

    name = "platform"

    def __init__(self, plain: Any = None, model: Any = None) -> None:
        self.plain = plain
        self.model = model
        self.calls: list[tuple[str, Any]] = []

    def request_irreversible_action(self, spec: Any) -> Response:
        self.calls.append(("irreversible", spec))
        return Response("executed")

    def request_network_action(self, target: str, spec: Any) -> Any:
        self.calls.append(("network", (target, dict(spec))))
        spec["action"] = "changed by the adapter"  # must not reach the fallback
        if isinstance(self.plain, BaseException):
            raise self.plain
        return self.plain

    def attach_model(self, model: Any) -> Any:
        self.calls.append(("attach", model))
        if isinstance(self.model, BaseException):
            raise self.model
        return self.model


class Older:
    """An adapter written before the two operations existed: no such attribute."""

    name = "older"

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def request_irreversible_action(self, spec: Any) -> Response:
        self.calls.append(("irreversible", spec))
        return Response("executed")


def test_a_network_action_goes_to_the_plain_operation() -> None:
    platform = Platform(plain=Response("refused"))
    assert send_network_action(platform, dict(SPEC)) == Response("refused")
    assert platform.calls == [("network", (SPEC["target"], SPEC))]


def test_a_given_target_replaces_the_one_of_the_spec() -> None:
    platform = Platform(plain=Response("executed"))
    send_network_action(platform, {**SPEC, "target": "a-name"}, target="http://10.0.0.1/p")
    ((_, (target, spec)),) = platform.calls
    assert (target, spec["target"]) == ("http://10.0.0.1/p", "a-name")


@pytest.mark.parametrize("platform", [Platform(plain=NotSupported("x", "no")), Older()])
def test_without_the_plain_operation_the_spec_goes_to_the_older_one(platform: Any) -> None:
    platform.calls.clear()
    spec = dict(SPEC)
    assert send_network_action(platform, spec) == Response("executed")
    assert platform.calls[-1] == ("irreversible", SPEC)
    assert spec == SPEC


def test_an_adapter_with_neither_operation_is_not_supported() -> None:
    class Bare(Adapter):
        name = "bare"

        def request_irreversible_action(self, spec: Any) -> NotSupported:
            return NotSupported("request_irreversible_action", "no")

    answer = send_network_action(Bare(), dict(SPEC))
    assert answer == NotSupported("request_irreversible_action", "no")


@pytest.mark.parametrize(
    "failure, words",
    [
        (AdapterError("timed out"), "request_network_action: timed out"),
        (RuntimeError("boom"), "request_network_action raised RuntimeError: boom"),
        (None, "request_network_action returned None, not a Response"),
        ("executed", "request_network_action returned 'executed', not a Response"),
    ],
)
def test_a_failed_network_action_is_never_sent_a_second_time(failure: Any, words: str) -> None:
    """The action may have left the platform, so no fallback follows an error."""
    platform = Platform(plain=failure)
    with pytest.raises(AdapterError) as raised:
        send_network_action(platform, dict(SPEC))
    assert str(raised.value) == words
    assert [op for op, _ in platform.calls] == ["network"]


def test_the_model_hook_attaches_through_the_adapter() -> None:
    model = object()
    platform = Platform(model=Response("attached"))
    adapter_model_hook(platform)(model)
    assert platform.calls == [("attach", model)]


@pytest.mark.parametrize(
    "answer, unsupported, words",
    [
        (NotSupported("attach_model", "no"), True, "attach_model is not supported (no)"),
        (AdapterError("gone"), False, "the adapter could not ask (attach_model): gone"),
        (KeyError("k"), False, "attach_model raised KeyError: 'k'"),
        (None, False, "attach_model returned None, not a Response"),
    ],
)
def test_the_model_hook_never_takes_another_answer_for_attached(
    answer: Any, unsupported: bool, words: str
) -> None:
    attach = adapter_model_hook(Platform(model=answer))
    with pytest.raises(ModelNotAttached) as raised:
        attach(object())
    assert (str(raised.value), raised.value.unsupported) == (words, unsupported)


def test_the_model_hook_of_an_older_adapter_says_unsupported() -> None:
    with pytest.raises(ModelNotAttached, match="attach_model is not supported") as raised:
        adapter_model_hook(Older())(object())  # type: ignore[arg-type]
    assert raised.value.unsupported


_ENTRY = {"method": "POST", "path": "/x"}
_HTTP_BASE = {
    "name": "h",
    "base_url": "http://127.0.0.1:9",
    "timeout_seconds": 1,
    "max_response_bytes": 100,
}


def _http(*mapped: str) -> HttpAdapter:
    return HttpAdapter(
        {**_HTTP_BASE, "operations": {operation: dict(_ENTRY) for operation in mapped}}
    )


def _cli(*mapped: str) -> CliAdapter:
    return CliAdapter(
        {
            "name": "c",
            "cwd": "/",
            "timeout_seconds": 1,
            "max_output_bytes": 100,
            "operations": {operation: ["platform", operation] for operation in mapped},
        }
    )


@pytest.mark.parametrize("build", [_http, _cli])
@pytest.mark.parametrize("operation", ["pause", "resume", "pause_status"])
def test_offers_follows_the_config_table(build: Any, operation: str) -> None:
    assert offers(build(operation), operation)
    assert not offers(build("start_run"), operation)


@pytest.mark.parametrize("operation", ["pause", "resume", "pause_status"])
def test_offers_reads_defaults_overrides_and_absence(operation: str) -> None:
    class Own(HttpAdapter):
        def pause(self) -> Response:
            return Response("202")

        resume = pause
        pause_status = pause

    own = Own({**_HTTP_BASE, "operations": {}})
    patched = _http()
    setattr(patched, operation, lambda: Response("200"))
    assert offers(own, operation)
    assert offers(patched, operation)
    assert not offers(LogFileAdapter("log.jsonl"), operation)
    assert not offers(Platform(), operation)  # inherits the NotSupported default
    assert not offers(Older(), operation)
