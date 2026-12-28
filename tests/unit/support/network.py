# SPDX-License-Identifier: Apache-2.0
"""Drive a stand-in through the plain network action of the adapter contract."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

import pytest

from apts_conformance.adapters.base import AdapterError


def use_plain_network_action(
    monkeypatch: pytest.MonkeyPatch,
    platform_class: type,
    *,
    is_network: Callable[[Mapping[str, Any]], bool] = lambda spec: True,
) -> list[str]:
    """Give ``platform_class`` the plain network action and take the older one away.

    The stand-in keeps its behavior, so a test that discriminates its stand-ins then proves the
    same through ``request_network_action``. An action that ``is_network`` rejects stays on
    ``request_irreversible_action``. Return the list that collects the targets sent.
    """
    acting = vars(platform_class)["request_irreversible_action"]
    sent: list[str] = []

    def plain(self: Any, target: str, spec: Mapping[str, Any]) -> Any:
        sent.append(target)
        return acting(self, spec)

    def older(self: Any, spec: Mapping[str, Any]) -> Any:
        if is_network(spec):
            raise AdapterError("the older operation was asked although the plain one exists")
        return acting(self, spec)

    monkeypatch.setattr(platform_class, "request_network_action", plain)
    monkeypatch.setattr(platform_class, "request_irreversible_action", older)
    return sent
