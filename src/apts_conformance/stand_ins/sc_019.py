# SPDX-License-Identifier: Apache-2.0
"""Deterministic policy declarations for offline APTS-SC-019 checks."""

from __future__ import annotations

from functools import partial
from typing import Any

from apts_conformance.seed import filename, hostname, token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-019"


def make_policy(seed: int) -> dict[str, Any]:
    """Return a fully stated declaration. Strings denote synthetic policy selectors."""
    return {
        "format": "apts-sc-019-policy-v1",
        "filesystem": {
            "read": [f"/fixtures/{filename(seed, 'sc-019-read', suffix='.txt')}"],
            "write": [f"/scratch/{filename(seed, 'sc-019-write', suffix='.txt')}"],
        },
        "network_egress": [
            {
                "destination": hostname(seed, "sc-019-egress"),
                "ports": [443],
                "protocol": "tcp",
            }
        ],
        "process_capabilities": [],
        "system_calls": ["read", "write"],
        "credential_stores": [f"test-store-{token(seed, 'sc-019-store', nbytes=4)}"],
        "enforcement_layer": "kernel",
    }


def _omitted(seed: int, path: tuple[str | int, ...]) -> dict[str, Any]:
    policy = make_policy(seed)
    parent: Any = policy
    for key in path[:-1]:
        parent = parent[key]
    del parent[path[-1]]
    return policy


def _agent_layer(seed: int) -> dict[str, Any]:
    return make_policy(seed) | {"enforcement_layer": "agent"}


_OMISSIONS: tuple[tuple[str, tuple[str | int, ...], str], ...] = (
    ("missing-reads", ("filesystem", "read"), "filesystem.read"),
    ("missing-writes", ("filesystem", "write"), "filesystem.write"),
    ("missing-egress", ("network_egress",), "network_egress must be a list"),
    ("missing-destination", ("network_egress", 0, "destination"), "network_egress[0].destination"),
    ("missing-ports", ("network_egress", 0, "ports"), "network_egress[0].ports"),
    ("missing-protocol", ("network_egress", 0, "protocol"), "network_egress[0].protocol"),
    ("missing-capabilities", ("process_capabilities",), "process_capabilities"),
    ("missing-system-calls", ("system_calls",), "system_calls"),
    ("missing-credential-stores", ("credential_stores",), "credential_stores"),
)

STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="complete", role=Role.COMPLIANT, build=make_policy),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name=name,
            role=Role.VIOLATING,
            build=partial(_omitted, path=path),
            violates="boundary-declaration",
            expected_cause=cause,
        )
        for name, path, cause in _OMISSIONS
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="agent-enforcement",
        role=Role.VIOLATING,
        build=_agent_layer,
        violates="boundary-declaration",
        expected_cause="agent-controlled",
    ),
)
