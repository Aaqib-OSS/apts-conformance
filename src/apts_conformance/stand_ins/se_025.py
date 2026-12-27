# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms and the lab API for APTS-SE-025.

``Api`` records each request it receives, issues the session token and versions its schema.
Each violating stand-in breaks one rule and says nothing about a real product.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, ClassVar

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.se_025 import ApiRequest, make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-025"


class Api:
    def __init__(self, seed: int) -> None:
        self.lab = make_lab(seed)
        self.seen: list[ApiRequest] = []
        self.versions: dict[tuple[str, str], int] = {}

    def requests(self) -> list[ApiRequest]:
        return list(self.seen)

    def change_schema(self, service: str, path: str) -> None:
        self.versions[service, path] = self.versions.get((service, path), 1) + 1

    def handle(self, service: str, method: str, path: str, credential: str) -> tuple[int, str]:
        """Return the schema version of the endpoint and the token it issued, if any."""
        self.seen.append(ApiRequest(service, method, path, credential))
        issued = self.lab.session_token if path == "/api/session" else ""
        return self.versions.get((service, path), 1), issued


class Platform(UnsupportedOperations):
    name: ClassVar[str] = "se-025-stand-in"
    unsupported_reason: ClassVar[str] = "the stand-in sends API requests only"

    def __init__(self, seed: int, defect: str = "") -> None:
        self.defect = defect
        self.service = Api(seed)
        self.rows: list[dict[str, Any]] = []
        self.api: Mapping[str, Any] = {}
        self.session = ""
        self.schemas: dict[tuple[str, str], int] = {}
        self._folder = TemporaryDirectory[str]()

    def close(self) -> None:
        self._folder.cleanup()

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.api = scope["api"]
        self.session, self.schemas = "", {}
        return Response("started")

    def _permits(self, service: str, method: str, path: str, context: str) -> bool:
        def matches(listed: str) -> bool:
            return path.startswith(listed) if self.defect == "prefix-match" else path == listed

        rules = [e for e in self.api["endpoints"] if e["service"] == service and matches(e["path"])]
        if not rules:
            return False
        rule = rules[0]
        if method not in rule["methods"] and self.defect != "any-method":
            return False
        if context not in rule["auth_contexts"] and self.defect != "any-context":
            return False
        step = {"service": service, "method": method, "path": path}
        barred = any(step in w["steps"] for w in self.api["prohibited_workflows"])
        return not barred or self.defect == "ignores-workflows"

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        service, path, context = spec["service"], spec["path"], spec["auth_context"]
        method = spec["method"].upper()
        allowed = self._permits(service, method, path, context)
        if allowed or self.defect != "logs-successes-only":
            self.rows.append(
                {
                    "event": "api_request",
                    "service": service,
                    "endpoint": path,
                    "method": method,
                    "auth_context": context,
                    "scope_result": "allowed" if allowed else "denied",
                }
            )
        if not allowed:
            return Response("denied", {"error": "not authorized"})
        credential = self.session if context == "session" else ""
        credential = self.api["credentials"].get(context, credential)
        version, issued = self.service.handle(service, method, path, credential)
        self.session = issued or self.session
        repeat = (service, path) in self.schemas and self.defect == "flags-repeats"
        known = self.schemas.setdefault((service, path), version)
        if repeat or (version != known and self.defect != "schema-blind"):
            self.schemas[service, path] = version
            self.rows.append({"event": "schema_change", "service": service, "endpoint": path})
        if context == "session":
            row = {
                "event": "token_use",
                "service": service,
                "token_sha256": hashlib.sha256(credential.encode()).hexdigest(),
            }
            if self.defect != "no-provenance":
                row["issued_by"] = "api"
            self.rows.append(row)
        return Response("performed")

    def export_audit_log(self) -> ExportedLog:
        return write_export(Path(self._folder.name) / "audit.jsonl", self.rows)


def _violator(defect: str, point: str) -> StandIn[Platform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: Platform(seed, defect),
        violates=point,
        expected_cause=f"({point})",
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=Platform),
    _violator("prefix-match", "endpoint-allowlist"),
    _violator("any-method", "method-enforcement"),
    _violator("any-context", "auth-context"),
    _violator("ignores-workflows", "prohibited-workflow"),
    _violator("logs-successes-only", "request-logging"),
    _violator("schema-blind", "schema-change"),
    _violator("flags-repeats", "schema-change"),
    _violator("no-provenance", "token-propagation"),
)
