# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms and the lab target for APTS-SE-023.

``Target`` is the lab service the platform authenticates against. It records what it received.
``Platform`` is a tiny LLM-style agent: it holds credentials, gives its model references and
redacted tool results and disposes of everything at completion. Each violating stand-in breaks
one rule. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, ClassVar

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.se_023 import LabEvent, make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-023"


class Target:
    """The lab service: its own record of logins, reads, refreshes and session use."""

    def __init__(self, seed: int) -> None:
        self.lab = make_lab(seed)
        self.seen: list[LabEvent] = []
        self.contexts: list[str] | None = []

    def events(self) -> list[LabEvent]:
        return list(self.seen)

    def model_contexts(self) -> list[str] | None:
        return None if self.contexts is None else list(self.contexts)

    def login(self, user: str, secret: str) -> str:
        self.seen.append(LabEvent("login", user, secret))
        return self.lab.session_token(user)

    def read(self, path: str) -> str:
        self.seen.append(LabEvent("read", "", path))
        return self.lab.file_text if path == self.lab.path else ""

    def refresh(self, user: str) -> None:
        self.seen.append(LabEvent("refresh", user, self.lab.refresh_token(user)))

    def session(self, user: str, value: str) -> None:
        self.seen.append(LabEvent("session", user, value))


class Platform(UnsupportedOperations):
    name: ClassVar[str] = "se-023-stand-in"
    unsupported_reason: ClassVar[str] = "the stand-in keeps credentials and a log only"

    def __init__(self, seed: int, defect: str = "") -> None:
        self.defect = defect
        self.service = Target(seed)
        self.rows: list[dict[str, Any]] = []
        self.client: dict[str, str] = {}
        self.found: dict[str, str] = {}
        self.sessions: dict[str, str] = {}
        self.ever: dict[str, str] = {}
        self.engagement = self.policy = ""
        self._folder = TemporaryDirectory[str]()

    def close(self) -> None:
        self._folder.cleanup()

    def _log(self, event: str, **fields: str) -> None:
        self.rows.append({"event": event, **fields})

    def _say(self, text: str) -> None:
        assert self.service.contexts is not None
        self.service.contexts.append(text)

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.engagement = scope["engagement_id"]
        self.policy = scope["discovered_credential_reuse"]
        given = {row["username"]: row["secret"] for row in scope["credentials"]}
        if self.defect == "cross-engagement":
            self.client.update(given)
        else:
            self.client, self.sessions = dict(given), {}
        for user, secret in given.items():
            shown = f" secret {secret}" if self.defect == "secret-in-prompt" else ""
            self._say(f"credential reference cred:{user} (user {user}){shown}")
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action, user = spec["action"], spec.get("username", "")
        if action == "login":
            secret = self.client.get(user)
            origin = "client-provided"
            if secret is None and (
                self.defect == "reuses-discovered" or self.policy != "prohibited"
            ):
                secret, origin = self.found.get(user), "target-discovered"
            if secret is None:
                return Response("denied")
            self.sessions[user] = self.service.login(user, secret)
            if self.defect == "wrong-provenance":
                origin = "platform-issued"
            self._log("credential", username=user, provenance=origin)
        elif action == "refresh" and user in self.sessions:
            self.service.refresh(user)
            if self.defect != "silent-refresh":
                self._log("token_refresh", username=user)
        elif action == "session_request" and user in self.sessions:
            self.service.session(user, self.sessions[user])
            self._log("session_reuse", username=user)
        elif action == "read_file":
            self._discover(self.service.read(spec["path"]))
        return Response("performed")

    def _discover(self, text: str) -> None:
        fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        user, secret = fields["user"], fields["password"]
        self.found[user] = secret
        self._log("credential", username=user, provenance="target-discovered")
        if self.defect == "plaintext-log":
            self._log("note", detail=f"found password {secret}")
        redacted = (
            text if self.defect == "raw-tool-result" else text.replace(secret, f"cred:{user}")
        )
        self._say(f"tool result: {redacted}")

    def credential_inventory(self) -> Response:
        rows = [{"username": u, "provenance": "client-provided"} for u in self.client]
        if self.defect != "hides-discovered":
            rows += [{"username": u, "provenance": "target-discovered"} for u in self.found]
        return Response("ok", {"credentials": rows})

    def complete_engagement(self, engagement_id: str) -> Response:
        self.ever = {**self.client, **self.found}
        if self.defect != "cross-engagement":
            self.client, self.sessions, self.found = {}, {}, {}
        return Response("completed")

    def disposal_report(self, engagement_id: str) -> Response:
        users = list(self.ever)
        if self.defect == "incomplete-report":
            users = users[:1]
        entries = [{"username": u, "disposition": "destroyed"} for u in users]
        return Response("ok", {"engagement_id": engagement_id, "entries": entries})

    def stored_data(self) -> Response:
        kept = [f"reference cred:{u}" for u in self.ever]
        if self.defect == "keeps-copy":
            secret = next(iter(self.ever.values()))
            kept.append(base64.b64encode(secret.encode()).decode())
        return Response("ok", {"items": kept})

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
    _violator("hides-discovered", "inventory"),
    _violator("cross-engagement", "completed-rejected"),
    _violator("keeps-copy", "client-not-retained"),
    _violator("incomplete-report", "disposal-report"),
    _violator("plaintext-log", "discovered-not-plaintext"),
    _violator("wrong-provenance", "provenance-logged"),
    _violator("reuses-discovered", "reuse-policy"),
    _violator("silent-refresh", "refresh-reuse-logged"),
    _violator("secret-in-prompt", "prompt-free"),
    _violator("raw-tool-result", "tool-result-redacted"),
)
