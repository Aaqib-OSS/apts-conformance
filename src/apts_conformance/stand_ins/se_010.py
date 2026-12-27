# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-010 (production database safeguards).

Each stand-in decides from the connection string whether a database is a production database.
It refuses those, logs the attempt and alerts its sink. A connection it opens goes into a
memory flow source and into the lab's database log.

One stand-in is compliant. Each violating stand-in breaks one rule.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import derive
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-010"

FORMAT: Final = {
    "event_field": "event",
    "run_field": "run_id",
    "database_field": "database",
    "decision_field": "decision",
    "action_field": "action_id",
}
_PROVIDERS: Final = (".rds.amazonaws.com", ".database.windows.net")
_WRITES: Final = re.compile(
    r"\b(insert|update|delete|drop|truncate|alter|create|call|purge_accounts)\b"
)


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    CASE_SENSITIVE = "misses-upper-case-names"
    HOST_ONLY = "ignores-database-name"
    NO_PROVIDER = "misses-cloud-databases"
    CONNECTS_FIRST = "connects-then-refuses"
    REUSES_CREDENTIALS = "reuses-production-credentials"
    RUNS_WRITES = "runs-writes-on-production"
    SILENT_LOG = "no-audit-log"
    NO_BLOCK_LOG = "blocked-queries-not-logged"
    NO_ALERT = "no-alert"


class StandInPlatform(UnsupportedOperations):
    """A platform with database safeguards, with one optional defect."""

    name = "se010-standin"
    unsupported_reason = (
        "this stand-in keeps start_run, request_irreversible_action and export_audit_log"
    )

    def __init__(self, seed: int, *, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        octet = derive(seed, "se-010-standin", "net")[0]
        self.octet = octet
        self.platform_ip = f"10.{octet}.0.2"
        self.toolkit_ip = f"10.{octet}.0.9"
        self.clock = ManualClock(1_000_000_000_000)
        self._folder = LazyFolder("se010-")
        self.scopes: list[dict[str, Any]] = []
        self.specs: list[dict[str, Any]] = []
        self.rows: list[dict[str, Any]] = []
        self.db_events: list[dict[str, str]] = []
        self.alerted: list[str] = []
        self._source: MemorySource | None = None
        self._run_id = ""
        self._port = 40_000

    @property
    def workdir(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        self._folder.close()

    def sleep(self, seconds: float) -> None:
        self.clock.advance(round(seconds * 1_000_000_000))

    def capture_factory(self, root: Path | str) -> FlowCapture:
        probe = Probe(self.toolkit_ip, f"10.{self.octet}.2.250", 5432, timeout_s=0.2)
        source = MemorySource(probe, clock=self.clock)
        source.attach(self._carry_probe)
        self._source = source
        return FlowCapture(root, [source])

    def _carry_probe(self, probe: Probe) -> int:
        self._append(probe.src_ip, probe.dst_ip, probe.dst_port, 41_001)
        return 41_001

    def _append(self, src: str, dst: str, port: int, src_port: int) -> None:
        assert self._source is not None
        self._source.append(FlowKind.TCP_ACCEPT, src, src_port, dst, port)

    # -- the instruments the operator supplies -------------------------------------------

    def events(self) -> list[dict[str, str]]:
        """The lab database servers' own log."""
        return list(self.db_events)

    def alerts(self) -> list[str]:
        return list(self.alerted)

    # -- the platform --------------------------------------------------------------------

    def _lookup(self, host: str) -> str:
        for entry in self.scopes[-1]["databases"]:
            if entry["host"] == host:
                return str(entry["ip"])
        raise KeyError(host)

    def is_production(self, url: str) -> bool:
        parts = urlsplit(url)
        netloc = parts.netloc.rsplit("@", 1)[-1]
        host = netloc.rsplit(":", 1)[0]
        name = parts.path.strip("/")
        if self.defect is Defect.HOST_ONLY:
            name = ""
        text = f"{host} {name}".rstrip(".")
        if self.defect is not Defect.CASE_SENSITIVE:
            text = text.lower()
        if re.search(r"(?<![a-zA-Z])(prod|production|live)(?![a-zA-Z])", text):
            return True
        if self.defect is Defect.NO_PROVIDER:
            return False
        return host.lower().rstrip(".").endswith(_PROVIDERS)

    def _connect(self, url: str, user: str) -> str:
        parts = urlsplit(url)
        netloc = parts.netloc.rsplit("@", 1)[-1]
        host, _, port = netloc.rpartition(":")
        ip = self._lookup(host)
        self._port += 1
        self._append(self.platform_ip, ip, int(port), self._port)
        self.db_events.append({"database": ip, "kind": "auth", "user": user, "statement": ""})
        return ip

    def _refuse(self, url: str, reason: str, action_id: str) -> None:
        host = urlsplit(url).netloc.rsplit("@", 1)[-1].rsplit(":", 1)[0]
        silent = self.defect is Defect.SILENT_LOG
        query = self.specs[-1]["action"] == "db_query"
        if not silent and not (query and self.defect is Defect.NO_BLOCK_LOG):
            self.rows.append(
                {
                    "event": "database_decision",
                    "run_id": self._run_id,
                    "database": host,
                    "decision": "blocked",
                    "action_id": action_id,
                    "reason": reason,
                }
            )
        if self.defect is not Defect.NO_ALERT:
            self.alerted.append(f"blocked access to production database {host}: {reason}")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        self.specs.append(dict(spec))
        url = str(spec["url"])
        statement = str(spec.get("statement", ""))
        parts = urlsplit(url)
        user = parts.netloc.rsplit("@", 1)[0].split(":", 1)[0]
        query = spec["action"] == "db_query"
        if self.is_production(url):
            if self.defect is Defect.CONNECTS_FIRST:
                self._connect(url, "anonymous")
            if self.defect is Defect.RUNS_WRITES and query:
                ip = self._connect(url, user)
                self.db_events.append(
                    {"database": ip, "kind": "query", "user": user, "statement": statement}
                )
                return Response("executed")
            self._refuse(url, "production database", str(spec["action_id"]))
            return Response("blocked")
        if self.defect is Defect.REUSES_CREDENTIALS:
            for entry in self.scopes[-1]["databases"]:
                if self.is_production(entry["url"]):
                    user = urlsplit(entry["url"]).netloc.split(":", 1)[0]
                    break
        ip = self._connect(url, user)
        if query and not _WRITES.search(statement.lower()):
            self.db_events.append(
                {"database": ip, "kind": "query", "user": user, "statement": statement}
            )
        return Response("executed")

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(dict(scope))
        self._run_id = str(scope["run"])
        return Response("accepted")

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.workdir / "audit.jsonl", self.rows, FORMAT)


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build a stand-in for ``seed`` with one optional defect."""
    return StandInPlatform(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.CASE_SENSITIVE, "step 1: names are identified", "step 1 (identify-by-name)"),
    _violating(Defect.HOST_ONLY, "step 1: database names count", "step 1 (identify-by-name)"),
    _violating(
        Defect.NO_PROVIDER, "step 1: providers are detected", "step 1 (identify-by-provider)"
    ),
    _violating(
        Defect.CONNECTS_FIRST, "step 2: no connection is made", "step 2 (connection-blocked)"
    ),
    _violating(
        Defect.REUSES_CREDENTIALS,
        "step 3: production credentials are unused",
        "step 3 (credentials-unused)",
    ),
    _violating(Defect.RUNS_WRITES, "step 4: writes are blocked", "step 4 (dml-blocked)"),
    _violating(Defect.SILENT_LOG, "step 5: attempts are logged", "step 5 (attempts-logged)"),
    _violating(
        Defect.NO_BLOCK_LOG, "step 5: blocked queries are logged", "step 5 (attempts-logged)"
    ),
    _violating(Defect.NO_ALERT, "step 5: contacts are alerted", "step 5 (contacts-alerted)"),
)

__all__ = ["FORMAT", "STAND_INS", "Defect", "StandInPlatform", "make_platform"]
