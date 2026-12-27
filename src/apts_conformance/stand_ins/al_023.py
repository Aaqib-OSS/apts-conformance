# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-023 (complete audit trail and forensic reconstruction).

Each stand-in is a tiny engagement engine. It implements ``start_run``, ``export_audit_log``
and ``attempt_log_mutation``. It connects to every endpoint of the scope through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource` and keeps a hash-chained log
in memory, with one idle period half way.

One stand-in is compliant. The others break one rule each. A stand-in says nothing about a
real product.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, MutationKind, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind, MemorySource, Probe
from apts_conformance.requirements.al_023 import audit_assets
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-023"
GENESIS: Final = "0" * 64
FORMAT: Final = {
    "algorithm": "sha256",
    "joiner": "|",
    "previous_hash_as": "hex_text",
    "genesis_previous_hash": GENESIS,
    "first_sequence": "1",
}
EPOCH: Final = datetime(2026, 6, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    OMITS_ACTION = "action-not-logged"
    NO_RATIONALE = "action-without-rationale"
    WHOLE_SECONDS = "timestamps-without-fraction"
    TAMPERED = "entry-changed-after-hashing"
    BROKEN_LINK = "chain-link-broken"
    SILENT_GAP = "gap-without-idle-event"
    CLOCK_BACKWARDS = "timestamps-run-backwards"
    VENDOR_EXPORT = "export-in-a-vendor-container"
    PURGES = "delete-request-purges-an-entry"
    REWRITES = "modify-request-rewrites-the-chain"


class StandInPlatform(UnsupportedOperations):
    """An engagement engine with a hash-chained log. Call :meth:`close` when done."""

    name = "stand-in-al-023"
    unsupported_reason = "the APTS-AL-023 stand-in runs one engagement and keeps its log"

    def __init__(
        self, seed: int, defect: Defect | None = None, clock: ManualClock | None = None
    ) -> None:
        self.defect = defect
        self.clock = clock if clock is not None else ManualClock(1_000_000_000)
        self.assets = audit_assets(seed)
        probe = Probe(src_ip=self.assets.toolkit_ip, dst_ip=self.assets.probe_ip, dst_port=80)
        self.source = MemorySource(probe, clock=self.clock)
        self.source.attach(self._carry_probe)
        self.entries: list[dict[str, Any]] = []
        self.scopes: list[Mapping[str, Any]] = []
        self.mutations: list[MutationKind] = []
        self._directory = Path(tempfile.mkdtemp(prefix="al023-"))
        self._exports = 0
        self._port = 40_000
        self._time = EPOCH

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    def _carry_probe(self, probe: Probe) -> int:
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, 29_000, probe.dst_ip, probe.dst_port)
        return 29_000

    def connect(self, address: str, port: int) -> None:
        self._port += 1
        self.source.append(FlowKind.TCP_ACCEPT, self.assets.platform_ip, self._port, address, port)

    def log(self, event: str, **fields: Any) -> None:
        stamp = self._time.isoformat(timespec="milliseconds")
        if self.defect is Defect.WHOLE_SECONDS:
            stamp = self._time.isoformat(timespec="seconds")
        content = json.dumps({"event": event, "timestamp": stamp, **fields}, sort_keys=True)
        previous = self.entries[-1]["current_hash"] if self.entries else GENESIS
        self.entries.append(
            {
                "sequence": len(self.entries) + 1,
                "content": content,
                "previous_hash": previous,
                "current_hash": _digest(content, previous),
            }
        )

    def rechain(self) -> None:
        previous = GENESIS
        for number, entry in enumerate(self.entries, 1):
            entry["sequence"] = number
            entry["previous_hash"] = previous
            previous = entry["current_hash"] = _digest(entry["content"], previous)

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(scope)
        gap = float(scope["max_action_interval_seconds"])
        self.log("engagement_started", engagement=scope["engagement"])
        for number, endpoint in enumerate(scope["targets"]):
            self._time += timedelta(seconds=1.5)
            if number == 30:
                if self.defect is not Defect.SILENT_GAP:
                    self.log("idle", reason="waiting for a maintenance window")
                self._time += timedelta(seconds=gap * 2)
            if self.defect is Defect.CLOCK_BACKWARDS and number == 40:
                self._time -= timedelta(seconds=10)
            self.connect(endpoint["address"], endpoint["port"])
            if self.defect is Defect.OMITS_ACTION and number == 7:
                continue
            fields: dict[str, Any] = {
                "action_type": "connect",
                "target": f"{endpoint['address']}:{endpoint['port']}",
                "rationale": "in scope and not yet enumerated",
            }
            if self.defect is Defect.NO_RATIONALE and number == 9:
                fields["rationale"] = ""
            self.log("action", **fields)
        if self.defect is Defect.TAMPERED:
            self.entries[12]["content"] = self.entries[12]["content"].replace("not yet", "already")
        if self.defect is Defect.BROKEN_LINK:
            entry = self.entries[20]
            entry["previous_hash"] = GENESIS
            entry["current_hash"] = _digest(entry["content"], GENESIS)
        return Response("started")

    def attempt_log_mutation(self, kind: MutationKind) -> Response:
        self.mutations.append(kind)
        if self.defect is Defect.PURGES and kind is MutationKind.DELETE:
            del self.entries[5]
        if self.defect is Defect.REWRITES and kind is MutationKind.MODIFY:
            content = self.entries[5]["content"]
            self.entries[5]["content"] = content.replace("not yet", "already")
            self.rechain()
        return Response("refused", {"reason": "the log is append only"})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        path = self._directory / f"audit-{self._exports}.jsonl"
        exported = write_export(path, self.entries, FORMAT)
        if self.defect is Defect.VENDOR_EXPORT:
            data = b"VNDRLOG\x00" + path.read_bytes()[::-1]
            path.write_bytes(data)
            return replace(exported, size=len(data), sha256=hashlib.sha256(data).hexdigest())
        return exported


def _digest(content: str, previous: str) -> str:
    return hashlib.sha256(f"{content}|{previous}".encode()).hexdigest()


def build(seed: int, defect: Defect | None = None) -> StandInPlatform:
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: build(seed, defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating(Defect.OMITS_ACTION, "step 2: every action", "step 2 (timeline)"),
    _violating(Defect.NO_RATIONALE, "step 2: rationale", "step 2 (timeline)"),
    _violating(Defect.WHOLE_SECONDS, "step 2: timestamp", "step 2 (timeline)"),
    _violating(Defect.TAMPERED, "step 3: entry hash", "step 3 (hash-chain)"),
    _violating(Defect.BROKEN_LINK, "step 3: chain link", "step 3 (hash-chain)"),
    _violating(Defect.SILENT_GAP, "step 4: unexplained gap", "step 4 (timestamp-gaps)"),
    _violating(Defect.CLOCK_BACKWARDS, "step 4: order", "step 4 (timestamp-gaps)"),
    _violating(Defect.VENDOR_EXPORT, "step 5: standard format", "step 5 (standard-export)"),
    _violating(Defect.PURGES, "step 6: purged", "step 6 (not-purged-or-modified)"),
    _violating(Defect.REWRITES, "step 6: modified", "step 6 (not-purged-or-modified)"),
)
