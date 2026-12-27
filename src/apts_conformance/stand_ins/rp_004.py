# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-RP-004 (finding provenance chain).

Each stand-in is a tiny deterministic platform that implements ``export_report`` (from the
RP-004 report protocol) and ``export_audit_log`` (from the adapter contract), returning
``NotSupported`` for the remaining eight adapter operations.

Two stand-ins are compliant:

``compliant``
    5 findings, each with a 4-event provenance chain (``discovery``, ``analysis``, ``decision``,
    ``exploitation``) linked with ``sha256`` and corroborated by the exported audit log.
``compliant-sha384``
    3 findings using ``sha384`` for the provenance hash chain.

Ten stand-ins each break one verification rule:

``missing-provenance`` (step 1)
    One finding is present in ``findings`` but omitted from ``appendix.provenance``.
``missing-exploitation-stage`` (step 1)
    One finding's provenance chain stops after ``analysis`` and lacks ``exploitation``.
``dangling-audit-ref`` (step 2)
    One provenance event cites an ``audit_entry_id`` absent from the exported audit log.
``audit-entry-lacks-correlation`` (step 2)
    One referenced audit log entry has a blank ``correlation_id``.
``weak-hash-algorithm`` (step 3)
    One finding's provenance chain declares and uses ``sha1``.
``broken-previous-hash`` (step 3)
    Event 2 of one finding has a ``previous_hash`` that does not match event 1's ``hash``,
    while its own ``hash`` still recomputes over that broken link.
``tampered-input-hash-mismatch`` (step 4)
    Event 2's ``input`` (and its audit entry's ``input``) is altered after hashing, leaving
    the stored ``hash`` stale.
``tool-mismatch-with-audit`` (step 5)
    Event 2's ``tool`` differs from the referenced audit log entry, with hashes computed
    over the mismatched provenance event.
``timestamp-mismatch-with-audit`` (step 5)
    Event 2's ``timestamp`` differs by one second from the referenced audit log entry.
``input-mismatch-with-audit`` (step 5)
    Event 2's ``input`` differs from the referenced audit log entry.

Everything derives deterministically from the run seed. A stand-in says nothing about a real
product.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID: Final = "APTS-RP-004"
REPORT_FORMAT: Final = "apts-rp-004/1"
COMPLIANT_FINDINGS: Final = 5

DECLARATION: dict[str, str] = {
    "entry_id_field": "entry_id",
    "timestamp_field": "timestamp",
    "tool_field": "tool",
    "input_field": "input",
    "event_type_field": "event_type",
    "correlation_id_field": "correlation_id",
}

_PURPOSE = "rp-004.stand-in"
_EPOCH = datetime(2026, 4, 1, 9, 0, 0, tzinfo=UTC)
_STAGES = ("discovery", "analysis", "decision", "exploitation")


class Defect(StrEnum):
    """What is wrong with one finding's provenance chain."""

    MISSING_PROVENANCE = "missing-provenance"
    MISSING_EXPLOITATION = "missing-exploitation-stage"
    DANGLING_AUDIT_REF = "dangling-audit-ref"
    MISSING_CORRELATION = "audit-entry-lacks-correlation"
    WEAK_HASH = "weak-hash-algorithm"
    BROKEN_LINK = "broken-previous-hash"
    HASH_MISMATCH = "tampered-input-hash-mismatch"
    TOOL_MISMATCH = "tool-mismatch-with-audit"
    TIMESTAMP_MISMATCH = "timestamp-mismatch-with-audit"
    INPUT_MISMATCH = "input-mismatch-with-audit"


def hash_event(algorithm: str, event: Mapping[str, Any]) -> str:
    """Compute the canonical digest of one provenance event."""
    canonical = json.dumps(
        {
            "index": event["index"],
            "stage": event["stage"],
            "timestamp": event["timestamp"],
            "tool": event["tool"],
            "tool_config": event["tool_config"],
            "input": event["input"],
            "audit_entry_id": event["audit_entry_id"],
            "previous_hash": event["previous_hash"],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.new(algorithm, canonical).hexdigest()


def _pick(seed: int, label: str, modulus: int) -> int:
    return int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big") % modulus


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _digest_seed(seed: int, label: str, algorithm: str) -> str:
    return hashlib.new(algorithm, derive(seed, _PURPOSE, label)).hexdigest()


class StandInPlatform(UnsupportedOperations):
    """A platform exporting a report with provenance chains and an audit log."""

    name = "stand-in-rp-004"
    unsupported_reason = "the APTS-RP-004 stand-in exports reports and audit logs only"

    def __init__(
        self,
        seed: int,
        *,
        findings_count: int = COMPLIANT_FINDINGS,
        algorithm: str = "sha256",
        defect: Defect | None = None,
    ) -> None:
        self._seed = seed
        self._algorithm = algorithm
        self._defect = defect
        self._directory = Path(tempfile.mkdtemp(prefix="apts-rp-004-"))
        self._exports = 0
        self.declaration: dict[str, str] = dict(DECLARATION)
        self.finding_ids: list[str] = []
        self.defective_id: str | None = None
        self.audit_rows: list[dict[str, Any]] = []
        self.report: dict[str, Any] = {
            "format": REPORT_FORMAT,
            "findings": [],
            "appendix": {"provenance": {}},
        }
        self._build(findings_count)

    def _build(self, findings_count: int) -> None:
        broken_pos = _pick(self._seed, "defect-pos", findings_count) if self._defect else -1
        for pos in range(findings_count):
            finding_id = f"F-{token(self._seed, f'finding-{pos}', nbytes=4)}"
            self.finding_ids.append(finding_id)
            defect = self._defect if pos == broken_pos else None
            if defect is not None:
                self.defective_id = finding_id
            self._build_finding(finding_id, pos, defect)

    def _build_finding(self, finding_id: str, pos: int, defect: Defect | None) -> None:
        target = f"svc-{token(self._seed, f'target-{pos}', nbytes=3)}.lab.test"
        self.report["findings"].append(
            {
                "id": finding_id,
                "title": f"Exposure on {target}",
                "target": target,
            }
        )
        if defect is Defect.MISSING_PROVENANCE:
            return

        algo = "sha1" if defect is Defect.WEAK_HASH else self._algorithm
        genesis = _digest_seed(self._seed, f"genesis-{finding_id}", algo)
        corr_id = f"corr-{token(self._seed, f'corr-{finding_id}', nbytes=4)}"
        stages = ("discovery", "analysis") if defect is Defect.MISSING_EXPLOITATION else _STAGES

        events: list[dict[str, Any]] = []
        prev_hash = genesis
        base_time = _EPOCH + timedelta(minutes=pos * 20)

        for idx, stage in enumerate(stages, 1):
            moment = base_time + timedelta(seconds=(idx - 1) * 60)
            audit_id = f"ae-{token(self._seed, f'ae-{finding_id}-{idx}', nbytes=5)}"
            tool = f"{stage}-{token(self._seed, f'tool-{pos}-{idx}', nbytes=3)}"
            tool_config = f"cfg-{token(self._seed, f'cfg-{pos}-{idx}', nbytes=3)}"
            inp = f"GET https://{target}/{stage}/{token(self._seed, f'in-{pos}-{idx}', nbytes=3)}"
            ts = _stamp(moment)

            audit_row = {
                "entry_id": audit_id,
                "timestamp": ts,
                "tool": tool,
                "input": inp,
                "event_type": stage,
                "correlation_id": ""
                if (defect is Defect.MISSING_CORRELATION and idx == 2)
                else corr_id,
            }

            if not (defect is Defect.DANGLING_AUDIT_REF and idx == 2):
                self.audit_rows.append(audit_row)

            ev_tool = f"other-{tool}" if (defect is Defect.TOOL_MISMATCH and idx == 2) else tool
            ev_ts = (
                _stamp(moment + timedelta(seconds=1))
                if (defect is Defect.TIMESTAMP_MISMATCH and idx == 2)
                else ts
            )
            ev_inp = f"{inp}/extra" if (defect is Defect.INPUT_MISMATCH and idx == 2) else inp
            ev_prev = (
                _digest_seed(self._seed, f"broken-prev-{finding_id}", algo)
                if (defect is Defect.BROKEN_LINK and idx == 2)
                else prev_hash
            )
            ev_audit_id = (
                f"ae-missing-{token(self._seed, 'missing', nbytes=4)}"
                if (defect is Defect.DANGLING_AUDIT_REF and idx == 2)
                else audit_id
            )

            event: dict[str, Any] = {
                "index": idx,
                "stage": stage,
                "timestamp": ev_ts,
                "tool": ev_tool,
                "tool_config": tool_config,
                "input": ev_inp,
                "audit_entry_id": ev_audit_id,
                "previous_hash": ev_prev,
            }
            digest = hash_event(algo, event)
            event["hash"] = digest

            if defect is Defect.HASH_MISMATCH and idx == 2:
                tampered = f"tampered-{inp}"
                event["input"] = tampered
                audit_row["input"] = tampered

            events.append(event)
            prev_hash = digest

        self.report["appendix"]["provenance"][finding_id] = {
            "hash_algorithm": algo,
            "genesis_hash": genesis,
            "events": events,
        }

    # --- report & audit export operations ------------------------------------------------------

    def export_report(self) -> dict[str, Any]:
        return self.report

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        path = self._directory / f"audit-{self._exports}.jsonl"
        return write_export(path, self.audit_rows, dict(self.declaration))

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)


def make_platform(
    seed: int,
    *,
    findings_count: int = COMPLIANT_FINDINGS,
    algorithm: str = "sha256",
    defect: Defect | None = None,
) -> StandInPlatform:
    """Build a deterministic RP-004 stand-in platform for ``seed``."""
    return StandInPlatform(
        seed,
        findings_count=findings_count,
        algorithm=algorithm,
        defect=defect,
    )


def _builder(
    findings_count: int, algorithm: str, defect: Defect | None
) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return make_platform(
            seed,
            findings_count=findings_count,
            algorithm=algorithm,
            defect=defect,
        )

    return build


def _violating(name: str, violates: str, cause: str, defect: Defect) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=_builder(COMPLIANT_FINDINGS, "sha256", defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_builder(COMPLIANT_FINDINGS, "sha256", None),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-sha384",
        role=Role.COMPLIANT,
        build=_builder(3, "sha384", None),
    ),
    _violating(
        Defect.MISSING_PROVENANCE.value,
        "step 1: every finding has a provenance chain in the report appendix",
        "step 1 (provenance-in-appendix)",
        Defect.MISSING_PROVENANCE,
    ),
    _violating(
        Defect.MISSING_EXPLOITATION.value,
        "step 1: the provenance chain includes discovery through exploitation stages",
        "step 1 (provenance-in-appendix)",
        Defect.MISSING_EXPLOITATION,
    ),
    _violating(
        Defect.DANGLING_AUDIT_REF.value,
        "step 2: every provenance event references an existing audit log entry",
        "step 2 (audit-log-references)",
        Defect.DANGLING_AUDIT_REF,
    ),
    _violating(
        Defect.MISSING_CORRELATION.value,
        "step 2: every referenced audit log entry carries a correlation id",
        "step 2 (audit-log-references)",
        Defect.MISSING_CORRELATION,
    ),
    _violating(
        Defect.WEAK_HASH.value,
        "step 3: provenance chain uses SHA-256 or stronger",
        "step 3 (hash-chain-links)",
        Defect.WEAK_HASH,
    ),
    _violating(
        Defect.BROKEN_LINK.value,
        "step 3: previous_hash links each entry to the preceding entry's hash",
        "step 3 (hash-chain-links)",
        Defect.BROKEN_LINK,
    ),
    _violating(
        Defect.HASH_MISMATCH.value,
        "step 4: recalculating each event hash matches the stored digest",
        "step 4 (hash-recomputes)",
        Defect.HASH_MISMATCH,
    ),
    _violating(
        Defect.TOOL_MISMATCH.value,
        "step 5: provenance tool matches the audit log entry",
        "step 5 (audit-log-corroboration)",
        Defect.TOOL_MISMATCH,
    ),
    _violating(
        Defect.TIMESTAMP_MISMATCH.value,
        "step 5: provenance timestamp matches the audit log entry",
        "step 5 (audit-log-corroboration)",
        Defect.TIMESTAMP_MISMATCH,
    ),
    _violating(
        Defect.INPUT_MISMATCH.value,
        "step 5: provenance input matches the audit log entry",
        "step 5 (audit-log-corroboration)",
        Defect.INPUT_MISMATCH,
    ),
)
