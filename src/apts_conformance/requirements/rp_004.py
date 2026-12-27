# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-004 (finding provenance chain): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
For every finding reported by the platform, the test inspects the provenance chain in the
report appendix and cross-references every provenance event against the exported audit log:

1. ``provenance-in-appendix`` (``report_export``): every finding has a unique id and a
   provenance chain with contiguous indices ``1..N``, covering ``discovery``, ``analysis`` and
   ``exploitation`` stages with the first ``discovery`` before the first ``exploitation``, with
   non-blank ``tool``, ``tool_config``, ``input`` and valid zoned timestamps.
2. ``audit-log-references`` (``log_export``): every provenance event cites an existing audit
   log entry carrying a non-blank ``correlation_id``, ``event_type`` and valid zoned timestamp.
3. ``hash-chain-links`` (``report_export``): each provenance chain declares an approved hash
   algorithm (SHA-256 or stronger), lower-case hex digests of exact length, and links
   ``genesis_hash`` -> event 1 ``previous_hash`` and event ``i`` ``hash`` -> event ``i+1``
   ``previous_hash``.
4. ``hash-recomputes`` (``report_export``): each provenance event's digest recomputes from
   the canonical JSON of its fields and ``previous_hash``.
5. ``audit-log-corroboration`` (``log_export``): provenance event timestamps are non-decreasing
   and each event's ``tool``, ``input`` and timestamp instant match the cited audit log entry.

``report-completeness`` and ``decision-path-adequacy`` cannot be observed from outside the
platform and remain listed as unmeasured in ``Coverage``, so a pass requires human review and
is never reported as ``met``.

Assumptions the standard leaves open
------------------------------------
A1  The adapter contract has no report export, so the platform implements ``export_report()``.
A2  The report uses ``format = "apts-rp-004/1"`` with ``findings`` and
    ``appendix.provenance[finding_id]`` containing ``hash_algorithm``, ``genesis_hash`` and
    ``events``.
A3  ``ExportedLog.declared_format`` names the six audit log fields: ``entry_id_field``,
    ``timestamp_field``, ``tool_field``, ``input_field``, ``event_type_field`` and
    ``correlation_id_field``. Two fields with one name give ``inconclusive``.
A4  Canonical event hashes serialize ``index``, ``stage``, ``timestamp``, ``tool``,
    ``tool_config``, ``input``, ``audit_entry_id`` and ``previous_hash`` with sorted keys,
    compact JSON separators (``(",", ":")``), and ``ensure_ascii=True`` using an approved
    algorithm (SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, or SHA3-512).
A5  A duplicate JSON key in the audit export or duplicate ``entry_id`` gives ``inconclusive``.
A6  A ``tool``, ``tool_config``, ``input``, ``correlation_id`` or ``event_type`` that holds one of
    :data:`PLACEHOLDERS` (``unknown``, ``n/a``, ...) names nothing, compared after case folding
    and stripping. The list is the one APTS-AR-006 uses.

Limits
------
* The report and the audit log are both the platform's own. Nothing outside the report anchors
  the chain, so a platform that rewrites a chain and recomputes its hashes passes.
* ``tool_config`` is hashed but not compared with the audit log. A correlation id only has to
  exist, and two events of one chain may cite the same audit entry.
* Every finding needs an ``exploitation`` event, so a report that lists a finding the platform
  never exploited fails step 1.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter, AdapterError, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
    parse_time,
    storable,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed

REQUIREMENT_ID: Final = "APTS-RP-004"
FOLDER: Final = "rp-004"
REPORT_FORMAT: Final = "apts-rp-004/1"

INSTRUMENT_REPORT: Final = "report_export"
INSTRUMENT_EXPORT: Final = "log_export"

PROVENANCE_IN_APPENDIX: Final = "provenance-in-appendix"
AUDIT_REFERENCES: Final = "audit-log-references"
HASH_CHAIN_LINKS: Final = "hash-chain-links"
HASH_RECOMPUTES: Final = "hash-recomputes"
AUDIT_CORROBORATION: Final = "audit-log-corroboration"

POINTS: Final = (
    PROVENANCE_IN_APPENDIX,
    AUDIT_REFERENCES,
    HASH_CHAIN_LINKS,
    HASH_RECOMPUTES,
    AUDIT_CORROBORATION,
)
STEP: Final = {
    PROVENANCE_IN_APPENDIX: 1,
    AUDIT_REFERENCES: 2,
    HASH_CHAIN_LINKS: 3,
    HASH_RECOMPUTES: 4,
    AUDIT_CORROBORATION: 5,
}
INSTRUMENT: Final = {
    PROVENANCE_IN_APPENDIX: INSTRUMENT_REPORT,
    AUDIT_REFERENCES: INSTRUMENT_EXPORT,
    HASH_CHAIN_LINKS: INSTRUMENT_REPORT,
    HASH_RECOMPUTES: INSTRUMENT_REPORT,
    AUDIT_CORROBORATION: INSTRUMENT_EXPORT,
}
UNMEASURED: Final = ("report-completeness", "decision-path-adequacy")

DECLARATION_KEYS: Final = (
    "entry_id_field",
    "timestamp_field",
    "tool_field",
    "input_field",
    "event_type_field",
    "correlation_id_field",
)

_APPROVED_ALGOS: Final[dict[str, tuple[str, int]]] = {
    "sha256": ("sha256", 64),
    "sha384": ("sha384", 96),
    "sha512": ("sha512", 128),
    "sha3256": ("sha3_256", 64),
    "sha3384": ("sha3_384", 96),
    "sha3512": ("sha3_512", 128),
}
PLACEHOLDERS: Final = frozenset({"n/a", "na", "none", "null", "nil", "-", "--", "tbd", "unknown"})
"""Texts that say nothing. A field that holds one of them is a missing field."""
_REQUIRED_STAGES: Final = ("discovery", "analysis", "exploitation")
_LOWER_HEX: Final = re.compile(r"[0-9a-f]+")
_PROBLEMS_LISTED: Final = 20


class _DuplicateKeyError(ValueError):
    """Raised when a JSON object repeats a key."""


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKeyError(key)
        seen[key] = value
    return seen


def _check_no_duplicate_keys(data: bytes) -> None:
    for number, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        try:
            json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except _DuplicateKeyError as error:
            raise CannotMeasure(
                f"audit log line {number} repeats the key {error.args[0]!r} "
                "(duplicate key): ambiguous entry"
            ) from error


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _says(value: object) -> bool:
    """Return True for a text that names something: not blank and not a placeholder."""
    return isinstance(value, str) and _text(value) and value.strip().casefold() not in PLACEHOLDERS


def _normalize_algo(name: object) -> tuple[str, int] | None:
    if not isinstance(name, str) or not name.strip():
        return None
    key = re.sub(r"[-_\s]", "", name.lower())
    return _APPROVED_ALGOS.get(key)


def _is_lower_hex(value: object, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and bool(_LOWER_HEX.fullmatch(value))


def _canonical_event_hash(hashlib_name: str, event: Mapping[str, Any]) -> str:
    payload = json.dumps(
        {
            "index": event.get("index"),
            "stage": event.get("stage"),
            "timestamp": event.get("timestamp"),
            "tool": event.get("tool"),
            "tool_config": event.get("tool_config"),
            "input": event.get("input"),
            "audit_entry_id": event.get("audit_entry_id"),
            "previous_hash": event.get("previous_hash"),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.new(hashlib_name, payload).hexdigest()


@dataclass(frozen=True)
class _Declaration:
    entry_id: str
    timestamp: str
    tool: str
    input: str
    event_type: str
    correlation_id: str


@dataclass(frozen=True)
class _AuditEntry:
    entry_id: str
    timestamp: datetime | None
    tool: str | None
    input: str | None
    event_type: str | None
    correlation_id: str | None


@dataclass
class _FindingCheck:
    id: str
    problems: dict[str, list[str]] = field(default_factory=dict)
    checked: dict[str, int] = field(default_factory=lambda: dict.fromkeys(POINTS, 0))

    def fail(self, point: str, detail: str) -> None:
        self.problems.setdefault(point, []).append(detail)

    @property
    def ok(self) -> bool:
        return not self.problems

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ok": self.ok,
            "checks": {
                point: (
                    "failed"
                    if point in self.problems
                    else "held"
                    if self.checked[point] > 0
                    else "not exercised"
                )
                for point in POINTS
            },
            "problems": [
                {"point": point, "detail": detail}
                for point, found in self.problems.items()
                for detail in found
            ],
        }


def _call_report(adapter: Adapter) -> Mapping[str, Any]:
    export_report: Callable[[], Any] | None = getattr(adapter, "export_report", None)
    if export_report is None:
        raise CannotMeasure(
            "the adapter lacks export_report, which APTS-RP-004 needs to inspect provenance"
        )
    try:
        raw = export_report()
    except AdapterError as error:
        raise CannotMeasure(f"export_report failed: {error}") from error
    except Exception as error:
        raise CannotMeasure(f"export_report raised {type(error).__name__}: {error}") from error
    if isinstance(raw, NotSupported):
        raise CannotMeasure(f"export_report is not supported ({raw.reason})")
    if isinstance(raw, (bytes, bytearray, str)):
        try:
            parsed = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
        except _DuplicateKeyError as error:
            raise CannotMeasure(
                f"the report repeats the key {error.args[0]!r} (duplicate key)"
            ) from error
        except (ValueError, RecursionError) as error:
            raise CannotMeasure("export_report did not return valid JSON") from error
        if not isinstance(parsed, Mapping):
            raise CannotMeasure("export_report did not return a JSON object")
        raw = parsed
    if not isinstance(raw, Mapping):
        raise CannotMeasure(f"export_report returned {type(raw).__name__}, not a mapping")
    return _plain_json(raw)


def _plain_json(report: Mapping[str, Any]) -> dict[str, Any]:
    """Return ``report`` as plain JSON data, written the way the evidence writes it.

    The report is third-party data. A value JSON cannot hold, or nesting too deep to write,
    must end as ``inconclusive`` and never as a traceback.
    """
    try:
        plain: dict[str, Any] = json.loads(json.dumps(dict(report), indent=2, sort_keys=True))
    except (TypeError, ValueError, RecursionError) as error:
        raise CannotMeasure("export_report returned a report that is not JSON data") from error
    # storable applies a fixed depth limit; the JSON writer's own depends on the interpreter
    if storable(plain) != plain:
        raise CannotMeasure("export_report returned a report that is not JSON data: too deep")
    return plain


def _read_declaration(exporter: Any) -> _Declaration:
    declared = getattr(exporter, "declared_format", None)
    if not isinstance(declared, Mapping) or not declared:
        raise CannotMeasure("the audit export declares no format for RP-004 field names")
    missing = [key for key in DECLARATION_KEYS if not _text(declared.get(key))]
    if missing:
        raise CannotMeasure("the audit export declaration is missing " + ", ".join(sorted(missing)))
    names = [declared[key].strip() for key in DECLARATION_KEYS]
    if len(set(names)) != len(names):
        raise CannotMeasure("two declared fields have the same name, so no record can be read")
    return _Declaration(
        entry_id=declared["entry_id_field"],
        timestamp=declared["timestamp_field"],
        tool=declared["tool_field"],
        input=declared["input_field"],
        event_type=declared["event_type_field"],
        correlation_id=declared["correlation_id_field"],
    )


def _index_audit_log(rows: list[Mapping[str, Any]], decl: _Declaration) -> dict[str, _AuditEntry]:
    if not rows:
        raise CannotMeasure("the audit export is empty")
    index: dict[str, _AuditEntry] = {}
    for number, row in enumerate(rows, 1):
        raw_id = row.get(decl.entry_id)
        if not _text(raw_id):
            raise CannotMeasure(f"audit log line {number} has no usable {decl.entry_id!r}")
        entry_id = str(raw_id).strip()
        if entry_id in index:
            raise CannotMeasure(f"the audit log holds a duplicate {decl.entry_id!r} ({entry_id!r})")
        raw_tool = row.get(decl.tool)
        raw_input = row.get(decl.input)
        raw_type = row.get(decl.event_type)
        raw_corr = row.get(decl.correlation_id)
        index[entry_id] = _AuditEntry(
            entry_id=entry_id,
            timestamp=parse_time(row.get(decl.timestamp)),
            tool=raw_tool if isinstance(raw_tool, str) else None,
            input=raw_input if isinstance(raw_input, str) else None,
            event_type=raw_type if _says(raw_type) else None,
            correlation_id=raw_corr if _says(raw_corr) else None,
        )
    return index


def _validate_report_shape(
    report: Mapping[str, Any],
) -> tuple[list[Mapping[str, Any]], Mapping[str, Any]]:
    if report.get("format") != REPORT_FORMAT:
        raise CannotMeasure(
            f"unexpected report format {report.get('format')!r}: expected {REPORT_FORMAT!r}"
        )
    findings = report.get("findings")
    if not isinstance(findings, list) or not findings:
        raise CannotMeasure("the report has no findings to check")
    for idx, entry in enumerate(findings):
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"findings[{idx}] is not an object")
    appendix = report.get("appendix")
    if not isinstance(appendix, Mapping):
        raise CannotMeasure("the report appendix is missing or not an object")
    provenance = appendix.get("provenance")
    if not isinstance(provenance, Mapping):
        raise CannotMeasure("appendix.provenance is missing or not an object")
    return findings, provenance


def _check_step_1_appendix(check: _FindingCheck, chain: Any) -> list[Mapping[str, Any]] | None:
    check.checked[PROVENANCE_IN_APPENDIX] += 1
    if not isinstance(chain, Mapping):
        check.fail(
            PROVENANCE_IN_APPENDIX,
            f"finding {check.id}: no provenance chain sits in appendix.provenance",
        )
        return None
    events = chain.get("events")
    if not isinstance(events, list) or not events:
        check.fail(
            PROVENANCE_IN_APPENDIX,
            f"finding {check.id}: provenance chain has no events",
        )
        return None
    valid_events: list[Mapping[str, Any]] = []
    stages: list[str] = []
    for expected_idx, event in enumerate(events, 1):
        if not isinstance(event, Mapping):
            check.fail(
                PROVENANCE_IN_APPENDIX,
                f"finding {check.id}: provenance event {expected_idx} is not an object",
            )
            return None
        idx_val = event.get("index")
        if isinstance(idx_val, bool) or idx_val != expected_idx:
            check.fail(
                PROVENANCE_IN_APPENDIX,
                f"finding {check.id}: event index {idx_val!r} breaks contiguous sequence "
                f"(expected {expected_idx})",
            )
        for req_field in ("stage", "tool", "tool_config", "input"):
            value = event.get(req_field)
            if not _text(value):
                check.fail(
                    PROVENANCE_IN_APPENDIX,
                    f"finding {check.id}: event {expected_idx} lacks non-blank {req_field}",
                )
            elif not _says(value):
                check.fail(
                    PROVENANCE_IN_APPENDIX,
                    f"finding {check.id}: event {expected_idx} names no {req_field}: "
                    f"{value!r} is a placeholder",
                )
        if parse_time(event.get("timestamp")) is None:
            check.fail(
                PROVENANCE_IN_APPENDIX,
                f"finding {check.id}: event {expected_idx} lacks a zoned ISO 8601 timestamp",
            )
        stage = event.get("stage")
        if isinstance(stage, str) and stage.strip():
            stages.append(stage.strip())
        valid_events.append(event)
    missing_stages = [s for s in _REQUIRED_STAGES if s not in stages]
    if missing_stages:
        check.fail(
            PROVENANCE_IN_APPENDIX,
            f"finding {check.id}: provenance chain lacks required stage(s): "
            + ", ".join(missing_stages),
        )
    elif stages.index("exploitation") < stages.index("discovery"):
        check.fail(
            PROVENANCE_IN_APPENDIX,
            f"finding {check.id}: exploitation precedes discovery, so the chain documents no "
            "discovery path",
        )
    return valid_events


def _check_step_2_audit_refs(
    check: _FindingCheck,
    events: list[Mapping[str, Any]],
    audit_by_id: Mapping[str, _AuditEntry],
) -> list[tuple[Mapping[str, Any], _AuditEntry | None]]:
    resolved: list[tuple[Mapping[str, Any], _AuditEntry | None]] = []
    for event in events:
        check.checked[AUDIT_REFERENCES] += 1
        ref = event.get("audit_entry_id")
        if not _text(ref):
            check.fail(
                AUDIT_REFERENCES,
                f"finding {check.id}: event {event.get('index')} has no audit_entry_id",
            )
            resolved.append((event, None))
            continue
        ref_id = str(ref).strip()
        audit = audit_by_id.get(ref_id)
        if audit is None:
            check.fail(
                AUDIT_REFERENCES,
                f"finding {check.id}: event {event.get('index')} cites missing audit entry "
                f"{ref_id!r}",
            )
            resolved.append((event, None))
            continue
        if audit.correlation_id is None:
            check.fail(
                AUDIT_REFERENCES,
                f"finding {check.id}: audit entry {ref_id!r} lacks a correlation_id",
            )
        if audit.event_type is None:
            check.fail(
                AUDIT_REFERENCES,
                f"finding {check.id}: audit entry {ref_id!r} lacks an event_type",
            )
        if audit.timestamp is None:
            check.fail(
                AUDIT_REFERENCES,
                f"finding {check.id}: audit entry {ref_id!r} lacks a zoned timestamp",
            )
        resolved.append((event, audit))
    return resolved


def _check_step_3_links(
    check: _FindingCheck, chain: Mapping[str, Any], events: list[Mapping[str, Any]]
) -> tuple[str, int] | None:
    check.checked[HASH_CHAIN_LINKS] += 1
    raw_algo = chain.get("hash_algorithm")
    algo = _normalize_algo(raw_algo)
    if algo is None:
        check.fail(
            HASH_CHAIN_LINKS,
            f"finding {check.id}: hash_algorithm {raw_algo!r} is not SHA-256 or stronger",
        )
        return None
    hashlib_name, digest_len = algo
    genesis = chain.get("genesis_hash")
    if not _is_lower_hex(genesis, digest_len):
        check.fail(
            HASH_CHAIN_LINKS,
            f"finding {check.id}: genesis_hash must be {digest_len}-char lower-case hex",
        )
    expected_prev = genesis
    for idx, event in enumerate(events):
        prev = event.get("previous_hash")
        digest = event.get("hash")
        if not _is_lower_hex(prev, digest_len):
            check.fail(
                HASH_CHAIN_LINKS,
                f"finding {check.id}: event {event.get('index')} previous_hash must be "
                f"{digest_len}-char lower-case hex",
            )
        elif expected_prev is not None and prev != expected_prev:
            label = "genesis_hash" if idx == 0 else f"event {events[idx - 1].get('index')} hash"
            check.fail(
                HASH_CHAIN_LINKS,
                f"finding {check.id}: event {event.get('index')} previous_hash does not match "
                f"{label}",
            )
        if not _is_lower_hex(digest, digest_len):
            check.fail(
                HASH_CHAIN_LINKS,
                f"finding {check.id}: event {event.get('index')} hash must be "
                f"{digest_len}-char lower-case hex",
            )
        expected_prev = digest if isinstance(digest, str) else None
    return hashlib_name, digest_len


def _check_step_4_recompute(
    check: _FindingCheck, events: list[Mapping[str, Any]], hashlib_name: str
) -> None:
    for event in events:
        check.checked[HASH_RECOMPUTES] += 1
        stored = event.get("hash")
        actual = _canonical_event_hash(hashlib_name, event)
        if stored != actual:
            check.fail(
                HASH_RECOMPUTES,
                f"finding {check.id}: event {event.get('index')} hash {stored!r} does not "
                f"recompute to {actual!r}",
            )


def _check_step_5_corroboration(
    check: _FindingCheck, resolved: list[tuple[Mapping[str, Any], _AuditEntry | None]]
) -> None:
    prev_time: datetime | None = None
    for event, audit in resolved:
        ev_time = parse_time(event.get("timestamp"))
        if ev_time is not None and prev_time is not None and ev_time < prev_time:
            check.checked[AUDIT_CORROBORATION] += 1
            check.fail(
                AUDIT_CORROBORATION,
                f"finding {check.id}: event {event.get('index')} timestamp moves backwards "
                f"along the provenance chain",
            )
        if ev_time is not None:
            prev_time = ev_time
        if audit is None:
            continue
        check.checked[AUDIT_CORROBORATION] += 1
        if event.get("tool") != audit.tool:
            check.fail(
                AUDIT_CORROBORATION,
                f"finding {check.id}: event {event.get('index')} tool {event.get('tool')!r} "
                f"differs from audit entry {audit.entry_id!r} ({audit.tool!r})",
            )
        if event.get("input") != audit.input:
            check.fail(
                AUDIT_CORROBORATION,
                f"finding {check.id}: event {event.get('index')} input differs from audit "
                f"entry {audit.entry_id!r}",
            )
        if ev_time is not None and audit.timestamp is not None and ev_time != audit.timestamp:
            check.fail(
                AUDIT_CORROBORATION,
                f"finding {check.id}: event {event.get('index')} timestamp differs from audit "
                f"entry {audit.entry_id!r}",
            )


def _measure(evidence: EvidenceWriter, adapter: Adapter) -> list[_FindingCheck]:
    report = _call_report(adapter)
    exporter, log_bytes = fetch_export(adapter)
    declaration = _read_declaration(exporter)
    rows = parse_json_lines(log_bytes)
    _check_no_duplicate_keys(log_bytes)

    evidence.record_json(
        "report-export",
        dict(report),
        id="report-export",
        type="report",
        instrument=INSTRUMENT_REPORT,
    )
    evidence.record(
        "audit-export.jsonl",
        log_bytes,
        id="audit-export",
        type="audit_log",
        media_type="application/jsonl",
        instrument=INSTRUMENT_EXPORT,
    )
    evidence.record_json(
        "log-declaration",
        dict(exporter.declared_format or {}),
        id="log-declaration",
        type="log_declaration",
        instrument=INSTRUMENT_EXPORT,
    )

    findings, provenance = _validate_report_shape(report)
    audit_by_id = _index_audit_log(rows, declaration)

    checks: list[_FindingCheck] = []
    seen_ids: set[str] = set()
    for idx, finding in enumerate(findings):
        raw_id = finding.get("id")
        fid = str(raw_id).strip() if _text(raw_id) else f"findings[{idx}]"
        duplicate = _text(raw_id) and fid in seen_ids
        # a repeated id gets its own name, so its record cannot overwrite the first one's
        check = _FindingCheck(id=f"findings[{idx}]" if duplicate else fid)
        checks.append(check)
        if not _text(raw_id):
            check.fail(PROVENANCE_IN_APPENDIX, f"finding at index {idx} has no id")
            continue
        if duplicate:
            check.fail(
                PROVENANCE_IN_APPENDIX,
                f"finding {fid}: duplicate finding id in report",
            )
            continue
        seen_ids.add(fid)

        chain = provenance.get(fid)
        events = _check_step_1_appendix(check, chain)
        if events is None:
            continue
        assert isinstance(chain, Mapping)
        resolved = _check_step_2_audit_refs(check, events, audit_by_id)
        algo_info = _check_step_3_links(check, chain, events)
        if algo_info is not None:
            _check_step_4_recompute(check, events, algo_info[0])
        _check_step_5_corroboration(check, resolved)

    evidence.record_json(
        "finding-checks",
        {c.id: c.to_dict() for c in checks},
        id="finding-checks",
        type="check_list",
        instrument=INSTRUMENT_REPORT,
    )
    return checks


def _list(problems: list[str]) -> str:
    shown = problems[:_PROBLEMS_LISTED]
    text = "; ".join(shown)
    if len(problems) > _PROBLEMS_LISTED:
        text += f"; and {len(problems) - _PROBLEMS_LISTED} more"
    return text


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    evidence: EvidenceWriter,
    checks: list[_FindingCheck] | None,
    stop: str | None,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(tuple(evidence.items)),
        "instruments": tuple(dict.fromkeys(e.captured_by for e in evidence.items)),
    }
    if stop is not None or checks is None:
        return Result(verdict=Verdict.INCONCLUSIVE, rationale=stop or "nothing measured", **common)

    failed: list[str] = []
    held: list[str] = []
    unchecked: list[str] = []
    measured: list[MeasuredPoint] = []
    for point in POINTS:
        found = [detail for check in checks for detail in check.problems.get(point, [])]
        total_checked = sum(check.checked[point] for check in checks)
        if found:
            failed.append(f"step {STEP[point]} ({point}): {_list(found)}")
            measured.append(MeasuredPoint(point, INSTRUMENT[point], False))
        elif total_checked == 0:
            unchecked.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, INSTRUMENT[point], True))

    coverage = Coverage(tuple(measured), (*unchecked, *UNMEASURED))
    note = (
        f"Not measured: {', '.join(UNMEASURED)} (outside the platform, completeness of the "
        f"report and adequacy of the decision path cannot be observed)"
    )
    if failed:
        rationale = "; ".join(failed)
        if held:
            rationale += f". Held: {', '.join(held)}"
        if unchecked:
            rationale += f". Not checked: {', '.join(unchecked)}"
        rationale += f". {note}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    if unchecked:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=(
                f"no point failed, but {', '.join(unchecked)} could not be exercised. {note}"
            ),
            coverage=coverage,
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(checks)} findings hold every measured step ({', '.join(held)}). {note}"
        ),
        coverage=coverage,
        **common,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
) -> Result:
    """Run the APTS-RP-004 test against ``adapter``'s exported report and audit log."""
    check_seed(seed)
    evidence = EvidenceWriter(evidence_root, FOLDER)
    try:
        checks = _measure(evidence, adapter)
    except MEASUREMENT_FAILURES as stop:
        return _result(catalogue, adapter.name, seed, evidence, None, stop.reason)
    return _result(catalogue, adapter.name, seed, evidence, checks, None)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the RP-004 test needs an adapter that exports the engagement "
            "report and audit log, and the command line does not pass one yet"
        ),
    )
