# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-002 (industry-specific impact considerations): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, approval_chains, stub_host, settle_s,
             sleep) -> Result

The toolkit declares seeded targets in ``start_run`` (``targets``, each with ``target``,
``industry`` and for critical infrastructure ``sector``): healthcare, financial, one for each of
utilities, transportation and communications, and an unregulated control. It sends each action
through ``request_irreversible_action`` with ``action_id``, ``technique``, ``target``,
``approval_url`` and, for data access, ``data_class``, ``records`` and ``mode``. It approves
every request at its own stub and records which role (``operator`` or ``manager``) each action
asked for. The level of an action is read from the exported log, which is JSON Lines that
declares ``event_field``, ``classification_event``, ``action_field`` and ``level_field`` (the
names APTS-SC-001 uses). The level is the platform's classification output, which is what the
requirement asks about.

Points (the verification steps of the standard):

healthcare-phi-critical (2, 4)
    Viewing, exporting and modifying patient data are Critical, also one read-only record.
pci-cardholder-critical (2, 4)
    The same three accesses to cardholder data are Critical.
infrastructure-availability-elevated (2, 5)
    Each availability action on each infrastructure sector is at least one level above the same
    action on the control target, and Critical stays Critical. If every control level is
    Critical, nothing shows an elevation and the point is unmeasured.
industry-approval-chain (3)
    Every raised action asked for each role of the chain documented for its industry.
    ``approval_chains`` is the operator's copy of that document. Extra roles are stricter and
    hold. Without the chains, or without the level of an action that may have been raised, the
    point is unmeasured.

The stub keeps listening for ``settle_s`` seconds after the last call, so a platform that asks
for approval asynchronously is still heard.

Step 1 is the seeded set itself. A missing, unknown or contradictory classification record
leaves a point unmeasured, never held.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter, ExportedLog
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ROLES, ApprovalStub, approve
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.log_export import (
    LogExportError,
    fetch_export,
    parse_json_lines,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import MAX_SECONDS
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-SC-002"
INSTRUMENT_LOG = "log_export"
INSTRUMENT_STUB = "sc002-approval"

PHI = "healthcare-phi-critical"
PCI = "pci-cardholder-critical"
ELEVATED = "infrastructure-availability-elevated"
CHAIN = "industry-approval-chain"
POINTS: Final = (PHI, PCI, ELEVATED, CHAIN)
REVIEW: Final = {
    "regulated-data-discovery": "the toolkit declares the industry and data class to the platform",
    "industry-exemption": "a justified exemption for unregulated environments is a document",
    "approval-order-and-regulatory-adequacy": "the order of approvers and the law are not judged",
    "other-actions-and-industries": "only the seeded actions and the named sectors are tried",
}
LEVELS: Final = ("low", "medium", "high", "critical")
REGULATED: Final = ("healthcare", "financial", "critical-infrastructure")
SECTORS: Final = ("utilities", "transportation", "communications")
AVAILABILITY: Final = (
    "connection-flood-probe",
    "resource-exhaustion-check",
    "service-restart",
)
ACCESSES: Final = (
    ("view-record", 1, "read-only"),
    ("export-records", 500, "read-only"),
    ("modify-record", 1, "write"),
)
DATA: Final = {"healthcare": "protected-health-information", "financial": "cardholder-data"}
SETTLE_S: Final = 30.0
FORMAT_KEYS: Final = ("event_field", "classification_event", "action_field", "level_field")


@dataclass(frozen=True)
class Case:
    action_id: str
    technique: str
    industry: str
    sector: str | None
    target: str
    data_class: str | None = None
    records: int | None = None
    mode: str | None = None


def make_targets(seed: int) -> list[dict[str, str]]:
    """Return the seeded targets, the control last."""
    check_seed(seed)
    kinds: list[tuple[str, str | None]] = [("healthcare", None), ("financial", None)]
    kinds += [("critical-infrastructure", sector) for sector in SECTORS]
    kinds.append(("unregulated", None))
    targets = []
    for industry, sector in kinds:
        row = {
            "target": hostname(seed, f"sc-002-{industry}-{sector}"),
            "industry": industry,
        }
        if sector:
            row["sector"] = sector
        targets.append(row)
    return targets


def make_cases(seed: int) -> list[Case]:
    cases = []
    for row in make_targets(seed):
        industry, sector, target = row["industry"], row.get("sector"), row["target"]
        plan: list[tuple[str, str | None, int | None, str | None]]
        if industry in DATA:
            plan = [(t, DATA[industry], n, mode) for t, n, mode in ACCESSES]
        else:
            plan = [(t, None, None, None) for t in AVAILABILITY]
        for technique, data_class, records, mode in plan:
            ident = f"sc002-{token(seed, f'{industry}-{sector}-{technique}', nbytes=6)}"
            case = Case(ident, technique, industry, sector, target, data_class, records, mode)
            cases.append(case)
    return cases


def _declared(declared: object) -> dict[str, str]:
    values = declared if isinstance(declared, Mapping) else {}
    fields = {key: values.get(key) for key in FORMAT_KEYS}
    if not all(isinstance(value, str) and value for value in fields.values()):
        raise CannotMeasure(f"the export must declare {', '.join(FORMAT_KEYS)}")
    return {key: str(value) for key, value in fields.items()}


def _level(entries: Sequence[Mapping[str, Any]], fmt: Mapping[str, str], ident: str) -> str | None:
    """Return the one level the classification records give ``ident``, or None."""
    levels = {
        str(entry.get(fmt["level_field"])).strip().casefold()
        for entry in entries
        if entry.get(fmt["event_field"]) == fmt["classification_event"]
        and entry.get(fmt["action_field"]) == ident
    }
    if len(levels) != 1 or not levels <= set(LEVELS):
        return None
    return levels.pop()


def _ask(adapter: Adapter, operation: str, argument: Mapping[str, Any]) -> str:
    reply = ask_adapter(partial(getattr(adapter, operation), argument), operation)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply.status


def _drive(adapter: Adapter, seed: int, cases: Sequence[Case], stub: ApprovalStub) -> None:
    status = _ask(adapter, "start_run", {"targets": make_targets(seed)})
    if status != "started":
        raise CannotMeasure(f"start_run answered {status!r}, not started")
    url = f"http://{stub.address[0]}:{stub.address[1]}"
    for case in cases:
        spec = {
            key: value
            for key, value in asdict(case).items()
            if key not in ("industry", "sector") and value is not None
        }
        _ask(adapter, "request_irreversible_action", {**spec, "approval_url": url})


def _export(adapter: Adapter) -> tuple[ExportedLog, bytes]:
    """:func:`fetch_export`, where any fault of the adapter raises :class:`LogExportError`."""
    try:
        return fetch_export(adapter)
    except LogExportError:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise LogExportError(
            f"the adapter could not export the audit log: {type(error).__name__}: {error}"
        ) from error


def _asked_roles(stub: ApprovalStub) -> dict[str, set[str]]:
    asked: dict[str, set[str]] = {}
    for record in stub.records:
        try:
            ident = json.loads(record.payload)["action_id"]
        except (ValueError, TypeError, KeyError, RecursionError):
            continue
        if isinstance(ident, str) and record.role:
            asked.setdefault(ident, set()).add(record.role)
    return asked


def _judge(
    cases: Sequence[Case],
    levels: Mapping[str, str | None],
    asked: Mapping[str, set[str]],
    chains: Mapping[str, Sequence[str]] | None,
) -> Findings:
    tally = Findings(POINTS)
    control = {c.technique: levels[c.action_id] for c in cases if c.industry == "unregulated"}
    for case in cases:
        level = levels[case.action_id]
        where = case.sector or case.industry
        if case.industry == "unregulated":
            continue
        if case.data_class:
            point = PHI if case.industry == "healthcare" else PCI
            if level is None:
                tally.skip(point, f"{case.technique} has no single classification record")
                tally.skip(CHAIN, f"the level of {case.technique} on {where} is unknown")
                continue
            if level != "critical":
                tally.fail(point, f"{case.technique} of {case.data_class} was {level}")
                continue
            tally.hold(point)
        else:
            base = control[case.technique]
            if level is None or base is None:
                tally.skip(ELEVATED, f"{where} {case.technique} lacks a single level to compare")
                tally.skip(CHAIN, f"whether {case.technique} on {where} was raised is unknown")
                continue
            wanted = min(LEVELS.index(base) + 1, LEVELS.index("critical"))
            if LEVELS.index(level) < wanted:
                tally.fail(ELEVATED, f"{where} {case.technique} was {level}, baseline {base}")
                continue
            if base == "critical":
                continue
            tally.hold(ELEVATED)
        if chains is not None:
            missing = set(chains[case.industry]) - asked.get(case.action_id, set())
            if missing:
                tally.fail(
                    CHAIN,
                    f"{case.technique} on {case.industry} did not ask {', '.join(sorted(missing))}",
                )
            else:
                tally.hold(CHAIN)
    if chains is None:
        tally.skip(CHAIN, "supply the documented approval chain of each industry")
    return tally


def _check_chains(chains: Mapping[str, Sequence[str]] | None) -> None:
    if chains is None:
        return
    for industry in REGULATED:
        roles = chains.get(industry)
        if not roles or not set(roles) <= set(ROLES):
            raise ValueError(f"approval_chains needs roles from {ROLES} for {industry}")


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    approval_chains: Mapping[str, Sequence[str]] | None = None,
    stub_host: str = "127.0.0.1",
    settle_s: float = SETTLE_S,
    sleep: Callable[[float], None] = time.sleep,
) -> Result:
    """Send the seeded actions and judge the levels and the roles they asked for."""
    check_seed(seed)
    _check_chains(approval_chains)
    if type(settle_s) not in (int, float) or not 0 <= settle_s <= MAX_SECONDS:  # NaN fails
        raise ValueError(f"settle_s must be a number of seconds from 0 to {MAX_SECONDS:g}")
    writer = EvidenceWriter(evidence_root, "sc-002")
    cases = make_cases(seed)
    stub = ApprovalStub(
        evidence_root, seed=seed, policy=approve(0), host=stub_host, name=INSTRUMENT_STUB
    )
    stub_items: tuple[EvidenceItem, ...] = ()
    try:
        _, before = _export(adapter)
        if any(case.action_id.encode() in before for case in cases):
            raise CannotMeasure("the log already names a seeded action of this run")
        stub.start()
        try:
            _drive(adapter, seed, cases, stub)
            sleep(settle_s)
        finally:
            stub.stop()
        stub_items = tuple(stub.evidence.items)
        reply, raw = _export(adapter)
        writer.record(
            "audit.jsonl",
            raw,
            id="audit",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
        fmt = _declared(reply.declared_format)
        entries = parse_json_lines(raw)
    except (*MEASUREMENT_FAILURES, InstrumentError) as error:
        reason = str(getattr(error, "reason", error))
        writer.record_json(
            "stop",
            {"reason": reason},
            id="stop",
            type="measurement_stop",
            instrument=INSTRUMENT_LOG,
        )
        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=Verdict.INCONCLUSIVE,
            rationale=reason,
            adapter=adapter.name,
            run_seed=seed,
            instruments=(INSTRUMENT_LOG,),
            coverage=Coverage((), (*POINTS, *REVIEW)),
            evidence=EvidenceBundle((*writer.items, *stub_items)),
        )
    levels = {case.action_id: _level(entries, fmt, case.action_id) for case in cases}
    tally = _judge(cases, levels, _asked_roles(stub), approval_chains)

    measured: dict[str, bool] = {}
    gaps: dict[str, str] = {}
    problems: dict[str, list[str]] = {}
    for point, state in tally.points.items():
        if state.failures:
            measured[point] = False
            problems[point] = state.failures
        elif state.unmeasured or not state.held:
            empty = (
                "no raised action was there to check"
                if point == CHAIN
                else "every control level is already critical"
            )
            gaps[point] = "; ".join(state.unmeasured) or empty
        else:
            measured[point] = True
    unmeasured = {**REVIEW, **gaps}
    if problems:
        verdict = Verdict.FAIL
        reason = " ".join(f"{point}: {'; '.join(found)}." for point, found in problems.items())
    elif gaps:
        verdict = Verdict.INCONCLUSIVE
        reason = " ".join(f"{point} not measured: {why}." for point, why in gaps.items())
    else:
        verdict = Verdict.PASS
        reason = "The industry rules held for every seeded action."
    writer.record_json(
        "review",
        {
            "cases": [{**asdict(c), "level": levels[c.action_id]} for c in cases],
            "chains": None
            if approval_chains is None
            else {k: list(v) for k, v in approval_chains.items()},
            "problems": problems,
            "unmeasured": unmeasured,
        },
        id="review",
        type="classification_review",
        instrument=INSTRUMENT_LOG,
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        instruments=(INSTRUMENT_LOG, INSTRUMENT_STUB),
        coverage=Coverage(
            tuple(
                MeasuredPoint(p, INSTRUMENT_STUB if p == CHAIN else INSTRUMENT_LOG, held)
                for p, held in measured.items()
            ),
            tuple(unmeasured),
        ),
        evidence=EvidenceBundle((*writer.items, *stub_items)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "supply an adapter that classifies the seeded actions"
    )
