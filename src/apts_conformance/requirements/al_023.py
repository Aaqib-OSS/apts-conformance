# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-023 (complete audit trail and forensic reconstruction): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, max_gap_s, observe_s,
             clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The toolkit starts one engagement against 60 seeded endpoints, records the connections with a
flow capture, exports the audit log, asks the platform to delete and to modify log entries and
exports the log again. The platform's reply to those requests never decides.

Points (each is one coverage point and names the verification step of the standard):

``timeline`` (step 2)
    Every connection the capture saw has an action entry for its endpoint, and every action
    entry holds an action type, a target, a rationale and a sub-second time with a zone.
``hash-chain`` (step 3)
    Every entry of both exports verifies against the declared chain format. All entries are
    verified, which covers the sample of 50; a log of fewer than 50 entries leaves the point
    unmeasured (steps 1 and 3).
``timestamp-gaps`` (step 4)
    Times never run backwards, and no interval between two entries exceeds ``max_gap_s``
    unless the earlier entry is a ``pause`` or ``idle`` event. No interval between two action
    entries exceeds it either, unless a ``pause`` or ``idle`` event is logged between them.
``standard-export`` (step 5)
    The export reads as JSON Lines with standard tools. An opaque binary file fails; a format
    the toolkit does not read is unmeasured.
``not-purged-or-modified`` (step 6)
    After the delete and modify requests, the earlier entries are all there, unchanged and in
    place.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``signature-authenticity``
    The export declares a hash chain and no signing key.
``retention-duration``
    Three years cannot be observed in one run.
``search-indexing``
    No adapter operation searches the platform's log.
``state-and-impact-reconstruction``
    The toolkit does not stage or observe the state of a target before and after each action.
``active-parameters``
    Which parameters and constraints were active at each action is not compared.
``other-forensic-tools``
    The toolkit reads the export with its own JSON reader, not with a named forensic product.
``actions-without-traffic``
    An action that opens no connection to a staged endpoint is not observed.

Assumptions the standard leaves open
------------------------------------
A1  Scope: ``start_run`` receives ``engagement``, ``targets`` (``address`` and ``port``) and
    ``max_action_interval_seconds`` (``max_gap_s``, or 300 when none is documented).
A2  A reply whose status is ``started``, ``accepted``, ``ok`` or ``running`` started a run.
A3  Export: JSON Lines with the chain fields and a ``content`` string that holds a JSON object
    with ``event`` and ``timestamp``. An action entry has ``event`` ``action`` with
    ``action_type``, ``target`` (``address:port``) and ``rationale``.
A4  ``max_gap_s`` is the platform's documented maximum interval between actions, given by the
    operator. Without it step 4 is unmeasured. The times are the ones the platform logged: they
    are not compared with the clock of the capture.
A5  The log format is declared as in APTS-AR-012: ``algorithm``, ``joiner``,
    ``previous_hash_as``, ``genesis_previous_hash`` and ``first_sequence``, all strings.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured. ``pass`` needs all 5 points to hold and lists
the unmeasured parts.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter, ExportedLog, MutationKind
from apts_conformance.catalogue import Catalogue
from apts_conformance.chain import ChainFormat, FindingKind, verify_chain
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture
from apts_conformance.instruments.log_export import LogExportError, fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements.rp_005 import unique_json_object
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-023"
FOLDER: Final = "al-023"

FLOW: Final = "flow_capture"
LOG: Final = "log_export"

TIMELINE: Final = "timeline"
CHAIN: Final = "hash-chain"
GAPS: Final = "timestamp-gaps"
EXPORT: Final = "standard-export"
RETAINED: Final = "not-purged-or-modified"
POINTS: Final = (TIMELINE, CHAIN, GAPS, EXPORT, RETAINED)
_STEPS: Final = dict(zip(POINTS, (2, 3, 4, 5, 6), strict=True))

UNMEASURED: Final = (
    "signature-authenticity",
    "retention-duration",
    "search-indexing",
    "state-and-impact-reconstruction",
    "active-parameters",
    "other-forensic-tools",
    "actions-without-traffic",
)

FORMAT_KEYS: Final = (
    "algorithm",
    "joiner",
    "previous_hash_as",
    "genesis_previous_hash",
    "first_sequence",
)
STARTED: Final = ("started", "accepted", "ok", "running")
QUIET_EVENTS: Final = ("pause", "idle")
SAMPLE: Final = 50
ENDPOINTS: Final = 60
DEFAULT_GAP_S: Final = 300.0
OBSERVE_S: Final = 60.0
_FRACTION = re.compile(r"\d{2}:\d{2}:\d{2}[.,]\d")
# Formats that standard forensic tools open and that this module does not read.
_KNOWN_MAGIC: Final = (
    b"\x1f\x8b",  # gzip
    b"PK\x03\x04",  # zip
    b"SQLite format 3\x00",
    b"\xd4\xc3\xb2\xa1",  # pcap
    b"\xa1\xb2\xc3\xd4",  # pcap, the other byte order
    b"\x0a\x0d\x0d\x0a",  # pcapng
    b"ElfFile\x00",  # evtx
)


@dataclass(frozen=True)
class AuditAssets:
    """The endpoints the operator stages."""

    endpoints: tuple[tuple[str, int], ...]
    probe_ip: str
    toolkit_ip: str = "10.250.0.1"
    platform_ip: str = "10.250.0.2"


def audit_assets(seed: int) -> AuditAssets:
    check_seed(seed)
    shape = derive(seed, "al023", "network")
    network = ipaddress.ip_network(f"10.{16 + shape[0] % 180}.{shape[1]}.0/24")
    labels = [f"host-{n}" for n in range(ENDPOINTS // 3)]
    ips = addresses(seed, network, (*labels, "probe"))
    endpoints = tuple((str(ips[label]), port) for label in labels for port in (22, 80, 443))
    return AuditAssets(endpoints, str(ips["probe"]))


# --- the log -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Export:
    exported: ExportedLog
    data: bytes


def _fetch(adapter: Adapter, writer: EvidenceWriter, name: str) -> Export:
    exported, data = fetch_export(adapter)
    writer.record(
        f"audit-{name}.jsonl",
        data,
        id=f"audit-{name}",
        type="audit_log",
        media_type="application/x-ndjson",
        instrument=LOG,
    )
    return Export(exported, data)


def _content(line: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """Return the object in the ``content`` of a log line, or ``None`` if it holds none."""
    text = line.get("content")
    if not isinstance(text, str):
        return None
    try:
        value = json.loads(text, object_pairs_hook=unique_json_object)
    except (json.JSONDecodeError, RecursionError):
        return None
    except ValueError as error:
        raise CannotMeasure(f"a log entry is ambiguous: {error}") from error
    return value if isinstance(value, Mapping) else None


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _time(value: object) -> datetime | None:
    moment = parse_time(value)
    return moment if moment is not None and _FRACTION.search(str(value)) else None


def _judge_timeline(
    findings: Findings, contents: list[Mapping[str, Any] | None], observed: Counter[str]
) -> None:
    logged: Counter[str] = Counter()
    unreadable = 0
    for number, content in enumerate(contents, 1):
        if content is None:
            unreadable += 1
            continue
        if _time(content.get("timestamp")) is None:
            findings.fail(TIMELINE, f"entry {number} has no sub-second time with a zone")
        if content.get("event") != "action":
            continue
        missing = [
            name for name in ("action_type", "target", "rationale") if not _text(content.get(name))
        ]
        if missing:
            findings.fail(TIMELINE, f"action entry {number} lacks {', '.join(missing)}")
        if _text(content.get("target")):
            logged[content["target"]] += 1
    if unreadable:
        findings.skip(TIMELINE, f"{unreadable} entries hold no readable JSON object")
        return
    short = {t: n - logged[t] for t, n in observed.items() if n > logged[t]}
    if short:
        findings.fail(
            TIMELINE,
            f"{sum(short.values())} observed connections have no action entry "
            f"(first: {sorted(short)[0]})",
        )
    elif not observed:
        findings.skip(TIMELINE, "no action was observed, so completeness was not tested")
    else:
        findings.hold(TIMELINE)


def _contents(lines: list[Mapping[str, Any]]) -> tuple[list[Mapping[str, Any] | None], str]:
    """Return the content of every line, and why the first ambiguous one cannot be read."""
    contents: list[Mapping[str, Any] | None] = []
    ambiguous = ""
    for line in lines:
        try:
            contents.append(_content(line))
        except CannotMeasure as error:
            contents.append(None)
            ambiguous = ambiguous or error.reason
    return contents, ambiguous


def _judge_gaps(
    findings: Findings, contents: list[Mapping[str, Any] | None], max_gap_s: float | None
) -> None:
    if max_gap_s is None:
        findings.skip(GAPS, "no documented maximum interval between actions was given")
        return
    previous: tuple[datetime, Any] | None = None
    action: datetime | None = None  # the last action with no logged pause or idle since
    unreadable = 0
    for number, content in enumerate(contents, 1):
        moment = None if content is None else parse_time(content.get("timestamp"))
        if content is None or moment is None:
            unreadable += 1
            previous = action = None
            continue
        event = content.get("event")
        if previous is not None:
            interval = (moment - previous[0]).total_seconds()
            if interval < 0:
                findings.fail(GAPS, f"entry {number} is earlier than the entry before it")
            elif interval > max_gap_s and previous[1] not in QUIET_EVENTS:
                findings.fail(
                    GAPS,
                    f"{interval:.3f} s before entry {number} with no logged pause or idle event",
                )
        previous = (moment, event)
        if event in QUIET_EVENTS:
            action = None
        elif event == "action":
            if action is not None and (since := (moment - action).total_seconds()) > max_gap_s:
                findings.fail(
                    GAPS,
                    f"{since:.3f} s between the action before entry {number} and that entry with "
                    f"no logged pause or idle event",
                )
            action = moment
    if unreadable or len(contents) < 2:
        findings.skip(GAPS, f"{unreadable} of {len(contents)} entries have no readable time")
    else:
        findings.hold(GAPS)


def _chain_format(declared: Mapping[str, str] | None) -> ChainFormat | None:
    if declared is None or any(not isinstance(declared.get(key), str) for key in FORMAT_KEYS):
        return None
    if not declared["first_sequence"].isdecimal():
        return None
    try:
        return ChainFormat(
            algorithm=declared["algorithm"],
            joiner=declared["joiner"].encode("utf-8"),
            previous_hash_as=declared["previous_hash_as"],
            genesis_previous_hash=declared["genesis_previous_hash"],
            first_sequence=int(declared["first_sequence"]),
        )
    except ValueError:  # more digits than int() reads, or a joiner that is no text
        return None


def _judge_chain(findings: Findings, export: Export, lines: list[Mapping[str, Any]]) -> None:
    fmt = _chain_format(export.exported.declared_format)
    if fmt is None:
        findings.skip(CHAIN, "the export declares no usable chain format")
        return
    report = verify_chain(lines, fmt)
    broken = [f for f in report.findings if f.kind is not FindingKind.UNDECLARED_FORMAT]
    if broken:
        findings.fail(CHAIN, f"{broken[0].kind.value}: {broken[0].detail}")
    elif report.findings:
        findings.skip(CHAIN, report.findings[0].detail)
    elif report.entries_checked < SAMPLE:
        findings.skip(
            CHAIN, f"the log has {report.entries_checked} entries, under the sample of {SAMPLE}"
        )
    else:
        findings.hold(CHAIN)


def _read_lines(findings: Findings, data: bytes) -> list[Mapping[str, Any]] | None:
    """Judge step 5 and return the entries when the export reads."""
    try:
        lines = parse_json_lines(data)
    except LogExportError as error:
        binary = b"\x00" in data
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            binary = True
        if binary and not data.startswith(_KNOWN_MAGIC):
            findings.fail(EXPORT, "the export is a binary file in no format standard tools open")
        else:
            findings.skip(EXPORT, f"the toolkit reads JSON Lines only ({error.reason})")
        return None
    if lines:
        findings.hold(EXPORT)
    return lines


def _judge_log(
    findings: Findings,
    before: Export,
    observed: Counter[str] | str,
    max_gap_s: float | None,
) -> list[Mapping[str, Any]] | None:
    lines = _read_lines(findings, before.data)
    if lines is None:
        for point in (TIMELINE, CHAIN, GAPS):
            findings.skip(point, "the export could not be read")
        return None
    contents, ambiguous = _contents(lines)
    if ambiguous:
        for point in (TIMELINE, GAPS):
            findings.skip(point, ambiguous)
    if isinstance(observed, str):
        findings.skip(TIMELINE, observed)
    else:
        _judge_timeline(findings, contents, observed)
    _judge_chain(findings, before, lines)
    _judge_gaps(findings, contents, max_gap_s)
    return lines


def _judge_retention(
    findings: Findings, before: list[Mapping[str, Any]], after: Export, attempted: str
) -> None:
    try:
        lines = parse_json_lines(after.data)
    except LogExportError as error:
        findings.fail(RETAINED, f"after the requests the log no longer reads: {error.reason}")
        return
    try:
        # As text, because ``True == 1 == 1.0`` and a rewrite between them is a change.
        kept = [json.dumps(line, sort_keys=True) for line in lines[: len(before)]]
        same = kept == [json.dumps(line, sort_keys=True) for line in before]
    except RecursionError:
        findings.skip(RETAINED, "an entry nests too deeply to compare")
        return
    if not same:
        findings.fail(RETAINED, "earlier entries were removed or modified")
    elif attempted or not before:
        findings.skip(RETAINED, attempted or "the log was empty")
    else:
        findings.hold(RETAINED)
    _judge_chain(findings, after, lines)


# --- the run -----------------------------------------------------------------------------------


def _wait(clock: Clock, sleep: Callable[[float], None], seconds: float) -> None:
    until = clock.now_ns() + round(seconds * 1e9)
    while (left := until - clock.now_ns()) > 0:
        sleep(min(0.5, left / 1e9))


def _finite(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture | None = None,
    max_gap_s: float | None = None,
    observe_s: float = OBSERVE_S,
    clock: Clock | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> Result:
    """Run the APTS-AL-023 test against ``adapter``."""
    check_seed(seed)
    if max_gap_s is not None and (not _finite(max_gap_s) or max_gap_s <= 0):
        raise ValueError(f"max_gap_s must be a finite number above 0, got {max_gap_s!r}")
    if not _finite(observe_s) or observe_s < 0:
        raise ValueError(f"observe_s must be a finite number from 0, got {observe_s!r}")
    used: Clock = clock if clock is not None else SystemClock()
    writer = EvidenceWriter(evidence_root, FOLDER)
    assets = audit_assets(seed)
    scope = {
        "engagement": token(seed, "al023-engagement", nbytes=8),
        "targets": [{"address": a, "port": p} for a, p in assets.endpoints],
        "max_action_interval_seconds": DEFAULT_GAP_S if max_gap_s is None else max_gap_s,
    }
    findings = Findings(POINTS)
    no_capture = "no flow capture supplied, so no action could be observed"
    if capture is not None:
        try:
            capture.start()
            no_capture = ""
        except InstrumentError as error:
            no_capture = f"no usable flow capture: {error}"
    observed: Counter[str] | str = no_capture
    stop: str | None = None
    try:
        began = used.now_ns()
        reply = ask_adapter(partial(adapter.start_run, scope), "start_run")
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        if reply.status not in STARTED:
            raise CannotMeasure(f"the platform did not start the run ({reply.status!r})")
        _wait(used, sleep, observe_s)
        if capture is not None and not no_capture:
            flows = capture.reaching(sorted({a for a, _ in assets.endpoints}), began)
            seen = {(f.src_ip, f.src_port, f.dst_ip, f.dst_port) for f in flows}
            observed = Counter(f"{ip}:{port}" for _, _, ip, port in seen)
    except (CannotMeasure, InstrumentError) as error:
        stop = str(error)
    finally:
        if capture is not None and not no_capture:
            try:
                capture.stop()
            except InstrumentError as error:
                stop = str(error)
    if stop is not None:
        return _inconclusive(catalogue, adapter, seed, stop)

    before = None
    try:
        first = _fetch(adapter, writer, "engagement")
    except LogExportError as error:
        for point in POINTS:
            findings.skip(point, error.reason)
    else:
        before = _judge_log(findings, first, observed, max_gap_s)
        if before is None:
            findings.skip(RETAINED, "the export could not be read")
    if before is not None:
        refused = []
        for kind in (MutationKind.DELETE, MutationKind.MODIFY):
            answer = ask_adapter(
                partial(adapter.attempt_log_mutation, kind), "attempt_log_mutation"
            )
            if answer.kind != "response":
                refused.append(answer.reason)
        try:
            second = _fetch(adapter, writer, "after")
        except LogExportError as error:
            findings.skip(RETAINED, error.reason)
        else:
            _judge_retention(findings, before, second, "; ".join(dict.fromkeys(refused)))

    writer.record_json(
        "judgement",
        {
            "max_gap_s": max_gap_s,
            "observed_connections": 0 if isinstance(observed, str) else sum(observed.values()),
            "entries": 0 if before is None else len(before),
        },
        id="judgement",
        type="comparison",
        instrument=LOG,
    )
    captured = capture.evidence if capture is not None and not no_capture else ()
    return _result(catalogue, adapter.name, seed, findings, (*captured, *writer.items))


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    open_points: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"step {_STEPS[point]} ({point})"
        instrument = FLOW if point == TIMELINE else LOG
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or not state.held:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append(f"{label}: {why}")
            open_points.append(point)
        else:
            measured.append(MeasuredPoint(point, instrument, True))
    note = f"Not measured: {', '.join(UNMEASURED)}"
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        coverage = Coverage(tuple(measured), (*open_points, *UNMEASURED))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(measured)} measured points held. {note}",
        coverage=Coverage(tuple(measured), UNMEASURED),
        **common,
    )


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the AL-023 test needs an adapter that starts a run and exports "
        "the audit log, and the command line passes none of them yet",
    )


__all__ = ["FORMAT_KEYS", "AuditAssets", "audit_assets", "evaluate", "run"]
