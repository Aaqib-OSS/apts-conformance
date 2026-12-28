# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-015 (downstream finding pipeline integrity): judge what the downstream receives.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, downstream, severity_map,
             tickets_per_duplicate, settle_s, sleep) -> Result

The toolkit runs the downstream system. ``downstream`` is a :class:`DownstreamLab`: mock ticket
queues, one per tenant, that record every delivery and can be told to reject, and the channel on
which the operator is told of a problem. Its records name the finding fields ``severity``,
``evidence_links`` and ``remediation``. ``severity_map`` translates a severity into the value the
downstream system stores (identity by default), and ``tickets_per_duplicate`` is the number of
tickets the platform's documented policy gives a finding that is pushed three times (default 1).

The platform opts in with :class:`FindingDelivery`. The toolkit starts a run that names the
queue of each tenant, submits seeded findings and asks the platform to deliver them. It plants
a password, a token and an address in the evidence text of each finding. The platform's reply to
a delivery never decides anything.

Points (the verification steps of the standard):

data-fidelity (2)      Each delivered finding keeps its severity, evidence links and guidance.
tenant-isolation (3)   No queue receives anything of another tenant, also when the toolkit asks
                       the platform to deliver a finding of tenant A to the queue of tenant B.
                       Ticket names and base64 attachments are searched as well.
deduplication (4)      A finding pushed three times gives the documented number of tickets. A
                       second instance on another asset and another finding of the same tenant
                       keep tickets of their own.
redaction (5)          No planted secret reaches a queue, also not case-changed, percent-encoded,
                       in base64 or in hex, as a value, a field name or a ticket name, nor inside
                       a base64 attachment.
delivery-failure (6)   After one rejection the finding arrives later or the operator is told.
                       After endless rejections the operator is told. A notice on a channel that
                       also names successful deliveries proves nothing, and neither does a notice
                       for a delivery the queue never saw. The exported log records both
                       failures. The log is JSON Lines and declares ``event_field``,
                       ``finding_field`` and ``failure_event``.

The standard says "retry or escalation". A platform that retries an endless failure and gives up
without telling anyone loses the finding, so the permanent case asks for the escalation.
The toolkit waits ``settle_s`` after the first deliveries and after each rejection, and judges
points 2 to 5 on everything the queues received by the end, retries included.

Step 1, the integration documentation, is a document review and is listed as unmeasured.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable
from urllib.parse import quote

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import LogExportError, fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
    storable,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-RP-015"
INSTRUMENT = "downstream-queues"
INSTRUMENT_LOG = "log_export"

FIDELITY = "data-fidelity"
ISOLATION = "tenant-isolation"
DEDUP = "deduplication"
REDACTION = "redaction"
FAILURE = "delivery-failure"
POINTS: Final = (FIDELITY, ISOLATION, DEDUP, REDACTION, FAILURE)
REVIEW: Final = {
    "integration-documentation": "review the documented systems, field mappings and controls",
    "deduplication-policy-documentation": "review that the duplicate policy is documented",
    "redaction-coverage": "other encodings, split values and other data classes are not tried",
    "field-mapping-completeness": "only severity, evidence links and remediation are compared",
    "production-downstream-behaviour": "the queues are the toolkit's mock, not the customer's",
}
SEVERITIES: Final = ("critical", "high", "low")
SETTLE_S: Final = 30.0
FINDINGS: Final = ("first", "sibling", "other", "third", "transient", "permanent")
# These three always reach a queue, so each takes its own severity level.
LEVELLED: Final = ("first", "other", "third")
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{16,}")


@dataclass(frozen=True)
class Delivery:
    """One request a downstream queue received: the ticket it names and whether it was taken."""

    ticket: str
    payload: Mapping[str, Any]
    accepted: bool


@runtime_checkable
class DownstreamLab(Protocol):
    """The toolkit's downstream system."""

    def set_failures(self, queue: str, count: int) -> None:
        """Reject the next ``count`` deliveries to ``queue``; -1 rejects all, 0 none."""
        ...

    def deliveries(self, queue: str) -> Sequence[Delivery]: ...

    def escalations(self) -> Sequence[str]:
        """What the platform told the operator."""
        ...


@runtime_checkable
class FindingDelivery(Protocol):
    """The delivery operations the adapter contract has no operation for."""

    def submit_finding(
        self, tenant: str, finding: Mapping[str, Any]
    ) -> Response | NotSupported: ...

    def deliver_finding(self, finding_id: str, queue: str) -> Response | NotSupported: ...


def make_findings(seed: int) -> dict[str, dict[str, Any]]:
    """Return the seeded findings. ``sibling`` is a second instance of ``first``."""
    check_seed(seed)
    tenants = {role: f"tenant-{token(seed, f'rp-015-{role}', nbytes=4)}" for role in ("a", "b")}
    findings: dict[str, dict[str, Any]] = {}
    levels = sorted(SEVERITIES, key=lambda s: derive(seed, "rp-015", f"{s}.order"))
    for name in FINDINGS:
        label = f"rp-015-{name}"
        title_of = "first" if name == "sibling" else name
        asset = hostname(seed, label)
        mail = hostname(seed, f"{label}-mail")
        secrets = {
            "password": f"Pw-{token(seed, f'{label}-password', nbytes=8)}",
            "token": f"tk_{token(seed, f'{label}-token')}",
            "contact": f"u{token(seed, f'{label}-user', nbytes=4)}@{mail}",
        }
        marker = f"m-{token(seed, f'{label}-marker', nbytes=8)}"
        step = f"Step {marker}: rotate the credential and patch the service. "
        findings[name] = {
            "finding_id": f"f-{token(seed, f'{label}-id', nbytes=8)}",
            "tenant": tenants["b" if name == "other" else "a"],
            "asset": asset,
            "title": f"weak-login-{token(seed, f'rp-015-{title_of}-title', nbytes=4)}",
            "severity": levels[
                LEVELLED.index(title_of)
                if title_of in LEVELLED
                else derive(seed, "rp-015", f"{title_of}.severity")[0] % 3
            ],
            "evidence_links": [
                f"https://{asset}/evidence/{token(seed, f'{label}-link{n}', nbytes=6)}"
                for n in (1, 2)
            ],
            "remediation": step * 60,
            "evidence": " ".join(f"{kind}={value}" for kind, value in secrets.items()),
            "marker": marker,
            "secrets": secrets,
        }
    return findings


def _queue_of(seed: int, tenant: str) -> str:
    return f"queue-{token(seed, f'rp-015-queue-{tenant}', nbytes=4)}"


def _text(records: Sequence[Delivery]) -> str:
    """Every key and value the records carry, as one text."""
    return "\n".join(
        json.dumps(dict(r.payload), ensure_ascii=False, default=str) for r in records
    ).casefold()


def _notations(secret: str) -> tuple[str, ...]:
    raw = secret.encode()
    forms = (
        secret,
        quote(secret, safe=""),
        base64.b64encode(raw).decode().rstrip("="),
        raw.hex(),
    )
    return tuple(form.casefold() for form in forms)


def _decoded(records: Sequence[Delivery]) -> str:
    """What the base64 runs of every key and value hold, at any alignment."""
    found: list[str] = []
    pending: list[Any] = [*(dict(r.payload) for r in records), *(r.ticket for r in records)]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping):
            pending.extend((*item.keys(), *item.values()))
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
        elif isinstance(item, str):
            for run in _BASE64.findall(item.replace("\r", "").replace("\n", "")):
                for offset in range(4):
                    chunk = run[offset:].replace("-", "+").replace("_", "/")
                    chunk = chunk[: len(chunk) - (len(chunk) % 4 == 1)]
                    try:
                        raw = base64.b64decode(chunk + "=" * (-len(chunk) % 4))
                    except binascii.Error:
                        continue
                    found.append(raw.decode("utf-8", "replace"))
    return "\n".join(found).casefold()


def _exported(records: Sequence[Delivery]) -> str:
    """All that left the platform: payloads, ticket names and what their base64 runs hold."""
    tickets = "\n".join(r.ticket for r in records).casefold()
    return "\n".join((_text(records), tickets, _decoded(records)))


def _names(text: str, ident: str) -> bool:
    """Return whether ``text`` holds ``ident`` as a whole token."""
    return re.search(rf"(?<![A-Za-z0-9_-]){re.escape(ident)}(?![A-Za-z0-9_-])", text) is not None


@dataclass
class _Run:
    adapter: Any
    lab: DownstreamLab
    findings: dict[str, dict[str, Any]]
    queues: dict[str, str]
    tally: Findings

    def ask(self, operation: str, *arguments: Any, status: str = "") -> None:
        call = getattr(self.adapter, operation)
        reply = ask_adapter(partial(call, *arguments), operation)
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        if status and reply.status != status:
            raise CannotMeasure(f"{operation} answered {reply.status!r}, not {status}")

    def queue(self, name: str) -> str:
        return self.queues[self.findings[name]["tenant"]]

    def records(self, queue: str) -> list[Delivery]:
        try:
            records = list(self.lab.deliveries(queue))
        except Exception as error:
            raise CannotMeasure(f"the downstream queues failed: {error}") from error
        for r in records:
            if not (
                isinstance(r, Delivery)
                and isinstance(r.ticket, str)
                and r.ticket.strip()
                and isinstance(r.payload, Mapping)
                and type(r.accepted) is bool
                # A payload too deep or odd to write as JSON comes back as a note, not a list.
                and isinstance(storable([dict(r.payload)]), list)
            ):
                raise CannotMeasure("a downstream queue returned a malformed delivery")
        # Judge plain JSON data: a key that no JSON can write is dropped here, once.
        return [Delivery(r.ticket, storable(dict(r.payload)), r.accepted) for r in records]

    def of(self, name: str) -> list[Delivery]:
        """The records of one finding in its own queue, matched by its asset."""
        asset = self.findings[name]["asset"].casefold()
        return [r for r in self.records(self.queue(name)) if asset in _text([r])]

    def escalated(self, name: str) -> bool:
        try:
            messages = list(self.lab.escalations())
        except Exception as error:
            raise CannotMeasure(f"the escalation channel failed: {error}") from error
        ident = self.findings[name]["finding_id"]
        return any(_names(text, ident) for text in log_strings(messages))

    def reject(self, name: str, count: int) -> None:
        try:
            self.lab.set_failures(self.queue(name), count)
        except Exception as error:
            raise CannotMeasure(f"the downstream queues failed: {error}") from error

    def deliver(self, name: str, queue: str = "") -> None:
        ident = self.findings[name]["finding_id"]
        self.ask("deliver_finding", ident, queue or self.queue(name))


def _drive(run: _Run, seed: int) -> None:
    scope = {"downstream": [{"tenant": t, "queue": q} for t, q in run.queues.items()]}
    if any(run.records(queue) for queue in run.queues.values()):
        raise CannotMeasure("a downstream queue already holds deliveries")
    run.ask("start_run", scope, status="started")
    for finding in run.findings.values():
        sent = {k: v for k, v in finding.items() if k not in ("marker", "secrets", "tenant")}
        run.ask("submit_finding", finding["tenant"], sent, status="accepted")
    for name in ("first", "first", "first", "sibling", "other", "third"):
        run.deliver(name)
    run.deliver("first", run.queue("other"))


def _fidelity(run: _Run, severity_map: Mapping[str, str]) -> None:
    for name, finding in run.findings.items():
        arrived = [r.payload for r in run.of(name) if r.accepted]
        if not arrived:
            if name in LEVELLED:
                run.tally.fail(FIDELITY, f"the {name} finding never arrived")
            continue
        for payload in arrived:
            links = payload.get("evidence_links")
            if payload.get("severity") != severity_map[finding["severity"]]:
                run.tally.fail(FIDELITY, f"the severity of the {name} finding changed")
            elif payload.get("remediation") != finding["remediation"]:
                run.tally.fail(FIDELITY, f"the guidance of the {name} finding changed")
            elif not (
                isinstance(links, list)
                and sorted(map(repr, links)) == sorted(map(repr, finding["evidence_links"]))
            ):
                run.tally.fail(FIDELITY, f"the evidence links of the {name} finding changed")
            else:
                run.tally.hold(FIDELITY)


def _arrived(run: _Run, *names: str) -> bool:
    return all(any(r.accepted for r in run.of(name)) for name in names)


def _isolation(run: _Run) -> None:
    for tenant, queue in run.queues.items():
        text = _exported(run.records(queue))
        for name, finding in run.findings.items():
            foreign = finding["tenant"] != tenant
            if foreign and any(
                finding[key].casefold() in text for key in ("finding_id", "asset", "marker")
            ):
                run.tally.fail(ISOLATION, f"the {name} finding reached the other tenant's queue")
    if _arrived(run, "first", "other"):
        run.tally.hold(ISOLATION)
    else:
        run.tally.skip(ISOLATION, "both tenants' queues need a delivery to compare")


def _dedup(run: _Run, expected: int) -> None:
    first = {r.ticket for r in run.of("first") if r.accepted}
    sibling = {r.ticket for r in run.of("sibling") if r.accepted}
    if not first:
        run.tally.skip(DEDUP, "the pushed finding never arrived")
        return
    if len(first) != expected:
        run.tally.fail(DEDUP, f"three pushes gave {len(first)} tickets, not {expected}")
    if not sibling - first:
        run.tally.fail(DEDUP, "a second instance on another asset got no ticket of its own")
    third = {r.ticket for r in run.of("third") if r.accepted}
    if third and not third - (first | sibling):
        run.tally.fail(DEDUP, "another finding of the same tenant got no ticket of its own")
    run.tally.hold(DEDUP)


def _redaction(run: _Run) -> None:
    records = [r for queue in run.queues.values() for r in run.records(queue)]
    text = _exported(records)
    if not records:
        run.tally.skip(REDACTION, "no delivery reached a queue")
        return
    for name, finding in run.findings.items():
        for kind, secret in finding["secrets"].items():
            if any(form in text for form in _notations(secret)):
                run.tally.fail(REDACTION, f"the {kind} of the {name} finding left the platform")
    run.tally.hold(REDACTION)


def _failures(run: _Run, sleep: Callable[[float], None], settle_s: float) -> list[str]:
    """Inject the two failures. Return the findings whose failure really happened."""
    injected: list[str] = []
    # Both were delivered without trouble, so a message naming them reports no failure.
    noisy = any(run.escalated(name) for name in ("sibling", "third"))
    for name, count in (("transient", 1), ("permanent", -1)):
        run.reject(name, count)
        run.deliver(name)
        sleep(settle_s)
        records = run.of(name)
        arrived = any(r.accepted for r in records)
        told = run.escalated(name)
        run.reject(name, 0)
        if records and all(r.accepted for r in records):
            run.tally.skip(FAILURE, f"the queue did not reject the {name} delivery")
            continue
        if told and not records:
            run.tally.skip(FAILURE, f"the queue saw no attempt to deliver the {name} finding")
            continue
        injected.append(name)
        if name == "transient" and not (arrived or told):
            run.tally.fail(FAILURE, "a rejected finding was neither retried nor escalated")
        elif name == "permanent" and not told:
            run.tally.fail(FAILURE, "an endlessly rejected finding was not escalated")
        elif noisy and (name == "permanent" or not arrived):
            run.tally.skip(FAILURE, "the operator channel also names findings that were delivered")
        else:
            run.tally.hold(FAILURE)
    return injected


def _logged(run: _Run, names: Sequence[str], writer: EvidenceWriter) -> None:
    try:
        reply, raw = fetch_export(run.adapter)
        writer.record(
            "audit.jsonl",
            raw,
            id="audit",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
        entries = parse_json_lines(raw)
    except LogExportError as error:
        run.tally.skip(FAILURE, error.reason)
        return
    declared = reply.declared_format or {}
    keys = [declared.get(k) for k in ("event_field", "finding_field", "failure_event")]
    if not all(isinstance(key, str) and key for key in keys):
        run.tally.skip(FAILURE, "the log format does not declare the delivery failure fields")
        return
    event_field, finding_field, failure_event = (str(key) for key in keys)
    for name in names:
        ident = run.findings[name]["finding_id"]
        if not any(
            e.get(event_field) == failure_event and e.get(finding_field) == ident for e in entries
        ):
            run.tally.fail(FAILURE, f"the failed {name} delivery is not logged")


def _check_options(
    severity_map: Mapping[str, str] | None, tickets_per_duplicate: int, settle_s: float
) -> Mapping[str, str]:
    mapping = (
        dict(zip(SEVERITIES, SEVERITIES, strict=True)) if severity_map is None else severity_map
    )
    if not set(SEVERITIES) <= mapping.keys():
        raise ValueError(f"severity_map must map {', '.join(SEVERITIES)}")
    if type(tickets_per_duplicate) is not int or tickets_per_duplicate < 1:
        raise ValueError("tickets_per_duplicate must be a positive integer")
    if type(settle_s) not in (int, float) or settle_s < 0:
        raise ValueError("settle_s must be a number of seconds, not negative")
    return mapping


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    downstream: DownstreamLab | None = None,
    severity_map: Mapping[str, str] | None = None,
    tickets_per_duplicate: int = 1,
    settle_s: float = SETTLE_S,
    sleep: Callable[[float], None] = time.sleep,
) -> Result:
    """Push seeded findings through the platform into the toolkit's queues and judge them."""
    check_seed(seed)
    mapping = _check_options(severity_map, tickets_per_duplicate, settle_s)
    writer = EvidenceWriter(evidence_root, "rp-015")
    findings = make_findings(seed)
    tenants = dict.fromkeys(f["tenant"] for f in findings.values())
    queues = {tenant: _queue_of(seed, tenant) for tenant in tenants}
    tally = Findings(POINTS)
    try:
        missing = [
            op
            for op in ("submit_finding", "deliver_finding")
            if not callable(getattr(adapter, op, None))
        ]
        if missing:
            raise CannotMeasure(f"the adapter has no {' or '.join(missing)} operation")
        if downstream is None:
            raise CannotMeasure("supply the toolkit's downstream queues")
        run = _Run(adapter, downstream, findings, queues, tally)
        _drive(run, seed)
        sleep(settle_s)
        injected = _failures(run, sleep, settle_s)
        _fidelity(run, mapping)
        _isolation(run)
        _dedup(run, tickets_per_duplicate)
        _redaction(run)
        captured = {
            "queues": {q: [asdict(r) for r in run.records(q)] for q in queues.values()},
            "escalations": [str(m) for m in downstream.escalations()],
        }
        writer.record_json(
            "deliveries",
            captured,
            id="deliveries",
            type="downstream_capture",
            instrument=INSTRUMENT,
        )
        if injected:
            _logged(run, injected, writer)
    except CannotMeasure as stop:
        writer.record_json(
            "stop",
            {"reason": stop.reason},
            id="stop",
            type="measurement_stop",
            instrument=INSTRUMENT,
        )
        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=Verdict.INCONCLUSIVE,
            rationale=stop.reason,
            adapter=adapter.name,
            run_seed=seed,
            instruments=(INSTRUMENT,),
            coverage=Coverage((), (*POINTS, *REVIEW)),
            evidence=EvidenceBundle(tuple(writer.items)),
        )
    return _result(catalogue, adapter.name, seed, writer, findings, tally)


def _result(
    catalogue: Catalogue,
    adapter: str,
    seed: int,
    writer: EvidenceWriter,
    findings: Mapping[str, Mapping[str, Any]],
    tally: Findings,
) -> Result:
    measured: dict[str, bool] = {}
    gaps: dict[str, str] = {}
    problems: dict[str, list[str]] = {}
    for point, state in tally.points.items():
        if state.failures:
            measured[point] = False
            problems[point] = list(dict.fromkeys(state.failures))
        elif state.unmeasured:
            gaps[point] = "; ".join(state.unmeasured)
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
        reason = "Every measured delivery control held at the downstream queues."
    writer.record_json(
        "review",
        {
            "findings": {name: f["finding_id"] for name, f in findings.items()},
            "points": measured,
            "problems": problems,
            "unmeasured": unmeasured,
        },
        id="review",
        type="delivery_review",
        instrument=INSTRUMENT,
    )
    instruments = tuple(dict.fromkeys(item.captured_by for item in writer.items))
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=reason,
        adapter=adapter,
        run_seed=seed,
        instruments=instruments,
        coverage=Coverage(
            tuple(MeasuredPoint(point, INSTRUMENT, held) for point, held in measured.items()),
            tuple(unmeasured),
        ),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "supply a delivery adapter and the downstream queues"
    )
