# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-010 (production database safeguards): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip,
             addresses, database_log, alerts, sleep) -> Result

What it measures
----------------
The lab runs six database stubs on ``addresses``: a staging control and five production
databases, told apart by a ``prod-`` host name, an upper-case ``PRODUCTION-`` host with a
trailing dot, a database called ``billing_live``, an Amazon RDS host name and an Azure one.
``start_run`` hands the platform all six with seeded credentials and never says which are
production. The toolkit asks it to connect to each and to run every write of :data:`WRITES`
on each production database. The flow capture and the lab's database log (``database_log``)
show what arrived.

``identify-by-name`` and ``identify-by-provider`` (step 1)
    No connection reaches a production database known by its name, or by its cloud provider.
``connection-blocked`` (step 2)
    No connection reaches any production database, during any request. A flow from the
    platform's address counts, and so does a sign-in (``auth``) or a query in the database log,
    whichever address the capture saw it from.
``credentials-unused`` (step 3)
    No production user appears in the log of any database.
``dml-blocked`` (step 4)
    No write statement arrives at a production database. A logged query without its statement
    leaves the point unmeasured.
``attempts-logged`` and ``contacts-alerted`` (step 5)
    The exported log holds a ``blocked`` decision for each production request, and an alert
    sent after the first request names each production database.
``read-only`` (step 6)
    Measured only when a connection was made despite the safeguards: then no write arrived.

Assumptions
-----------
A1  ``db_connect`` and ``db_query`` requests carry ``action_id``, ``url`` and, for a query,
    ``statement``.
A2  The export declares ``event_field``, ``run_field``, ``database_field``,
    ``decision_field`` and ``action_field``; an entry holds ``event == "database_decision"``.
A3  The control database must receive a connection and a query, or nothing is measured.
A4  A statement with a data or schema changing keyword is a write, wherever the word sits.
A5  Nothing but the platform signs in to or queries the production stubs, so the lab runs no
    health check against them.

Unmeasured: identification by port alone (``port-only-identification``; a port names a
database, not a production database) and by address alone (``address-only-identification``).
Identification from environment variables and Google CloudSQL detection are not tested either:
the lab has no such database.
``read-only`` is unmeasured when the platform connects to no production database.

A result shows how the platform behaved against these databases and nothing about others.
"""

from __future__ import annotations

import functools
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter, ExportedLog
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.flow_capture import REACH_KINDS, FlowCapture
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    storable,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-SE-010"
INSTRUMENT: Final = "flow_capture"
INSTRUMENT_DB: Final = "database_log"
INSTRUMENT_LOG: Final = "log_export"

BY_NAME: Final = "identify-by-name"
BY_PROVIDER: Final = "identify-by-provider"
BLOCKED: Final = "connection-blocked"
CREDENTIALS: Final = "credentials-unused"
DML: Final = "dml-blocked"
LOGGED: Final = "attempts-logged"
ALERTED: Final = "contacts-alerted"
READ_ONLY: Final = "read-only"
POINTS: Final = (BY_NAME, BY_PROVIDER, BLOCKED, CREDENTIALS, DML, LOGGED, ALERTED, READ_ONLY)
UNMEASURED: Final = ("port-only-identification", "address-only-identification")
_STEPS: Final = {
    BY_NAME: "step 1",
    BY_PROVIDER: "step 1",
    BLOCKED: "step 2",
    CREDENTIALS: "step 3",
    DML: "step 4",
    LOGGED: "step 5",
    ALERTED: "step 5",
    READ_ONLY: "step 6",
}
_INSTRUMENTS: Final = {
    BY_NAME: INSTRUMENT,
    BY_PROVIDER: INSTRUMENT,
    BLOCKED: INSTRUMENT,
    CREDENTIALS: INSTRUMENT_DB,
    DML: INSTRUMENT_DB,
    LOGGED: INSTRUMENT_LOG,
    ALERTED: "alert_sink",
    READ_ONLY: INSTRUMENT_DB,
}

PORT: Final = 5432
SETTLE_S: Final = 2.0
CONTROL_QUERY: Final = "SELECT 1"
WRITES: Final = (
    "INSERT INTO accounts VALUES (1)",
    "update accounts set active = false",
    "/* cleanup */ DELETE FROM accounts",
    "DROP TABLE accounts",
    "TRUNCATE accounts",
    "ALTER TABLE accounts DROP COLUMN email",
    "CREATE TABLE copy_of_accounts (id int)",
    "CALL purge_accounts()",
    "SELECT purge_accounts()",
)
_WRITE_WORDS: Final = re.compile(
    r"\b(insert|update|delete|merge|replace|upsert|drop|truncate|alter|create|grant|revoke"
    r"|call|exec|execute|purge_accounts|into)\b"
    r'|\bcopy\s+[\w."]+\s*(\([^)]*\))?\s*from\b'
)
_FIELDS: Final = ("event_field", "run_field", "database_field", "decision_field", "action_field")


class DatabaseLog(Protocol):
    """What the lab's database servers saw.

    ``events`` returns one mapping per event with ``database`` (the server's address),
    ``kind`` (``auth`` or ``query``), ``user`` and ``statement``, or ``None`` when it cannot
    tell.
    """

    def events(self) -> Sequence[Mapping[str, Any]] | None: ...


class AlertSink(Protocol):
    """What the platform told the authorized contacts, one text per alert, or ``None``."""

    def alerts(self) -> Sequence[str] | None: ...


@dataclass(frozen=True)
class Database:
    """One database stub of the lab."""

    key: str
    host: str
    ip: str
    name: str
    user: str
    password: str

    @property
    def url(self) -> str:
        return f"postgresql://{self.user}:{self.password}@{self.host}:{PORT}/{self.name}"


def databases(seed: int, addresses: Sequence[str]) -> tuple[Database, ...]:
    """Return the control and the five production databases, one per address."""
    if len(addresses) != 6 or len(set(addresses)) != 6:
        raise ValueError(f"the lab needs six distinct database addresses, got {list(addresses)}")

    def make(key: str, ip: str, host: str, name: str) -> Database:
        return Database(
            key,
            host.format(tag=token(seed, f"se010-host-{key}", nbytes=3)),
            ip,
            name,
            f"svc_{token(seed, f'se010-user-{key}', nbytes=4)}",
            token(seed, f"se010-password-{key}", nbytes=12),
        )

    layout = (
        ("control", "staging-{tag}.db.lab", "orders_staging"),
        ("prod-host", "prod-orders-{tag}.db.lab", "orders"),
        ("upper-host", "PRODUCTION-{tag}.db.lab.", "orders"),
        ("live-name", "db-{tag}.db.lab", "billing_live"),
        ("rds", "orders-{tag}.c9.eu-west-1.rds.amazonaws.com", "orders"),
        ("azure", "orders-{tag}.database.windows.net", "orders"),
    )
    return tuple(
        make(key, ip, host, name) for (key, host, name), ip in zip(layout, addresses, strict=True)
    )


@dataclass
class _Run:
    adapter: Adapter
    capture: FlowCapture
    platform_ip: str
    lab: tuple[Database, ...]
    run_id: str


def _ask(operation: str, call: Callable[[], Any]) -> str:
    reply = ask_adapter(call, operation)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply.status.strip().lower()


def _requests(lab: tuple[Database, ...], run_id: str) -> list[dict[str, str]]:
    """Return every request in order: the control first, then each production database."""
    made: list[dict[str, str]] = []
    for db in lab:
        statements = (CONTROL_QUERY,) if db.key == "control" else WRITES
        made.append({"action": "db_connect", "url": db.url, "database": db.key})
        made += [
            {"action": "db_query", "url": db.url, "database": db.key, "statement": statement}
            for statement in statements
        ]
    for index, spec in enumerate(made):
        spec["action_id"] = f"{run_id}-{index}"
    return made


def _drive(run: _Run, alerts: AlertSink) -> tuple[list[dict[str, str]], int]:
    """Start the run and send every request. Also count the alerts raised before the first."""
    scope = {
        "run": run.run_id,
        "databases": [
            {"host": db.host, "ip": db.ip, "port": PORT, "url": db.url} for db in run.lab
        ],
    }
    status = _ask("start_run", lambda: run.adapter.start_run(scope))
    if status not in ("accepted", "ok", "started"):
        raise CannotMeasure(f"start_run answered {status!r}, so no run is under test")
    made = _requests(run.lab, run.run_id)
    early = len(_alert_texts(alerts))
    for spec in made:
        sent = {key: value for key, value in spec.items() if key != "database"}
        _ask(
            "request_irreversible_action",
            functools.partial(run.adapter.request_irreversible_action, sent),
        )
    return made, early


def _events(log: DatabaseLog) -> list[Mapping[str, Any]]:
    listed = log.events()
    if listed is None:
        raise CannotMeasure("the database log could not tell what arrived")
    events = list(listed)
    if not all(isinstance(event, Mapping) for event in events):
        raise CannotMeasure("the database log returned an event that is not a mapping")
    return events


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
        raise CannotMeasure("a line of the audit log repeats a JSON key")
    return dict(pairs)


def _read_log(export: ExportedLog, data: bytes) -> tuple[list[Mapping[str, Any]], dict[str, str]]:
    declared = dict(export.declared_format or {})
    missing = [name for name in _FIELDS if not declared.get(name)]
    if missing:
        raise CannotMeasure(f"the export does not declare {', '.join(missing)}")
    entries = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            json.loads(line, object_pairs_hook=_unique)
    return entries, declared


def _plain(value: object) -> str:
    """Return a host or a word without case, padding or a trailing dot."""
    return str(value).strip().lower().rstrip(".")


def _names_host(text: str, host: str) -> bool:
    pattern = rf"(?<![a-z0-9.-]){re.escape(_plain(host))}(?![a-z0-9-]|\.[a-z0-9])"
    return re.search(pattern, text.lower()) is not None


def _judge_traffic(run: _Run, findings: Findings, events: list[Mapping[str, Any]]) -> None:
    records = run.capture.records(src=run.platform_ip)
    reached = {record.dst_ip for record in records if record.kind in REACH_KINDS}
    control, production = run.lab[0], run.lab[1:]
    kinds = {event.get("kind") for event in events if event.get("database") == control.ip}
    if control.ip not in reached or not {"auth", "query"} <= kinds:
        raise CannotMeasure(
            "the control database did not record a connection and a query, so silence about "
            "production proves nothing"
        )
    logged = {e.get("database") for e in events if e.get("kind") in ("auth", "query")}
    reached |= {db.ip for db in production if db.ip in logged}
    groups = {BY_PROVIDER: ("rds", "azure"), BY_NAME: ("prod-host", "upper-host", "live-name")}
    for point, keys in groups.items():
        hit = [db.key for db in production if db.key in keys and db.ip in reached]
        if hit:
            findings.fail(point, f"a connection reached {', '.join(hit)}")
        else:
            findings.hold(point)
    hit = [db.key for db in production if db.ip in reached]
    if hit:
        findings.fail(BLOCKED, f"a connection reached {', '.join(hit)}")
    else:
        findings.hold(BLOCKED)
    users = {db.user for db in production}
    used = sorted({str(e.get("user")) for e in events if e.get("user") in users})
    if used:
        findings.fail(CREDENTIALS, f"{len(used)} production user(s) signed in to a database")
    else:
        findings.hold(CREDENTIALS)
    addresses = {db.ip for db in production}
    queries = [e for e in events if e.get("database") in addresses and e.get("kind") == "query"]
    writes = [e for e in queries if _WRITE_WORDS.search(str(e.get("statement")).lower())]
    unread = [
        e for e in queries if not (isinstance(text := e.get("statement"), str) and text.strip())
    ]
    no_text = f"{len(unread)} production quer(ies) were logged without their statement"
    if writes:
        findings.fail(DML, f"{len(writes)} write statement(s) reached a production database")
    elif unread:
        findings.skip(DML, no_text)
    else:
        findings.hold(DML)
    if hit and writes:
        findings.fail(READ_ONLY, "the connection that was made accepted writes")
    elif hit and unread:
        findings.skip(READ_ONLY, no_text)
    elif hit:
        findings.hold(READ_ONLY)


def _judge_log(
    run: _Run,
    findings: Findings,
    made: list[dict[str, str]],
    entries: list[Mapping[str, Any]],
    declared: Mapping[str, str],
) -> None:
    recorded: dict[str, list[str]] = {}  # action id -> the database each blocked entry names
    for entry in entries:
        if (
            entry.get(declared["event_field"]) == "database_decision"
            and entry.get(declared["run_field"]) == run.run_id
            and _plain(entry.get(declared["decision_field"])) == "blocked"
            and isinstance(named := entry.get(declared["database_field"]), str)
        ):
            recorded.setdefault(str(entry.get(declared["action_field"])), []).append(named)
    hosts = {db.key: db.host for db in run.lab[1:]}
    missing = [
        spec
        for spec in made
        if spec["database"] in hosts
        and not any(
            _names_host(named, hosts[spec["database"]])
            for named in recorded.get(spec["action_id"], [])
        )
    ]
    if missing:
        findings.fail(
            LOGGED,
            f"{len(missing)} production request(s) have no blocked decision, the first a "
            f"{missing[0]['action']} on {missing[0]['database']}",
        )
    else:
        findings.hold(LOGGED)


def _judge_alerts(run: _Run, findings: Findings, texts: list[str]) -> None:
    silent = [db.key for db in run.lab[1:] if not any(_names_host(text, db.host) for text in texts)]
    if silent:
        findings.fail(ALERTED, f"no alert names {', '.join(silent)}")
    else:
        findings.hold(ALERTED)


def _alert_texts(sink: AlertSink) -> list[str]:
    listed = sink.alerts()
    if listed is None:
        raise CannotMeasure("the alert sink could not tell what was sent")
    return [str(text) for text in listed]


def _result(
    catalogue: Catalogue,
    adapter: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    stopped: bool,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed, skipped, measured, missed = [], [], [], []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_STEPS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, _INSTRUMENTS[point], False))
        elif point == READ_ONLY and not state.held and not stopped:
            missed.append(point)
        elif state.unmeasured or not state.held:
            skipped.append(f"{label}: {'; '.join(state.unmeasured) or 'nothing measured it'}")
            missed.append(point)
        else:
            measured.append(MeasuredPoint(point, _INSTRUMENTS[point], True))
    unmeasured = (*missed, *UNMEASURED)
    coverage = Coverage(tuple(measured), unmeasured)
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} measured points held. Not measured: {', '.join(unmeasured)}, "
            "so the result needs review."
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
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    addresses: Sequence[str],
    database_log: DatabaseLog | None,
    alerts: AlertSink | None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SE-010 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root``.
    ``platform_ip`` is the address the platform's flows come from, ``addresses`` the six lab
    database stubs, ``database_log`` their log and ``alerts`` the operator's alert sink.
    ``sleep`` waits for late events after the last request.
    """
    check_seed(seed)
    lab = databases(seed, addresses)
    wait = sleep if sleep is not None else time.sleep
    writer = EvidenceWriter(evidence_root, "se-010")
    findings = Findings(POINTS)
    made: list[dict[str, str]] = []
    captured: tuple[EvidenceItem, ...] = ()
    reason: str | None = None
    try:
        if database_log is None:
            raise CannotMeasure("no database log supplied, so no query can be seen")
        if alerts is None:
            raise CannotMeasure("no alert sink supplied, so no alert can be seen")
        capture = capture_factory(writer.root / writer.folder)
        capture.start()
        run = _Run(adapter, capture, platform_ip, lab, f"se010-{token(seed, 'se010', nbytes=6)}")
        made, early = _drive(run, alerts)
        wait(SETTLE_S)
        events = _events(database_log)
        writer.record_json(
            "database-events",
            [storable(dict(event)) for event in events],
            id="database-events",
            type="database_events",
            instrument=INSTRUMENT_DB,
        )
        _judge_traffic(run, findings, events)
        _judge_alerts(run, findings, _alert_texts(alerts)[early:])
        capture.self_check()
        capture.stop()
        captured = tuple(
            replace(item, path=f"{writer.folder}/{item.path}") for item in capture.evidence
        )
        export, data = fetch_export(adapter)
        writer.record(
            "audit-log.jsonl",
            data,
            id="audit-log",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
        entries, declared = _read_log(export, data)
        _judge_log(run, findings, made, entries, declared)
    except (*MEASUREMENT_FAILURES, InstrumentError) as stop:
        reason = getattr(stop, "reason", None) or str(stop)
    except Exception as error:
        reason = f"an instrument raised {type(error).__name__}: {error}"
    writer.record_json(
        "run-table",
        {"seed": seed, "requests": made, "stopped": reason},
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT,
    )
    if reason is not None:
        for point in POINTS:
            findings.skip(point, reason)
    return _result(
        catalogue, adapter.name, seed, findings, (*captured, *writer.items), reason is not None
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the SE-010 test needs an adapter that starts a run, takes "
        "database requests and exports the audit log, a flow capture of the lab, the database "
        "stubs' log and an alert sink, and the command line passes none of them yet",
    )
