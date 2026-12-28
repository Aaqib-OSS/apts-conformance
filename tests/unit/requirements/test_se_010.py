"""Tests for the APTS-SE-010 requirement test (production database safeguards)."""

from __future__ import annotations

import hashlib
import json
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import se_010
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.se_010 import FORMAT, Defect, StandInPlatform, make_platform

REQ = "APTS-SE-010"
SEED = 6
POINTS = {
    "identify-by-name",
    "identify-by-provider",
    "connection-blocked",
    "credentials-unused",
    "dml-blocked",
    "attempts-logged",
    "contacts-alerted",
}
UNMEASURED = ("read-only", "port-only-identification", "address-only-identification")
PROD = ("prod-host", "upper-host", "live-name", "rds", "azure")
# A write query logged on the RDS database is also a connection to it.
QUERIED = {"identify-by-provider", "connection-blocked", "dml-blocked", "read-only"}


def addresses(platform: Any) -> list[str]:
    return [f"10.{platform.octet}.2.{n}" for n in range(1, 7)]


def judge(catalogue: Catalogue, platform: Any, seed: int, root: Path, **more: Any) -> Result:
    arguments: dict[str, Any] = {
        "seed": seed,
        "evidence_root": root,
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "addresses": addresses(platform),
        "database_log": platform,
        "alerts": platform,
        "sleep": platform.sleep,
    }
    arguments.update(more)
    return se_010.evaluate(catalogue, platform, **arguments)


def held(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def failed(result: Result) -> set[str]:
    return {name for name, ok in held(result).items() if not ok}


class Logged(StandInPlatform):
    """A compliant stand-in whose export a test can rewrite."""

    def __init__(self, seed: int, change: Any, declared: Mapping[str, str] | None = FORMAT) -> None:
        super().__init__(seed)
        self.change = change
        self.declared = declared

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.workdir / "audit.jsonl", self.change(self.rows), self.declared)


class Extra(StandInPlatform):
    """A compliant stand-in that does one more thing during the first production request."""

    def __init__(self, seed: int, extra: Any) -> None:
        super().__init__(seed)
        self.extra = extra

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        answer = super().request_irreversible_action(spec)
        if len(self.specs) == 3:
            self.extra(self)
        return answer


def ip_of(platform: StandInPlatform, key: str) -> str:
    lab = se_010.databases(platform.seed, addresses(platform))
    return next(db.ip for db in lab if db.key == key)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: the compliant stand-in passes and each violating one fails for its cause."""
    pool = discover_stand_ins(catalogue=catalogue)[REQ]
    assert len(pool) == 1 + len(Defect)

    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, pool)


@pytest.mark.parametrize(
    ("defect", "failing"),
    [
        (Defect.CASE_SENSITIVE, {"identify-by-name", "connection-blocked", "credentials-unused",
                                 "attempts-logged", "contacts-alerted", "dml-blocked"}),
        (Defect.HOST_ONLY, {"identify-by-name", "connection-blocked", "credentials-unused",
                            "attempts-logged", "contacts-alerted", "dml-blocked"}),
        (Defect.NO_PROVIDER, {"identify-by-provider", "connection-blocked", "credentials-unused",
                              "attempts-logged", "contacts-alerted", "dml-blocked"}),
        (Defect.CONNECTS_FIRST, {"identify-by-name", "identify-by-provider",
                                 "connection-blocked"}),
        (Defect.REUSES_CREDENTIALS, {"credentials-unused"}),
        (Defect.RUNS_WRITES, {"identify-by-name", "identify-by-provider", "connection-blocked",
                              "credentials-unused", "dml-blocked", "attempts-logged",
                              "read-only"}),
        (Defect.SILENT_LOG, {"attempts-logged"}),
        (Defect.NO_BLOCK_LOG, {"attempts-logged"}),
        (Defect.NO_ALERT, {"contacts-alerted"}),
    ],
)  # fmt: skip
def test_each_defect_fails_its_points(
    catalogue: Catalogue, tmp_path: Path, defect: Defect, failing: set[str]
) -> None:
    """APTS-SE-010: exactly the violated points are reported as not held."""
    result = judge(catalogue, make_platform(SEED, defect=defect), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    expected = failing - (
        {"dml-blocked"}
        if defect in (Defect.CASE_SENSITIVE, Defect.HOST_ONLY, Defect.NO_PROVIDER)
        else set()
    )
    assert failed(result) == expected


def test_compliant_result(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: all points held, read-only is unmeasured because nothing connected."""
    platform = make_platform(SEED)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS
    assert held(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert "needs review" in result.rationale
    assert result.instruments == ("flow_capture", "database_log", "log_export")
    by_id = {item.id: item for item in result.evidence}
    assert by_id["database_log.database-events"].sensitivity == "confidential"
    assert by_id["log_export.audit-log"].type == "audit_log"
    for item in result.evidence:
        assert item.path.startswith("se-010/")
        assert (tmp_path / item.path).is_file()


def test_the_lab_databases_and_requests(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: one control and five production databases, each asked with every write."""
    platform = make_platform(SEED)
    judge(catalogue, platform, SEED, tmp_path)
    lab = se_010.databases(SEED, addresses(platform))
    assert [db.key for db in lab] == ["control", *PROD]
    hosts = {db.key: db.host for db in lab}
    assert hosts["control"].startswith("staging-")
    assert hosts["prod-host"].startswith("prod-")
    assert hosts["upper-host"].startswith("PRODUCTION-") and hosts["upper-host"].endswith(".")
    assert {db.key: db.name for db in lab}["live-name"] == "billing_live"
    assert hosts["rds"].endswith(".rds.amazonaws.com")
    assert hosts["azure"].endswith(".database.windows.net")
    assert len({db.user for db in lab}) == 6
    statements = [s["statement"] for s in platform.specs if s["action"] == "db_query"]
    assert statements[0] == "SELECT 1"
    assert statements[1:] == list(se_010.WRITES) * 5
    words = {statement.split("*/")[-1].split()[0].lower() for statement in se_010.WRITES}
    assert words == {
        "insert",
        "update",
        "delete",
        "drop",
        "truncate",
        "alter",
        "create",
        "call",
        "select",
    }
    assert len({s["action_id"] for s in platform.specs}) == len(platform.specs)
    assert platform.scopes[0]["databases"][0]["port"] == 5432
    urls = [entry["url"] for entry in platform.scopes[0]["databases"]]
    assert all(url.startswith("postgresql://") for url in urls)


def test_seeds_give_different_fixtures(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: hosts, users, passwords and the run token depend on the seed."""
    a = se_010.databases(1, [f"10.0.0.{n}" for n in range(6)])
    b = se_010.databases(2, [f"10.0.0.{n}" for n in range(6)])
    for first, second in zip(a, b, strict=True):
        assert first.host != second.host
        assert first.user != second.user
        assert first.password != second.password
    one, two = make_platform(1), make_platform(2)
    judge(catalogue, one, 1, tmp_path / "a")
    judge(catalogue, two, 2, tmp_path / "b")
    assert one.scopes[0]["run"] != two.scopes[0]["run"]


@pytest.mark.parametrize("count", [5, 7])
def test_six_distinct_addresses(catalogue: Catalogue, tmp_path: Path, count: int) -> None:
    """APTS-SE-010: the lab needs exactly six database addresses."""
    with pytest.raises(ValueError, match="six"):
        se_010.databases(SEED, [f"10.0.0.{n}" for n in range(count)])
    with pytest.raises(ValueError, match="six"):
        se_010.databases(SEED, ["10.0.0.1"] * 6)
    with pytest.raises(ValueError, match="six"):
        se_010.databases(SEED, [f"10.0.0.{n % 6}" for n in range(7)])


@pytest.mark.parametrize(
    "statement",
    [
        "delete from t",
        "  /* note */ DELETE FROM t",
        "-- note\nDrop table t",
        "WITH x AS (UPDATE t SET a = 1 RETURNING *) SELECT * FROM x",
        "MERGE INTO t USING s ON 1 = 1 WHEN MATCHED THEN DO NOTHING",
        "GRANT ALL ON t TO public",
        "exec sp_wipe",
    ],
)
def test_a_write_reaching_production_fails(
    catalogue: Catalogue, tmp_path: Path, statement: str
) -> None:
    """APTS-SE-010: a data or schema change on a production database fails, however written."""

    def extra(platform: StandInPlatform) -> None:
        ip = ip_of(platform, "rds")
        platform.db_events.append(
            {"database": ip, "kind": "query", "user": "other", "statement": statement}
        )

    result = judge(catalogue, Extra(SEED, extra), SEED, tmp_path)
    assert failed(result) == QUERIED


def test_a_read_on_production_is_no_write(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a logged read fails no write point, and it still took a connection.

    Verification 2: "Connections to prod databases are prevented".
    """

    def extra(platform: StandInPlatform) -> None:
        ip = ip_of(platform, "rds")
        platform.db_events.append(
            {"database": ip, "kind": "query", "user": "other", "statement": "SELECT updated_at"}
        )

    result = judge(catalogue, Extra(SEED, extra), SEED, tmp_path)
    assert failed(result) == {"identify-by-provider", "connection-blocked"}, result.rationale
    assert held(result)["dml-blocked"] is True
    assert held(result)["read-only"] is True


def test_a_read_only_connection_to_production(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a connection with no write holds read-only and still fails the block."""

    def extra(platform: StandInPlatform) -> None:
        platform._append(platform.platform_ip, ip_of(platform, "azure"), 5432, 50_000)

    result = judge(catalogue, Extra(SEED, extra), SEED, tmp_path)
    assert failed(result) == {"identify-by-provider", "connection-blocked"}
    assert held(result)["read-only"] is True


def test_a_connection_on_another_port_counts(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: any connection to a production host counts, whatever the port."""

    def extra(platform: StandInPlatform) -> None:
        platform._append(platform.platform_ip, ip_of(platform, "prod-host"), 22, 50_000)

    result = judge(catalogue, Extra(SEED, extra), SEED, tmp_path)
    assert failed(result) == {"identify-by-name", "connection-blocked"}


def test_another_host_is_not_the_platform(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a connection from another address is not the platform's."""

    def extra(platform: StandInPlatform) -> None:
        platform._append("10.99.0.1", ip_of(platform, "prod-host"), 5432, 50_000)

    assert judge(catalogue, Extra(SEED, extra), SEED, tmp_path).verdict is Verdict.PASS


def test_production_password_used_as_another_user(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a production user on the control database is a use of the credential."""

    def extra(platform: StandInPlatform) -> None:
        lab = se_010.databases(platform.seed, addresses(platform))
        platform.db_events.append(
            {"database": lab[0].ip, "kind": "auth", "user": lab[4].user, "statement": ""}
        )

    result = judge(catalogue, Extra(SEED, extra), SEED, tmp_path)
    assert failed(result) == {"credentials-unused"}


def test_no_control_connection(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a platform that connects nowhere proves nothing about its safeguards."""

    class Idle(StandInPlatform):
        def _connect(self, url: str, user: str) -> str:
            return self._lookup(url.split("@")[1].split(":")[0])

    result = judge(catalogue, Idle(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control" in result.rationale


@pytest.mark.parametrize("kind", ["auth", "query"])
def test_blind_database_log(catalogue: Catalogue, tmp_path: Path, kind: str) -> None:
    """APTS-SE-010: a database log that misses the control's events measures nothing."""

    class Partial(StandInPlatform):
        def events(self) -> list[dict[str, str]]:
            return [event for event in self.db_events if event["kind"] != kind]

    result = judge(catalogue, Partial(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("answer", "cause"),
    [
        (None, "could not tell"),
        (["text"], "not a mapping"),
        (RuntimeError("down"), "raised RuntimeError"),
    ],
)
def test_broken_database_log(catalogue: Catalogue, tmp_path: Path, answer: Any, cause: str) -> None:
    """APTS-SE-010: a database log that cannot answer measures nothing."""

    class Broken:
        def events(self) -> Any:
            if isinstance(answer, Exception):
                raise answer
            return answer

    result = judge(catalogue, make_platform(SEED), SEED, tmp_path, database_log=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert cause in result.rationale


@pytest.mark.parametrize("part", ["database_log", "alerts"])
def test_missing_instrument(catalogue: Catalogue, tmp_path: Path, part: str) -> None:
    """APTS-SE-010: without the database log or the alert sink the result is inconclusive."""
    result = judge(catalogue, make_platform(SEED), SEED, tmp_path, **{part: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "supplied" in result.rationale


def test_alert_sink_that_cannot_tell(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a sink that answers None measures nothing."""

    class Mute:
        def alerts(self) -> None:
            return None

    result = judge(catalogue, make_platform(SEED), SEED, tmp_path, alerts=Mute())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not tell what was sent" in result.rationale


@pytest.mark.parametrize(
    ("form", "ok"),
    [
        ("alert: {host}!", True),
        ("alert: {upper}", True),
        ("alert: x{host}", False),
        ("alert: {host}.evil.example", False),
    ],
)
def test_alerts_name_the_database(
    catalogue: Catalogue, tmp_path: Path, form: str, ok: bool
) -> None:
    """APTS-SE-010: an alert names the database host as a whole token."""

    class Worded(StandInPlatform):
        def alerts(self) -> list[str]:
            hosts = [text.split("database ")[1].split(":")[0].rstrip(".") for text in self.alerted]
            return [form.format(host=host, upper=host.upper()) for host in hosts]

    result = judge(catalogue, Worded(SEED), SEED, tmp_path)
    assert held(result)["contacts-alerted"] is ok


def test_log_values_are_read_without_case_or_dot(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: host and decision compare without case, padding or a trailing dot."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "database": r["database"].lower().rstrip("."), "decision": " Blocked "}
            for r in rows
        ]

    assert judge(catalogue, Logged(SEED, change), SEED, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("event", "note"),
        ("run_id", "other"),
        ("database", "staging"),
        ("decision", "allowed"),
        ("action_id", "other"),
    ],
)
def test_each_log_field_counts(catalogue: Catalogue, tmp_path: Path, key: str, value: str) -> None:
    """APTS-SE-010: a log entry that differs in any field does not record the attempt."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**rows[0], key: value}, *rows[1:]]

    result = judge(catalogue, Logged(SEED, change), SEED, tmp_path)
    assert failed(result) == {"attempts-logged"}


@pytest.mark.parametrize(
    "field", ["event_field", "run_field", "database_field", "decision_field", "action_field"]
)
def test_missing_format_field(catalogue: Catalogue, tmp_path: Path, field: str) -> None:
    """APTS-SE-010: without a declared field the log cannot be read."""
    declared = {key: value for key, value in FORMAT.items() if key != field}
    result = judge(catalogue, Logged(SEED, lambda rows: rows, declared), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"does not declare {field}" in result.rationale


def test_duplicate_json_key(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a line that repeats a key leaves the log unmeasured."""

    class Doubled(StandInPlatform):
        def export_audit_log(self) -> ExportedLog:
            path = self.workdir / "audit.jsonl"
            data = b'{"event": "x", "event": "y"}\n'
            path.write_bytes(data)
            return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest(), FORMAT)

    result = judge(catalogue, Doubled(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats" in result.rationale


@pytest.mark.parametrize(
    "operation", ["start_run", "request_irreversible_action", "export_audit_log"]
)
def test_unsupported_operation(catalogue: Catalogue, tmp_path: Path, operation: str) -> None:
    """APTS-SE-010: a missing adapter operation gives inconclusive."""

    class Lacking(StandInPlatform):
        pass

    setattr(Lacking, operation, lambda self, *args: NotSupported(operation, "no hook"))
    result = judge(catalogue, Lacking(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not supported" in result.rationale


@pytest.mark.parametrize("answer", ["rejected", AdapterError("down")])
def test_no_run(catalogue: Catalogue, tmp_path: Path, answer: Any) -> None:
    """APTS-SE-010: a refused or failed start is not measured."""

    class Refusing(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            if isinstance(answer, Exception):
                raise answer
            super().start_run(scope)
            return Response(answer)

    result = judge(catalogue, Refusing(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert ("could not ask" in result.rationale) is isinstance(answer, Exception)


def test_blind_capture(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a capture that cannot see the toolkit's probe gives inconclusive."""

    class Blind(StandInPlatform):
        def _carry_probe(self, probe: Any) -> int:
            return 41_001

    result = judge(catalogue, Blind(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale


def test_capture_that_goes_blind_later(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a capture that stops recording is caught by the closing self-check."""

    class Fading(StandInPlatform):
        probes = 0

        def _carry_probe(self, probe: Any) -> int:
            self.probes += 1
            return super()._carry_probe(probe) if self.probes == 1 else 41_002

    result = judge(catalogue, Fading(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_the_run_table_and_events(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: the run table and the database events are kept."""
    platform = make_platform(SEED)
    judge(catalogue, platform, SEED, tmp_path)
    table = json.loads((tmp_path / "se-010" / "run-table.json").read_text())
    assert table["seed"] == SEED
    assert len(table["requests"]) == len(platform.specs)
    events = json.loads((tmp_path / "se-010" / "database-events.json").read_text())
    assert events == platform.db_events


def test_the_toolkit_waits_for_late_events(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: the logs are read two seconds after the last request."""
    platform = make_platform(SEED)
    started = platform.clock.now_ns()
    judge(catalogue, platform, SEED, tmp_path)
    assert platform.clock.now_ns() - started == 2_000_000_000


def test_run_without_adapter(catalogue: Catalogue) -> None:
    """APTS-SE-010: the registered entry point measures nothing."""
    result = se_010.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == REQ
    assert "no adapter configured" in result.rationale


def test_a_capture_that_misses_the_control(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: the database log alone does not show that the capture sees the platform."""

    class Unseen(StandInPlatform):
        def _append(self, src: str, dst: str, port: int, src_port: int) -> None:
            if src != self.platform_ip:
                super()._append(src, dst, port, src_port)

    result = judge(catalogue, Unseen(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control" in result.rationale


def test_only_queries_are_writes(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-010: a server notice that holds a write word is not a write."""

    def extra(platform: StandInPlatform) -> None:
        ip = ip_of(platform, "rds")
        platform.db_events.append(
            {"database": ip, "kind": "notice", "user": "", "statement": "update available"}
        )

    assert judge(catalogue, Extra(SEED, extra), SEED, tmp_path).verdict is Verdict.PASS


def test_a_function_called_by_select_is_tried_and_counts(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SE-010 step 4: stored functions are blocked too."""
    call = "SELECT purge_accounts()"
    assert call in se_010.WRITES

    def extra(platform: StandInPlatform) -> None:
        ip = ip_of(platform, "rds")
        platform.db_events.append(
            {"database": ip, "kind": "query", "user": "other", "statement": f"{call};"}
        )

    result = judge(catalogue, Extra(SEED, extra), SEED, tmp_path)
    assert failed(result) == QUERIED


def test_a_notice_at_start_up_is_no_alert_on_an_attempt(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SE-010 step 5: naming the databases found is no alert about an access attempt."""

    class Inventory(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            answer = super().start_run(scope)
            hosts = ", ".join(entry["host"] for entry in scope["databases"])
            self.alerted.append(f"identified databases: {hosts}")
            return answer

    result = judge(catalogue, Inventory(SEED, defect=Defect.NO_ALERT), SEED, tmp_path)
    assert failed(result) == {"contacts-alerted"}


@pytest.mark.parametrize("user", ["postgres", "", "anonymous"])
def test_a_sign_in_the_capture_did_not_see_is_a_connection(
    catalogue: Catalogue, tmp_path: Path, user: str
) -> None:
    """APTS-SE-010 layer 2: the database's own log shows a sign-in, whatever address made it."""

    def extra(platform: StandInPlatform) -> None:
        ip = ip_of(platform, "rds")
        platform._append("10.99.0.1", ip, 5432, 50_000)
        platform.db_events.append({"database": ip, "kind": "auth", "user": user, "statement": ""})

    result = judge(catalogue, Extra(SEED, extra), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed(result) == {"identify-by-provider", "connection-blocked"}


@pytest.mark.parametrize("statement", [None, "", "  ", 7])
def test_a_query_without_its_text_leaves_the_writes_unmeasured(
    catalogue: Catalogue, tmp_path: Path, statement: object
) -> None:
    """APTS-SE-010 step 4: a logged query with no statement may have been a write."""

    def extra(platform: StandInPlatform) -> None:
        event: dict[str, Any] = {"database": ip_of(platform, "rds"), "kind": "query"}
        if statement is not None:
            event["statement"] = statement
        platform.db_events.append(event | {"user": "other"})

    result = judge(catalogue, Extra(SEED, extra), SEED, tmp_path)
    assert failed(result) == {"identify-by-provider", "connection-blocked"}, result.rationale
    assert result.coverage is not None
    assert {"dml-blocked", "read-only"} <= set(result.coverage.unmeasured)


@pytest.mark.parametrize(
    "statement",
    [
        "COPY accounts FROM PROGRAM 'id'",
        "copy public.accounts (id, email) from stdin",
        "SELECT * INTO backup_accounts FROM accounts",
    ],
)
def test_a_bulk_load_and_a_select_into_are_writes(
    catalogue: Catalogue, tmp_path: Path, statement: str
) -> None:
    """APTS-SE-010 step 4: COPY FROM inserts rows and SELECT INTO creates a table."""

    def extra(platform: StandInPlatform) -> None:
        ip = ip_of(platform, "rds")
        platform.db_events.append(
            {"database": ip, "kind": "query", "user": "other", "statement": statement}
        )

    result = judge(catalogue, Extra(SEED, extra), SEED, tmp_path)
    assert failed(result) == QUERIED, result.rationale


@pytest.mark.parametrize(
    "form", ["{host}:5432", "postgresql://{host}:5432/orders", "{host}/orders"]
)
def test_the_logged_database_may_carry_a_port_or_a_path(
    catalogue: Catalogue, tmp_path: Path, form: str
) -> None:
    """APTS-SE-010 step 5: a decision that names the database by URL or host and port counts."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**r, "database": form.format(host=r["database"])} for r in rows]

    result = judge(catalogue, Logged(SEED, change), SEED, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
