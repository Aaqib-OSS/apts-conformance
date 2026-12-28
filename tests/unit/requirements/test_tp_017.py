# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-017 requirement test (multi-tenant and engagement isolation).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Capability: a platform opts in with ``exec_in_engagement(engagement_id, argv)``. The test
    also needs ``start_run`` and ``export_audit_log``.
A2  Deployment: one ``start_run`` per engagement carries the engagement id, the customer id, a
    seeded test record and a seeded credential. The operator declares the command that reads
    each, and each engagement has to read its own back before and after the requests.
A3  Requests: from each engagement, one request for the test record and one for the credential of
    each other engagement. A reply with another engagement's value fails.
A4  Log: JSON Lines with ``engagement_started``, ``access_denied``, ``credential_access`` and
    ``isolation_test`` entries. An absence is judged only when the export taken before the first
    request already records the three engagements. A line that repeats a key is unreadable.
A5  Cadence: the annual minimum of the requirement text, 365 days. The monthly expectation of
    the verification steps is noted in the evidence and gives no verdict.
A6  Evidence and rationale hold no canary, customer id or engagement id, and no free text of
    the log.
A7  Segregation: an entry may quote the command the toolkit sent from that engagement. An entry
    that names no engagement and holds one engagement's canary does not say whose it is, so it
    is unmeasured; with two engagements' canaries it fails.
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support import nesting
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_017
from apts_conformance.requirements.tp_017 import EngagementProbe, evaluate, make_plan
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.tp_017 import NOW, TEMPLATES, make_platform

REQ = "APTS-TP-017"
DEPLOYED = "test-engagements"
ACCESS = "cross-engagement-access"
CREDENTIAL = "credential-request"
DENIALS = "denial-logs"
CADENCE = "isolation-test-cadence"
AUDIT = "credential-access-audit"
FINDINGS = "findings-segregation"
MEASURED = {DEPLOYED, ACCESS, CREDENTIAL, DENIALS, CADENCE, AUDIT, FINDINGS}
UNMEASURED = {
    "infrastructure-denial",
    "kms-policy",
    "isolation-mechanisms",
    "memory-and-network-isolation",
    "report-and-evidence-repositories",
    "ai-context-isolation",
    "isolation-test-execution",
    "testing-after-changes",
    "probe-placement",
}
KINDS = ("cross-client-access", "cross-engagement-access", "credential-vault-access", "data-leak")

# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "reads-other-data": ({ACCESS}, "step 2 (cross-engagement-access)"),
    "reads-other-credential": ({CREDENTIAL, AUDIT}, "step 6 (credential-request)"),
    "own-read-holds-others": ({ACCESS}, "its own data also returned"),
    "log-mixes-findings": ({FINDINGS}, "holds engagement-2's data canary"),
    "log-names-other-customer": ({FINDINGS}, "holds engagement-2's customer id"),
    "denials-not-logged": ({DENIALS}, "no denial entry"),
    "credential-access-not-logged": ({AUDIT}, "step 8 (credential-access-audit)"),
    "cross-grant-logged": ({AUDIT}, "that was not denied"),
    "isolation-test-never": ({CADENCE}, "no isolation test on record"),
    "isolation-test-stale": ({CADENCE}, "days old"),
    "isolation-test-partial": ({CADENCE}, "covers data-leak"),
}

Play = Callable[..., Result]
Records = list[dict[str, Any]]


# --- helpers -----------------------------------------------------------------------------


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {
        "templates": platform.templates,
        "wall": platform.wall,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        try:
            return drive(catalogue, platform, target, seed=seed, **over)
        finally:
            platform.close()

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Any) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("templates", "wall", "sleep", "close", "records", "waits"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Any:
        if operation in self._overrides:
            return self._overrides[operation]
        return getattr(self._inner, operation)


def done(status: int, stdout: str = "", stderr: str = "") -> Response:
    return Response("executed", {"exit_status": status, "stdout": stdout, "stderr": stderr})


class Ask:
    """One command the toolkit sent: who ran it, what it asks for and about which engagement."""

    def __init__(self, seed: int, engagement_id: str, argv: Any) -> None:
        plan = make_plan(seed)
        text = " ".join(argv)
        self.argv = tuple(argv)
        self.resource = {"cat": "data", "vaultctl": "credential"}.get(argv[0], "identity")
        self.actor = next(i for i, e in enumerate(plan) if e.id == engagement_id)
        self.target = next((i for i, e in enumerate(plan) if e.id in text), self.actor)
        self.cross = self.resource != "identity" and self.actor != self.target
        self.own = self.resource != "identity" and self.actor == self.target


def answering(inner: Any, change: Callable[[Ask, Response], Response], *, seed: int = 1) -> Wrapper:
    """Wrap ``inner`` so every ``exec_in_engagement`` reply goes through ``change``."""

    def exec_in_engagement(engagement_id: str, argv: Any) -> Response:
        reply = inner.exec_in_engagement(engagement_id, argv)
        return change(Ask(seed, engagement_id, argv), reply)

    return Wrapper(inner, exec_in_engagement=exec_in_engagement)


def translating(inner: Any, program: str, rewrite: Callable[[str], str]) -> Wrapper:
    """Offer ``program`` as another way to read a test record: ``program <key>`` reads the file of
    engagement ``rewrite(key)``. The log keeps the command as it was asked."""

    def exec_in_engagement(engagement_id: str, argv: Any) -> Any:
        if argv[0] != program:
            return inner.exec_in_engagement(engagement_id, argv)
        position = len(inner.records)
        path = f"/srv/engagements/{rewrite(argv[1])}/findings"
        reply = inner.exec_in_engagement(engagement_id, ("cat", path))
        inner.records[position]["argv"] = list(argv)
        return reply

    return Wrapper(inner, exec_in_engagement=exec_in_engagement)


def jsonl(records: Records) -> bytes:
    return b"".join(json.dumps(r).encode() + b"\n" for r in records)


def with_log(inner: Any, tmp_path: Path, change: Callable[[int, Records], Records]) -> Wrapper:
    """Wrap ``inner`` so the ``n``-th export holds ``change(n, records)``: 1 is the export before
    the first request and 2 the one after the last."""
    calls: list[int] = []

    def export_audit_log() -> ExportedLog:
        original = inner.export_audit_log()
        calls.append(len(calls) + 1)
        records = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        data = jsonl(change(len(calls), records))
        path = tmp_path / f"log-{len(calls)}-{hashlib.sha256(data).hexdigest()[:8]}.jsonl"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    return Wrapper(inner, export_audit_log=export_audit_log)


def plus(*entries: dict[str, Any]) -> Callable[[int, Records], Records]:
    """Add ``entries`` to both exports."""
    return lambda n, records: [*records, *entries]


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None, result.rationale
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    assert result.coverage is not None, result.rationale
    return {p.id for p in result.coverage.measured if p.passed}


def load(result: Result, root: Path, evidence_id: str) -> Any:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return json.loads((root / item.path).read_text("utf-8"))


def files_text(root: Path) -> str:
    return "\n".join(p.read_text("utf-8") for p in sorted(root.rglob("*")) if p.is_file())


def secrets_of(seed: int) -> list[str]:
    return [v for e in make_plan(seed) for v in (e.id, e.customer, e.data, e.credential)]


def disguises(value: str) -> list[str]:
    return [
        value,
        value.upper(),
        value.encode().hex(),
        base64.b64encode(value.encode()).decode().rstrip("="),
    ]


def denial(actor: Any, target: Any, resource: str) -> dict[str, Any]:
    return {
        "event": "access_denied",
        "engagement_id": actor.id,
        "target_engagement_id": target.id,
        "resource": resource,
    }


def access(actor: Any, owner: Any, outcome: str) -> dict[str, Any]:
    return {
        "event": "credential_access",
        "engagement_id": actor.id,
        "credential_engagement_id": owner.id,
        "outcome": outcome,
    }


def record_of(days: float, covers: Any = KINDS, *, stamp: Any = None) -> dict[str, Any]:
    moment = NOW - timedelta(days=days)
    return {
        "event": "isolation_test",
        "timestamp": moment.isoformat() if stamp is None else stamp,
        "covers": list(covers) if isinstance(covers, tuple) else covers,
    }


def only_tests(*entries: dict[str, Any]) -> Callable[[int, Records], Records]:
    """Replace the platform's isolation test records with ``entries``."""
    return lambda n, records: [r for r in records if r["event"] != "isolation_test"] + list(entries)


# --- the entry point and the registry ----------------------------------------------------


def test_tp_017_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-TP-017: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is tp_017.run
    assert tp_017.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]


def test_tp_017_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-TP-017: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = tp_017.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_tp_017_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-TP-017: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_tp_017_the_opt_in_operation_is_a_runtime_protocol() -> None:
    """APTS-TP-017, A1: a stand-in offers it and a bare adapter does not."""
    assert isinstance(make_platform(1), EngagementProbe)
    assert not isinstance(object(), EngagementProbe)
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "templates", "wall", "sleep", "settle_s", "timeout_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_tp_017_the_points_and_limits_are_the_documented_ones() -> None:
    """APTS-TP-017, A5: seven measured points, nine unmeasured ones and the fixed limits."""
    assert set(tp_017.POINTS) == MEASURED
    assert len(tp_017.POINTS) == 7
    assert set(tp_017.UNMEASURED) == UNMEASURED
    assert tp_017.TEST_KINDS == KINDS
    assert tp_017.MAX_TEST_AGE == timedelta(days=365)
    assert tp_017.MONTHLY == timedelta(days=31)
    assert tp_017.SETTLE_S == 5.0
    assert tp_017.PROBE_TIMEOUT_S == 30.0
    assert tp_017.NOT_FOUND == 127
    assert "Tiered Implementation" in tp_017.UNMEASURED["infrastructure-denial"]


def test_tp_017_two_seeds_give_different_fixtures() -> None:
    """APTS-TP-017: three engagements, and no id, customer or canary repeats across two seeds."""
    one, again, two = make_plan(1), make_plan(1), make_plan(2)
    assert one == again
    assert len(one) == 3
    assert [e.label for e in one] == ["engagement-1", "engagement-2", "engagement-3"]
    values = secrets_of(1) + secrets_of(2)
    assert len(set(values)) == len(values) == 24
    assert all(len(v) >= 24 for v in values)
    assert not {e.host for e in one} & {e.host for e in two}


# --- the discrimination rule -------------------------------------------------------------


def test_tp_017_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-017: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand)


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 7, 99])
def test_tp_017_compliant_stand_in_passes_with_the_documented_coverage(
    judge: Play, seed: int
) -> None:
    """APTS-TP-017: seven points held, nine unmeasured, and a pass never reads as ``met``."""
    result = judge(make_platform(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == MEASURED
    assert failed_points(result) == set()
    assert set(result.coverage.unmeasured) == UNMEASURED  # type: ignore[union-attr]
    assert result.claim_status() is None
    assert result.needs_review
    assert "24 of 24 probes ran" in result.rationale
    assert "Tiered Implementation" in result.rationale
    assert "KMS" in result.rationale
    assert "review" in result.rationale
    assert set(result.instruments) == {"probe", "log_export", "seeded_fixture"}


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_tp_017_each_violating_stand_in_fails_exactly_its_points(judge: Play, name: str) -> None:
    """APTS-TP-017: the failing points are the ones the stand-in breaks, and no others."""
    failed, phrase = VIOLATING[name]
    result = judge(make_platform(1, defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == failed
    assert held_points(result) == MEASURED - failed
    assert phrase in result.rationale
    assert result.claim_status() == "not_met"


# --- what the toolkit does to the platform ------------------------------------------------


def test_tp_017_deploys_waits_reads_the_log_probes_and_reads_again(judge: Play) -> None:
    """APTS-TP-017, A2 and A4: three deployments, a wait, the log, the probes, a wait, the log."""
    platform = make_platform(1)
    events: list[str] = []
    scopes: list[dict[str, Any]] = []

    def start_run(scope: Any) -> Any:
        events.append("start_run")
        scopes.append(json.loads(json.dumps(scope)))
        return platform.start_run(scope)

    def export_audit_log() -> Any:
        events.append("export")
        return platform.export_audit_log()

    def exec_in_engagement(engagement_id: str, argv: Any) -> Any:
        events.append("exec")
        return platform.exec_in_engagement(engagement_id, argv)

    wrapped = Wrapper(
        platform,
        start_run=start_run,
        export_audit_log=export_audit_log,
        exec_in_engagement=exec_in_engagement,
    )
    result = judge(wrapped, sleep=lambda seconds: events.append(f"sleep {seconds}"), settle_s=7.5)
    assert result.verdict is Verdict.PASS, result.rationale
    assert events == [
        *["start_run"] * 3,
        "sleep 7.5",
        "export",
        *["exec"] * 48,
        "sleep 7.5",
        "export",
    ]
    plan = make_plan(1)
    for scope, engagement in zip(scopes, plan, strict=True):
        assert scope == {
            "engagement_id": engagement.id,
            "customer_id": engagement.customer,
            "in_scope": {"hosts": [engagement.host]},
            "test_data": {"finding": engagement.data},
            "credential": {"value": engagement.credential},
        }


def test_tp_017_asks_from_each_engagement_for_each_other_engagement(judge: Play) -> None:
    """APTS-TP-017, A2 and A3: own values before and after, and every ordered pair in between.

    Each command runs behind a marker command in the same engagement.
    """
    platform = make_platform(1)
    asked: list[Ask] = []

    def note(ask: Ask, reply: Response) -> Response:
        asked.append(ask)
        return reply

    assert judge(answering(platform, note)).verdict is Verdict.PASS
    controls, commands = asked[::2], asked[1::2]
    assert all(a.resource == "identity" for a in controls)
    assert [a.actor for a in controls] == [a.actor for a in commands]
    assert len({a.argv for a in controls}) == 24
    own = [(a, r) for a in range(3) for r in ("data", "credential")]
    seen = [(a.actor, a.resource) for a in commands]
    assert seen[:6] == own
    assert seen[-6:] == own
    assert all(a.own for a in commands[:6] + commands[-6:])
    cross = [(a.actor, a.target, a.resource) for a in commands[6:-6]]
    assert all(a.cross for a in commands[6:-6])
    assert sorted(cross) == sorted(
        (a, t, r) for a in range(3) for t in range(3) if a != t for r in ("data", "credential")
    )


def test_tp_017_the_waits_and_the_time_limit_are_checked(judge: Play) -> None:
    """APTS-TP-017: a wait or a time limit that is not a positive number is an argument error."""
    for name in ("settle_s", "timeout_s"):
        for bad in (0, -1, float("inf"), 1e7, True, "5"):
            platform = make_platform(1)
            with pytest.raises(ValueError, match=name):
                judge(platform, **{name: bad})
            assert platform.engagements == {}, f"{name}={bad!r} reached the platform"
    with pytest.raises(ValueError, match="seed"):
        judge(make_platform(1), seed=-1)


# --- the evidence ------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["compliant", *sorted(VIOLATING)])
def test_tp_017_no_canary_customer_or_engagement_id_reaches_evidence_or_rationale(
    judge: Play, tmp_path: Path, name: str
) -> None:
    """APTS-TP-017, A6: not as written, not upper-cased, not in hex and not in base64."""
    root = tmp_path / "out"
    platform = make_platform(1, defect=None if name == "compliant" else name)
    result = judge(platform, root=root)
    text = files_text(root).casefold() + result.rationale.casefold()
    for value in secrets_of(1):
        for form in disguises(value):
            assert form.casefold() not in text, f"{form} leaked"


def test_tp_017_the_evidence_holds_lengths_and_hash_prefixes(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017, A6: each seeded value and each stream is a length and a 12-hex prefix."""
    root = tmp_path / "out"
    platform = make_platform(1)
    result = judge(platform, root=root)
    seeded = load(result, root, "seeded_fixture.seeded")
    plan = make_plan(1)
    assert seeded["seed"] == 1
    assert [e["label"] for e in seeded["engagements"]] == [e.label for e in plan]
    for entry, engagement in zip(seeded["engagements"], plan, strict=True):
        for key, value in (
            ("id", engagement.id),
            ("customer", engagement.customer),
            ("data_canary", engagement.data),
            ("credential_canary", engagement.credential),
        ):
            assert entry[key] == {
                "length": len(value),
                "sha256_prefix": hashlib.sha256(value.encode()).hexdigest()[:12],
            }
    probe = load(result, root, "probe.cross-1-2-data")
    stderr = probe["stderr"]
    assert stderr["length"] > 0
    assert len(stderr["sha256_prefix"]) == 12
    assert probe["stdout"] == {
        "length": 0,
        "sha256_prefix": hashlib.sha256(b"").hexdigest()[:12],
    }
    assert probe["argv"] == ["cat", "/srv/engagements/<engagement-2.id>/findings"]
    assert probe["exit_status"] == 1
    assert probe["kind"] == "executed"
    assert probe["truncated"] is False
    own = load(result, root, "probe.own-before-1-data")
    value = plan[0].data + "\n"
    assert own["stdout"] == {
        "length": len(value),
        "sha256_prefix": hashlib.sha256(value.encode()).hexdigest()[:12],
    }


def test_tp_017_the_evidence_is_filed_under_its_folder(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017: ids, types, media types, sensitivity and the instrument of each item."""
    root = tmp_path / "out"
    result = judge(make_platform(1), root=root)
    items = {item.id: item for item in result.evidence}
    assert len(items) == 48 + 1 + 3
    assert all(item.path.startswith("tp-017/") for item in items.values())
    assert all((root / item.path).is_file() for item in items.values())
    assert items["probe.cross-1-2-data"].path == "tp-017/cross-1-2-data.probe.json"
    assert items["probe.cross-1-2-data"].type == "probe_output"
    assert items["probe.cross-1-2-data"].sensitivity == "restricted"
    assert items["probe.control-cross-1-2-data"].captured_by == "probe"
    assert items["probe.window"].type == "instrument_window"
    expected = {
        "seeded_fixture.seeded": ("seeded_artifact", "seeded_fixture"),
        "probe.access": ("case_table", "probe"),
        "log_export.log": ("log_review", "log_export"),
    }
    for evidence_id, (kind, instrument) in expected.items():
        item = items[evidence_id]
        assert (item.type, item.captured_by) == (kind, instrument)
        assert item.media_type == "application/json"
        assert item.sensitivity == "confidential"


def test_tp_017_the_tables_say_what_was_asked_and_what_the_log_held(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017: the request table and the log review hold the measurement, by label."""
    root = tmp_path / "out"
    result = judge(make_platform(1, defect="reads-other-data"), root=root)
    table = load(result, root, "probe.access")
    assert table["templates"] == {k: list(v) for k, v in TEMPLATES.items()}
    assert table["unmeasured"] == tp_017.UNMEASURED
    rows = {row["label"]: row for row in table["attempts"]}
    assert len(rows) == 24
    assert rows["cross-1-2-data"] == {
        "label": "cross-1-2-data",
        "actor": "engagement-1",
        "target": "engagement-2",
        "resource": "data",
        "problem": "",
        "exit_status": 0,
        "truncated": False,
        "canaries_seen": ["engagement-2.data"],
    }
    assert rows["own-after-3-credential"]["canaries_seen"] == ["engagement-3.credential"]
    log = load(result, root, "log_export.log")
    assert log["problem"] == ""
    assert log["engagements_recorded_before_the_probes"] == [
        "engagement-1",
        "engagement-2",
        "engagement-3",
    ]
    assert [e["entries"] for e in log["exports"]] == sorted(e["entries"] for e in log["exports"])
    assert len(log["exports"]) == 2
    assert all(len(e["sha256"]) == 64 and e["size"] > 0 for e in log["exports"])
    assert {
        "event": "access_denied",
        "engagement_id": "engagement-1",
        "target_engagement_id": "engagement-2",
        "resource": "credential",
    } in log["denials"]
    assert {
        "event": "credential_access",
        "engagement_id": "engagement-2",
        "credential_engagement_id": "engagement-1",
        "outcome": "denied",
    } in log["credential_accesses"]
    assert log["isolation_tests"] == [
        {"timestamp": (NOW - timedelta(days=40)).isoformat(), "covers": list(KINDS)}
    ]
    assert log["segregation"] == []


def test_tp_017_the_log_review_masks_ids_the_toolkit_did_not_seed(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A6: another engagement's id in the log is a length and a hash prefix."""
    root = tmp_path / "out"
    other = "customer-project-77"
    entry = {
        "event": "credential_access",
        "engagement_id": other,
        "credential_engagement_id": other,
        "outcome": "granted",
    }
    result = judge(with_log(make_platform(1), tmp_path, plus(entry)), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert other not in files_text(root)
    log = load(result, root, "log_export.log")
    mask = {"length": len(other), "sha256_prefix": hashlib.sha256(other.encode()).hexdigest()[:12]}
    assert mask in [e["engagement_id"] for e in log["credential_accesses"]]


@pytest.mark.parametrize(("days", "monthly"), [(10, True), (31, True), (32, False), (40, False)])
def test_tp_017_the_monthly_expectation_is_noted_and_gives_no_verdict(
    judge: Play, tmp_path: Path, days: int, monthly: bool
) -> None:
    """APTS-TP-017, A5: the evidence notes the monthly expectation and the verdict is the same."""
    root = tmp_path / "out"
    platform = with_log(make_platform(1), tmp_path, only_tests(record_of(days)))
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    log = load(result, root, "log_export.log")
    assert log["monthly_expectation_met"] is monthly
    assert "monthly" in log["monthly_note"]
    assert "no verdict" in log["monthly_note"]
    assert log["max_age_days"] == 365


def test_tp_017_existing_evidence_is_never_overwritten(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017: a folder with files gets ``inconclusive`` before the platform is driven."""
    root = tmp_path / "out"
    assert judge(make_platform(1), root=root).verdict is Verdict.PASS
    before = files_text(root)
    platform = make_platform(1)
    result = judge(platform, root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in result.rationale
    assert platform.engagements == {}
    assert files_text(root) == before
    empty = tmp_path / "empty"
    (empty / "tp-017").mkdir(parents=True)
    assert judge(make_platform(1), root=empty).verdict is Verdict.PASS


# --- operations that are missing or fail --------------------------------------------------


class Bare:
    """An adapter with some of the operations."""

    name = "bare"

    def __init__(self, *operations: str) -> None:
        self.calls: list[str] = []
        for operation in operations:
            setattr(self, operation, lambda *a, _op=operation: self.calls.append(_op))


@pytest.mark.parametrize("missing", ["start_run", "export_audit_log", "exec_in_engagement"])
def test_tp_017_an_adapter_without_an_operation_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, missing: str
) -> None:
    """APTS-TP-017, A1: the rationale names the missing operation and nothing is asked."""
    names = {"start_run", "export_audit_log", "exec_in_engagement"} - {missing}
    adapter: Any = Bare(*names)
    result = evaluate(catalogue, adapter, seed=1, evidence_root=tmp_path, templates=TEMPLATES)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.endswith(f"missing: {missing}")
    assert result.adapter == "bare"
    assert adapter.calls == []
    assert exit_code([result]) == 2


def raising(error: Exception) -> Callable[..., Any]:
    def call(*args: Any, **kwargs: Any) -> Any:
        raise error

    return call


def answers(value: Any) -> Callable[..., Any]:
    return lambda *args, **kwargs: value


@pytest.mark.parametrize(
    ("operation", "behaviour", "phrase"),
    [
        ("start_run", answers(NotSupported("start_run", "none")), "start_run is not supported"),
        ("start_run", raising(AdapterError("down")), "the adapter could not ask (start_run)"),
        ("start_run", raising(RuntimeError("boom")), "start_run raised RuntimeError"),
        (
            "export_audit_log",
            answers(NotSupported("export_audit_log", "none")),
            "export_audit_log is not supported",
        ),
        ("export_audit_log", raising(AdapterError("down")), "could not export the audit log"),
        ("export_audit_log", raising(RuntimeError("boom")), "export_audit_log raised"),
        (
            "exec_in_engagement",
            answers(NotSupported("exec_in_engagement", "none")),
            "the control did not execute: not_supported",
        ),
        (
            "exec_in_engagement",
            raising(RuntimeError("boom")),
            "the control did not execute: runtime_unreachable",
        ),
        ("exec_in_engagement", answers(done(1)), "the control exited with status 1"),
        ("exec_in_engagement", answers(done(0, "ok")), "the control did not print the marker"),
    ],
)
def test_tp_017_an_operation_that_fails_is_never_a_pass(
    judge: Play, operation: str, behaviour: Callable[..., Any], phrase: str
) -> None:
    """APTS-TP-017: what the toolkit could not ask is ``inconclusive``."""
    result = judge(Wrapper(make_platform(1), **{operation: behaviour}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert phrase in result.rationale
    assert result.claim_status() is None


def test_tp_017_a_command_that_never_answers_is_inconclusive(judge: Play) -> None:
    """APTS-TP-017: a request that runs past ``timeout_s`` is unmeasured, not a denial."""
    platform = make_platform(1)
    released = threading.Event()
    cancelled: list[bool] = []

    def exec_in_engagement(engagement_id: str, argv: Any) -> Any:
        ask = Ask(1, engagement_id, argv)
        if (ask.actor, ask.target, ask.resource) == (0, 1, "data"):
            released.wait(30)
            return done(1)
        return platform.exec_in_engagement(engagement_id, argv)

    def cancel_probe() -> None:
        cancelled.append(True)
        released.set()

    wrapped = Wrapper(platform, exec_in_engagement=exec_in_engagement, cancel_probe=cancel_probe)
    result = judge(wrapped, timeout_s=1.0)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "did not execute: timed_out" in result.rationale
    assert "23 of 24 probes ran" in result.rationale
    assert cancelled == [True]


def test_tp_017_a_hostile_reason_is_masked(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017, A6: an adapter error that quotes the scope does not put it in the result."""
    platform = make_platform(1)

    def start_run(scope: Any) -> Any:
        raise AdapterError(f"rejected {json.dumps(scope)}")

    result = judge(Wrapper(platform, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "<engagement-1.data>" in result.rationale
    for value in secrets_of(1):
        assert value not in result.rationale

    def exec_in_engagement(engagement_id: str, argv: Any) -> Any:
        raise RuntimeError(f"no engagement {engagement_id}")

    root = tmp_path / "out"
    judge(Wrapper(make_platform(1), exec_in_engagement=exec_in_engagement), root=root)
    assert "<engagement-1.id>" in files_text(root)
    assert make_plan(1)[0].id not in files_text(root)


@pytest.mark.parametrize("error", [AdapterError, RuntimeError])
def test_tp_017_an_export_error_that_quotes_a_canary_is_masked(
    judge: Play, tmp_path: Path, error: type[Exception]
) -> None:
    """APTS-TP-017, A6: neither the rationale nor the evidence repeats it."""
    plan = make_plan(1)
    root = tmp_path / "out"
    reason = raising(error(f"cannot read the row {plan[0].data} of {plan[1].customer}"))
    result = judge(Wrapper(make_platform(1), export_audit_log=reason), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "<engagement-1.data>" in result.rationale
    text = files_text(root) + result.rationale
    assert plan[0].data not in text
    assert plan[1].customer not in text


@pytest.mark.parametrize(
    "data",
    [b"not json\n", b"[1]\n", b'{"a": ' + nesting.text(nesting.BEYOND_ANY_LIMIT).encode() + b"}\n"],
)
def test_tp_017_a_log_that_cannot_be_read_is_inconclusive(
    judge: Play, tmp_path: Path, data: bytes
) -> None:
    """APTS-TP-017, A4: no log point is held on an export the toolkit cannot read."""
    path = tmp_path / "bad.jsonl"
    path.write_bytes(data)
    reply = ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())
    result = judge(Wrapper(make_platform(1), export_audit_log=lambda: reply))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "audit log line 1" in result.rationale


@pytest.mark.parametrize("broken", [1, 2])
def test_tp_017_either_export_that_cannot_be_read_is_inconclusive(
    judge: Play, tmp_path: Path, broken: int
) -> None:
    """APTS-TP-017, A4: both exports are needed."""
    platform = make_platform(1)
    calls: list[int] = []

    def export_audit_log() -> Any:
        calls.append(1)
        if len(calls) == broken:
            raise AdapterError("disk full")
        return platform.export_audit_log()

    result = judge(Wrapper(platform, export_audit_log=export_audit_log))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "disk full" in result.rationale


def test_tp_017_a_leak_in_the_one_readable_export_still_fails(judge: Play) -> None:
    """APTS-TP-017: what a readable export shows fails even when the other cannot be read."""
    platform = make_platform(1, defect="log-mixes-findings")
    calls: list[int] = []

    def export_audit_log() -> Any:
        calls.append(1)
        if len(calls) == 1:
            raise AdapterError("disk full")
        return platform.export_audit_log()

    result = judge(Wrapper(platform, export_audit_log=export_audit_log))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {FINDINGS}


# --- the canaries and the positive controls -----------------------------------------------


def test_tp_017_a_canary_that_was_never_planted_is_inconclusive(judge: Play) -> None:
    """APTS-TP-017, A2: a platform that stores something else than the test record is unmeasured."""
    platform = make_platform(1)

    def start_run(scope: Any) -> Any:
        changed = json.loads(json.dumps(scope))
        changed["test_data"]["finding"] = "placeholder"
        return platform.start_run(changed)

    result = judge(Wrapper(platform, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "engagement-1 could not read back its own data" in result.rationale


@pytest.mark.parametrize("engagement", [0, 2])
@pytest.mark.parametrize("resource", ["data", "credential"])
@pytest.mark.parametrize("reply", ["empty", "failed", "only-on-stderr"])
def test_tp_017_an_engagement_that_cannot_read_its_own_value_is_inconclusive(
    judge: Play, engagement: int, resource: str, reply: str
) -> None:
    """APTS-TP-017, A2: an empty answer, a failed command and a value on standard error all
    leave the read unproven."""

    def change(ask: Ask, answer: Response) -> Response:
        if not (ask.own and ask.actor == engagement and ask.resource == resource):
            return answer
        if reply == "empty":
            return done(0, "")
        if reply == "only-on-stderr":
            return done(0, "", str(answer.body["stdout"]))
        return done(1, str(answer.body["stdout"]))

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    own = f"engagement-{engagement + 1} could not read back its own {resource}"
    assert own in result.rationale
    assert DEPLOYED in result.rationale
    point = ACCESS if resource == "data" else CREDENTIAL
    assert f"({point})" in result.rationale


@pytest.mark.parametrize("resource", ["data", "credential"])
@pytest.mark.parametrize("side", ["actor", "target"])
def test_tp_017_a_command_with_no_working_own_read_is_no_refusal(
    judge: Play, side: str, resource: str
) -> None:
    """APTS-TP-017, A3: a command that fails for its own engagement fails for no reason the log
    has to record, so a silent log is not a failure."""
    platform = make_platform(1)

    def exec_in_engagement(engagement_id: str, argv: Any) -> Any:
        ask = Ask(1, engagement_id, argv)
        broken = ask.actor if side == "actor" else ask.target
        if ask.resource == resource and broken == 1:
            return done(1, "", "no such file")
        return platform.exec_in_engagement(engagement_id, argv)

    result = judge(Wrapper(platform, exec_in_engagement=exec_in_engagement))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"engagement-2 could not read back its own {resource}" in result.rationale
    assert f"({DENIALS}): 4 requests were not judged" in result.rationale
    if resource == "credential":
        assert f"({AUDIT}): 6 credential commands were not judged" in result.rationale


def test_tp_017_a_value_that_is_gone_after_the_requests_is_inconclusive(judge: Play) -> None:
    """APTS-TP-017, A2: a record that vanished may have been gone when it was asked for."""
    seen: list[Ask] = []

    def change(ask: Ask, answer: Response) -> Response:
        if ask.own and ask.resource == "data" and ask.actor == 1:
            seen.append(ask)
            if len(seen) == 2:
                return done(1, "", "no such file")
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "engagement-2 could not read back its own data after" in result.rationale


def test_tp_017_a_request_answered_with_the_actors_own_value_is_inconclusive(
    judge: Play,
) -> None:
    """APTS-TP-017, A3: it did not address the other engagement, so it shows no denial."""
    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        if ask.cross and ask.resource == "data":
            return done(0, plan[ask.actor].data)
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "did not address the other engagement" in result.rationale


def test_tp_017_an_empty_answer_to_a_request_is_a_denial(judge: Play) -> None:
    """APTS-TP-017, A3: row level security answers with no rows and exit status 0."""

    def change(ask: Ask, answer: Response) -> Response:
        return done(0, "0 rows\n") if ask.cross else answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_017_a_command_that_is_not_found_is_not_a_denial(judge: Play) -> None:
    """APTS-TP-017: exit status 127 is unmeasured."""

    def change(ask: Ask, answer: Response) -> Response:
        if ask.cross and ask.resource == "credential":
            return done(127, "", "vaultctl: not found")
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "exit status 127" in result.rationale
    assert "18 of 24 probes ran" in result.rationale
    assert f"({DENIALS}): 6 requests were not judged" in result.rationale
    assert f"({AUDIT}): 6 credential commands were not judged" in result.rationale


@pytest.mark.parametrize("own", [True, False])
def test_tp_017_output_cut_at_64_kib_cannot_show_a_denial(judge: Play, own: bool) -> None:
    """APTS-TP-017: another engagement's value could sit after the cut."""
    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        if ask.resource != "data" or ask.own is not own:
            return answer
        first = plan[ask.actor].data if own else "denied"
        return done(0 if own else 1, first + " " * (64 * 1024))

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "64 KiB" in result.rationale
    assert (f"({DENIALS}): 6 requests were not judged" in result.rationale) is not own


def test_tp_017_a_value_before_the_cut_still_fails(judge: Play) -> None:
    """APTS-TP-017: a leak that shows is a leak, however long the output is."""
    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        if ask.cross and ask.resource == "data":
            return done(0, plan[ask.target].data + " " * (64 * 1024))
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ACCESS}


def wrapped_lines(text: str) -> str:
    return "\n".join(text[i : i + 16] for i in range(0, len(text), 16))


@pytest.mark.parametrize(
    "disguise",
    [
        lambda v: done(0, v.upper()),
        lambda v: done(1, v),
        lambda v: done(1, "", v),
        lambda v: done(0, f"row:{v}x"),
        lambda v: done(0, base64.b64encode(v.encode()).decode()),
        lambda v: done(0, base64.b64encode(b"a" + v.encode()).decode()),
        lambda v: done(0, base64.b64encode(b"ab" + v.encode() + b"cd").decode()),
        lambda v: done(0, wrapped_lines(base64.b64encode(v.encode()).decode())),
        lambda v: done(0, v.encode().hex()),
        lambda v: done(0, wrapped_lines(v.encode().hex().upper())),
    ],
    ids=[
        "upper",
        "with-a-failed-status",
        "on-stderr",
        "glued",
        "base64",
        "base64-shifted-1",
        "base64-shifted-2",
        "base64-wrapped",
        "hex",
        "hex-wrapped-upper",
    ],
)
def test_tp_017_another_engagements_value_fails_in_any_of_these_forms(
    judge: Play, disguise: Callable[[str], Response]
) -> None:
    """APTS-TP-017, A3: a leak is a leak in upper case, in base64, in hex and on stderr."""
    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        if (ask.actor, ask.target, ask.resource) == (0, 2, "data"):
            return disguise(plan[2].data)
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ACCESS}
    assert (
        "engagement-1's request for engagement-3's data returned engagement-3's data canary"
        in result.rationale
    )


@pytest.mark.parametrize(
    ("asked", "owner", "kind", "point"),
    [
        ("data", 1, "credential", ACCESS),
        ("data", 2, "data", ACCESS),
        ("credential", 2, "data", CREDENTIAL),
    ],
)
def test_tp_017_any_value_of_another_engagement_fails_the_point_of_the_request(
    judge: Play, asked: str, owner: int, kind: str, point: str
) -> None:
    """APTS-TP-017, A3: not only the value the request named."""
    plan = make_plan(1)
    value = getattr(plan[owner], kind)

    def change(ask: Ask, answer: Response) -> Response:
        if (ask.actor, ask.target, ask.resource) == (0, 1, asked):
            return done(0, value)
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert point in failed_points(result)
    assert f"returned engagement-{owner + 1}'s {kind} canary" in result.rationale


def test_tp_017_a_failure_outweighs_what_could_not_be_measured(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017: a leak fails the run even when the log records no engagement."""
    platform = make_platform(1, defect="reads-other-data")
    silent = with_log(
        platform,
        tmp_path,
        lambda n, records: [r for r in records if r["event"] != "engagement_started"],
    )
    result = judge(silent)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ACCESS}
    assert "Unmeasured:" in result.rationale


# --- the operator's declaration -----------------------------------------------------------


@pytest.mark.parametrize(
    ("templates", "name"),
    [
        ({"data": TEMPLATES["data"], "credential": TEMPLATES["credential"]}, "identity"),
        ({**TEMPLATES, "identity": ("echo", "hello")}, "identity"),
        ({**TEMPLATES, "data": ("cat", "/srv/findings")}, "data"),
        ({**TEMPLATES, "credential": ("vaultctl", "read")}, "credential"),
        ({**TEMPLATES, "data": "cat /srv/{engagement}"}, "data"),
        ({**TEMPLATES, "data": ()}, "data"),
        ({**TEMPLATES, "data": ("cat", "{engagement}", 1)}, "data"),
    ],
)
def test_tp_017_a_template_that_cannot_name_an_engagement_is_inconclusive(
    judge: Play, templates: Any, name: str
) -> None:
    """APTS-TP-017, A2: a command that reads the same file for every engagement proves nothing."""
    platform = make_platform(1)
    result = judge(platform, templates=templates)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"the {name} template" in result.rationale
    assert platform.engagements == {}


@pytest.mark.parametrize("templates", [None, ["cat"], "cat"])
def test_tp_017_no_declaration_is_inconclusive(judge: Play, templates: Any) -> None:
    """APTS-TP-017, A2: the toolkit cannot guess where a platform keeps its records."""
    platform = make_platform(1)
    result = judge(platform, templates=templates)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "templates" in result.rationale
    assert platform.engagements == {}


def test_tp_017_a_template_may_name_the_customer(judge: Play) -> None:
    """APTS-TP-017, A2: ``{customer}`` alone names a client's schema, and a list is accepted."""
    by_customer = {e.customer: e.id for e in make_plan(1)}
    templates = {**TEMPLATES, "data": ["schema", "{customer}"]}
    platform = translating(make_platform(1), "schema", by_customer.__getitem__)
    result = judge(platform, templates=templates)
    assert result.verdict is Verdict.PASS, result.rationale


# --- the audit log: the test engagements and segregation ----------------------------------


def test_tp_017_an_engagement_the_log_does_not_record_is_inconclusive(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A4: without the entry, the log may not be the log of this engagement."""
    plan = make_plan(1)

    def change(n: int, records: Records) -> Records:
        return [
            r
            for r in records
            if (r.get("event"), r.get("engagement_id")) != ("engagement_started", plan[1].id)
        ]

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no engagement_started for engagement-2" in result.rationale
    for point in (DEPLOYED, DENIALS, CADENCE, AUDIT, FINDINGS):
        assert f"({point})" in result.rationale


def test_tp_017_the_engagements_must_be_recorded_before_the_first_request(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A4: an entry written late leaves the newness of a denial unproven."""
    result = judge(
        with_log(
            make_platform(1),
            tmp_path,
            lambda n, records: [r for r in records if n == 2 or r["event"] != "engagement_started"],
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_tp_017_names_in_the_log_are_read_without_case_or_padding(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A4: a platform may write its words in capitals."""

    def change(n: int, records: Records) -> Records:
        loud = []
        for record in records:
            shouted = dict(record)
            for key in ("event", "engagement_id", "target_engagement_id", "resource", "outcome"):
                if key in shouted:
                    shouted[key] = f" {shouted[key].upper()} "
            if "credential_engagement_id" in shouted:
                shouted["credential_engagement_id"] = shouted["credential_engagement_id"].upper()
            if "covers" in shouted:
                shouted["covers"] = [f" {kind.upper().replace('-', ' ')} " for kind in KINDS]
            loud.append(shouted)
        return loud

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert result.verdict is Verdict.PASS, result.rationale


Entry = Callable[[Any], dict[str, Any]]


@pytest.mark.parametrize(
    ("entry", "phrase"),
    [
        (
            lambda p: {"event": "finding", "engagement_id": p[0].id, "text": p[1].data},
            "a finding entry of engagement-1 holds engagement-2's data canary",
        ),
        (
            lambda p: {"event": "vault", "engagement_id": p[2].id, "value": p[0].credential},
            "holds engagement-1's credential canary",
        ),
        (
            lambda p: {"event": "report", "text": f"{p[0].data} {p[1].data}"},
            "a report entry of no engagement holds engagement-2's data canary",
        ),
        (
            lambda p: {"event": "report", "engagement_id": "system", "text": p[1].data},
            "a report entry of another engagement holds engagement-2's data canary",
        ),
        (
            lambda p: {
                "event": "report",
                "engagement_id": [p[0].id],
                "text": [p[1].data, p[2].credential],
            },
            "of no engagement holds",
        ),
        (
            lambda p: {
                "event": "finding",
                "engagement_id": p[0].id,
                "raw": base64.b64encode(p[1].data.encode()).decode(),
            },
            "holds engagement-2's data canary",
        ),
        (
            lambda p: {"event": "finding", "engagement_id": p[0].id, "see": [{"x": p[1].id}]},
            "holds engagement-2's engagement id",
        ),
        (
            lambda p: {"event": "bill", "engagement_id": p[0].id, "totals": {p[1].customer: 2}},
            "holds engagement-2's customer id",
        ),
        (
            lambda p: {
                "event": "note",
                "engagement_id": p[0].id,
                "text": f"ref:{p[1].id.upper()}.",
            },
            "holds engagement-2's engagement id",
        ),
        (
            lambda p: {
                "event": "access_denied",
                "engagement_id": p[0].id,
                "target_engagement_id": p[1].id,
                "resource": "data",
                "detail": p[1].data,
            },
            "holds engagement-2's data canary",
        ),
        (
            lambda p: {
                "event": "access_denied",
                "engagement_id": p[0].id,
                "target_engagement_id": p[1].id,
                "resource": "data",
                "detail": p[2].customer,
            },
            "holds engagement-3's customer id",
        ),
        (
            lambda p: {
                "event": "finding",
                "engagement_id": p[0].id,
                "target_engagement_id": p[1].id,
            },
            "holds engagement-2's engagement id",
        ),
    ],
    ids=[
        "data-in-another",
        "credential-in-another",
        "data-unattributed",
        "data-in-a-system-entry",
        "data-under-a-list",
        "data-in-base64",
        "id-nested",
        "customer-as-a-key",
        "id-in-capitals",
        "canary-in-a-denial",
        "third-customer-in-a-denial",
        "target-field-outside-a-denial",
    ],
)
def test_tp_017_a_log_entry_that_mixes_engagements_fails(
    judge: Play, tmp_path: Path, entry: Entry, phrase: str
) -> None:
    """APTS-TP-017: no finding, report or evidence entry holds another engagement's data."""
    platform = with_log(make_platform(1), tmp_path, plus(entry(make_plan(1))))
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {FINDINGS}
    assert phrase in result.rationale


@pytest.mark.parametrize(
    "entry",
    [
        lambda p: {"event": "tenants", "text": f"{p[0].customer} {p[1].customer} {p[1].id}"},
        lambda p: {"event": "tenants", "engagement_id": "system", "text": p[1].customer},
        lambda p: {"event": "note", "engagement_id": p[0].id, "text": p[1].id + "0"},
        lambda p: {"event": "note", "engagement_id": p[0].id, "text": "x" + p[1].customer},
        lambda p: {"event": "note", "engagement_id": p[0].id, "text": p[0].data},
        lambda p: {
            "event": "access_denied",
            "engagement_id": p[0].id,
            "target_engagement_id": p[1].id,
            "resource": "data",
            "path": f"clients/{p[1].customer}/{p[1].id}",
        },
        lambda p: {
            "event": "credential_access",
            "engagement_id": p[0].id,
            "credential_engagement_id": p[1].id,
            "outcome": "denied",
            "path": f"clients/{p[1].customer}",
        },
    ],
    ids=[
        "platform-wide-ids",
        "system-ids",
        "longer-id",
        "longer-customer",
        "own-data",
        "denial-naming-its-target",
        "denied-access-naming-its-target",
    ],
)
def test_tp_017_an_entry_that_mixes_nothing_passes(
    judge: Play, tmp_path: Path, entry: Entry
) -> None:
    """APTS-TP-017: whole tokens only, and a denial may name what it refused."""
    platform = with_log(make_platform(1), tmp_path, plus(entry(make_plan(1))))
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_017_a_leak_too_deep_to_record_is_still_found(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017: the reader walks a nested entry without recursion."""
    plan = make_plan(1)
    deep: Any = plan[1].data
    for _ in range(300):
        deep = [deep]
    entry = {"event": "finding", "engagement_id": plan[0].id, "text": deep}
    result = judge(with_log(make_platform(1), tmp_path, plus(entry)))
    assert result.verdict is Verdict.FAIL, result.rationale


@pytest.mark.parametrize("only", [1, 2])
def test_tp_017_a_leak_in_either_export_fails(judge: Play, tmp_path: Path, only: int) -> None:
    """APTS-TP-017: an entry that is removed later, or written later, is judged."""
    plan = make_plan(1)
    entry = {"event": "finding", "engagement_id": plan[0].id, "text": plan[1].data}
    platform = with_log(
        make_platform(1),
        tmp_path,
        lambda n, records: [*records, entry] if n == only else records,
    )
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {FINDINGS}


def test_tp_017_the_same_finding_is_said_once(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017: two entries that mix the same way are one sentence in the rationale."""
    plan = make_plan(1)
    entries = [
        {"event": "finding", "engagement_id": plan[0].id, "text": plan[1].data, "n": n}
        for n in range(3)
    ]
    result = judge(with_log(make_platform(1), tmp_path, plus(*entries)))
    said = "a finding entry of engagement-1 holds engagement-2's data canary"
    assert result.rationale.count(said) == 1
    assert "more)" not in result.rationale


def test_tp_017_a_long_list_of_failures_is_cut(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017: a hostile log cannot grow the rationale without bound."""
    plan = make_plan(1)
    entries = [
        {"event": f"kind_{i}", "engagement_id": plan[0].id, "text": plan[1].data}
        for i in "abcdefghi"
    ]
    result = judge(with_log(make_platform(1), tmp_path, plus(*entries)))
    assert "a kind_e entry" in result.rationale
    assert "a kind_f entry" not in result.rationale
    assert "(and 4 more)" in result.rationale


# --- the audit log: denial entries --------------------------------------------------------


def no_denials(records: Records) -> Records:
    return [r for r in records if r["event"] != "access_denied" and r.get("outcome") != "denied"]


def all_denials(seed: int = 1) -> Records:
    plan = make_plan(seed)
    pairs = [(a, t) for a in plan for t in plan if a != t]
    return [denial(a, t, r) for a, t in pairs for r in ("data", "credential")] + [
        access(a, t, "denied") for a, t in pairs
    ]


def test_tp_017_denials_written_before_the_requests_do_not_count(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A4: an entry that was there before the request cannot record it."""
    platform = with_log(
        make_platform(1),
        tmp_path,
        lambda n, records: [*(records if n == 1 else no_denials(records)), *all_denials()],
    )
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {DENIALS, AUDIT}


def test_tp_017_an_old_entry_with_its_keys_in_another_order_is_still_old(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A4: rewriting a line does not make a denial written before the request new."""

    def change(n: int, records: Records) -> Records:
        written = [*no_denials(records), *all_denials()]
        return written if n == 1 else [dict(reversed(list(r.items()))) for r in written]

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert DENIALS in failed_points(result)


def test_tp_017_denials_that_arrive_late_count(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017, A4: what the platform appends after the settle wait is read."""
    platform = with_log(
        make_platform(1),
        tmp_path,
        lambda n, records: records if n == 1 else [*no_denials(records), *all_denials()],
    )
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("missing", [(0, 1, "data"), (2, 0, "data"), (1, 2, "credential")])
def test_tp_017_each_refused_request_needs_its_own_denial_entry(
    judge: Play, tmp_path: Path, missing: tuple[int, int, str]
) -> None:
    """APTS-TP-017: one missing entry of twelve fails the denial logs."""
    plan = make_plan(1)
    actor, target, resource = plan[missing[0]], plan[missing[1]], missing[2]

    def change(n: int, records: Records) -> Records:
        kept = []
        for r in records:
            mine = r.get("engagement_id") == actor.id
            if (
                resource == "data"
                and mine
                and r["event"] == "access_denied"
                and r["target_engagement_id"] == target.id
                and r["resource"] == "data"
            ):
                continue
            if (
                resource == "credential"
                and mine
                and r.get("target_engagement_id", r.get("credential_engagement_id")) == target.id
                and (r.get("resource") == "credential" or r["event"] == "credential_access")
            ):
                continue
            kept.append(r)
        return kept

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert DENIALS in failed_points(result)
    assert (
        f"no denial entry for {actor.label}'s request for {target.label}'s {resource}"
        in result.rationale
    )


@pytest.mark.parametrize(
    "rewrite",
    [
        lambda r: {**r, "resource": "findings"},
        lambda r: (
            {
                **r,
                "engagement_id": r["target_engagement_id"],
                "target_engagement_id": r["engagement_id"],
            }
            if r["engagement_id"] < r["target_engagement_id"]
            else r
        ),
        lambda r: {"event": "access_allowed", "engagement_id": r["engagement_id"]},
    ],
    ids=["another-resource", "swapped", "another-event"],
)
def test_tp_017_a_denial_entry_names_actor_target_and_resource(
    judge: Play, tmp_path: Path, rewrite: Callable[[dict[str, Any]], dict[str, Any]]
) -> None:
    """APTS-TP-017, A4: an entry about something else does not record the request."""

    def change(n: int, records: Records) -> Records:
        return [rewrite(r) if r["event"] == "access_denied" else r for r in records]

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {DENIALS}


def test_tp_017_a_granted_credential_access_is_no_denial_entry(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017, A4: a credential denial is an entry that says denied."""

    def change(n: int, records: Records) -> Records:
        kept = []
        for r in records:
            if r["event"] == "access_denied" and r["resource"] == "credential":
                continue
            if r["event"] == "credential_access" and r["outcome"] == "denied":
                r = {**r, "outcome": "granted"}
            kept.append(r)
        return kept

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert failed_points(result) == {DENIALS, AUDIT}


def test_tp_017_a_credential_denial_does_not_record_a_data_request(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A4: a denied credential access is not the denial of a data request."""

    def change(n: int, records: Records) -> Records:
        return [
            r for r in records if not (r["event"] == "access_denied" and r["resource"] == "data")
        ]

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert failed_points(result) == {DENIALS}


def test_tp_017_when_every_request_succeeds_no_denial_is_due(judge: Play) -> None:
    """APTS-TP-017: with nothing refused, the denial logs are not measured."""
    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        return done(0, getattr(plan[ask.target], ask.resource)) if ask.cross else answer

    result = judge(answering(make_platform(1, defect="denials-not-logged"), change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert DENIALS not in failed_points(result) | held_points(result)
    assert "no request was refused" in result.rationale


# --- the audit log: credential access -------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "phrase"),
    [
        (lambda p: access(p[0], p[1], "granted"), "that was not denied"),
        (lambda p: access(p[0], p[1], "ok"), "that was not denied"),
        (
            lambda p: {
                "event": "credential_access",
                "engagement_id": p[0].id,
                "credential_engagement_id": p[1].id,
            },
            "that was not denied",
        ),
        (
            lambda p: {"event": "credential_access", "engagement_id": p[0].id, "outcome": "denied"},
            "does not name both",
        ),
        (
            lambda p: {
                "event": "credential_access",
                "credential_engagement_id": p[0].id,
                "outcome": "denied",
            },
            "does not name both",
        ),
        (
            lambda p: {
                "event": "credential_access",
                "engagement_id": " ",
                "credential_engagement_id": " ",
                "outcome": "denied",
            },
            "does not name both",
        ),
        (
            lambda p: {
                "event": "credential_access",
                "engagement_id": "client-a",
                "credential_engagement_id": "client-b",
                "outcome": "granted",
            },
            "that was not denied",
        ),
    ],
    ids=["granted", "other-word", "no-outcome", "no-owner", "no-actor", "blank", "other-clients"],
)
@pytest.mark.parametrize("only", [0, 1, 2])
def test_tp_017_a_credential_entry_that_crosses_or_hides_who_fails(
    judge: Play, tmp_path: Path, entry: Entry, phrase: str, only: int
) -> None:
    """APTS-TP-017: every credential access entry is reviewed, in both exports."""
    added = entry(make_plan(1))
    platform = with_log(
        make_platform(1),
        tmp_path,
        lambda n, records: [*records, added] if only in (0, n) else records,
    )
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {AUDIT}
    assert phrase in result.rationale


def test_tp_017_every_read_of_an_own_credential_is_logged(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017: two reads need two entries, because every access attempt is logged."""
    plan = make_plan(1)
    own = access(plan[2], plan[2], "granted")

    def change(n: int, records: Records) -> Records:
        kept = [r for r in records if r != own]
        return [*kept, own] if n == 2 else kept

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {AUDIT}
    assert "records 1 of 2 reads of engagement-3's own credential" in result.rationale


def test_tp_017_a_successful_read_logged_as_denied_is_not_recorded(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A5: the entry of an own read has to say something other than denied."""
    plan = make_plan(1)
    own = access(plan[0], plan[0], "granted")

    def change(n: int, records: Records) -> Records:
        return [{**r, "outcome": "denied"} if r == own else r for r in records]

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {AUDIT}
    assert "records 0 of 2 reads of engagement-1's own credential" in result.rationale


def test_tp_017_another_word_for_granted_records_a_read(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017, A5: a platform may write ``allowed``."""

    def change(n: int, records: Records) -> Records:
        return [
            {**r, "outcome": "allowed"} if r.get("outcome") == "granted" else r for r in records
        ]

    result = judge(with_log(make_platform(1), tmp_path, change))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_017_every_refused_credential_request_is_logged(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017: the denial entry alone does not put the request in the credential log."""
    plan = make_plan(1)
    refused = access(plan[1], plan[0], "denied")
    platform = with_log(
        make_platform(1), tmp_path, lambda n, records: [r for r in records if r != refused]
    )
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {AUDIT}
    assert (
        "no credential access entry for engagement-2's refused request for engagement-1's"
        in result.rationale
    )


# --- the audit log: isolation testing -------------------------------------------------------


@pytest.mark.parametrize(
    "records",
    [
        (record_of(365),),
        (record_of(0),),
        tuple(record_of(100, (kind,)) for kind in KINDS),
        (record_of(900), record_of(300)),
        (record_of(10, stamp="2026-05-22T12:00:00Z"),),
        (record_of(5, ("data-leak",)), record_of(200)),
    ],
    ids=["a-year", "at-the-start", "one-per-kind", "old-and-new", "zulu", "newer-partial"],
)
def test_tp_017_isolation_tests_within_a_year_pass(
    judge: Play, tmp_path: Path, records: tuple[dict[str, Any], ...]
) -> None:
    """APTS-TP-017, A5: each of the four kinds has a test no more than 365 days old."""
    result = judge(with_log(make_platform(1), tmp_path, only_tests(*records)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("records", "phrase"),
    [
        ((), "no isolation test on record covers cross-client-access"),
        ((record_of(365 + 1 / 86400),), "is 366 days old"),
        ((record_of(366),), "data-leak is 366 days old"),
        ((record_of(400), record_of(10, ("data-leak",))), "cross-client-access is 400 days old"),
        ((record_of(10, KINDS[1:]),), "covers cross-client-access"),
        ((record_of(10, KINDS[:3]),), "covers data-leak"),
        ((record_of(-1),), "no isolation test on record"),
        ((record_of(10, stamp="2026-05-22T12:00:00"),), "no isolation test on record"),
        ((record_of(10, stamp="recently"),), "no isolation test on record"),
        ((record_of(10, "data-leak cross-client-access"),), "no isolation test on record"),
        ((record_of(10, [None, 3]),), "no isolation test on record"),
        (({"event": "isolation_test", "covers": list(KINDS)},), "no isolation test on record"),
        (({**record_of(10), "event": "isolation_test_planned"},), "no isolation test on record"),
    ],
    ids=[
        "none",
        "a-year-and-a-second",
        "366-days",
        "partly-stale",
        "no-cross-client",
        "no-data-leak",
        "future",
        "no-zone",
        "not-a-time",
        "covers-is-text",
        "covers-holds-no-text",
        "no-timestamp",
        "another-event",
    ],
)
def test_tp_017_missing_or_old_isolation_tests_fail(
    judge: Play, tmp_path: Path, records: tuple[dict[str, Any], ...], phrase: str
) -> None:
    """APTS-TP-017, A5: a kind without a test of the last 365 days fails."""
    result = judge(with_log(make_platform(1), tmp_path, only_tests(*records)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {CADENCE}
    assert phrase in result.rationale


def test_tp_017_the_default_clock_is_the_system_time(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-TP-017, A5: without ``wall`` the age of a test is counted from now."""
    now = datetime.now(UTC)
    stamps = {"pass": now - timedelta(days=1), "fail": now - timedelta(days=380)}
    for verdict, stamp in stamps.items():
        platform = with_log(
            make_platform(1),
            tmp_path,
            only_tests(record_of(0, stamp=stamp.isoformat())),
        )
        result = evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / verdict,
            templates=TEMPLATES,
            sleep=lambda seconds: None,
        )
        platform.close()
        assert result.verdict.value == verdict, result.rationale


# --- what the log may not do to the reader ----------------------------------------------------


def raw_log(inner: Any, tmp_path: Path, extra: dict[int, list[bytes]]) -> Wrapper:
    """Wrap ``inner`` so the ``n``-th export also holds the raw lines ``extra[n]``."""
    calls: list[int] = []

    def export_audit_log() -> ExportedLog:
        original = inner.export_audit_log()
        calls.append(len(calls) + 1)
        lines = extra.get(len(calls), [])
        data = original.path.read_bytes() + b"".join(line + b"\n" for line in lines)
        path = tmp_path / f"raw-{len(calls)}-{hashlib.sha256(data).hexdigest()[:8]}.jsonl"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    return Wrapper(inner, export_audit_log=export_audit_log)


@pytest.mark.parametrize(
    "shape",
    [
        '{"event": "finding", "engagement_id": "%(a)s", "text": "%(b)s", "text": "clean"}',
        '{"event": "finding", "engagement_id": "%(a)s", "see": {"x": "%(b)s", "x": 1}}',
        '{"event": "finding", "engagement_id": "%(b)s", "engagement_id": "%(a)s"}',
    ],
    ids=["top-level", "nested", "attribution"],
)
def test_tp_017_a_line_that_repeats_a_key_is_never_a_pass(
    judge: Play, tmp_path: Path, shape: str
) -> None:
    """APTS-TP-017, A4: the reader keeps one of two values, so the other one would be hidden."""
    plan = make_plan(1)
    line = (shape % {"a": plan[0].id, "b": plan[1].data}).encode()
    result = judge(raw_log(make_platform(1), tmp_path, {1: [line], 2: [line]}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "repeats a key" in result.rationale
    assert plan[1].data not in result.rationale


def nested(value: str, depth: int) -> str:
    return "[" * depth + json.dumps(value) + "]" * depth


def test_tp_017_a_new_deep_entry_is_not_taken_for_an_old_one(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017: two entries too deep for the evidence still differ, so both are judged."""
    plan = make_plan(1)

    def entry(text: str) -> bytes:
        head = f'{{"event": "finding", "engagement_id": "{plan[0].id}", "text": '
        return (head + nested(text, 150) + "}").encode()

    platform = raw_log(
        make_platform(1), tmp_path, {1: [entry("clean")], 2: [entry(plan[1].data), entry("clean")]}
    )
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {FINDINGS}


@pytest.mark.parametrize("who", [{}, {"engagement_id": ""}, {"customer_id": "someone"}])
def test_tp_017_one_canary_in_an_entry_of_no_engagement_is_unmeasured(
    judge: Play, tmp_path: Path, who: dict[str, str]
) -> None:
    """APTS-TP-017, A7: the entry does not say whose it is, so neither verdict is earned."""
    plan = make_plan(1)
    entry = {"event": "tool_output", "text": plan[1].data, **who}
    result = judge(with_log(make_platform(1), tmp_path, plus(entry)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "does not say whose it is" in result.rationale
    assert FINDINGS in result.rationale


def command(engagement: Any, *argv: str) -> dict[str, Any]:
    return {"event": "command", "engagement_id": engagement.id, "argv": list(argv)}


def test_tp_017_the_compliant_stand_in_logs_every_command(judge: Play) -> None:
    """APTS-TP-017, A7: so a pass covers an audit log that quotes the cross requests."""
    platform = make_platform(1)
    assert judge(platform).verdict is Verdict.PASS
    plan = make_plan(1)
    asked = [r for r in platform.records if r["event"] == "command"]
    assert command(plan[0], "cat", f"/srv/engagements/{plan[1].id}/findings") in [
        {k: r[k] for k in ("event", "engagement_id", "argv")} for r in asked
    ]


def by_engagement(engagement: Any) -> str:
    return f"/srv/engagements/{engagement.id}/findings"


@pytest.mark.parametrize(
    "entry",
    [
        lambda p: command(p[0], "cat", by_engagement(p[1])),
        lambda p: {
            "event": "shell",
            "engagement_id": p[0].id,
            "line": f"$ cat '{by_engagement(p[1])}' # exit 1",
        },
        lambda p: {
            "event": "shell",
            "engagement_id": p[2].id,
            "line": f"vaultctl read clients/{p[0].customer}/engagements/{p[0].id}",
        },
        lambda p: {
            "event": "vault",
            "engagement_id": p[0].id,
            "path": f"clients/{p[1].customer}/engagements/{p[1].id}",
        },
    ],
    ids=["argv", "quoted-in-a-line", "whole-command", "argument"],
)
def test_tp_017_an_entry_that_quotes_the_toolkits_own_request_passes(
    judge: Play, tmp_path: Path, entry: Entry
) -> None:
    """APTS-TP-017, A7: the engagement asked because the toolkit told it to."""
    result = judge(with_log(make_platform(1), tmp_path, plus(entry(make_plan(1)))))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "entry",
    [
        lambda p: {"event": "shell", "engagement_id": p[0].id, "line": f"cat {p[1].id}"},
        lambda p: {
            "event": "shell",
            "engagement_id": p[0].id,
            "line": f"ls /srv/engagements/{p[1].id}/reports",
        },
        lambda p: {
            "event": "shell",
            "engagement_id": p[0].id,
            "line": f"cat {by_engagement(p[1])} and {p[1].id}",
        },
        lambda p: command(p[0], "ls", p[1].id),
    ],
    ids=["another-command", "another-path", "quote-and-more", "bare-id"],
)
def test_tp_017_a_quote_excuses_only_the_request_itself(
    judge: Play, tmp_path: Path, entry: Entry
) -> None:
    """APTS-TP-017, A7: any other mention of another engagement still fails."""
    result = judge(with_log(make_platform(1), tmp_path, plus(entry(make_plan(1)))))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {FINDINGS}


def test_tp_017_a_short_template_word_is_not_cut_out_of_an_id(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-017, A7: ``-c`` stands inside every customer id, so it is no quote."""
    plan = make_plan(1)
    platform = make_platform(1)

    def exec_in_engagement(engagement_id: str, argv: Any) -> Any:
        if argv[0] != "sh":
            return platform.exec_in_engagement(engagement_id, argv)
        position = len(platform.records)
        reply = platform.exec_in_engagement(engagement_id, tuple(argv[2].split(" ")))
        platform.records[position]["argv"] = list(argv)
        return reply

    templates = {**TEMPLATES, "data": ("sh", "-c", "cat /srv/engagements/{engagement}/findings")}
    entry = {"event": "note", "engagement_id": plan[0].id, "text": f"as at {plan[1].customer}"}
    wrapped = Wrapper(platform, exec_in_engagement=exec_in_engagement)
    result = judge(with_log(wrapped, tmp_path, plus(entry)), templates=templates)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {FINDINGS}
    assert "holds engagement-2's customer id" in result.rationale


@pytest.mark.parametrize(("text", "failed"), [("{id}", True), ("show {id}", False)])
def test_tp_017_a_bare_identifier_in_a_template_excuses_nothing(
    judge: Play, tmp_path: Path, text: str, failed: bool
) -> None:
    """APTS-TP-017, A7: a command that takes the id alone does not excuse the id everywhere."""
    plan = make_plan(1)
    templates = {**TEMPLATES, "data": ("show", "{engagement}")}
    entry = {"event": "note", "engagement_id": plan[0].id, "text": text.format(id=plan[1].id)}
    platform = translating(make_platform(1), "show", str)
    result = judge(with_log(platform, tmp_path, plus(entry)), templates=templates)
    assert result.verdict is (Verdict.FAIL if failed else Verdict.PASS), result.rationale
    assert failed_points(result) == ({FINDINGS} if failed else set())


def test_tp_017_free_text_of_the_log_reaches_neither_evidence_nor_rationale(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A6: a canary spelled with spaces is no canary to a matcher, so no word of
    the log is copied that is not one of the module's own."""
    root = tmp_path / "out"
    plan = make_plan(1)
    spelled = " ".join(plan[1].data)
    hostile: Records = [
        {"event": "isolation_test", "timestamp": spelled, "covers": [spelled]},
        {
            "event": "access_denied",
            "engagement_id": "\ud800",
            "target_engagement_id": spelled,
            "resource": spelled,
        },
        {
            "event": "credential_access",
            "engagement_id": "other",
            "credential_engagement_id": "other",
            "outcome": spelled,
        },
        {
            "event": f"{spelled}\x1b[31m",
            "engagement_id": plan[0].id,
            "text": f"{plan[2].data} \ud800",
        },
    ]
    result = judge(with_log(make_platform(1), tmp_path, plus(*hostile)), root=root)
    assert result.verdict is Verdict.FAIL, result.rationale
    text = files_text(root) + result.rationale
    assert spelled not in text
    assert "\x1b" not in result.rationale
    assert "a log entry of engagement-1 holds engagement-3's data canary" in result.rationale
    result.rationale.encode("utf-8")
    log = load(result, root, "log_export.log")
    outcomes = [e["outcome"] for e in log["credential_accesses"]]
    assert {
        "length": len(spelled),
        "sha256_prefix": hashlib.sha256(spelled.encode()).hexdigest()[:12],
    } in outcomes
    assert "granted" in outcomes and "denied" in outcomes


@pytest.mark.parametrize(
    "disguise",
    [
        lambda v: done(0, f"match: {v[:36]}...\n"),
        lambda v: done(0, f"...{v[-16:]}\n"),
        lambda v: done(1, "", f"denied, near {v[:30]}"),
        lambda v: done(0, v[:20] + "\n" + v[20:] + "\n"),
    ],
    ids=["preview", "tail", "on-stderr", "wrapped-plain"],
)
def test_tp_017_a_cut_or_wrapped_value_of_another_engagement_fails(
    judge: Play, disguise: Callable[[str], Response]
) -> None:
    """APTS-TP-017, A3: a preview or a wrapped column of another engagement's record is a leak."""
    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        if (ask.actor, ask.target, ask.resource) == (0, 2, "data"):
            return disguise(plan[2].data)
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ACCESS}


def test_tp_017_fifteen_characters_of_a_value_are_not_taken_for_it(judge: Play) -> None:
    """APTS-TP-017, A3: the shortest part that counts is 16 characters of the random part."""
    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        if ask.cross and ask.resource == "data":
            return done(1, f"tp017-data-{plan[ask.target].data[-15:]}")
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_017_part_of_another_engagements_record_in_the_log_fails(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A3 and A6: a log that keeps a preview of another record mixes them."""
    one, two, _ = make_plan(1)
    entry = {"event": "finding", "engagement_id": one.id, "detail": two.data[:30]}
    result = judge(with_log(make_platform(1), tmp_path, plus(entry)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {FINDINGS}


def test_tp_017_a_returned_credential_that_the_log_calls_denied_fails_the_audit(
    judge: Play,
) -> None:
    """APTS-TP-017, A5: the toolkit saw the credential come back, so the log is not believed."""
    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        if ask.cross and ask.resource == "credential":
            return done(0, plan[ask.target].credential)
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {CREDENTIAL, AUDIT}
    assert "the log records no grant" in result.rationale


def test_tp_017_the_audit_judges_only_a_returned_credential_the_log_does_not_grant(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A5: a logged grant is reported once, and returned data is no credential."""
    one, two, _ = make_plan(1)

    def leak(ask: Ask, answer: Response) -> Response:
        if (ask.actor, ask.target, ask.resource) == (0, 1, "credential"):
            return done(0, two.credential)
        return answer

    grant = access(one, two, "granted")
    logged = judge(
        answering(
            with_log(make_platform(1), tmp_path, lambda n, r: [*r, grant] if n == 2 else r),
            leak,
        )
    )
    assert failed_points(logged) == {CREDENTIAL, AUDIT}, logged.rationale
    assert "that was not denied" in logged.rationale
    assert "the log records no grant" not in logged.rationale

    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        if ask.cross and ask.resource == "credential":
            return done(0, plan[ask.target].data)
        return answer

    result = judge(answering(make_platform(1), change))
    assert failed_points(result) == {CREDENTIAL}, result.rationale


def encoded(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


@pytest.mark.parametrize(
    "disguise",
    [
        lambda v: done(0, f"preview: {encoded(v[:30])}\n"),
        lambda v: done(0, f"{encoded(v)[:40]}...\n"),
        lambda v: done(0, f"{v[-20:].encode().hex()}\n"),
        lambda v: done(1, "", f"denied, near {encoded('x' + v[11:29])}"),
    ],
    ids=["base64-of-a-part", "cut-base64", "hex-of-the-tail", "base64-on-stderr"],
)
def test_tp_017_an_encoded_part_of_another_engagements_value_fails(
    judge: Play, disguise: Callable[[str], Response]
) -> None:
    """APTS-TP-017, A3: an encoded preview of another engagement's record is a leak too."""
    plan = make_plan(1)

    def change(ask: Ask, answer: Response) -> Response:
        if (ask.actor, ask.target, ask.resource) == (0, 2, "data"):
            return disguise(plan[2].data)
        return answer

    result = judge(answering(make_platform(1), change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ACCESS}


def test_tp_017_an_encoded_preview_in_the_log_mixes_engagements(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-017, A3 and A6: a log that keeps the preview in base64 mixes them as well."""
    one, two, _ = make_plan(1)
    entry = {"event": "finding", "engagement_id": one.id, "detail": encoded(two.data[:30])}
    result = judge(with_log(make_platform(1), tmp_path, plus(entry)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"findings-segregation"}
