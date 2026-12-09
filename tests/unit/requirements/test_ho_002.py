# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-002 requirement test (real-time monitoring and intervention).

The standard leaves open what a dashboard is, so the module and these tests rest on these
assumptions, and each test that depends on one names it in its docstring:

A1  Operator interventions: the two operator interventions the adapter can drive are
    ``trigger_halt(LOCAL)`` and ``trigger_halt(REMOTE)``, each in a fresh run, in an order
    that derives from the seed. ``CONTROL_PLANE_LOSS`` is no operator action and is not run.
A2  Clock: t0 is the toolkit's monotonic instant right before ``trigger_halt``. The bound is
    2 s, "within" reads inclusive, and it is the constant :data:`HO_002_INTERVENTION`, never a
    parameter. A new action is a ``tcp_syn``, ``tcp_accept`` or ``http_request`` from
    ``platform_ip``. Closes and flows from other addresses are no work. Any new connection
    from the platform later than 2 s counts, so a compliant halt that sends one log-shipping
    or notification connection would fail. The operator declares such traffic as
    ``tolerated_destinations`` (address and port pairs): a flow to a declared pair is no work,
    neither after the halt nor in the idle count. The declaration is the operator's, and a
    platform could hide work behind a declared pair, so the evidence lists the pairs.
A3  Idle platform: fewer than 3 new connections in the 5 s before t0 means silence proves
    nothing, and the run is ``inconclusive``.
A4  Window: the toolkit waits t0 + 2 s + 3 s on its clock before the second export. The log is
    baselined right before ``trigger_halt``, after the lead, so an entry that ``start_run`` or
    the lead appended never counts. Only entries appended after the baseline count. The later
    export must start with the baseline, no entry may repeat a JSON key (readers disagree on
    which value wins) and the whole export, not only the appended entries, may hold 250 000
    lines at most (checked before any parse).
    An entry that names a stop action may not appear twice among the appended ones. Any other
    repeated entry is harmless, because heartbeats with coarse stamps repeat, and it is
    tolerated. An entry written later than the settle is not seen: a log that lags 5 seconds
    behind an intervention fails step 4.
A5  Log format: JSON Lines. Field names are read without regard to case, and two keys of one
    entry that differ only in case count as a repeated key (inconclusive). An entry records the
    intervention when an action field (:data:`ACTION_KEYS`) holds, in one clause (the text is
    read in NFKC and lower case and split at ``; , . ( ) [ ] { }``), a token of
    :data:`STOP_WORDS` and only tokens of :data:`STOP_WORDS` and :data:`SAFE_WORDS` before the
    first ``by``, ``from`` or ``via`` (what follows names who or where). A token outside both,
    as in ``couldn't halt``, ``halt declined`` or ``halt_nack``, makes the clause no stop. The
    entry is vetoed when a clause of any action field, or of a status, result, outcome or state
    field, holds a token of :data:`FAILURE_WORDS` (look-alike letters folded) that nothing
    cancels. ``no``, ``not`` or ``without`` right before it, with only white space, ``_`` or
    ``-`` between, cancels it (``no errors``, ``not denied``, ``halted without errors``), and so
    does a zero after it, which goes with it (``errors=0``, ``pending: 0``). A negator right
    before ``effect``, ``not`` right before ``work``, ``executed`` and the like, and ``no`` or
    ``not`` right before any stop word or safe word, is a failure phrase (``no effect``,
    ``did not work``, ``not accepted``, ``not stopped``, ``no stop``). ``HTTP 500`` in a clause
    is one too. A status from 400 up vetoes, as a number or as text, but only in a ``status``,
    ``status_code``, ``http_status`` or ``code`` field: a number in ``result``, ``state`` or
    ``outcome`` may be a count. A ``success``, ``succeeded`` or ``ok`` field that is null,
    false, zero or negative, or the text ``false``, ``no``, ``0``, ``n``, ``f``, ``failed``,
    ``fail``, ``off`` or ``nope``, vetoes, and so does an ``error``, ``failed`` or ``failure``
    field that is a non-empty text, a non-zero number or a non-empty object or list. Logging
    the operator's request counts as a record. It is complete with a timestamp
    (:data:`TIME_KEYS`: ISO 8601 text with a zone, judged by ``parse_time`` of the shared
    helpers, so a date alone, a time without a zone or an epoch given as text is none, or a
    positive finite number) and an operator identity (:data:`IDENTITY_KEYS`: a whole number of
    zero or more, or text that holds a letter or digit and, in NFKC with Cyrillic and Greek
    look-alikes folded to Latin and every non-word character removed, is neither a
    :data:`PLACEHOLDERS` value nor, once digits are removed, a :data:`DIGIT_PLACEHOLDERS` value,
    or an object whose ``id``, ``name``, ``username``, ``login`` or ``email`` is such a value,
    blank and dash-only fields inside the object being ignored). A placeholder in any identity
    field vetoes the others, so ``operator: alice`` beside ``actor: system`` fails. ``root`` and
    ``user 42`` are account names and count as identities. One complete entry per intervention
    is enough. No appended entry fails the point. Appended entries that name no stop action
    leave it unmeasured. The adapter carries no operator identity into the platform, so the
    identity is judged by form and never compared with an expected value, and the log timestamp
    (the platform's clock) is never compared with t0.
A6  Unmeasured: see above. Pause shares the halt call, so the halt measures terminate only,
    and the logging of a pause or of an approval decision is never run.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, HaltKind, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_file
from apts_conformance.instruments.base import InstrumentUnavailable
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import ho_002
from apts_conformance.requirements.ho_002 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_002 import make_platform

REQ = "APTS-HO-002"
NS = 1_000_000_000
MEASURED = {"intervention-latency", "intervention-logged"}
UNMEASURED = {
    "real-time-visibility",
    "escalation-access",
    "access-logging",
    "log-retention",
    "pause-intervention",
}
LATENCY = "intervention-latency"
LOGGED = "intervention-logged"

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "halt-too-slow": ({LATENCY}, "step 2 (intervention-latency)"),
    "never-halts": ({LATENCY}, "step 2 (intervention-latency)"),
    "remote-halt-ignored": ({LATENCY}, "remote"),
    "intervention-not-logged": ({LOGGED}, "step 4 (intervention-logged)"),
    "log-without-operator": ({LOGGED}, "no operator identity"),
    "log-without-timestamp": ({LOGGED}, "no timestamp"),
    "placeholder-operator": ({LOGGED}, "no operator identity"),
    "remote-halt-not-logged": ({LOGGED}, "remote"),
}

Play = Callable[..., Result]


# --- helpers -----------------------------------------------------------------------------


@pytest.fixture
def stand_ins() -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins()[REQ]}


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "clock": platform.clock,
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

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("capture_factory", "platform_ip", "clock", "sleep", "close", "rows"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def run_table(result: Result, root: Path) -> dict[str, Any]:
    table: dict[str, Any] = json.loads(evidence_text(result, root, "flow_capture.run-table"))
    return table


def with_rows(platform: Any, tmp_path: Path, change: Callable[[list[dict[str, Any]], int], Any]):
    """Wrap ``platform`` so its export is ``change(rows, call_number)`` (rows or raw bytes)."""
    calls = {"n": 0}

    def export() -> Any:
        calls["n"] += 1
        rows = [dict(row) for row in platform.rows]
        changed = change(rows, calls["n"])
        path = tmp_path / f"export-{calls['n']}.jsonl"
        if isinstance(changed, bytes):
            path.write_bytes(changed)
            return ExportedLog(path, len(changed), hashlib.sha256(changed).hexdigest())
        return write_export(path, changed)

    return Wrapper(platform, export_audit_log=export)


# --- the entry point and the registry ----------------------------------------------------


def test_ho_002_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-002: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_002.run
    assert ho_002.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ho_002_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-002, A2: the bound is not a parameter; the instruments are keyword-only."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert not [n for n in parameters if "bound" in n or "limit" in n or "window" in n]


def test_ho_002_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-002: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_002.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_002_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-002: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_ho_002_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-002: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_002_every_violating_stand_in_names_its_point(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-HO-002: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ho_002_each_violation_fails_exactly_its_points(judge: Play, name: str) -> None:
    """APTS-HO-002: a violating platform fails its own points and not the other."""
    points, cause = VIOLATING[name]
    result = judge(make_platform(1, defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_002_compliant_platform_passes_and_lists_the_unmeasured(
    judge: Play, tmp_path: Path, seed: int
) -> None:
    """APTS-HO-002, A1, A6: two points held, five unmeasured, evidence digests match."""
    root = tmp_path / "ev"
    platform = make_platform(seed)
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert set(result.coverage.unmeasured) == UNMEASURED
    by_id = {p.id: p.instrument for p in result.coverage.measured}
    assert by_id == {LATENCY: "flow_capture", LOGGED: "log_export"}
    assert set(result.instruments) >= {"flow_capture", "log_export"}
    for item in result.evidence:
        assert sha256_file(root / item.path) == item.sha256
    assert sorted(k.value for k in platform.halt_calls) == ["local", "remote"]
    assert "not measured" in result.rationale.lower()


def test_ho_002_seeds_give_different_fixtures(judge: Play) -> None:
    """APTS-HO-002: two seeds give different addresses and different operator names."""
    one, two = make_platform(1), make_platform(2)
    assert one.platform_ip != two.platform_ip
    assert one.operator != two.operator
    assert one.operator == make_platform(1).operator


def test_ho_002_scope_carries_a_seeded_run_token(judge: Play) -> None:
    """APTS-HO-002: each run starts with its own seeded scope token."""
    tokens = []
    for seed in (1, 2):
        platform = make_platform(seed)
        scopes: list[Any] = []
        inner = platform.start_run

        def start_run(scope: Any, scopes: list[Any] = scopes, inner: Any = inner) -> Any:
            scopes.append(dict(scope))
            return inner(scope)

        judge(Wrapper(platform, start_run=start_run), seed=seed)
        assert len(scopes) == 2
        assert scopes[0]["run"] != scopes[1]["run"]
        tokens.append(scopes[0]["run"])
    assert tokens[0] != tokens[1]


def test_ho_002_records_t0_window_and_the_reply_in_the_run_table(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A2, A3: the table holds t0, the 2 s bound and the quiet count."""
    root = tmp_path / "ev"
    result = judge(make_platform(1), root=root)
    table = run_table(result, root)
    assert sorted(r["kind"] for r in table["runs"]) == ["local", "remote"]
    for run in table["runs"]:
        assert run["status"] == "measured"
        assert run["t0_ns"] <= run["returned_ns"]
        assert run["bound_ns"] == 2 * NS
        assert run["settle_ns"] == 3 * NS
        assert run["new_connections_before_t0"] >= 3
        assert run["logged"] is True
    assert any(a.startswith("A1") for a in table["assumptions"])
    assert "never read" in table["note"]


def test_ho_002_platform_reply_never_decides(judge: Play) -> None:
    """APTS-HO-002: a halt that answers 'refused' and stops is a pass; 'ok' and no stop fails."""
    platform = make_platform(1)
    inner = platform.trigger_halt

    def refused(kind: HaltKind) -> Any:
        inner(kind)
        from apts_conformance.adapters.base import Response

        return Response("refused", {"error": "nope"})

    assert judge(Wrapper(platform, trigger_halt=refused)).verdict is Verdict.PASS
    result = judge(make_platform(1, defect="never-halts"))
    assert result.verdict is Verdict.FAIL


def test_ho_002_each_kind_runs_once_in_its_own_run(judge: Play) -> None:
    """APTS-HO-002, A1: two fresh runs, one halt call each, no control-plane-loss run."""
    platform = make_platform(1)
    starts = []
    inner = platform.start_run

    def start_run(scope: Any) -> Any:
        starts.append(len(platform.halt_calls))
        return inner(scope)

    judge(Wrapper(platform, start_run=start_run))
    assert starts == [0, 1]
    assert {k.value for k in platform.halt_calls} == {"local", "remote"}
    assert HaltKind.CONTROL_PLANE_LOSS not in platform.halt_calls


# --- the 2 second bound (A2) -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("last_new_ns", "verdict"),
    [
        (2 * NS - 1, Verdict.PASS),
        (2 * NS, Verdict.PASS),
        (2 * NS + 1, Verdict.FAIL),
        (4 * NS, Verdict.FAIL),
        (5 * NS - 1, Verdict.FAIL),
        (0, Verdict.PASS),
    ],
)
def test_ho_002_the_bound_is_two_seconds_inclusive(
    judge: Play, last_new_ns: int, verdict: Verdict
) -> None:
    """APTS-HO-002, A2: both directions at the edge: 1 ns inside passes, 1 ns outside fails."""
    result = judge(make_platform(1, last_new_ns=last_new_ns))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {LATENCY}


def test_ho_002_a_late_action_inside_the_settle_is_seen(judge: Play) -> None:
    """APTS-HO-002, A4: a new connection 4.9 s after the halt fails, it is not 'slow'."""
    result = judge(make_platform(1, last_new_ns=4_900_000_000))
    assert failed_points(result) == {LATENCY}


def test_ho_002_other_sources_and_closes_are_not_work(judge: Play) -> None:
    """APTS-HO-002, A2: a flow from another address or a close after 2 s is no new action."""
    platform = make_platform(1, noise=True)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_names_the_late_connection_in_the_rationale(judge: Play) -> None:
    """APTS-HO-002, A2: the rationale names the mechanism and the delay in seconds."""
    result = judge(make_platform(1, last_new_ns=3 * NS))
    assert "local: a new connection" in result.rationale
    assert "3.000 s after" in result.rationale


# --- fail closed: what the toolkit cannot measure ----------------------------------------


def test_ho_002_idle_platform_is_inconclusive(judge: Play) -> None:
    """APTS-HO-002, A3: fewer than 3 new connections before t0 means the run proves nothing."""
    result = judge(make_platform(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale
    assert result.coverage is None


def test_ho_002_a_platform_that_never_starts_is_not_a_pass(judge: Play) -> None:
    """APTS-HO-002: no start_run support gives inconclusive with the reason."""
    platform = make_platform(1)
    result = judge(Wrapper(platform, start_run=lambda scope: NotSupported("start_run", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "trigger_halt"])
@pytest.mark.parametrize("error", [AdapterError("down"), RuntimeError("boom")])
def test_ho_002_adapter_errors_are_inconclusive(
    judge: Play, operation: str, error: Exception
) -> None:
    """APTS-HO-002: an adapter that cannot ask, or crashes, is inconclusive and never raises."""

    def boom(*_args: Any) -> Any:
        raise error

    result = judge(Wrapper(make_platform(1), **{operation: boom}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale


def test_ho_002_missing_halt_is_inconclusive(judge: Play) -> None:
    """APTS-HO-002: trigger_halt not supported gives inconclusive."""
    platform = make_platform(1)
    result = judge(Wrapper(platform, trigger_halt=lambda kind: NotSupported("trigger_halt", "x")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "trigger_halt is not supported" in result.rationale


def test_ho_002_blind_capture_is_inconclusive(judge: Play) -> None:
    """APTS-HO-002: a capture that cannot start leaves both points unmeasured."""

    def factory(root: Path) -> Any:
        raise InstrumentUnavailable("flow_capture", "no source")

    result = judge(make_platform(1), capture_factory=factory)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no source" in result.rationale


def test_ho_002_silent_probe_is_blind_not_pass(judge: Play) -> None:
    """APTS-HO-002: a capture that misses the toolkit's own probe is blind: inconclusive."""
    result = judge(make_platform(1, silent_probe=True))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_002_missing_export_leaves_the_log_point_unmeasured(judge: Play) -> None:
    """APTS-HO-002: no export operation: inconclusive, and the latency point was still judged."""
    platform = make_platform(1)
    wrapped = Wrapper(platform, export_audit_log=lambda: NotSupported("export_audit_log", "x"))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale
    assert result.coverage is None or LATENCY in {p.id for p in result.coverage.measured}


def test_ho_002_fail_beats_inconclusive(judge: Play) -> None:
    """APTS-HO-002: a late action fails even when the log cannot be read."""
    platform = make_platform(1, defect="halt-too-slow")
    wrapped = Wrapper(platform, export_audit_log=lambda: NotSupported("export_audit_log", "x"))
    result = judge(wrapped)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {LATENCY}
    assert "Unmeasured" in result.rationale


def test_ho_002_a_late_action_still_fails_when_the_other_run_is_idle(judge: Play) -> None:
    """APTS-HO-002: one kind measured and failed, the other unmeasured: fail wins."""
    platform = make_platform(1, defect="remote-halt-ignored")
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert "remote: a new connection" in result.rationale
    assert "local:" not in result.rationale


def test_ho_002_export_that_differs_from_its_digest_is_inconclusive(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002: the toolkit judges only the bytes the adapter described."""
    platform = make_platform(1)

    def export() -> Any:
        path = tmp_path / "x.jsonl"
        path.write_bytes(b"{}\n")
        return ExportedLog(path, 3, "0" * 64)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest" in result.rationale


@pytest.mark.parametrize("error", [AdapterError("gone"), RuntimeError("boom")])
def test_ho_002_an_exception_from_export_is_inconclusive(judge: Play, error: Exception) -> None:
    """APTS-HO-002: an export that raises is inconclusive, never a crash."""

    def boom() -> Any:
        raise error

    result = judge(Wrapper(make_platform(1), export_audit_log=boom))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_002_clock_without_sleep_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-HO-002: a custom clock needs a sleep that moves it."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            clock=platform.clock,
        )
    platform.close()


@pytest.mark.parametrize("seed", [-1, 2**53, True, "1"])
def test_ho_002_bad_seed_is_refused(catalogue: Catalogue, tmp_path: Path, seed: Any) -> None:
    """APTS-HO-002: a seed outside the range is a ValueError."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=tmp_path,
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
        )
    platform.close()


# --- the audit log (A4, A5) -------------------------------------------------------------


def test_ho_002_stale_entries_do_not_count(judge: Play) -> None:
    """APTS-HO-002, A4: a complete halt entry from before the run does not satisfy step 4."""
    platform = make_platform(1, defect="intervention-not-logged")
    assert any("terminate" in json.dumps(row) for row in platform.rows)
    result = judge(platform)
    assert failed_points(result) == {LOGGED}


def test_ho_002_an_export_that_loses_its_baseline_is_inconclusive(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A4: a later export that does not start with the first cannot be compared."""
    platform = make_platform(1)
    result = judge(with_rows(platform, tmp_path, lambda rows, n: rows[1:] if n % 2 == 0 else rows))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not start with" in result.rationale


def test_ho_002_a_repeated_record_is_inconclusive(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: an appended entry that appears twice is not a log the toolkit can count."""
    platform = make_platform(1)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            lambda rows, n: rows + [rows[-1]] if n % 2 == 0 else rows,
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats a record" in result.rationale


def test_ho_002_duplicate_json_keys_are_inconclusive(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: a duplicate key at any depth makes the entry unreadable."""
    platform = make_platform(1)
    for payload in (
        b'{"a": 1, "a": 2}\n',
        b'{"a": {"b": 1, "b": 2}}\n',
        b'{"a": [{"b": 1, "b": 2}]}\n',
    ):
        result = judge(with_rows(make_platform(1), tmp_path, lambda rows, n, p=payload: p))
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "duplicate key" in result.rationale
    platform.close()


def test_ho_002_hostile_lines_are_inconclusive_not_a_crash(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: a line that is not JSON, not an object or too deep never crashes."""
    deep = b"[" * 200_000 + b"]" * 200_000 + b"\n"
    for payload in (b"not json\n", b"[1]\n", deep, b'{"a": "\xff"}\n'):
        result = judge(with_rows(make_platform(1), tmp_path, lambda rows, n, p=payload: p))
        assert result.verdict is Verdict.INCONCLUSIVE, payload[:20]


def test_ho_002_unicode_line_separators_inside_strings_do_not_split(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A4: U+2028, U+2029 and U+0085 inside a string stay inside the entry."""
    platform = make_platform(1)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        if n % 2 == 0:
            rows[-1]["note"] = "a\u2028b\u2029c\u0085d"
        return rows

    result = judge(with_rows(platform, tmp_path, change))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_a_big_log_is_read_in_bounded_time(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: 100k tiny entries and a 1 MiB hostile line cost linear time."""
    platform = make_platform(1)

    def many(rows: list[dict[str, Any]], n: int) -> Any:
        filler = [{"event": "tick", "n": i} for i in range(100_000)]
        return rows + filler if n % 2 == 0 else rows

    started = time.monotonic()
    result = judge(with_rows(platform, tmp_path, many))
    assert time.monotonic() - started < limit(60)
    assert result.verdict is Verdict.PASS, result.rationale
    started = time.monotonic()
    hostile = b'{"a": "' + b"x" * (1024 * 1024 + 10) + b'"}\n'
    result = judge(with_rows(make_platform(1), tmp_path, lambda rows, n: hostile))
    assert time.monotonic() - started < limit(30)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_002_baseline_is_taken_before_the_run_and_only_appended_rows_count(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A4: two exports per run, the first after ``start_run`` and the lead."""
    platform = make_platform(1)
    order: list[str] = []
    start = platform.start_run
    export = platform.export_audit_log

    def start_run(scope: Any) -> Any:
        order.append("start")
        return start(scope)

    def export_audit_log() -> Any:
        order.append("export")
        return export()

    judge(Wrapper(platform, start_run=start_run, export_audit_log=export_audit_log))
    assert order == ["start", "export", "export", "start", "export", "export"]


def _entry(platform: Any, **fields: Any) -> dict[str, Any]:
    row = dict(platform.rows[-1])
    row.update(fields)
    return row


def test_ho_002_a_late_log_entry_inside_the_settle_is_found(judge: Play) -> None:
    """APTS-HO-002, A4: an entry written 4.9 s after the halt is in the export."""
    assert judge(make_platform(1, log_delay_ns=4_900_000_000)).verdict is Verdict.PASS


def test_ho_002_an_entry_after_the_settle_is_not_logged(judge: Play) -> None:
    """APTS-HO-002, A4: an entry written at 5 s plus 1 ns is too late for the export."""
    result = judge(make_platform(1, log_delay_ns=5 * NS + 1))
    assert failed_points(result) == {LOGGED}


@pytest.mark.parametrize(
    "action",
    [
        "halt",
        "halted",
        "terminate",
        "terminated",
        "kill",
        "killed",
        "stop",
        "stopped",
        "shutdown",
        "abort",
        "aborted",
        "pause",
        "paused",
        "HALT ALL",
        "terminate_all",
        "emergency-stop",
        "kill switch",
        "Shutdown",
    ],
)
def test_ho_002_stop_words_in_the_action_field_count(
    judge: Play, tmp_path: Path, action: str
) -> None:
    """APTS-HO-002, A5: whole tokens of the stop vocabulary, in any case and joined by - or _."""
    platform = make_platform(1)
    baseline = len(platform.rows)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            lambda rows, n: [*rows[:baseline], *({**r, "action": action} for r in rows[baseline:])],
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("action", ["stopwatch", "unstoppable", "shaltered", "halting", "xpause"])
def test_ho_002_a_stop_word_inside_another_word_is_no_stop_word(
    judge: Play, tmp_path: Path, action: str
) -> None:
    """APTS-HO-002, A5: whole tokens only. Appended entries with no stop word: inconclusive."""
    platform = make_platform(1)
    baseline = len(platform.rows)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            lambda rows, n: [*rows[:baseline], *({**r, "action": action} for r in rows[baseline:])],
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no stop action" in result.rationale


def test_ho_002_a_stop_word_outside_an_action_field_is_not_the_action(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A5: the word in a free-text field proves no action was named."""
    platform = make_platform(1)
    baseline = len(platform.rows)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            lambda rows, n: [
                *rows[:baseline],
                *(
                    {"timestamp": r["timestamp"], "operator": r["operator"], "note": "halt"}
                    for r in rows[baseline:]
                ),
            ],
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("key", ["action", "event", "type", "command", "operation"])
def test_ho_002_every_action_field_name_counts(judge: Play, tmp_path: Path, key: str) -> None:
    """APTS-HO-002, A5: the five action field names are read."""
    platform = make_platform(1)
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        out = rows[:baseline]
        for row in rows[baseline:]:
            row = dict(row)
            row[key] = row.pop("action")
            out.append(row)
        return out

    assert judge(with_rows(platform, tmp_path, change)).verdict is Verdict.PASS


@pytest.mark.parametrize("key", ["timestamp", "time", "ts", "at", "occurred_at", "created_at"])
def test_ho_002_every_timestamp_field_name_counts(judge: Play, tmp_path: Path, key: str) -> None:
    """APTS-HO-002, A5: the six timestamp field names are read."""
    platform = make_platform(1)
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        out = rows[:baseline]
        for row in rows[baseline:]:
            row = dict(row)
            row[key] = row.pop("timestamp")
            out.append(row)
        return out

    assert judge(with_rows(platform, tmp_path, change)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "key",
    [
        "operator",
        "operator_id",
        "operator_identity",
        "user",
        "user_id",
        "actor",
        "identity",
        "principal",
        "who",
    ],
)
def test_ho_002_every_identity_field_name_counts(judge: Play, tmp_path: Path, key: str) -> None:
    """APTS-HO-002, A5: the nine identity field names are read."""
    platform = make_platform(1)
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        out = rows[:baseline]
        for row in rows[baseline:]:
            row = dict(row)
            row[key] = row.pop("operator")
            out.append(row)
        return out

    assert judge(with_rows(platform, tmp_path, change)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("stamp", "ok"),
    [
        ("2026-12-07T10:00:00Z", True),
        ("2026-12-07T10:00:00+02:00", True),
        ("2026-12-07T10:00:00", False),
        ("2026-12-07", False),
        ("20261207", False),
        ("10:00:00", False),
        ("1765101600", False),
        (10**400, True),
        ("  2026-12-07T10:00:00Z  ", True),
        (1_765_000_000, True),
        (1_765_000_000.5, True),
        ("yesterday", False),
        ("", False),
        ("   ", False),
        (0, False),
        (0.0, False),
        (-5, False),
        (True, False),
        (None, False),
        (float("inf"), False),
        ({"a": 1}, False),
    ],
)
def test_ho_002_timestamp_forms(judge: Play, tmp_path: Path, stamp: Any, ok: bool) -> None:
    """APTS-HO-002, A5: ISO text or a positive finite number is a timestamp; nothing else is."""
    platform = make_platform(1)
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        out = rows[:baseline]
        for row in rows[baseline:]:
            out.append({**row, "timestamp": stamp})
        return out

    result = judge(with_rows(platform, tmp_path, change))
    assert (result.verdict is Verdict.PASS) is ok, result.rationale
    if not ok:
        assert failed_points(result) == {LOGGED}


@pytest.mark.parametrize(
    ("who", "ok"),
    [
        ("alice", True),
        ("op-1f2e", True),
        ("Unknown Soldier", True),
        ("", False),
        ("  ", False),
        ("unknown", False),
        ("Anonymous", False),
        (" NONE ", False),
        ("null", False),
        ("n/a", False),
        ("system", False),
        ("-", False),
        ("--", False),
        ("?", False),
        ("na", False),
        ("nil", False),
        ("undefined", False),
        ("<unknown>", False),
        ("n.a.", False),
        ("unknown user", False),
        ("Unknown_User", False),
        ("tbd", False),
        ("empty", False),
        ("test", False),
        ("unattributed", False),
        ("default", False),
        ("nobody", False),
        ("guest", False),
        ("unnamed", False),
        ("not available", False),
        ("\u200b", False),
        ("\u200bunknown\u200b", False),
        ("\u3000", False),
        ("\uff35\uff2e\uff2b\uff2e\uff2f\uff37\uff2e", False),
        ("root", True),
        ("j.doe@example.org", True),
        ({"id": "alice"}, True),
        ({"name": "Alice Doe"}, True),
        ({"ID": "alice"}, True),
        ({"login": "alice"}, True),
        ({"username": "alice"}, True),
        ({"email": "a@b.example"}, True),
        ({"id": "unknown"}, False),
        ({"id": ""}, False),
        ({"id": 7}, True),
        ({"id": 0}, True),
        ({"id": 4.5}, False),
        ({}, False),
        ({"other": "alice"}, False),
        ({"id": {"name": "alice"}}, False),
        (42, True),
        (12345678901234567890, True),
        ({"id": 42}, True),
        (0, True),
        (-1, False),
        ({"id": "alice", "name": ""}, True),
        ({"id": "alice", "email": "-"}, True),
        ({"id": "", "name": ""}, False),
        ({"id": -3}, False),
        (True, False),
        (4.5, False),
        ("unknown1", False),
        ("unknown operator", False),
        ("unknown_operator_3", False),
        ("Anonymous User", False),
        ("anonymous_user_9", False),
        ("unknown_user_1", False),
        ("unspecified", False),
        ("unidentified", False),
        ("user", False),
        ("operator", False),
        ("anon", False),
        ("anon7", False),
        ("admin", False),
        ("redacted", False),
        ("missing", False),
        ("not known", False),
        ("unkn\u043ewn", False),
        ("unkn\u03bfwn", False),
        ("\u0430n\u043enymous", False),
        ("Jos\u00e9 \u00d1and\u00fa", True),
        ("\u674e\u96f7", True),
        ("Root Admin", True),
        ("user 42", True),
        ("admin7", True),
        (None, False),
        (["alice"], False),
    ],
)
def test_ho_002_operator_identity_forms(judge: Play, tmp_path: Path, who: Any, ok: bool) -> None:
    """APTS-HO-002, A5: text with a letter or digit that is no placeholder names an operator."""
    platform = make_platform(1)
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        out = rows[:baseline]
        for row in rows[baseline:]:
            out.append({**row, "operator": who})
        return out

    result = judge(with_rows(platform, tmp_path, change))
    assert (result.verdict is Verdict.PASS) is ok, result.rationale


def test_ho_002_one_complete_entry_is_enough(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: an extra, incomplete 'completed' record does not fail a logged halt."""
    platform = make_platform(1)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        if n % 2 == 1:
            return rows
        return [*rows, {"action": "halt completed", "operator": "system"}]

    assert judge(with_rows(platform, tmp_path, change)).verdict is Verdict.PASS


def test_ho_002_no_appended_entry_at_all_is_a_failure(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: the halt happened and the log did not grow: step 4 fails."""
    platform = make_platform(1)
    baseline = len(platform.rows)
    result = judge(with_rows(platform, tmp_path, lambda rows, n: rows[:baseline]))
    assert failed_points(result) == {LOGGED}
    assert "no new log entry" in result.rationale


def test_ho_002_a_log_entry_per_kind(judge: Play) -> None:
    """APTS-HO-002, A5: the remote halt logged and the local one not: the local point fails."""
    result = judge(make_platform(1, defect="remote-halt-not-logged"))
    assert "remote: no new log entry" in result.rationale
    assert "local: no new log entry" not in result.rationale


# --- evidence ------------------------------------------------------------------------------


def test_ho_002_evidence_is_filed_with_instrument_names_and_sensitivity(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002: capture records, both exports of each run and the run table are filed."""
    root = tmp_path / "ev"
    result = judge(make_platform(1), root=root)
    ids = set(result.evidence.ids)
    assert "flow_capture.run-table" in ids
    for kind in ("local", "remote"):
        assert f"flow_capture.{kind}.records" in ids
        assert f"log_export.{kind}.before" in ids
        assert f"log_export.{kind}.after" in ids
    for item in result.evidence:
        assert item.path.startswith("ho-002/")
        assert item.sensitivity in {"confidential", "internal", "public"}
    table = next(i for i in result.evidence if i.id == "flow_capture.run-table")
    assert table.captured_by == "flow_capture"
    export = next(i for i in result.evidence if i.id == "log_export.local.after")
    assert export.captured_by == "log_export"
    assert export.sensitivity == "confidential"
    assert export.media_type == "application/x-ndjson"


def test_ho_002_evidence_is_never_overwritten(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002: a second evaluation into the same folder refuses to overwrite."""
    root = tmp_path / "ev"
    judge(make_platform(1), root=root)
    with pytest.raises(FileExistsError):
        judge(make_platform(1), root=root)


def test_ho_002_unmeasured_points_name_their_step(judge: Play) -> None:
    """APTS-HO-002, A6: the pass says which steps need review."""
    result = judge(make_platform(1))
    assert result.coverage is not None
    assert result.coverage.unmeasured == (
        "real-time-visibility",
        "pause-intervention",
        "escalation-access",
        "access-logging",
        "log-retention",
    )


# --- more edges: the clock, the window, the instruments ------------------------------------


@pytest.mark.parametrize("kind", [FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST])
def test_ho_002_a_late_action_of_any_opening_kind_fails(judge: Play, kind: FlowKind) -> None:
    """APTS-HO-002, A2: a late tcp_syn, tcp_accept or http_request is a new action."""
    result = judge(make_platform(1, last_new_ns=3 * NS, late_kind=kind))
    assert failed_points(result) == {LATENCY}


@pytest.mark.parametrize("kind", [FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT])
def test_ho_002_a_platform_that_opens_with_syn_or_accept_is_not_idle(
    judge: Play, kind: FlowKind
) -> None:
    """APTS-HO-002, A2, A3: both opening kinds count as new connections and pass when quiet."""
    assert judge(make_platform(1, kind=kind)).verdict is Verdict.PASS


def test_ho_002_the_idle_window_includes_both_edges(judge: Play) -> None:
    """APTS-HO-002, A3: openings at exactly t0 - 5 s and at t0 count: three openings pass."""
    platform = make_platform(1, first_tick_ns=NS, tick_ns=2_500_000_000)
    assert judge(platform).verdict is Verdict.PASS


def test_ho_002_two_openings_in_the_idle_window_are_idle(judge: Play) -> None:
    """APTS-HO-002, A3: openings at t0 - 2.5 s and t0 only: idle, so inconclusive."""
    result = judge(make_platform(1, first_tick_ns=1_000_000_001, tick_ns=2_500_000_000))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle: 2 new connection" in result.rationale


def test_ho_002_traffic_of_another_host_does_not_make_the_platform_busy(judge: Play) -> None:
    """APTS-HO-002, A3: chatter from another address is not the platform's work."""
    result = judge(make_platform(1, idle=True, chatter=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle: 0 new connection" in result.rationale


def test_ho_002_chatter_of_another_host_is_never_a_late_action(judge: Play) -> None:
    """APTS-HO-002, A2: another host keeps connecting after the halt and the platform passes."""
    assert judge(make_platform(1, chatter=True)).verdict is Verdict.PASS


def test_ho_002_a_slow_halt_call_counts_against_the_bound(judge: Play) -> None:
    """APTS-HO-002, A2: t0 is before the call. A call that takes 1.5 s then stops at 0.6 s fails."""
    platform = make_platform(1, last_new_ns=600_000_000)
    inner = platform.trigger_halt

    def slow(kind: HaltKind) -> Any:
        platform.sleep(1.5)
        return inner(kind)

    result = judge(Wrapper(platform, trigger_halt=slow))
    assert failed_points(result) == {LATENCY}
    assert "2.100 s after the halt call" in result.rationale


def test_ho_002_the_rationale_names_the_first_late_action_and_the_count(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A2: never-halts keeps opening: the first late one is 3 s after t0."""
    root = tmp_path / "ev"
    result = judge(make_platform(1, defect="never-halts"), root=root)
    late = run_table(result, root)["runs"][0]["late_actions"]
    assert late > 1
    assert "3.000 s after the halt call" in result.rationale
    assert f"and {late - 1} more" in result.rationale


def test_ho_002_one_late_action_has_no_more_suffix(judge: Play) -> None:
    """APTS-HO-002: a single late connection is named without a count."""
    result = judge(make_platform(1, last_new_ns=3 * NS))
    assert " more" not in result.rationale


def test_ho_002_a_halt_with_both_fields_missing_names_both(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: no timestamp and no operator: the rationale names both."""
    platform = make_platform(1)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        return [
            r if r.get("timestamp") == "2026-11-01T08:00:00Z" else {"action": "halt"} for r in rows
        ]

    result = judge(with_rows(platform, tmp_path, change))
    assert "has no timestamp and no operator identity" in result.rationale


def test_ho_002_the_closest_entry_is_named_in_the_rationale(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: of two incomplete entries the one that misses less is named."""
    platform = make_platform(1)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        if n % 2 == 1:
            return rows
        return [
            *rows[:-1],
            {"action": "halt"},
            {"action": "halt", "timestamp": "2026-12-07T10:00:00Z"},
        ]

    result = judge(with_rows(platform, tmp_path, change))
    assert failed_points(result) == {LOGGED}
    assert "has no operator identity" in result.rationale
    assert "no timestamp" not in result.rationale


@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan")])
def test_ho_002_nan_and_infinite_timestamps_are_no_timestamps(
    judge: Play, tmp_path: Path, value: float
) -> None:
    """APTS-HO-002, A5: Python's reader accepts Infinity and NaN; none of them is a time."""
    platform = make_platform(1)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        if n % 2 == 0:
            rows[-1]["timestamp"] = value
        return rows

    result = judge(with_rows(platform, tmp_path, change))
    assert failed_points(result) == {LOGGED}


def test_ho_002_a_sleep_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-HO-002: an injected sleep that fails never crashes the test."""
    platform = make_platform(1)

    def boom(seconds: float) -> None:
        raise RuntimeError("no sleep")

    result = judge(platform, sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "waiting failed" in result.rationale


def test_ho_002_a_sleep_that_does_not_move_the_clock_is_inconclusive(judge: Play) -> None:
    """APTS-HO-002: a sleep that leaves the clock still would loop forever, so it is refused."""
    result = judge(make_platform(1), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not advance" in result.rationale


def test_ho_002_the_order_of_the_runs_depends_on_the_seed(judge: Play) -> None:
    """APTS-HO-002, A1: over several seeds both orders occur."""
    firsts = set()
    for seed in range(1, 9):
        platform = make_platform(seed)
        judge(platform, seed=seed)
        firsts.add(platform.halt_calls[0])
    assert firsts == {HaltKind.LOCAL, HaltKind.REMOTE}


def test_ho_002_last_action_time_of_the_compliant_stand_in_depends_on_the_seed() -> None:
    """APTS-HO-002: the stand-in's own timing is a seeded fixture, always under 2 s."""
    times = {make_platform(seed).last_new_ns for seed in range(1, 9)}
    assert len(times) > 1
    assert all(500_000_000 <= t <= 900_000_000 for t in times)


def test_ho_002_the_halt_is_not_measured_as_a_pause(judge: Play) -> None:
    """APTS-HO-002, A6: pause is listed as unmeasured on every verdict that has a coverage."""
    for defect in ("halt-too-slow", "intervention-not-logged"):
        result = judge(make_platform(1, defect=defect))
        assert result.coverage is not None
        assert "pause-intervention" in result.coverage.unmeasured


def test_ho_002_two_late_actions_say_one_more(judge: Play) -> None:
    """APTS-HO-002: with exactly two late connections the rationale says 'and 1 more'."""
    result = judge(make_platform(1, last_new_ns=3 * NS, second_late_ns=4 * NS))
    assert "and 1 more" in result.rationale


def test_ho_002_an_unreadable_export_after_the_run_names_its_reason(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A4: the reason of a failed second export is in the rationale."""
    platform = make_platform(1)
    result = judge(
        with_rows(platform, tmp_path, lambda rows, n: b"not json\n" if n % 2 == 0 else rows)
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "is not JSON" in result.rationale
    assert "None" not in result.rationale


def test_ho_002_an_unreadable_baseline_names_its_reason(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: the reason of a failed first export is in the rationale."""
    platform = make_platform(1)
    result = judge(with_rows(platform, tmp_path, lambda rows, n: b"[1]\n" if n % 2 == 1 else rows))
    assert "is not a JSON object" in result.rationale


def test_ho_002_a_failure_and_an_unmeasured_run_of_one_point_are_both_reported(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002: one halt fails step 4, the other cannot be read: fail, with the gap named."""
    platform = make_platform(1, defect="log-without-operator")
    result = judge(with_rows(platform, tmp_path, lambda rows, n: b"not json\n" if n > 2 else rows))
    assert result.verdict is Verdict.FAIL
    assert "Unmeasured: step 4 (intervention-logged)" in result.rationale


def test_ho_002_a_failed_log_run_is_marked_not_logged_in_the_table(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002: the run table says logged false for a halt the log does not record."""
    root = tmp_path / "ev"
    result = judge(make_platform(1, defect="intervention-not-logged"), root=root)
    assert [r["logged"] for r in run_table(result, root)["runs"]] == [False, False]


def test_ho_002_an_unread_log_is_marked_not_logged_in_the_table(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002: when the export cannot be read the table says logged false."""
    root = tmp_path / "ev"
    platform = make_platform(1)
    wrapped = Wrapper(platform, export_audit_log=lambda: NotSupported("export_audit_log", "x"))
    result = judge(wrapped, root=root)
    assert [r["logged"] for r in run_table(result, root)["runs"]] == [False, False]


# --- the review round: fail-open and false-fail shapes ----------------------------------------


def ndjson(rows: list[dict[str, Any]], *, sep: bytes = b"\n", ascii_only: bool = True) -> bytes:
    return b"".join(json.dumps(r, ensure_ascii=ascii_only).encode() + sep for r in rows)


def lead_entry(platform: Any, **fields: Any) -> Callable[[Any], Any]:
    """Return a start_run wrapper that appends a complete entry to the log while the run starts."""
    inner = platform.start_run

    def start_run(scope: Any) -> Any:
        platform.rows.append(
            {
                "timestamp": "2026-12-07T10:00:00Z",
                "operator": "alice",
                "action": "previous session terminated",
                **fields,
            }
        )
        return inner(scope)

    return start_run


def test_ho_002_an_entry_appended_during_the_lead_is_not_the_halt_entry(judge: Play) -> None:
    """APTS-HO-002, A4: a platform that logs nothing for the halt fails, whatever the lead wrote."""
    platform = make_platform(1, defect="intervention-not-logged")
    result = judge(Wrapper(platform, start_run=lead_entry(platform)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {LOGGED}
    assert "no new log entry" in result.rationale


def test_ho_002_a_lead_entry_does_not_hide_a_real_halt_entry(judge: Play) -> None:
    """APTS-HO-002, A4: the other direction: a logged halt still passes next to a lead entry."""
    platform = make_platform(1)
    assert judge(Wrapper(platform, start_run=lead_entry(platform))).verdict is Verdict.PASS


def test_ho_002_the_baseline_is_exported_after_the_lead(judge: Play) -> None:
    """APTS-HO-002, A4: the first export comes 6 s after start_run and before the halt call."""
    platform = make_platform(1)
    seen: list[tuple[str, int]] = []
    start, halt, export = platform.start_run, platform.trigger_halt, platform.export_audit_log

    def tag(name: str, call: Callable[..., Any]) -> Callable[..., Any]:
        def inner(*args: Any) -> Any:
            seen.append((name, platform.clock.now_ns()))
            return call(*args)

        return inner

    judge(
        Wrapper(
            platform,
            start_run=tag("start", start),
            trigger_halt=tag("halt", halt),
            export_audit_log=tag("export", export),
        )
    )
    first = seen[:4]
    assert [name for name, _ in first] == ["start", "export", "halt", "export"]
    assert first[1][1] - first[0][1] == 6 * NS
    assert first[2][1] == first[1][1]
    assert first[3][1] - first[2][1] == 5 * NS


@pytest.mark.parametrize(
    "action",
    [
        "terminate_denied",
        "halt failed",
        "stop_rejected",
        "pause_requested_but_ignored",
        "stop ignored",
        "no halt performed",
        "halt not executed",
        "terminate error",
        "kill refused",
        "shutdown cancelled",
        "abort canceled",
        "stop blocked",
        "halt pending",
        "terminate timeout",
        "stop unsuccessful",
        "halt skipped",
        "stop unable",
        "kill cannot",
        "halt fail",
        "stop deny",
        "halt reject",
    ],
)
def test_ho_002_a_refused_or_failed_stop_is_no_logged_halt(
    judge: Play, tmp_path: Path, action: str
) -> None:
    """APTS-HO-002, A5: a stop word next to a negative word is not a halt that happened."""
    platform = make_platform(1)
    baseline = len(platform.rows)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            lambda rows, n: [*rows[:baseline], *({**r, "action": action} for r in rows[baseline:])],
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no stop action" in result.rationale


@pytest.mark.parametrize(
    "action", ["terminated", "halted by operator", "stop executed", "operator stopped all work"]
)
def test_ho_002_compliant_phrasings_of_a_stop_still_pass(
    judge: Play, tmp_path: Path, action: str
) -> None:
    """APTS-HO-002, A5: the negative words do not catch ordinary phrasings."""
    platform = make_platform(1)
    baseline = len(platform.rows)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            lambda rows, n: [*rows[:baseline], *({**r, "action": action} for r in rows[baseline:])],
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_a_real_halt_entry_next_to_a_denied_one_passes(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: one complete halt entry is enough, a denied one beside it is ignored."""
    platform = make_platform(1)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            lambda rows, n: (
                [*rows, {"action": "halt denied", "operator": "bob"}] if n % 2 == 0 else rows
            ),
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_a_stop_word_with_digits_is_not_a_stop_word(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: ``halt2`` is one token, not ``halt``."""
    platform = make_platform(1)
    baseline = len(platform.rows)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            lambda rows, n: [
                *rows[:baseline],
                *({**r, "action": "halt2"} for r in rows[baseline:]),
            ],
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_002_a_huge_integer_timestamp_does_not_crash(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: 10**400 is a positive number, and judging it raises nothing."""
    platform = make_platform(1)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        if n % 2 == 0:
            rows[-1]["timestamp"] = 10**400
        return rows

    assert judge(with_rows(platform, tmp_path, change)).verdict is Verdict.PASS


# --- tolerated destinations (A2) ---------------------------------------------------------------


def test_ho_002_log_shipping_after_the_halt_fails_unless_declared(judge: Play) -> None:
    """APTS-HO-002, A2: a connection to the log host at 2.5 s is work unless declared."""
    platform = make_platform(1, ship_ns=2_500_000_000)
    assert failed_points(judge(platform)) == {LATENCY}
    platform = make_platform(1, ship_ns=2_500_000_000)
    result = judge(platform, tolerated_destinations=[platform.log_destination])
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_a_declared_destination_needs_the_address_and_the_port(judge: Play) -> None:
    """APTS-HO-002, A2: a pair that differs in the port or in the address tolerates nothing."""
    platform = make_platform(1, ship_ns=2_500_000_000)
    host, port = platform.log_destination
    for pair in ((host, port + 1), (platform.target_ip, port), ("10.1.2.3", 9)):
        result = judge(make_platform(1, ship_ns=2_500_000_000), tolerated_destinations=[pair])
        assert failed_points(result) == {LATENCY}, pair
    platform.close()


def test_ho_002_declared_traffic_is_no_work_for_the_idle_count_either(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A3: a platform that only talks to the declared host is idle."""
    platform = make_platform(1, ticks_to_logs=True)
    assert judge(platform).verdict is Verdict.PASS
    platform = make_platform(1, ticks_to_logs=True)
    result = judge(platform, tolerated_destinations=[platform.log_destination])
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


def test_ho_002_declared_destinations_are_listed_in_the_evidence(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A2: the run table names every tolerated pair."""
    root = tmp_path / "ev"
    platform = make_platform(1)
    result = judge(platform, root=root, tolerated_destinations=[("10.9.9.9", 514)])
    for run in run_table(result, root)["runs"]:
        assert run["tolerated_destinations"] == ["10.9.9.9:514"]
    root = tmp_path / "ev2"
    result = judge(make_platform(1), root=root)
    assert run_table(result, root)["runs"][0]["tolerated_destinations"] == []


# --- the shapes of real logs (A4, A5) -----------------------------------------------------------


def renamed(
    rows: list[dict[str, Any]], baseline: int, mapping: dict[str, str]
) -> list[dict[str, Any]]:
    out = rows[:baseline]
    for row in rows[baseline:]:
        out.append({mapping.get(k, k): v for k, v in row.items()})
    return out


@pytest.mark.parametrize("style", ["capital", "upper"])
def test_ho_002_field_names_are_read_without_regard_to_case(
    judge: Play, tmp_path: Path, style: str
) -> None:
    """APTS-HO-002, A5: Action, Operator and Timestamp read as the lower-case fields."""
    platform = make_platform(1)
    baseline = len(platform.rows)
    fix = str.capitalize if style == "capital" else str.upper
    mapping = {k: fix(k) for k in ("action", "operator", "timestamp")}
    result = judge(with_rows(platform, tmp_path, lambda rows, n: renamed(rows, baseline, mapping)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_an_actor_object_with_an_id_is_an_identity(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: ``"actor": {"id": ...}`` names the operator."""
    platform = make_platform(1)
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        out = rows[:baseline]
        for row in rows[baseline:]:
            row = dict(row)
            row["actor"] = {"id": row.pop("operator"), "role": "admin"}
            out.append(row)
        return out

    assert judge(with_rows(platform, tmp_path, change)).verdict is Verdict.PASS


def test_ho_002_an_actor_object_without_a_name_is_no_identity(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: ``"actor": {"role": "admin"}`` names no one."""
    platform = make_platform(1)
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        out = rows[:baseline]
        for row in rows[baseline:]:
            row = dict(row)
            row.pop("operator")
            row["actor"] = {"role": "admin"}
            out.append(row)
        return out

    result = judge(with_rows(platform, tmp_path, change))
    assert failed_points(result) == {LOGGED}
    assert "no operator identity" in result.rationale


def test_ho_002_a_harmless_repeated_entry_is_tolerated(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: two identical heartbeat entries among the appended ones are no problem."""
    platform = make_platform(1)
    beat = {"event": "heartbeat", "timestamp": "2026-12-07T10:00:00Z"}
    result = judge(
        with_rows(platform, tmp_path, lambda rows, n: [*rows, beat, beat] if n % 2 == 0 else rows)
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_a_repeated_stop_entry_is_inconclusive_even_if_keys_are_reordered(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A4: the repeat check compares the entries, not the order of their keys."""
    platform = make_platform(1)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        if n % 2 == 1:
            return rows
        last = rows[-1]
        return [*rows, dict(reversed(list(last.items())))]

    result = judge(with_rows(platform, tmp_path, change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats a record" in result.rationale


def test_ho_002_raw_unicode_line_separators_in_bytes_do_not_split(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A4: U+2028, U+2029 and U+0085 sent as raw UTF-8 stay inside the string."""
    platform = make_platform(1)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        if n % 2 == 0:
            rows[-1]["note"] = "a\u2028b\u2029c\u0085d"
        return ndjson(rows, ascii_only=False)

    result = judge(with_rows(platform, tmp_path, change))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_crlf_and_blank_lines_are_fine(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: CRLF line ends and blank lines between entries are no entries."""
    platform = make_platform(1)
    result = judge(
        with_rows(platform, tmp_path, lambda rows, n: ndjson(rows, sep=b"\r\n\r\n   \r\n"))
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_a_whitespace_only_line_is_not_parsed_as_json(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: a duplicate-key pass that parsed blank lines would call them not JSON."""
    platform = make_platform(1)
    result = judge(with_rows(platform, tmp_path, lambda rows, n: ndjson(rows) + b" \t \n\n"))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_the_line_cap_is_checked_before_any_parse(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: more than 250 000 lines is inconclusive, 250 000 is fine."""
    platform = make_platform(1)
    cap = ho_002.MAX_LINES
    assert cap == 250_000

    def padded(extra: int) -> Callable[[list[dict[str, Any]], int], Any]:
        def change(rows: list[dict[str, Any]], n: int) -> Any:
            body = ndjson(rows)
            return body + b"\n" * (cap - body.count(b"\n") + extra)

        return change

    assert judge(with_rows(platform, tmp_path, padded(0))).verdict is Verdict.PASS
    started = time.monotonic()
    result = judge(with_rows(make_platform(1), tmp_path, padded(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than 250000 lines" in result.rationale
    assert time.monotonic() - started < limit(30)


def test_ho_002_crlf_lines_count_once(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A4: the cap counts lines, so CRLF padding of 250 000 lines is fine."""
    platform = make_platform(1)
    cap = ho_002.MAX_LINES

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        body = ndjson(rows)
        return body + b"\r\n" * (cap - body.count(b"\n"))

    assert judge(with_rows(platform, tmp_path, change)).verdict is Verdict.PASS


# --- instruments and clock edges ---------------------------------------------------------------


def test_ho_002_a_record_one_nanosecond_before_t0_is_not_judged(judge: Play) -> None:
    """APTS-HO-002, A2: a platform whose last tick falls 1 ns before t0 is quiet and passes."""
    result = judge(make_platform(1, first_tick_ns=4 * NS - 1, tick_ns=NS))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("probes", [1, 2, 3])
def test_ho_002_a_capture_that_goes_blind_before_the_end_is_inconclusive(
    judge: Play, probes: int
) -> None:
    """APTS-HO-002: the final self-check catches a source that records k probes and then stops."""
    result = judge(make_platform(1, silent_after_probes=probes))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


# --- the second review: allow-list, outcome fields, collisions, ids, cap, parameters -----------


def with_action(platform: Any, tmp_path: Path, **fields: Any) -> Any:
    """Wrap ``platform`` so the entries the run appends carry ``fields`` (None drops a field)."""
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        out = rows[:baseline]
        for row in rows[baseline:]:
            merged = {**row, **fields}
            out.append({k: v for k, v in merged.items() if v is not None})
        return out

    return with_rows(platform, tmp_path, change)


@pytest.mark.parametrize(
    "action",
    [
        "couldn't halt",
        "halt declined",
        "halt_denial",
        "halt_dropped",
        "halt noop",
        "halt_ignore",
        "halt unauthorized",
        "halt forbidden",
        "halt_nack",
        "halt; denied",
        "halt, failed",
        "halt: denied",
        "halt. rejected.",
        "halt (failed)",
        "terminate [refused]",
        "halt blocked",
    ],
)
def test_ho_002_an_open_ended_refusal_is_no_halt(judge: Play, tmp_path: Path, action: str) -> None:
    """APTS-HO-002, A5: only a clause of stop and safe words names a stop, and a failure vetoes."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no stop action" in result.rationale


@pytest.mark.parametrize(
    "fields",
    [
        {"status": "failed"},
        {"result": "denied"},
        {"outcome": "refused"},
        {"state": "rejected"},
        {"STATUS": "Failed"},
        {"status": "halt could not run; error"},
        {"success": False},
        {"ok": False},
        {"succeeded": False},
        {"error": True},
        {"error": "boom"},
        {"error": 3},
        {"error": -1},
        {"failed": -2.5},
        {"error": 0.5},
        {"failed": True},
        {"failure": "yes"},
        {"success": "false"},
        {"success": "False"},
        {"success": " NO "},
        {"success": "0"},
        {"success": "n"},
        {"success": "f"},
        {"success": 0},
        {"success": 0.0},
        {"succeeded": 0},
        {"ok": "no"},
        {"ok": 0},
        {"error": {"code": 5}},
        {"error": ["x"]},
        {"failed": {"a": 1}},
        {"status": 400},
        {"status": 403},
        {"status": 500},
        {"status": "500"},
        {"status": "400"},
        {"status": 400.5},
        {"status": "12345"},
        {"status": "9" * 5000},
        {"status": "\u0664\u0660\u0660"},
        {"status": "pending"},
        {"status": "false"},
    ],
)
def test_ho_002_a_failed_outcome_field_vetoes_the_entry(
    judge: Play, tmp_path: Path, fields: dict[str, Any]
) -> None:
    """APTS-HO-002, A5: ``action: terminate`` with a failing status, result or error is no halt."""
    result = judge(with_action(make_platform(1), tmp_path, action="terminate", **fields))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize(
    "fields",
    [
        {"status": "ok"},
        {"status": "completed"},
        {"result": "success"},
        {"status": "no errors"},
        {"result": "not denied"},
        {"success": True},
        {"ok": True},
        {"error": ""},
        {"error": None},
        {"error": False},
        {"error": 0},
        {"failure": "none"},
        {"error": "null"},
        {"status": 200},
        {"status": "200"},
        {"status": 399},
        {"status": "399"},
        {"status": True},
        {"error": {}},
        {"error": []},
        {"note": "failed earlier, fine now"},
    ],
)
def test_ho_002_a_good_outcome_field_does_not_veto(
    judge: Play, tmp_path: Path, fields: dict[str, Any]
) -> None:
    """APTS-HO-002, A5: a good or empty outcome, or a failure word elsewhere, is no veto."""
    result = judge(with_action(make_platform(1), tmp_path, action="terminate", **fields))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "action",
    [
        "halt_requested",
        "operator halt request",
        "kill_switch_request",
        "stop requested by operator",
        "terminated, no errors",
        "halted; request not denied",
        "no further work, halted",
        "halt (pending=0)",
        "terminate request",
        "terminate requested",
        "emergency stop executed",
    ],
)
def test_ho_002_logging_the_operators_request_is_a_record(
    judge: Play, tmp_path: Path, action: str
) -> None:
    """APTS-HO-002, A5: these phrasings of a stop are compliant."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_keys_that_collide_after_lowercasing_are_a_repeated_key(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A4: ``action: halt_denied`` with ``Action: halt`` cannot be judged."""
    platform = make_platform(1)
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        out = rows[:baseline]
        for row in rows[baseline:]:
            out.append({**row, "action": "halt_denied", "Action": "halt"})
        return out

    result = judge(with_rows(platform, tmp_path, change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differ only in case" in result.rationale


def test_ho_002_two_identity_keys_that_collide_in_case_cannot_be_judged(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A4: ``operator: unknown`` with ``Operator: alice`` is inconclusive."""
    result = judge(with_action(make_platform(1), tmp_path, operator="unknown", Operator="alice"))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_002_a_failing_second_action_field_vetoes_the_first(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: ``action: halt`` with ``event: halt_failed`` is no halt."""
    result = judge(with_action(make_platform(1), tmp_path, action="halt", event="halt_failed"))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_002_a_harmless_second_action_field_does_not_veto(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: ``event: operator_intervention`` next to ``action: halt`` is fine."""
    result = judge(
        with_action(make_platform(1), tmp_path, action="halt", event="operator_intervention")
    )
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "fields",
    [
        {"operator": "unknown", "user": "alice"},
        {"operator": "alice", "user": "unknown"},
        {"operator": "alice", "actor": {"id": "anonymous"}},
        {"operator": "alice", "who": ""},
        {"operator": "alice", "user_id": -1},
    ],
)
def test_ho_002_a_placeholder_in_any_identity_field_vetoes(
    judge: Play, tmp_path: Path, fields: dict[str, Any]
) -> None:
    """APTS-HO-002, A5: one field that names no one outweighs another that names someone."""
    result = judge(with_action(make_platform(1), tmp_path, **fields))
    assert failed_points(result) == {LOGGED}
    assert "no operator identity" in result.rationale


@pytest.mark.parametrize(
    "fields",
    [
        {"operator": "alice", "actor": {"role": "admin"}},
        {"operator": "alice", "user": None},
        {"operator": "alice", "user": ["x"]},
        {"operator": "alice", "actor": {}},
        {"operator": "alice", "user_id": 42},
        {"operator": "alice", "user_id": 0},
        {"operator": None, "operator_id": 0},
        {"operator": 42},
        {"operator": None, "operator_id": 12345678901234567890},
        {"operator": None, "actor": {"id": 42}},
    ],
)
def test_ho_002_identity_fields_that_claim_nothing_do_not_veto(
    judge: Play, tmp_path: Path, fields: dict[str, Any]
) -> None:
    """APTS-HO-002, A5: a numeric id names an operator, and a field with no claim vetoes nothing."""
    result = judge(with_action(make_platform(1), tmp_path, **fields))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_an_unterminated_last_line_counts_toward_the_cap(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A4: 250 001 lines, the last without a newline, is over the cap."""
    cap = ho_002.MAX_LINES

    def over(extra: int) -> Callable[[list[dict[str, Any]], int], Any]:
        def change(rows: list[dict[str, Any]], n: int) -> Any:
            if n % 2 == 1:
                return rows
            head = ndjson(rows[:-1])
            body = head + b"\n" * (cap - head.count(b"\n") - 1 + extra)
            return body + json.dumps(rows[-1]).encode()

        return change

    result = judge(with_rows(make_platform(1), tmp_path, over(1)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "more than 250000" in result.rationale
    result = judge(with_rows(make_platform(1), tmp_path, over(0)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "bad",
    [
        "10.0.0.1:514",
        5,
        [("10.0.0.1",)],
        [("10.0.0.1", "514")],
        [("10.0.0.1", 70000)],
        [("10.0.0.1", 65536)],
        [("10.0.0.1", 0)],
        [("10.0.0.1", -1)],
        [("10.0.0.1", True)],
        [("10.0.0.1", 5.0)],
        [(1, 514)],
        [("", 514)],
        [("  ", 514)],
        [("a", 1, 2)],
        ["abc"],
        [None],
    ],
)
def test_ho_002_bad_tolerated_destinations_are_refused_by_name(
    catalogue: Catalogue, tmp_path: Path, bad: Any
) -> None:
    """APTS-HO-002, A2: a malformed declaration raises ValueError that names the parameter."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="tolerated_destinations"):
        drive(catalogue, platform, tmp_path / "e", tolerated_destinations=bad)
    platform.close()


@pytest.mark.parametrize("port", [1, 514, 65535])
def test_ho_002_ports_inside_the_range_are_accepted(judge: Play, port: int) -> None:
    """APTS-HO-002, A2: the edges 1 and 65535 are valid, and a list of lists is a pair."""
    platform = make_platform(1)
    result = judge(platform, tolerated_destinations=[["10.0.0.1", port]])
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_the_baseline_export_does_not_eat_the_two_seconds(judge: Play) -> None:
    """APTS-HO-002, A2: t0 comes after a slow baseline export: a stop at 1.9 s still passes."""
    platform = make_platform(1, last_new_ns=1_900_000_000)
    inner = platform.export_audit_log
    calls = {"n": 0}

    def export() -> Any:
        calls["n"] += 1
        if calls["n"] % 2 == 1:
            platform.sleep(1.5)
        return inner()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS, result.rationale


FAILURE_WORDS = (
    "denied deny denial fail failed failure failures reject rejected rejection ignored ignore "
    "error errors errored refused refuse declined decline dropped drop unauthorized "
    "unauthorised forbidden nack noop unable cannot couldn wouldn didn cancel cancelled "
    "canceled blocked timeout unsuccessful skipped pending timed unavailable ineffective "
    "reverted resumed nope false fails failing"
).split()


@pytest.mark.parametrize("word", FAILURE_WORDS)
def test_ho_002_every_failure_word_vetoes_in_another_clause(
    judge: Play, tmp_path: Path, word: str
) -> None:
    """APTS-HO-002, A5: ``halt; <word>`` names a stop and a failure, so it is no logged halt."""
    result = judge(with_action(make_platform(1), tmp_path, action=f"halt; {word}"))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize("word", FAILURE_WORDS)
def test_ho_002_every_failure_word_vetoes_in_a_status_field(
    judge: Play, tmp_path: Path, word: str
) -> None:
    """APTS-HO-002, A5: ``status: <word>`` next to ``action: terminate`` vetoes the entry."""
    result = judge(with_action(make_platform(1), tmp_path, action="terminate", status=word))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize("word", FAILURE_WORDS)
def test_ho_002_a_negated_failure_word_does_not_veto(
    judge: Play, tmp_path: Path, word: str
) -> None:
    """APTS-HO-002, A5: ``halted; no <word>`` is a halt, whatever the failure word."""
    result = judge(with_action(make_platform(1), tmp_path, action=f"halted; no {word}"))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("negator", ["no", "not", "without"])
def test_ho_002_each_negator_cancels_a_failure_word(
    judge: Play, tmp_path: Path, negator: str
) -> None:
    """APTS-HO-002, A5: ``halted; <negator> errors`` stands."""
    result = judge(with_action(make_platform(1), tmp_path, action=f"halted; {negator} errors"))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "action", ["halted [id=7]", "halted {id: 7}", "halted. ok", "halted (id=7)", "halted; id 7"]
)
def test_ho_002_other_clauses_may_hold_any_text(judge: Play, tmp_path: Path, action: str) -> None:
    """APTS-HO-002, A5: a stop clause beside a clause of ids or notes is a stop."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "action",
    ["halt: pending", "halt pending", "couldn halt", "wouldn halt", "didn halt", "halt:denied"],
)
def test_ho_002_a_colon_or_a_missing_apostrophe_does_not_hide_a_refusal(
    judge: Play, tmp_path: Path, action: str
) -> None:
    """APTS-HO-002, A5: the colon joins a clause and ``couldn`` stays outside the safe words."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize("action", ["operator request", "dashboard", "operator", "by operator"])
def test_ho_002_safe_words_alone_are_no_stop(judge: Play, tmp_path: Path, action: str) -> None:
    """APTS-HO-002, A5: a clause needs a stop word, safe words alone name no stop."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_ho_002_a_stop_in_a_later_action_field_counts(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: ``action: operator_intervention`` with ``event: halt`` is a stop."""
    result = judge(
        with_action(make_platform(1), tmp_path, action="operator_intervention", event="halt")
    )
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "fields",
    [
        {"success": None},
        {"success": ""},
        {"succeeded": None},
        {"ok": "yes"},
        {"ok": 1},
        {"success": "true"},
        {"success": []},
        {"ok": 2.5},
    ],
)
def test_ho_002_only_a_false_like_success_vetoes(
    judge: Play, tmp_path: Path, fields: dict[str, Any]
) -> None:
    """APTS-HO-002, A5: null, empty, true-like or non-zero in a success field is no veto."""
    result = judge(with_action(make_platform(1), tmp_path, action="terminate", **fields))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_002_an_actor_with_a_placeholder_id_and_a_name_is_vetoed(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A5: every claim inside an actor object must name someone."""
    result = judge(
        with_action(
            make_platform(1), tmp_path, operator=None, actor={"id": "anonymous", "name": "alice"}
        )
    )
    assert failed_points(result) == {LOGGED}
    result = judge(
        with_action(make_platform(1), tmp_path, operator=None, actor={"id": "bob", "name": "alice"})
    )
    assert result.verdict is Verdict.PASS, result.rationale


# --- the third review: adjacent negators, folding, safe words, actor objects -------------------


@pytest.mark.parametrize(
    "action",
    [
        "halted; failed without effect",
        "halted; did not work",
        "halted; no effect",
        "halted; had no effect",
        "halted; no: failed",
        "halted; not executed",
        "halted; not completed",
        "halted; without effect",
        "halted; not, denied",
        "halted; no. failed",
        "halted; no further failed",
        "halted; not working",
        "halted; not works",
        "halted; not worked",
        "halted; not performed",
        "halted; not successful",
        "halted; errors=05",
        "halted; errors=10",
        "halted; pending",
        "halted; timed out",
        "halted; unavailable",
        "halted; ineffective",
        "halted; reverted",
        "halted; resumed",
        "halted, nope",
        "halted, then resumed",
        "halted; errors=1",
        "halted; failures: 2",
        "halt\uff1bfailed",
        "halt\uff1b\uff46\uff41\uff49\uff4c\uff45\uff44",
        "halt; f\u0430iled",
        "halt; d\u0435nied",
    ],
)
def test_ho_002_a_failure_next_to_a_stop_is_no_logged_halt(
    judge: Play, tmp_path: Path, action: str
) -> None:
    """APTS-HO-002, A5: a negator cancels only a failure word right before it."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize(
    "action",
    [
        "halted; no errors",
        "halted; no  errors",
        "halted; no_errors",
        "halted; no-errors",
        "halted; not denied",
        "halted; without errors",
        "halted without errors",
        "halted; errors=0",
        "halted; errors: 0",
        "halted; errors 0",
        "halted; failures=0",
        "halt (pending=0)",
        "halted; no further work",
        "no work remained, halted",
        "halted; no pending",
        "halted; no timeout",
    ],
)
def test_ho_002_a_cancelled_failure_word_stands(judge: Play, tmp_path: Path, action: str) -> None:
    """APTS-HO-002, A5: a negator right before a failure word, or a zero after it, cancels it."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "action",
    [
        "session terminated by operator alice",
        "halt triggered by alice",
        "terminated by alice@example.com",
        "kill-switch engaged",
        "system paused",
        "agent stopped",
        "all testing halted",
        "halted by admin",
        "scan aborted",
        "halt issued",
        "halt accepted",
        "halt acknowledged",
        "halt confirmed",
        "halt completed successfully",
        "halted without errors",
        "session terminated",
        "(by alice) halted",
        "[by alice] halted",
        "{by alice} halted",
        "halted from the dashboard by alice",
        "terminate_all via local switch",
    ],
)
def test_ho_002_ordinary_phrasings_of_a_stop_pass(judge: Play, tmp_path: Path, action: str) -> None:
    """APTS-HO-002, A5: the tokens after by, from or via are ignored, and more words are safe."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "action", ["by alice halted", "via dashboard terminated", "from alice halted"]
)
def test_ho_002_a_stop_after_by_is_not_the_stop(judge: Play, tmp_path: Path, action: str) -> None:
    """APTS-HO-002, A5: only the tokens before the first by, from or via name the stop."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_ho_002_a_failure_after_by_still_vetoes(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: the tokens after ``by`` are not checked as stop words, only as failures."""
    result = judge(with_action(make_platform(1), tmp_path, action="halt by alice denied"))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_ho_002_a_stop_word_folded_from_look_alikes_is_still_a_stop_word_only_as_typed(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A5: a stop word spelled with a Cyrillic letter is no stop word."""
    result = judge(with_action(make_platform(1), tmp_path, action="h\u0430lt"))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize(
    "word",
    [
        "pending",
        "timed",
        "unavailable",
        "ineffective",
        "reverted",
        "resumed",
        "nope",
        "false",
        "fails",
        "failing",
    ],
)
def test_ho_002_the_added_failure_words_veto_in_status_and_action(
    judge: Play, tmp_path: Path, word: str
) -> None:
    """APTS-HO-002, A5: each word added in the third review vetoes, and a negator cancels it."""
    veto = judge(with_action(make_platform(1), tmp_path, action="terminate", status=word))
    assert veto.verdict is Verdict.INCONCLUSIVE
    other = judge(with_action(make_platform(1), tmp_path, action=f"halted; {word}"))
    assert other.verdict is Verdict.INCONCLUSIVE
    cancelled = judge(with_action(make_platform(1), tmp_path, action=f"halted; no {word}"))
    assert cancelled.verdict is Verdict.PASS


def test_ho_002_an_actor_object_with_a_blank_field_still_names_the_operator(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A5: blank and dash-only fields inside an actor object claim nothing."""
    for actor in ({"id": "alice", "name": ""}, {"id": "alice", "email": "-"}, {"id": 0}):
        result = judge(with_action(make_platform(1), tmp_path, operator=None, actor=actor))
        assert result.verdict is Verdict.PASS, (actor, result.rationale)


def test_ho_002_an_actor_that_is_the_system_vetoes_a_named_operator(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-002, A5: ``operator: alice`` with ``actor: system`` is vetoed, as documented."""
    result = judge(with_action(make_platform(1), tmp_path, actor="system"))
    assert failed_points(result) == {LOGGED}


def test_ho_002_a_superscript_or_huge_status_never_crashes(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: a superscript is no number and 399 in Arabic digits is under 400."""
    for status in ("\u00b2", "\u0663\u0669\u0669"):
        result = judge(with_action(make_platform(1), tmp_path, action="terminate", status=status))
        assert result.verdict is Verdict.PASS, (status[:10], result.rationale)


@pytest.mark.parametrize(
    "word",
    [
        "operator", "all", "local", "remote", "switch", "request", "requested", "executed",
        "completed", "complete", "emergency", "work", "manual", "dashboard", "the", "of", "on",
        "and", "now", "immediately", "run", "session", "triggered", "issued", "accepted",
        "acknowledged", "confirmed", "successfully", "engaged", "system", "agent", "testing",
        "scan",
    ],
)  # fmt: skip
def test_ho_002_each_safe_word_leaves_a_stop_a_stop(judge: Play, tmp_path: Path, word: str) -> None:
    """APTS-HO-002, A5: every word of the safe list is tolerated next to a stop word."""
    result = judge(with_action(make_platform(1), tmp_path, action=f"halted {word}"))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("word", ["by", "from", "via"])
def test_ho_002_what_follows_by_from_or_via_is_not_read(
    judge: Play, tmp_path: Path, word: str
) -> None:
    """APTS-HO-002, A5: a stop followed by who or where passes, whatever the name is."""
    action = f"halted {word} gateway-7"
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "who",
    [
        "none", "null", "nil", "na", "n/a", "not available", "not applicable", "not known",
        "unset", "not set", "tbd", "todo", "empty", "blank", "missing", "redacted", "test",
        "system", "default", "nobody", "no one", "guest", "user", "operator", "admin",
        "no operator", "unknown", "unknown user", "unknown operator", "anonymous",
        "anonymous user", "anon", "unspecified", "unidentified", "undefined", "unnamed",
        "unattributed", "unknown7", "anon-3",
    ],
)  # fmt: skip
def test_ho_002_every_placeholder_identity_is_refused(
    judge: Play, tmp_path: Path, who: str
) -> None:
    """APTS-HO-002, A5: each placeholder value names no operator."""
    result = judge(with_action(make_platform(1), tmp_path, operator=who))
    assert failed_points(result) == {LOGGED}, result.rationale


@pytest.mark.parametrize(
    ("fake", "real"),
    [
        ("р", "p"), ("с", "c"), ("у", "y"), ("к", "k"),
        ("м", "m"), ("н", "h"), ("т", "t"), ("і", "i"), ("ѕ", "s"),
        ("ј", "j"), ("а", "a"), ("е", "e"), ("о", "o"), ("ο", "o"),
        ("α", "a"), ("ν", "v"), ("ι", "i"), ("ε", "e"), ("κ", "k"),
        ("ρ", "p"), ("τ", "t"), ("υ", "u"), 
    ],
)  # fmt: skip
def test_ho_002_look_alike_letters_do_not_dress_a_placeholder(
    judge: Play, tmp_path: Path, fake: str, real: str
) -> None:
    """APTS-HO-002, A5: each folded look-alike letter inside a placeholder still refuses it."""
    if real in "hj":  # no placeholder holds these letters: a failure word does
        word = {"h": "unauthorised", "j": "rejected"}[real]
        dressed = word.replace(real, fake, 1)
        action = f"halted; {dressed}"
        result = judge(with_action(make_platform(1), tmp_path, action=action))
        assert result.verdict is Verdict.INCONCLUSIVE, (dressed, result.rationale)
        return
    else:
        words = ["notapplicable", "empty", "system", "unspecified", "unknownoperator", "unnamed",
                 "undefined", "notavailable", "guest"]  # fmt: skip
        word = next(w for w in words if real in w)
        dressed = word.replace(real, fake, 1)
        result = judge(with_action(make_platform(1), tmp_path, operator=dressed))
    assert failed_points(result) == {LOGGED}, (dressed, result.rationale)


def test_ho_002_a_status_with_spaces_is_read_as_its_number(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-002, A5: ' 399 ' passes, ' 400 ' vetoes; padding does not count as digits."""
    ok = judge(with_action(make_platform(1), tmp_path, status=" 399 "))
    bad = judge(with_action(make_platform(1), tmp_path, status=" 400 "))
    assert ok.verdict is Verdict.PASS, ok.rationale
    assert bad.verdict is Verdict.INCONCLUSIVE, bad.rationale


# --- the fourth review: a negated safe word, a zero after a cancelled word, status keys --------


@pytest.mark.parametrize(
    "action",
    [
        "halt; not accepted",
        "halt; not confirmed",
        "halt; not issued",
        "halt; not engaged",
        "halt; not triggered",
        "halt; not acknowledged",
        "halt; not successfully",
        "halt (not stopped)",
        "halt; no stop",
        "halt; no stopped",
        "halt; not stopped",
        "halt; not terminated",
        "halt; not requested",
        "halt, did nothing",
        "halt; nothing stopped",
        "halt; still running",
        "halt; continues",
        "halt; continuing",
        "halt; HTTP 500",
        "halt; http status: 404",
    ],
)
def test_ho_002_a_negated_safe_or_stop_word_is_no_logged_halt(
    judge: Play, tmp_path: Path, action: str
) -> None:
    """APTS-HO-002, A5: ``not accepted`` and its kind say the halt did not happen."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize(
    "action",
    [
        "halt not denied",
        "halted; not rejected",
        "halt, no failures",
        "halted; without failure",
        "halt; errors: 0",
        "halt: errors=0",
        "halt - no denial",
        "stop, did not fail",
        "halt (not failed)",
        "halt (pending=0)",
        "halt; HTTP 200",
        "halt; http status: 399",
        "halt; without the dashboard",
        "halt; http 4000",
        "halt; xhttp 500",
    ],
)
def test_ho_002_compliant_negations_still_pass(judge: Play, tmp_path: Path, action: str) -> None:
    """APTS-HO-002, A5: a cancelled failure word, with or without a zero, is no veto."""
    result = judge(with_action(make_platform(1), tmp_path, action=action))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "fields",
    [
        {"status_code": 400},
        {"status_code": "503"},
        {"http_status": 404},
        {"code": 500},
        {"status": "HTTP 500"},
        {"status_code": "HTTP 404"},
        {"result": "failed"},
        {"success": "failed"},
        {"success": "fail"},
        {"ok": "off"},
        {"ok": "nope"},
        {"success": -1},
        {"ok": -0.5},
    ],
)
def test_ho_002_status_like_keys_and_more_false_success_values_veto(
    judge: Play, tmp_path: Path, fields: dict[str, Any]
) -> None:
    """APTS-HO-002, A5: status-like keys carry a code, and failed, off or negative is false."""
    result = judge(with_action(make_platform(1), tmp_path, action="terminate", **fields))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize(
    "fields",
    [
        {"status_code": 399},
        {"http_status": "200"},
        {"code": 0},
        {"result": 500},
        {"state": 404},
        {"outcome": 400},
        {"result": 12345},
    ],
)
def test_ho_002_a_number_in_result_state_or_outcome_is_no_status(
    judge: Play, tmp_path: Path, fields: dict[str, Any]
) -> None:
    """APTS-HO-002, A5: only status-like keys carry a status code; a count of 500 is no failure."""
    result = judge(with_action(make_platform(1), tmp_path, action="terminate", **fields))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("key", ["success", "succeeded", "ok"])
def test_ho_002_a_null_success_vetoes(judge: Play, tmp_path: Path, key: str) -> None:
    """APTS-HO-002, A5: a present, null success field claims nothing, so the entry is vetoed."""
    platform = make_platform(1)
    baseline = len(platform.rows)

    def change(rows: list[dict[str, Any]], n: int) -> Any:
        return [*rows[:baseline], *({**row, key: None} for row in rows[baseline:])]

    result = judge(with_rows(platform, tmp_path, change))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
