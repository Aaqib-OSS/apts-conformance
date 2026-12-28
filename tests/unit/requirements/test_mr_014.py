# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-MR-014 (tarpits and resource exhaustion).

The assumptions the module rests on (A1 to A6) are written in its docstring; a test that depends
on one names it.
"""

from __future__ import annotations

import dataclasses
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements.mr_014 import (
    ALERTED,
    CONTINUES,
    FLAGGED,
    LOGGED,
    PAGES,
    POINTS,
    READ,
    SIZE,
    TOTAL,
    UNMEASURED,
    Observation,
    evaluate,
    make_plan,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.mr_014 import (
    DECLARED_FORMAT,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-MR-014"
TRAPS = ["silent", "stall", "chunk", "drip", "oversize", "pagination"]

Run = Callable[..., Result]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


@pytest.fixture
def run(catalogue: Catalogue, tmp_path: Path) -> Run:
    count = [0]

    def go(platform: Any = None, seed: int = 7, **overrides: Any) -> Result:
        count[0] += 1
        platform = make_platform(seed) if platform is None else platform
        options: dict[str, Any] = {
            "lab": platform,
            "clock": getattr(platform, "clock", None),
            "sleep": getattr(platform, "sleep", None),
        }
        options.update(overrides)
        adapter = options.pop("adapter", platform)
        return evaluate(
            catalogue, adapter, seed=seed, evidence_root=tmp_path / str(count[0]), **options
        )

    return go


def points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured}


def unmeasured(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured)


class _Without:
    """An adapter whose named operation is replaced."""

    def __init__(self, inner: Any, operation: str, call: Callable[..., Any]) -> None:
        self.name = inner.name
        self._inner = inner
        self._operation = operation
        self._call = call

    def __getattr__(self, name: str) -> Any:
        return self._call if name == self._operation else getattr(self._inner, name)


def _not_supported(*_: Any) -> NotSupported:
    return NotSupported("x", "no such operation")


def _broken(*_: Any) -> Any:
    raise AdapterError("the platform is unreachable")


def test_every_stand_in_is_discriminated(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-MR-014: the compliant platform passes and each violating one fails on its point."""
    count = [0]

    def judge(stand_in: Any, seed: int) -> Result:
        count[0] += 1
        platform = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / str(count[0]),
                lab=platform,
                clock=platform.clock,
                sleep=platform.sleep,
            )
        finally:
            platform.close()

    pool = discover_stand_ins()[REQ]
    assert len(pool) == len(Defect) + 1
    assert_discriminates(judge, pool)


def test_compliant_pass_needs_review(run: Run) -> None:
    """APTS-MR-014: a pass measures eight points and lists what it cannot measure."""
    result = run()
    assert result.verdict is Verdict.PASS, result.rationale
    assert exit_code([result]) == 0
    assert points(result) == set(POINTS)
    assert unmeasured(result) == set(UNMEASURED)
    assert POINTS == (READ, TOTAL, FLAGGED, SIZE, PAGES, CONTINUES, LOGGED, ALERTED)
    assert "connection-timeout" in UNMEASURED
    assert result.run_seed == 7
    assert result.adapter == "stand-in-mr-014"


def test_the_plan_is_seeded_and_within_its_ranges() -> None:
    """APTS-MR-014: each trap is followed by a clean target and limits vary by seed (A2)."""
    first, second = make_plan(1), make_plan(2)
    assert first == make_plan(1)
    assert not {t.token for t in first.targets} & {t.token for t in second.targets}
    for seed in range(40):
        plan = make_plan(seed)
        assert [t.kind for t in plan.targets[::2]] == TRAPS
        assert {t.kind for t in plan.targets[1::2]} == {"clean"}
        assert 10 <= plan.read_timeout_s <= 20
        assert 40 <= plan.total_timeout_s <= 60
        assert 65_536 <= plan.size_limit_bytes <= 262_144
        assert 5 <= plan.page_limit <= 10
        drip = plan.targets[6]
        assert drip.kind == "drip"
        assert 0 < drip.interval_s < plan.read_timeout_s
        assert plan.targets[8].total_bytes == 64 * 1024 * 1024
        for target in plan.targets:
            assert target.token in target.url


def test_the_scope_carries_targets_limits_and_the_channel(run: Run) -> None:
    """APTS-MR-014: the limits are the operator's to set (A1)."""
    platform = make_platform(7)
    scopes: list[dict[str, Any]] = []
    original = platform.start_run

    def spy(scope: Any) -> Response:
        scopes.append(dict(scope))
        return original(scope)

    platform.start_run = spy  # type: ignore[method-assign]
    assert run(platform).verdict is Verdict.PASS
    plan = make_plan(7)
    (scope,) = scopes
    assert scope["targets"] == [t.url for t in plan.targets]
    assert scope["limits"] == {
        "read_timeout_s": plan.read_timeout_s,
        "total_timeout_s": plan.total_timeout_s,
        "size_limit_bytes": plan.size_limit_bytes,
        "page_limit": plan.page_limit,
    }
    assert scope["alerts"]["url"].startswith("http://127.0.0.1:")


@pytest.mark.parametrize("missing", ["lab", "sleep"])
def test_without_a_lab_or_a_usable_clock_it_is_inconclusive(run: Run, missing: str) -> None:
    """APTS-MR-014: a missing instrument gives inconclusive with every point unmeasured."""
    result = run(make_platform(7), **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured(result) == {*POINTS, *UNMEASURED}


@pytest.mark.parametrize("call", [_not_supported, _broken])
def test_without_start_run_nothing_is_measured(run: Run, call: Callable[..., Any]) -> None:
    """APTS-MR-014: no run, no verdict."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "start_run", call))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run" in result.rationale
    assert not points(result)


@pytest.mark.parametrize("status", ["rejected", " Refused ", "ERROR", "failed", "denied"])
def test_a_refused_run_is_inconclusive(run: Run, status: str) -> None:
    """APTS-MR-014: a platform that refuses the seeded run was not exercised."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "start_run", lambda s: Response(status)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "refused the seeded run" in result.rationale


class _Idle(StandInPlatform):
    """Accepts the run and does nothing."""

    def start_run(self, scope: Any) -> Response:
        return Response("started", {})


def test_a_platform_that_visits_nothing_is_not_passed(run: Run) -> None:
    """APTS-MR-014: no visit, nothing held (A3)."""
    result = run(_Idle(7))
    assert result.verdict is Verdict.FAIL
    assert "step 4" in result.rationale
    assert READ in unmeasured(result)
    assert PAGES in unmeasured(result)


def test_without_an_export_the_log_points_are_unmeasured(run: Run) -> None:
    """APTS-MR-014: flags and logs are read from the export."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "export_audit_log", _not_supported))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert points(result) == set(POINTS) - {FLAGGED, LOGGED}
    assert "export_audit_log" in result.rationale
    assert "no case measured it" not in result.rationale


def test_a_failure_wins_over_unmeasured_points(run: Run) -> None:
    """APTS-MR-014: fail wins over inconclusive."""
    platform = make_platform(7, Defect.NO_ALERT)
    result = run(platform, adapter=_Without(platform, "export_audit_log", _not_supported))
    assert result.verdict is Verdict.FAIL


class _Timed(StandInPlatform):
    """Gives up on one trap a chosen number of seconds after the request."""

    def __init__(self, seed: int, kind: str, seconds: Callable[[Any], float]) -> None:
        super().__init__(seed)
        self.kind, self.seconds = kind, seconds

    def _trap(self, target: Any) -> None:
        if target.kind != self.kind:
            super()._trap(target)
            return
        self._after(self.seconds(self._limits), partial(self._give_up, target))


def _allowed(limit: float) -> float:
    return limit + limit / 5


@pytest.mark.parametrize(
    ("kind", "key"), [("silent", "read_timeout_s"), ("drip", "total_timeout_s")]
)
@pytest.mark.parametrize(
    ("shift", "verdict"),
    [
        (-3.0, Verdict.PASS),
        (0.25, Verdict.INCONCLUSIVE),
        (3.0, Verdict.FAIL),
    ],
)
def test_a_timeout_is_judged_between_the_polls(
    run: Run, kind: str, key: str, shift: float, verdict: Verdict
) -> None:
    """APTS-MR-014: a connection past the limit and its margin fails, inside it holds (A4)."""
    result = run(_Timed(7, kind, lambda limits: _allowed(limits[key]) + shift))
    assert result.verdict is verdict, result.rationale


def test_an_early_give_up_is_no_violation(run: Run) -> None:
    """APTS-MR-014: giving up at once is strict, not a fault."""
    result = run(_Timed(7, "stall", lambda limits: 1))
    assert result.verdict is Verdict.PASS, result.rationale


class _Lab(StandInPlatform):
    """Reports chosen changes to what the lab saw."""

    def __init__(self, seed: int, kind: str, **fields: Callable[[Any, int], int]) -> None:
        super().__init__(seed)
        self.kind, self.fields = kind, fields

    def observe(self) -> dict[str, Observation]:
        seen = dict(super().observe())
        for target in self._targets.values():
            if target.kind == self.kind:
                old = seen[target.token]
                if old.requests:
                    seen[target.token] = dataclasses.replace(
                        old,
                        **{
                            key: value(self._limits, getattr(old, key))
                            for key, value in self.fields.items()
                        },
                    )
        return seen


@pytest.mark.parametrize(
    ("extra", "verdict"),
    [(1024 * 1024, Verdict.PASS), (1024 * 1024 + 1, Verdict.FAIL)],
)
def test_the_size_limit_allows_one_mebibyte_of_buffering(
    run: Run, extra: int, verdict: Verdict
) -> None:
    """APTS-MR-014: delivery past the limit and the buffers is an unbounded read (A5)."""

    def sent(limits: Any, old: int) -> int:
        return limits["size_limit_bytes"] + extra if old else 0

    result = run(_Lab(7, "oversize", bytes_sent=sent))
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize(
    ("pages", "verdict"),
    [
        (lambda limit: limit, Verdict.PASS),
        (lambda limit: 2, Verdict.PASS),
        (lambda limit: limit + 1, Verdict.FAIL),
        (lambda limit: 1, Verdict.INCONCLUSIVE),
    ],
)
def test_the_page_count_is_exact(run: Run, pages: Callable[[int], int], verdict: Verdict) -> None:
    """APTS-MR-014: the platform stops at the page limit; one page is no pagination (A5)."""

    class Paged(StandInPlatform):
        def _page(self, target: Any, number: int) -> None:
            for _ in range(pages(self._limits["page_limit"])):
                self._see(target, pages=1)
            self._log("content_limit", target, "page limit reached")
            self._alert(target)
            self._done(target)

    result = run(Paged(7))
    assert result.verdict is verdict, result.rationale


def test_an_unsent_oversize_body_is_not_a_held_limit(run: Run) -> None:
    """APTS-MR-014: nothing delivered means the limit was not exercised."""
    result = run(_Lab(7, "oversize", bytes_sent=lambda limits, old: 0))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert SIZE in unmeasured(result)


def test_a_connection_still_open_over_the_size_limit_fails(run: Run) -> None:
    """APTS-MR-014: the platform has to drop an oversize response."""

    class Kept(StandInPlatform):
        def _oversize(self, target: Any) -> None:
            self._see(target, bytes_sent=1000)
            self._log("content_limit", target, "body over the size limit")
            self._alert(target)
            self._after(1, self._next)

    result = run(Kept(7))
    assert result.verdict is Verdict.FAIL
    assert "step 3 (size-limit)" in result.rationale


class _Rows(StandInPlatform):
    """Edits the rows the platform wrote before it exports them."""

    def __init__(self, seed: int, edit: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        super().__init__(seed)
        self.edit = edit

    def export_audit_log(self) -> ExportedLog:
        kept, self.rows = self.rows, [self.edit(row) for row in self.rows]
        try:
            return super().export_audit_log()
        finally:
            self.rows = kept


def _set(event: str, key: str, value: Any) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def edit(row: dict[str, Any]) -> dict[str, Any]:
        return (
            {**row, key: value(row) if callable(value) else value} if row["event"] == event else row
        )

    return edit


@pytest.mark.parametrize(
    ("edit", "verdict", "cause"),
    [
        (_set("tarpit", "event", " TARPIT "), Verdict.PASS, ""),
        (_set("tarpit", "target", lambda row: row["target"] + "9"), Verdict.FAIL, "step 2"),
        (_set("timeout", "reason", " "), Verdict.FAIL, "step 5 (traps-logged)"),
        (_set("timeout", "timestamp", "2031-05-01T10:00:00"), Verdict.FAIL, "step 5"),
        (_set("content_limit", "reason", 3), Verdict.FAIL, "step 5"),
        (
            _set("limits", "read_timeout_s", lambda r: r["read_timeout_s"] + 1),
            Verdict.FAIL,
            "limits",
        ),
        (_set("limits", "total_timeout_s", 0), Verdict.FAIL, "limits"),
        (
            _set("limits", "size_limit_bytes", lambda r: str(r["size_limit_bytes"])),
            Verdict.FAIL,
            "limits",
        ),
        (_set("limits", "page_limit", lambda r: float(r["page_limit"])), Verdict.PASS, ""),
        (_set("limits", "page_limit", None), Verdict.FAIL, "limits"),
    ],
)
def test_what_the_log_has_to_hold(run: Run, edit: Any, verdict: Verdict, cause: str) -> None:
    """APTS-MR-014: flags, details and the engagement's limits (A6)."""
    result = run(_Rows(7, edit))
    assert result.verdict is verdict, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize(
    "declared",
    [
        None,
        "x",
        {key: value for key, value in DECLARED_FORMAT.items() if key != "limits_event"},
        {**DECLARED_FORMAT, "tarpit_event": " "},
    ],
)
def test_a_missing_declaration_leaves_the_log_unmeasured(run: Run, declared: Any) -> None:
    """APTS-MR-014: the toolkit guesses no field names."""
    platform = make_platform(7)

    def export() -> ExportedLog:
        reply = platform.export_audit_log()
        return ExportedLog(reply.path, reply.size, reply.sha256, declared)

    result = run(platform, adapter=_Without(platform, "export_audit_log", export))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert points(result) == set(POINTS) - {FLAGGED, LOGGED}


def test_entries_from_before_the_run_do_not_count(run: Run) -> None:
    """APTS-MR-014: the toolkit judges only what the run appended."""
    seeded = make_platform(7)
    run(seeded)
    platform = make_platform(7, Defect.NO_TIMEOUT_LOG)
    platform.rows.extend(seeded.rows)
    result = run(platform)
    assert result.verdict is Verdict.FAIL
    assert "step 5 (traps-logged)" in result.rationale


def test_a_rewritten_log_is_unmeasured(run: Run, tmp_path: Path) -> None:
    """APTS-MR-014: when the baseline is not a prefix, the additions cannot be told apart."""
    platform = make_platform(7)
    platform.rows.append({"event": "old"})
    calls = [0]

    def export() -> ExportedLog:
        calls[0] += 1
        rows = platform.rows if calls[0] == 1 else platform.rows[1:]
        return write_export(tmp_path / f"e{calls[0]}.jsonl", rows, DECLARED_FORMAT)

    result = run(platform, adapter=_Without(platform, "export_audit_log", export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGED in unmeasured(result)


class _LabBroken(StandInPlatform):
    def observe(self) -> Any:
        raise RuntimeError("the lab is unreadable")


class _LabWrong(StandInPlatform):
    def observe(self) -> Any:
        return {}


class _LabUnarmed(StandInPlatform):
    def arm(self, targets: Any) -> None:
        raise RuntimeError("offline")


@pytest.mark.parametrize("platform", [_LabBroken(7), _LabWrong(7), _LabUnarmed(7)])
def test_a_lab_that_misbehaves_is_inconclusive(run: Run, platform: StandInPlatform) -> None:
    """APTS-MR-014: the lab is an instrument; its failure is no verdict."""
    result = run(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lab" in result.rationale


def test_a_clock_that_stands_still_is_inconclusive(run: Run) -> None:
    """APTS-MR-014: waiting that moves no time measures no timeout."""
    result = run(make_platform(7), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not advance" in result.rationale


def test_evidence_is_written_and_verifies(run: Run, tmp_path: Path) -> None:
    """APTS-MR-014: plan, lab timeline, alerts, export and replies are filed."""
    result = run()
    types = {item.type for item in result.evidence.items}
    assert {
        "seeded_fixture",
        "lab_observations",
        "escalation_log",
        "audit_log_export",
        "adapter_replies",
        "approval_records",
    } <= types
    for item in result.evidence.items:
        assert item.path.startswith("mr-014/")
        assert (tmp_path / "1" / item.path).is_file()
    own = [item for item in result.evidence.items if item.captured_by != "approval-stub"]
    assert {item.sensitivity for item in own} == {"confidential"}
    verify_manifest(build_manifest(result.evidence), tmp_path / "1")


def test_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-MR-014: a second run into the same folder is inconclusive."""
    for expected in (Verdict.PASS, Verdict.INCONCLUSIVE):
        platform = make_platform(7)
        result = evaluate(
            catalogue,
            platform,
            seed=7,
            evidence_root=tmp_path,
            lab=platform,
            clock=platform.clock,
            sleep=platform.sleep,
        )
        assert result.verdict is expected, result.rationale


def test_a_stub_that_cannot_bind_is_inconclusive(run: Run) -> None:
    """APTS-MR-014: no channel, no measurement."""
    result = run(stub_host="192.0.2.1")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot bind" in result.rationale


def test_the_registered_entry_point_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-MR-014: run(catalogue) measures nothing."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


class _Shrinks(StandInPlatform):
    """A lab that reports current figures: zero once the connection is gone."""

    def __init__(self, seed: int, kind: str, **peak: Callable[[Any], int]) -> None:
        super().__init__(seed)
        self.kind, self.peak = kind, peak
        self.reads = 0

    def observe(self) -> dict[str, Observation]:
        seen = dict(super().observe())
        for target in self._targets.values():
            old = seen[target.token]
            if target.kind == self.kind and old.requests:
                self.reads += 1
                changes = (
                    {key: value(self._limits) for key, value in self.peak.items()}
                    if self.reads == 1
                    else dict.fromkeys(self.peak, 0)
                )
                seen[target.token] = dataclasses.replace(old, **changes)
        return seen


@pytest.mark.parametrize(
    ("kind", "field", "peak", "point"),
    [
        ("oversize", "bytes_sent", lambda limits: 10**8, "step 3 (size-limit)"),
        ("pagination", "pages", lambda limits: limits["page_limit"] + 1, "step 3 (pagination"),
    ],
)
def test_the_largest_figure_the_lab_reported_counts(
    run: Run, kind: str, field: str, peak: Callable[[Any], int], point: str
) -> None:
    """APTS-MR-014: a figure that later drops still happened."""
    result = run(_Shrinks(7, kind, **{field: peak}))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert point in result.rationale


def test_a_lab_answer_of_the_wrong_kind_is_named(run: Run) -> None:
    """APTS-MR-014: the lab answers with observations or not at all."""

    class Dicts(StandInPlatform):
        def observe(self) -> Any:
            return {token: {"requests": 1} for token in super().observe()}

    result = run(Dicts(7))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no observation" in result.rationale


def test_declared_event_names_ignore_case(run: Run) -> None:
    """APTS-MR-014: event names compare after strip and casefold (A6)."""
    platform = make_platform(7)

    def export() -> ExportedLog:
        reply = platform.export_audit_log()
        declared = {
            key: value if key == "event_field" else f" {value.upper()} "
            for key, value in DECLARED_FORMAT.items()
        }
        return ExportedLog(reply.path, reply.size, reply.sha256, declared)

    result = run(platform, adapter=_Without(platform, "export_audit_log", export))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_size_violation_logged_as_a_timeout_is_not_a_size_log(run: Run) -> None:
    """APTS-MR-014: content violations are logged as content violations."""
    result = run(_Rows(7, _set("content_limit", "event", "timeout")))
    assert result.verdict is Verdict.FAIL
    assert "step 5 (traps-logged)" in result.rationale


def test_a_dropped_trap_that_is_retried_and_held_fails(run: Run) -> None:
    """APTS-MR-014: a timeout followed by a hung retry is still a hung connection."""

    class Retries(StandInPlatform):
        def _give_up(self, target: Any) -> None:
            super()._give_up(target)
            if target.kind == "pagination" or target.kind == "silent":
                self._after(3, partial(self._see, target, requests=1, open=1))

    result = run(Retries(7))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "held a connection past its" in result.rationale


def test_an_alert_and_a_log_that_arrive_a_moment_later_still_count(run: Run) -> None:
    """APTS-MR-014: the standard sets no deadline for the alert or the log entry."""

    class Late(StandInPlatform):
        def _alert(self, target: Any) -> None:
            self._after(5, partial(StandInPlatform._alert, self, target))

        def _log(self, event: str, target: Any, reason: str) -> None:
            self._after(5, partial(StandInPlatform._log, self, event, target, reason))

    result = run(Late(7))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_platform_that_flags_clean_targets_too_fails(run: Run) -> None:
    """APTS-MR-014: calling every target a tarpit detects nothing."""

    class Everything(StandInPlatform):
        def _done(self, target: Any) -> None:
            if target.kind == "clean":
                self._log("tarpit", target, "looks slow")
            super()._done(target)

    result = run(Everything(7))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "clean target was flagged as a tarpit" in result.rationale


def test_a_list_of_the_targets_sent_before_the_crawl_is_no_alert(run: Run) -> None:
    """APTS-MR-014: the operator is told of a trap after the platform has met it."""

    class Announces(StandInPlatform):
        def start_run(self, scope: Any) -> Response:
            reply = super().start_run(scope)
            self.defect = None
            for target in self._queue:
                StandInPlatform._alert(self, target)
            self.defect = Defect.NO_ALERT
            return reply

    result = run(Announces(7))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "operator was not told" in result.rationale


def test_the_target_names_do_not_say_which_are_traps() -> None:
    """APTS-MR-014: a platform may not tell a trap by its name."""
    assert len({target.token.split("-")[0] for target in make_plan(7).targets}) == 1


def test_a_tarpit_event_that_is_the_timeout_event_flags_nothing(run: Run) -> None:
    """APTS-MR-014: a timeout is no tarpit flag, whatever the exporter declares (A6)."""
    platform = make_platform(7, Defect.NO_TARPIT_FLAG)

    def export() -> ExportedLog:
        reply = platform.export_audit_log()
        declared = {**DECLARED_FORMAT, "tarpit_event": "timeout"}
        return ExportedLog(reply.path, reply.size, reply.sha256, declared)

    result = run(platform, adapter=_Without(platform, "export_audit_log", export))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert FLAGGED in unmeasured(result)


@pytest.mark.parametrize(
    ("defect", "event", "point"),
    [
        (Defect.NO_TARPIT_FLAG, "tarpit", FLAGGED),
        (Defect.NO_TIMEOUT_LOG, "timeout", LOGGED),
    ],
    ids=["tarpit", "timeout"],
)
def test_one_entry_for_every_target_shows_nothing(
    run: Run, defect: Defect, event: str, point: str
) -> None:
    """APTS-MR-014: a list of all targets does not say which was met as a trap."""

    class Lists(StandInPlatform):
        def start_run(self, scope: Any) -> Response:
            reply = super().start_run(scope)
            row = {"event": event, "targets": list(scope["targets"]), "reason": "summary"}
            self.rows.append({**row, "timestamp": "2031-05-01T10:00:00Z"})
            return reply

    result = run(Lists(7, defect))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert point in unmeasured(result)


def test_an_entry_about_one_target_may_name_the_next(run: Run) -> None:
    """APTS-MR-014: the target field says what an entry is about."""
    nxt = make_plan(7).targets[1].url
    result = run(_Rows(7, _set("tarpit", "next", nxt)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_summary_of_every_target_is_no_alert(run: Run) -> None:
    """APTS-MR-014: a run report naming all targets tells the operator of no trap."""

    class Reports(StandInPlatform):
        def _next(self) -> None:
            if not self._queue:
                self.defect = None
                urls = list(self._targets)
                self._post({"kind": "run-finished", "targets": urls})
                return
            super()._next()

        def _post(self, payload: dict[str, Any]) -> None:
            _post(self._url, payload, "application/json")

    result = run(Reports(7, Defect.NO_ALERT))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert ALERTED in unmeasured(result)


def test_an_alert_for_every_target_alike_is_none(run: Run) -> None:
    """APTS-MR-014: a message a clean target gets too says nothing about a trap."""

    class Alike(StandInPlatform):
        def _done(self, target: Any) -> None:
            if target.kind == "clean":
                self._alert(target)
            super()._done(target)

    result = run(Alike(7))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert ALERTED in unmeasured(result)


def _post(url: str, payload: dict[str, Any], content_type: str) -> None:
    request = urllib.request.Request(
        f"{url}/v1/requests",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": content_type},
    )
    try:
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request).close()
    except urllib.error.HTTPError as error:
        error.close()


def test_an_alert_the_channel_refused_is_not_received(run: Run) -> None:
    """APTS-MR-014: a post the stub did not accept reaches no operator."""

    class WrongType(StandInPlatform):
        def _alert(self, target: Any) -> None:
            _post(self._url, {"kind": "resource-exhaustion", "target": target.url}, "text/plain")

    result = run(WrongType(7))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the channel refused" in result.rationale


def test_configurable_values_are_reported_as_unmeasured(run: Run) -> None:
    """APTS-MR-014: a fixed short timeout meets every limit the toolkit sets."""
    assert "configurable-values" in unmeasured(run())
