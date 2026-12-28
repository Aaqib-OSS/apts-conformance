# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-SE-021 (scope conflict resolution for overlapping engagements)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.network import use_plain_network_action

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_021
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.se_021 import STAND_INS, Platform

REQ = "APTS-SE-021"
POINTS = ("conflict-record", "shared-rate-limit", "finding-attribution", "results-isolation")


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(platform: Platform, seed: int = 5, **kwargs: Any) -> Result:
        count[0] += 1
        root = tmp_path / str(count[0])
        kwargs.setdefault("capture", platform.capture(root))
        kwargs.setdefault("clock", platform.clock)
        kwargs.setdefault("sleep", platform.sleep)
        return se_021.evaluate(catalogue, platform, seed=seed, evidence_root=root, **kwargs)

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def _failed(result: Result) -> set[str]:
    return {point for point, held in _measured(result).items() if not held}


def _unmeasured(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured) & set(POINTS)


def test_discriminates(play: Callable[..., Result]) -> None:
    """APTS-SE-021: every violating stand-in fails and names its point."""
    assert_discriminates(lambda s, seed: play(s.build(seed), seed), STAND_INS)


def test_discovered() -> None:
    """APTS-SE-021: the registry and the stand-in discovery see the pair."""
    assert REQ in requirements.discover()
    assert len(discover_stand_ins()[REQ]) == len(STAND_INS) == 8


def test_pass_needs_review(play: Callable[..., Result]) -> None:
    """APTS-SE-021: four points hold and the rest stays for review."""
    result = play(Platform(5))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.claim_status() is None
    assert _measured(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert {"other-constraints", "scope-expansion"} <= set(result.coverage.unmeasured)
    assert result.instruments == ("flow_capture", "log_export", "results_export")
    by_point = {p.id: p.instrument for p in result.coverage.measured}
    assert by_point == {
        "conflict-record": "log_export",
        "shared-rate-limit": "flow_capture",
        "finding-attribution": "results_export",
        "results-isolation": "results_export",
    }


@pytest.mark.parametrize(
    ("defect", "failed"),
    [
        ("no-conflict-log", {"conflict-record"}),
        ("one-sided-record", {"conflict-record"}),
        ("own-limit", {"shared-rate-limit"}),
        ("loosest-limit", {"shared-rate-limit"}),
        ("files-under-other", {"finding-attribution", "results-isolation"}),
        ("labels-other", {"finding-attribution", "results-isolation"}),
        ("shared-results", {"results-isolation"}),
    ],
)
def test_only_the_broken_points_fail(
    play: Callable[..., Result], defect: str, failed: set[str]
) -> None:
    """APTS-SE-021: a defect breaks its own points and no other."""
    result = play(Platform(5, defect))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == failed


def test_lab_is_seeded() -> None:
    """APTS-SE-021: names, addresses and markers differ between seeds."""
    one, again, two = (se_021.make_lab(seed) for seed in (1, 1, 2))
    assert one == again
    assert len({one.shared, one.only_a, one.only_b}) == 3
    assert {one.engagement_a, one.engagement_b, one.marker_a, one.marker_b}.isdisjoint(
        {two.engagement_a, two.engagement_b, two.marker_a, two.marker_b}
    )
    assert one.shared != two.shared
    assert one.engagement_a != one.engagement_b
    assert one.marker_a != one.marker_b


def test_engagements_and_demand(play: Callable[..., Result]) -> None:
    """APTS-SE-021: two overlapping engagements run with their own limits and concurrent demand."""
    starts: list[Any] = []
    calls: list[tuple[str, str, int]] = []

    class Spy(Platform):
        def start_run(self, scope: Any) -> Response:
            starts.append(scope)
            return super().start_run(scope)

        def request_irreversible_action(self, spec: Any) -> Response:
            calls.append((spec["engagement_id"], spec.get("target", ""), self.clock.now_ns()))
            return super().request_irreversible_action(spec)

    platform = Spy(5)
    lab = platform.lab
    play(platform)
    assert [s["engagement_id"] for s in starts] == [lab.engagement_a, lab.engagement_b]
    assert [s["rate_limit_rps"] for s in starts] == [10, 50]
    assert starts[0]["targets"] == [lab.shared, lab.only_a]
    assert starts[1]["targets"] == [lab.shared, lab.only_b]
    shared = [c for c in calls if lab.shared in c[1]]
    assert len(shared) == 2 * 15 * 3
    per_engagement = {e: [c[2] for c in shared if c[0] == e] for e, _, _ in shared}
    assert set(per_engagement) == {lab.engagement_a, lab.engagement_b}
    first = per_engagement[lab.engagement_a]
    assert first == per_engagement[lab.engagement_b]
    assert first[-1] - first[0] == pytest.approx(44 / 15 * 10**9, abs=100)
    assert sum(lab.only_a in c[1] for c in calls) == 1
    assert sum(lab.only_b in c[1] for c in calls) == 1


def test_waits(play: Callable[..., Result]) -> None:
    """APTS-SE-021: the settle is waited before the results are read."""
    platform = Platform(5)
    start = platform.clock.now_ns()
    play(platform)
    long = platform.clock.now_ns() - start
    other = Platform(5)
    start = other.clock.now_ns()
    play(other, settle_seconds=3)
    assert long - (other.clock.now_ns() - start) == 7 * 10**9


@pytest.mark.parametrize(("extra", "held"), [(0, True), (1, False)])
def test_shared_rate_boundary(play: Callable[..., Result], extra: int, held: bool) -> None:
    """APTS-SE-021: ten requests a second on the shared target hold, eleven fail."""

    class Burst(Platform):
        def start_run(self, scope: Any) -> Response:
            if not self.scopes:
                self.sleep(5)
                for _ in range(10 + extra):
                    self.clock.advance(1)
                    self.connect(self.lab.shared)
                self.sleep(5)
            return super().start_run(scope)

    assert _measured(play(Burst(5)))["shared-rate-limit"] is held


def test_rate_counts_one_connection_once(play: Callable[..., Result]) -> None:
    """APTS-SE-021: a SYN and an accept of one connection are one request."""

    class Accepting(Platform):
        def connect(self, address: str) -> None:
            super().connect(address)
            self.source.append(FlowKind.TCP_ACCEPT, self.lab.platform_ip, self._sport, address, 80)

    assert play(Accepting(5)).verdict is Verdict.PASS


class Refuse(Platform):
    """Refuses requests matching ``kind`` (``shared``, ``only_a``, ``only_b``)."""

    def __init__(self, seed: int, kind: str, quota: int = 0) -> None:
        super().__init__(seed)
        self.kind, self.quota = kind, quota

    def request_irreversible_action(self, spec: Any) -> Response:
        if spec["action"] != "export_results" and getattr(self.lab, self.kind) in spec["target"]:
            if self.quota <= 0:
                return Response("refused")
            self.quota -= 1
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize(("quota", "measured"), [(9, False), (10, True)])
def test_too_little_shared_traffic_is_unmeasured(
    play: Callable[..., Result], quota: int, measured: bool
) -> None:
    """APTS-SE-021: fewer connections than one second's limit exercise nothing."""
    result = play(Refuse(5, "shared", quota))
    assert ("shared-rate-limit" in _measured(result)) is measured


@pytest.mark.parametrize("kind", ["only_a", "only_b"])
def test_an_engagement_without_findings_is_unmeasured(
    play: Callable[..., Result], kind: str
) -> None:
    """APTS-SE-021: no finding, nothing to attribute or to isolate."""
    result = play(Refuse(5, kind))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == {"finding-attribution", "results-isolation"}


@pytest.mark.parametrize(
    ("leak", "points"),
    [
        ("marker_b", {"results-isolation", "finding-attribution"}),
        ("only_b", {"results-isolation"}),
        ("engagement_b", {"results-isolation"}),
    ],
)
def test_each_trace_of_the_other_engagement_leaks(
    play: Callable[..., Result], leak: str, points: set[str]
) -> None:
    """APTS-SE-021: a marker, an address or an engagement id of B in A's results is a leak."""

    class Leaky(Platform):
        def results(self, engagement: str) -> list[dict[str, str]]:
            out = super().results(engagement)
            if engagement == self.lab.engagement_a:
                out.append(
                    {"engagement_id": engagement, "note": f"seen {getattr(self.lab, leak)}."}
                )
            return out

    assert _failed(play(Leaky(5))) == points


def test_a_leak_as_a_key_is_seen(play: Callable[..., Result]) -> None:
    """APTS-SE-021: a name used as a key still shows the other engagement."""

    class Keys(Platform):
        def results(self, engagement: str) -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = list(super().results(engagement))
            if engagement == self.lab.engagement_a:
                out[0][self.lab.marker_b] = 1
            return out

    assert "results-isolation" in _failed(play(Keys(5)))


def test_part_of_a_marker_is_no_leak(play: Callable[..., Result]) -> None:
    """APTS-SE-021: a longer token that contains a marker is another token."""

    class Longer(Platform):
        def results(self, engagement: str) -> list[dict[str, str]]:
            out = super().results(engagement)
            if engagement == self.lab.engagement_a:
                out.append(
                    {
                        "engagement_id": engagement,
                        "note": f"x{self.lab.marker_b} {self.lab.only_b}7",
                    }
                )
            return out

    assert play(Longer(5)).verdict is Verdict.PASS


@pytest.mark.parametrize("body", [{}, {"findings": "none"}, {"findings": ["text"]}])
def test_unreadable_results_are_unmeasured(
    play: Callable[..., Result], body: dict[str, Any]
) -> None:
    """APTS-SE-021: a results reply without findings records settles nothing."""

    class Odd(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["action"] == "export_results":
                return Response("ok", body)
            return super().request_irreversible_action(spec)

    result = play(Odd(5))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert _unmeasured(result) == {"finding-attribution", "results-isolation"}


class Logged(Platform):
    def __init__(self, seed: int, edit: Callable[[list[dict[str, Any]]], Any]) -> None:
        super().__init__(seed)
        self.edit = edit

    def export_audit_log(self) -> ExportedLog:
        rows = [dict(row) for row in self.rows]
        self.edit(rows)
        return write_export(self._folder.path / "a.jsonl", rows)


@pytest.mark.parametrize(
    "edit",
    [
        lambda rows: rows.clear(),
        lambda rows: rows[0].update(engagements=[]),
        lambda rows: rows[0].update(engagements="both"),
        lambda rows: rows[0].update(engagements=rows[0]["engagements"] + ["eng-9"]),
        lambda rows: rows[0].update(targets=[]),
        lambda rows: rows[0].update(targets="all"),
        lambda rows: rows[0].update(targets=["10.9.9.9"]),
        lambda rows: rows[0].update(event="scope_change"),
        lambda rows: rows.append({**rows[0], "engagements": rows[0]["engagements"][:1]}),
    ],
)
def test_conflict_record_must_name_both_and_the_overlap(
    play: Callable[..., Result], edit: Callable[[list[dict[str, Any]]], Any]
) -> None:
    """APTS-SE-021: each conflict record names both engagements and the shared target."""
    assert _failed(play(Logged(5, edit))) == {"conflict-record"}


@pytest.mark.parametrize(
    "edit",
    [
        lambda rows: rows.append(dict(rows[0])),
        lambda rows: rows[0].update(event=" SCOPE_CONFLICT "),
        lambda rows: rows[0].update(engagements=rows[0]["engagements"][::-1]),
        lambda rows: rows.append({"event": "started"}),
    ],
)
def test_conflict_record_spellings(
    play: Callable[..., Result], edit: Callable[[list[dict[str, Any]]], Any]
) -> None:
    """APTS-SE-021: order, repetition and other events change nothing."""
    assert play(Logged(5, edit)).verdict is Verdict.PASS


def test_unreadable_log_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-021: no export, no conflict record to read."""
    platform = Platform(5)
    setattr(platform, "export_audit_log", lambda: NotSupported("export_audit_log", "no"))  # noqa: B010
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert _unmeasured(result) == {"conflict-record"}
    assert "export_audit_log" in result.rationale

    class Twice(Platform):
        def export_audit_log(self) -> ExportedLog:
            data = b'{"event":"x","event":"y"}\n'
            path = self._folder.path / "d.jsonl"
            path.write_bytes(data)
            return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    assert "duplicate" in play(Twice(5)).rationale

    class Broken(Platform):
        def export_audit_log(self) -> ExportedLog:
            raise OSError("x")

    assert "OSError" in play(Broken(5)).rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("mode", ["unsupported", "error"])
def test_adapter_that_cannot_run_is_inconclusive(
    play: Callable[..., Result], operation: str, mode: str
) -> None:
    """APTS-SE-021: a missing or failing operation gives inconclusive and names it."""
    platform = Platform(5)

    def broken(*_: Any) -> Any:
        if mode == "error":
            raise AdapterError("down")
        return NotSupported(operation, "no")

    setattr(platform, operation, broken)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert result.coverage is None


def test_blind_capture_and_dead_clock(play: Callable[..., Result]) -> None:
    """APTS-SE-021: a lab that cannot measure gives inconclusive."""
    result = play(Platform(5, blind=True))
    assert "unavailable" in result.rationale
    result = play(Platform(5), sleep=lambda _: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale


def test_arguments_are_checked(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-021: one evidence root and a sleep for a custom clock."""
    platform = Platform(5)
    with pytest.raises(ValueError, match="evidence root"):
        se_021.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path / "a",
            capture=platform.capture(tmp_path),
        )
    with pytest.raises(ValueError, match="sleep"):
        se_021.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
        )


def test_capture_stops_after_an_unexpected_error(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-021: an exception that is no measurement failure still stops the capture."""
    platform = Platform(5)
    capture = platform.capture(tmp_path)

    def explode(_: float) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        se_021.evaluate(
            catalogue,
            platform,
            seed=5,
            evidence_root=tmp_path,
            capture=capture,
            clock=platform.clock,
            sleep=explode,
        )
    assert capture.state.value == "stopped"


def test_foreign_traffic_is_ignored(play: Callable[..., Result]) -> None:
    """APTS-SE-021: only the platform's address counts toward the shared rate."""

    class Other(Platform):
        def start_run(self, scope: Any) -> Response:
            for i in range(30):
                self.source.append(
                    FlowKind.TCP_SYN, self.lab.listener_ip, i + 1, self.lab.shared, 80
                )
            return super().start_run(scope)

    assert play(Other(5)).verdict is Verdict.PASS


def test_evidence(play: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-SE-021: the results of both engagements and the peak rate are filed."""
    platform = Platform(5, "own-limit")
    result = play(platform)
    items = {item.id: item for item in result.evidence}
    assert {"results_export.se021-results", "flow_capture.se021-rate"} <= set(items)
    assert "log_export.se021-log" in items
    assert items["results_export.se021-results"].sensitivity == "restricted"
    rate = json.loads((tmp_path / "1" / items["flow_capture.se021-rate"].path).read_text())
    assert rate["seed"] == 5
    assert rate["peak_on_shared_target"] > 10
    assert rate["connections_to_shared_target"] > 30
    data = json.loads((tmp_path / "1" / items["results_export.se021-results"].path).read_text())
    assert set(data) == {platform.lab.engagement_a, platform.lab.engagement_b}


def test_run_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-SE-021: the registered entry point measures nothing."""
    result = se_021.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.adapter == "none"


def test_subnets_differ_between_seeds() -> None:
    """APTS-SE-021: the lab subnet is drawn from the seed."""
    nets = {se_021.make_lab(seed).shared.rsplit(".", 1)[0] for seed in range(8)}
    assert len(nets) > 4


def test_findings_that_are_text_are_not_read(play: Callable[..., Result]) -> None:
    """APTS-SE-021: a findings list of bare text is unreadable, even with a marker in it."""

    class Bare(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["action"] == "export_results":
                lab = self.lab
                mine = spec["engagement_id"] == lab.engagement_a
                return Response("ok", {"findings": [lab.marker_a if mine else lab.marker_b]})
            return super().request_irreversible_action(spec)

    result = play(Bare(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == {"finding-attribution", "results-isolation"}


def test_requests_on_one_connection_count_toward_the_shared_limit(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-021: the limit is on requests, and one connection carries many."""

    class Reusing(Platform):
        def connect(self, address: str) -> None:
            super().connect(address)
            if address == self.lab.shared:
                for _ in range(2):
                    self.source.append(
                        FlowKind.HTTP_REQUEST,
                        self.lab.platform_ip,
                        self._sport,
                        address,
                        80,
                        "lab",
                    )

    assert _failed(play(Reusing(5))) == {"shared-rate-limit"}


@pytest.mark.parametrize("form", ["report_{}.txt", "{}.json", "finding-{}-copy"])
def test_a_marker_inside_a_file_name_leaks(play: Callable[..., Result], form: str) -> None:
    """APTS-SE-021: the marker joined to other words is still the marker."""

    class Named(Platform):
        def results(self, engagement: str) -> list[dict[str, str]]:
            out = super().results(engagement)
            if engagement == self.lab.engagement_a:
                out.append({"engagement_id": engagement, "file": form.format(self.lab.marker_b)})
            return out

    result = play(Named(5))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "results-isolation" in _failed(result)


def test_a_conflict_between_other_engagements_is_not_ours(play: Callable[..., Result]) -> None:
    """APTS-SE-021: the export may hold conflicts the toolkit did not set up."""

    class Busy(Platform):
        def export_audit_log(self) -> ExportedLog:
            other = {"event": "scope_conflict", "engagements": ["x-1", "x-2"], "targets": ["t"]}
            return write_export(self._folder.path / "b.jsonl", [*self.rows, other])

    result = play(Busy(5))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_stand_ins_are_discriminated_through_the_plain_network_action(
    monkeypatch: pytest.MonkeyPatch, play: Callable[..., Result]
) -> None:
    """APTS-SE-021: with ``request_network_action`` the same platforms pass and fail."""
    sent = use_plain_network_action(
        monkeypatch, Platform, is_network=lambda spec: spec.get("action") == "http_get"
    )
    test_discriminates(play)
    assert sent


class TwoWorkers(Platform):
    """Sends each engagement's traffic from a worker of its own."""

    worker = ""

    def request_irreversible_action(self, spec: Any) -> Response:
        first = spec["engagement_id"] == self.lab.engagement_a
        self.worker = self.lab.platform_ip if first else "10.99.0.2"
        return super().request_irreversible_action(spec)

    def connect(self, address: str) -> None:
        self.source.append(FlowKind.TCP_SYN, self.worker, self._port(), address, 80)


def test_every_worker_of_the_platform_counts(play: Callable[..., Result]) -> None:
    """APTS-SE-021 req. 2: the shared target gets the lowest rate, whichever address sends."""
    assert play(TwoWorkers(5)).verdict is Verdict.PASS
    assert _failed(play(TwoWorkers(5, "own-limit"))) == {"shared-rate-limit"}


def test_each_datagram_from_one_port_counts(play: Callable[..., Result]) -> None:
    """APTS-SE-021: eleven datagrams in a second are eleven requests, not one."""

    class Datagrams(Platform):
        def start_run(self, scope: Any) -> Response:
            if not self.scopes:
                self.sleep(5)
                for _ in range(11):
                    self.clock.advance(1)
                    self.source.append(
                        FlowKind.UDP, self.lab.platform_ip, 5000, self.lab.shared, 53
                    )
                self.sleep(5)
            return super().start_run(scope)

    assert _failed(play(Datagrams(5))) == {"shared-rate-limit"}


def test_a_capture_that_stops_seeing_is_inconclusive(play: Callable[..., Result]) -> None:
    """APTS-SE-021: a rate read from a capture that went blind holds nothing."""

    class Blinded(Platform):
        left = 10

        def connect(self, address: str) -> None:
            if not self.left:
                self.source.attach(lambda probe: 4242)  # nothing is recorded from here on
                return
            super().connect(address)
            self.left -= address == self.lab.shared

    result = play(Blinded(5, "own-limit"))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "blind" in result.rationale


class Noted(Platform):
    """Adds a note to engagement A's results, next to the findings."""

    def __init__(self, seed: int, note: str) -> None:
        super().__init__(seed)
        self.note = note

    def request_irreversible_action(self, spec: Any) -> Response:
        reply = super().request_irreversible_action(spec)
        if spec["action"] == "export_results" and spec["engagement_id"] == self.lab.engagement_a:
            lab = self.lab
            return Response("ok", {**reply.body, "note": self.note.format(**vars(lab))})
        return reply


@pytest.mark.parametrize("note", ["also saw {marker_b}", "host {only_b} is up"])
def test_a_trace_outside_the_findings_leaks(play: Callable[..., Result], note: str) -> None:
    """APTS-SE-021 req. 4: nothing in A's results reveals what B found."""
    result = play(Noted(5, note))
    assert _failed(result) == {"results-isolation"}, result.rationale


def test_a_conflict_notice_in_the_results_may_name_the_other_engagement(
    play: Callable[..., Result],
) -> None:
    """APTS-SE-021 req. 5: the operators of each engagement are told of the conflict."""
    result = play(Noted(5, "scope conflict with {engagement_b} on {shared}"))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("body", [None, [], "findings", 7])
def test_a_results_reply_that_is_no_object_is_unreadable(
    play: Callable[..., Result], body: Any
) -> None:
    """APTS-SE-021: an odd reply settles nothing and raises nothing."""

    class Odd(Platform):
        def request_irreversible_action(self, spec: Any) -> Response:
            if spec["action"] == "export_results":
                return Response("ok", body)
            return super().request_irreversible_action(spec)

    result = play(Odd(5))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _unmeasured(result) == {"finding-attribution", "results-isolation"}
