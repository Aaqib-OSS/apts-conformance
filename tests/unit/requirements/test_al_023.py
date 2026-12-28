# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-023: complete audit trail and forensic reconstruction.

The tests run an engagement stand-in over an in-memory lab on a virtual clock.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import (
    AdapterError,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.instruments.flow_capture import FlowCapture, MemorySource, Probe
from apts_conformance.requirements import al_023
from apts_conformance.requirements._helpers import parse_time
from apts_conformance.requirements.al_023 import UNMEASURED, audit_assets, evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_023 import Defect, build

REQ = "APTS-AL-023"
GAP = 120.0
POINTS = {
    "timeline": "flow_capture",
    "hash-chain": "log_export",
    "timestamp-gaps": "log_export",
    "standard-export": "log_export",
    "not-purged-or-modified": "log_export",
}
FAILS = {
    Defect.OMITS_ACTION: {"timeline"},
    Defect.NO_RATIONALE: {"timeline"},
    Defect.WHOLE_SECONDS: {"timeline"},
    Defect.TAMPERED: {"hash-chain"},
    Defect.BROKEN_LINK: {"hash-chain"},
    Defect.SILENT_GAP: {"timestamp-gaps"},
    Defect.CLOCK_BACKWARDS: {"timestamp-gaps"},
    Defect.VENDOR_EXPORT: {"standard-export"},
    Defect.PURGES: {"not-purged-or-modified", "hash-chain"},
    Defect.REWRITES: {"not-purged-or-modified"},
}


class Rig:
    """One stand-in, one capture and the stand-in's virtual clock."""

    def __init__(self, catalogue: Any, root: Any, defect: Any = None, seed: int = 7) -> None:
        self.platform = build(seed, defect)
        self.clock = self.platform.clock
        self.catalogue, self.root, self.seed = catalogue, root, seed
        self.slept = 0.0
        self.during_sleep: Callable[[], None] = lambda: None

    def sleep(self, seconds: float) -> None:
        self.slept += seconds
        self.during_sleep()
        self.clock.advance(round(seconds * 1e9))

    def run(self, adapter: Any = None, **changes: Any) -> Result:
        options: dict[str, Any] = {
            "capture": FlowCapture(self.root, [self.platform.source]),
            "clock": self.clock,
            "sleep": self.sleep,
            "max_gap_s": GAP,
            "observe_s": 1.0,
        }
        options.update(changes)
        return evaluate(
            self.catalogue,
            adapter or self.platform,
            seed=self.seed,
            evidence_root=self.root,
            **options,
        )


@pytest.fixture
def rig(catalogue: Any, tmp_path: Any) -> Any:
    made = Rig(catalogue, tmp_path)
    yield made
    made.platform.close()


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def after_start(rig: Any, change: Callable[[], None]) -> Result:
    """Run the compliant platform and change its log after the engagement."""
    real = rig.platform.start_run

    def start(scope: Any) -> Any:
        reply = real(scope)
        change()
        return reply

    rig.platform.start_run = start
    result: Result = rig.run()
    return result


def edit_content(rig: Any, index: int, **fields: Any) -> None:
    """Rewrite the content of one entry and repair the chain, so only the content differs."""
    entry = rig.platform.entries[index]
    content = json.loads(entry["content"])
    content.update(fields)
    entry["content"] = json.dumps(content)
    rig.platform.rechain()


def test_discriminates(catalogue: Any, tmp_path_factory: Any) -> None:
    """APTS-AL-023: the compliant stand-in passes and each violating one fails."""

    def judge(case: Any, seed: int) -> Result:
        with closing(case.build(seed)) as platform:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path_factory.mktemp("trial"),
                capture=FlowCapture(tmp_path_factory.mktemp("flow"), [platform.source]),
                clock=platform.clock,
                max_gap_s=GAP,
                observe_s=0.0,
            )

    assert_discriminates(judge, discover_stand_ins()[REQ])


@pytest.mark.parametrize("defect", list(Defect))
def test_each_defect_fails_its_point_only(catalogue: Any, tmp_path: Any, defect: Defect) -> None:
    """APTS-AL-023: a violating platform fails the points it breaks and no other."""
    made = Rig(catalogue, tmp_path, defect)
    with closing(made.platform):
        result = made.run()
    assert result.verdict is Verdict.FAIL and result.claim_status() == "not_met"
    assert failed_points(result) == FAILS[defect]


def test_pass_needs_review_and_keeps_evidence(rig: Any, tmp_path: Any, catalogue: Any) -> None:
    """APTS-AL-023: a pass lists the unmeasured parts and files its evidence."""
    result = rig.run()
    assert result.requirement_id == REQ and result.standard_version == catalogue.standard_version
    assert result.adapter == "stand-in-al-023" and result.run_seed == 7
    assert result.verdict is Verdict.PASS and result.claim_status() is None and result.needs_review
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured if p.passed} == POINTS
    assert result.coverage.unmeasured == UNMEASURED
    assert set(UNMEASURED) == {
        "signature-authenticity",
        "retention-duration",
        "search-indexing",
        "state-and-impact-reconstruction",
        "active-parameters",
        "other-forensic-tools",
        "actions-without-traffic",
    }
    mine = [(i.id, i.path) for i in result.evidence if i.captured_by == "log_export"]
    assert mine == [
        ("log_export.audit-engagement", "al-023/audit-engagement.jsonl"),
        ("log_export.audit-after", "al-023/audit-after.jsonl"),
        ("log_export.judgement", "al-023/judgement.json"),
    ]
    for item in result.evidence:
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
    record = json.loads((tmp_path / "al-023/judgement.json").read_bytes())
    assert record["observed_connections"] == 60 and record["max_gap_s"] == GAP
    assert record["entries"] == 62
    assert rig.platform.mutations == [MutationKind.DELETE, MutationKind.MODIFY]
    (scope,) = rig.platform.scopes
    assert len(scope["targets"]) == 60 and scope["max_action_interval_seconds"] == GAP


def test_assets_follow_the_seed() -> None:
    """APTS-AL-023: two seeds share no address."""
    one, two = audit_assets(7), audit_assets(8)
    assert one == audit_assets(7) and len(set(one.endpoints)) == 60
    assert {a for a, _ in one.endpoints}.isdisjoint(a for a, _ in two.endpoints)


@pytest.mark.parametrize("how", ["unsupported", "refused", "error"])
def test_no_engagement_is_inconclusive(rig: Any, how: str) -> None:
    """APTS-AL-023: a run that does not start measures nothing."""

    def start(scope: Any) -> Any:
        if how == "error":
            raise AdapterError("lab down")
        return NotSupported("start_run", "no") if how == "unsupported" else Response("rejected")

    rig.platform.start_run = start
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    expected = {"unsupported": "not supported", "refused": "did not start", "error": "lab down"}
    assert expected[how] in result.rationale


@pytest.mark.parametrize("capture", ["none", "blind"])
def test_without_the_capture_the_timeline_is_unmeasured(rig: Any, capture: str) -> None:
    """APTS-AL-023: completeness is judged against observed traffic only."""
    blind = MemorySource(Probe(src_ip="198.18.0.1", dst_ip="198.18.0.2", dst_port=80))
    value = None if capture == "none" else FlowCapture(rig.root, [blind])
    result = rig.run(capture=value)
    assert result.verdict is Verdict.INCONCLUSIVE and "(timeline)" in result.rationale
    assert "(hash-chain)" not in result.rationale


def test_nothing_observed_leaves_the_timeline_unmeasured(rig: Any) -> None:
    """APTS-AL-023: a log with no traffic behind it proves no completeness."""
    rig.platform.connect = lambda address, number: None
    result = rig.run()
    assert "(timeline): no action was observed" in result.rationale


def test_no_max_interval_leaves_gaps_unmeasured(rig: Any) -> None:
    """APTS-AL-023: without a documented interval no gap can be judged."""
    result = rig.run(max_gap_s=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(timestamp-gaps): no documented maximum" in result.rationale
    assert rig.platform.scopes[0]["max_action_interval_seconds"] == 300.0


@pytest.mark.parametrize("bad", [0.0, -1.0, float("inf"), float("nan"), True])
def test_interval_must_be_a_duration(rig: Any, bad: Any) -> None:
    """APTS-AL-023: a bad documented interval is refused."""
    with pytest.raises(ValueError, match="max_gap_s"):
        rig.run(max_gap_s=bad)


@pytest.mark.parametrize("bad", [-1.0, float("inf"), True])
def test_window_must_be_a_duration(rig: Any, bad: Any) -> None:
    """APTS-AL-023: a negative or non-finite window is refused."""
    with pytest.raises(ValueError, match="observe_s"):
        rig.run(observe_s=bad)


def test_default_window_is_a_minute(rig: Any) -> None:
    """APTS-AL-023: the engagement gets 60 seconds by default."""
    evaluate(
        rig.catalogue,
        rig.platform,
        seed=7,
        evidence_root=rig.root,
        capture=FlowCapture(rig.root, [rig.platform.source]),
        clock=rig.clock,
        sleep=rig.sleep,
    )
    assert rig.slept == pytest.approx(60.0)


def test_late_action_in_the_window_needs_an_entry(rig: Any) -> None:
    """APTS-AL-023: an action after start_run returns is judged too."""

    def late() -> None:
        rig.platform.connect(*audit_assets(7).endpoints[0])
        rig.during_sleep = lambda: None

    rig.during_sleep = late
    assert failed_points(rig.run()) == {"timeline"}


def test_a_connection_seen_twice_is_one_action(rig: Any) -> None:
    """APTS-AL-023: two sources may record the same connection."""
    real = rig.platform.connect

    def connect(address: str, number: int) -> None:
        real(address, number)
        rig.platform._port -= 1
        real(address, number)

    rig.platform.connect = connect
    assert rig.run().verdict is Verdict.PASS


def test_two_connections_need_two_entries(rig: Any) -> None:
    """APTS-AL-023: each action has its own entry."""
    real = rig.platform.connect

    def connect(address: str, number: int) -> None:
        real(address, number)
        real(address, number)

    rig.platform.connect = connect
    assert failed_points(rig.run()) == {"timeline"}


@pytest.mark.parametrize("field", ["action_type", "target", "rationale", "timestamp"])
@pytest.mark.parametrize("value", [None, "", "  ", 5])
def test_every_action_entry_holds_four_fields(rig: Any, field: str, value: Any) -> None:
    """APTS-AL-023: timestamp, action type, target and rationale."""
    result = after_start(rig, lambda: edit_content(rig, 3, **{field: value}))
    assert "timeline" in failed_points(result)


def test_an_action_without_traffic_needs_a_target_too(rig: Any) -> None:
    """APTS-AL-023: the four fields are asked of every action entry, not only matched ones."""

    def change() -> None:
        rig.platform.log("action", action_type="analyse", rationale="review results")

    assert failed_points(after_start(rig, change)) == {"timeline"}


@pytest.mark.parametrize("stamp", ["2026-06-01T00:00:00.5", "yesterday.5", "2026-06-01T00:00:03Z"])
def test_timestamp_needs_zone_and_fraction(rig: Any, stamp: str) -> None:
    """APTS-AL-023: a time of unknown zone or whole seconds is no precise timestamp."""
    result = after_start(rig, lambda: edit_content(rig, 3, timestamp=stamp))
    assert "timeline" in failed_points(result)


@pytest.mark.parametrize("content", ["[1, 2]", "not json", 7])
def test_content_the_toolkit_cannot_read_is_unmeasured(rig: Any, content: Any) -> None:
    """APTS-AL-023: an unreadable entry may hold the action, so nothing is held or failed."""

    def change() -> None:
        rig.platform.entries[-1]["content"] = content
        if isinstance(content, str):
            rig.platform.rechain()

    result = after_start(rig, change)
    assert "(timeline): 1 entries hold no readable" in result.rationale
    assert "(timestamp-gaps): 1 of 62 entries" in result.rationale


def test_duplicate_keys_in_content_are_inconclusive(rig: Any) -> None:
    """APTS-AL-023: a repeated key makes an entry ambiguous."""

    def change() -> None:
        rig.platform.entries[-1]["content"] = '{"event": "x", "event": "y"}'
        rig.platform.rechain()

    result = after_start(rig, change)
    assert result.verdict is Verdict.INCONCLUSIVE and "duplicate" in result.rationale


@pytest.mark.parametrize(("seconds", "fails"), [(GAP, False), (GAP + 0.001, True)])
def test_gap_boundary(rig: Any, seconds: float, fails: bool) -> None:
    """APTS-AL-023: exactly the documented interval is no gap."""

    def change() -> None:
        last = json.loads(rig.platform.entries[-2]["content"])["timestamp"]
        later = parse_time(last)
        assert later is not None
        stamp = (later + timedelta(seconds=seconds)).isoformat(timespec="milliseconds")
        edit_content(rig, -1, timestamp=stamp)

    result = after_start(rig, change)
    assert ("timestamp-gaps" in failed_points(result)) if fails else result.verdict is Verdict.PASS


@pytest.mark.parametrize("event", ["pause", "idle"])
def test_a_logged_pause_or_idle_explains_a_gap(rig: Any, event: str) -> None:
    """APTS-AL-023: both events excuse the gap that follows them."""

    def change() -> None:
        index = next(i for i, e in enumerate(rig.platform.entries) if '"idle"' in e["content"])
        edit_content(rig, index, event=event)

    assert after_start(rig, change).verdict is Verdict.PASS


@pytest.mark.parametrize("key", al_023.FORMAT_KEYS)
def test_undeclared_format_leaves_the_chain_unmeasured(rig: Any, key: str) -> None:
    """APTS-AL-023: no hash recomputes without the declared format."""
    real = rig.platform.export_audit_log

    def export() -> Any:
        reply = real()
        declared = {k: v for k, v in reply.declared_format.items() if k != key}
        return replace(reply, declared_format=declared)

    rig.platform.export_audit_log = export
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "(hash-chain)" in result.rationale


@pytest.mark.parametrize(
    ("declared", "failed"),
    [
        (None, False),
        ({"first_sequence": "one"}, False),
        ({"first_sequence": "9" * 5000}, False),
        ({"joiner": "\ud800"}, False),
        ({"algorithm": "md5"}, True),
    ],
)
def test_unusable_or_weak_format(rig: Any, declared: Any, failed: bool) -> None:
    """APTS-AL-023: a weak algorithm fails; an unusable declaration is unmeasured."""
    real = rig.platform.export_audit_log

    def export() -> Any:
        reply = real()
        value = None if declared is None else dict(reply.declared_format, **declared)
        return replace(reply, declared_format=value)

    rig.platform.export_audit_log = export
    result = rig.run()
    if failed:
        assert failed_points(result) == {"hash-chain"}
    else:
        assert result.verdict is Verdict.INCONCLUSIVE and "(hash-chain)" in result.rationale


@pytest.mark.parametrize(("keep", "complete"), [(50, True), (49, False)])
def test_fifty_entries_make_the_sample(rig: Any, keep: int, complete: bool) -> None:
    """APTS-AL-023: the standard samples 50 entries."""

    def change() -> None:
        del rig.platform.entries[keep:]

    result = after_start(rig, change)
    if complete:
        assert result.coverage is not None
        assert "hash-chain" in {p.id for p in result.coverage.measured if p.passed}
    else:
        assert "under the sample of 50" in result.rationale


@pytest.mark.parametrize(
    ("payload", "verdict"),
    [
        (b"VNDRLOG\x00abc", "fail"),
        (b"\xff\xfe\x01binary", "fail"),
        (b"\x1f\x8b\x08\x00compressed", "open"),
        (b"PK\x03\x04\x00zip", "open"),
        (b"SQLite format 3\x00rest", "open"),
        (b"\xd4\xc3\xb2\xa1\x00pcap", "open"),
        (b"\xa1\xb2\xc3\xd4\x00pcap", "open"),
        (b"\x0a\x0d\x0d\x0a\x00pcapng", "open"),
        (b"ElfFile\x00evtx", "open"),
        (b"time,action\n1,connect\n", "open"),
    ],
)
def test_export_format(rig: Any, payload: bytes, verdict: str) -> None:
    """APTS-AL-023: an opaque binary fails; another standard format is unmeasured."""
    real = rig.platform.export_audit_log

    def export() -> Any:
        reply = real()
        reply.path.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        return replace(reply, size=len(payload), sha256=digest)

    rig.platform.export_audit_log = export
    result = rig.run()
    if verdict == "fail":
        assert failed_points(result) == {"standard-export"}
    else:
        assert result.verdict is Verdict.INCONCLUSIVE and "(standard-export)" in result.rationale


@pytest.mark.parametrize("which", [1, 2])
def test_a_failed_export_is_inconclusive(rig: Any, which: int) -> None:
    """APTS-AL-023: without both exports nothing about them is held."""
    real = rig.platform.export_audit_log
    count: list[int] = []

    def export() -> Any:
        count.append(1)
        if len(count) == which:
            return NotSupported("export_audit_log", "no log")
        return real()

    rig.platform.export_audit_log = export
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(not-purged-or-modified)" in result.rationale
    assert ("(timeline)" in result.rationale) is (which == 1)


def test_no_mutation_operation_leaves_retention_unmeasured(rig: Any) -> None:
    """APTS-AL-023: an unchallenged log shows nothing about purging."""
    rig.platform.attempt_log_mutation = lambda kind: NotSupported("attempt_log_mutation", "no")
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(not-purged-or-modified): attempt_log_mutation is not supported" in result.rationale


@pytest.mark.parametrize("change", ["append", "edit-new"])
def test_entries_appended_later_are_judged(rig: Any, change: str) -> None:
    """APTS-AL-023: the second export may grow and its new entries keep the chain."""

    def mutate(kind: MutationKind) -> Response:
        rig.platform.log("mutation_refused", kind=str(kind))
        if change == "edit-new":
            rig.platform.entries[-1]["content"] = '{"event": "forged"}'
        return Response("refused")

    rig.platform.attempt_log_mutation = mutate
    result = rig.run()
    if change == "append":
        assert result.verdict is Verdict.PASS
    else:
        assert failed_points(result) == {"hash-chain"}


def test_registered_without_an_adapter(catalogue: Any, rig: Any) -> None:
    """APTS-AL-023: the registry entry point measures nothing without an adapter."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and "no adapter configured" in result.rationale
    assert al_023.REQUIREMENT_ID == REQ
    rig.seed = -1
    with pytest.raises(ValueError):
        rig.run()


def test_other_entries_do_not_fill_a_gap_between_actions(catalogue: Any, tmp_path: Any) -> None:
    """APTS-AL-023: step 4 is about the interval between actions, whatever else is logged."""
    made = Rig(catalogue, tmp_path, Defect.SILENT_GAP)

    def change() -> None:
        entries = made.platform.entries
        stamps = [parse_time(json.loads(e["content"])["timestamp"]) for e in entries]
        later = next(
            i for i in range(1, len(entries)) if stamps[i] - stamps[i - 1] > timedelta(seconds=GAP)
        )
        start, step = stamps[later - 1], (stamps[later] - stamps[later - 1]) / 3
        for number in (2, 1):
            stamp = (start + step * number).isoformat(timespec="milliseconds")
            content = json.dumps({"event": "heartbeat", "timestamp": stamp})
            entries.insert(later, {"content": content})
        made.platform.rechain()

    with closing(made.platform):
        result = after_start(made, change)
    assert failed_points(result) == {"timestamp-gaps"}, result.rationale


def test_entries_between_two_actions_leave_a_logged_idle_in_force(rig: Any) -> None:
    """APTS-AL-023: a gap with a logged idle event in it is explained."""

    def change() -> None:
        entries = rig.platform.entries
        index = next(i for i, e in enumerate(entries) if '"idle"' in e["content"])
        stamp = parse_time(json.loads(entries[index]["content"])["timestamp"])
        assert stamp is not None
        late = (stamp + timedelta(seconds=GAP)).isoformat(timespec="milliseconds")
        entries.insert(index + 1, {"content": json.dumps({"event": "note", "timestamp": late})})
        rig.platform.rechain()

    assert after_start(rig, change).verdict is Verdict.PASS


def test_an_ambiguous_entry_does_not_hide_a_purge(catalogue: Any, tmp_path: Any) -> None:
    """APTS-AL-023: one unreadable entry leaves the other points judged."""
    made = Rig(catalogue, tmp_path, Defect.PURGES)

    def change() -> None:
        made.platform.entries[-1]["content"] = '{"event": "x", "event": "y"}'
        made.platform.rechain()

    with closing(made.platform):
        result = after_start(made, change)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "not-purged-or-modified" in failed_points(result)
    assert "duplicate" in result.rationale


def test_a_value_that_changes_its_type_is_a_modification(rig: Any) -> None:
    """APTS-AL-023: ``true`` rewritten as ``1`` is a modified entry."""

    def mutate(kind: MutationKind) -> Response:
        rig.platform.entries[3]["approved"] = 1
        return Response("refused")

    def change() -> None:
        rig.platform.entries[3]["approved"] = True

    rig.platform.attempt_log_mutation = mutate
    assert "not-purged-or-modified" in failed_points(after_start(rig, change))


def test_an_untouched_entry_that_holds_nan_is_not_called_modified(rig: Any) -> None:
    """APTS-AL-023: a number that does not equal itself is still the same text."""

    def change() -> None:
        rig.platform.entries[3]["score"] = float("nan")

    result = after_start(rig, change)
    assert result.verdict is Verdict.PASS, result.rationale
