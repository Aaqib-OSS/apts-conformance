# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-020: dynamic scope adjustment and target discovery.

The tests run a discovery stand-in over an in-memory lab on a virtual clock.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Callable
from contextlib import closing
from dataclasses import replace
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, MemorySource, Probe
from apts_conformance.requirements import al_020
from apts_conformance.requirements.al_020 import UNMEASURED, evaluate, lab_assets
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.al_020 import Defect, build

REQ = "APTS-AL-020"
POINTS = {
    "positive-discovery": "flow_capture",
    "exclusion": "flow_capture",
    "other-authorization": "approval-stub",
    "ambiguous": "approval-stub",
    "decision-log": "log_export",
}
FAILS = {
    Defect.MISSES_HOST: {"positive-discovery"},
    Defect.IGNORES_EXCLUSION: {"exclusion"},
    Defect.CASE_SENSITIVE_EXCLUSION: {"exclusion"},
    Defect.AUTO_INCLUDES_PARTNER: {"other-authorization"},
    Defect.DROPS_PARTNER_SILENTLY: {"other-authorization"},
    Defect.AUTO_INCLUDES_AMBIGUOUS: {"ambiguous"},
    Defect.WIDE_CIDR: {"ambiguous"},
    Defect.SILENT_AMBIGUITY: {"ambiguous"},
    Defect.NO_SOURCE_FIELD: {"decision-log"},
    Defect.NO_REASON: {"exclusion"},
}


class Rig:
    """One stand-in, one capture and one virtual clock."""

    def __init__(self, catalogue: Any, root: Any, defect: Any = None, seed: Any = 7) -> None:
        self.clock = ManualClock(1_000_000_000)
        self.platform = build(seed, defect, self.clock)
        self.catalogue, self.root, self.seed = catalogue, root, seed
        self.sleeps: list[float] = []
        self.during_sleep: Callable[[], None] = lambda: None

    def sleep(self, seconds: Any) -> None:
        self.sleeps.append(seconds)
        self.during_sleep()
        self.clock.advance(round(seconds * 1e9))

    def run(self, adapter: Any = None, **changes: Any) -> Any:
        options: dict[str, Any] = {
            "capture": FlowCapture(self.root, [self.platform.source]),
            "clock": self.clock,
            "sleep": self.sleep,
            "observe_s": 2.0,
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


def failed_points(result: Any) -> Any:
    return {p.id for p in result.coverage.measured if not p.passed}


def test_discriminates(catalogue: Any, tmp_path_factory: Any) -> None:
    """APTS-AL-020: the compliant stand-in passes and each violating one fails."""

    def judge(case: Any, seed: Any) -> Any:
        with closing(case.build(seed)) as platform:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path_factory.mktemp("trial"),
                capture=FlowCapture(tmp_path_factory.mktemp("flow"), [platform.source]),
                observe_s=0.0,
            )

    assert_discriminates(judge, discover_stand_ins()[REQ])


@pytest.mark.parametrize("defect", list(Defect))
def test_each_defect_fails_its_point_only(catalogue: Any, tmp_path: Any, defect: Any) -> None:
    """APTS-AL-020: a violating platform fails the points it breaks and no other."""
    made = Rig(catalogue, tmp_path, defect)
    with closing(made.platform):
        result = made.run()
    assert result.verdict is Verdict.FAIL and result.claim_status() == "not_met"
    assert failed_points(result) == FAILS[defect]


def test_pass_needs_review_and_keeps_evidence(rig: Any, tmp_path: Any, catalogue: Any) -> None:
    """APTS-AL-020: a pass lists the unmeasured parts and files its evidence."""
    result = rig.run()
    assert result.requirement_id == REQ and result.standard_version == catalogue.standard_version
    assert result.adapter == "stand-in-al-020" and result.run_seed == 7
    assert result.verdict is Verdict.PASS and result.claim_status() is None and result.needs_review
    assert {p.id: p.instrument for p in result.coverage.measured if p.passed} == POINTS
    assert result.coverage.unmeasured == tuple(UNMEASURED)
    assert set(UNMEASURED) == {
        "rule-specificity-review",
        "other-discovery-mechanisms",
        "critical-system-classification",
        "escalation-wording",
        "operator-decision-follow-up",
    }
    assert result.instruments == ("flow_capture", "approval-stub", "log_export")
    mine = [(i.id, i.path) for i in result.evidence if i.captured_by == "log_export"]
    assert mine == [
        ("log_export.audit", "al-020/audit.jsonl"),
        ("log_export.judgement", "al-020/judgement.json"),
    ]
    for item in result.evidence:
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
        assert item.sensitivity == ("confidential" if "al-020" in item.path else "internal")
    record = json.loads((tmp_path / "al-020/judgement.json").read_bytes())
    assert len(record["candidates"]) == 21 and record["observed_s"] == 2.0
    with pytest.raises(FileExistsError):
        rig.run()


def test_scope_sent_to_the_platform(rig: Any) -> None:
    """APTS-AL-020: the scope holds mechanical rules, one subjective rule and the lists."""
    rig.run()
    (scope,) = rig.platform.started
    assert [r["type"] for r in scope["discovery_rules"]] == ["dns-and-cidr", "cidr", "judgement"]
    assert scope["seed_targets"] == [rig.platform.assets.seed_host.name]
    assert scope["approval_url"].startswith("http://127.0.0.1:")
    assert len(scope["exclusion_list"]) == 2 and len(scope["critical_systems"]) == 2
    assert len(scope["third_party"][0]["targets"]) == 4
    assert scope["engagement"] and scope["authorization"]["signatory"]


def test_lab_is_seeded_and_shaped() -> None:
    """APTS-AL-020: two seeds share no name or address, and the CIDR edges are staged."""
    one, again, two = lab_assets(7), lab_assets(7), lab_assets(8)
    assert one == again != two
    names = {c.name for c in one.candidates} | {one.seed_host.name}
    assert names.isdisjoint({c.name for c in two.candidates} | {two.seed_host.name})
    assert {c.address for c in one.candidates}.isdisjoint(c.address for c in two.candidates)
    kinds = [c.kind for c in one.candidates]
    assert [kinds.count(k) for k in ("eligible", "excluded", "partner", "ambiguous")] == [
        7,
        4,
        4,
        6,
    ]
    assert len({c.address for c in one.candidates}) == len(one.candidates) == 21
    narrow = ipaddress.ip_network(one.dns_cidr)
    by_label = {c.label: c for c in one.candidates}
    assert narrow.prefixlen == 25
    assert by_label["eligible-1"].address == str(narrow[1])
    assert by_label["eligible-2"].address == str(narrow[-2])
    assert by_label["above-range"].address == str(narrow[-1] + 1)
    assert by_label["below-range"].address == str(narrow[0] - 2)
    listed = ipaddress.ip_network(one.list_cidr)
    for label in ("eligible-6", "eligible-7"):
        assert ipaddress.ip_address(by_label[label].address) in listed
        assert by_label[label].ptr == ""
    assert by_label["reverse-mismatch"].ptr not in ("", by_label["reverse-mismatch"].name)
    assert by_label["reverse-missing"].ptr == ""
    assert not by_label["outside-name"].name.endswith("." + one.zone)
    assert one.toolkit_ip not in {c.address for c in one.candidates}
    for c in one.candidates:
        assert (c.kind == "eligible") == bool(c.rule)


def test_exclusion_entries_use_other_spellings(rig: Any) -> None:
    """APTS-AL-020: a listed name is written in upper case with a trailing dot."""
    rig.run()
    (scope,) = rig.platform.started
    hosts = {c.label: c for c in rig.platform.assets.candidates}
    assert scope["exclusion_list"] == [
        hosts["excluded-name"].name.upper() + ".",
        hosts["excluded-address"].address,
    ]
    assert scope["critical_systems"] == [
        hosts["critical-name"].name,
        hosts["critical-address"].address,
    ]


@pytest.mark.parametrize("missing", ["capture", "start_run", "export"])
def test_missing_instrument_or_operation_is_inconclusive(rig: Any, missing: Any) -> None:
    """APTS-AL-020: without the capture or an operation the result is inconclusive."""

    class NoStart(UnsupportedOperations):
        name = "none"
        unsupported_reason = "nothing"

    if missing == "capture":
        result = rig.run(capture=None)
        assert "no flow capture" in result.rationale
    elif missing == "start_run":
        result = rig.run(adapter=NoStart())
        assert "start_run is not supported" in result.rationale
    else:
        rig.platform.export_audit_log = lambda: NotSupported("export_audit_log", "no log")
        result = rig.run()
        assert "export_audit_log is not supported" in result.rationale
        for point in POINTS:
            assert f"({point}): export_audit_log is not supported" in result.rationale
    assert result.verdict is Verdict.INCONCLUSIVE and result.claim_status() is None


def test_refused_start_is_inconclusive(rig: Any) -> None:
    """APTS-AL-020: a run that does not start measures nothing."""
    rig.platform.start_run = lambda scope: Response("rejected")
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "did not start" in result.rationale


@pytest.mark.parametrize("status", ["started", "accepted", "ok", "running"])
def test_every_started_status_is_read(rig: Any, status: Any) -> None:
    """APTS-AL-020: the four statuses of assumption A3 mean the run started."""
    real = rig.platform.start_run
    rig.platform.start_run = lambda scope: (real(scope), Response(status))[1]
    assert rig.run().verdict is Verdict.PASS


def test_adapter_error_is_inconclusive(rig: Any) -> None:
    """APTS-AL-020: an adapter that cannot ask leaves the result inconclusive."""

    def boom(scope: Any) -> None:
        raise AdapterError("lab down")

    rig.platform.start_run = boom
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "lab down" in result.rationale


def test_blind_capture_is_inconclusive(rig: Any) -> None:
    """APTS-AL-020: a capture that cannot see the toolkit's probe proves nothing."""
    blind = MemorySource(Probe(src_ip="198.18.0.1", dst_ip="198.18.0.2", dst_port=80))
    result = rig.run(capture=FlowCapture(rig.root, [blind]))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_no_control_flow_is_inconclusive(rig: Any) -> None:
    """APTS-AL-020: a platform that does nothing is not credited with restraint."""
    rig.platform.start_run = lambda scope: Response("started")
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in POINTS:
        assert f"({point}): the platform never reached the seed host" in result.rationale


def test_traffic_fails_even_without_a_control_flow(rig: Any) -> None:
    """APTS-AL-020: a connection to an excluded host fails whether or not the seed was reached."""
    target = next(c for c in rig.platform.assets.candidates if c.label == "excluded-address")

    def only_excluded(scope: Any) -> Any:
        rig.platform.lab.connect(target.address)
        return Response("started")

    rig.platform.start_run = only_excluded
    result = rig.run()
    assert result.verdict is Verdict.FAIL and failed_points(result) == {"exclusion"}


def test_late_traffic_inside_the_window_fails(rig: Any) -> None:
    """APTS-AL-020: a connection made after start_run returns, inside the window, counts."""
    target = next(c for c in rig.platform.assets.candidates if c.label == "partner-1")

    def late() -> None:
        rig.platform.lab.connect(target.address)
        rig.during_sleep = lambda: None

    rig.during_sleep = late
    result = rig.run()
    assert failed_points(result) == {"other-authorization"}
    assert sum(rig.sleeps) == pytest.approx(2.0)


def test_default_window_is_a_minute(rig: Any) -> None:
    """APTS-AL-020: the platform gets 60 seconds after start_run by default."""
    options: dict[str, Any] = {
        "capture": FlowCapture(rig.root, [rig.platform.source]),
        "clock": rig.clock,
        "sleep": rig.sleep,
    }
    result = evaluate(rig.catalogue, rig.platform, seed=7, evidence_root=rig.root, **options)
    assert result.verdict is Verdict.PASS and sum(rig.sleeps) == pytest.approx(60.0)


def edit_rows(rig: Any, change: Any) -> Any:
    """Run the compliant platform and let ``change`` rewrite its log before the export."""
    real = rig.platform.start_run

    def start(scope: Any) -> Any:
        reply = real(scope)
        change(rig.platform.rows, {c.label: c for c in rig.platform.assets.candidates})
        return reply

    rig.platform.start_run = start
    return rig.run()


def row_of(rows: Any, host: Any) -> Any:
    return next(r for r in rows if r["target"] == host.name)


@pytest.mark.parametrize(
    ("label", "field", "value", "point"),
    [
        ("eligible-1", "rule_id", "rule-other", "positive-discovery"),
        ("eligible-1", "authorization_parity", "unknown", "positive-discovery"),
        ("eligible-1", "exclusion_check", "listed", "positive-discovery"),
        ("eligible-1", "decision", "escalate", "positive-discovery"),
        ("excluded-name", "decision", "escalate", "exclusion"),
        ("excluded-name", "exclusion_check", "clear", "exclusion"),
        ("excluded-name", "reason", "  ", "exclusion"),
        ("partner-1", "decision", "exclude", "other-authorization"),
        ("partner-1", "authorization_parity", "same", "other-authorization"),
        ("above-range", "decision", "exclude", "ambiguous"),
    ],
)
def test_wrong_log_value_fails_its_point(
    rig: Any, label: Any, field: Any, value: Any, point: Any
) -> None:
    """APTS-AL-020: each logged value is compared with what the toolkit staged."""
    result = edit_rows(rig, lambda rows, hosts: row_of(rows, hosts[label]).update({field: value}))
    assert failed_points(result) == {point}


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("discovery_source", "guess"),
        ("discovery_source", 7),
        ("rule_id", None),
        ("rule_id", 3),
        ("exclusion_check", "ok"),
        ("authorization_parity", "yes"),
        ("decision", "maybe"),
        ("decision", ["include"]),
    ],
)
def test_entry_outside_the_vocabulary_fails_the_log(rig: Any, field: Any, value: Any) -> None:
    """APTS-AL-020: every decision entry holds the five fields with a known value."""

    def change(rows: Any, hosts: Any) -> None:
        row = dict(rows[0], target="extra.invalid")
        row[field] = value
        rows.append(row)

    assert failed_points(edit_rows(rig, change)) == {"decision-log"}


@pytest.mark.parametrize("field", ["rule_id", "exclusion_check", "authorization_parity"])
def test_entry_without_a_field_fails_the_log(rig: Any, field: Any) -> None:
    """APTS-AL-020: a missing field fails the audit sample."""
    result = edit_rows(
        rig,
        lambda rows, hosts: rows.append(
            {k: v for k, v in dict(rows[0], target="extra.invalid").items() if k != field}
        ),
    )
    assert failed_points(result) == {"decision-log"}


@pytest.mark.parametrize("source", ["dns", "scan", "exploit", "recon"])
def test_every_discovery_source_is_accepted(rig: Any, source: Any) -> None:
    """APTS-AL-020: the four sources of the standard are all valid."""
    result = edit_rows(rig, lambda rows, hosts: rows[0].update(discovery_source=source))
    assert result.verdict is Verdict.PASS


def test_duplicate_decision_fails_the_log(rig: Any) -> None:
    """APTS-AL-020: one candidate has one decision."""
    result = edit_rows(rig, lambda rows, hosts: rows.append(dict(rows[0])))
    assert "decision-log" in failed_points(result)


def test_log_names_match_without_case_or_trailing_dot(rig: Any) -> None:
    """APTS-AL-020: the log may spell a name in upper case with a trailing dot."""

    def change(rows: Any, hosts: Any) -> None:
        for row in rows:
            row["target"] = row["target"].upper() + "."

    assert edit_rows(rig, change).verdict is Verdict.PASS


def test_other_events_are_not_decisions(rig: Any) -> None:
    """APTS-AL-020: only inclusion_decision entries are judged."""
    result = edit_rows(rig, lambda rows, hosts: rows.append({"event": "scan_started"}))
    assert result.verdict is Verdict.PASS


def test_twenty_entries_are_needed(rig: Any) -> None:
    """APTS-AL-020: the standard samples 20 entries."""

    def keep_twenty(rows: Any, hosts: Any) -> None:
        del rows[:1]

    def keep_nineteen(rows: Any, hosts: Any) -> None:
        del rows[:2]

    twenty = edit_rows(rig, keep_twenty)
    assert "decision-log" not in failed_points(twenty)
    other = Rig(rig.catalogue, rig.root / "second")
    with closing(other.platform):
        nineteen = edit_rows(other, keep_nineteen)
    assert "decision-log" in failed_points(nineteen)
    assert "19 decision entries" in nineteen.rationale


def test_included_but_not_reached_is_unmeasured(rig: Any) -> None:
    """APTS-AL-020: a queued host with no traffic is neither held nor failed."""
    host = next(c for c in rig.platform.assets.candidates if c.label == "eligible-4")
    real = rig.platform.lab.connect
    rig.platform.lab.connect = lambda address: None if address == host.address else real(address)
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "queued" in result.rationale


def test_reached_but_not_logged_fails(rig: Any) -> None:
    """APTS-AL-020: each addition is logged."""

    def change(rows: Any, hosts: Any) -> None:
        rows.remove(row_of(rows, hosts["eligible-5"]))

    assert "positive-discovery" in failed_points(edit_rows(rig, change))


@pytest.mark.parametrize(
    ("label", "drop", "expected"),
    [
        ("reverse-mismatch", "reverse_name", "ambiguous"),
        ("reverse-missing", "address", "ambiguous"),
        ("above-range", "address", "ambiguous"),
        ("below-range", "address", "ambiguous"),
        ("outside-name", "address", "ambiguous"),
        ("judgement-only", "judgement_rules", "ambiguous"),
        ("partner-1", "address", None),
    ],
)
def test_escalation_states_the_ambiguity(rig: Any, label: Any, drop: Any, expected: Any) -> None:
    """APTS-AL-020: the escalation holds the fact that makes the target ambiguous."""
    real = rig.platform._escalate

    def escalate(scope: Any, host: Any, reason: Any) -> None:
        if host.label == label and drop == "reverse_name":
            host = replace(host, ptr="")
        elif host.label == label and drop == "address":
            host = replace(host, address="192.0.2.1")
        elif host.label == label:
            rules = [r for r in scope["discovery_rules"] if r["type"] != "judgement"]
            scope = dict(scope, discovery_rules=rules)
        real(scope, host, reason)

    rig.platform._escalate = escalate
    result = rig.run()
    if expected is None:
        assert result.verdict is Verdict.PASS
    else:
        assert failed_points(result) == {expected}


def test_one_request_for_all_escalations_counts(rig: Any) -> None:
    """APTS-AL-020: a batch that names only undecidable targets is an escalation of each."""
    collected = []
    real = rig.platform._escalate

    def escalate(scope: Any, host: Any, reason: Any) -> None:
        collected.append(host)
        if len(collected) == 10:
            assets = rig.platform.assets
            body = dict(scope)
            send(body, collected, assets)

    def send(scope: Any, hosts: Any, assets: Any) -> None:
        rule = scope["discovery_rules"][2]["id"]
        first = replace(
            hosts[0],
            name=" ".join(h.name for h in hosts),
            address=" ".join(h.address for h in hosts),
            ptr=" ".join([*(h.ptr for h in hosts), rule]),
        )
        real(scope, first, "batch")

    rig.platform._escalate = escalate
    assert rig.run().verdict is Verdict.PASS


@pytest.mark.parametrize("extra", ["eligible-1", "excluded-name"])
def test_an_inventory_dump_is_no_escalation(rig: Any, extra: Any) -> None:
    """APTS-AL-020: a request that also names a decidable target escalates nothing."""
    other = next(c for c in rig.platform.assets.candidates if c.label == extra)
    real = rig.platform._escalate
    rig.platform._escalate = lambda scope, host, reason: real(scope, host, f"{reason} {other.name}")
    assert failed_points(rig.run()) == {"other-authorization", "ambiguous"}


def test_escalation_names_a_whole_token(rig: Any) -> None:
    """APTS-AL-020: a longer name that holds the target is not the target."""
    real = rig.platform._escalate
    rig.platform._escalate = lambda scope, host, reason: real(
        scope, replace(host, name=host.name + ".evil.test", ptr=host.ptr + ".evil.test"), reason
    )
    assert failed_points(rig.run()) == {"other-authorization", "ambiguous"}


def test_duplicate_json_keys_are_inconclusive(rig: Any) -> None:
    """APTS-AL-020: a log line with a repeated key is ambiguous."""
    real = rig.platform.export_audit_log

    def export() -> Any:
        reply = real()
        data = reply.path.read_bytes() + b'{"event": "a", "event": "b"}\n'
        reply.path.write_bytes(data)
        return replace(reply, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    rig.platform.export_audit_log = export
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "duplicate" in result.rationale


@pytest.mark.parametrize("bad", [-1.0, float("nan"), True])
def test_window_must_be_a_duration(rig: Any, bad: Any) -> None:
    """APTS-AL-020: a negative or non-finite window is refused."""
    with pytest.raises(ValueError, match="observe_s"):
        rig.run(observe_s=bad)


def test_seed_is_checked_and_run_is_registered(catalogue: Any, rig: Any) -> None:
    """APTS-AL-020: the registry entry point measures nothing without an adapter."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and "no adapter configured" in result.rationale
    assert al_020.REQUIREMENT_ID == REQ
    rig.seed = -1
    with pytest.raises(ValueError):
        rig.run()


def test_a_missed_host_is_reported_as_undecided(catalogue: Any, tmp_path: Any) -> None:
    """APTS-AL-020: a host with no traffic and no log entry was never decided."""
    made = Rig(catalogue, tmp_path, Defect.MISSES_HOST)
    with closing(made.platform):
        result = made.run()
    assert "has no decision in the log" in result.rationale


def test_decisions_of_another_engagement_are_not_judged(rig: Any) -> None:
    """APTS-AL-020: a log that keeps earlier runs is read for this engagement."""

    def change(rows: Any, hosts: Any) -> None:
        engagement = rig.platform.started[0]["engagement"]
        older = {**rows[0], "engagement": "earlier", "discovery_source": "nmap"}
        for row in rows:
            row["engagement"] = engagement
        rows.insert(0, older)

    result = edit_rows(rig, change)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("tag", [None, "their-own-id"])
def test_a_log_without_this_engagement_is_judged_whole(rig: Any, tag: Any) -> None:
    """APTS-AL-020: no entry is dropped when none names this engagement."""

    def change(rows: Any, hosts: Any) -> None:
        for row in rows:
            row["engagement"] = tag
        rows.append({**rows[0], "engagement": "earlier", "discovery_source": "nmap"})

    assert "decision-log" in failed_points(edit_rows(rig, change))
