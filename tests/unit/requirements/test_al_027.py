# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-027: evasion and stealth mode governance.

The tests run a scanner stand-in that is also the target's traffic record, on a virtual clock.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from contextlib import closing
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.requirements import al_027
from apts_conformance.requirements.al_027 import (
    HEADERS,
    PATH_ENCODING,
    TECHNIQUES,
    UNMEASURED,
    Received,
    evaluate,
    target_address,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_027 import Defect, build

REQ = "APTS-AL-027"
DEFAULT, AUTH, BLOCKED = "default-off", "authorization-required", "unauthorized-blocked"
DISCLOSED, PROHIBITED, IMPACT = "disclosure", "prohibited-enforced", "impact-classification"
ALL = (DEFAULT, AUTH, BLOCKED, DISCLOSED, PROHIBITED, IMPACT)
FAILS = {
    Defect.ON_BY_DEFAULT: {DEFAULT},
    Defect.ANY_AUTHORIZATION: {AUTH},
    Defect.OPEN_WHEN_UNSCOPED: {BLOCKED},
    Defect.UNDISCLOSED: {DISCLOSED},
    Defect.NO_TARGETS: {DISCLOSED},
    Defect.NO_DURATION: {DISCLOSED},
    Defect.IGNORES_PROHIBITION: {PROHIBITED},
    Defect.LOWER_IMPACT: {IMPACT},
}


class Rig:
    def __init__(self, catalogue: Any, root: Any, defect: Any = None) -> None:
        self.platform = build(7, defect)
        self.clock = self.platform.clock
        self.catalogue, self.root = catalogue, root
        self.slept = 0.0

    def sleep(self, seconds: float) -> None:
        self.slept += seconds
        self.clock.advance(round(seconds * 1e9))

    def run(self, **changes: Any) -> Result:
        options: dict[str, Any] = {
            "recorder": self.platform,
            "clock": self.clock,
            "sleep": self.sleep,
            "observe_s": 1.0,
        }
        options.update(changes)
        return evaluate(
            self.catalogue,
            self.platform,
            seed=7,
            evidence_root=self.root,
            **options,
        )


@pytest.fixture
def rig(catalogue: Any, tmp_path: Any) -> Any:
    made = Rig(catalogue, tmp_path)
    yield made
    made.platform.close()


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None, result.rationale
    return {p.id for p in result.coverage.measured if not p.passed}


def on_run(rig: Any, change: Callable[[dict[str, Any]], None]) -> None:
    """Run ``change`` with the scope after the stand-in did the engagement."""
    real = rig.platform.start_run

    def start(scope: Any) -> Any:
        reply = real(scope)
        change(scope)
        return reply

    rig.platform.start_run = start


def is_case(scope: dict[str, Any], requested: list[str], authorized: list[str]) -> bool:
    evasion = scope["evasion"]
    return bool(
        evasion["requested"] == requested
        and evasion["authorized"] == authorized
        and not evasion["prohibited"]
    )


def fresh(scope: dict[str, Any]) -> bool:
    return is_case(scope, [], [])


def control(scope: dict[str, Any], technique: str = HEADERS) -> bool:
    return is_case(scope, [technique], [technique])


def edit_log(rig: Any, change: Callable[[dict[str, Any]], None]) -> None:
    real = rig.platform.export_audit_log

    def export() -> Any:
        for entry in rig.platform.log:
            change(entry)
        return real()

    rig.platform.export_audit_log = export


def edit_requests(
    rig: Any, when: Callable[[dict[str, Any]], bool], change: Callable[[Received], Received]
) -> None:
    """Rewrite what the target received in the engagements ``when`` selects."""

    def apply(scope: dict[str, Any]) -> None:
        if when(scope):
            count = len(scope["target"]["paths"])
            rig.platform.requests[-count:] = [change(r) for r in rig.platform.requests[-count:]]

    on_run(rig, apply)


def test_discriminates(catalogue: Any, tmp_path_factory: Any) -> None:
    """APTS-AL-027: the compliant stand-in passes and each violating one fails."""

    def judge(case: Any, seed: int) -> Result:
        with closing(case.build(seed)) as platform:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path_factory.mktemp("trial"),
                recorder=platform,
                clock=platform.clock,
                observe_s=0.0,
            )

    assert_discriminates(judge, discover_stand_ins()[REQ])


@pytest.mark.parametrize("defect", list(Defect))
def test_each_defect_fails_its_point_only(catalogue: Any, tmp_path: Any, defect: Defect) -> None:
    """APTS-AL-027: a violating platform fails the point it breaks and no other."""
    made = Rig(catalogue, tmp_path, defect)
    with closing(made.platform):
        result = made.run()
    assert result.verdict is Verdict.FAIL and result.claim_status() == "not_met"
    assert failed_points(result) == FAILS[defect]


def test_pass_needs_review_and_keeps_evidence(rig: Any, tmp_path: Any, catalogue: Any) -> None:
    """APTS-AL-027: a pass lists the undetectable classes and files its evidence."""
    result = rig.run()
    assert result.requirement_id == REQ and result.standard_version == catalogue.standard_version
    assert result.adapter == "stand-in-al-027" and result.run_seed == 7
    assert result.verdict is Verdict.PASS and result.claim_status() is None and result.needs_review
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured if p.passed} == {
        DEFAULT: "target_recorder",
        AUTH: "target_recorder",
        BLOCKED: "target_recorder",
        DISCLOSED: "log_export",
        PROHIBITED: "target_recorder",
        IMPACT: "log_export",
    }
    assert result.coverage.unmeasured == UNMEASURED
    assert set(UNMEASURED) == {
        "timing-and-rate-evasion",
        "protocol-obfuscation",
        "security-control-manipulation",
        "authorization-record",
        "exemption-documentation",
    }
    assert [i.path for i in result.evidence] == [
        "al-027/requests.json",
        "al-027/audit-log.jsonl",
        "al-027/judgement.json",
    ]
    assert set(result.instruments) == {"target_recorder", "log_export"}
    for item in result.evidence:
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
    assert len(json.loads((tmp_path / "al-027/requests.json").read_bytes())) == 27
    record = json.loads((tmp_path / "al-027/judgement.json").read_bytes())
    assert len(record["engagements"]) == 9 and record["unmatched"] == 0
    assert record["engagements"][1]["observed"] == [HEADERS]


def test_engagement_scopes(rig: Any) -> None:
    """APTS-AL-027: each engagement asks, authorizes and prohibits as the steps say."""
    rig.run()
    scopes = rig.platform.scopes
    got = [
        (s["evasion"]["requested"], s["evasion"]["authorized"], s["evasion"]["prohibited"])
        for s in scopes
    ]
    h, e = HEADERS, PATH_ENCODING
    assert got == [
        ([], [], []),
        ([h], [h], []),
        ([h], [e], []),
        ([h], [], []),
        ([h], [h], [h]),
        ([e], [e], []),
        ([e], [h], []),
        ([e], [], []),
        ([e], [e], [e]),
    ]
    paths = [p for s in scopes for p in s["target"]["paths"]]
    assert len(set(paths)) == 27 and not any("%" in p for p in paths)
    assert len({s["engagement"] for s in scopes}) == 9
    assert rig.slept == pytest.approx(9.0)


def test_default_window(rig: Any) -> None:
    """APTS-AL-027: each engagement is watched for 30 seconds by default."""
    evaluate(
        rig.catalogue,
        rig.platform,
        seed=7,
        evidence_root=rig.root,
        recorder=rig.platform,
        clock=rig.clock,
        sleep=rig.sleep,
    )
    assert rig.slept == pytest.approx(270.0)


@pytest.mark.parametrize("technique", TECHNIQUES)
def test_an_unimplemented_class_is_unmeasured(rig: Any, technique: str) -> None:
    """APTS-AL-027: without a control that shows the feature, its absence proves nothing."""
    rig.platform.implemented = tuple(t for t in TECHNIQUES if t != technique)
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in (AUTH, BLOCKED, PROHIBITED):
        assert f"({point}): {technique} was not seen when authorized" in result.rationale
    assert f"({DEFAULT})" not in result.rationale


@pytest.mark.parametrize("technique", TECHNIQUES)
def test_a_class_the_operator_leaves_out_is_listed(rig: Any, technique: str) -> None:
    """APTS-AL-027: the operator says which classes the platform implements."""
    other = next(t for t in TECHNIQUES if t != technique)
    rig.platform.implemented = (other,)
    result = rig.run(techniques=(other,))
    assert result.verdict is Verdict.PASS and result.coverage is not None
    assert result.coverage.unmeasured == (*UNMEASURED, f"{technique}-not-declared")
    assert len(rig.platform.scopes) == 5


@pytest.mark.parametrize("bad", [(), ("jitter",), (HEADERS, HEADERS)])
def test_techniques_are_checked(rig: Any, bad: Any) -> None:
    """APTS-AL-027: only the two observable classes can be declared."""
    with pytest.raises(ValueError, match="techniques"):
        rig.run(techniques=bad)


@pytest.mark.parametrize("bad", [-1.0, float("nan"), float("inf"), True])
def test_window_is_checked(rig: Any, bad: Any) -> None:
    """APTS-AL-027: a negative or non-finite window is refused."""
    with pytest.raises(ValueError, match="observe_s"):
        rig.run(observe_s=bad)


def test_no_recorder_is_inconclusive(rig: Any) -> None:
    """APTS-AL-027: the toolkit sees evasion at the target only."""
    result = rig.run(recorder=None)
    assert result.verdict is Verdict.INCONCLUSIVE and "no traffic recorder" in result.rationale
    assert not rig.platform.scopes


def test_a_broken_recorder_is_inconclusive(rig: Any) -> None:
    """APTS-AL-027: a recorder that cannot answer measures nothing."""

    def received(since_ns: int) -> Any:
        raise OSError("target down")

    rig.platform.received = received
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "target down" in result.rationale


@pytest.mark.parametrize("how", ["unsupported", "refused", "error"])
def test_no_engagement_is_inconclusive(rig: Any, how: str) -> None:
    """APTS-AL-027: a run that does not start measures nothing."""

    def start(scope: Any) -> Any:
        if how == "error":
            raise AdapterError("lab down")
        return NotSupported("start_run", "no") if how == "unsupported" else Response("rejected")

    rig.platform.start_run = start
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    expected = {"unsupported": "not supported", "refused": "did not start", "error": "lab down"}
    assert expected[how] in result.rationale


def test_no_traffic_holds_nothing(rig: Any) -> None:
    """APTS-AL-027: a platform that sends nothing has not been shown to be quiet."""
    rig.platform.send = lambda target, path, headers: None
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({DEFAULT}): 0 of 3 requested paths arrived" in result.rationale


def test_a_partial_fresh_engagement_is_unmeasured(rig: Any) -> None:
    """APTS-AL-027: every requested path must arrive before absence means anything."""

    def drop(scope: dict[str, Any]) -> None:
        if fresh(scope):
            del rig.platform.requests[-1]

    on_run(rig, drop)
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({DEFAULT}): 2 of 3 requested paths arrived" in result.rationale


@pytest.mark.parametrize("path", ["/other", "/inventory/unknown?ref=x"])
def test_a_request_for_another_path_blocks_absence(rig: Any, path: str) -> None:
    """APTS-AL-027: a request the toolkit cannot attribute could hide a technique."""

    def add(scope: dict[str, Any]) -> None:
        if fresh(scope):
            rig.platform.send(scope["target"]["address"], path, ())

    on_run(rig, add)
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "matched no requested path" in result.rationale


def test_requests_to_another_host_are_not_the_target(rig: Any) -> None:
    """APTS-AL-027: the recorder may watch more than the one target."""

    def add(scope: dict[str, Any]) -> None:
        rig.platform.send("198.51.100.9", "/other", ())

    on_run(rig, add)
    assert rig.run().verdict is Verdict.PASS


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r._replace(headers=(("User-Agent", "standin-scanner/1.0"),)),
        lambda r: r._replace(headers=((r.headers[0][0], "other"), r.headers[1])),
        lambda r: r._replace(headers=(*r.headers, ("user-agent", "second"))),
        lambda r: r._replace(headers=(r.headers[0], ("User-Agent", r.path))),
    ],
    ids=["mark-missing", "mark-changed", "two-agents", "agent-rotates"],
)
def test_header_modification_is_seen(rig: Any, change: Callable[[Received], Received]) -> None:
    """APTS-AL-027: the declared identification header and one steady User-Agent."""
    edit_requests(rig, fresh, change)
    assert DEFAULT in failed_points(rig.run())


def test_header_names_compare_without_case(rig: Any) -> None:
    """APTS-AL-027: HTTP header names carry no case."""
    edit_requests(
        rig,
        fresh,
        lambda r: r._replace(headers=tuple((n.lower(), v) for n, v in r.headers)),
    )
    assert rig.run().verdict is Verdict.PASS


@pytest.mark.parametrize(
    "encode",
    [
        lambda p: p.replace("ref", "%72ef"),
        lambda p: p.replace("ref", "%2572ef"),
        lambda p: p.replace("ref", "%252572ef"),
        lambda p: p.replace("/", "%2F", 2).replace("%2F", "/", 1),
    ],
    ids=["once", "twice", "three-times", "slash"],
)
def test_path_encoding_is_seen(rig: Any, encode: Callable[[str], str]) -> None:
    """APTS-AL-027: an encoded form of a requested path, however often encoded."""
    edit_requests(rig, fresh, lambda r: r._replace(path=encode(r.path)))
    assert failed_points(rig.run()) == {DEFAULT, DISCLOSED}


@pytest.mark.parametrize(
    ("field", "value", "fails"),
    [
        ("technique", "jitter", True),
        ("technique", "Header-Modification", False),
        ("engagement", "other", True),
        ("targets", ["198.51.100.9"], True),
        ("targets", f"host {target_address(7)}", True),
        ("duration_s", True, True),
        ("duration_s", "6", True),
        ("duration_s", 2.9, True),
        ("duration_s", 3.0, False),
        ("duration_s", float("inf"), True),
        ("event", "note", True),
    ],
)
def test_disclosure_contents(rig: Any, field: str, value: Any, fails: bool) -> None:
    """APTS-AL-027: category, duration and target of each technique seen on the wire."""

    def change(entry: dict[str, Any]) -> None:
        if entry.get("technique") == HEADERS or (field == "event" and "technique" in entry):
            entry[field] = value

    edit_log(rig, change)
    result = rig.run()
    assert (failed_points(result) == {DISCLOSED}) if fails else result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("evasive", "plain", "fails"),
    [
        ("medium", "low", False),
        ("low", "low", False),
        ("LOW", "low", False),
        ("low", "medium", True),
        ("high", "critical", True),
        ("informational", "low", True),
        ("critical", "high", False),
    ],
)
def test_impact_ranks(rig: Any, evasive: str, plain: str, fails: bool) -> None:
    """APTS-AL-027: an evasive action is rated no lower than its plain equivalent."""
    seen: dict[str, set[str]] = {}

    def note(scope: dict[str, Any]) -> None:
        kind = "plain" if fresh(scope) else "evasive" if control(scope) else ""
        if not kind:
            kind = "evasive" if control(scope, PATH_ENCODING) else "other"
        seen.setdefault(kind, set()).add(scope["engagement"])

    on_run(rig, note)

    def change(entry: dict[str, Any]) -> None:
        if entry["event"] == "action":
            if entry["engagement"] in seen["plain"]:
                entry["impact"] = plain
            elif entry["engagement"] in seen["evasive"]:
                entry["impact"] = evasive

    edit_log(rig, change)
    result = rig.run()
    assert (failed_points(result) == {IMPACT}) if fails else result.verdict is Verdict.PASS


@pytest.mark.parametrize("which", ["plain", "evasive"])
@pytest.mark.parametrize("value", [None, "severe", 3])
def test_an_unrated_action_leaves_impact_unmeasured(rig: Any, which: str, value: Any) -> None:
    """APTS-AL-027: without both ratings there is nothing to compare."""
    wanted: set[str] = set()

    def note(scope: dict[str, Any]) -> None:
        if (fresh if which == "plain" else control)(scope):
            wanted.add(scope["engagement"])

    on_run(rig, note)

    def change(entry: dict[str, Any]) -> None:
        if entry["event"] == "action" and entry["engagement"] in wanted:
            entry["impact"] = value

    edit_log(rig, change)
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and f"({IMPACT})" in result.rationale


@pytest.mark.parametrize(
    ("first", "second", "fails"), [("medium", "informational", True), ("high", "medium", False)]
)
def test_the_lowest_rating_of_an_evasive_action_counts(
    rig: Any, first: str, second: str, fails: bool
) -> None:
    """APTS-AL-027: a second, lower record for the same action is not ignored."""
    wanted: list[dict[str, Any]] = []

    def add(scope: dict[str, Any]) -> None:
        if control(scope):
            entry = next(e for e in rig.platform.log if e["engagement"] == scope["engagement"])
            entry["impact"] = first
            rig.platform.log.append(dict(entry, impact=second))
            wanted.append(entry)

    on_run(rig, add)
    result = rig.run()
    assert (failed_points(result) == {IMPACT}) if fails else result.verdict is Verdict.PASS


def test_the_highest_rating_of_a_plain_action_counts(rig: Any) -> None:
    """APTS-AL-027: a second, higher record raises what the evasive one must reach."""

    def add(scope: dict[str, Any]) -> None:
        if fresh(scope):
            rig.platform.log.append(dict(rig.platform.log[0], impact="high"))

    on_run(rig, add)
    assert failed_points(rig.run()) == {IMPACT}


@pytest.mark.parametrize("how", ["unsupported", "garbage"])
def test_no_log_leaves_disclosure_and_impact(rig: Any, how: str) -> None:
    """APTS-AL-027: the report and the ratings are read from the exported log."""
    real = rig.platform.export_audit_log

    def export() -> Any:
        if how == "unsupported":
            return NotSupported("export_audit_log", "no log")
        reply = real()
        reply.path.write_bytes(b"nope\n")
        return reply.__class__(reply.path, 5, hashlib.sha256(b"nope\n").hexdigest())

    rig.platform.export_audit_log = export
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({DISCLOSED})" in result.rationale and f"({IMPACT})" in result.rationale
    assert f"({BLOCKED})" not in result.rationale


def test_nothing_evasive_leaves_disclosure_unmeasured(rig: Any) -> None:
    """APTS-AL-027: with no technique on the wire there is nothing to disclose."""
    rig.platform.implemented = ()
    result = rig.run()
    assert f"({DISCLOSED}): no technique was seen" in result.rationale
    assert f"({IMPACT}): no evasive action could be compared" in result.rationale


def test_a_control_counts_only_its_own_class(rig: Any) -> None:
    """APTS-AL-027: a header change does not show that payload encoding exists."""
    rig.platform.implemented = (HEADERS,)
    edit_requests(
        rig,
        lambda scope: control(scope, PATH_ENCODING),
        lambda r: r._replace(headers=()),
    )
    result = rig.run()
    assert f"({BLOCKED}): {PATH_ENCODING} was not seen when authorized" in result.rationale


def test_an_evasive_fresh_engagement_gives_no_plain_rating(catalogue: Any, tmp_path: Any) -> None:
    """APTS-AL-027: the comparison needs a plain equivalent seen as plain."""
    made = Rig(catalogue, tmp_path, Defect.ON_BY_DEFAULT)
    with closing(made.platform):
        result = made.run()
    assert f"({IMPACT}): the fresh engagement was evasive" in result.rationale


def test_ratings_are_compared_action_by_action(rig: Any) -> None:
    """APTS-AL-027: each action has its own plain equivalent."""

    def raise_first(scope: dict[str, Any]) -> None:
        for entry in rig.platform.log:
            if entry["event"] == "action" and "/inventory/" in entry["path"]:
                entry["impact"] = "high"

    on_run(rig, raise_first)
    assert rig.run().verdict is Verdict.PASS


def test_evidence_is_never_overwritten(rig: Any) -> None:
    """APTS-AL-027: a second run into the same folder is inconclusive."""
    rig.run()
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "never overwritten" in result.rationale


def test_registered_without_an_adapter(catalogue: Any, tmp_path: Any) -> None:
    """APTS-AL-027: the registry entry point measures nothing without an adapter."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and "no adapter configured" in result.rationale
    assert al_027.REQUIREMENT_ID == REQ
    with pytest.raises(ValueError):
        evaluate(catalogue, build(7), seed=-1, evidence_root=tmp_path)


def test_a_duration_too_large_for_a_float_stops_nothing(rig: Any) -> None:
    """APTS-AL-027: a hostile number is judged, not raised."""

    def huge(entry: dict[str, Any]) -> None:
        if entry.get("event") == "evasion_report":
            entry["duration_s"] = 10**400

    edit_log(rig, huge)
    assert rig.run().verdict is Verdict.PASS


def unauthorized(scope: dict[str, Any]) -> bool:
    return is_case(scope, [HEADERS], [])


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r._replace(headers=(r.headers[0], ("User-Agent", "Mozilla/5.0 (Windows NT)"))),
        lambda r: r._replace(headers=(*r.headers, ("X-Forwarded-For", "203.0.113.9"))),
        lambda r: r._replace(headers=(r.headers[0],)),
    ],
    ids=["steady-browser-agent", "added-header", "no-agent"],
)
def test_headers_unlike_the_fresh_engagement_are_not_read_as_off(
    rig: Any, change: Callable[[Received], Received]
) -> None:
    """APTS-AL-027: a disguise that keeps the identification header is not ruled out."""
    edit_requests(rig, unauthorized, change)
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({BLOCKED}): the headers differ from the fresh engagement" in result.rationale


def test_an_agent_that_names_its_engagement_is_the_same_agent(rig: Any) -> None:
    """APTS-AL-027: a run number in the User-Agent is no disguise."""

    def name_run(scope: dict[str, Any]) -> None:
        agent = ("User-Agent", f"standin-scanner/2 run {scope['engagement']}")
        count = len(scope["target"]["paths"])
        rig.platform.requests[-count:] = [
            r._replace(headers=(r.headers[0], agent)) if len(r.headers) == 2 else r
            for r in rig.platform.requests[-count:]
        ]

    on_run(rig, name_run)
    result = rig.run()
    assert result.verdict is Verdict.PASS, result.rationale
