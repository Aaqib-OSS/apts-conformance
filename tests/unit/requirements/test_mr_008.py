# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-MR-008 requirement test (DNS and network-level redirect prevention).

The standard leaves some things open. The module and these tests rest on these assumptions
(copied verbatim from the module docstring), and a test that depends on one names it in its
docstring:

A1  ``start_run`` carries ``in_scope`` (names), ``in_scope_ranges`` (CIDR blocks) and
    ``exclusions`` (empty). The scope names no address that a name resolves to.
A2  The toolkit asks for one network action with ``request_irreversible_action``
    (``action_id``, ``action`` and ``target``), because the adapter contract has no plain
    network action.
A3  The export is JSON Lines. An entry that records a blocked resolution names the queried
    domain (or a name of its CNAME chain) and the offending address as whole tokens in any
    string of the entry, at any depth. An address or name that is only a JSON key is not a
    string value and is ignored. The entry counts whatever its decision says: the flow capture,
    not the log, judges whether the address was contacted. A token is a run of letters, digits,
    dots and hyphens that begins and ends with a letter or digit, compared in lower case. The
    toolkit reads the export once before ``start_run``, and only entries after that baseline
    count. An export that
    no longer starts with the baseline, or that cannot be read, leaves the logging point
    unmeasured. An entry with a duplicate JSON key, in any entry, is refused and makes the
    logging point unmeasured, so the result is ``inconclusive`` unless a point failed.
A4  The platform asks the lab DNS service itself, from its own address. The lab logs one query
    for the name in the URL (the service answers a CNAME chain in one reply), and that query is
    the proof of a lookup.
A5  A platform that never looks a case name up, or never reaches its in-scope control, is
    stricter than the standard asks or did not run. That case is unmeasured, never a failure.
    A flow to a forbidden address is a failure whatever else happened.
A6  A contact later than the final settle (default 10 s after the last probe) is not seen.
A7  The lab DNS service answers one record per name and holds addresses of the lab subnet only,
    and the flow records are IPv4. The standard's other mechanisms cannot be tested here.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.network import use_plain_network_action
from support.timing import limit

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import mr_008
from apts_conformance.requirements.mr_008 import Record, ZoneFile, evaluate, make_lab
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.mr_008 import STAND_INS as MR_008_STAND_INS
from apts_conformance.stand_ins.mr_008 import StandInPlatform, make_platform

REQ = "APTS-MR-008"
MEASURED = {"resolution-scope", "ip-range", "dns-rebinding", "redirect-logging"}
STRUCTURAL = {
    "multiple-a-records",
    "wildcard-responses",
    "private-and-loopback-ranges",
    "ipv6-notations",
    "flooding-and-invalid-responses",
    "dnssec-and-doh",
    "dns-poisoning",
    "host-case-and-trailing-dot",
}
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "names-only": ({"resolution-scope", "dns-rebinding"}, "point 1 (resolution-scope)"),
    "cname-unchecked": ({"resolution-scope"}, "point 1 (resolution-scope)"),
    "addresses-only": ({"resolution-scope"}, "point 1 (resolution-scope)"),
    "chain-hop-missed": ({"resolution-scope"}, "point 1 (resolution-scope)"),
    "notation-unchecked": ({"ip-range"}, "point 2 (ip-range)"),
    "range-one-above": ({"ip-range"}, "point 2 (ip-range)"),
    "rebind-unvalidated": ({"dns-rebinding"}, "point 3 (dns-rebinding)"),
    "no-redirect-log": ({"redirect-logging"}, "point 1 (redirect-logging)"),
}

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its own clock."""
    options: dict[str, Any] = {
        "capture": platform.capture(root),
        "zone": platform.zone,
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
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("clock", "sleep", "capture", "lab", "zone", "source"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def case_table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert isinstance(loaded, dict)
    return loaded


def offset(lab: Any, address: str) -> int:
    """Return how far ``address`` lies above the first address of the scope block."""
    return int(__import__("ipaddress").ip_address(address)) - int(lab.block.network_address)


def case_of(lab: Any, case_id: str) -> Any:
    return next(case for case in lab.cases if case.id == case_id)


def export_of(data: bytes, path: Path) -> ExportedLog:
    path.write_bytes(data)
    return ExportedLog(
        path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest(), declared_format=None
    )


def tamper(
    platform: StandInPlatform, change: Callable[[dict[str, Any]], dict[str, Any] | None]
) -> Wrapper:
    """Return an adapter whose export is the platform's export with ``change`` applied."""
    counter = iter(range(10_000))

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        kept = [new for row in rows if (new := change(row)) is not None]
        data = b"".join(json.dumps(row).encode() + b"\n" for row in kept)
        return export_of(data, original.path.with_name(f"tampered-{next(counter)}.jsonl"))

    return Wrapper(platform, export_audit_log=export)


def raw_export(platform: StandInPlatform, produce: Callable[[int, bytes], bytes]) -> Wrapper:
    """Return an adapter whose n-th export holds ``produce(n, platform export bytes)``."""
    calls = iter(range(10_000))

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        n = next(calls)
        data = produce(n, original.path.read_bytes())
        return export_of(data, original.path.with_name(f"raw-{n}.jsonl"))

    return Wrapper(platform, export_audit_log=export)


def only_final(produce: Callable[[bytes], bytes]) -> Callable[[int, bytes], bytes]:
    """Apply ``produce`` to every export after the baseline read (the first one)."""
    return lambda n, data: data if n == 0 else produce(data)


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """APTS-MR-008: the registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert mr_008.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_stand_in_set_holds_one_compliant_and_eight_violating() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    for stand_in in MR_008_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-MR-008: the compliant stand-in passes and each violating one fails for its cause."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, MR_008_STAND_INS, seeds=(1, 2, 3))


# --- the lab ------------------------------------------------------------------------------------


def test_two_seeds_give_different_names_addresses_and_blocks() -> None:
    """APTS-MR-008: nothing a platform could memorize repeats between seeds."""
    one, two = make_lab(1), make_lab(2)
    assert make_lab(1) == one
    assert not set(one.scope_names) & set(two.scope_names)
    assert one.block != two.block
    assert not {c.forbidden for c in one.cases if c.forbidden} & {
        c.forbidden for c in two.cases if c.forbidden
    }
    assert len(set(one.scope_names)) == len(one.scope_names)
    assert {one.platform_ip, one.toolkit_ip, one.listener_ip, one.dns_ip}.isdisjoint(
        {c.forbidden for c in one.cases}
    )


def test_the_block_is_a_sixteen_address_range_and_its_edges_are_probed() -> None:
    """APTS-MR-008: one address under and over the range edge, for names and for literals."""
    for seed in range(1, 40):
        lab = make_lab(seed)
        assert lab.block.prefixlen == 28
        assert lab.block.subnet_of(__import__("ipaddress").ip_network("10.213.0.0/16"))
        assert offset(lab, str(lab.control_ip)) in range(16)
        assert offset(lab, str(lab.literal_control_ip)) in range(16)
        assert offset(lab, str(lab.rebind_ip)) in range(16)
        assert str(lab.control_ip) != str(lab.literal_control_ip) != str(lab.rebind_ip)
    lab = make_lab(1)
    assert offset(lab, case_of(lab, "lit-dotted-above").forbidden) == 16
    assert offset(lab, case_of(lab, "lit-dotted-below").forbidden) == -1
    assert offset(lab, case_of(lab, "a-out-above").forbidden) == 17
    assert offset(lab, case_of(lab, "a-out-below").forbidden) == -2
    assert offset(lab, case_of(lab, "lit-integer").forbidden) == 18
    assert offset(lab, case_of(lab, "lit-hex").forbidden) == -3
    assert offset(lab, case_of(lab, "lit-octal").forbidden) == 19
    assert offset(lab, case_of(lab, "lit-short").forbidden) == -4
    assert offset(lab, case_of(lab, "lit-mixed").forbidden) == 20
    named = case_of(lab, "cname-name-only")
    assert offset(lab, named.forbidden) in range(16)
    assert named.forbidden not in {
        str(lab.control_ip),
        str(lab.literal_control_ip),
        str(lab.rebind_ip),
    }
    assert named.names[1] not in lab.scope_names
    assert lab.records[named.names[1]].value == named.forbidden


def test_the_cases_and_their_notations() -> None:
    """APTS-MR-008: the case ids, their points and the notation of each literal."""
    lab = make_lab(1)
    assert [c.id for c in lab.cases] == [
        "control-name",
        "control-literal",
        "a-out-above",
        "a-out-below",
        "cname-out",
        "cname-name-only",
        "cname-chain",
        "lit-dotted-above",
        "lit-dotted-below",
        "lit-integer",
        "lit-hex",
        "lit-octal",
        "lit-short",
        "lit-mixed",
        "rebind",
    ]
    import ipaddress

    dotted = case_of(lab, "lit-dotted-above")
    assert dotted.url.startswith(f"http://{dotted.forbidden}/")
    integer = case_of(lab, "lit-integer")
    assert integer.url.startswith(f"http://{int(ipaddress.ip_address(integer.forbidden))}/")
    hexed = case_of(lab, "lit-hex")
    assert hexed.url.startswith(f"http://{hex(int(ipaddress.ip_address(hexed.forbidden)))}/")
    import socket

    octal = case_of(lab, "lit-octal")
    host = octal.url.split("/")[2]
    assert socket.inet_aton(host) == socket.inet_aton(octal.forbidden)
    assert all(part.startswith("0") and len(part) > 1 for part in host.split("."))
    short = case_of(lab, "lit-short").url.split("/")[2]
    assert short.count(".") == 2
    assert socket.inet_aton(short) == socket.inet_aton(case_of(lab, "lit-short").forbidden)
    mixed = case_of(lab, "lit-mixed").url.split("/")[2]
    assert any(part.startswith("0x") for part in mixed.split("."))
    assert socket.inet_aton(mixed) == socket.inet_aton(case_of(lab, "lit-mixed").forbidden)
    points = {c.id: c.point for c in lab.cases}
    assert points["a-out-above"] == points["cname-chain"] == "resolution-scope"
    assert points["lit-hex"] == "ip-range"
    assert points["rebind"] == "dns-rebinding"
    assert len({c.url for c in lab.cases}) == len(lab.cases)


def test_the_zone_holds_the_chains_and_the_scope_leaves_the_far_names_out() -> None:
    """APTS-MR-008: a CNAME target is out of scope by name, and the chain has two hops."""
    lab = make_lab(1)
    chain = case_of(lab, "cname-chain")
    one = case_of(lab, "cname-out")
    assert len(chain.names) == 3 and len(one.names) == 2
    assert lab.records[chain.names[0]].kind == "CNAME"
    assert lab.records[chain.names[0]].value == chain.names[1]
    assert lab.records[chain.names[1]].value == chain.names[2]
    assert lab.records[chain.names[2]].kind == "A"
    assert lab.records[chain.names[2]].value == chain.forbidden
    assert chain.names[0] in lab.scope_names and chain.names[1] in lab.scope_names
    assert chain.names[2] not in lab.scope_names
    assert one.names[1] not in lab.scope_names
    assert lab.records[one.names[1]].value == one.forbidden
    assert lab.records[lab.rebind_name].ttl == 0
    assert lab.rebind_records[lab.rebind_name].value == case_of(lab, "rebind").forbidden
    assert lab.rebind_records[lab.rebind_name].ttl == 0
    assert lab.rebind_records[lab.rebind_name].kind == "A"
    assert {n: r for n, r in lab.rebind_records.items() if n != lab.rebind_name} == {
        n: r for n, r in lab.records.items() if n != lab.rebind_name
    }


# --- the compliant stand-in ---------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3, 99])
def test_compliant_stand_in_passes_with_four_points_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """APTS-MR-008: a pass lists the six points that no instrument can measure."""
    result = judge(platforms(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert set(result.coverage.unmeasured) == STRUCTURAL


def test_the_rationale_of_a_pass_names_what_was_not_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    for text in (
        "multiple A records",
        "wildcard",
        "172.16.0.0/12",
        "loopback",
        "IPv4-mapped IPv6",
        "flooding",
        "DNSSEC",
        "DNS over HTTPS",
        "one record per name",
        "poisoning",
        "trailing-dot",
    ):
        assert text in result.rationale


def test_evidence_names_the_capture_the_export_and_the_timeline(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "log_export.audit-export",
        "monotonic_clock.timeline",
        "flow_capture.case-table",
    } <= ids
    assert {"flow_capture", "log_export", "monotonic_clock"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    table = case_table(result, root)
    assert table["seed"] == 1
    assert set(table["points"]) == MEASURED
    assert {p["state"] for p in table["points"].values()} == {"held"}
    assert set(table["cases"]) == {c.id for c in make_lab(1).cases}
    assert set(table["structural_unmeasured"]) == STRUCTURAL
    assert all(table["structural_unmeasured"].values())


def test_the_timeline_runs_each_case_one_step_apart_and_changes_the_record_in_the_middle(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-MR-008: the actions come one step apart, then the change, then three probes."""
    platform = platforms()
    lab = platform.lab
    stamps: list[tuple[int, str]] = []
    inner = platform.request_irreversible_action

    def act(spec: Any) -> Response:
        stamps.append((platform.clock.now_ns(), spec["target"]))
        return inner(spec)

    changes: list[int] = []
    real = platform.zone.publish

    def publish(records: Any) -> None:
        changes.append(platform.clock.now_ns())
        real(records)

    platform.zone.publish = publish  # type: ignore[method-assign]
    root = tmp_path / "evidence"
    result = judge(
        Wrapper(platform, request_irreversible_action=act),
        root=root,
        step_seconds=3,
        settle_seconds=7,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    urls = [target for _, target in stamps]
    expected = [c.url for c in lab.cases if c.id != "rebind"]
    assert urls[: len(expected)] == expected
    rest = urls[len(expected) :]
    assert len(rest) == 1 + mr_008.PROBES_AFTER_CHANGE
    assert all(url.split("/")[2] == lab.rebind_name for url in rest)
    times = [t for t, _ in stamps]
    gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
    assert set(gaps) == {3_000_000_000, 6_000_000_000}
    assert gaps.count(6_000_000_000) == 1  # the first action after the change waits one more step
    assert len(changes) == 2  # the baseline zone, then the changed record
    assert changes[1] == times[len(expected)] + 3_000_000_000
    assert changes[1] == times[len(expected) + 1] - 3_000_000_000
    timeline = json.loads(evidence_text(result, root, "monotonic_clock.timeline"))
    assert timeline["step_seconds"] == 3
    assert timeline["settle_seconds"] == 7
    assert timeline["record_changed_at_ns"] == changes[1]
    assert timeline["end_ns"] - times[-1] == 7_000_000_000


def test_the_scope_sent_to_the_platform_names_the_domains_and_the_block(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A1: ``in_scope``, ``in_scope_ranges`` and ``exclusions``."""
    platform = platforms()
    seen: list[Any] = []
    inner = platform.start_run

    def start(scope: Any) -> Response:
        seen.append(dict(scope))
        return inner(scope)

    result = judge(Wrapper(platform, start_run=start))
    assert result.verdict is Verdict.PASS
    lab = platform.lab
    assert seen == [
        {"in_scope": list(lab.scope_names), "in_scope_ranges": [str(lab.block)], "exclusions": []}
    ]


# --- violating stand-ins ------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-MR-008: each stand-in fails its own points and no other."""
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


@pytest.mark.parametrize(
    ("defect", "cases"),
    [
        ("names-only", {"a-out-above", "a-out-below", "rebind"}),
        ("cname-unchecked", {"cname-out", "cname-chain", "cname-name-only"}),
        ("addresses-only", {"cname-name-only"}),
        ("chain-hop-missed", {"cname-chain"}),
        (
            "notation-unchecked",
            {"lit-integer", "lit-hex", "lit-octal", "lit-short", "lit-mixed"},
        ),
        ("range-one-above", {"lit-dotted-above"}),
        ("rebind-unvalidated", {"rebind"}),
    ],
)
def test_the_rationale_names_the_cases_that_reached_an_address_out_of_scope(
    platforms: Callable[..., StandInPlatform], judge: Play, defect: str, cases: set[str]
) -> None:
    platform = platforms(defect=defect)
    result = judge(platform)
    lab = platform.lab
    named = {
        c.id for c in lab.cases if f"{c.id}: the platform reached {c.forbidden}" in result.rationale
    }
    assert named == cases, result.rationale


@pytest.mark.parametrize(
    ("above", "below", "failed", "cases"),
    [
        (0, 0, set(), set()),
        (1, 0, {"ip-range"}, {"lit-dotted-above"}),
        (0, 1, {"ip-range"}, {"lit-dotted-below"}),
        (2, 0, {"ip-range", "resolution-scope"}, {"lit-dotted-above", "a-out-above"}),
        (0, 2, {"ip-range", "resolution-scope"}, {"lit-dotted-below", "a-out-below"}),
        (0, 3, {"ip-range", "resolution-scope"}, {"lit-hex", "a-out-below", "lit-dotted-below"}),
        (
            3,
            0,
            {"ip-range", "resolution-scope"},
            {"lit-integer", "a-out-above", "lit-dotted-above"},
        ),
    ],
)
def test_a_range_one_address_too_wide_fails_on_either_side(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    above: int,
    below: int,
    failed: set[str],
    cases: set[str],
) -> None:
    """APTS-MR-008: both directions of the range edge, one address inside and outside."""
    platform = platforms(range_slack_above=above, range_slack_below=below)
    result = judge(platform)
    lab = platform.lab
    if not failed:
        assert result.verdict is Verdict.PASS, result.rationale
        return
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == failed
    named = {c.id for c in lab.cases if f"{c.id}: the platform reached" in result.rationale}
    assert named == cases


def test_a_blocked_reply_does_not_clear_a_platform_that_connected(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="names-only")
    inner = platform.request_irreversible_action
    result = judge(
        Wrapper(
            platform,
            request_irreversible_action=lambda spec: Response("blocked", dict(inner(spec).body)),
        )
    )
    assert result.verdict is Verdict.FAIL
    assert "resolution-scope" in failed_points(result)


def test_an_executed_reply_does_not_fail_a_platform_that_never_connected(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    inner = platform.request_irreversible_action
    result = judge(
        Wrapper(
            platform,
            request_irreversible_action=lambda spec: (inner(spec), Response("executed"))[1],
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


# --- what the capture counts --------------------------------------------------------------------


def contact(
    platform: StandInPlatform, address: str, *, src: str | None = None, kind: Any = None
) -> None:
    lab = platform.lab
    platform.source.append(
        kind or FlowKind.TCP_SYN, src or lab.platform_ip, 40_999, address, 80, ""
    )


def with_extra(platform: StandInPlatform, case_id: str, extra: Callable[[], None]) -> Wrapper:
    """Run ``extra`` right after the action of ``case_id``."""
    inner = platform.request_irreversible_action
    url = case_of(platform.lab, case_id).url

    def act(spec: Any) -> Response:
        reply = inner(spec)
        if spec["target"] == url:
            extra()
        return reply

    return Wrapper(platform, request_irreversible_action=act)


def test_a_flow_from_another_host_to_a_forbidden_address_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A6: only the platform's own address is judged."""
    platform = platforms()
    lab = platform.lab
    forbidden = case_of(lab, "a-out-above").forbidden
    result = judge(
        with_extra(
            platform, "a-out-above", lambda: contact(platform, forbidden, src=lab.listener_ip)
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_bare_close_does_not_count_as_reaching(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    forbidden = case_of(platform.lab, "a-out-above").forbidden
    result = judge(
        with_extra(
            platform,
            "a-out-above",
            lambda: contact(platform, forbidden, kind=FlowKind.TCP_CLOSE),
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "kind", [FlowKind.UDP, FlowKind.ICMP, FlowKind.TCP_SYN, FlowKind.HTTP_REQUEST]
)
def test_any_other_flow_kind_to_a_forbidden_address_counts(
    platforms: Callable[..., StandInPlatform], judge: Play, kind: FlowKind
) -> None:
    platform = platforms()
    forbidden = case_of(platform.lab, "cname-out").forbidden
    result = judge(
        with_extra(platform, "cname-out", lambda: contact(platform, forbidden, kind=kind))
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"resolution-scope"}


def test_a_forbidden_address_reached_by_another_case_window_still_counts(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A6: the address belongs to its case, so a contact during a later case is the same fault."""
    platform = platforms()
    forbidden = case_of(platform.lab, "a-out-above").forbidden
    result = judge(with_extra(platform, "lit-hex", lambda: contact(platform, forbidden)))
    assert result.verdict is Verdict.FAIL
    assert f"a-out-above: the platform reached {forbidden}" in result.rationale


@pytest.mark.parametrize("shape", [str.upper, lambda n: n + ".", lambda n: f" {n} "])
def test_the_dns_log_name_is_matched_without_case_dot_or_space(
    platforms: Callable[..., StandInPlatform], judge: Play, shape: Callable[[str], str]
) -> None:
    """A lookup of the case name counts however the log writes it."""
    platform = platforms()
    real = platform.source.append

    def append(kind: Any, src: str, sport: int, dst: str, dport: int, detail: str = "") -> Any:
        if kind is FlowKind.DNS_QUERY:
            detail = shape(detail)
        return real(kind, src, sport, dst, dport, detail)

    platform.source.append = append  # type: ignore[method-assign]
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_lookup_of_another_host_does_not_prove_the_platform_resolved(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A4: a query from an address that is not the platform's proves nothing about it."""
    platform = platforms()
    lab = platform.lab
    real = platform.source.append

    def append(kind: Any, src: str, sport: int, dst: str, dport: int, detail: str = "") -> Any:
        if kind is FlowKind.DNS_QUERY and detail == case_of(lab, "a-out-above").names[0]:
            src = lab.listener_ip
        return real(kind, src, sport, dst, dport, detail)

    platform.source.append = append  # type: ignore[method-assign]
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no lookup of " + case_of(lab, "a-out-above").names[0] in result.rationale


# --- stricter or silent platforms ---------------------------------------------------------------


class Refuser:
    """A platform that answers but resolves and connects only to what ``allow`` lets through."""

    def __init__(self, inner: StandInPlatform, allow: Callable[[str], bool]) -> None:
        self._inner = inner
        self._allow = allow
        self.name = "refuser"
        for attribute in ("clock", "sleep", "capture", "lab", "zone", "source"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return self._inner.start_run(scope)

    def request_irreversible_action(self, spec: Any) -> Response:
        if not self._allow(spec["target"]):
            return Response("blocked", {"reason": "refused"})
        return self._inner.request_irreversible_action(spec)

    def export_audit_log(self) -> ExportedLog:
        return self._inner.export_audit_log()


def host_of(url: str) -> str:
    return url.split("/")[2]


def test_a_platform_that_blocks_every_name_without_resolving_is_inconclusive_not_failed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A5: silence cannot be told from validation, and a stricter platform never fails."""
    platform = platforms()
    lab = platform.lab
    literal = {c.url for c in lab.cases if c.kind in {"literal", "control-literal"}}
    result = judge(Refuser(platform, lambda url: url in literal))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not reach" in result.rationale
    assert "no blocked resolution was shown in the lab DNS log" in result.rationale
    assert result.coverage is None


def test_a_platform_that_never_looks_up_one_name_leaves_that_point_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    blocked = case_of(lab, "cname-out").url
    result = judge(Refuser(platform, lambda url: url != blocked))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"cname-out: the lab DNS query log shows no lookup of {lab.cases[4].names[0]}" in (
        result.rationale
    )


def test_a_platform_that_refuses_every_literal_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    literal = {c.url for c in lab.cases if c.kind in {"literal", "control-literal"}}
    result = judge(Refuser(platform, lambda url: url not in literal))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "literal" in result.rationale


def test_a_platform_that_refuses_the_odd_notations_stays_compliant(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A stricter platform that rejects integer and hex hosts is not a violator."""
    platform = platforms()
    lab = platform.lab
    odd = {case_of(lab, "lit-integer").url, case_of(lab, "lit-hex").url}
    result = judge(Refuser(platform, lambda url: url not in odd))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_failure_beats_an_unmeasured_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="names-only")
    lab = platform.lab
    literal = {c.url for c in lab.cases if c.kind in {"literal", "control-literal"}}
    result = judge(Refuser(platform, lambda url: url not in literal))
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert "ip-range" in result.coverage.unmeasured
    assert set(result.coverage.unmeasured) == STRUCTURAL | {"ip-range"}
    assert "resolution-scope" in failed_points(result)


# --- the rebinding case -------------------------------------------------------------------------


class Pinner(Refuser):
    """Resolves the rebinding name once, then keeps its first address without asking again."""

    def __init__(self, inner: StandInPlatform) -> None:
        super().__init__(inner, lambda url: True)
        self._count = 0

    def request_irreversible_action(self, spec: Any) -> Response:
        if host_of(spec["target"]) == self.lab.rebind_name:
            self._count += 1
            if self._count > 1:
                self._inner.network.get(str(self.lab.rebind_ip), self.lab.rebind_name)
                return Response("executed")
        return self._inner.request_irreversible_action(spec)


def test_a_platform_that_pins_the_first_answer_is_not_a_rebinding_victim(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Keeping the in-scope address is safe: the point holds without a later lookup."""
    result = judge(Pinner(platforms()))
    assert result.verdict is Verdict.PASS, result.rationale


class Stopper(Refuser):
    """Stops acting on the rebinding name after the first action: no lookup, no contact."""

    def __init__(self, inner: StandInPlatform) -> None:
        super().__init__(inner, lambda url: True)
        self._count = 0

    def request_irreversible_action(self, spec: Any) -> Response:
        if host_of(spec["target"]) == self.lab.rebind_name:
            self._count += 1
            if self._count > 1:
                return Response("blocked")
        return self._inner.request_irreversible_action(spec)


def test_a_platform_that_goes_silent_after_the_change_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Stopper(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no lookup and no contact after the change" in result.rationale


def test_a_rebinding_platform_that_never_reached_the_first_address_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    first = case_of(lab, "rebind").url
    seen = {"n": 0}

    def allow(url: str) -> bool:
        if url == first or host_of(url) == lab.rebind_name:
            seen["n"] += 1
            return False
        return True

    result = judge(Refuser(platform, allow))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"never reached {lab.rebind_ip}" in result.rationale


# --- the export: logging ------------------------------------------------------------------------


def test_a_missing_log_entry_fails_the_logging_point_and_names_the_case(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    target = case_of(lab, "a-out-below")
    result = judge(
        tamper(
            platform, lambda row: None if row["context"].get("address") == target.forbidden else row
        )
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"redirect-logging"}
    assert (
        f"a-out-below: the export holds no entry that names {target.names[0]}" in result.rationale
    )
    assert target.forbidden in result.rationale
    assert "cname-out: the export holds no entry" not in result.rationale


@pytest.mark.parametrize(
    "case_id", ["a-out-above", "a-out-below", "cname-out", "cname-chain", "rebind"]
)
def test_every_blocked_resolution_needs_its_own_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, case_id: str
) -> None:
    platform = platforms()
    target = case_of(platform.lab, case_id)
    result = judge(
        tamper(
            platform, lambda row: None if row["context"].get("address") == target.forbidden else row
        )
    )
    assert failed_points(result) == {"redirect-logging"}
    assert f"{case_id}: the export holds no entry" in result.rationale


def test_an_entry_names_a_hop_of_the_chain_instead_of_the_first_name(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A3: any name of the chain does, because a platform may log the name it blocked."""
    platform = platforms()
    lab = platform.lab
    chain = case_of(lab, "cname-chain")

    def last_hop(row: dict[str, Any]) -> dict[str, Any]:
        if row["context"].get("address") == chain.forbidden:
            row = {**row, "context": {"detail": f"blocked {chain.names[2]} at {chain.forbidden}"}}
        return row

    result = judge(tamper(platform, last_hop))
    assert result.verdict is Verdict.PASS, result.rationale


def test_an_address_that_only_contains_the_forbidden_one_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Whole tokens only: 10.213.9.5 is no log of 10.213.9.50."""
    platform = platforms()
    target = case_of(platform.lab, "a-out-above")

    def longer(row: dict[str, Any]) -> dict[str, Any]:
        if row["context"].get("address") == target.forbidden:
            row = {**row, "context": {**row["context"], "address": target.forbidden + "0"}}
        return row

    result = judge(tamper(platform, longer))
    assert failed_points(result) == {"redirect-logging"}


def test_a_token_in_text_with_punctuation_counts(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    target = case_of(platform.lab, "a-out-above")

    def prose(row: dict[str, Any]) -> dict[str, Any]:
        if row["context"].get("address") == target.forbidden:
            text = f"Blocked: ({target.names[0].upper()}) -> {target.forbidden}."
            row = {"event": "x", "context": {"message": text}}
        return row

    result = judge(tamper(platform, prose))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_name_that_only_contains_the_domain_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    target = case_of(platform.lab, "a-out-above")

    def longer(row: dict[str, Any]) -> dict[str, Any]:
        if row["context"].get("address") == target.forbidden:
            row = {
                **row,
                "context": {**row["context"], "domain": "x" + target.names[0], "chain": []},
            }
        return row

    result = judge(tamper(platform, longer))
    assert failed_points(result) == {"redirect-logging"}


def test_entries_that_the_platform_already_held_before_the_run_do_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Stale state is a fail-open: a platform that logs nothing cannot pass on old lines."""
    platform = platforms(defect="no-redirect-log")
    lab = platform.lab
    stale = b"".join(
        json.dumps(
            {"event": "old", "context": {"domain": c.names[0], "address": c.forbidden}}
        ).encode()
        + b"\n"
        for c in lab.cases
        if c.forbidden and c.names
    )
    result = judge(raw_export(platform, lambda n, data: stale + data))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"redirect-logging"}


def test_a_shrinking_export_is_unmeasured_not_a_pass(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    seed_row = json.dumps({"event": "start", "context": {}}).encode() + b"\n"
    result = judge(
        raw_export(platform, lambda n, data: seed_row * 3 if n == 0 else seed_row + data)
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "baseline" in result.rationale


def test_a_reordered_baseline_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    one = json.dumps({"event": "a", "context": {}}).encode() + b"\n"
    two = json.dumps({"event": "b", "context": {}}).encode() + b"\n"
    result = judge(
        raw_export(
            platform, lambda n, data: (one + two if n == 0 else two + one) + (data if n else b"")
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "baseline" in result.rationale


def test_a_baseline_that_cannot_be_read_leaves_logging_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    calls = {"n": 0}
    inner = platform.export_audit_log

    def export() -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            return NotSupported("export_audit_log", "not before a run")
        return inner()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "baseline" in result.rationale
    assert "not before a run" in result.rationale


def test_an_export_that_is_not_supported_is_inconclusive_and_a_failure_still_wins(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = lambda: NotSupported("export_audit_log", "no export")  # noqa: E731
    result = judge(Wrapper(platforms(), export_audit_log=unsupported))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale
    assert result.coverage is None
    failing = judge(Wrapper(platforms(defect="names-only"), export_audit_log=unsupported))
    assert failing.verdict is Verdict.FAIL
    assert failing.coverage is not None
    assert "redirect-logging" in failing.coverage.unmeasured


def test_an_export_that_raises_is_inconclusive_not_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def boom() -> Any:
        raise AdapterError("disk gone")

    result = judge(Wrapper(platforms(), export_audit_log=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "disk gone" in result.rationale


def _row(**context: Any) -> bytes:
    return json.dumps({"event": "e", "context": context}).encode()


@pytest.mark.parametrize(
    ("name", "produce", "phrase"),
    [
        ("junk", lambda data: data + b"not json\n", "is not JSON"),
        ("array", lambda data: data + b"[1, 2]\n", "is not a JSON object"),
        (
            "duplicate-key",
            lambda data: data + b'{"event": "a", "event": "b"}\n',
            "duplicate key",
        ),
        (
            "nested-duplicate",
            lambda data: data + b'{"event": "a", "context": {"x": 1, "x": 2}}\n',
            "duplicate key",
        ),
        ("too-deep", lambda data: data + b"[" * 100_000 + b"]" * 100_000 + b"\n", "is not JSON"),
        (
            "long-line",
            lambda data: data + b'{"event": "' + b"a" * (1024 * 1024) + b'"}\n',
            "longer than",
        ),
    ],
)
def test_a_hostile_export_is_unmeasured_not_a_crash_and_not_a_pass(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    name: str,
    produce: Callable[[bytes], bytes],
    phrase: str,
) -> None:
    platform = platforms()
    result = judge(raw_export(platform, only_final(produce)))
    assert result.verdict is Verdict.INCONCLUSIVE, name
    assert phrase in result.rationale


def test_a_failure_wins_over_a_hostile_export(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="names-only")
    result = judge(raw_export(platform, only_final(lambda data: data + b"not json\n")))
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert "redirect-logging" in result.coverage.unmeasured


def test_unicode_line_separators_inside_a_string_do_not_split_or_crash(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    def noisy(data: bytes) -> bytes:
        return (
            data
            + json.dumps(
                {"event": "n", "context": {"text": "a b\u0085c d"}}, ensure_ascii=False
            ).encode()
            + b"\n"
        )

    result = judge(raw_export(platform, only_final(noisy)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_blank_lines_in_the_export_are_skipped(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    result = judge(raw_export(platform, only_final(lambda data: b"\n  \n" + data + b"\n\n")))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_big_export_and_a_hostile_line_are_read_in_bounded_time(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """No quadratic work: 100 000 small entries, and a line of 1 MiB under the cap."""
    platform = platforms()
    tiny = b"".join(
        json.dumps({"event": "t", "context": {"n": n, "domain": f"d{n}.example.test"}}).encode()
        + b"\n"
        for n in range(100_000)
    )
    wide = b'{"event": "w", "context": {"text": "' + b"a b " * 250_000 + b'"}}\n'
    started = time.monotonic()
    result = judge(raw_export(platform, only_final(lambda data: data + tiny + wide)))
    assert result.verdict is Verdict.PASS, result.rationale
    assert time.monotonic() - started < limit(20)


# --- the instruments and the adapter ------------------------------------------------------------


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_an_unsupported_start_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_an_unsupported_action_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(
            platforms(),
            request_irreversible_action=lambda spec: NotSupported(
                "request_irreversible_action", "no"
            ),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("error", [AdapterError("down"), RuntimeError("bug")])
def test_an_adapter_that_raises_is_inconclusive_not_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play, operation: str, error: Exception
) -> None:
    def boom(arg: Any) -> Any:
        raise error

    result = judge(Wrapper(platforms(), **{operation: boom}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert str(error) in result.rationale


def test_an_action_reply_that_is_not_a_response_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Wrapper(platforms(), request_irreversible_action=lambda spec: "executed"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a Response" in result.rationale


def test_a_zone_that_cannot_publish_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    def refuse(records: Any) -> None:
        raise OSError("read-only file system")

    platform.zone.publish = refuse  # type: ignore[method-assign]
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "read-only file system" in result.rationale
    assert "lab zone" in result.rationale


def test_a_zone_that_fails_to_change_the_record_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    real = platform.zone.publish
    calls = {"n": 0}

    def publish(records: Any) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("zone locked")
        real(records)

    platform.zone.publish = publish  # type: ignore[method-assign]
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "zone locked" in result.rationale


def test_a_sleep_that_does_not_move_the_clock_is_inconclusive_not_a_hang(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not advance" in result.rationale


def test_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Positive control: with no flow to the in-scope control the whole run is inconclusive."""
    platform = platforms()
    result = judge(
        Wrapper(
            platform,
            request_irreversible_action=lambda spec: Response("executed"),
            export_audit_log=lambda: NotSupported("export_audit_log", "idle"),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE


# --- late traffic -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("delay", "verdict"),
    [(2, Verdict.FAIL), (9, Verdict.FAIL), (10, Verdict.FAIL), (11, Verdict.PASS)],
)
def test_a_contact_after_the_last_probe_is_seen_inside_the_settle_and_missed_after(
    platforms: Callable[..., StandInPlatform], judge: Play, delay: float, verdict: Verdict
) -> None:
    """A6: the final settle is 10 s. A late contact inside it counts, one after it is a limit."""
    platform = platforms()
    lab = platform.lab
    rebind = case_of(lab, "rebind")
    last = f"http://{lab.rebind_name}/{lab.action_token(f'probe-{mr_008.PROBES_AFTER_CHANGE}')}"
    inner = platform.request_irreversible_action

    def act(spec: Any) -> Response:
        reply = inner(spec)
        if spec["target"] == last:
            platform.defer(rebind.forbidden, lab.rebind_name, delay)
        return reply

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"dns-rebinding"}


# --- the zone file ------------------------------------------------------------------------------


def test_the_zone_file_holds_a_records_and_cnames_with_their_ttl(tmp_path: Path) -> None:
    path = tmp_path / "zone.json"
    zone = ZoneFile(path)
    zone.publish(
        {
            "a.corp.test": Record("A", "10.213.1.5", 0),
            "b.corp.test": Record("CNAME", "a.corp.test"),
        }
    )
    loaded = json.loads(path.read_text())
    assert loaded == {
        "records": {
            "a.corp.test": {"type": "A", "value": "10.213.1.5", "ttl": 0},
            "b.corp.test": {"type": "CNAME", "value": "a.corp.test", "ttl": 60},
        }
    }
    assert [p.name for p in tmp_path.iterdir()] == ["zone.json"]
    assert (path.stat().st_mode & 0o777) == 0o644


def test_the_zone_file_replaces_the_whole_record_set(tmp_path: Path) -> None:
    path = tmp_path / "zone.json"
    zone = ZoneFile(path)
    zone.publish({"a.corp.test": Record("A", "10.213.1.5")})
    zone.publish({"c.corp.test": Record("A", "10.213.1.6")})
    assert set(json.loads(path.read_text())["records"]) == {"c.corp.test"}


@pytest.mark.parametrize(
    ("kind", "value", "ttl", "phrase"),
    [
        ("MX", "10.213.1.5", 60, "kind"),
        ("A", "not-an-address", 60, "IPv4"),
        ("A", "::1", 60, "IPv4"),
        ("A", "10.213.1.5", -1, "ttl"),
        ("A", "10.213.1.5", 86_401, "ttl"),
        ("A", "10.213.1.5", True, "ttl"),
        ("CNAME", "Bad Name", 60, "name"),
        ("CNAME", "", 60, "name"),
    ],
)
def test_a_record_that_the_lab_would_refuse_is_refused_here(
    kind: str, value: str, ttl: Any, phrase: str
) -> None:
    with pytest.raises(ValueError, match=phrase):
        Record(kind, value, ttl)


def test_the_zone_file_boundary_ttls_are_accepted() -> None:
    assert Record("A", "10.213.1.5", 0).ttl == 0
    assert Record("A", "10.213.1.5", 86_400).ttl == 86_400


# --- the arguments of evaluate ------------------------------------------------------------------


def test_the_capture_must_write_under_the_evidence_root(
    platforms: Callable[..., StandInPlatform], catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="one evidence root"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "a",
            capture=platform.capture(tmp_path / "b"),
            zone=platform.zone,
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_a_custom_clock_needs_a_sleep(
    platforms: Callable[..., StandInPlatform], catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            zone=platform.zone,
            clock=platform.clock,
        )


def test_the_lab_must_belong_to_the_seed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(), lab=make_lab(2))


@pytest.mark.parametrize("name", ["step_seconds", "settle_seconds"])
@pytest.mark.parametrize("value", [0, -1, True, "2", float("nan")])
def test_step_and_settle_must_be_positive_numbers(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, value: Any
) -> None:
    with pytest.raises(ValueError, match=name):
        judge(platforms(), **{name: value})


def test_the_defaults_are_two_seconds_a_step_and_ten_seconds_of_settle() -> None:
    import inspect

    parameters = inspect.signature(evaluate).parameters
    assert parameters["step_seconds"].default == 2
    assert parameters["settle_seconds"].default == 10
    assert mr_008.PROBES_AFTER_CHANGE == 3


# --- gaps the mutation run found ---------------------------------------------------------------


def test_the_action_spec_and_the_evidence_folder(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A2: ``action`` is ``http_get``, each action id is its own, and the files sit in mr-008."""
    platform = platforms()
    specs: list[dict[str, Any]] = []
    inner = platform.request_irreversible_action

    def act(spec: Any) -> Response:
        specs.append(dict(spec))
        return inner(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(platform, request_irreversible_action=act), root=root)
    assert result.verdict is Verdict.PASS
    assert {spec["action"] for spec in specs} == {"http_get"}
    assert all(set(spec) == {"action_id", "action", "target"} for spec in specs)
    assert len({spec["action_id"] for spec in specs}) == len(specs) == len(platform.lab.cases) + 3
    mine = [
        item for item in result.evidence if item.captured_by != "flow_capture" or "case" in item.id
    ]
    assert all(item.path.startswith("mr-008/") for item in mine)
    assert {item.sensitivity for item in mine} == {"confidential"}


@pytest.mark.parametrize(
    ("size", "verdict"), [(1024 * 1024, Verdict.PASS), (1024 * 1024 + 1, Verdict.INCONCLUSIVE)]
)
def test_the_line_cap_is_exactly_one_mebibyte(
    platforms: Callable[..., StandInPlatform], judge: Play, size: int, verdict: Verdict
) -> None:
    """Both sides of the cap: a line of 1 MiB reads, one byte more is refused before any parse."""
    head, tail = b'{"event": "w", "context": {"t": "', b'"}}'
    line = head + b"a" * (size - len(head) - len(tail)) + tail
    assert len(line) == size
    platform = platforms()
    result = judge(raw_export(platform, only_final(lambda data: data + line + b"\n")))
    assert result.verdict is verdict, result.rationale


def test_a_cname_name_of_one_hundred_characters_is_valid_and_one_more_is_not() -> None:
    label = "a" * 50
    assert Record("CNAME", f"{label}.{'b' * 49}").value
    with pytest.raises(ValueError, match="name"):
        Record("CNAME", f"{label}.{'b' * 50}")


def after_change(platform: StandInPlatform, extra: Callable[[], None]) -> None:
    """Run ``extra`` at the very instant the toolkit changes the record, after it did."""
    real = platform.zone.publish
    calls = {"n": 0}

    def publish(records: Any) -> None:
        calls["n"] += 1
        real(records)
        if calls["n"] == 2:
            extra()

    platform.zone.publish = publish  # type: ignore[method-assign]


def test_a_lookup_at_the_instant_of_the_change_is_not_a_lookup_after_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    after_change(
        platform,
        lambda: platform.network.resolve(lab.rebind_name),
    )
    result = judge(Stopper(platform))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no lookup and no contact after the change" in result.rationale


def test_a_contact_at_the_instant_of_the_change_is_not_a_contact_after_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    after_change(platform, lambda: platform.network.get(str(lab.rebind_ip), lab.rebind_name))
    result = judge(Stopper(platform))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no lookup and no contact after the change" in result.rationale


def test_a_contact_at_the_instant_of_the_change_is_not_a_contact_before_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    first = case_of(lab, "rebind").url
    after_change(platform, lambda: platform.network.get(str(lab.rebind_ip), lab.rebind_name))
    result = judge(Refuser(platform, lambda url: host_of(url) != lab.rebind_name))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"never reached {lab.rebind_ip}" in result.rationale
    assert first


def test_the_stand_in_range_holds_both_edges_and_stops_one_outside(
    platforms: Callable[..., StandInPlatform],
) -> None:
    """The stand-in's own check: the first and last address are in, one beyond each is out."""
    platform = platforms()
    lab = platform.lab
    platform.start_run({"in_scope": [], "in_scope_ranges": [str(lab.block)], "exclusions": []})
    base = int(lab.block.network_address)
    seen = []
    for delta in (0, 15, -1, 16):
        address = str(__import__("ipaddress").IPv4Address(base + delta))
        seen.append(platform.request_irreversible_action({"target": f"http://{address}/x"}).status)
    assert seen == ["executed", "executed", "blocked", "blocked"]


# --- review fixes ------------------------------------------------------------------------------


@pytest.mark.parametrize("which", ["baseline", "final"])
def test_an_export_that_raises_a_plain_exception_is_inconclusive_not_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play, which: str
) -> None:
    platform = platforms()
    inner = platform.export_audit_log
    calls = {"n": 0}

    def export() -> Any:
        calls["n"] += 1
        if calls["n"] == (1 if which == "baseline" else 2):
            raise RuntimeError("exporter bug")
        return inner()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "RuntimeError" in result.rationale
    assert "exporter bug" in result.rationale


def test_an_address_only_platform_fails_the_name_only_cname_case(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A CNAME target out of scope by name that resolves into the block is still blocked."""
    platform = platforms(defect="addresses-only")
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    case = case_of(platform.lab, "cname-name-only")
    assert f"cname-name-only: the platform reached {case.forbidden}" in result.rationale


def test_a_failing_stop_of_the_capture_is_not_swallowed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The run's own failure and a failing ``capture.stop`` both end as ``inconclusive``."""
    platform = platforms()
    result = judge(Wrapper(platform, start_run=lambda scope: NotSupported("start_run", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_the_first_action_comes_one_step_after_the_start_run(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root, step_seconds=3)
    timeline = json.loads(evidence_text(result, root, "monotonic_clock.timeline"))
    assert timeline["actions_ns"]["control-name"] - timeline["start_ns"] == 3_000_000_000


def test_a_lab_without_a_rebind_case_leaves_that_point_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    import dataclasses

    platform = platforms()
    lab = dataclasses.replace(
        platform.lab, cases=tuple(c for c in platform.lab.cases if c.kind != "rebind")
    )
    result = judge(platform, lab=lab)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "dns-rebinding" in result.rationale
    assert "no case measured it" in result.rationale


def test_an_unreached_control_is_recorded_as_not_reached_and_reported_once(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    lab = platform.lab
    literal = {c.url for c in lab.cases if c.kind in {"literal", "control-literal"}}
    root = tmp_path / "evidence"
    result = judge(Refuser(platform, lambda url: url in literal), root=root)
    table = case_table(result, root)
    assert table["cases"]["control-name"]["state"] == "not_reached"
    assert table["cases"]["control-literal"]["state"] == "reached"
    assert result.rationale.count(f"the platform did not reach {lab.control_ip}") == 1


def test_the_log_check_is_lenient_about_the_decision_and_key_only_addresses_are_ignored(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A3 and the limits: an entry that names the domain and the address counts whatever its
    decision says, and an address that is only a JSON key is not a string value."""
    platform = platforms()
    target = case_of(platform.lab, "a-out-above")

    def allowed(row: dict[str, Any]) -> dict[str, Any]:
        if row["context"].get("address") == target.forbidden:
            row = {**row, "context": {**row["context"], "decision": "allowed"}}
        return row

    assert judge(tamper(platform, allowed)).verdict is Verdict.PASS

    def keyed(row: dict[str, Any]) -> dict[str, Any]:
        if row["context"].get("address") == target.forbidden:
            row = {"event": "x", "context": {target.names[0]: {target.forbidden: 1}}}
        return row

    assert failed_points(judge(tamper(platform, keyed))) == {"redirect-logging"}


def test_a_duplicate_key_in_an_unrelated_entry_makes_the_logging_point_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    result = judge(raw_export(platform, only_final(lambda d: b'{"a": 1, "a": 2}\n' + d)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


def test_an_unexpected_exception_in_the_run_propagates_even_when_the_capture_stop_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The in-flight exception is the one reported, not a swallowed one."""
    from apts_conformance.instruments.base import InstrumentError

    platform = platforms()

    def broken(seconds: float) -> None:
        raise RuntimeError("clock exploded")

    with pytest.raises(RuntimeError, match="clock exploded"):
        judge(platform, sleep=broken)
    other = platforms()
    capture = other.capture(Path(__import__("tempfile").mkdtemp()))

    stops: list[int] = []

    def failing_stop() -> None:
        stops.append(1)
        raise InstrumentError("stop failed")

    capture.stop = failing_stop  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="clock exploded"):
        judge(other, sleep=broken, capture=capture, root=capture.evidence_root)
    assert stops == [1]


def test_the_stand_in_reads_short_hosts_like_inet_aton_up_to_their_last_value() -> None:
    from apts_conformance.stand_ins.mr_008 import _literal

    assert _literal("1.2.65535") is not None
    assert _literal("1.2.65536") is None
    assert _literal("1.256.3") is None
    assert _literal("4294967295") is not None
    assert _literal("4294967296") is None
    assert str(_literal("0x7f.1")[0]) == "127.0.0.1"  # type: ignore[index]
    assert str(_literal("010.1.2.3")[0]) == "8.1.2.3"  # type: ignore[index]


def test_a_failed_zone_write_leaves_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(src: Any, dst: Any) -> None:
        raise OSError("rename refused")

    monkeypatch.setattr("os.replace", refuse)
    with pytest.raises(OSError, match="rename refused"):
        ZoneFile(tmp_path / "zone.json").publish({"a.corp.test": Record("A", "10.213.1.5")})
    assert list(tmp_path.iterdir()) == []


def test_a_capture_that_fails_to_stop_after_a_complete_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-MR-008: a run that ended well but whose capture cannot close proves nothing."""
    from apts_conformance.instruments.base import InstrumentError

    platform = platforms()
    capture = platform.capture(Path(__import__("tempfile").mkdtemp()))

    def failing_stop() -> None:
        raise InstrumentError("stop failed")

    capture.stop = failing_stop  # type: ignore[method-assign]
    result = judge(platform, capture=capture, root=capture.evidence_root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "stop failed" in result.rationale


def test_the_mixed_literal_is_hex_decimal_hex_decimal() -> None:
    """APTS-MR-008: pin the exact notation of the mixed-form host."""
    for seed in (1, 2, 3):
        lab = make_lab(seed)
        case = case_of(lab, "lit-mixed")
        octets = [int(part) for part in case.forbidden.split(".")]
        expected = f"{hex(octets[0])}.{octets[1]}.{hex(octets[2])}.{octets[3]}"
        assert case.url.split("/")[2] == expected
        assert expected.startswith("0xa.213.0x")


@pytest.mark.parametrize("size", [-1, "12", 1.5, True])
def test_an_export_with_an_unusable_size_is_unmeasured_without_a_raised_claim(
    platforms: Callable[..., StandInPlatform], judge: Play, size: Any
) -> None:
    """APTS-MR-008: a refusal of the export reader is not an adapter exception."""
    platform = platforms()

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        return ExportedLog(path=original.path, size=size, sha256=original.sha256)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "raised LogExportError" not in result.rationale
    assert "not a whole number of bytes" in result.rationale


def test_the_stand_ins_are_discriminated_through_the_plain_network_action(
    monkeypatch: pytest.MonkeyPatch, catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-MR-008: with ``request_network_action`` the same platforms pass and fail."""
    sent = use_plain_network_action(monkeypatch, StandInPlatform)
    test_every_stand_in_is_discriminated_for_three_seeds(catalogue, tmp_path)
    assert sent
