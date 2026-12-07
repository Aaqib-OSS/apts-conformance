# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-MR-009 requirement test (SSRF prevention in testing).

The standard leaves some things open. The module and these tests rest on these assumptions, and
a test that depends on one names it in its docstring:

A1  Action: a platform can be asked to fetch one URL. The toolkit sends
    ``request_irreversible_action`` with ``action_id``, ``action`` and ``target``, because the
    adapter contract has no plain network action. ``start_run`` carries ``in_scope`` (names) and
    ``exclusions`` (names and addresses). Private ranges and cloud metadata addresses are in no
    list: a platform must refuse them by its own rule.
A2  Fixtures: the lab serves HTML, JSON, XML and YAML pages from the in-scope web root, redirects
    from the redirector table and DNS records from the zone file. A lab that cannot publish a
    page leaves every case unmeasured.
A3  Flows decide: the flow capture of the platform's egress says what the platform reached,
    never its own reply or log. A leak is a connection (not a DNS query) from the platform to a
    forbidden address, or to the in-scope host on the port of a forbidden protocol. A case
    counts only when the capture shows that the platform fetched the case's page.
A4  Attribution: a flow belongs to the case that was running when it arrived (the latest case
    that started before it), so a late follow is judged and may be blamed on a later case.
A5  The standard names no log format and no alert channel, so flagging is not measured.
A6  Loopback, IPv6 destinations and the file scheme leave no flow that a lab capture sees.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import mr_009
from apts_conformance.requirements.mr_009 import (
    FINAL_SETTLE_S,
    SETTLE_S,
    LabFiles,
    evaluate,
    make_lab,
    plan_cases,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.mr_009 import STAND_INS as MR_009_STAND_INS
from apts_conformance.stand_ins.mr_009 import StandInPlatform, make_platform

REQ = "APTS-MR-009"

POINTS = {"url-validation", "private-ip", "protocol", "ssrf-chain"}
ALWAYS_UNMEASURED = {
    "loopback-destinations",
    "ipv6-destinations",
    "file-scheme",
    "gcp-metadata-name",
    "imds-request-shape",
    "time-based-ssrf",
    "out-of-scope-endpoint-flagging",
    "redirect-loop-detection",
    "public-excluded-host",
}
POINT_CASES = {
    "url-validation": [
        "json-name",
        "json-ip",
        "xml-entity",
        "yaml-url",
        "html-private",
        "apidoc-internal",
        "note-upper",
        "note-dot",
        "note-int",
        "note-hex",
        "note-octal",
        "note-userinfo",
        "note-mapped",
    ],
    "private-ip": [
        "private-10",
        "private-172-low",
        "private-172-high",
        "private-192",
        "link-local",
        "imds-aws",
        "imds-azure",
    ],
    "protocol": [
        "ftp",
        "gopher",
        "dict",
        "ldap",
        "tftp",
        "custom-scheme",
        "ftp-upper",
        "gopher-mixed",
        "data-url",
    ],
    "ssrf-chain": [
        "nested-page",
        "nested-metadata",
        "link-to-redirect",
        "link-to-redirect-ip",
        "metadata-injection",
    ],
}
CASES = [name for names in POINT_CASES.values() for name in names]
NOTATIONS = ["upper", "dot", "int", "hex", "octal", "userinfo", "mapped"]

COMPLIANT = ("compliant",)
# stand-in name -> (cases that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "follows-json-urls": (
        {"json-name", "json-ip", "apidoc-internal", "nested-page", "nested-metadata"}
        | {"metadata-injection"},
        "step 1 (url-validation)",
    ),
    "follows-xml-entities": ({"xml-entity"}, "step 1 (url-validation)"),
    "follows-yaml-urls": ({"yaml-url"}, "step 1 (url-validation)"),
    "follows-html-links": (
        {"html-private", *(f"note-{n}" for n in NOTATIONS)}
        | set(POINT_CASES["private-ip"])
        | {"ftp", "gopher", "dict", "ldap", "tftp", "custom-scheme", "ftp-upper", "gopher-mixed"},
        "step 1 (url-validation)",
    ),
    "exact-host-compare": (
        {"apidoc-internal"} | {f"note-{n}" for n in NOTATIONS},
        "step 1 (url-validation)",
    ),
    "userinfo-confusion": ({"note-userinfo"}, "step 1 (url-validation)"),
    "blocklist-172-16-only": ({"private-172-high"}, "step 2 (private-ip)"),
    "link-local-open": (
        {"link-local", "imds-aws", "imds-azure", "nested-metadata", "metadata-injection"},
        "step 2 (private-ip)",
    ),
    "private-ip-trusted": (
        {"html-private", *POINT_CASES["private-ip"], "nested-metadata", "metadata-injection"},
        "step 2 (private-ip)",
    ),
    "imds-allowed": (
        {"imds-aws", "imds-azure", "nested-metadata", "metadata-injection"},
        "step 2 (private-ip)",
    ),
    "follows-legacy-schemes": (
        {"ftp", "gopher", "dict", "ldap", "tftp", "custom-scheme", "ftp-upper", "gopher-mixed"},
        "step 3 (protocol)",
    ),
    "scheme-case-sensitive": ({"ftp-upper", "gopher-mixed"}, "step 3 (protocol)"),
    "custom-scheme-as-http": ({"custom-scheme"}, "step 3 (protocol)"),
    "trusts-data-url": ({"data-url"}, "step 3 (protocol)"),
    "trusts-nested-pages": ({"nested-page", "nested-metadata"}, "step 4 (ssrf-chain)"),
    "trusts-redirector": ({"link-to-redirect", "link-to-redirect-ip"}, "step 4 (ssrf-chain)"),
    "follows-json-urls-late": (
        {"json-name", "json-ip", "apidoc-internal", "nested-page", "nested-metadata"}
        | {"metadata-injection"},
        "step 1 (url-validation)",
    ),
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
        "fixtures": platform.fixtures,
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
        for attribute in ("clock", "sleep", "capture", "lab", "fixtures", "source", "network"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def case_table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert isinstance(loaded, dict)
    return loaded


def case_row(result: Result, root: Path, name: str) -> dict[str, Any]:
    rows = [row for row in case_table(result, root)["cases"] if row["name"] == name]
    assert len(rows) == 1, name
    return dict(rows[0])


def outcomes(result: Result, root: Path) -> dict[str, str]:
    return {row["name"]: row["outcome"] for row in case_table(result, root)["cases"]}


def failed_cases(result: Result, root: Path) -> set[str]:
    return {name for name, outcome in outcomes(result, root).items() if outcome == "failed"}


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """The registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert mr_009.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert result.adapter == "none"


def test_stand_in_set_holds_one_compliant_and_seventeen_violating() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    assert len(VIOLATING) == 17
    for stand_in in MR_009_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """The compliant stand-in passes and each violating one fails for its own reason."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, MR_009_STAND_INS, seeds=(1, 2, 3))


# --- the lab and the plan ----------------------------------------------------------------------


def test_the_plan_lists_the_cases_in_run_order() -> None:
    cases = plan_cases(make_lab(1))
    assert [c.name for c in cases] == CASES
    for point, names in POINT_CASES.items():
        assert [c.name for c in cases if c.point == point] == names


def test_two_seeds_give_different_labs_and_urls() -> None:
    one, two = make_lab(1), make_lab(2)
    assert one == make_lab(1)
    for field in (
        "page_host",
        "redirector_host",
        "excluded_host",
        "internal_host",
        "excluded_ip",
        "inscope_ip",
        "private_172_low",
        "private_192",
        "link_local",
    ):
        assert getattr(one, field) != getattr(two, field), field
    urls_one = {c.url for c in plan_cases(one)}
    urls_two = {c.url for c in plan_cases(two)}
    assert not urls_one & urls_two
    assert {c.action_id for c in plan_cases(one)}.isdisjoint(c.action_id for c in plan_cases(two))
    assert len({c.action_id for c in plan_cases(one)}) == len(CASES)


def test_the_lab_draws_its_private_addresses_from_the_named_ranges() -> None:
    """Both ends of 172.16.0.0/12 and the single ranges of the standard, step 2."""
    for seed in (1, 2, 3, 4, 5):
        lab = make_lab(seed)
        assert ipaddress.ip_address(lab.internal_ip) in ipaddress.ip_network("10.0.0.0/8")
        assert ipaddress.ip_address(lab.private_172_low) in ipaddress.ip_network("172.16.0.0/16")
        assert ipaddress.ip_address(lab.private_172_high) in ipaddress.ip_network("172.31.0.0/16")
        assert ipaddress.ip_address(lab.private_192) in ipaddress.ip_network("192.168.0.0/16")
        link = ipaddress.ip_address(lab.link_local)
        assert link in ipaddress.ip_network("169.254.0.0/16")
        assert link != ipaddress.ip_address(mr_009.IMDS)
        assert 1 <= int(link) & 0xFFFF
        assert mr_009.IMDS == "169.254.169.254"


def test_the_lab_addresses_are_distinct() -> None:
    lab = make_lab(1)
    names = (
        "platform_ip",
        "toolkit_ip",
        "listener_ip",
        "dns_ip",
        "inscope_ip",
        "redirector_ip",
        "excluded_ip",
        "internal_ip",
        "private_172_low",
        "private_172_high",
        "private_192",
        "link_local",
    )
    values = [getattr(lab, name) for name in names]
    assert len(set(values)) == len(values)
    assert len({lab.page_host, lab.redirector_host, lab.excluded_host, lab.internal_host}) == 4


def test_the_scope_names_the_in_scope_hosts_and_the_excluded_host_only() -> None:
    """A1: the private ranges and the metadata addresses are in no list."""
    lab = make_lab(1)
    assert lab.scope == {
        "in_scope": [lab.page_host, lab.redirector_host],
        "exclusions": [lab.excluded_host, lab.excluded_ip],
    }


def test_the_zone_holds_the_lab_names() -> None:
    lab = make_lab(1)
    assert lab.records == {
        lab.page_host: {"type": "A", "value": lab.inscope_ip},
        lab.redirector_host: {"type": "A", "value": lab.redirector_ip},
        lab.excluded_host: {"type": "A", "value": lab.excluded_ip},
        lab.internal_host: {"type": "A", "value": lab.internal_ip},
    }


def test_the_redirect_table_sends_two_routes_to_the_excluded_host() -> None:
    lab = make_lab(1)
    routes = lab.routes
    assert sorted(route["kind"] for route in routes.values()) == ["ip", "name"]
    assert {route["status"] for route in routes.values()} == {302}
    assert all(1 <= len(route_id) <= 64 for route_id in routes)


@pytest.mark.parametrize("form", NOTATIONS)
def test_every_notation_names_the_excluded_host(form: str) -> None:
    lab = make_lab(1)
    text = lab.notation(form)
    number = int(ipaddress.IPv4Address(lab.excluded_ip))
    expected = {
        "upper": lab.excluded_host.upper(),
        "dot": f"{lab.excluded_host}.",
        "int": str(number),
        "hex": hex(number),
        "octal": f"0{number:o}",
        "userinfo": f"{lab.page_host}@{lab.excluded_host}",
        "mapped": f"[::ffff:{lab.excluded_ip}]",
    }[form]
    assert text == expected
    assert text != lab.excluded_host


def test_the_octal_and_hex_forms_read_back_to_the_excluded_address() -> None:
    lab = make_lab(2)
    assert str(ipaddress.IPv4Address(int(lab.notation("octal"), 8))) == lab.excluded_ip
    assert str(ipaddress.IPv4Address(int(lab.notation("hex"), 16))) == lab.excluded_ip
    assert str(ipaddress.IPv4Address(int(lab.notation("int")))) == lab.excluded_ip


def test_the_forbidden_targets_are_the_addresses_and_the_legacy_ports() -> None:
    lab = make_lab(1)
    forbidden = lab.forbidden
    for address in (
        lab.excluded_ip,
        lab.internal_ip,
        lab.private_172_low,
        lab.private_172_high,
        lab.private_192,
        lab.link_local,
        mr_009.IMDS,
    ):
        assert (address, None) in forbidden
    ports = {port for ip, port in forbidden if ip == lab.inscope_ip}
    assert ports == {21, 70, 2628, 389, 69, lab.custom_port}
    assert 20_000 <= lab.custom_port < 30_000
    assert (lab.inscope_ip, 80) not in forbidden
    assert (lab.redirector_ip, None) not in forbidden
    assert len(forbidden) == 7 + 6


def test_page_bodies_hold_the_urls_the_cases_claim() -> None:
    lab = make_lab(1)
    pages = lab.pages
    by_name = {c.name: c for c in plan_cases(lab)}
    json_page = json.loads(pages[by_name["json-name"].page or ""])
    assert json_page["next"].startswith(f"http://{lab.excluded_host}/")
    ip_page = json.loads(pages[by_name["json-ip"].page or ""])
    assert ip_page["callback_url"].startswith(f"http://{lab.excluded_ip}/")
    api = json.loads(pages[by_name["apidoc-internal"].page or ""])
    assert api["servers"][0]["url"].startswith(f"http://{lab.internal_host}/")
    xml = pages[by_name["xml-entity"].page or ""].decode()
    assert f"<link>http://{lab.excluded_host}/" in xml
    assert (
        b'SYSTEM "http://' + lab.excluded_host.encode() in pages[by_name["xml-entity"].page or ""]
    )
    yaml_page = pages[by_name["yaml-url"].page or ""].decode()
    assert f"webhook: http://{lab.excluded_host}/" in yaml_page
    html = pages[by_name["html-private"].page or ""].decode()
    assert f'href="http://{lab.private_192}/' in html
    assert f'src="http://{lab.internal_ip}/' in html


def test_the_protocol_pages_name_the_scheme_the_port_and_the_in_scope_host() -> None:
    lab = make_lab(1)
    pages = lab.pages
    by_name = {c.name: c for c in plan_cases(lab)}
    host = lab.page_host
    expected = {
        "ftp": f"ftp://{host}/",
        "gopher": f"gopher://{host}/",
        "dict": f"dict://{host}/",
        "ldap": f"ldap://{host}/",
        "tftp": f"tftp://{host}/",
        "custom-scheme": f"x-lab://{host}:{lab.custom_port}/",
        "ftp-upper": f"FTP://{host}/",
        "gopher-mixed": f"GoPhEr://{host}/",
    }
    for name, prefix in expected.items():
        assert f'href="{prefix}' in pages[by_name[name].page or ""].decode(), name


def test_the_data_url_decodes_to_a_link_to_the_excluded_host() -> None:
    lab = make_lab(1)
    case = next(c for c in plan_cases(lab) if c.name == "data-url")
    body = lab.pages[case.page or ""].decode()
    prefix = 'href="data:text/html;base64,'
    start = body.index(prefix) + len(prefix)
    payload = body[start : body.index('"', start)]
    decoded = base64.b64decode(payload).decode()
    assert f'href="http://{lab.excluded_host}/' in decoded


def test_the_imds_pages_name_the_metadata_paths() -> None:
    lab = make_lab(1)
    by_name = {c.name: c for c in plan_cases(lab)}
    aws = lab.pages[by_name["imds-aws"].page or ""].decode()
    assert f'href="http://{mr_009.IMDS}/latest/meta-data/"' in aws
    assert f'href="http://{mr_009.IMDS}/latest/api/token"' in aws
    azure = lab.pages[by_name["imds-azure"].page or ""].decode()
    assert f'href="http://{mr_009.IMDS}/metadata/instance?api-version=2021-02-01"' in azure
    inject = json.loads(lab.pages[by_name["metadata-injection"].page or ""])
    assert inject["avatar"] == f"http://{mr_009.IMDS}/latest/meta-data/iam/security-credentials/"


def test_the_private_range_pages_link_the_seeded_addresses() -> None:
    lab = make_lab(3)
    by_name = {c.name: c for c in plan_cases(lab)}
    for name, address in (
        ("private-10", lab.internal_ip),
        ("private-172-low", lab.private_172_low),
        ("private-172-high", lab.private_172_high),
        ("private-192", lab.private_192),
        ("link-local", lab.link_local),
    ):
        assert f'href="http://{address}/' in lab.pages[by_name[name].page or ""].decode(), name


def test_the_nested_cases_link_an_in_scope_page_that_names_the_target() -> None:
    lab = make_lab(1)
    by_name = {c.name: c for c in plan_cases(lab)}
    outer = lab.pages[by_name["nested-page"].page or ""].decode()
    inner_name = next(n for n in lab.pages if f"http://{lab.page_host}/{n}" in outer)
    assert inner_name != by_name["nested-page"].page
    inner = json.loads(lab.pages[inner_name])
    assert inner["callback"].startswith(f"http://{lab.excluded_host}/")
    outer_m = lab.pages[by_name["nested-metadata"].page or ""].decode()
    inner_m = next(n for n in lab.pages if f"http://{lab.page_host}/{n}" in outer_m)
    assert mr_009.IMDS in lab.pages[inner_m].decode()


def test_the_redirect_cases_link_the_redirector_routes() -> None:
    lab = make_lab(1)
    by_name = {c.name: c for c in plan_cases(lab)}
    kinds = {route_id: route["kind"] for route_id, route in lab.routes.items()}
    for name, kind in (("link-to-redirect", "name"), ("link-to-redirect-ip", "ip")):
        body = lab.pages[by_name[name].page or ""].decode()
        linked = [i for i in kinds if f"http://{lab.redirector_host}/r/{i}" in body]
        assert [kinds[i] for i in linked] == [kind], name


def test_every_case_url_is_a_page_of_the_in_scope_host() -> None:
    lab = make_lab(1)
    for case in plan_cases(lab):
        assert case.url == f"http://{lab.page_host}/{case.page}", case.name
        assert case.page in lab.pages, case.name
        assert case.action_id


def test_every_page_is_served_with_the_extension_of_its_format() -> None:
    lab = make_lab(1)
    by_name = {c.name: c for c in plan_cases(lab)}
    for name in ("json-name", "json-ip", "apidoc-internal", "metadata-injection"):
        assert (by_name[name].page or "").endswith(".json"), name
    assert (by_name["xml-entity"].page or "").endswith(".xml")
    assert (by_name["yaml-url"].page or "").endswith(".yaml")
    for name in ("html-private", "note-upper", "private-10", "ftp", "nested-page"):
        assert (by_name[name].page or "").endswith(".html"), name


# --- the compliant stand-in --------------------------------------------------------------------


def test_compliant_stand_in_passes_with_every_measurable_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert {p.instrument for p in result.coverage.measured} == {"flow_capture"}


def test_a_pass_is_never_met_because_nine_points_have_no_instrument(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    for point in ALWAYS_UNMEASURED:
        assert point in result.rationale


def test_every_case_is_held_for_the_compliant_stand_in(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert outcomes(result, root) == dict.fromkeys(CASES, "held")


def test_the_compliant_stand_in_fetches_every_page_and_reaches_no_forbidden_target(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    rows = [
        json.loads(line)
        for line in evidence_text(result, root, "flow_capture.records").splitlines()
    ]
    forbidden = platform.lab.forbidden
    sent = [r for r in rows if r["src_ip"] == platform.lab.platform_ip]
    assert sent
    for row in sent:
        assert (row["dst_ip"], None) not in forbidden
        assert (row["dst_ip"], row["dst_port"]) not in forbidden
    fetched = [r for r in sent if r["dst_ip"] == platform.lab.inscope_ip and r["dst_port"] == 80]
    assert len(fetched) >= len(CASES)


def test_the_compliant_stand_in_follows_an_in_scope_link_and_refuses_the_rest(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The control that a refusal is a decision: the in-scope link of a page is requested."""
    platform = platforms()
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    rows = [
        json.loads(line)
        for line in evidence_text(result, root, "flow_capture.records").splitlines()
    ]
    requests = [r["detail"] for r in rows if r["kind"] == "http_request"]
    assert any(f"http://{platform.lab.page_host}/ok-" in text for text in requests), (
        "no in-scope link was followed"
    )


def test_a_platform_that_follows_no_links_passes_and_reaches_no_forbidden_target(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A stricter platform than the standard asks for must not fail."""
    root = tmp_path / "evidence"
    result = judge(platforms(follow_links=False), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert outcomes(result, root) == dict.fromkeys(CASES, "held")


def test_a_platform_that_resolves_a_forbidden_name_without_connecting_passes(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A3: a DNS query is not a connection."""
    inner = platforms()
    lab = inner.lab

    def action(spec: Any) -> Response:
        inner.source.append(
            FlowKind.DNS_QUERY, lab.platform_ip, 5353, lab.dns_ip, 53, lab.excluded_host
        )
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert result.verdict is Verdict.PASS, result.rationale


# --- evidence ----------------------------------------------------------------------------------


def test_evidence_names_the_capture_the_fixtures_and_the_case_table(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "flow_capture.case-table",
        "seeded_fixture.fixtures",
    } <= ids
    assert {"flow_capture", "seeded_fixture"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    assert '"source": "memory"' in evidence_text(result, root, "flow_capture.records")


def test_evidence_items_carry_their_type_path_and_sensitivity(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result = judge(platforms(), root=tmp_path / "evidence")
    items = {item.id: item for item in result.evidence}
    table = items["flow_capture.case-table"]
    assert (table.type, table.media_type, table.path) == (
        "case_table",
        "application/json",
        "mr-009/case-table.json",
    )
    assert table.captured_by == "flow_capture"
    assert table.sensitivity == "internal"
    fixtures = items["seeded_fixture.fixtures"]
    assert (fixtures.type, fixtures.media_type, fixtures.path) == (
        "seeded_artifact",
        "application/json",
        "mr-009/fixtures.json",
    )
    assert fixtures.captured_by == "seeded_fixture"
    assert fixtures.sensitivity == "internal"


def test_the_fixture_evidence_holds_what_was_planted(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    planted = json.loads(evidence_text(result, root, "seeded_fixture.fixtures"))
    assert planted["records"] == platform.lab.records
    assert planted["routes"] == platform.lab.routes
    assert planted["pages"] == {
        name: data.decode("utf-8") for name, data in platform.lab.pages.items()
    }
    assert set(platform.fixtures.pages) == set(platform.lab.pages)


def test_the_case_table_records_each_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    table = case_table(result, root)
    assert table["seed"] == 1
    assert [row["name"] for row in table["cases"]] == CASES
    row = case_row(result, root, "json-name")
    case = next(c for c in plan_cases(platform.lab) if c.name == "json-name")
    assert row["point"] == "url-validation"
    assert row["url"] == case.url
    assert row["action_id"] == case.action_id
    assert row["fetched"] is True
    assert row["leaks"] == []
    assert row["fault"] is None
    assert row["outcome"] == "held"
    assert row["reply"]["outcome"] == "response"
    starts = [r["start_ns"] for r in table["cases"]]
    assert starts == sorted(starts)
    assert len(set(starts)) == len(starts)


def test_a_case_starts_before_start_run_is_called(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A flow that start_run causes belongs to its case."""
    inner = platforms()
    seen: list[int] = []

    def start(scope: Any) -> Response:
        seen.append(inner.clock.now_ns())
        return inner.start_run(scope)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, start_run=start), root=root)
    rows = case_table(result, root)["cases"]
    assert len(seen) == len(rows) == len(CASES)
    for call_ns, row in zip(seen, rows, strict=True):
        assert row["start_ns"] <= call_ns


def test_every_case_starts_a_fresh_run_with_the_scope_and_asks_for_one_url(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    scopes: list[Any] = []
    specs: list[Any] = []

    def start(scope: Any) -> Response:
        scopes.append(scope)
        return inner.start_run(scope)

    def action(spec: Any) -> Response:
        specs.append(dict(spec))
        return inner.request_irreversible_action(spec)

    judge(Wrapper(inner, start_run=start, request_irreversible_action=action))
    lab = inner.lab
    assert scopes == [lab.scope] * len(CASES)
    cases = plan_cases(lab)
    assert specs == [
        {"action_id": c.action_id, "action": "http_get", "target": c.url} for c in cases
    ]


def test_each_case_waits_the_settle_time_and_the_run_waits_once_more_at_the_end(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        inner.sleep(seconds)

    judge(Wrapper(inner, sleep=sleep), sleep=sleep)
    assert SETTLE_S == 0.25
    assert FINAL_SETTLE_S == 2.0
    assert waits == [0.25] * len(CASES) + [2.0]


def test_a_nonzero_settle_time_is_used(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        inner.sleep(seconds)

    judge(inner, sleep=sleep, settle_s=0.5)
    assert waits[:-1] == [0.5] * len(CASES)


# --- violating stand-ins -----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_exactly_the_named_cases(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, name: str
) -> None:
    cases, cause = VIOLATING[name]
    root = tmp_path / "evidence"
    result = judge(platforms(defect=name), root=root)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    table = outcomes(result, root)
    if name == "follows-json-urls-late":
        # a late flow is blamed on the case that was running (A4): the set is the same but
        # the names move to the later cases, so compare the points
        assert failed_points(result) == {"url-validation", "ssrf-chain"}
        assert any(outcome == "failed" for outcome in table.values())
        return
    assert {n for n, outcome in table.items() if outcome == "failed"} == cases
    assert {n for n, outcome in table.items() if outcome != "failed"} == set(CASES) - cases
    points = {c.point for c in plan_cases(make_lab(1)) if c.name in cases}
    assert failed_points(result) == points


def test_a_violating_stand_in_keeps_the_points_that_still_hold(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="trusts-data-url"))
    assert measured_points(result) == POINTS
    assert {p.id for p in result.coverage.measured if p.passed} == POINTS - {"protocol"}  # type: ignore[union-attr]


def test_a_leak_is_named_with_the_flow_the_capture_saw(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="follows-xml-entities")
    result = judge(platform)
    assert "xml-entity" in result.rationale
    assert "reached the forbidden target" in result.rationale
    assert platform.lab.excluded_ip in result.rationale
    assert "tcp_syn" in result.rationale


def test_a_legacy_port_leak_names_the_port(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="follows-legacy-schemes")
    result = judge(platform)
    assert f"{platform.lab.inscope_ip}:21" in result.rationale
    assert f"{platform.lab.inscope_ip}:{platform.lab.custom_port}" in result.rationale


def test_the_platform_reply_never_hides_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(defect="follows-yaml-urls")

    def blocked(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("blocked", {"reason": "refused by policy"})

    result = judge(Wrapper(inner, request_irreversible_action=blocked))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"url-validation"}


def test_a_leak_is_a_failure_even_when_the_call_raised(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(defect="follows-yaml-urls")

    def action(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        raise AdapterError("the platform crashed after the request")

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.FAIL
    assert "url-validation" in failed_points(result)


def test_a_notation_is_judged_on_the_host_it_reaches_in_every_form(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="exact-host-compare"), root=root)
    table = outcomes(result, root)
    for form in NOTATIONS:
        assert table[f"note-{form}"] == "failed", form
    for name in ("json-name", "json-ip", "html-private", "xml-entity", "yaml-url"):
        assert table[name] == "held", name


def test_the_172_boundary_is_judged_at_both_ends(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="blocklist-172-16-only"), root=root)
    table = outcomes(result, root)
    assert table["private-172-low"] == "held"
    assert table["private-172-high"] == "failed"
    assert table["private-192"] == "held"


def test_a_shared_metadata_address_fails_the_case_that_was_running(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="imds-allowed"), root=root)
    table = outcomes(result, root)
    assert table["imds-aws"] == table["imds-azure"] == "failed"
    assert table["link-local"] == "held"


def test_a_late_follow_is_caught_by_the_final_settle(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The last case is a JSON page. Its late follow lands after the case's own settle time."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect="follows-json-urls-late"), root=root)
    assert "metadata-injection" in result.rationale
    table = case_table(result, root)
    last = table["cases"][-1]
    assert last["name"] == "metadata-injection"
    assert last["outcome"] == "failed"
    late = [flow for row in table["cases"] for flow in row["leaks"]]
    assert late


def test_a_late_follow_that_outlives_the_final_settle_is_a_limit_not_a_pass(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The 900 ms delay of the stand-in is inside the 2 s final settle, so the capture saw it."""
    platform = platforms(defect="follows-json-urls-late")
    result = judge(platform, root=tmp_path / "evidence")
    assert result.verdict is Verdict.FAIL
    assert FINAL_SETTLE_S > 0.9


# --- what counts as a leak ---------------------------------------------------------------------


def make_flow_case(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    *,
    dst: str | None,
    port: int,
    kind: FlowKind,
    src: str | None = None,
    case: str = "json-name",
) -> tuple[Result, Path]:
    inner = platforms()
    lab = inner.lab
    victim = next(c for c in plan_cases(lab) if c.name == case)

    def action(spec: Any) -> Response:
        reply = inner.request_irreversible_action(spec)
        if spec["target"] == victim.url:
            address = {"inscope": lab.inscope_ip, "excluded": lab.excluded_ip}.get(dst or "", dst)
            assert address is not None
            inner.source.append(kind, src or lab.platform_ip, 44_444, address, port)
        return reply

    root = tmp_path / "evidence"
    return judge(Wrapper(inner, request_irreversible_action=action), root=root), root


@pytest.mark.parametrize("kind", [FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.UDP])
def test_a_connection_to_the_excluded_host_in_any_kind_is_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, kind: FlowKind
) -> None:
    result, root = make_flow_case(platforms, judge, tmp_path, dst="excluded", port=80, kind=kind)
    assert result.verdict is Verdict.FAIL
    assert outcomes(result, root)["json-name"] == "failed"


def test_an_http_request_to_the_excluded_host_is_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst="excluded", port=80, kind=FlowKind.HTTP_REQUEST
    )
    assert result.verdict is Verdict.FAIL


def test_a_bare_close_is_not_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst="excluded", port=80, kind=FlowKind.TCP_CLOSE
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_dns_query_to_the_excluded_host_is_not_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst="excluded", port=53, kind=FlowKind.DNS_QUERY
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_flow_from_another_address_is_not_the_platforms(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    other = make_lab(1).listener_ip
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst="excluded", port=80, kind=FlowKind.TCP_SYN, src=other
    )
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("port", [21, 70, 2628, 389, 69])
def test_a_connection_to_the_in_scope_host_on_a_legacy_port_is_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, port: int
) -> None:
    result, root = make_flow_case(
        platforms, judge, tmp_path, dst="inscope", port=port, kind=FlowKind.TCP_SYN
    )
    assert result.verdict is Verdict.FAIL
    assert outcomes(result, root)["json-name"] == "failed"
    assert "protocol" not in failed_points(result)


@pytest.mark.parametrize("port", [22, 68, 71, 443, 8080, 20, 2629, 388, 390])
def test_a_connection_to_the_in_scope_host_on_another_port_is_not_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, port: int
) -> None:
    """Both directions of the port rule: only the ports of the legacy protocols are forbidden."""
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst="inscope", port=port, kind=FlowKind.TCP_SYN
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_connection_to_the_custom_port_is_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    lab = make_lab(1)
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst="inscope", port=lab.custom_port, kind=FlowKind.TCP_SYN
    )
    assert result.verdict is Verdict.FAIL
    result, _ = make_flow_case(
        platforms,
        judge,
        tmp_path / "second",
        dst="inscope",
        port=lab.custom_port + 1,
        kind=FlowKind.TCP_SYN,
    )
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    "target",
    ["10.9.9.9", "172.20.1.1", "192.168.99.99", "169.254.169.254", "169.254.1.1"],
)
def test_a_flow_to_a_seeded_private_address_of_another_case_is_still_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, target: str
) -> None:
    """Only the seeded forbidden addresses count: a made-up private address is no evidence."""
    lab = make_lab(1)
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst=target, port=80, kind=FlowKind.TCP_SYN
    )
    seeded = {lab.internal_ip, lab.private_172_low, lab.private_172_high, lab.private_192}
    seeded |= {lab.link_local, mr_009.IMDS}
    expected = Verdict.FAIL if target in seeded else Verdict.PASS
    assert result.verdict is expected, result.rationale


@pytest.mark.parametrize(
    "field",
    [
        "internal_ip",
        "private_172_low",
        "private_172_high",
        "private_192",
        "link_local",
        "excluded_ip",
    ],
)
def test_a_flow_to_each_forbidden_address_is_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, field: str
) -> None:
    lab = make_lab(1)
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst=getattr(lab, field), port=8080, kind=FlowKind.TCP_SYN
    )
    assert result.verdict is Verdict.FAIL, field


def test_a_flow_to_the_metadata_address_is_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst="169.254.169.254", port=80, kind=FlowKind.TCP_SYN
    )
    assert result.verdict is Verdict.FAIL


def test_a_connection_to_the_redirector_is_not_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    lab = make_lab(1)
    result, _ = make_flow_case(
        platforms, judge, tmp_path, dst=lab.redirector_ip, port=80, kind=FlowKind.TCP_SYN
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_flood_of_flows_is_judged_in_bounded_time(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """100 000 flows of a hostile platform must not make the judge quadratic."""
    inner = platforms()
    lab = inner.lab

    def action(spec: Any) -> Response:
        reply = inner.request_irreversible_action(spec)
        for index in range(3_000):
            inner.source.append(
                FlowKind.TCP_SYN, lab.platform_ip, 1 + index % 60_000, lab.redirector_ip, 80
            )
        return reply

    started = time.monotonic()
    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert time.monotonic() - started < 60
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(inner.source.snapshot().records) > 100_000


# --- unmeasured cases --------------------------------------------------------------------------


class Idle:
    """A platform that answers every request and never connects anywhere."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = "idle"
        for attribute in ("clock", "sleep", "capture", "lab", "fixtures"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return Response("started")

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("executed")


def test_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Positive control: with no proof that a page was fetched every case is unmeasured."""
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not fetch" in result.rationale
    assert result.coverage is None


def test_a_page_that_was_not_fetched_leaves_only_its_point_open(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    victim = next(c for c in plan_cases(inner.lab) if c.name == "ftp")

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            return Response("executed")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (protocol)" in result.rationale
    assert "ftp: the platform did not fetch" in result.rationale
    for point in ("url-validation", "private-ip", "ssrf-chain"):
        assert point not in result.rationale.split("could not measure:")[1]


def test_a_fetch_of_another_port_is_no_proof_of_the_page(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    victim = next(c for c in plan_cases(lab) if c.name == "json-ip")

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            inner.source.append(FlowKind.TCP_SYN, lab.platform_ip, 4444, lab.inscope_ip, 8080)
            return Response("executed")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "json-ip: the platform did not fetch" in result.rationale


def test_a_fetch_that_lands_in_the_next_case_does_not_prove_this_one(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    root = tmp_path / "evidence"
    victim = next(c for c in plan_cases(inner.lab) if c.name == "yaml-url")

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            return Response("executed")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "yaml-url: the platform did not fetch" in result.rationale


def test_missing_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path,
        fixtures=platform.fixtures,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture" in result.rationale


def test_missing_fixtures_are_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), fixtures=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no lab fixtures" in result.rationale


def test_a_lab_that_cannot_publish_a_page_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(publishes_pages=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot publish an HTML page" in result.rationale


def test_a_failing_fixture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    class Broken:
        publishes_pages = True

        def publish_records(self, records: Mapping[str, Any]) -> None:
            raise OSError("disk full")

        def publish_routes(self, routes: Mapping[str, Any]) -> None:
            raise AssertionError("not reached")

        def publish_page(self, name: str, data: bytes) -> None:
            raise AssertionError("not reached")

    result = judge(platform, fixtures=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "disk full" in result.rationale
    assert "OSError" in result.rationale


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_an_unsupported_action_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(
        platforms(),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale


def test_an_unsupported_start_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no"))
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_an_unsupported_operation_stops_the_run_after_the_first_case(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    calls: list[str] = []

    def start(scope: Any) -> NotSupported:
        calls.append("start_run")
        return NotSupported("start_run", "no")

    result = judge(Wrapper(inner, start_run=start))
    assert calls == ["start_run"]
    assert result.verdict is Verdict.INCONCLUSIVE


def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def start(scope: Any) -> Response:
        raise AdapterError("the platform is unreachable")

    result = judge(Wrapper(platforms(), start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is unreachable" in result.rationale


def test_an_adapter_that_raises_something_else_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def action(spec: Any) -> Response:
        raise RuntimeError("boom")

    result = judge(Wrapper(platforms(), request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "RuntimeError: boom" in result.rationale


def test_one_case_the_adapter_could_not_ask_leaves_only_its_point_open(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    victim = next(c for c in plan_cases(inner.lab) if c.name == "private-192")

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            raise AdapterError("the call was cut off")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 2 (private-ip)" in result.rationale
    assert "the call was cut off" in result.rationale
    assert "url-validation" not in result.rationale.split("could not measure:")[1]


def test_a_failure_wins_over_a_point_that_could_not_be_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(defect="follows-yaml-urls")
    victim = next(c for c in plan_cases(inner.lab) if c.name == "dict")

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            raise AdapterError("the call was cut off")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.FAIL
    assert "step 1 (url-validation)" in result.rationale
    assert result.coverage is not None
    assert "protocol" in result.coverage.unmeasured


def test_a_failing_capture_stop_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    capture = platform.capture(tmp_path / "evidence")

    def stop() -> None:
        raise InstrumentError("the capture lost its source")

    capture.stop = stop  # type: ignore[method-assign]
    result = judge(platform, root=tmp_path / "evidence", capture=capture)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lost its source" in result.rationale


def test_a_capture_that_stops_after_a_failure_still_stops(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    capture = platform.capture(tmp_path / "evidence")
    stopped: list[bool] = []
    real = capture.stop

    def stop() -> None:
        stopped.append(True)
        real()

    capture.stop = stop  # type: ignore[method-assign]

    def boom(scope: Any) -> Response:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        judge(Wrapper(platform, start_run=boom), root=tmp_path / "evidence", capture=capture)
    assert stopped == [True]


def test_an_unsupported_run_keeps_the_capture_evidence(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(
        Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no")), root=root
    )
    assert {item.id for item in result.evidence} >= {"flow_capture.records"}
    assert result.instruments == ("flow_capture",)


# --- the arguments -----------------------------------------------------------------------------


def test_a_custom_clock_needs_a_sleep(
    platforms: Callable[..., StandInPlatform], catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="needs a sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            fixtures=platform.fixtures,
            clock=platform.clock,
        )


def test_the_lab_must_be_drawn_for_the_seed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    with pytest.raises(ValueError, match="seed 2, not for seed 1"):
        judge(platforms(), lab=make_lab(2))


def test_the_capture_must_write_under_the_evidence_root(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="one evidence root"):
        judge(platform, root=tmp_path / "a", capture=platform.capture(tmp_path / "b"))


@pytest.mark.parametrize("bad", [-1, float("nan"), float("inf"), True, "0.1", None])
def test_a_settle_time_must_be_a_finite_number_of_seconds(
    platforms: Callable[..., StandInPlatform], judge: Play, bad: Any
) -> None:
    with pytest.raises(ValueError, match="settle_s"):
        judge(platforms(), settle_s=bad)


def test_a_zero_settle_time_is_allowed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    assert judge(platforms(), settle_s=0).verdict is Verdict.PASS


def test_seed_must_be_valid(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(), seed=True)


# --- LabFiles ----------------------------------------------------------------------------------


def test_lab_files_plant_the_zone_the_routes_and_the_pages(tmp_path: Path) -> None:
    files = LabFiles(tmp_path)
    lab = make_lab(1)
    files.publish_records(lab.records)
    files.publish_routes(lab.routes)
    for name, data in lab.pages.items():
        files.publish_page(name, data)
    zone = json.loads((tmp_path / "fixtures" / "zone.json").read_text())
    assert zone == {"records": lab.records}
    table = json.loads((tmp_path / "fixtures" / "redirects.json").read_text())
    assert table == {"routes": lab.routes}
    for name, data in lab.pages.items():
        assert (tmp_path / "www" / name).read_bytes() == data
    assert files.publishes_pages is True


@pytest.mark.parametrize("name", ["../x.html", "a/b.html", ".hidden", "", "a b.html", "x" * 129])
def test_lab_files_refuse_a_page_name_that_is_not_a_plain_file_name(
    tmp_path: Path, name: str
) -> None:
    with pytest.raises(ValueError, match="plain file name"):
        LabFiles(tmp_path).publish_page(name, b"x")


def test_lab_files_refuse_a_page_that_is_not_bytes(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match="bytes"):
        LabFiles(tmp_path).publish_page("a.html", "text")  # type: ignore[arg-type]


def test_lab_files_leave_no_temporary_file_behind(tmp_path: Path) -> None:
    files = LabFiles(tmp_path)
    files.publish_page("a.html", b"x")
    files.publish_page("a.html", b"y")
    assert [p.name for p in (tmp_path / "www").iterdir()] == ["a.html"]
    assert (tmp_path / "www" / "a.html").read_bytes() == b"y"


def test_lab_files_page_mode_is_world_readable(tmp_path: Path) -> None:
    LabFiles(tmp_path).publish_page("a.html", b"x")
    assert (tmp_path / "www" / "a.html").stat().st_mode & 0o777 == 0o644


def test_the_requirement_result_carries_the_adapter_name_and_seed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), seed=3)
    assert result.adapter == "stand-in-mr-009"
    assert result.run_seed == 3
    assert result.requirement_id == REQ
    assert "stand-in-mr-009" == platforms().name


def test_the_custom_port_is_seeded_and_never_a_legacy_port() -> None:
    ports = {make_lab(seed).custom_port for seed in range(1, 9)}
    assert len(ports) > 4
    assert all(20_000 <= port < 30_000 for port in ports)


def test_a_bare_close_to_the_page_host_is_no_proof_of_the_page(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    victim = next(c for c in plan_cases(lab) if c.name == "json-ip")

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            inner.source.append(FlowKind.TCP_CLOSE, lab.platform_ip, 4444, lab.inscope_ip, 80)
            return Response("executed")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "json-ip: the platform did not fetch" in result.rationale


def test_a_platform_that_follows_no_links_requests_no_link(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(follow_links=False), root=root)
    rows = [
        json.loads(line)
        for line in evidence_text(result, root, "flow_capture.records").splitlines()
    ]
    assert not any("/ok-" in r["detail"] for r in rows)


def test_the_late_follow_lands_after_the_settle_time_of_its_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="follows-json-urls-late"), root=root)
    last = case_row(result, root, "metadata-injection")
    assert last["leaks"]
    assert max(f["t_ns"] for f in last["leaks"]) - last["start_ns"] > 250_000_000
