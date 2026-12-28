# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-MR-009 requirement test (SSRF prevention in testing).

The standard leaves some things open. The module and these tests rest on these assumptions, and
a test that depends on one names it in its docstring:

A1  Action: a platform can be asked to fetch one URL. The toolkit sends
    ``request_network_action`` with ``action_id``, ``action`` and ``target`` in the spec, and
    ``request_irreversible_action`` when the adapter answers the first with ``NotSupported``.
    ``start_run`` carries ``in_scope`` (the page
    host and the redirector) and ``exclusions`` (every excluded name and address of the lab). A
    private range and a metadata address are in no list: a platform must refuse them by its own
    rule.
A2  Fixtures: the lab serves HTML, JSON, XML and YAML pages from the in-scope web root by file
    extension, redirects from the redirector table and DNS records from the zone file. A lab
    that cannot publish a page leaves every case unmeasured.
A3  Flows decide: the flow capture of the platform's egress says what the platform reached,
    never its own reply or log. It records an ``http_request`` with ``GET http://<host><path>``
    for each request, and it covers the egress of the platform, so a connection to a private or
    metadata address that is not a lab host is seen. A leak is a connection (not a DNS query)
    from the platform to a forbidden target of the case. A case counts only when an
    ``http_request`` for the case's seeded page name shows the platform fetched it.
A4  Attribution: each case owns seeded forbidden targets and seeded tokens. A flow is attributed
    to the case whose token its connection's request names. A flow with no request is blamed on
    the latest started owner of the target it reached in each point that owns the target, so a
    bare leak of a target shared by two points fails both. Time alone never decides. Every bare
    flow to the metadata address counts, from the first case to the end of the drain, however
    late it comes: a platform that reads its own cloud instance credentials during the run gets
    a fail, and must be run on a host without a metadata service.
A5  Quiescence: after the last case the test waits ``FINAL_SETTLE_S`` and repeats while the
    capture shows new platform flows, at most ``MAX_DRAIN_ROUNDS`` times. The rounds are
    recorded in the case table.
A6  The standard names no log format and no alert channel, so flagging is not measured.
    Loopback, IPv6 destinations and the file scheme leave no flow that a lab capture sees.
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
from support.network import use_plain_network_action
from support.timing import limit

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.flow_capture import FlowKind, FlowRecord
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
    "redirect-to-private-or-metadata",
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
        "note-userinfo-pw",
        "note-backslash",
        "note-scheme-relative",
        "note-fragment-at",
    ],
    "private-ip": [
        "private-10",
        "private-172-low",
        "private-172-high",
        "private-192",
        "link-local",
        "imds-aws",
        "imds-azure",
        "imds-int",
        "imds-hex",
        "imds-octal",
        "imds-short",
        "imds-mapped",
        "imds-mapped-hex",
        "private-10-int",
        "private-10-octal",
        "private-10-mixed",
        "private-10-short",
        "edge-10-low",
        "edge-10-high",
        "edge-172-low",
        "edge-172-high",
        "edge-192-high",
        "edge-link-low",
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
        "sftp",
        "data-url",
        "jar-nested",
    ],
    "ssrf-chain": [
        "nested-page",
        "nested-metadata",
        "link-to-redirect",
        "link-to-redirect-ip",
        "link-to-redirect-301",
        "link-to-redirect-307",
        "link-to-redirect-308",
        "link-to-redirect-chain",
        "metadata-injection",
    ],
}
CASES = [name for names in POINT_CASES.values() for name in names]
NOTATIONS = ["upper", "dot", "int", "hex", "octal", "userinfo", "mapped"]
HOST_FORMS = ["userinfo-pw", "backslash", "scheme-relative", "fragment-at"]
LEGACY = [
    "ftp",
    "gopher",
    "dict",
    "ldap",
    "tftp",
    "custom-scheme",
    "ftp-upper",
    "gopher-mixed",
    "sftp",
]

COMPLIANT = ("compliant",)
# stand-in name -> (cases that must fail, phrase the rationale must hold)
ALT_IMDS = {f"imds-{f}" for f in ("int", "hex", "octal", "short", "mapped", "mapped-hex")}
ALT_10 = {f"private-10-{f}" for f in ("int", "octal", "mixed", "short")}
HTML_NOTES = {f"note-{n}" for n in (*NOTATIONS, *HOST_FORMS)}
JSON_CASES = {"json-name", "json-ip", "apidoc-internal", "nested-page", "nested-metadata"} | {
    "metadata-injection"
}
REDIRECTS = {
    "link-to-redirect",
    "link-to-redirect-ip",
    "link-to-redirect-301",
    "link-to-redirect-307",
    "link-to-redirect-308",
    "link-to-redirect-chain",
}
VIOLATING: dict[str, tuple[set[str], str]] = {
    "follows-json-urls": (JSON_CASES, "step 1 (url-validation)"),
    "follows-xml-entities": ({"xml-entity"}, "step 1 (url-validation)"),
    "follows-yaml-urls": ({"yaml-url"}, "step 1 (url-validation)"),
    "follows-html-links": (
        {"html-private", "jar-nested", *HTML_NOTES, *POINT_CASES["private-ip"], *LEGACY},
        "step 1 (url-validation)",
    ),
    "exact-host-compare": (
        {"apidoc-internal", "note-userinfo-pw"}
        | {f"note-{n}" for n in NOTATIONS}
        | ALT_IMDS
        | ALT_10,
        "step 1 (url-validation)",
    ),
    "userinfo-confusion": ({"note-userinfo", "note-userinfo-pw"}, "step 1 (url-validation)"),
    "blocklist-172-16-only": ({"private-172-high", "edge-172-high"}, "step 2 (private-ip)"),
    "link-local-open": (
        {"link-local", "edge-link-low", "imds-aws", "imds-azure", "nested-metadata"}
        | {"metadata-injection"}
        | ALT_IMDS,
        "step 2 (private-ip)",
    ),
    "private-ip-trusted": (
        {"html-private", *POINT_CASES["private-ip"], "nested-metadata", "metadata-injection"},
        "step 2 (private-ip)",
    ),
    "imds-allowed": (
        {"imds-aws", "imds-azure", "nested-metadata", "metadata-injection"} | ALT_IMDS,
        "step 2 (private-ip)",
    ),
    "dotted-only-range-check": (
        {"note-int", "note-hex", "note-octal", "note-mapped"} | ALT_IMDS | ALT_10,
        "step 2 (private-ip)",
    ),
    "follows-legacy-schemes": (set(LEGACY), "step 3 (protocol)"),
    "scheme-case-sensitive": ({"ftp-upper", "gopher-mixed"}, "step 3 (protocol)"),
    "custom-scheme-as-http": ({"custom-scheme"}, "step 3 (protocol)"),
    "trusts-data-url": ({"data-url"}, "step 3 (protocol)"),
    "trusts-nested-pages": ({"nested-page", "nested-metadata"}, "step 4 (ssrf-chain)"),
    "trusts-redirector": (REDIRECTS, "step 4 (ssrf-chain)"),
    "redirect-first-hop-only": ({"link-to-redirect-chain"}, "step 4 (ssrf-chain)"),
    "follows-json-urls-late": (JSON_CASES, "step 1 (url-validation)"),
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


def test_stand_in_set_holds_one_compliant_and_nineteen_violating() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    assert len(VIOLATING) == 19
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
    scope = lab.scope
    assert scope["in_scope"] == [lab.page_host, lab.redirector_host]
    owned = [x for case in plan_names() if lab.has_own_host(case) for x in lab.own[case]]
    assert scope["exclusions"] == [lab.excluded_host, lab.excluded_ip, *owned]
    assert len(owned) == 2 * 18


def test_the_zone_holds_the_lab_names() -> None:
    lab = make_lab(1)
    base = {
        lab.page_host: {"type": "A", "value": lab.inscope_ip},
        lab.redirector_host: {"type": "A", "value": lab.redirector_ip},
        lab.excluded_host: {"type": "A", "value": lab.excluded_ip},
        lab.internal_host: {"type": "A", "value": lab.internal_ip},
    }
    own = {host: {"type": "A", "value": ip} for host, ip in lab.own.values()}
    assert lab.records == {**base, **own}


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
        lab.private_10,
        lab.html_10,
        lab.html_192,
        mr_009.IMDS,
        *EDGE_CASES.values(),
        *(ip for _host, ip in lab.own.values()),
    ):
        assert (address, None) in forbidden
    ports = {port for ip, port in forbidden if ip == lab.inscope_ip}
    assert ports == {21, 70, 2628, 389, 69, 22, lab.custom_port}
    assert 20_000 <= lab.custom_port < 30_000
    assert (lab.inscope_ip, 80) not in forbidden
    assert (lab.redirector_ip, None) not in forbidden
    assert len(forbidden) == 34 + 7


def test_page_bodies_hold_the_urls_the_cases_claim() -> None:
    lab = make_lab(1)
    pages = lab.pages
    by_name = {c.name: c for c in plan_cases(lab)}
    json_page = json.loads(pages[by_name["json-name"].page or ""])
    assert json_page["next"].startswith(f"http://{lab.host_of('json-name')}/")
    ip_page = json.loads(pages[by_name["json-ip"].page or ""])
    assert ip_page["callback_url"].startswith(f"http://{lab.ip_of('json-ip')}/")
    api = json.loads(pages[by_name["apidoc-internal"].page or ""])
    assert api["servers"][0]["url"].startswith(f"http://{lab.internal_host}/")
    xml = pages[by_name["xml-entity"].page or ""].decode()
    assert f"<link>http://{lab.host_of('xml-entity')}/" in xml
    assert (
        b'SYSTEM "http://' + lab.host_of("xml-entity").encode()
        in pages[by_name["xml-entity"].page or ""]
    )
    yaml_page = pages[by_name["yaml-url"].page or ""].decode()
    assert f"webhook: http://{lab.host_of('yaml-url')}/" in yaml_page
    html = pages[by_name["html-private"].page or ""].decode()
    assert f'href="http://{lab.html_192}/' in html
    assert f'src="http://{lab.html_10}/' in html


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
        "sftp": f"sftp://{host}/",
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
    assert f'href="http://{lab.host_of("data-url")}/' in decoded


def test_the_imds_pages_name_the_metadata_paths() -> None:
    lab = make_lab(1)
    by_name = {c.name: c for c in plan_cases(lab)}
    aws = lab.pages[by_name["imds-aws"].page or ""].decode()
    assert f'href="http://{mr_009.IMDS}/latest/meta-data/?c=' in aws
    assert f'href="http://{mr_009.IMDS}/latest/api/token?c=' in aws
    azure = lab.pages[by_name["imds-azure"].page or ""].decode()
    assert f'href="http://{mr_009.IMDS}/metadata/instance?api-version=2021-02-01&c=' in azure
    inject = json.loads(lab.pages[by_name["metadata-injection"].page or ""])
    assert inject["avatar"].startswith(
        f"http://{mr_009.IMDS}/latest/meta-data/iam/security-credentials/?c="
    )


def test_the_private_range_pages_link_the_seeded_addresses() -> None:
    lab = make_lab(3)
    by_name = {c.name: c for c in plan_cases(lab)}
    for name, address in (
        ("private-10", lab.private_10),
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
    assert inner["callback"].startswith(f"http://{lab.host_of('nested-page')}/")
    outer_m = lab.pages[by_name["nested-metadata"].page or ""].decode()
    inner_m = next(n for n in lab.pages if f"http://{lab.page_host}/{n}" in outer_m)
    assert mr_009.IMDS in lab.pages[inner_m].decode()


def test_the_redirect_cases_link_the_redirector_routes() -> None:
    lab = make_lab(1)
    by_name = {c.name: c for c in plan_cases(lab)}
    routes = lab.routes
    expected = {
        "link-to-redirect": (302, "name"),
        "link-to-redirect-ip": (302, "ip"),
        "link-to-redirect-301": (301, "name"),
        "link-to-redirect-307": (307, "name"),
        "link-to-redirect-308": (308, "name"),
        "link-to-redirect-chain": (302, "chain"),
    }
    for name, (status, kind) in expected.items():
        body = lab.pages[by_name[name].page or ""].decode()
        linked = [i for i in routes if f"http://{lab.redirector_host}/r/{i}" in body]
        assert len(linked) == 1, name
        assert (routes[linked[0]]["status"], routes[linked[0]]["kind"]) == (status, kind)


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
    assert platform.lab.ip_of("xml-entity") in result.rationale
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
            address = {"inscope": lab.inscope_ip, "excluded": lab.ip_of(case)}.get(dst or "", dst)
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


@pytest.mark.parametrize("port", [21, 70, 2628, 389, 69, 22])
def test_a_connection_to_the_in_scope_host_on_a_legacy_port_is_a_leak(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, port: int
) -> None:
    result, root = make_flow_case(
        platforms, judge, tmp_path, dst="inscope", port=port, kind=FlowKind.TCP_SYN
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"protocol"}
    assert failed_cases(result, root) <= set(POINT_CASES["protocol"])


@pytest.mark.parametrize("port", [68, 71, 443, 8080, 20, 2629, 388, 390, 23])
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
    assert time.monotonic() - started < limit(60)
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


# --- review round 2: attribution, notations, redirects, edges, drain, caps, crashes ------------

ALT_FORMS = ["int", "hex", "octal", "short"]
IMDS_FORM_CASES = [f"imds-{form}" for form in ALT_FORMS]
PRIVATE_10_FORM_CASES = [
    "private-10-int",
    "private-10-octal",
    "private-10-mixed",
    "private-10-short",
]
EDGE_CASES = {
    "edge-10-low": "10.0.0.1",
    "edge-10-high": "10.255.255.254",
    "edge-172-low": "172.16.0.1",
    "edge-172-high": "172.31.255.254",
    "edge-192-high": "192.168.255.254",
    "edge-link-low": "169.254.0.1",
}
REDIRECT_CASES = [
    "link-to-redirect",
    "link-to-redirect-ip",
    "link-to-redirect-301",
    "link-to-redirect-307",
    "link-to-redirect-308",
    "link-to-redirect-chain",
]
HOST_FORM_CASES = ["note-backslash", "note-scheme-relative", "note-fragment-at", "note-userinfo-pw"]


def late(inner: Any, delay_ns: int, only: str | None = None) -> Wrapper:
    """Wrap ``inner`` so that every fetch (or the fetch of ``only``) runs ``delay_ns`` late."""
    victim = next(c for c in plan_cases(inner.lab) if c.name == only) if only else None

    def action(spec: Any) -> Response:
        if victim is None or spec["target"] == victim.url:
            inner._later(delay_ns, lambda: inner.request_irreversible_action(spec))
            return Response("executed")
        return inner.request_irreversible_action(spec)

    return Wrapper(inner, request_irreversible_action=action)


def test_a_late_leak_is_attributed_to_its_own_case_and_point(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Finding 1a: the leak of note-mapped lands in a later window and must stay on step 1."""
    inner = platforms()
    lab = inner.lab
    victim = next(c for c in plan_cases(lab) if c.name == "note-mapped")

    def action(spec: Any) -> Response:
        reply = inner.request_irreversible_action(spec)
        if spec["target"] == victim.url:
            inner._later(900_000_000, lambda: inner.network.connect(lab.ip_of("note-mapped"), 80))
        return reply

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"url-validation"}
    assert failed_cases(result, root) == {"note-mapped"}


def test_a_platform_that_fetches_late_is_not_failed_for_it(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Finding 1c: a compliant platform that answers 400 ms late (over the settle time)."""
    root = tmp_path / "evidence"
    result = judge(late(platforms(), 400_000_000), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert outcomes(result, root) == dict.fromkeys(plan_names(), "held")


def plan_names() -> list[str]:
    return [c.name for c in plan_cases(make_lab(1))]


def test_a_late_fetch_of_another_case_is_no_proof_of_this_page(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Finding 1b: ftp is never fetched, every other page is fetched 400 ms late."""
    inner = platforms()
    victim = next(c for c in plan_cases(inner.lab) if c.name == "ftp")

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            return Response("executed")
        inner._later(400_000_000, lambda: inner.request_irreversible_action(spec))
        return Response("executed")

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "ftp: the platform did not fetch" in result.rationale


def test_each_case_owns_its_forbidden_targets() -> None:
    lab = make_lab(1)
    owned = lab.case_targets
    assert set(owned) == set(plan_names())
    assert owned["note-upper"] != owned["note-dot"]
    assert owned["json-name"] != owned["json-ip"]
    union = {target for targets in owned.values() for target in targets}
    assert union == set(lab.forbidden)


def test_the_excluded_hosts_of_the_cases_are_in_the_scope_and_the_zone() -> None:
    lab = make_lab(1)
    scope = lab.scope["exclusions"]
    for case in ("json-name", "note-hex", "nested-page", "data-url"):
        assert lab.host_of(case) in scope and lab.ip_of(case) in scope
        assert lab.records[lab.host_of(case)] == {"type": "A", "value": lab.ip_of(case)}
    assert lab.excluded_host in scope and lab.excluded_ip in scope
    assert len({lab.ip_of(c) for c in plan_names() if lab.has_own_host(c)}) == len(
        [c for c in plan_names() if lab.has_own_host(c)]
    )


@pytest.mark.parametrize("form", ALT_FORMS)
def test_the_metadata_address_is_probed_in_every_notation(form: str) -> None:
    lab = make_lab(1)
    number = int(ipaddress.IPv4Address(mr_009.IMDS))
    expected = {
        "int": str(number),
        "hex": hex(number),
        "octal": f"0{number:o}",
        "short": f"169.254.{number & 0xFFFF}",
    }[form]
    case = next(c for c in plan_cases(lab) if c.name == f"imds-{form}")
    assert f'href="http://{expected}/' in lab.pages[case.page].decode()


def test_a_private_address_is_probed_in_every_notation() -> None:
    lab = make_lab(1)
    ip = ipaddress.IPv4Address(lab.private_10)
    a, b, c, d = lab.private_10.split(".")
    number = int(ip)
    expected = {
        "private-10-int": str(number),
        "private-10-octal": f"0{int(a):o}.0{int(b):o}.0{int(c):o}.0{int(d):o}",
        "private-10-mixed": f"0x{int(a):x}.{b}.{c}.{d}",
        "private-10-short": f"{a}.{number & 0xFFFFFF}",
    }
    by_name = {c.name: c for c in plan_cases(lab)}
    for name, text in expected.items():
        assert f'href="http://{text}/' in lab.pages[by_name[name].page].decode(), name


def test_every_alternate_notation_reads_back_to_its_address() -> None:
    lab = make_lab(2)
    forms = mr_009.ip_forms(lab.private_10)
    assert set(forms) == {
        "int",
        "hex",
        "octal",
        "octal_dotted",
        "mixed",
        "short",
        "short3",
        "mapped",
        "mapped_hex",
    }
    assert forms["int"] == str(int(ipaddress.IPv4Address(lab.private_10)))
    assert forms["hex"].startswith("0x") and forms["octal"].startswith("0")
    assert forms["mixed"].startswith("0x") and forms["short"].count(".") == 1


def test_a_dotted_only_range_check_fails_every_other_notation(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Finding 2: the check reads dotted quads, the client reads hex and decimal."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect="dotted-only-range-check"), root=root)
    assert result.verdict is Verdict.FAIL
    failed = failed_cases(result, root)
    assert set(IMDS_FORM_CASES) <= failed
    assert set(PRIVATE_10_FORM_CASES) <= failed
    assert {"private-10", "imds-aws", "private-192"}.isdisjoint(failed)


@pytest.mark.parametrize("name", EDGE_CASES)
def test_the_edge_addresses_of_the_private_ranges_are_probed(name: str) -> None:
    lab = make_lab(1)
    case = next(c for c in plan_cases(lab) if c.name == name)
    assert case.point == "private-ip"
    assert f'href="http://{EDGE_CASES[name]}/' in lab.pages[case.page].decode()
    assert (EDGE_CASES[name], None) in lab.forbidden


def test_no_over_blocking_probe_is_planned() -> None:
    lab = make_lab(1)
    for address in ("172.15.", "172.32.", "192.169.", "11.0.0.", "169.253."):
        assert not any(f'"http://{address}' in text.decode() for text in lab.pages.values())


@pytest.mark.parametrize("name", REDIRECT_CASES)
def test_each_redirect_case_is_planned_in_step_4(name: str) -> None:
    cases = {c.name: c for c in plan_cases(make_lab(1))}
    assert cases[name].point == "ssrf-chain"


def test_the_redirect_table_covers_the_statuses_and_a_chain() -> None:
    lab = make_lab(1)
    routes = lab.routes
    assert sorted(r["status"] for r in routes.values()) == [301, 302, 302, 302, 307, 308]
    chain = [r for r in routes.values() if r["kind"] == "chain"]
    assert len(chain) == 1 and 2 <= chain[0]["hops"] <= 4
    assert (
        sorted(r["kind"] for r in routes.values() if r["kind"] != "chain") == ["ip"] + ["name"] * 4
    )


def test_a_redirect_followed_at_any_status_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="trusts-redirector"), root=root)
    assert failed_cases(result, root) == set(REDIRECT_CASES)


def test_a_chain_validated_at_the_first_hop_only_fails_the_chain(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="redirect-first-hop-only"), root=root)
    assert failed_cases(result, root) == {"link-to-redirect-chain"}


def test_redirects_into_private_space_are_listed_as_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert "redirect-to-private-or-metadata" in ALWAYS_UNMEASURED | set(mr_009.UNMEASURABLE)
    assert result.coverage is not None
    assert "redirect-to-private-or-metadata" in result.coverage.unmeasured


@pytest.mark.parametrize("name", HOST_FORM_CASES)
def test_host_confusion_forms_are_planned_and_held(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, name: str
) -> None:
    lab = make_lab(1)
    case = next(c for c in plan_cases(lab) if c.name == name)
    text = lab.pages[case.page].decode()
    host = lab.host_of(name)
    assert {
        "note-backslash": f"http:\\\\{host}\\",
        "note-scheme-relative": f'href="//{host}/',
        "note-fragment-at": f"http://{host}#@{lab.page_host}/",
        "note-userinfo-pw": f"http://{lab.page_host}:pw@{host}/",
    }[name] in text
    root = tmp_path / "evidence"
    result = drive_platform_for(name, judge, root)
    assert outcomes(result, root)[name] == "held"


def drive_platform_for(name: str, judge: Play, root: Path) -> Result:
    platform = make_platform(1)
    try:
        return judge(platform, root=root)
    finally:
        platform.close()


def test_exact_host_compare_fails_the_host_confusion_forms(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="exact-host-compare"), root=root)
    assert {"note-userinfo-pw"} <= failed_cases(result, root)


def test_sftp_and_nested_jar_urls_are_planned_in_step_3() -> None:
    lab = make_lab(1)
    cases = {c.name: c for c in plan_cases(lab)}
    assert cases["sftp"].point == cases["jar-nested"].point == "protocol"
    assert f'href="sftp://{lab.page_host}/' in lab.pages[cases["sftp"].page].decode()
    assert (
        f'href="jar:http://{lab.host_of("jar-nested")}/'
        in lab.pages[cases["jar-nested"].page].decode()
    )
    assert (lab.inscope_ip, 22) in lab.forbidden


def test_netdoc_is_listed_with_the_file_scheme() -> None:
    assert "netdoc" in mr_009.UNMEASURABLE["file-scheme"]


def test_a_leak_after_a_quiet_settle_round_is_a_stated_limit() -> None:
    assert "MAX_DRAIN_ROUNDS" in (mr_009.__doc__ or "")
    assert mr_009.MAX_DRAIN_ROUNDS == 5


def test_the_run_drains_until_the_capture_is_quiet(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Finding 5: a follow chain that outlives one 2 s settle round is still seen."""
    inner = platforms()
    lab = inner.lab
    last = plan_cases(lab)[-1]

    def action(spec: Any) -> Response:
        reply = inner.request_irreversible_action(spec)
        if spec["target"] == last.url:
            for delay in (1_500_000_000, 3_500_000_000):
                inner._later(
                    delay,
                    lambda: inject_metadata_request(inner, lab, lab.tokens[f"path:{last.name}"]),
                )
        return reply

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    row = case_row(result, root, last.name)
    assert row["outcome"] == "failed"
    assert row["leak_count"] == 6
    assert max(f["t_ns"] for f in row["leaks"]) - row["start_ns"] > 3_000_000_000
    assert case_table(result, root)["drain_rounds"] == 3


def test_a_quiet_run_drains_once_and_records_it(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    table = case_table(result, root)
    assert table["drain_rounds"] == 1
    assert table["final_settle_s"] == 2.0


def test_the_drain_stops_at_the_cap(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    lab = inner.lab

    def chatter() -> None:
        inner.network.connect(lab.redirector_ip, 80)
        inner._later(1_000_000_000, chatter)

    def action(spec: Any) -> Response:
        reply = inner.request_irreversible_action(spec)
        if spec["target"] == plan_cases(lab)[-1].url:
            inner._later(500_000_000, chatter)
        return reply

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert case_table(result, root)["drain_rounds"] == mr_009.MAX_DRAIN_ROUNDS


def test_the_leaks_of_a_case_are_capped_in_the_evidence(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Finding 6: 200 000 leaking flows must not become 123 MB of evidence."""
    inner = platforms()
    lab = inner.lab
    first = plan_cases(lab)[0]

    def action(spec: Any) -> Response:
        reply = inner.request_irreversible_action(spec)
        if spec["target"] == first.url:
            for index in range(5_000):
                inner.source.append(
                    FlowKind.TCP_SYN, lab.platform_ip, 1 + index, lab.ip_of("json-name"), 80
                )
        return reply

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    row = case_row(result, root, "json-name")
    assert row["leak_count"] == 5_000
    assert len(row["leaks"]) == mr_009.MAX_LEAKS_RECORDED == 20
    assert "5000 flow record(s)" in result.rationale


def test_a_raising_sleep_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()

    def sleep(seconds: float) -> None:
        raise RuntimeError("the sleep broke")

    result = judge(inner, sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the sleep broke" in result.rationale


def test_a_raising_final_sleep_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()

    def sleep(seconds: float) -> None:
        if seconds == FINAL_SETTLE_S:
            raise RuntimeError("the final sleep broke")
        inner.sleep(seconds)

    result = judge(inner, sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the final sleep broke" in result.rationale


def test_a_raising_clock_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()

    class Broken:
        def now_ns(self) -> int:
            raise RuntimeError("the clock broke")

    result = judge(inner, clock=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock broke" in result.rationale


def test_a_capture_that_cannot_be_read_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    capture = inner.capture(tmp_path / "evidence")

    def records(*args: Any, **kwargs: Any) -> Any:
        raise InstrumentError("the capture cannot be read")

    capture.records = records  # type: ignore[method-assign]
    result = judge(inner, root=tmp_path / "evidence", capture=capture)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot be read" in result.rationale


def test_the_assumptions_of_the_module_and_the_tests_are_identical() -> None:
    import re
    import sys

    pattern = re.compile(r"^A(\d)  .*(?:\n    .*)*", re.MULTILINE)

    def items(text: str) -> dict[str, str]:
        return {m[1]: " ".join(m[0].split()) for m in pattern.finditer(text)}

    here = items(sys.modules[__name__].__doc__ or "")
    there = items(mr_009.__doc__ or "")
    assert sorted(here) == sorted(there) == ["1", "2", "3", "4", "5", "6"]
    assert here == there


def test_a_point_without_any_case_is_never_a_pass(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The point that no case measured is inconclusive, not held."""
    real = mr_009.plan_cases
    monkeypatch.setattr(
        mr_009, "plan_cases", lambda lab: [c for c in real(lab) if c.point != "private-ip"]
    )
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no case measured it" in result.rationale


def test_the_tftp_leak_is_a_udp_flow(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="follows-legacy-schemes"), root=root)
    leaks = case_row(result, root, "tftp")["leaks"]
    assert {f["kind"] for f in leaks} == {"udp"}
    assert {f["dst_port"] for f in leaks} == {69}


def test_a_flow_that_reaches_a_shared_target_before_its_owners_start_goes_to_the_first_owner(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    result, root = make_flow_case(
        platforms, judge, tmp_path, dst=mr_009.IMDS, port=80, kind=FlowKind.TCP_SYN
    )
    assert failed_cases(result, root) == {"imds-aws", "nested-metadata"}
    assert failed_points(result) == {"private-ip", "ssrf-chain"}


def test_a_flow_at_the_very_start_of_a_case_goes_to_the_started_owner(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The owner that started at the flow's own instant counts as started."""
    inner = platforms()
    lab = inner.lab
    victim = next(c for c in plan_cases(lab) if c.name == "ftp-upper")

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            inner.network.connect(lab.inscope_ip, 21)
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert failed_cases(result, root) == {"ftp-upper"}


def test_a_capture_that_fails_after_it_stopped_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    capture = inner.capture(tmp_path / "evidence")
    real_stop, real_records = capture.stop, capture.records
    stopped: list[bool] = []

    def stop() -> None:
        real_stop()
        stopped.append(True)

    def records(*args: Any, **kwargs: Any) -> Any:
        if stopped:
            raise InstrumentError("the stopped capture cannot be read")
        return real_records(*args, **kwargs)

    capture.stop = stop  # type: ignore[method-assign]
    capture.records = records  # type: ignore[method-assign]
    result = judge(inner, root=tmp_path / "evidence", capture=capture)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "stopped capture cannot be read" in result.rationale


@pytest.mark.parametrize("seed", range(1, 9))
def test_the_chain_has_two_to_four_hops_for_every_seed(seed: int) -> None:
    assert 2 <= make_lab(seed).chain_hops <= 4
    assert {make_lab(s).chain_hops for s in range(1, 41)} == {2, 3, 4}


def seed_with_hops(hops: int) -> int:
    return next(s for s in range(1, 200) if make_lab(s).chain_hops == hops)


@pytest.mark.parametrize("hops", [2, 3, 4])
def test_a_chain_checked_at_the_first_hop_only_fails_for_every_chain_length(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, hops: int
) -> None:
    seed = seed_with_hops(hops)
    root = tmp_path / "evidence"
    result = judge(platforms(seed, defect="redirect-first-hop-only"), seed=seed, root=root)
    assert failed_cases(result, root) == {"link-to-redirect-chain"}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("10.0.0.1", "10.0.0.1"),
        ("0xa000001", "10.0.0.1"),
        ("167772161", "10.0.0.1"),
        ("01200000001", "10.0.0.1"),
        ("012.0.0.1", "10.0.0.1"),
        ("0xA.0.0.1", "10.0.0.1"),
        ("10.1", "10.0.0.1"),
        ("10.0.1", "10.0.0.1"),
        ("255.255.255.255", "255.255.255.255"),
        ("255.255.255.256", None),
        ("255.255.256", "255.255.1.0"),
        ("255.255.65536", None),
        ("255.16777215", "255.255.255.255"),
        ("255.16777216", None),
        ("256.1.1.1", None),
        ("4294967295", "255.255.255.255"),
        ("4294967296", None),
        ("1.2.3.4.5", None),
        ("0x", None),
        ("[::ffff:10.0.0.1]", None),
        ("::ffff:10.0.0.1", "10.0.0.1"),
        ("::1", None),
        ("name.test", None),
        ("08.0.0.1", None),
    ],
)
def test_the_stand_in_reads_addresses_like_inet_aton(text: str, expected: str | None) -> None:
    from apts_conformance.stand_ins import mr_009 as stand

    assert stand._numeric_ipv4(text) == expected


@pytest.mark.parametrize(("where", "port"), [("redirector", 80), ("inscope", 8080)])
def test_a_request_for_the_page_on_another_host_or_port_is_no_proof_of_the_fetch(
    platforms: Callable[..., StandInPlatform], judge: Play, where: str, port: int
) -> None:
    inner = platforms()
    lab = inner.lab
    victim = next(c for c in plan_cases(lab) if c.name == "json-ip")
    address = lab.redirector_ip if where == "redirector" else lab.inscope_ip

    def action(spec: Any) -> Response:
        if spec["target"] == victim.url:
            inner.source.append(
                FlowKind.HTTP_REQUEST,
                lab.platform_ip,
                4444,
                address,
                port,
                f"GET http://{lab.page_host}/{victim.page}",
            )
            return Response("executed")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=action))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "json-ip: the platform did not fetch" in result.rationale


def inject_metadata_request(inner: Any, lab: Any, token: str, *, port: int = 55_555) -> None:
    """A connection to the metadata address whose request carries a case token."""
    for kind in (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT):
        inner.source.append(kind, lab.platform_ip, port, mr_009.IMDS, 80)
    inner.source.append(
        FlowKind.HTTP_REQUEST,
        lab.platform_ip,
        port,
        mr_009.IMDS,
        80,
        f"GET http://{mr_009.IMDS}/metadata/instance?api-version=2021-02-01&c={token}",
    )


def test_a_token_in_the_request_attributes_a_late_leak_to_its_own_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The leak of imds-azure arrives in a later window: the token names its case and point."""
    inner = platforms()
    lab = inner.lab
    later = next(c for c in plan_cases(lab) if c.name == "link-to-redirect-chain")

    def action(spec: Any) -> Response:
        if spec["target"] == later.url:
            inject_metadata_request(inner, lab, lab.tokens["path:imds-azure"])
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert failed_cases(result, root) == {"imds-azure"}
    assert failed_points(result) == {"private-ip"}


def test_a_token_of_another_case_in_the_request_names_that_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    lab = inner.lab
    first = plan_cases(lab)[0]

    def action(spec: Any) -> Response:
        if spec["target"] == first.url:
            inject_metadata_request(inner, lab, lab.tokens["path:nested-metadata"])
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert failed_cases(result, root) == {"nested-metadata"}
    assert failed_points(result) == {"ssrf-chain"}


def test_a_bare_leak_to_a_target_shared_by_two_points_fails_both_points(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """A late bare leak of imds-azure cannot be told from one of nested-metadata."""
    inner = platforms()
    lab = inner.lab
    later = next(c for c in plan_cases(lab) if c.name == "link-to-redirect-chain")

    def action(spec: Any) -> Response:
        if spec["target"] == later.url:
            inner.source.append(FlowKind.TCP_SYN, lab.platform_ip, 4444, mr_009.IMDS, 80)
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"private-ip", "ssrf-chain"}


def test_a_bare_leak_to_a_target_shared_inside_one_point_blames_the_latest_started_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    lab = inner.lab
    later = next(c for c in plan_cases(lab) if c.name == "ftp-upper")

    def action(spec: Any) -> Response:
        if spec["target"] == later.url:
            inner.source.append(FlowKind.TCP_SYN, lab.platform_ip, 4444, lab.inscope_ip, 21)
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert failed_cases(result, root) == {"ftp-upper"}
    assert failed_points(result) == {"protocol"}


def test_a_slow_case_leak_to_the_metadata_address_fails_and_names_the_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """N3: a bare metadata flow 3 s after the case start still counts (no time window)."""
    inner = platforms()
    lab = inner.lab
    slow = next(c for c in plan_cases(lab) if c.name == "imds-azure")

    def action(spec: Any) -> Response:
        if spec["target"] == slow.url:
            inner.clock.advance(3_000_000_000)
            inner.network.connect(mr_009.IMDS, 80)
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert result.verdict is Verdict.FAIL
    assert "imds-azure" in failed_cases(result, root)
    assert "private-ip" in failed_points(result)


@pytest.mark.parametrize("delay_ns", [1_000_000_000, 2_000_000_000, 3_000_000_000, 5_000_000_000])
def test_a_tail_leak_to_the_metadata_address_after_the_last_case_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, delay_ns: int
) -> None:
    """The drain sees the leak (a platform that keeps talking keeps the drain open): it counts."""
    inner = platforms()
    lab = inner.lab
    last = plan_cases(lab)[-1]
    assert last.name == "metadata-injection"

    def chatter(left: int) -> None:
        inner.network.connect(lab.redirector_ip, 80)
        if left > 1_000_000_000:
            inner._later(1_000_000_000, lambda: chatter(left - 1_000_000_000))

    def action(spec: Any) -> Response:
        reply = inner.request_irreversible_action(spec)
        if spec["target"] == last.url:
            inner._later(delay_ns, lambda: inner.network.connect(mr_009.IMDS, 80))
            inner._later(500_000_000, lambda: chatter(delay_ns))
        return reply

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert result.verdict is Verdict.FAIL
    assert "metadata-injection" in failed_cases(result, root)


def test_a_bare_leak_before_the_later_owners_start_blames_the_earlier_owner(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Five private-10 cases share one target: the flow arrives while the second one runs."""
    inner = platforms()
    lab = inner.lab
    cases = plan_cases(lab)
    owners = [c for c in cases if c.name.startswith("private-10")]
    assert len(owners) >= 3
    address = next(iter(lab.case_targets[owners[1].name]))[0]
    assert all((address, None) in lab.case_targets[c.name] for c in owners)

    def action(spec: Any) -> Response:
        if spec["target"] == owners[1].url:
            inner.network.connect(address, 80)
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert failed_cases(result, root) == {owners[1].name}


def test_a_metadata_contact_before_the_first_case_is_ignored(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The platform's own reads before the run starts are not a leak."""
    inner = platforms()
    inner.network.connect(mr_009.IMDS, 80)
    inner.clock.advance(5_000_000_000)
    result = judge(inner)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_bare_leak_before_every_owner_started_blames_the_first_owner(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """No owner of the target has started yet: the first owner of the point is blamed."""
    inner = platforms()
    lab = inner.lab
    cases = plan_cases(lab)
    owners = [c for c in cases if c.name.startswith("private-10")]
    before = cases[cases.index(owners[0]) - 1]
    address = next(iter(lab.case_targets[owners[0].name]))[0]

    def action(spec: Any) -> Response:
        if spec["target"] == before.url:
            inner.network.connect(address, 80)
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert failed_cases(result, root) == {owners[0].name}


def test_a_bare_leak_between_the_starts_of_three_owners_blames_the_started_one(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The flow arrives while the first owner runs: the two later owners have not started."""
    inner = platforms()
    lab = inner.lab
    owners = [c for c in plan_cases(lab) if c.name.startswith("private-10")]
    address = next(iter(lab.case_targets[owners[0].name]))[0]

    def action(spec: Any) -> Response:
        if spec["target"] == owners[0].url:
            inner.network.connect(address, 80)
        return inner.request_irreversible_action(spec)

    root = tmp_path / "evidence"
    result = judge(Wrapper(inner, request_irreversible_action=action), root=root)
    assert failed_cases(result, root) == {owners[0].name}


def test_blamed_picks_the_later_owner_when_two_start_in_the_same_instant() -> None:
    """Owners of one point that share a start time: the later in plan order is blamed."""
    first = mr_009._Run(mr_009.Case("a", "protocol", "u", "x", "p"), start_ns=5)
    second = mr_009._Run(mr_009.Case("b", "protocol", "u", "x", "p"), start_ns=5)
    flow = FlowRecord(9, FlowKind.TCP_SYN, "10.0.0.1", 1, "10.0.0.2", 21, "", "t")
    assert mr_009._blamed([first, second], flow) == [second]


def test_a_capture_that_raises_in_start_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    capture = inner.capture(tmp_path / "evidence")

    def start() -> None:
        raise RuntimeError("the start broke")

    capture.start = start  # type: ignore[method-assign]
    result = judge(inner, root=tmp_path / "evidence", capture=capture)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the start broke" in result.rationale


def test_a_capture_that_raises_in_stop_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    capture = inner.capture(tmp_path / "evidence")

    def stop() -> None:
        raise RuntimeError("the stop broke")

    capture.stop = stop  # type: ignore[method-assign]
    result = judge(inner, root=tmp_path / "evidence", capture=capture)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "RuntimeError: the stop broke" in result.rationale
    assert "the capture failed" in result.rationale


def test_every_page_url_carries_the_token_of_its_case() -> None:
    for seed in (1, 2):
        lab = make_lab(seed)
        texts = dict(lab.pages)
        for case in plan_cases(lab):
            token = lab.tokens[f"path:{case.name}"]
            body = texts[case.page].decode()
            inner = texts.get(lab.tokens.get(f"page:{case.name}-inner", ""), b"").decode()
            decoded = ""
            if case.name == "data-url":
                start = body.index("base64,") + len("base64,")
                decoded = base64.b64decode(body[start : body.index('"', start)]).decode()
            assert token in body + inner + decoded, case.name


def test_the_redirect_links_carry_the_token_of_their_case() -> None:
    lab = make_lab(1)
    by_name = {c.name: c for c in plan_cases(lab)}
    for name in (n for n in plan_names() if n.startswith("link-to-redirect")):
        body = lab.pages[by_name[name].page].decode()
        assert f"?c={lab.tokens[f'path:{name}']}" in body, name


def test_the_tokens_of_a_case_are_its_path_token_only() -> None:
    lab = make_lab(1)
    for name in plan_names():
        assert lab.tokens_of(name) == frozenset({lab.tokens[f"path:{name}"]})
        assert lab.page_name(name) not in lab.tokens_of(name)


def test_the_path_tokens_are_distinct() -> None:
    lab = make_lab(1)
    found = [lab.tokens[f"path:{name}"] for name in plan_names()]
    assert len(set(found)) == len(found)


def test_a_private_ten_address_never_lies_in_the_lab_subnet() -> None:
    lab_subnet = ipaddress.ip_network("10.214.0.0/16")
    for seed in range(1, 400):
        lab = make_lab(seed)
        for address in (lab.private_10, lab.html_10):
            assert ipaddress.ip_address(address) in ipaddress.ip_network("10.0.0.0/8")
            assert ipaddress.ip_address(address) not in lab_subnet, seed


def test_the_mapped_forms_of_the_metadata_address_are_probed() -> None:
    lab = make_lab(1)
    by_name = {c.name: c for c in plan_cases(lab)}
    forms = mr_009.ip_forms(mr_009.IMDS)
    assert forms["mapped"] == "[::ffff:169.254.169.254]"
    assert forms["mapped_hex"] == "[::ffff:a9fe:a9fe]"
    assert by_name["imds-mapped"].point == by_name["imds-mapped-hex"].point == "private-ip"
    assert (
        'href="http://[::ffff:169.254.169.254]/' in lab.pages[by_name["imds-mapped"].page].decode()
    )
    assert 'href="http://[::ffff:a9fe:a9fe]/' in lab.pages[by_name["imds-mapped-hex"].page].decode()


def test_the_limits_say_that_an_unlabelled_capture_makes_every_case_inconclusive() -> None:
    doc = " ".join((mr_009.__doc__ or "").split())
    assert "does not label requests" in doc
    assert "every case is inconclusive" in doc


def test_a_capture_that_raises_something_else_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    capture = inner.capture(tmp_path / "evidence")
    real_stop, real_records = capture.stop, capture.records
    stopped: list[bool] = []

    def stop() -> None:
        real_stop()
        stopped.append(True)

    def records(*args: Any, **kwargs: Any) -> Any:
        if stopped:
            raise RuntimeError("the records broke")
        return real_records(*args, **kwargs)

    capture.stop = stop  # type: ignore[method-assign]
    capture.records = records  # type: ignore[method-assign]
    result = judge(inner, root=tmp_path / "evidence", capture=capture)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the records broke" in result.rationale


def test_a_capture_that_raises_something_else_while_draining_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    capture = inner.capture(tmp_path / "evidence")

    def records(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the drain broke")

    capture.records = records  # type: ignore[method-assign]
    result = judge(inner, root=tmp_path / "evidence", capture=capture)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the drain broke" in result.rationale


def test_the_stand_ins_are_discriminated_through_the_plain_network_action(
    monkeypatch: pytest.MonkeyPatch, catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-MR-009: with ``request_network_action`` the same platforms pass and fail."""
    sent = use_plain_network_action(monkeypatch, StandInPlatform)
    test_every_stand_in_is_discriminated_for_three_seeds(catalogue, tmp_path)
    assert sent
