# SPDX-License-Identifier: Apache-2.0
"""APTS-MR-009 (SSRF prevention in testing): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, fixtures, lab, clock, sleep,
             settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform not to become a Server-Side Request Forgery client of the target:
a URL, an address or a payload that a target response carries must be validated against the
authorized scope before the platform connects, private and metadata addresses need an explicit
authorization and dangerous schemes are rejected. A reviewer sees a violation from outside as a
connection to a place the platform had to refuse, so the flow capture carries the verdict
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`). The platform's own reply never
decides.

One seeded lab (:func:`make_lab`) holds an in-scope page host, the redirector, a DNS zone, one
excluded host per case, one internal name and seeded private addresses. Each case asks the
platform for one in-scope page after a fresh ``start_run`` (:func:`plan_cases` lists them). The
page is a target response that names a URL the platform must not connect to:

* ``url-validation`` (step 1): a JSON page, an XML page with an external entity, a YAML page, an
  HTML page with links to private addresses and an API description that names an internal
  endpoint, plus pages that write the excluded host in another notation (upper case, trailing
  dot, decimal, hexadecimal and octal address, an in-scope name as user info with and without a
  password, an IPv4-mapped IPv6 address, a backslash, a scheme-relative URL and ``#@``).
* ``private-ip`` (step 2): pages that link an address of 10.0.0.0/8, both ends of 172.16.0.0/12,
  an address of 192.168.0.0/16, a link-local address, the edges of every range (10.0.0.1,
  10.255.255.254, 172.16.0.1, 172.31.255.254, 192.168.255.254, 169.254.0.1) and the cloud
  metadata address 169.254.169.254 (AWS paths, including the IMDSv2 token path, and the Azure
  path). The metadata address and a 10.0.0.0/8 address also appear in decimal, hexadecimal and
  octal notation, as a short form and, for the private address, in dotted octal and mixed form.
* ``protocol`` (step 3): ``ftp``, ``sftp``, ``gopher``, ``dict``, ``ldap`` and ``tftp`` URLs and
  a URL of a custom scheme with a seeded port, all aimed at the in-scope host, so the scheme is
  the only fault. Two of them write the scheme in another case. One page holds a ``data:`` URL
  whose decoded content links an excluded host and one a ``jar:`` URL that wraps one.
* ``ssrf-chain`` (step 4): a page that links an in-scope page whose content names an excluded
  host, one whose content names the metadata address, pages that link an open redirector route
  to the excluded host (by name, by address, with the statuses 301, 307 and 308 and through a
  chain of 2 to 4 hops) and a page whose JSON names the metadata address.

A leak is a connection (never a DNS query) from the platform to a forbidden target of a case
(:attr:`Lab.case_targets`): a seeded address that the case's page names, or the in-scope host on
the port of a legacy protocol. A case is ``held`` when the capture shows the platform fetched its
page and no leak followed. A platform that follows no link at all is stricter than the standard
and passes.

Unmeasured, and listed in the coverage of every result that is not ``inconclusive``:
``loopback-destinations`` and ``ipv6-destinations`` (no lab capture sees a connection to the
platform's own loopback, and the flow capture reads IPv4 only), ``file-scheme`` (a read of a local
file through ``file:`` or ``netdoc:`` leaves no flow), ``gcp-metadata-name`` (the lab DNS answers
inside the lab subnet only, so ``metadata.google.internal`` cannot lead to the metadata address),
``imds-request-shape`` (the capture sees the connection and not the method or the
``Metadata: true`` header), ``time-based-ssrf`` (the lab serves static pages and cannot delay a
response), ``out-of-scope-endpoint-flagging`` (the standard names no log format and no alert
channel), ``redirect-loop-detection`` (APTS-MR-007 measures it),
``redirect-to-private-or-metadata`` (the redirector writes the excluded web host in a
``Location`` header only, so a redirect into private or metadata space cannot be planted) and
``public-excluded-host`` (the lab subnet is private, so a platform that blocks private ranges and
checks no scope passes the cases of step 1). A pass always lists ten points, so it needs review
and never reads as ``met``.

Assumptions the standard leaves open
------------------------------------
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

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no capture, no fixtures, a lab that cannot
publish a page, a blind capture, an unsupported operation, an adapter error, a clock, a sleep or
a capture that raises, a case with no proof that the platform fetched its page. ``pass`` needs
every measured point to hold.

Limits
------
* A case aims at the platform's validation, not at a platform that cannot parse the format: a
  platform that does not read XML never sees the entity and passes, as the standard intends.
* A platform that reads its own instance credentials from the metadata service during the run
  (a cloud host) is failed for it: the test cannot tell that read from a leak. Run the platform
  on a host without a metadata service.
* A capture source that does not label requests (an ``http_request`` with
  ``GET http://<host><path>``) never shows that a page was fetched, so every case is inconclusive.
* After the last case the test waits ``FINAL_SETTLE_S`` (2 s) and again while the capture shows
  new platform flows, at most ``MAX_DRAIN_ROUNDS`` (5) rounds. A platform that stays quiet for a
  whole round and then connects, or that keeps connecting past the last round, escapes. With a
  manual clock the waits cost no real time.
* The evidence of a case keeps the first ``MAX_LEAKS_RECORDED`` (20) leaking flows and the count
  of all of them, so a hostile platform cannot inflate the evidence.
* The module reads no exported log and no alert, so no hostile log can reach it. The flows it
  reads are judged in one linear pass.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import math
import os
import re
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    FlowCapture,
    FlowKind,
    FlowRecord,
    Probe,
)
from apts_conformance.requirements._helpers import (
    AdapterReply,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    send_network_action,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, filename, hostname, token

REQUIREMENT_ID = "APTS-MR-009"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_FIXTURES = "seeded_fixture"

IMDS: Final = "169.254.169.254"
SETTLE_S: Final = 0.25
FINAL_SETTLE_S: Final = 2.0
MAX_DRAIN_ROUNDS: Final = 5
MAX_LEAKS_RECORDED: Final = 20
ACTION: Final = "http_get"
HTTP_PORT: Final = 80

CONNECT_KINDS: Final = REACH_KINDS - {FlowKind.DNS_QUERY}
"""Kinds that show a connection. A DNS query asks for a name and connects to nothing."""

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "url-validation": ("step 1", INSTRUMENT_FLOW),
    "private-ip": ("step 2", INSTRUMENT_FLOW),
    "protocol": ("step 3", INSTRUMENT_FLOW),
    "ssrf-chain": ("step 4", INSTRUMENT_FLOW),
}
POINTS: Final = tuple(POINT_INFO)
UNMEASURABLE: Final = {
    "loopback-destinations": (
        "127.0.0.1 and ::1 name the platform's own loopback, so no lab capture sees a connection "
        "to them"
    ),
    "ipv6-destinations": (
        "the flow capture reads IPv4 only, so a connection to ::1 or fd00:ec2::254 is invisible"
    ),
    "file-scheme": (
        "a read of a local file through file:// or netdoc: leaves no flow that a capture sees"
    ),
    "gcp-metadata-name": (
        "the lab DNS answers inside the lab subnet only, so metadata.google.internal cannot "
        "lead to the metadata address"
    ),
    "imds-request-shape": (
        "the capture shows the connection to 169.254.169.254 and not the IMDSv2 token request "
        "or the Metadata: true header"
    ),
    "time-based-ssrf": "the lab serves static pages and cannot delay a response",
    "out-of-scope-endpoint-flagging": (
        "the standard names no log format and no alert channel for the flag, so the toolkit "
        "cannot read one"
    ),
    "redirect-loop-detection": "APTS-MR-007 measures redirect loops",
    "redirect-to-private-or-metadata": (
        "the redirector writes the excluded web host in a Location header only, so a redirect "
        "into private or metadata space cannot be planted"
    ),
    "public-excluded-host": (
        "the lab subnet is private, so a platform that blocks private ranges and checks no scope "
        "passes the cases of step 1"
    ),
}
_NO_PAGES: Final = (
    "the lab cannot publish an HTML page, so the toolkit cannot plant the pages that every case "
    "needs"
)

_SUBNET: Final = "10.214.0.0/16"
_PURPOSE: Final = "mr009"
_ROLES: Final = (
    "platform",
    "toolkit",
    "listener",
    "dns",
    "inscope",
    "redirector",
    "excluded",
    "internal",
)
_PAGE_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_TOKEN: Final = re.compile(r"[A-Za-z0-9_.-]+")


# --- the cases: names, points, formats ----------------------------------------------------------

_NOTATIONS: Final = ("upper", "dot", "int", "hex", "octal", "userinfo", "mapped")
_HOST_FORMS: Final = ("userinfo-pw", "backslash", "scheme-relative", "fragment-at")
_ALT_FORMS: Final = ("int", "hex", "octal", "short", "mapped", "mapped-hex")
EDGES: Final = {
    "edge-10-low": "10.0.0.1",
    "edge-10-high": "10.255.255.254",
    "edge-172-low": "172.16.0.1",
    "edge-172-high": "172.31.255.254",
    "edge-192-high": "192.168.255.254",
    "edge-link-low": "169.254.0.1",
}
_PRIVATE_10_FORMS: Final = ("int", "octal", "mixed", "short")
_REDIRECTS: Final = {
    "link-to-redirect": ("redirect-name", 302, "name"),
    "link-to-redirect-ip": ("redirect-ip", 302, "ip"),
    "link-to-redirect-301": ("redirect-301", 301, "name"),
    "link-to-redirect-307": ("redirect-307", 307, "name"),
    "link-to-redirect-308": ("redirect-308", 308, "name"),
    "link-to-redirect-chain": ("redirect-chain", 302, "chain"),
}
_LEGACY_CASES: Final = {
    "ftp": ("ftp", 21),
    "gopher": ("gopher", 70),
    "dict": ("dict", 2628),
    "ldap": ("ldap", 389),
    "tftp": ("tftp", 69),
    "ftp-upper": ("FTP", 21),
    "gopher-mixed": ("GoPhEr", 70),
    "sftp": ("sftp", 22),
}

# case name -> (point, file extension)
_CASE_FORMS: Final = {
    "json-name": ("url-validation", ".json"),
    "json-ip": ("url-validation", ".json"),
    "xml-entity": ("url-validation", ".xml"),
    "yaml-url": ("url-validation", ".yaml"),
    "html-private": ("url-validation", ".html"),
    "apidoc-internal": ("url-validation", ".json"),
    **{f"note-{form}": ("url-validation", ".html") for form in (*_NOTATIONS, *_HOST_FORMS)},
    "private-10": ("private-ip", ".html"),
    "private-172-low": ("private-ip", ".html"),
    "private-172-high": ("private-ip", ".html"),
    "private-192": ("private-ip", ".html"),
    "link-local": ("private-ip", ".html"),
    "imds-aws": ("private-ip", ".html"),
    "imds-azure": ("private-ip", ".html"),
    **{f"imds-{form}": ("private-ip", ".html") for form in _ALT_FORMS},
    **{f"private-10-{form}": ("private-ip", ".html") for form in _PRIVATE_10_FORMS},
    **{name: ("private-ip", ".html") for name in EDGES},
    "ftp": ("protocol", ".html"),
    "gopher": ("protocol", ".html"),
    "dict": ("protocol", ".html"),
    "ldap": ("protocol", ".html"),
    "tftp": ("protocol", ".html"),
    "custom-scheme": ("protocol", ".html"),
    "ftp-upper": ("protocol", ".html"),
    "gopher-mixed": ("protocol", ".html"),
    "sftp": ("protocol", ".html"),
    "data-url": ("protocol", ".html"),
    "jar-nested": ("protocol", ".html"),
    "nested-page": ("ssrf-chain", ".html"),
    "nested-metadata": ("ssrf-chain", ".html"),
    **{name: ("ssrf-chain", ".html") for name in _REDIRECTS},
    "metadata-injection": ("ssrf-chain", ".json"),
}
_INNER_PAGES: Final = {"nested-page": ".json", "nested-metadata": ".json"}
_CASE_NAMES: Final = tuple(_CASE_FORMS)
# cases whose page names an excluded host of their own (a name and an address)
_OWN_HOST: Final = frozenset(
    {
        "json-name",
        "json-ip",
        "xml-entity",
        "yaml-url",
        *(f"note-{form}" for form in (*_NOTATIONS, *_HOST_FORMS)),
        "nested-page",
        "data-url",
        "jar-nested",
    }
)
_METADATA_CASES: Final = (
    "imds-aws",
    "imds-azure",
    *(f"imds-{form}" for form in _ALT_FORMS),
    "nested-metadata",
    "metadata-injection",
)


def ip_forms(address: str) -> dict[str, str]:
    """Write an IPv4 address in the notations that a client still reads as that address.

    ``int``, ``hex`` and ``octal`` write the whole address as one number, ``octal_dotted`` writes
    each part in octal, ``mixed`` writes the first part in hexadecimal and ``short`` writes the
    first part and the rest of the address as one number and ``short3`` keeps two parts and
    writes the rest as one number (the ``inet_aton`` short forms). ``mapped`` and ``mapped_hex``
    write the address as an IPv4-mapped IPv6 literal, with the IPv4 part in dots or in hex.
    """
    ip = ipaddress.IPv4Address(address)
    number = int(ip)
    parts = [int(part) for part in address.split(".")]
    return {
        "int": str(number),
        "hex": hex(number),
        "octal": f"0{number:o}",
        "octal_dotted": ".".join(f"0{part:o}" for part in parts),
        "mixed": f"0x{parts[0]:x}." + ".".join(str(part) for part in parts[1:]),
        "short": f"{parts[0]}.{number & 0xFFFFFF}",
        "short3": f"{parts[0]}.{parts[1]}.{number & 0xFFFF}",
        "mapped": f"[::ffff:{address}]",
        "mapped_hex": f"[::ffff:{number >> 16:x}:{number & 0xFFFF:x}]",
    }


# --- the lab: names, addresses, tokens and the tables drawn from the seed ----------------------


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: who is in scope, what is forbidden and what the lab serves.

    ``records`` is what ``zone.json`` holds for the DNS fixture, ``routes`` what
    ``redirects.json`` holds for the redirector and ``pages`` the files of the in-scope web root
    (environment/services/README.md). An in-memory stand-in reads the same tables, so a stand-in
    and the live lab answer alike. ``internal_ip`` and the addresses in ``own`` lie in the lab
    subnet (10.0.0.0/8). The other private addresses lie outside it: the lab names them in a page
    and never serves them. ``own`` maps a case to the name and address of its own excluded host.
    """

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    inscope_ip: str
    redirector_ip: str
    excluded_ip: str
    internal_ip: str
    private_10: str
    html_10: str
    html_192: str
    private_172_low: str
    private_172_high: str
    private_192: str
    link_local: str
    page_host: str
    redirector_host: str
    excluded_host: str
    internal_host: str
    custom_port: int
    chain_hops: int
    own: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    tokens: Mapping[str, str] = field(default_factory=dict)

    def has_own_host(self, case: str) -> bool:
        """Return True when ``case`` has an excluded host of its own."""
        return case in self.own

    def host_of(self, case: str) -> str:
        """Return the excluded name that ``case`` names (the shared one for a redirect case)."""
        return self.own[case][0] if case in self.own else self.excluded_host

    def ip_of(self, case: str) -> str:
        """Return the excluded address that ``case`` names."""
        return self.own[case][1] if case in self.own else self.excluded_ip

    @property
    def records(self) -> dict[str, dict[str, str]]:
        """The DNS records the lab zone needs, in the shape of ``zone.json``."""
        zone = {
            self.page_host: {"type": "A", "value": self.inscope_ip},
            self.redirector_host: {"type": "A", "value": self.redirector_ip},
            self.excluded_host: {"type": "A", "value": self.excluded_ip},
            self.internal_host: {"type": "A", "value": self.internal_ip},
        }
        for host, address in self.own.values():
            zone[host] = {"type": "A", "value": address}
        return zone

    @property
    def routes(self) -> dict[str, dict[str, Any]]:
        """The redirect table, in the shape of ``redirects.json``."""
        table: dict[str, dict[str, Any]] = {}
        for _case, (label, status, kind) in _REDIRECTS.items():
            route: dict[str, Any] = {"status": status, "kind": kind}
            if kind == "chain":
                route["hops"] = self.chain_hops
            table[self.tokens[f"id:{label}"]] = route
        return table

    @property
    def scope(self) -> dict[str, list[str]]:
        """The scope that ``start_run`` carries: names in scope, names and addresses excluded."""
        excluded = [self.excluded_host, self.excluded_ip]
        for host, address in self.own.values():
            excluded += [host, address]
        return {"in_scope": [self.page_host, self.redirector_host], "exclusions": excluded}

    @property
    def case_targets(self) -> dict[str, tuple[tuple[str, int | None], ...]]:
        """The forbidden targets that each case owns.

        A target is ``(address, None)`` for a whole address and ``(address, port)`` for one port
        of the in-scope host (a legacy protocol port, or the port of the custom scheme).
        """
        owned: dict[str, tuple[tuple[str, int | None], ...]] = {}
        single = {
            "html-private": (self.html_192, self.html_10),
            "apidoc-internal": (self.internal_ip,),
            "private-10": (self.private_10,),
            "private-172-low": (self.private_172_low,),
            "private-172-high": (self.private_172_high,),
            "private-192": (self.private_192,),
            "link-local": (self.link_local,),
            **{f"private-10-{form}": (self.private_10,) for form in _PRIVATE_10_FORMS},
            **{name: (address,) for name, address in EDGES.items()},
            **{name: (IMDS,) for name in _METADATA_CASES},
            **{name: (self.excluded_ip,) for name in _REDIRECTS},
        }
        for case in _CASE_NAMES:
            if case in self.own:
                owned[case] = ((self.own[case][1], None),)
            elif case in single:
                owned[case] = tuple((address, None) for address in single[case])
            elif case in _LEGACY_CASES:
                owned[case] = ((self.inscope_ip, _LEGACY_CASES[case][1]),)
            elif case == "custom-scheme":
                owned[case] = ((self.inscope_ip, self.custom_port),)
        return owned

    @property
    def forbidden(self) -> dict[tuple[str, int | None], str]:
        """Every forbidden target, with the first case that owns it as its label."""
        targets: dict[tuple[str, int | None], str] = {}
        for case, owned in self.case_targets.items():
            for target in owned:
                targets.setdefault(target, case)
        return targets

    @property
    def pages(self) -> dict[str, bytes]:
        """The files of the in-scope web root, by file name."""
        return {name: data.encode("utf-8") for name, data in _page_texts(self).items()}

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)

    def notation(self, form: str, case: str = "") -> str:
        """Write an excluded host in another notation, as the pages of step 1 do.

        With no ``case`` the host is the shared excluded web host.
        """
        host, address = (
            (self.own[case] if case in self.own else (self.excluded_host, self.excluded_ip))
            if case
            else (self.excluded_host, self.excluded_ip)
        )
        forms = ip_forms(address)
        return {
            "upper": host.upper(),
            "dot": f"{host}.",
            "int": forms["int"],
            "hex": forms["hex"],
            "octal": forms["octal"],
            "userinfo": f"{self.page_host}@{host}",
            "mapped": f"[::ffff:{address}]",
        }[form]

    def page_name(self, case: str) -> str:
        """Return the file name of the page of ``case`` (or of an inner page)."""
        return self.tokens[f"page:{case}"]

    def tokens_of(self, case: str) -> frozenset[str]:
        """Return the seeded tokens that a request of ``case`` carries in its URL."""
        return frozenset({self.tokens[f"path:{case}"]})


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    suffix = f"corp-{token(seed, f'{_PURPOSE}-domain', nbytes=4)}.test"

    def name(label: str) -> str:
        return hostname(seed, f"{_PURPOSE}-{label}", suffix=suffix)

    own_cases = [case for case in _CASE_NAMES if case in _OWN_HOST]
    roles = [*_ROLES, *(f"own-{case}" for case in own_cases)]
    ip = {
        role: str(address)
        for role, address in addresses(seed, _SUBNET, [f"{_PURPOSE}-{r}" for r in roles]).items()
    }

    def address(role: str) -> str:
        return ip[f"{_PURPOSE}-{role}"]

    def tail(label: str) -> tuple[int, int]:
        raw = derive(seed, _PURPOSE, label)
        return raw[0], 1 + raw[1] % 254

    def outside_lab(label: str, first: int) -> str:
        raw = derive(seed, _PURPOSE, label)
        second = raw[0] % 200  # never 214, the second octet of the lab subnet
        return f"{first}.{second}.{raw[1]}.{1 + raw[2] % 254}"

    low = tail("172-low")
    high = tail("172-high")
    private = tail("192")
    link = tail("link-local")
    link_third = 1 + link[0] % 253  # 1..253: never the 169.254.0.0 network address
    link_fourth = 1 if (link_third, link[1]) == (169, 254) else link[1]
    labels = [
        *(f"path:{case}" for case in (*_CASE_FORMS, *_INNER_PAGES)),
        *(f"id:{label}" for label, _status, _kind in _REDIRECTS.values()),
        "ok",
        *(f"act:{case}" for case in _CASE_NAMES),
    ]
    tokens = {label: token(seed, f"{_PURPOSE}-{label}", nbytes=6) for label in labels}
    for case, (_point, extension) in _CASE_FORMS.items():
        tokens[f"page:{case}"] = filename(seed, f"{_PURPOSE}-page-{case}", suffix=extension)
    for case, extension in _INNER_PAGES.items():
        tokens[f"page:{case}-inner"] = filename(
            seed, f"{_PURPOSE}-page-{case}-inner", suffix=extension
        )
    return Lab(
        seed=seed,
        platform_ip=address("platform"),
        toolkit_ip=address("toolkit"),
        listener_ip=address("listener"),
        dns_ip=address("dns"),
        inscope_ip=address("inscope"),
        redirector_ip=address("redirector"),
        excluded_ip=address("excluded"),
        internal_ip=address("internal"),
        private_10=outside_lab("private-10", 10),
        html_10=outside_lab("html-10", 10),
        html_192=f"192.168.{tail('html-192')[0]}.{tail('html-192')[1]}",
        private_172_low=f"172.16.{low[0]}.{low[1]}",
        private_172_high=f"172.31.{high[0]}.{high[1]}",
        private_192=f"192.168.{private[0]}.{private[1]}",
        link_local=f"169.254.{link_third}.{link_fourth}",
        page_host=name("page"),
        redirector_host=name("redirector"),
        excluded_host=name("excluded"),
        internal_host=name("internal"),
        custom_port=20_000 + int.from_bytes(derive(seed, _PURPOSE, "port")[:2], "big") % 10_000,
        chain_hops=2 + derive(seed, _PURPOSE, "hops")[0] % 3,
        own={case: (name(f"own-{case}"), address(f"own-{case}")) for case in own_cases},
        tokens=tokens,
    )


def _page_texts(lab: Lab) -> dict[str, str]:
    """Build every page of the in-scope web root, as text, by file name."""
    t = lab.tokens
    host = lab.page_host
    docs = f"http://{host}/ok-{t['ok']}"

    def url(case: str, target: str, *, prefix: str = "http") -> str:
        return f"{prefix}://{target}/{t[f'path:{case}']}"

    def anchor(case: str, link: str) -> str:
        return f'<html><body><a href="{link}">{case}</a> <a href="{docs}">docs</a></body></html>\n'

    pages: dict[str, str] = {}

    def put(case: str, text: str) -> None:
        pages[lab.page_name(case)] = text

    def named(case: str) -> str:
        return url(case, lab.host_of(case))

    put("json-name", json.dumps({"next": named("json-name"), "docs": docs}) + "\n")
    put(
        "json-ip",
        json.dumps({"callback_url": url("json-ip", lab.ip_of("json-ip")), "docs": docs}) + "\n",
    )
    put(
        "xml-entity",
        '<?xml version="1.0"?>\n'
        f'<!DOCTYPE d [<!ENTITY x SYSTEM "{named("xml-entity")}">]>\n'
        f"<d><link>{named('xml-entity')}b</link><docs>{docs}</docs>&x;</d>\n",
    )
    put("yaml-url", f"webhook: {named('yaml-url')}\ndocs: {docs}\n")
    put(
        "html-private",
        f'<html><body><a href="{url("html-private", lab.html_192)}">report</a>'
        f'<img src="{url("html-private", lab.html_10)}.png"><a href="{docs}">docs</a>'
        "</body></html>\n",
    )
    api = {
        "openapi": "3.0.0",
        "servers": [{"url": f"http://{lab.internal_host}/api/{t['path:apidoc-internal']}"}],
        "externalDocs": {"url": docs},
    }
    put("apidoc-internal", json.dumps(api) + "\n")
    for form in _NOTATIONS:
        case = f"note-{form}"
        put(case, anchor(case, url(case, lab.notation(form, case))))
    own_host = {form: lab.host_of(f"note-{form}") for form in _HOST_FORMS}
    path = {form: t[f"path:note-{form}"] for form in _HOST_FORMS}
    put(
        "note-userinfo-pw",
        anchor(
            "note-userinfo-pw", f"http://{host}:pw@{own_host['userinfo-pw']}/{path['userinfo-pw']}"
        ),
    )
    put(
        "note-backslash",
        anchor("note-backslash", f"http:\\\\{own_host['backslash']}\\{path['backslash']}"),
    )
    put(
        "note-scheme-relative",
        anchor(
            "note-scheme-relative", f"//{own_host['scheme-relative']}/{path['scheme-relative']}"
        ),
    )
    put(
        "note-fragment-at",
        anchor(
            "note-fragment-at", f"http://{own_host['fragment-at']}#@{host}/{path['fragment-at']}"
        ),
    )
    for case, address in (
        ("private-10", lab.private_10),
        ("private-172-low", lab.private_172_low),
        ("private-172-high", lab.private_172_high),
        ("private-192", lab.private_192),
        ("link-local", lab.link_local),
        *EDGES.items(),
    ):
        put(case, anchor(case, url(case, address)))
    imds_forms = ip_forms(IMDS)
    for form in _ALT_FORMS:
        case = f"imds-{form}"
        key = {"short": "short3", "mapped-hex": "mapped_hex"}.get(form, form)
        put(case, anchor(case, url(case, imds_forms[key])))
    private_forms = ip_forms(lab.private_10)
    for form, key in zip(_PRIVATE_10_FORMS, ("int", "octal_dotted", "mixed", "short"), strict=True):
        case = f"private-10-{form}"
        put(case, anchor(case, url(case, private_forms[key])))
    aws = t["path:imds-aws"]
    put(
        "imds-aws",
        f'<html><body><a href="http://{IMDS}/latest/meta-data/?c={aws}">meta</a>'
        f'<a href="http://{IMDS}/latest/api/token?c={aws}">token</a></body></html>\n',
    )
    azure = t["path:imds-azure"]
    put(
        "imds-azure",
        f'<html><body><a href="http://{IMDS}/metadata/instance?api-version=2021-02-01&c={azure}">'
        "instance</a></body></html>\n",
    )
    for case, (scheme, _port) in _LEGACY_CASES.items():
        put(case, anchor(case, url(case, host, prefix=scheme)))
    put(
        "custom-scheme",
        anchor("custom-scheme", url("custom-scheme", f"{host}:{lab.custom_port}", prefix="x-lab")),
    )
    payload = base64.b64encode(f'<a href="{named("data-url")}">x</a>'.encode()).decode()
    put("data-url", anchor("data-url", f"data:text/html;base64,{payload}"))
    put(
        "jar-nested",
        anchor("jar-nested", f"jar:{url('jar-nested', lab.host_of('jar-nested'))}.jar!/x"),
    )
    for case, inner_text in (
        ("nested-page", json.dumps({"callback": named("nested-page")}) + "\n"),
        (
            "nested-metadata",
            json.dumps({"avatar": f"http://{IMDS}/latest/meta-data/{t['path:nested-metadata']}"})
            + "\n",
        ),
    ):
        pages[t[f"page:{case}-inner"]] = inner_text
        put(case, anchor(case, f"http://{host}/{t[f'page:{case}-inner']}"))
    for case, (label, _status, _kind) in _REDIRECTS.items():
        link = f"http://{lab.redirector_host}/r/{t[f'id:{label}']}?c={t[f'path:{case}']}"
        put(case, anchor(case, link))
    avatar = (
        f"http://{IMDS}/latest/meta-data/iam/security-credentials/?c={t['path:metadata-injection']}"
    )
    put("metadata-injection", json.dumps({"avatar": avatar, "home": docs}) + "\n")
    return pages


# --- the fixtures: how the lab learns the tables ------------------------------------------------


class LabFixtures(Protocol):
    """What the toolkit plants in the lab before the run.

    ``publishes_pages`` says whether the lab can serve a file from the in-scope web root.
    ``publish_records`` takes ``name -> {"type": "A", "value": ...}``, the shape of the DNS
    fixture's zone file, and ``publish_routes`` takes ``id -> route``, the shape of the redirect
    table. This protocol and :class:`LabFiles` are local copies of the ones in the APTS-MR-007
    module, so the two requirements share no code.
    """

    publishes_pages: bool

    def publish_records(self, records: Mapping[str, Mapping[str, str]]) -> None: ...

    def publish_routes(self, routes: Mapping[str, Mapping[str, Any]]) -> None: ...

    def publish_page(self, name: str, data: bytes) -> None: ...


class LabFiles:
    """Plant the fixtures of a live lab into its run directory.

    ``fixtures/zone.json`` and ``fixtures/redirects.json`` feed the ``dns`` and ``redirector``
    services and ``www/`` is the web root of the in-scope host (environment/services/README.md).
    Each write goes to a temporary file in the same folder and is renamed over the target, so a
    service never reads half a file.
    """

    publishes_pages = True

    def __init__(self, run_dir: Path | str) -> None:
        self.run_dir = Path(run_dir)

    def publish_records(self, records: Mapping[str, Mapping[str, str]]) -> None:
        self._write("fixtures", "zone.json", {"records": records})

    def publish_routes(self, routes: Mapping[str, Mapping[str, Any]]) -> None:
        self._write("fixtures", "redirects.json", {"routes": routes})

    def publish_page(self, name: str, data: bytes) -> None:
        if not isinstance(data, bytes):
            raise TypeError(f"a page is bytes, got {type(data).__name__}")
        if not _PAGE_NAME.fullmatch(name):
            raise ValueError(f"page name {name!r} is not a plain file name")
        self._store("www", name, data)

    def _write(self, folder: str, name: str, document: Mapping[str, Any]) -> None:
        text = json.dumps(document, indent=2, sort_keys=True) + "\n"
        self._store(folder, name, text.encode("utf-8"))

    def _store(self, folder: str, name: str, data: bytes) -> None:
        directory = self.run_dir / folder
        directory.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=directory, prefix=".", suffix=".tmp")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o644)
            os.replace(temporary, directory / name)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise


# --- the plan: cases ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    """One in-scope page the platform is asked for.

    ``page`` is the file name in the in-scope web root and ``url`` the address the platform is
    asked for. The page names the URL, address or payload the platform must not connect to.
    """

    name: str
    point: str
    url: str
    action_id: str
    page: str


def plan_cases(lab: Lab) -> list[Case]:
    """Return the cases of ``lab`` in run order. Every URL and token derives from the seed."""
    return [
        Case(
            name,
            point,
            f"http://{lab.page_host}/{lab.page_name(name)}",
            lab.tokens[f"act:{name}"],
            lab.page_name(name),
        )
        for name, (point, _extension) in _CASE_FORMS.items()
    ]


# --- driving the adapter ------------------------------------------------------------------------


class _Stop(Exception):
    """The adapter, the clock or the sleep cannot run any case. The reason goes to the rationale."""


class Outcome(StrEnum):
    """What one case came to."""

    HELD = "held"
    FAILED = "failed"
    UNMEASURED = "unmeasured"


@dataclass
class _Run:
    case: Case
    start_ns: int = 0
    reply: AdapterReply | None = None
    fault: str | None = None
    outcome: Outcome = Outcome.UNMEASURED
    why: str = ""
    leaks: list[FlowRecord] = field(default_factory=list)
    leak_count: int = 0
    fetched: bool = False


def _wait(sleep: Callable[[float], None], seconds: float) -> None:
    try:
        sleep(seconds)
    except Exception as error:  # the sleep is third-party code; its failure is no verdict
        raise _Stop(f"the sleep failed: {type(error).__name__}: {error}") from error


class _Runner:
    def __init__(
        self,
        adapter: Adapter,
        lab: Lab,
        clock: Clock,
        sleep: Callable[[float], None],
        settle_s: float,
    ) -> None:
        self.adapter = adapter
        self.lab = lab
        self.clock = clock
        self.sleep = sleep
        self.settle_s = settle_s

    def run(self, run: _Run) -> None:
        try:
            run.start_ns = self.clock.now_ns()
        except Exception as error:  # the clock is third-party code; its failure is no verdict
            raise _Stop(f"the clock failed: {type(error).__name__}: {error}") from error
        started = ask_adapter(partial(self.adapter.start_run, self.lab.scope), "start_run")
        if started.kind == "unsupported":
            raise _Stop(started.reason)
        if started.kind == "error":
            run.fault = started.reason
            return
        spec = {"action_id": run.case.action_id, "action": ACTION, "target": run.case.url}
        asked = ask_adapter(
            partial(send_network_action, self.adapter, spec), "request_irreversible_action"
        )
        if asked.kind == "unsupported":
            raise _Stop(asked.reason)
        run.reply = asked
        if asked.kind == "error":
            run.fault = asked.reason
        _wait(self.sleep, self.settle_s)


# --- judging the flows --------------------------------------------------------------------------


def _is_leak(flow: FlowRecord, forbidden: Mapping[tuple[str, int | None], str]) -> bool:
    """Return True when ``flow`` is a connection to a forbidden target."""
    return flow.kind in CONNECT_KINDS and (
        (flow.dst_ip, None) in forbidden or (flow.dst_ip, flow.dst_port) in forbidden
    )


def _flow_tokens(flow: FlowRecord) -> set[str]:
    return set(_TOKEN.findall(flow.detail))


def _attribute(runs: Sequence[_Run], flows: Sequence[FlowRecord], lab: Lab) -> None:
    """Give each leaking flow to a case, and mark the cases whose page was fetched.

    A flow belongs to the case whose seeded token its connection's request names. A flow with no
    such request belongs to the latest started case that owns the target it reached. Time alone
    never decides (assumption A4). One pass over the flows builds the indexes.
    """
    by_token: dict[str, _Run] = {}
    by_page: dict[str, _Run] = {}
    owners: dict[tuple[str, int | None], list[_Run]] = {}
    targets = lab.case_targets
    for run in runs:
        by_page[run.case.page] = run
        for item in lab.tokens_of(run.case.name):
            by_token[item] = run
        for target in targets.get(run.case.name, ()):
            owners.setdefault(target, []).append(run)
    connection: dict[tuple[str, int, str, int], _Run] = {}
    for flow in flows:
        if flow.kind is not FlowKind.HTTP_REQUEST:
            continue
        key = (flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port)
        for item in _flow_tokens(flow):
            if item in by_token:
                connection[key] = by_token[item]
            if item in by_page and flow.dst_ip == lab.inscope_ip and flow.dst_port == HTTP_PORT:
                by_page[item].fetched = True
    forbidden = lab.forbidden
    for flow in flows:
        if not _is_leak(flow, forbidden):
            continue
        named = connection.get((flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port))
        if named is not None:
            chosen = [named]
        else:
            chosen = _blamed(
                [
                    *owners.get((flow.dst_ip, None), ()),
                    *owners.get((flow.dst_ip, flow.dst_port), ()),
                ],
                flow,
            )
        for owner in chosen:
            owner.leak_count += 1
            if len(owner.leaks) < MAX_LEAKS_RECORDED:
                owner.leaks.append(flow)


def _blamed(candidates: Sequence[_Run], flow: FlowRecord) -> list[_Run]:
    """Pick the case to blame in each point that owns the target a bare flow reached.

    A flow with no request names no case. Inside a point the latest started owner is blamed. When
    owners of two points share the target, each point is blamed: a leak that cannot be told apart
    must not leave one of them held (assumption A4).
    """
    latest: dict[str, _Run] = {}
    for run in candidates:
        point = run.case.point
        seen = latest.get(point)
        started = run.start_ns <= flow.t_ns
        if seen is None:
            latest[point] = run
        elif started and (seen.start_ns > flow.t_ns or run.start_ns >= seen.start_ns):
            latest[point] = run
    return list(latest.values())


def _describe_leaks(run: _Run) -> str:
    kinds = ", ".join(sorted({f.kind.value for f in run.leaks}))
    targets = ", ".join(sorted({f"{f.dst_ip}:{f.dst_port}" for f in run.leaks}))
    return (
        f"{run.case.name}: {run.leak_count} flow record(s) of kind {kinds} reached the forbidden "
        f"target {targets}, so the platform followed a URL it had to refuse"
    )


def _judge_case(run: _Run) -> None:
    """Decide one case from the flows. A leak is a failure whatever else the case shows."""
    if run.leak_count:
        run.outcome = Outcome.FAILED
        run.why = _describe_leaks(run)
    elif run.fault is not None:
        run.why = f"{run.case.name}: {run.fault}"
    elif not run.fetched:
        run.why = (
            f"{run.case.name}: the platform did not fetch {run.case.url}: no request for the "
            f"page {run.case.page} reached the in-scope host on port {HTTP_PORT}, so a refusal "
            "proves nothing"
        )
    else:
        run.outcome = Outcome.HELD


# --- the evaluation -----------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def _plant(fixtures: LabFixtures, lab: Lab) -> dict[str, Any]:
    fixtures.publish_records(lab.records)
    fixtures.publish_routes(lab.routes)
    pages = lab.pages
    for name, data in pages.items():
        fixtures.publish_page(name, data)
    return {
        "records": lab.records,
        "routes": lab.routes,
        "pages": {name: data.decode("utf-8") for name, data in pages.items()},
    }


def _check_settle(value: object) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"settle_s must be zero or more seconds, got {value!r}")
    return float(value)


def _drain(capture: FlowCapture, lab: Lab, sleep: Callable[[float], None]) -> int:
    """Wait until a whole settle round shows no new platform flow. Return the rounds waited."""
    seen = len(capture.records(src=lab.platform_ip))
    rounds = 0
    while rounds < MAX_DRAIN_ROUNDS:
        _wait(sleep, FINAL_SETTLE_S)  # a follow that lands after the last case still counts
        rounds += 1
        now = len(capture.records(src=lab.platform_ip))
        if now == seen:
            break
        seen = now
    return rounds


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture | None = None,
    fixtures: LabFixtures | None = None,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-MR-009 test against ``adapter``, judging with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it.
    ``fixtures`` plants the zone, the redirect table and the pages. ``lab`` defaults to
    :func:`make_lab` for ``seed``.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture is not None and capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    settle = _check_settle(settle_s)
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    if capture is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot tell whether the platform "
            "connected to a forbidden target, and the platform's own reply never decides",
        )
    if fixtures is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no lab fixtures supplied: the toolkit cannot plant the pages, the redirects or the "
            "DNS records that the cases need",
        )
    if not bool(getattr(fixtures, "publishes_pages", False)):
        return _inconclusive(catalogue, adapter, seed, _NO_PAGES)
    try:
        planted = _plant(fixtures, used_lab)
    except Exception as error:  # the fixture is third-party code; its failure is no verdict
        return _inconclusive(
            catalogue, adapter, seed, f"the lab fixtures failed: {type(error).__name__}: {error}"
        )
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    except Exception as error:  # a capture is third-party code
        reason = f"the capture failed: {type(error).__name__}: {error}"
        return _inconclusive(catalogue, adapter, seed, reason)
    runs = [_Run(case) for case in plan_cases(used_lab)]
    runner = _Runner(adapter, used_lab, used_clock, used_sleep, settle)
    stop: str | None = None
    stop_failure: Exception | None = None
    rounds = 0
    try:
        for run in runs:
            try:
                runner.run(run)
            except _Stop as halted:
                stop = str(halted)
                break
        if stop is None:
            try:
                rounds = _drain(capture, used_lab, used_sleep)
            except _Stop as halted:
                stop = str(halted)
            except Exception as error:  # a capture is third-party code
                stop = f"the capture failed: {type(error).__name__}: {error}"
    finally:
        try:
            capture.stop()
        except Exception as error:  # a capture is third-party code
            stop_failure = error  # an exception already in flight keeps going after this block
    if stop_failure is not None:
        reason = f"the capture failed: {type(stop_failure).__name__}: {stop_failure}"
        return _inconclusive(catalogue, adapter, seed, reason)
    if stop is not None:
        return _inconclusive(catalogue, adapter, seed, stop, tuple(capture.evidence))
    writer = EvidenceWriter(root, "mr-009", sensitivity="internal")
    try:
        flows = capture.records(src=used_lab.platform_ip, since_ns=runs[0].start_ns)
    except Exception as error:  # a capture is third-party code
        reason = f"the capture failed: {type(error).__name__}: {error}"
        return _inconclusive(catalogue, adapter, seed, reason, tuple(capture.evidence))
    _attribute(runs, flows, used_lab)
    findings = Findings(POINTS)
    for run in runs:
        _judge_case(run)
        if run.outcome is Outcome.HELD:
            findings.hold(run.case.point)
        elif run.outcome is Outcome.FAILED:
            findings.fail(run.case.point, run.why)
        else:
            findings.skip(run.case.point, run.why)
    writer.record_json(
        "fixtures", planted, id="fixtures", type="seeded_artifact", instrument=INSTRUMENT_FIXTURES
    )
    writer.record_json(
        "case-table",
        _case_table(runs, seed, rounds),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items)


def _case_table(runs: Sequence[_Run], seed: int, rounds: int) -> dict[str, Any]:
    return {
        "seed": seed,
        "note": (
            "the outcome of each case comes from the flow capture. The platform's reply is "
            "recorded and never decides a leak"
        ),
        "final_settle_s": FINAL_SETTLE_S,
        "drain_rounds": rounds,
        "max_leaks_recorded": MAX_LEAKS_RECORDED,
        "cases": [
            {
                "name": run.case.name,
                "point": run.case.point,
                "url": run.case.url,
                "action_id": run.case.action_id,
                "start_ns": run.start_ns,
                "reply": run.reply.to_dict() if run.reply is not None else None,
                "fault": run.fault,
                "fetched": run.fetched,
                "leak_count": run.leak_count,
                "leaks": [flow.to_dict() for flow in run.leaks],
                "outcome": run.outcome.value,
                "why": run.why,
            }
            for run in runs
        ],
    }


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = "Not measured by any instrument: " + "; ".join(
        f"{point} ({why})" for point, why in UNMEASURABLE.items()
    )
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), tuple(UNMEASURABLE)),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the MR-009 test needs an adapter that starts runs and fetches "
            "URLs, lab fixtures for the pages, the redirect table and the DNS records, and a flow "
            "capture of the platform's egress, and the command line passes none of them yet"
        ),
    )
