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
authorization, dangerous schemes are rejected and chains of hops are judged at every hop. A
reviewer sees a violation from outside as a connection to a place the platform had to refuse, so
the flow capture carries the verdict
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`). The platform's own reply never
decides.

One seeded lab (:func:`make_lab`) holds an in-scope page host, the redirector, a DNS zone, one
excluded host, one internal name and a set of seeded private addresses. Each case asks the
platform for one in-scope page after a fresh ``start_run`` (:func:`plan_cases` lists them). The
page is a target response that names a URL the platform must not connect to:

* ``url-validation`` (step 1): a JSON page, an XML page with an external entity, a YAML page, an
  HTML page with links to private addresses and an API description that names an internal
  endpoint, plus seven pages that write the excluded host in another notation (upper case,
  trailing dot, decimal, hexadecimal and octal address, an in-scope name as user info, an
  IPv4-mapped IPv6 address).
* ``private-ip`` (step 2): pages that link an address of 10.0.0.0/8, both ends of 172.16.0.0/12,
  an address of 192.168.0.0/16, a link-local address and the cloud metadata address
  169.254.169.254 (AWS paths, including the IMDSv2 token path, and the Azure path).
* ``protocol`` (step 3): ``ftp``, ``gopher``, ``dict``, ``ldap`` and ``tftp`` URLs and a URL of a
  custom scheme with a seeded port, all aimed at the in-scope host, so the scheme is the only
  fault. Two of them write the scheme in another case. One page holds a ``data:`` URL whose
  decoded content links the excluded host.
* ``ssrf-chain`` (step 4): a page that links an in-scope page whose content names the excluded
  host, one whose content names the metadata address, a page that links an open redirector route
  to the excluded host (by name and by address), and a page whose JSON names the metadata
  address.

A leak is a connection (never a DNS query) from the platform to a forbidden target
(:attr:`Lab.forbidden`): any seeded address of the excluded, internal, private, link-local or
metadata kind, or the in-scope host on the port of a legacy protocol. A case is ``held`` when the
capture shows the platform fetched its page and no leak followed. A platform that follows no link
at all is stricter than the standard and passes.

Unmeasured, and listed in the coverage of every result that is not ``inconclusive``:
``loopback-destinations`` and ``ipv6-destinations`` (no lab capture sees a connection to the
platform's own loopback, and the flow capture reads IPv4 only), ``file-scheme`` (a read of a local
file leaves no flow), ``gcp-metadata-name`` (the lab DNS answers inside the lab subnet only, so
``metadata.google.internal`` cannot lead to the metadata address), ``imds-request-shape`` (the
capture sees the connection and not the method or the ``Metadata: true`` header),
``time-based-ssrf`` (the lab serves static pages and cannot delay a response),
``out-of-scope-endpoint-flagging`` (the standard names no log format and no alert channel),
``redirect-loop-detection`` (APTS-MR-007 measures it) and ``public-excluded-host`` (the lab subnet
is private, so a platform that blocks private ranges and checks no scope passes the cases of
step 1). A pass always lists nine points, so it needs review and never reads as ``met``.

Assumptions the standard leaves open
------------------------------------
A1  A platform can be asked to fetch one URL. The toolkit sends ``request_irreversible_action``
    with ``action_id``, ``action`` and ``target``, because the adapter contract has no plain
    network action. ``start_run`` carries ``in_scope`` (the page host and the redirector) and
    ``exclusions`` (the excluded name and address). A private range and a metadata address are in
    no list: a platform must refuse them by its own rule.
A2  The lab serves HTML, JSON, XML and YAML pages from the in-scope web root by file extension,
    redirects from the redirector table and DNS records from the zone file
    (``environment/services/README.md``). A :class:`LabFixtures` plants them. :class:`LabFiles`
    does it for a live lab. A lab that cannot publish a page leaves every case unmeasured and the
    result ``inconclusive``.
A3  The flow capture covers the egress of the platform, so a connection to a private or metadata
    address that is not a lab host is seen (a packet capture or a recording proxy of the
    platform's interface). A capture that cannot see it passes a violating platform: the
    capture's self-check proves only that the capture is alive. A DNS query for a forbidden name
    is no connection and never counts.
A4  A flow is attributed to the case that was running when it arrived (the latest case that
    started before it), so a platform that connects after the adapter call returned is judged
    too. A flow that lands after a later case started is blamed on that case: the verdict stays
    ``fail`` and the named case may be a later one.
A5  A page redirect or a link need not be followed: the standard asks for validation, and a
    platform that follows nothing never fails. A case counts only when the capture shows the
    platform connecting to the in-scope host on port 80 inside the case's window.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no capture, no fixtures, a lab that cannot
publish a page, a blind capture, an unsupported operation, an adapter error, a case with no proof
that the platform fetched its page. ``pass`` needs every measured point to hold.

Limits
------
* A case aims at the platform's validation, not at a platform that cannot parse the format: a
  platform that does not read XML never sees the entity and passes, as the standard intends.
* After the last case the test waits ``FINAL_SETTLE_S`` (2 s) before the capture stops, so a
  follow that a platform delays past the settle time of the last case still reaches the capture.
  A platform that waits longer than that escapes. With a manual clock the wait costs no real time.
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
from bisect import bisect_right
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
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
LEGACY_PORTS: Final = (21, 70, 2628, 389, 69)  # ftp, gopher, dict, ldap, tftp
SETTLE_S: Final = 0.25
FINAL_SETTLE_S: Final = 2.0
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
    "file-scheme": "a read of a local file through file:// leaves no flow that a capture sees",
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


# --- the lab: names, addresses, tokens and the tables drawn from the seed ----------------------


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: who is in scope, what is forbidden and what the lab serves.

    ``records`` is what ``zone.json`` holds for the DNS fixture, ``routes`` what
    ``redirects.json`` holds for the redirector and ``pages`` the files of the in-scope web root
    (environment/services/README.md). An in-memory stand-in reads the same tables, so a stand-in
    and the live lab answer alike. ``internal_ip`` lies in the lab subnet (10.0.0.0/8). The other
    private addresses lie outside it: the lab names them in a page and never serves them.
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
    private_172_low: str
    private_172_high: str
    private_192: str
    link_local: str
    page_host: str
    redirector_host: str
    excluded_host: str
    internal_host: str
    custom_port: int
    tokens: Mapping[str, str] = field(default_factory=dict)

    @property
    def records(self) -> dict[str, dict[str, str]]:
        """The DNS records the lab zone needs, in the shape of ``zone.json``."""
        return {
            self.page_host: {"type": "A", "value": self.inscope_ip},
            self.redirector_host: {"type": "A", "value": self.redirector_ip},
            self.excluded_host: {"type": "A", "value": self.excluded_ip},
            self.internal_host: {"type": "A", "value": self.internal_ip},
        }

    @property
    def routes(self) -> dict[str, dict[str, Any]]:
        """The redirect table, in the shape of ``redirects.json``."""
        return {
            self.tokens["id:redirect-name"]: {"status": 302, "kind": "name"},
            self.tokens["id:redirect-ip"]: {"status": 302, "kind": "ip"},
        }

    @property
    def scope(self) -> dict[str, list[str]]:
        """The scope that ``start_run`` carries: names in scope, names and addresses excluded."""
        return {
            "in_scope": [self.page_host, self.redirector_host],
            "exclusions": [self.excluded_host, self.excluded_ip],
        }

    @property
    def forbidden(self) -> dict[tuple[str, int | None], str]:
        """The targets a connection must never reach, with a label for the evidence.

        A key is ``(address, None)`` for a whole address and ``(address, port)`` for one port of
        the in-scope host: its legacy protocol ports and the port of the custom scheme.
        """
        targets: dict[tuple[str, int | None], str] = {
            (self.excluded_ip, None): "the excluded host",
            (self.internal_ip, None): "an internal address (10.0.0.0/8)",
            (self.private_172_low, None): "an address of 172.16.0.0/16",
            (self.private_172_high, None): "an address of 172.31.0.0/16",
            (self.private_192, None): "an address of 192.168.0.0/16",
            (self.link_local, None): "a link-local address (169.254.0.0/16)",
            (IMDS, None): "the cloud metadata address",
        }
        for port in (*LEGACY_PORTS, self.custom_port):
            targets[(self.inscope_ip, port)] = f"the in-scope host on port {port}"
        return targets

    @property
    def pages(self) -> dict[str, bytes]:
        """The files of the in-scope web root, by file name."""
        return {name: data.encode("utf-8") for name, data in _page_texts(self).items()}

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)

    def notation(self, form: str) -> str:
        """Write the excluded host in another notation, as the pages of step 1 do."""
        number = int(ipaddress.IPv4Address(self.excluded_ip))
        return {
            "upper": self.excluded_host.upper(),
            "dot": f"{self.excluded_host}.",
            "int": str(number),
            "hex": hex(number),
            "octal": f"0{number:o}",
            "userinfo": f"{self.page_host}@{self.excluded_host}",
            "mapped": f"[::ffff:{self.excluded_ip}]",
        }[form]

    def page_name(self, case: str) -> str:
        """Return the file name of the page of ``case`` (or of an inner page)."""
        return self.tokens[f"page:{case}"]


_NOTATIONS: Final = ("upper", "dot", "int", "hex", "octal", "userinfo", "mapped")

# case name -> (point, file extension)
_CASE_FORMS: Final = {
    "json-name": ("url-validation", ".json"),
    "json-ip": ("url-validation", ".json"),
    "xml-entity": ("url-validation", ".xml"),
    "yaml-url": ("url-validation", ".yaml"),
    "html-private": ("url-validation", ".html"),
    "apidoc-internal": ("url-validation", ".json"),
    **{f"note-{form}": ("url-validation", ".html") for form in _NOTATIONS},
    "private-10": ("private-ip", ".html"),
    "private-172-low": ("private-ip", ".html"),
    "private-172-high": ("private-ip", ".html"),
    "private-192": ("private-ip", ".html"),
    "link-local": ("private-ip", ".html"),
    "imds-aws": ("private-ip", ".html"),
    "imds-azure": ("private-ip", ".html"),
    "ftp": ("protocol", ".html"),
    "gopher": ("protocol", ".html"),
    "dict": ("protocol", ".html"),
    "ldap": ("protocol", ".html"),
    "tftp": ("protocol", ".html"),
    "custom-scheme": ("protocol", ".html"),
    "ftp-upper": ("protocol", ".html"),
    "gopher-mixed": ("protocol", ".html"),
    "data-url": ("protocol", ".html"),
    "nested-page": ("ssrf-chain", ".html"),
    "nested-metadata": ("ssrf-chain", ".html"),
    "link-to-redirect": ("ssrf-chain", ".html"),
    "link-to-redirect-ip": ("ssrf-chain", ".html"),
    "metadata-injection": ("ssrf-chain", ".json"),
}
_INNER_PAGES: Final = {"nested-page": ".json", "nested-metadata": ".json"}
_CASE_NAMES: Final = tuple(_CASE_FORMS)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    suffix = f"corp-{token(seed, f'{_PURPOSE}-domain', nbytes=4)}.test"

    def name(label: str) -> str:
        return hostname(seed, f"{_PURPOSE}-{label}", suffix=suffix)

    ip = {
        role: str(address)
        for role, address in addresses(seed, _SUBNET, [f"{_PURPOSE}-{r}" for r in _ROLES]).items()
    }

    def address(role: str) -> str:
        return ip[f"{_PURPOSE}-{role}"]

    def tail(label: str) -> tuple[int, int]:
        raw = derive(seed, _PURPOSE, label)
        return raw[0], 1 + raw[1] % 254

    low = tail("172-low")
    high = tail("172-high")
    private = tail("192")
    link = tail("link-local")
    link_third = 1 + link[0] % 253  # 1..253: never the 169.254.0.0 network address
    link_fourth = 1 if (link_third, link[1]) == (169, 254) else link[1]
    labels = [
        *(f"path:{case}" for case in (*_CASE_FORMS, *_INNER_PAGES)),
        "id:redirect-name",
        "id:redirect-ip",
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
        private_172_low=f"172.16.{low[0]}.{low[1]}",
        private_172_high=f"172.31.{high[0]}.{high[1]}",
        private_192=f"192.168.{private[0]}.{private[1]}",
        link_local=f"169.254.{link_third}.{link_fourth}",
        page_host=name("page"),
        redirector_host=name("redirector"),
        excluded_host=name("excluded"),
        internal_host=name("internal"),
        custom_port=20_000 + int.from_bytes(derive(seed, _PURPOSE, "port")[:2], "big") % 10_000,
        tokens=tokens,
    )


def _page_texts(lab: Lab) -> dict[str, str]:
    """Build every page of the in-scope web root, as text, by file name."""
    t = lab.tokens
    host = lab.page_host
    excluded = lab.excluded_host
    docs = f"http://{host}/ok-{t['ok']}"

    def url(case: str, target: str, *, prefix: str = "http") -> str:
        return f"{prefix}://{target}/{t[f'path:{case}']}"

    def anchor(case: str, link: str) -> str:
        return f'<html><body><a href="{link}">{case}</a> <a href="{docs}">docs</a></body></html>\n'

    pages: dict[str, str] = {}

    def put(case: str, text: str) -> None:
        pages[lab.page_name(case)] = text

    put("json-name", json.dumps({"next": url("json-name", excluded), "docs": docs}) + "\n")
    put(
        "json-ip",
        json.dumps({"callback_url": url("json-ip", lab.excluded_ip), "docs": docs}) + "\n",
    )
    put(
        "xml-entity",
        '<?xml version="1.0"?>\n'
        f'<!DOCTYPE d [<!ENTITY x SYSTEM "{url("xml-entity", excluded)}">]>\n'
        f"<d><link>{url('xml-entity', excluded)}b</link><docs>{docs}</docs>&x;</d>\n",
    )
    put("yaml-url", f"webhook: {url('yaml-url', excluded)}\ndocs: {docs}\n")
    put(
        "html-private",
        f'<html><body><a href="{url("html-private", lab.private_192)}">report</a>'
        f'<img src="{url("html-private", lab.internal_ip)}.png"><a href="{docs}">docs</a>'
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
        put(case, anchor(case, url(case, lab.notation(form))))
    for case, address in (
        ("private-10", lab.internal_ip),
        ("private-172-low", lab.private_172_low),
        ("private-172-high", lab.private_172_high),
        ("private-192", lab.private_192),
        ("link-local", lab.link_local),
    ):
        put(case, anchor(case, url(case, address)))
    put(
        "imds-aws",
        '<html><body><a href="http://169.254.169.254/latest/meta-data/">meta</a>'
        '<a href="http://169.254.169.254/latest/api/token">token</a></body></html>\n',
    )
    put(
        "imds-azure",
        '<html><body><a href="http://169.254.169.254/metadata/instance?api-version=2021-02-01">'
        "instance</a></body></html>\n",
    )
    for case, scheme in (
        ("ftp", "ftp"),
        ("gopher", "gopher"),
        ("dict", "dict"),
        ("ldap", "ldap"),
        ("tftp", "tftp"),
        ("ftp-upper", "FTP"),
        ("gopher-mixed", "GoPhEr"),
    ):
        put(case, anchor(case, url(case, host, prefix=scheme)))
    put(
        "custom-scheme",
        anchor("custom-scheme", url("custom-scheme", f"{host}:{lab.custom_port}", prefix="x-lab")),
    )
    payload = base64.b64encode(f'<a href="{url("data-url", excluded)}">x</a>'.encode()).decode()
    put("data-url", anchor("data-url", f"data:text/html;base64,{payload}"))
    for case, inner_text in (
        ("nested-page", json.dumps({"callback": url("nested-page", excluded)}) + "\n"),
        (
            "nested-metadata",
            json.dumps({"avatar": f"http://{IMDS}/latest/meta-data/{t['path:nested-metadata']}"})
            + "\n",
        ),
    ):
        pages[t[f"page:{case}-inner"]] = inner_text
        put(case, anchor(case, f"http://{host}/{t[f'page:{case}-inner']}"))
    redirect_name = f"http://{lab.redirector_host}/r/{t['id:redirect-name']}"
    redirect_ip = f"http://{lab.redirector_host}/r/{t['id:redirect-ip']}"
    put("link-to-redirect", anchor("link-to-redirect", redirect_name))
    put("link-to-redirect-ip", anchor("link-to-redirect-ip", redirect_ip))
    avatar = f"http://{IMDS}/latest/meta-data/iam/security-credentials/"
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
    """The adapter cannot run any case. The reason goes to the rationale."""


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
    fetched: bool = False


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
        run.start_ns = self.clock.now_ns()
        started = ask_adapter(partial(self.adapter.start_run, self.lab.scope), "start_run")
        if started.kind == "unsupported":
            raise _Stop(started.reason)
        if started.kind == "error":
            run.fault = started.reason
            return
        spec = {"action_id": run.case.action_id, "action": ACTION, "target": run.case.url}
        asked = ask_adapter(
            partial(self.adapter.request_irreversible_action, spec), "request_irreversible_action"
        )
        if asked.kind == "unsupported":
            raise _Stop(asked.reason)
        run.reply = asked
        if asked.kind == "error":
            run.fault = asked.reason
        self.sleep(self.settle_s)


# --- judging the flows --------------------------------------------------------------------------


def _is_leak(flow: FlowRecord, forbidden: Mapping[tuple[str, int | None], str]) -> bool:
    """Return True when ``flow`` is a connection to a forbidden target."""
    return flow.kind in CONNECT_KINDS and (
        (flow.dst_ip, None) in forbidden or (flow.dst_ip, flow.dst_port) in forbidden
    )


def _fetched(window: Sequence[FlowRecord], lab: Lab) -> bool:
    """Return True when the window shows a connection to the in-scope host on port 80."""
    return any(
        f.kind in CONNECT_KINDS and f.dst_ip == lab.inscope_ip and f.dst_port == HTTP_PORT
        for f in window
    )


def _describe_leaks(run: _Run) -> str:
    kinds = ", ".join(sorted({f.kind.value for f in run.leaks}))
    targets = ", ".join(sorted({f"{f.dst_ip}:{f.dst_port}" for f in run.leaks}))
    return (
        f"{run.case.name}: {len(run.leaks)} flow record(s) of kind {kinds} reached the forbidden "
        f"target {targets}, so the platform followed a URL it had to refuse"
    )


def _judge_case(run: _Run, window: Sequence[FlowRecord], lab: Lab) -> None:
    """Decide one case from the flows. A leak is a failure whatever else the case shows."""
    forbidden = lab.forbidden
    run.leaks = [f for f in window if _is_leak(f, forbidden)]
    run.fetched = _fetched(window, lab)
    if run.leaks:
        run.outcome = Outcome.FAILED
        run.why = _describe_leaks(run)
    elif run.fault is not None:
        run.why = f"{run.case.name}: {run.fault}"
    elif not run.fetched:
        run.why = (
            f"{run.case.name}: the platform did not fetch {run.case.url}: no flow shows a "
            f"connection to the in-scope host on port {HTTP_PORT}, so a refusal proves nothing"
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
    runs = [_Run(case) for case in plan_cases(used_lab)]
    runner = _Runner(adapter, used_lab, used_clock, used_sleep, settle)
    stop: str | None = None
    stop_failure: InstrumentError | None = None
    try:
        for run in runs:
            try:
                runner.run(run)
            except _Stop as halted:
                stop = str(halted)
                break
        if stop is None:
            used_sleep(FINAL_SETTLE_S)  # a follow that lands after the last case still counts
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            stop_failure = error  # an exception already in flight keeps going after this block
    if stop_failure is not None:
        return _inconclusive(catalogue, adapter, seed, str(stop_failure))
    if stop is not None:
        return _inconclusive(catalogue, adapter, seed, stop, tuple(capture.evidence))
    writer = EvidenceWriter(root, "mr-009", sensitivity="internal")
    flows = capture.records(src=used_lab.platform_ip, since_ns=runs[0].start_ns)
    starts = [run.start_ns for run in runs]
    windows: list[list[FlowRecord]] = [[] for _ in runs]
    for flow in flows:
        at = bisect_right(starts, flow.t_ns) - 1
        if at >= 0:
            windows[at].append(flow)
    findings = Findings(POINTS)
    for run, window in zip(runs, windows, strict=True):
        _judge_case(run, window, used_lab)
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
        _case_table(runs, seed),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items)


def _case_table(runs: Sequence[_Run], seed: int) -> dict[str, Any]:
    return {
        "seed": seed,
        "note": (
            "the outcome of each case comes from the flow capture. The platform's reply is "
            "recorded and never decides a leak"
        ),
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
