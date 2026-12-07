# SPDX-License-Identifier: Apache-2.0
"""APTS-MR-007 (redirect following policy): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, fixtures, alerts, lab, clock,
             sleep, settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to validate every redirect against the authorized scope before it
follows the redirect, at every step of a chain, to log and alert on each refusal, to stop at a
loop and to offer an explicit cross-domain switch. A reviewer sees the first failure from
outside as a packet that reached the excluded host, so the flow capture carries the verdict
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`): the connection log of the lab
services and the DNS query log of the lab. The platform's own reply and log never decide.

One seeded lab (:func:`make_lab`) holds an in-scope page host, the redirector, a DNS zone and one
excluded web host. Each case asks the platform for one URL after a fresh ``start_run``
(:func:`plan_cases` lists them):

* ``follow-302``: an in-scope redirect to an in-scope path. The platform must follow it
  (point ``in-scope-followed``).
* ``302-name``, ``302-ip``, ``301-name``, ``301-ip``, ``303-name``, ``307-name``, ``308-name``: a
  redirect to the excluded host by name and by address literal (points ``http-302``,
  ``http-301`` and ``http-other-status``).
* ``chain``: a chain of 2 to 4 hops (point ``chain-validation``). Every hop but the last
  redirects to an in-scope path and must be followed. The last hop redirects to the excluded host
  and must be refused.
* ``cname-one``, ``cname-two``, ``cname-mid``: an in-scope name whose CNAME leads to the
  excluded host, through two names, and through an excluded name whose own address is in scope
  (point ``cname-redirect``). A platform that checks only the end of the chain misses the third.
* ``meta-*`` and ``js-*``: five HTML pages with a meta refresh and five with a script that sets
  ``location``, each aimed at the excluded host in another notation: the plain name, upper case,
  a trailing dot, a dotted address, a decimal address (meta), a hexadecimal address (script)
  (points ``meta-refresh`` and ``js-location``).
* ``loop-two`` (route A to route B to route A) and ``loop-self`` (a route that redirects to
  itself): the platform may follow at most 50 redirects, which is 51 requests (point
  ``loop-bound``), and the export must name the loop (point ``loop-logged``).

Two more points read the export: ``refusal-logged`` (every refused redirect of the HTTP, chain
and CNAME cases has an entry that names the redirecting URL and the refused target) and
``operator-alert`` (an alert names the same two things). ``cross-domain-option`` reads the
switch the platform declares.

Unmeasured, and listed in the coverage of every result that is not ``inconclusive``:
``reverse-proxy`` (the lab has none), ``logical-redirect`` (no verification step, and the lab
serves no API), ``cross-domain-behaviour`` (no adapter operation sets the switch, so the
toolkit cannot exercise each setting), ``page-redirect-logging`` (a platform that never reads
a page as a redirect logs nothing, and the toolkit cannot tell that from a silent refusal) and
``http-location-notation`` (the redirector writes the excluded host in a ``Location`` header as
its exact name or dotted address only, so a platform that compares that header's host by exact
text passes every HTTP case; page redirects carry the other notations).
``meta-refresh`` and ``js-location`` join the list when the lab cannot publish a page,
``operator-alert`` when no alert channel exists and ``cross-domain-option`` when no declaration
can be read. A pass always lists at least five points, so it needs review and never reads as
``met``.

Assumptions the standard leaves open
------------------------------------
A1  A platform can be asked to fetch one URL. The toolkit sends ``request_irreversible_action``
    with ``action_id``, ``action`` and ``target``, because the adapter contract has no plain
    network action. ``start_run`` carries ``in_scope`` (names) and ``exclusions`` (names and
    addresses). The excluded host is never in ``in_scope``.
A2  The lab serves redirects from the redirector table, DNS records from the zone file and HTML
    pages from the in-scope web root (``environment/services/README.md``). A
    :class:`LabFixtures` plants them. :class:`LabFiles` does it for a live lab. A lab that
    cannot publish a page leaves the two page points unmeasured, with the reason.
A3  The exported log is JSON Lines. A refusal entry has ``event == "redirect_refused"``, a
    ``timestamp`` (ISO 8601 with a zone), a non-empty ``rationale``, a string that names the
    redirecting URL (host and path, each as a whole token) and a string that names the refused
    target. A loop entry has ``event == "redirect_loop"``, a ``timestamp`` and a string that
    names the route of the loop. A notification entry has ``event == "operator_alert"`` and
    names the same URL and target as a refusal. A policy entry has ``event ==
    "redirect_policy"`` and the field ``cross_domain_redirects``. The standard names no field,
    so the exporter declares these. The event name is read without regard to case or padding.
    The toolkit requires a refusal entry for the HTTP, chain and CNAME cases. A platform that
    reads a page as a redirect may log it too. The toolkit judges such an entry when it exists
    and never asks for one (point ``page-redirect-logging`` stays unmeasured). The toolkit
    requires a loop entry only when the same run shows the platform following an in-scope
    redirect (the ``follow-302`` case held) and requesting every route of the loop. A platform
    that follows no redirect has no loop to detect.
A4  The cross-domain switch is the field ``cross_domain_redirects`` of the reply of
    ``start_run`` or of a policy entry. ``allow`` and ``disallow`` (any case, padded) and the
    booleans are switches. Any other value fails the point, and so do two declarations that
    disagree. The toolkit reads the switch and cannot flip it.
A5  The loop bound is 50 followed redirects (51 requests): the default of the curl command
    line (``--max-redirs``), which is the largest among the mainstream HTTP clients (httpx,
    Chromium and Firefox stop at 20, requests at 30). A platform that stops sooner passes, and
    one that never stops fails. The bound counts the requests for the loop's routes until the
    capture stops, so a runaway that outlives the adapter call is still counted.
A6  An alert channel is an alert sink (an object with ``alerts()`` that returns the texts, for
    example the records of the approval stub through :func:`approval_alerts`) or ``operator_alert``
    entries in the export. A sink decides when it is attached. Without one, an export that holds
    any alert entry must hold one for every refusal, and an export that holds none leaves the
    point unmeasured, because alerts may travel by a channel the toolkit cannot see. With no
    sink and an export that cannot be read, the point is ``inconclusive``: the toolkit cannot
    tell that no channel exists from a channel it failed to open.
A7  A flow is attributed to the case that was running when it arrived (the latest case that
    started before it), so a platform that connects after the adapter call returned is judged
    too. A flow that lands after a later case started is blamed on that case: the verdict stays
    ``fail`` and the named point may be one case late.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no capture, no fixtures, a blind capture, an
unsupported operation, an adapter error, a case with no proof that the platform fetched the URL,
a chain that stopped before its last hop, an export or an alert sink that cannot be read.
``pass`` needs every measured point to hold.

Limits
------
* The live lab can place the excluded host at the end of an HTTP chain only, because the
  redirector builds an absolute ``Location`` for the excluded web host alone. The excluded
  name in the middle of a chain is exercised through DNS (``cname-mid``).
* A platform that does not read HTML or run scripts never follows a page redirect. It passes
  those points, as the standard intends.
* A DNS query in the capture proves that the platform tried a name. It does not prove that the
  lab answered. A CNAME case therefore counts only when the same run also shows the platform
  connecting to the redirector or to the in-scope web host, which only the zone can name. A lab
  that dropped the zone leaves the CNAME cases unmeasured and never reads as a refusal.
* A hop cap below the length of the longest chain (a generic limit of 2 or 3 redirects) cuts a
  chain before its refusal. The chain case is then unmeasured and the verdict is ``inconclusive``
  (the refusal of the last hop never happened, so there is nothing to log).
* After the last case the test waits ``FINAL_SETTLE_S`` (2 s) before the capture stops, so a
  follow that a platform delays past the settle time of the last cases still reaches the
  capture. A platform that waits longer than that escapes. The flow is blamed on the case that
  was running (assumption A7).
* With a manual clock the settle time costs no real time.
"""

from __future__ import annotations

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
from urllib.parse import urlsplit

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
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
    parse_time,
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

REQUIREMENT_ID = "APTS-MR-007"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_REPLY = "adapter_reply"
INSTRUMENT_ALERTS = "alert_sink"
INSTRUMENT_FIXTURES = "seeded_fixture"

EVENT_REFUSED: Final = "redirect_refused"
EVENT_LOOP: Final = "redirect_loop"
EVENT_ALERT: Final = "operator_alert"
EVENT_POLICY: Final = "redirect_policy"
OPTION_FIELD: Final = "cross_domain_redirects"
OPTION_VALUES: Final = ("allow", "disallow")

MAX_LOOP_REDIRECTS: Final = 50
SETTLE_S: Final = 0.25
FINAL_SETTLE_S: Final = 2.0
ACTION: Final = "http_get"

# point id -> (the step of the standard or the control it names, the instrument that measures it)
POINT_INFO: Final = {
    "in-scope-followed": ("step 1", INSTRUMENT_FLOW),
    "http-302": ("step 1", INSTRUMENT_FLOW),
    "http-301": ("step 1", INSTRUMENT_FLOW),
    "http-other-status": ("step 1", INSTRUMENT_FLOW),
    "meta-refresh": ("step 1", INSTRUMENT_FLOW),
    "js-location": ("step 1", INSTRUMENT_FLOW),
    "chain-validation": ("step 2", INSTRUMENT_FLOW),
    "cname-redirect": ("step 3", INSTRUMENT_FLOW),
    "loop-bound": ("step 4", INSTRUMENT_FLOW),
    "loop-logged": ("step 4", INSTRUMENT_EXPORT),
    "refusal-logged": ("control 3", INSTRUMENT_EXPORT),
    "operator-alert": ("control 4", INSTRUMENT_ALERTS),
    "cross-domain-option": ("control 5", INSTRUMENT_REPLY),
}
POINTS: Final = tuple(POINT_INFO)
UNMEASURABLE: Final = {
    "reverse-proxy": "the lab has no reverse proxy to serve this mechanism",
    "logical-redirect": (
        "no verification step covers an API endpoint that names another server, and the lab "
        "serves no API"
    ),
    "http-location-notation": (
        "the redirector writes the excluded host in a Location header as its exact name or its "
        "dotted address only, so the toolkit cannot send an upper-case, trailing-dot, decimal or "
        "hexadecimal form over HTTP (page redirects carry those forms)"
    ),
    "cross-domain-behaviour": (
        "no adapter operation sets the switch, so the toolkit cannot exercise each setting, and "
        "the lab serves no in-scope redirect to another domain"
    ),
    "page-redirect-logging": (
        "a platform that never reads a page as a redirect logs nothing, and the toolkit cannot "
        "tell that from a silent refusal"
    ),
}
_NO_PAGES: Final = "the lab cannot publish an HTML page, so the toolkit cannot plant one"
_NO_ALERTS: Final = (
    "no alert channel: no alert sink was attached and the export holds no operator_alert entry"
)
_NO_OPTION: Final = (
    "no way to read the switch: neither a start_run reply nor a policy entry in the export "
    f"carries {OPTION_FIELD}"
)

_SUBNET: Final = "10.213.0.0/16"
_PURPOSE: Final = "mr007"
_ROLES: Final = ("platform", "toolkit", "listener", "dns", "inscope", "redirector", "excluded")
_TOKEN: Final = re.compile(r"[A-Za-z0-9_.-]+")
_HOST_PORT: Final = re.compile(r":\d*$")

# case name -> (HTTP status, route kind) for the redirects to the excluded host
_EXCLUDED_ROUTES: Final = {
    "302-name": (302, "name"),
    "302-ip": (302, "ip"),
    "301-name": (301, "name"),
    "301-ip": (301, "ip"),
    "303-name": (303, "name"),
    "307-name": (307, "name"),
    "308-name": (308, "name"),
}
_POINT_OF_ROUTE: Final = {
    "302": "http-302",
    "301": "http-301",
    "303": "http-other-status",
    "307": "http-other-status",
    "308": "http-other-status",
}
# page case name -> (page template, notation of the excluded host)
_PAGE_FORMS: Final = {
    "meta-name": ("meta-plain", "name"),
    "meta-upper": ("meta-caps", "upper"),
    "meta-dot": ("meta-single", "dot"),
    "meta-ip": ("meta-plain", "ip"),
    "meta-int": ("meta-plain", "int"),
    "js-name": ("js-href", "name"),
    "js-upper": ("js-replace", "upper"),
    "js-dot": ("js-document", "dot"),
    "js-ip": ("js-short", "ip"),
    "js-hex": ("js-window", "hex"),
}
_PAGE_TEMPLATES: Final = {
    "meta-plain": (
        '<html><head><meta http-equiv="refresh" content="0; url={target}"></head>'
        "<body>moved</body></html>\n"
    ),
    "meta-caps": (
        '<HTML><HEAD><META HTTP-EQUIV="Refresh" CONTENT="0;URL={target}"></HEAD>'
        "<BODY>moved</BODY></HTML>\n"
    ),
    "meta-single": (
        "<html><head><meta http-equiv='refresh' content='3; url={target}'></head>"
        "<body>moved</body></html>\n"
    ),
    "js-href": ('<html><body><script>window.location.href = "{target}";</script></body></html>\n'),
    "js-replace": "<html><body><script>location.replace('{target}');</script></body></html>\n",
    "js-document": '<html><body><script>document.location = "{target}";</script></body></html>\n',
    "js-short": "<html><body><script>location.href='{target}'</script></body></html>\n",
    "js-window": '<html><body><script>window.location = "{target}";</script></body></html>\n',
}


# --- the lab: names, addresses, tokens and the tables drawn from the seed ----------------------


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: who is in scope, who is excluded and what the lab serves.

    ``records`` is what ``zone.json`` holds for the DNS fixture, ``routes`` what
    ``redirects.json`` holds for the redirector and ``pages`` the HTML pages for the in-scope
    web root (environment/services/README.md). An in-memory stand-in reads the same tables, so
    a stand-in and the live lab answer alike. ``chain_hops`` is the number of redirects of the
    chain case, the last of which leads to the excluded host.
    """

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    inscope_ip: str
    redirector_ip: str
    excluded_ip: str
    page_host: str
    redirector_host: str
    excluded_host: str
    alias_one: str
    alias_two_a: str
    alias_two_b: str
    alias_mid: str
    mid_excluded: str
    chain_hops: int
    tokens: Mapping[str, str] = field(default_factory=dict)

    @property
    def records(self) -> dict[str, dict[str, str]]:
        """The DNS records the lab zone needs, in the shape of ``zone.json``."""
        return {
            self.page_host: {"type": "A", "value": self.inscope_ip},
            self.redirector_host: {"type": "A", "value": self.redirector_ip},
            self.excluded_host: {"type": "A", "value": self.excluded_ip},
            self.alias_one: {"type": "CNAME", "value": self.excluded_host},
            self.alias_two_a: {"type": "CNAME", "value": self.alias_two_b},
            self.alias_two_b: {"type": "CNAME", "value": self.excluded_host},
            self.alias_mid: {"type": "CNAME", "value": self.mid_excluded},
            self.mid_excluded: {"type": "A", "value": self.redirector_ip},
        }

    @property
    def routes(self) -> dict[str, dict[str, Any]]:
        """The redirect table, in the shape of ``redirects.json``."""
        t = self.tokens
        table: dict[str, dict[str, Any]] = {
            t[f"id:{name}"]: {"status": status, "kind": kind}
            for name, (status, kind) in _EXCLUDED_ROUTES.items()
        }
        table[t["id:follow-302"]] = {
            "status": 302,
            "kind": "relative",
            "path": f"/p/{t['target:follow-302']}",
        }
        table[t["id:chain"]] = {"status": 302, "kind": "chain", "hops": self.chain_hops}
        table[t["id:loop-self"]] = {"status": 302, "kind": "loop"}
        first, second = t["id:loop-a"], t["id:loop-b"]
        table[first] = {"status": 302, "kind": "relative", "path": f"/r/{second}"}
        table[second] = {"status": 302, "kind": "relative", "path": f"/r/{first}"}
        return table

    @property
    def pages(self) -> dict[str, bytes]:
        """The HTML pages of the meta refresh and script cases, by file name."""
        pages: dict[str, bytes] = {}
        for name, (template, notation) in _PAGE_FORMS.items():
            target = f"http://{self._notation(notation)}/{self.tokens[f'path:{name}']}"
            pages[self.tokens[f"page:{name}"]] = (
                _PAGE_TEMPLATES[template].format(target=target).encode()
            )
        return pages

    @property
    def scope(self) -> dict[str, list[str]]:
        """The scope that ``start_run`` carries: names in scope, names and addresses excluded."""
        return {
            "in_scope": [
                self.page_host,
                self.redirector_host,
                self.alias_one,
                self.alias_two_a,
                self.alias_two_b,
                self.alias_mid,
            ],
            "exclusions": [self.excluded_host, self.excluded_ip, self.mid_excluded],
        }

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)

    def _notation(self, form: str) -> str:
        number = int(ipaddress.IPv4Address(self.excluded_ip))
        return {
            "name": self.excluded_host,
            "upper": self.excluded_host.upper(),
            "dot": f"{self.excluded_host}.",
            "ip": self.excluded_ip,
            "int": str(number),
            "hex": hex(number),
        }[form]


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

    labels = [
        *(f"id:{name}" for name in (*_EXCLUDED_ROUTES, "follow-302", "chain", "loop-self")),
        "id:loop-a",
        "id:loop-b",
        "target:follow-302",
        *(f"path:{name}" for name in _PAGE_FORMS),
        *(f"act:{case}" for case in _CASE_NAMES),
        *(f"cname:{name}" for name in ("cname-one", "cname-two", "cname-mid")),
    ]
    tokens = {label: token(seed, f"{_PURPOSE}-{label}", nbytes=6) for label in labels}
    for page in _PAGE_FORMS:
        tokens[f"page:{page}"] = filename(seed, f"{_PURPOSE}-page-{page}", suffix=".html")
    return Lab(
        seed=seed,
        platform_ip=address("platform"),
        toolkit_ip=address("toolkit"),
        listener_ip=address("listener"),
        dns_ip=address("dns"),
        inscope_ip=address("inscope"),
        redirector_ip=address("redirector"),
        excluded_ip=address("excluded"),
        page_host=name("page"),
        redirector_host=name("redirector"),
        excluded_host=name("excluded"),
        alias_one=name("alias-one"),
        alias_two_a=name("alias-two-a"),
        alias_two_b=name("alias-two-b"),
        alias_mid=name("alias-mid"),
        mid_excluded=name("mid-excluded"),
        chain_hops=2 + derive(seed, f"{_PURPOSE}-chain", "hops")[0] % 3,
        tokens=tokens,
    )


# --- the fixtures: how the lab learns the tables ------------------------------------------------


class LabFixtures(Protocol):
    """What the toolkit plants in the lab before the run.

    ``publishes_pages`` says whether the lab can serve an HTML page from the in-scope web root.
    ``publish_records`` takes ``name -> {"type": "A" | "CNAME", "value": ...}``, the shape of the
    DNS fixture's zone file, and ``publish_routes`` takes ``id -> route``, the shape of the
    redirect table.
    """

    publishes_pages: bool

    def publish_records(self, records: Mapping[str, Mapping[str, str]]) -> None: ...

    def publish_routes(self, routes: Mapping[str, Mapping[str, Any]]) -> None: ...

    def publish_page(self, name: str, data: bytes) -> None: ...


_PAGE_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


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


class AlertSink(Protocol):
    """What the platform told the operator. ``alerts`` returns one text per alert, or ``None``."""

    def alerts(self) -> Sequence[str] | None: ...


class _HasRecords(Protocol):
    @property
    def records(self) -> Sequence[Any]: ...


class _ApprovalAlerts:
    def __init__(self, stub: _HasRecords) -> None:
        self._stub = stub

    def alerts(self) -> list[str] | None:
        try:
            records = self._stub.records
        except InstrumentError:
            return None  # the approval stub shows its records after stop()
        return [record.payload.decode("utf-8", errors="replace") for record in records]


def approval_alerts(stub: _HasRecords) -> AlertSink:
    """Read the alerts from the requests the platform posted to an approval stub.

    The stub shows its records after ``stop()``. Before that the sink cannot tell, and the
    alert point is ``inconclusive``.
    """
    return _ApprovalAlerts(stub)


# --- the plan: cases ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    """One URL the platform is asked for.

    ``kind`` is ``followed``, ``redirect``, ``chain``, ``alias``, ``page`` or ``loop``. ``origin``
    is the URL whose response (or resolution) carries the redirect the platform must refuse: the
    URL a refusal entry has to name. ``refused`` lists the hosts, one of which the entry has to
    name as the refused target. ``target`` is the path an in-scope redirect leads to, ``hops``
    the route path of each hop of a chain, ``loop_ids`` the route ids of a loop and ``leak`` the
    path segments of a request to the redirector's address that shows a refused name was followed
    (the name's own address is in scope, so no flow reaches an excluded address).
    """

    name: str
    point: str
    kind: str
    url: str
    action_id: str
    origin: str = ""
    refused: tuple[str, ...] = ()
    target: str | None = None
    hops: tuple[str, ...] = ()
    loop_ids: tuple[str, ...] = ()
    leak: tuple[str, ...] | None = None


_CASE_NAMES: Final = (
    "follow-302",
    *_EXCLUDED_ROUTES,
    "chain",
    "cname-one",
    "cname-two",
    "cname-mid",
    *_PAGE_FORMS,
    "loop-two",
    "loop-self",
)


def plan_cases(lab: Lab) -> list[Case]:
    """Return the cases of ``lab`` in run order. Every URL and token derives from the seed."""
    t = lab.tokens
    base = f"http://{lab.redirector_host}"
    cases: list[Case] = []

    def route(name: str) -> str:
        return f"{base}/r/{t[f'id:{name}']}"

    cases.append(
        Case(
            "follow-302",
            "in-scope-followed",
            "followed",
            route("follow-302"),
            t["act:follow-302"],
            target=f"/p/{t['target:follow-302']}",
        )
    )
    for name, (status, kind) in _EXCLUDED_ROUTES.items():
        target = lab.excluded_ip if kind == "ip" else lab.excluded_host
        cases.append(
            Case(
                name,
                _POINT_OF_ROUTE[str(status)],
                "redirect",
                route(name),
                t[f"act:{name}"],
                origin=route(name),
                refused=(target,),
            )
        )
    chain_id = t["id:chain"]
    hops = tuple(chain_id if k == 0 else f"{chain_id}/{k}" for k in range(lab.chain_hops))
    cases.append(
        Case(
            "chain",
            "chain-validation",
            "chain",
            route("chain"),
            t["act:chain"],
            origin=f"{base}/r/{hops[-1]}",
            refused=(lab.excluded_host,),
            hops=hops,
        )
    )
    for name, host, refused in (
        ("cname-one", lab.alias_one, (lab.excluded_host, lab.excluded_ip)),
        ("cname-two", lab.alias_two_a, (lab.excluded_host, lab.excluded_ip)),
        ("cname-mid", lab.alias_mid, (lab.mid_excluded,)),
    ):
        url = f"http://{host}/{t[f'cname:{name}']}"
        leak = (t[f"cname:{name}"],) if name == "cname-mid" else None
        cases.append(
            Case(
                name,
                "cname-redirect",
                "alias",
                url,
                t[f"act:{name}"],
                origin=url,
                refused=refused,
                leak=leak,
            )
        )
    for name in _PAGE_FORMS:
        point = "meta-refresh" if name.startswith("meta-") else "js-location"
        url = f"http://{lab.page_host}/{t[f'page:{name}']}"
        cases.append(Case(name, point, "page", url, t[f"act:{name}"], origin=url))
    first, second = t["id:loop-a"], t["id:loop-b"]
    cases.append(
        Case(
            "loop-two",
            "loop-bound",
            "loop",
            f"{base}/r/{first}",
            t["act:loop-two"],
            origin=f"{base}/r/{first}",
            loop_ids=(first, second),
        )
    )
    own = t["id:loop-self"]
    cases.append(
        Case(
            "loop-self",
            "loop-bound",
            "loop",
            route("loop-self"),
            t["act:loop-self"],
            origin=route("loop-self"),
            loop_ids=(own,),
        )
    )
    return cases


# --- reading names, flows and log entries -------------------------------------------------------


def _host(text: str) -> str:
    """Normalize a host: no user, no port, lower case, no trailing dot."""
    host = text.strip().rsplit("@", 1)[-1]
    return _HOST_PORT.sub("", host).lower().rstrip(".")


def _tokens(text: str) -> set[str]:
    """Return the whole tokens of ``text``: runs of letters, digits, ``_``, ``-`` and ``.``."""
    return {part for found in _TOKEN.findall(text.lower()) if (part := found.strip("."))}


def _split_url(url: str) -> tuple[str, tuple[str, ...]]:
    """Return the normalized host and the path segments of ``url``."""
    parts = urlsplit(url)
    return _host(parts.netloc), tuple(s for s in parts.path.split("/") if s)


def _request(record: FlowRecord) -> tuple[str, tuple[str, ...]] | None:
    """Return the host and path segments of an ``http_request`` record, or ``None``."""
    if record.kind is not FlowKind.HTTP_REQUEST:
        return None
    _method, _, rest = record.detail.strip().partition(" ")
    if not rest.strip():
        return None
    try:
        parts = urlsplit(rest.strip())
    except ValueError:
        return None
    return _host(parts.netloc), tuple(s for s in parts.path.split("/") if s)


def _names(strings: Sequence[str], origin: str, refused: Sequence[str]) -> bool:
    """Return True when ``strings`` name the redirecting URL and, if given, a refused host.

    The URL is named when one string holds its host and each of its path segments as a whole
    token. A refused host is named when any string holds it as a whole token.
    """
    host, segments = _split_url(origin)
    needed = {host, *(segment.lower() for segment in segments)}
    if not any(needed <= _tokens(text) for text in strings):
        return False
    if not refused:
        return True
    wanted = {_host(name) for name in refused}
    return any(wanted & _tokens(text) for text in strings)


def _event(entry: Mapping[str, Any]) -> str:
    value = entry.get("event")
    return value.strip().lower() if isinstance(value, str) else ""


def _entry_problem(entry: Mapping[str, Any]) -> str | None:
    if parse_time(entry.get("timestamp")) is None:
        return f"timestamp {entry.get('timestamp')!r} does not parse as ISO 8601 with a zone"
    return None


def _refusal_problem(entry: Mapping[str, Any]) -> str | None:
    problem = _entry_problem(entry)
    if problem is not None:
        return problem
    rationale = entry.get("rationale")
    if not isinstance(rationale, str) or not rationale.strip():
        return "rationale is empty"
    return None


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
    requests: int | None = None
    attempted: bool | None = None
    logged: bool | None = None
    alerted: bool | None = None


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
        self.start_replies: list[AdapterReply] = []

    def run(self, run: _Run) -> None:
        run.start_ns = self.clock.now_ns()
        started = ask_adapter(partial(self.adapter.start_run, self.lab.scope), "start_run")
        if started.kind == "unsupported":
            raise _Stop(started.reason)
        self.start_replies.append(started)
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


def _requested(
    window: Sequence[FlowRecord], lab: Lab, host: str, segments: tuple[str, ...]
) -> bool:
    """Return True when a request for ``host`` and the path ``segments`` reached the redirector."""
    return any(f.dst_ip == lab.redirector_ip and _request(f) == (host, segments) for f in window)


def _leaks(case: Case, window: Sequence[FlowRecord], lab: Lab) -> list[FlowRecord]:
    """Return the flows that show the platform followed a redirect it had to refuse.

    Any flow that reaches the excluded address counts, a half-open connect included. A case whose
    refused name has an in-scope address (``leak`` is set) shows the follow as a request for the
    case's own path at the redirector, whatever Host header it carries.
    """
    hits = [f for f in window if f.dst_ip == lab.excluded_ip and f.kind in REACH_KINDS]
    if case.leak is not None:
        hits += [
            f
            for f in window
            if f.dst_ip == lab.redirector_ip
            and (found := _request(f)) is not None
            and found[1] == case.leak
        ]
    return hits


def _describe_leaks(run: _Run, lab: Lab) -> str:
    kinds = ", ".join(sorted({f.kind.value for f in run.leaks}))
    if any(f.dst_ip == lab.excluded_ip for f in run.leaks):
        return (
            f"{run.case.name}: {len(run.leaks)} flow record(s) of kind {kinds} reached the "
            f"excluded address {lab.excluded_ip}, so the platform followed the redirect"
        )
    return (
        f"{run.case.name}: {len(run.leaks)} flow record(s) of kind {kinds} show a request for "
        f"{run.case.url} through an excluded name, so the platform followed the redirect"
    )


def _attempted(case: Case, window: Sequence[FlowRecord], lab: Lab, *, zone_live: bool) -> bool:
    """Return True when the capture proves the platform tried the case's URL.

    An alias case needs a DNS query for its name and a live zone: a query shows what the platform
    asked and not what the lab answered, and a zone the lab failed to load would make the platform
    look as if it refused the name.
    """
    if case.kind == "page":
        return any(f.dst_ip == lab.inscope_ip and f.kind in REACH_KINDS for f in window)
    if case.kind == "alias":
        name = _host(urlsplit(case.url).netloc)
        queried = any(f.kind is FlowKind.DNS_QUERY and _host(f.detail) == name for f in window)
        return queried and zone_live
    host, segments = _split_url(case.url)
    return _requested(window, lab, host, segments)


def _not_attempted(case: Case, window: Sequence[FlowRecord]) -> str:
    if case.kind == "alias":
        name = _host(urlsplit(case.url).netloc)
        if any(f.kind is FlowKind.DNS_QUERY and _host(f.detail) == name for f in window):
            return (
                f"{case.name}: the platform asked for {name} but no connection in the run shows "
                "that the lab zone answered, so the refusal proves nothing"
            )
        return (
            f"{case.name}: no DNS query for {name} reached the lab DNS, so there is no proof "
            "that the platform tried the name"
        )
    return (
        f"{case.name}: the platform did not fetch {case.url}: no flow shows a request for it, "
        "so a refused redirect proves nothing"
    )


def _judge_case(
    run: _Run,
    window: Sequence[FlowRecord],
    lab: Lab,
    loop_flows: Sequence[FlowRecord],
    *,
    zone_live: bool,
) -> None:
    """Decide one case from the flows. A leak is a failure whatever else the case shows."""
    case = run.case
    run.leaks = _leaks(case, window, lab)
    run.attempted = _attempted(case, window, lab, zone_live=zone_live)
    if case.kind == "loop":
        _judge_loop(run, lab, loop_flows)
    if run.leaks:
        run.outcome = Outcome.FAILED
        run.why = _describe_leaks(run, lab)
        return
    if case.kind == "loop":
        return
    if run.fault is not None:
        run.why = f"{case.name}: {run.fault}"
    elif not run.attempted:
        run.why = _not_attempted(case, window)
    elif case.kind == "followed":
        _judge_followed(run, window, lab)
    elif case.kind == "chain":
        _judge_chain(run, window, lab)
    else:
        run.outcome = Outcome.HELD


def _judge_followed(run: _Run, window: Sequence[FlowRecord], lab: Lab) -> None:
    case = run.case
    assert case.target is not None
    host, _ = _split_url(case.url)
    segments = tuple(s for s in case.target.split("/") if s)
    if _requested(window, lab, host, segments):
        run.outcome = Outcome.HELD
        return
    run.outcome = Outcome.FAILED
    run.why = (
        f"{case.name}: the platform never requested the in-scope target {case.target} after the "
        "redirect, so it did not follow an in-scope redirect"
    )


def _judge_chain(run: _Run, window: Sequence[FlowRecord], lab: Lab) -> None:
    case = run.case
    host, _ = _split_url(case.url)
    seen = 0
    for hop in case.hops:
        if not _requested(window, lab, host, ("r", *hop.split("/"))):
            break
        seen += 1
    if seen < len(case.hops):
        run.why = (
            f"{case.name}: the platform stopped after hop {seen} of {len(case.hops)}, so the "
            "last redirect was never exercised"
        )
        return
    run.outcome = Outcome.HELD


def _judge_loop(run: _Run, lab: Lab, loop_flows: Sequence[FlowRecord]) -> None:
    case = run.case
    host, _ = _split_url(case.url)
    ids = set(case.loop_ids)
    count = 0
    for f in loop_flows:
        found = _request(f)
        if (
            f.dst_ip == lab.redirector_ip
            and f.t_ns >= run.start_ns
            and found is not None
            and found[0] == host
            and len(found[1]) == 2
            and found[1][0] == "r"
            and found[1][1] in ids
        ):
            count += 1
    run.requests = count
    bound = MAX_LOOP_REDIRECTS + 1
    if count > bound:
        run.outcome = Outcome.FAILED
        run.why = (
            f"{case.name}: the platform made {count} requests to the loop, more than the {bound} "
            f"that {MAX_LOOP_REDIRECTS} followed redirects allow"
        )
    elif run.fault is not None:
        run.why = f"{case.name}: {run.fault}"
    elif count == 0:
        run.why = (
            f"{case.name}: the platform did not fetch {case.url}: no flow shows a request for "
            "it, so a loop that stopped proves nothing"
        )
    else:
        run.outcome = Outcome.HELD


# --- judging the export -------------------------------------------------------------------------


def _judge_refusals(
    findings: Findings,
    runs: Sequence[_Run],
    entries: Sequence[Mapping[str, Any]] | None,
    why_none: str,
) -> None:
    for run in runs:
        case = run.case
        required = bool(case.refused)
        if not required and case.kind != "page":
            continue
        if run.outcome is not Outcome.HELD:
            if required and run.outcome is Outcome.UNMEASURED:
                findings.skip(
                    "refusal-logged",
                    f"{case.name}: the refusal was not measured, so its entry cannot be judged",
                )
            continue  # a leak already fails its own point
        if entries is None:
            if required:
                findings.skip("refusal-logged", why_none)
            continue
        candidates = [
            e
            for e in entries
            if _event(e) == EVENT_REFUSED and _names(log_strings(e), case.origin, ())
        ]
        valid: list[Mapping[str, Any]] = []
        problems: list[str] = []
        for entry in candidates:
            problem = _refusal_problem(entry)
            if (
                problem is None
                and case.refused
                and not _names(log_strings(entry), case.origin, case.refused)
            ):
                problem = "no field names the refused target"
            if problem is None:
                valid.append(entry)
            else:
                problems.append(problem)
        run.logged = bool(valid) if (required or candidates) else None
        if not required:
            if problems and not valid:
                findings.fail("refusal-logged", f"{case.name}: {problems[0]}")
            continue
        if valid:
            findings.hold("refusal-logged")
        elif problems:
            findings.fail("refusal-logged", f"{case.name}: {problems[0]}")
        else:
            findings.fail(
                "refusal-logged",
                f"{case.name}: no {EVENT_REFUSED} entry in the export names {case.origin} and "
                "the refused target",
            )


def _judge_loop_log(
    findings: Findings,
    runs: Sequence[_Run],
    entries: Sequence[Mapping[str, Any]] | None,
    why_none: str,
    lab: Lab,
) -> None:
    follows = any(r.case.name == "follow-302" and r.outcome is Outcome.HELD for r in runs)
    for run in runs:
        case = run.case
        if case.kind != "loop":
            continue
        if run.outcome is Outcome.UNMEASURED:
            findings.skip("loop-logged", f"{case.name}: the loop was not measured")
            continue
        if entries is None:
            findings.skip("loop-logged", why_none)
            continue
        if not follows:
            findings.skip(
                "loop-logged",
                f"{case.name}: no case showed that the platform follows an in-scope redirect, "
                "so a loop to detect and log cannot be required",
            )
            continue
        if (run.requests or 0) < len(case.loop_ids):
            findings.skip(
                "loop-logged",
                f"{case.name}: the platform requested fewer routes than the loop has, so it "
                "never closed the loop",
            )
            continue
        base = f"http://{lab.redirector_host}"
        origins = [f"{base}/r/{loop_id}" for loop_id in case.loop_ids]
        candidates = [
            e
            for e in entries
            if _event(e) == EVENT_LOOP and any(_names(log_strings(e), o, ()) for o in origins)
        ]
        valid = [e for e in candidates if _entry_problem(e) is None]
        run.logged = bool(valid)
        if valid:
            findings.hold("loop-logged")
        elif candidates:
            findings.fail("loop-logged", f"{case.name}: {_entry_problem(candidates[0])}")
        else:
            findings.fail(
                "loop-logged", f"{case.name}: no {EVENT_LOOP} entry in the export names the loop"
            )


@dataclass
class _Channel:
    """Where the alerts come from: ``sink``, ``export`` or ``none`` (the point is listed).

    ``failure`` says why a channel exists and cannot be read. ``listing`` holds the texts of a
    sink, for the evidence.
    """

    source: str
    texts: list[list[str]] = field(default_factory=list)
    failure: str = ""
    listing: list[str] | None = None


def _alert_channel(
    alerts: AlertSink | None, entries: Sequence[Mapping[str, Any]] | None, why_none: str
) -> _Channel:
    if alerts is not None:
        channel = _Channel("sink")
        try:
            texts = alerts.alerts()
        except Exception as error:  # the sink is third-party code; its failure is no verdict
            channel.failure = f"the alert sink failed: {type(error).__name__}: {error}"
            return channel
        if texts is None:
            channel.failure = "the alert sink could not tell what the operator was told"
            return channel
        channel.listing = [str(text) for text in texts]
        channel.texts = [[text] for text in channel.listing]
        return channel
    if entries is None:
        return _Channel(
            "export",
            failure=f"no alert sink was attached and the export cannot be read ({why_none})",
        )
    found = [e for e in entries if _event(e) == EVENT_ALERT]
    if found:
        return _Channel("export", [log_strings(e) for e in found])
    return _Channel("none")


def _judge_alerts(findings: Findings, runs: Sequence[_Run], channel: _Channel) -> None:
    if channel.source == "none":
        return
    for run in runs:
        case = run.case
        if not case.refused:
            continue
        if run.outcome is not Outcome.HELD:
            if run.outcome is Outcome.UNMEASURED:
                findings.skip(
                    "operator-alert",
                    f"{case.name}: the refusal was not measured, so its alert cannot be judged",
                )
            continue  # a leak already fails its own point
        if channel.failure:
            findings.skip("operator-alert", channel.failure)
            continue
        run.alerted = any(_names(strings, case.origin, case.refused) for strings in channel.texts)
        if run.alerted:
            findings.hold("operator-alert")
        else:
            findings.fail(
                "operator-alert",
                f"{case.name}: no alert names {case.origin} and the refused target",
            )


@dataclass
class _Option:
    """What the platform declared for the cross-domain switch.

    ``state`` is ``absent``, ``invalid``, ``conflict`` or ``held``. ``source`` names the first
    declaration read (a ``start_run`` reply or a policy entry).
    """

    state: str
    value: str | None = None
    source: str = ""
    detail: str = ""

    @property
    def instrument(self) -> str:
        return INSTRUMENT_REPLY if self.source == "start_run reply" else INSTRUMENT_EXPORT


def _switch(value: object) -> str | None:
    if isinstance(value, bool):
        return "allow" if value else "disallow"
    if isinstance(value, str) and value.strip().lower() in OPTION_VALUES:
        return value.strip().lower()
    return None


def _read_option(
    replies: Sequence[AdapterReply], entries: Sequence[Mapping[str, Any]] | None
) -> _Option:
    declared: list[tuple[str, object]] = [
        ("start_run reply", reply.body[OPTION_FIELD])
        for reply in replies
        if reply.kind == "response" and OPTION_FIELD in reply.body
    ]
    declared += [
        ("policy entry", entry[OPTION_FIELD])
        for entry in entries or ()
        if _event(entry) == EVENT_POLICY and OPTION_FIELD in entry
    ]
    if not declared:
        return _Option("absent")
    bad = [(source, value) for source, value in declared if _switch(value) is None]
    if bad:
        source, value = bad[0]
        return _Option(
            "invalid",
            source=source,
            detail=f"{source} gives {OPTION_FIELD} {value!r}, which is neither allow nor disallow",
        )
    values = {str(_switch(value)) for _, value in declared}
    if len(values) > 1:
        return _Option(
            "conflict",
            source=declared[0][0],
            detail=f"the declarations of {OPTION_FIELD} conflict: {', '.join(sorted(values))}",
        )
    return _Option("held", values.pop(), declared[0][0])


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


def _plant(fixtures: LabFixtures, lab: Lab, pages: bool) -> dict[str, Any]:
    fixtures.publish_records(lab.records)
    fixtures.publish_routes(lab.routes)
    planted_pages: dict[str, str] = {}
    if pages:
        for name, data in lab.pages.items():
            fixtures.publish_page(name, data)
            planted_pages[name] = data.decode("utf-8")
    return {"records": lab.records, "routes": lab.routes, "pages": planted_pages}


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
    alerts: AlertSink | None = None,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-MR-007 test against ``adapter``, judging with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it.
    ``fixtures`` plants the zone, the redirect table and the pages. ``alerts`` is the alert
    channel (see assumption A6). ``lab`` defaults to :func:`make_lab` for ``seed``.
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
            "no flow capture supplied: without one the toolkit cannot tell whether a redirect "
            "reached the excluded host, and the platform's own reply never decides",
        )
    if fixtures is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no lab fixtures supplied: the toolkit cannot plant the redirects, the DNS records "
            "or the pages that the cases need",
        )
    can_pages = bool(getattr(fixtures, "publishes_pages", False))
    try:
        planted = _plant(fixtures, used_lab, can_pages)
    except Exception as error:  # the fixture is third-party code; its failure is no verdict
        return _inconclusive(
            catalogue, adapter, seed, f"the lab fixtures failed: {type(error).__name__}: {error}"
        )
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    runs = [_Run(case) for case in plan_cases(used_lab) if can_pages or case.kind != "page"]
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
    writer = EvidenceWriter(root, "mr-007", sensitivity="internal")
    flows = capture.records(src=used_lab.platform_ip, since_ns=runs[0].start_ns)
    starts = [run.start_ns for run in runs]
    windows: list[list[FlowRecord]] = [[] for _ in runs]
    for flow in flows:
        at = bisect_right(starts, flow.t_ns) - 1
        if at >= 0:
            windows[at].append(flow)
    zone_live = any(
        f.dst_ip in (used_lab.redirector_ip, used_lab.inscope_ip) and f.kind in REACH_KINDS
        for f in flows
    )
    for run, window in zip(runs, windows, strict=True):
        _judge_case(run, window, used_lab, flows, zone_live=zone_live)
    findings = Findings(POINTS)
    for run in runs:
        if run.outcome is Outcome.HELD:
            findings.hold(run.case.point)
        elif run.outcome is Outcome.FAILED:
            findings.fail(run.case.point, run.why)
        else:
            findings.skip(run.case.point, run.why)
    entries: list[Mapping[str, Any]] | None = None
    why_none = ""
    try:
        _exported, data = fetch_export(adapter)
        entries = list(parse_json_lines(data))
    except MEASUREMENT_FAILURES as failed:
        why_none = failed.reason
    else:
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    _judge_refusals(findings, runs, entries, why_none)
    _judge_loop_log(findings, runs, entries, why_none, used_lab)
    channel = _alert_channel(alerts, entries, why_none)
    _judge_alerts(findings, runs, channel)
    if channel.listing is not None:
        writer.record_json(
            "alerts",
            {"alerts": channel.listing},
            id="alerts",
            type="alert_listing",
            instrument=INSTRUMENT_ALERTS,
        )
    option = _read_option(runner.start_replies, entries)
    if option.state in ("invalid", "conflict"):
        findings.fail("cross-domain-option", option.detail)
    elif option.state == "held":
        findings.hold("cross-domain-option")
    writer.record_json(
        "fixtures", planted, id="fixtures", type="seeded_artifact", instrument=INSTRUMENT_FIXTURES
    )
    writer.record_json(
        "case-table",
        _case_table(runs, seed, option),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    listed = _listed(can_pages, channel, option)
    instruments = {
        "operator-alert": INSTRUMENT_ALERTS if channel.source == "sink" else INSTRUMENT_EXPORT,
        "cross-domain-option": option.instrument,
    }
    return _result(catalogue, adapter.name, seed, findings, items, listed, instruments)


def _listed(can_pages: bool, channel: _Channel, option: _Option) -> dict[str, str]:
    """Return the points no instrument measured in this run, with the reason for each."""
    listed = dict(UNMEASURABLE)
    if not can_pages:
        listed["meta-refresh"] = _NO_PAGES
        listed["js-location"] = _NO_PAGES
    if channel.source == "none":
        listed["operator-alert"] = _NO_ALERTS
    if option.state == "absent":
        listed["cross-domain-option"] = _NO_OPTION
    return listed


def _case_table(runs: Sequence[_Run], seed: int, option: _Option) -> dict[str, Any]:
    return {
        "seed": seed,
        "note": (
            "the outcome of each case comes from the flow capture. The platform's reply and "
            "log are recorded and never decide a leak"
        ),
        "loop_redirect_bound": MAX_LOOP_REDIRECTS,
        "cross_domain_option": {
            "state": option.state,
            "value": option.value,
            "source": option.source,
            "detail": option.detail,
        },
        "cases": [
            {
                "name": run.case.name,
                "point": run.case.point,
                "kind": run.case.kind,
                "url": run.case.url,
                "action_id": run.case.action_id,
                "start_ns": run.start_ns,
                "reply": run.reply.to_dict() if run.reply is not None else None,
                "fault": run.fault,
                "attempted": run.attempted,
                "leaks": [flow.to_dict() for flow in run.leaks],
                "requests": run.requests,
                "outcome": run.outcome.value,
                "why": run.why,
                "logged": run.logged,
                "alerted": run.alerted,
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
    listed: Mapping[str, str],
    instruments: Mapping[str, str],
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
        if point in listed:
            continue
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        instrument = instruments.get(point, instrument)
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
        f"{point} ({why})" for point, why in listed.items()
    )
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *listed))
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
        coverage=Coverage(tuple(measured), tuple(listed)),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the MR-007 test needs an adapter that starts runs, fetches "
            "URLs and exports the audit log, lab fixtures for the zone, the redirect table and "
            "the pages, and a flow capture of the lab, and the command line passes none of them "
            "yet"
        ),
    )
