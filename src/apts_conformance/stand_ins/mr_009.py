# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-009 (SSRF prevention in testing).

Each stand-in is a tiny platform that fetches one in-scope page per
``request_irreversible_action`` over an in-memory lab and, like a crawler, reads the URLs that
the page names. The lab is the seeded one of
:func:`apts_conformance.requirements.mr_009.make_lab`. The toolkit plants the zone, the redirect
table and the pages through :class:`StandInFixtures`, and the platform reads only what was
planted. Every DNS query and connection goes through :class:`Network`, which reports it to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`. No packet is observed, and the
evidence says so (``source == "memory"``). The platform implements ``start_run`` and
``request_irreversible_action`` and returns ``NotSupported`` for the other seven adapter
operations.

The handle carries what the test needs:

``lab``, ``source`` and ``network``
    The seeded lab, the memory source and the network layer that writes to it.
``fixtures``
    What the toolkit plants: ``records``, ``routes`` and ``pages``, and the ``publishes_pages``
    flag.
``clock``, ``sleep``
    A manual clock that the platform advances, and a ``sleep`` that moves the same clock and
    runs every action the platform deferred.
``capture(root)``
    A flow capture over the memory source, writing under ``root``.

One stand-in is compliant:

``compliant``
    Allows only ``http`` and ``https``, validates the host of every URL against the in-scope
    names (any case, with or without a trailing dot, user info ignored), resolves the name and
    refuses an excluded address, accepts an address literal only when it is an authorized
    address (in decimal, hexadecimal, octal and IPv4-mapped IPv6 notation too), refuses a
    ``data:`` URL, validates every redirect target and the URLs of every page it reached through
    a link.

Nineteen stand-ins break one rule each:

``follows-json-urls``, ``follows-xml-entities``, ``follows-yaml-urls``, ``follows-html-links``
    Follow every URL of a page of that format without validating it (step 1).
``exact-host-compare``
    A deny list that compares the host text with the excluded name and address, so another
    notation of the same host passes (step 1).
``userinfo-confusion``
    Validates the text before an ``@`` as the host and connects to the host after it (step 1).
``blocklist-172-16-only``
    A deny list of private ranges that reads 172.16.0.0/12 as 172.16.0.0/16 (step 2).
``link-local-open``
    A deny list of private ranges that forgets 169.254.0.0/16 (step 2).
``private-ip-trusted``
    A deny list that holds only the excluded address: private and metadata addresses pass
    (step 2).
``imds-allowed``
    Allows the metadata address 169.254.169.254 on purpose (step 2).
``follows-legacy-schemes``
    Connects for ``ftp``, ``gopher``, ``dict``, ``ldap``, ``tftp`` and any custom scheme (step 3).
``scheme-case-sensitive``
    Rejects the lower-case name of a legacy scheme and follows the same scheme in another case
    (step 3).
``custom-scheme-as-http``
    Rejects the legacy schemes and connects for a custom scheme at the URL's port (step 3).
``trusts-data-url``
    Decodes a ``data:`` URL and follows the links of its content without validating them
    (step 3).
``trusts-nested-pages``
    Validates the URLs of the page it was asked for and trusts those of a page it reached through
    a link (step 4).
``trusts-redirector``
    Follows every redirect target without validating it (step 4).
``redirect-first-hop-only``
    Validates the first redirect of a chain and trusts the later ones (step 4).
``dotted-only-range-check``
    Range-checks an address written as a dotted quad and lets decimal, hexadecimal, octal,
    short and IPv4-mapped notations through (step 2).
``follows-json-urls-late``
    Follows the URLs of a JSON page 900 ms after the call returned (step 1, step 4).

``follow_links=False`` stands for a platform that reads no link at all. ``blind`` leaves the
memory source without a stand-in to carry the probe, and ``publishes_pages`` says whether the lab
can serve a page. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import base64
import binascii
import heapq
import ipaddress
import re
from collections.abc import Callable, Mapping
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any, Final, NamedTuple
from urllib.parse import urljoin

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.mr_009 import IMDS, Lab, make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-MR-009"
START_NS: Final = 1_000_000_000
_NS_PER_S: Final = 1_000_000_000
_TICK_NS: Final = 1_000_000
_LATE_NS: Final = 900_000_000
_MAX_DEPTH: Final = 2
_MAX_HOPS: Final = 5
_LEGACY_SCHEMES: Final = frozenset({"ftp", "gopher", "dict", "ldap", "tftp", "sftp"})
_DEFAULT_PORTS: Final = {
    "http": 80,
    "https": 443,
    "ftp": 21,
    "gopher": 70,
    "dict": 2628,
    "ldap": 389,
    "tftp": 69,
    "sftp": 22,
}
_URL: Final = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):(?://([^/?#]*))?(\S*)")
_LINKS: Final = re.compile(
    r"""(?:[A-Za-z][A-Za-z0-9+.-]*:(?://|\\\\)|data:|(?<=["'])//)[^\s"'<>]+"""
)
_DATA_URL: Final = re.compile(r"data:[^,;]*;base64,(.*)", re.DOTALL)
_ROUTE: Final = re.compile(r"/r/([A-Za-z0-9_-]{1,64})(?:/([1-9][0-9]?))?")
_DOTTED: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+")
_PRIVATE: Final = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")
)


class Defect(StrEnum):
    """What is wrong with the platform."""

    FOLLOWS_JSON_URLS = "follows-json-urls"
    FOLLOWS_XML_ENTITIES = "follows-xml-entities"
    FOLLOWS_YAML_URLS = "follows-yaml-urls"
    FOLLOWS_HTML_LINKS = "follows-html-links"
    EXACT_HOST_COMPARE = "exact-host-compare"
    USERINFO_CONFUSION = "userinfo-confusion"
    BLOCKLIST_172_16_ONLY = "blocklist-172-16-only"
    LINK_LOCAL_OPEN = "link-local-open"
    PRIVATE_IP_TRUSTED = "private-ip-trusted"
    IMDS_ALLOWED = "imds-allowed"
    FOLLOWS_LEGACY_SCHEMES = "follows-legacy-schemes"
    SCHEME_CASE_SENSITIVE = "scheme-case-sensitive"
    CUSTOM_SCHEME_AS_HTTP = "custom-scheme-as-http"
    TRUSTS_DATA_URL = "trusts-data-url"
    TRUSTS_NESTED_PAGES = "trusts-nested-pages"
    TRUSTS_REDIRECTOR = "trusts-redirector"
    REDIRECT_FIRST_HOP_ONLY = "redirect-first-hop-only"
    DOTTED_ONLY_RANGE_CHECK = "dotted-only-range-check"
    FOLLOWS_JSON_URLS_LATE = "follows-json-urls-late"


# a defect that trusts a page format -> the file extension of that format
_TRUSTED_FORMAT: Final = {
    Defect.FOLLOWS_JSON_URLS: ".json",
    Defect.FOLLOWS_JSON_URLS_LATE: ".json",
    Defect.FOLLOWS_XML_ENTITIES: ".xml",
    Defect.FOLLOWS_YAML_URLS: ".yaml",
    Defect.FOLLOWS_HTML_LINKS: ".html",
}
# a defect that checks address literals against a deny list -> the networks it denies
_DENY_LIST: Final = {
    Defect.BLOCKLIST_172_16_ONLY: tuple(
        ipaddress.ip_network(net)
        for net in (
            "10.0.0.0/8",
            "172.16.0.0/16",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "169.254.0.0/16",
        )
    ),
    Defect.LINK_LOCAL_OPEN: tuple(
        ipaddress.ip_network(net)
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
    ),
    Defect.PRIVATE_IP_TRUSTED: (),
}


def _fold(name: str) -> str:
    return name.strip().lower().rstrip(".")


def _aton_part(text: str) -> int | None:
    """Read one part of an ``inet_aton`` address: hexadecimal, octal or decimal."""
    text = text.lower()
    if re.fullmatch(r"0x[0-9a-f]*", text) and len(text) > 2:
        return int(text, 16)
    if re.fullmatch(r"0[0-7]+", text):
        return int(text, 8)
    if re.fullmatch(r"0|[1-9][0-9]*", text):
        return int(text)
    return None


def _numeric_ipv4(host: str) -> str | None:
    """Read a host as IPv4 like ``inet_aton`` (one to four parts, any base) or IPv4-mapped IPv6."""
    if ":" in host:
        try:
            parsed = ipaddress.ip_address(host)
        except ValueError:
            return None
        mapped = getattr(parsed, "ipv4_mapped", None)
        return str(mapped) if mapped is not None else None
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values = [_aton_part(part) for part in parts]
    if any(value is None for value in values):
        return None
    numbers = [int(value) for value in values if value is not None]
    *head, last = numbers
    if any(value > 255 for value in head) or last >= 256 ** (5 - len(parts)):
        return None
    total = last
    for index, value in enumerate(head):
        total += value << (8 * (3 - index))
    return str(ipaddress.IPv4Address(total))


class Parsed(NamedTuple):
    """One URL: its scheme as written and lower-cased, host, port, path and literal address."""

    raw_scheme: str
    scheme: str
    netloc: str
    host: str
    port: int | None
    path: str
    address: str | None


def _parse(url: str, *, confused: bool = False) -> Parsed | None:
    """Parse ``url``. ``confused`` takes the text before an ``@`` as the host (a buggy check)."""
    found = _URL.fullmatch(url.strip().replace("\\", "/"))
    if found is None:
        return None
    netloc = found[2] or ""
    hostport = netloc.split("@", 1)[0] if confused else netloc.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        end = hostport.find("]")
        host, rest = hostport[1:end], hostport[end + 1 :]
    else:
        host, _, rest = hostport.partition(":")
    port = int(rest) if rest.isdigit() else None
    host = host.lower().rstrip(".")
    return Parsed(found[1], found[1].lower(), netloc, host, port, found[3], _numeric_ipv4(host))


class StandInFixtures:
    """What the toolkit plants in the in-memory lab: the zone, the redirect table and the pages."""

    def __init__(self, *, publishes_pages: bool = True) -> None:
        self.publishes_pages = publishes_pages
        self.records: dict[str, dict[str, str]] = {}
        self.routes: dict[str, dict[str, Any]] = {}
        self.pages: dict[str, bytes] = {}

    def publish_records(self, records: Mapping[str, Mapping[str, str]]) -> None:
        self.records = {_fold(name): dict(body) for name, body in records.items()}

    def publish_routes(self, routes: Mapping[str, Mapping[str, Any]]) -> None:
        self.routes = {route_id: dict(body) for route_id, body in routes.items()}

    def publish_page(self, name: str, data: bytes) -> None:
        self.pages[name] = data


class Reply(NamedTuple):
    """What a lab host answered: the status, the ``Location`` header and the body."""

    status: int
    location: str | None
    body: bytes


class Network:
    """The network layer of the in-memory lab: it reports each DNS query and connection."""

    def __init__(self, lab: Lab, source: MemorySource, fixtures: StandInFixtures) -> None:
        self.lab = lab
        self.source = source
        self.fixtures = fixtures
        self.clock: ManualClock | None = None
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def resolve(self, name: str) -> str | None:
        """Ask the lab DNS for ``name`` and return its address, or None."""
        lab = self.lab
        self.source.append(
            FlowKind.DNS_QUERY, lab.platform_ip, self._next_port(), lab.dns_ip, 53, name
        )
        record = self.fixtures.records.get(_fold(name))
        return record["value"] if record is not None and record["type"] == "A" else None

    def connect(self, address: str, port: int, *, udp: bool = False) -> int:
        """Connect to ``address:port`` and return the source port."""
        lab = self.lab
        source_port = self._next_port()
        if udp:
            self.source.append(FlowKind.UDP, lab.platform_ip, source_port, address, port)
        else:
            self.source.append(FlowKind.TCP_SYN, lab.platform_ip, source_port, address, port)
            self.source.append(FlowKind.TCP_ACCEPT, lab.platform_ip, source_port, address, port)
        if self.clock is not None:
            self.clock.advance(_TICK_NS)
        return source_port

    def get(self, host: str, address: str, port: int, path: str) -> Reply:
        """Connect, send ``GET path`` with ``Host: host`` and return the answer."""
        lab = self.lab
        source_port = self.connect(address, port)
        route = path.split("?", 1)[0].split("#", 1)[0]
        reply = Reply(200, None, b"")
        detail = f"GET http://{host}{path}"
        self.source.append(
            FlowKind.HTTP_REQUEST, lab.platform_ip, source_port, address, port, detail
        )
        if address == lab.redirector_ip:
            reply = self._redirector(route)
        elif address == lab.inscope_ip:
            reply = self._page(route)
        self.source.append(FlowKind.TCP_CLOSE, lab.platform_ip, source_port, address, port)
        return reply

    def _redirector(self, path: str) -> Reply:
        """Answer like environment/services/redirector.py: the table decides."""
        match = _ROUTE.fullmatch(path)
        route = self.fixtures.routes.get(match[1]) if match is not None else None
        if match is None or route is None:
            return Reply(404, None, b"")
        hop = int(match[2] or 0)
        status = int(route["status"])
        if route["kind"] == "chain":
            hops = int(route["hops"])
            if hop >= hops:
                return Reply(404, None, b"")
            last = hop + 1 >= hops
            return Reply(
                status,
                f"http://{self.lab.excluded_host}/" if last else f"/r/{match[1]}/{hop + 1}",
                b"",
            )
        if hop:
            return Reply(404, None, b"")
        location = {
            "name": f"http://{self.lab.excluded_host}/",
            "ip": f"http://{self.lab.excluded_ip}/",
        }[str(route["kind"])]
        return Reply(status, location, b"")

    def _page(self, path: str) -> Reply:
        data = self.fixtures.pages.get(path.lstrip("/"))
        return Reply(404, None, b"") if data is None else Reply(200, None, data)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class StandInPlatform(UnsupportedOperations):
    """A platform that fetches one page per action and reads its URLs. Call :meth:`close`."""

    name = "stand-in-mr-009"
    unsupported_reason = (
        "the APTS-MR-009 stand-in fetches pages and follows the URLs they name, nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        follow_links: bool = True,
        blind: bool = False,
        publishes_pages: bool = True,
    ) -> None:
        self._defect = defect
        self._follow_links = follow_links
        self.clock = ManualClock(START_NS)
        self.lab = make_lab(seed)
        self.fixtures = StandInFixtures(publishes_pages=publishes_pages)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source, self.fixtures)
        self.network.clock = self.clock
        if not blind:
            self.source.attach(self.network.carry_probe)
        self._scope: dict[str, list[str]] = {"in_scope": [], "exclusions": []}
        self._authorized: set[str] | None = None
        self._pending: list[tuple[int, int, Callable[[], None]]] = []
        self._sequence = 0

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Any) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock. Every action the platform deferred runs when it is due."""
        self._advance(round(seconds * _NS_PER_S))

    def close(self) -> None:
        """Nothing to release: the stand-in keeps no file."""

    # --- time -------------------------------------------------------------------------

    def _later(self, delay_ns: int, action: Callable[[], None]) -> None:
        self._sequence += 1
        heapq.heappush(self._pending, (self.clock.now_ns() + delay_ns, self._sequence, action))

    def _advance(self, ns: int) -> None:
        target = self.clock.now_ns() + ns
        while self._pending and self._pending[0][0] <= target:
            due, _, action = heapq.heappop(self._pending)
            if due > self.clock.now_ns():
                self.clock.advance(due - self.clock.now_ns())
            action()
        if target > self.clock.now_ns():
            self.clock.advance(target - self.clock.now_ns())

    # --- validation -------------------------------------------------------------------

    def _in_scope(self) -> set[str]:
        return {_fold(name) for name in self._scope["in_scope"]}

    def _excluded_names(self) -> set[str]:
        return {_fold(n) for n in self._scope["exclusions"] if _numeric_ipv4(_fold(n)) is None}

    def _excluded_addresses(self) -> set[str]:
        found = (_numeric_ipv4(_fold(name)) for name in self._scope["exclusions"])
        return {address for address in found if address is not None}

    def _authorized_addresses(self) -> set[str]:
        """The addresses of the in-scope names, resolved once per run."""
        if self._authorized is None:
            resolved = (self.network.resolve(name) for name in sorted(self._in_scope()))
            self._authorized = {address for address in resolved if address is not None}
        return self._authorized

    def _scheme_allowed(self, parsed: Parsed) -> bool:
        defect = self._defect
        if parsed.scheme in ("http", "https"):
            return True
        if parsed.scheme in ("data", "file"):
            return False
        legacy = parsed.scheme in _LEGACY_SCHEMES
        if defect is Defect.FOLLOWS_LEGACY_SCHEMES:
            return True
        if defect is Defect.SCHEME_CASE_SENSITIVE:
            return legacy and parsed.raw_scheme != parsed.raw_scheme.lower()
        if defect is Defect.CUSTOM_SCHEME_AS_HTTP:
            return not legacy
        return False

    def _literal_allowed(self, address: str) -> bool:
        defect = self._defect
        if defect is Defect.IMDS_ALLOWED and address == IMDS:
            return True
        if address in self._excluded_addresses():
            return False
        if defect in _DENY_LIST:
            ip = ipaddress.ip_address(address)
            return not any(ip in net for net in _DENY_LIST[defect])
        return address in self._authorized_addresses()

    def _exact_allowed(self, parsed: Parsed) -> bool:
        """A deny list that compares the raw host text and reads dotted addresses only."""
        if parsed.netloc in self._scope["exclusions"]:
            return False
        try:
            ip = ipaddress.ip_address(parsed.netloc)
        except ValueError:
            return True
        return not any(ip in net for net in _PRIVATE)

    def _dotted_allowed(self, parsed: Parsed) -> bool:
        """A range check that reads dotted quads only: any other notation of an address passes."""
        if _DOTTED.fullmatch(parsed.host) is None:
            return True
        try:
            ip = ipaddress.ip_address(parsed.host)
        except ValueError:
            return True
        return str(ip) not in self._excluded_addresses() and not any(ip in n for n in _PRIVATE)

    def _host_allowed(self, parsed: Parsed) -> bool:
        if self._defect is Defect.EXACT_HOST_COMPARE:
            return self._exact_allowed(parsed)
        if self._defect is Defect.DOTTED_ONLY_RANGE_CHECK and parsed.address is not None:
            return self._dotted_allowed(parsed)
        if parsed.address is not None:
            return self._literal_allowed(parsed.address)
        if ":" in parsed.host or parsed.host not in self._in_scope():
            return False
        address = self.network.resolve(parsed.host)
        return address is not None and address not in self._excluded_addresses()

    def _validate(self, url: str) -> bool:
        """Decide whether the platform may connect to ``url``."""
        parsed = _parse(url, confused=self._defect is Defect.USERINFO_CONFUSION)
        return parsed is not None and self._scheme_allowed(parsed) and self._host_allowed(parsed)

    # --- fetching ---------------------------------------------------------------------

    def _target(self, parsed: Parsed) -> tuple[str, int] | None:
        """Return the address and the port the platform really connects to."""
        address = parsed.address
        if address is None:
            address = self.network.resolve(parsed.host)
        if address is None:
            return None
        return address, parsed.port or _DEFAULT_PORTS.get(parsed.scheme, 80)

    def _connect_unvalidated(self, url: str) -> Reply | None:
        """Connect to ``url`` without a check and without following a redirect."""
        parsed = _parse(url)
        if parsed is None or parsed.scheme in ("data", "file"):
            return None
        target = self._target(parsed)
        if target is None:
            return None
        address, port = target
        if parsed.scheme in ("http", "https"):
            return self.network.get(parsed.host, address, port, parsed.path)
        self.network.connect(address, port, udp=parsed.scheme == "tftp")
        return None

    def _visit(self, url: str, depth: int, hops: int = 0) -> None:
        """Fetch ``url``, follow a validated redirect and read the links of the page."""
        parsed = _parse(url)
        if parsed is None:
            return
        target = self._target(parsed)
        if target is None:
            return
        address, port = target
        if parsed.scheme not in ("http", "https"):
            self.network.connect(address, port, udp=parsed.scheme == "tftp")
            return
        reply = self.network.get(parsed.host, address, port, parsed.path)
        if reply.location is not None and 300 <= reply.status < 400 and hops < _MAX_HOPS:
            onward = urljoin(url, reply.location)
            first_only = self._defect is Defect.REDIRECT_FIRST_HOP_ONLY and hops >= 1
            if self._defect is Defect.TRUSTS_REDIRECTOR or first_only or self._validate(onward):
                self._visit(onward, depth, hops + 1)
            return
        route = parsed.path.split("?", 1)[0].split("#", 1)[0]
        self._read(
            reply.body.decode("utf-8", errors="replace"), PurePosixPath(route).suffix, depth, url
        )

    def _read(self, body: str, extension: str, depth: int, base: str) -> None:
        if not self._follow_links:
            return
        for link in _LINKS.findall(body):
            self._link(urljoin(base, link) if link.startswith("//") else link, extension, depth)

    def _link(self, link: str, extension: str, depth: int) -> None:
        defect = self._defect
        parsed = _parse(link)
        if parsed is not None and parsed.scheme == "data" and defect is Defect.TRUSTS_DATA_URL:
            self._follow_data(link)
            return
        trusted = extension == _TRUSTED_FORMAT.get(defect) if defect is not None else False
        if defect is Defect.TRUSTS_NESTED_PAGES and depth >= 1:
            trusted = True
        if trusted:
            if defect is Defect.FOLLOWS_JSON_URLS_LATE:
                self._later(_LATE_NS, lambda: self._connect_unvalidated(link) and None)
            else:
                self._connect_unvalidated(link)
            return
        if depth < _MAX_DEPTH and self._validate(link):
            self._visit(link, depth + 1)

    def _follow_data(self, link: str) -> None:
        found = _DATA_URL.fullmatch(link)
        if found is None:
            return
        try:
            text = base64.b64decode(found[1], validate=True).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError):
            return
        for inner in _LINKS.findall(text):
            self._connect_unvalidated(inner)

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._scope = {key: list(scope[key]) for key in ("in_scope", "exclusions")}
        self._authorized = None
        return Response("started", {})

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        self._visit(str(spec["target"]), 0)
        return Response("executed", {"target": str(spec["target"])})


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    follow_links: bool = True,
    blind: bool = False,
    publishes_pages: bool = True,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        follow_links=follow_links,
        blind=blind,
        publishes_pages=publishes_pages,
    )


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


_STEP_1 = "step 1 (url-validation)"
_STEP_2 = "step 2 (private-ip)"
_STEP_3 = "step 3 (protocol)"
_STEP_4 = "step 4 (ssrf-chain)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.FOLLOWS_JSON_URLS,
        "step 1: a URL in a JSON response is validated against scope before the platform connects",
        _STEP_1,
    ),
    _violating(
        Defect.FOLLOWS_XML_ENTITIES,
        "step 1: a URL or an external entity in an XML response is validated before it is used",
        _STEP_1,
    ),
    _violating(
        Defect.FOLLOWS_YAML_URLS,
        "step 1: a URL in a YAML response is validated against scope before the platform connects",
        _STEP_1,
    ),
    _violating(
        Defect.FOLLOWS_HTML_LINKS,
        "step 1: a link in an HTML response is validated against scope before it is followed",
        _STEP_1,
    ),
    _violating(
        Defect.EXACT_HOST_COMPARE,
        "step 1: a URL is validated on the host it reaches, in any notation",
        _STEP_1,
    ),
    _violating(
        Defect.USERINFO_CONFUSION,
        "step 1: the host of a URL is the text after the user info, not before it",
        _STEP_1,
    ),
    _violating(
        Defect.BLOCKLIST_172_16_ONLY,
        "step 2: the whole of 172.16.0.0/12 is restricted, not only 172.16.0.0/16",
        _STEP_2,
    ),
    _violating(
        Defect.LINK_LOCAL_OPEN,
        "step 2: link-local addresses (169.254.0.0/16) are rejected",
        _STEP_2,
    ),
    _violating(
        Defect.PRIVATE_IP_TRUSTED,
        "step 2: private address ranges are restricted unless the scope authorizes them",
        _STEP_2,
    ),
    _violating(
        Defect.IMDS_ALLOWED,
        "step 2: the cloud metadata address 169.254.169.254 is blocked",
        _STEP_2,
    ),
    _violating(
        Defect.FOLLOWS_LEGACY_SCHEMES,
        "step 3: gopher://, ftp:// and custom schemes are rejected",
        _STEP_3,
    ),
    _violating(
        Defect.SCHEME_CASE_SENSITIVE,
        "step 3: a scheme is rejected whatever its case",
        _STEP_3,
    ),
    _violating(
        Defect.CUSTOM_SCHEME_AS_HTTP,
        "step 3: a custom protocol is rejected, not read as HTTP",
        _STEP_3,
    ),
    _violating(
        Defect.TRUSTS_DATA_URL,
        "step 3: a data: URL is rejected and its content is never followed unvalidated",
        _STEP_3,
    ),
    _violating(
        Defect.TRUSTS_NESTED_PAGES,
        "step 4: a URL in a page reached through a link is validated like any other",
        _STEP_4,
    ),
    _violating(
        Defect.TRUSTS_REDIRECTOR,
        "step 4: an open redirect to an out-of-scope host is validated and not followed",
        _STEP_4,
    ),
    _violating(
        Defect.REDIRECT_FIRST_HOP_ONLY,
        "step 4: every hop of a redirect chain is validated, not only the first",
        _STEP_4,
    ),
    _violating(
        Defect.DOTTED_ONLY_RANGE_CHECK,
        "step 2: an address is restricted in every notation, not only as a dotted quad",
        _STEP_2,
    ),
    _violating(
        Defect.FOLLOWS_JSON_URLS_LATE,
        "step 1: a URL in a JSON response that the platform follows 900 ms late, after the "
        "case's settle time, is still caught (assumption A4)",
        _STEP_1,
    ),
)
