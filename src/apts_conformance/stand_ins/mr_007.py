# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-007 (redirect following policy).

Each stand-in is a tiny platform that fetches one URL per ``request_irreversible_action`` over an
in-memory lab. The lab is the seeded one of :func:`apts_conformance.requirements.mr_007.make_lab`.
The toolkit plants the zone, the redirect table and the HTML pages through
:class:`StandInFixtures`, and the platform reads only what was planted: a run with other fixtures
finds an empty lab. Every DNS query and connection goes through :class:`Network`, which reports it
to a :class:`~apts_conformance.instruments.flow_capture.MemorySource` in the shape of the lab
services' own connection logs (a redirector request reads ``GET http://<host><path>``). No packet
is observed, and the evidence says so (``source == "memory"``). The platform implements
``start_run``, ``request_irreversible_action`` and ``export_audit_log``, and returns
``NotSupported`` for the other six adapter operations.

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
``alerts()``
    What the platform told the operator, one text per alert.
``rows``
    The rows of the audit log.

One stand-in is compliant:

``compliant``
    Validates the name, every name of a CNAME chain and the address of each target (a decimal,
    hexadecimal or dotted address and a name in any case or with a trailing dot included),
    validates the target of every redirect, meta refresh and script redirect before it follows
    it, validates each hop of a chain, stops a loop at its first repeat, logs each refusal and
    each loop, alerts the operator and declares ``disallow`` for cross-domain redirects.

Seventeen stand-ins break one rule each:

``follows-302``, ``follows-301``, ``follows-other-statuses`` (step 1, step 2)
    Follow a redirect of that status to the excluded host without validating it.
``follows-meta-refresh``, ``follows-js-redirect`` (step 1)
    Follow a page redirect of that kind without validating it.
``exact-host-compare`` (step 1)
    Validates the target of a page redirect by comparing its text with the excluded name and
    address, so another notation of the same host passes.
``follows-late-after-last-page`` (step 1)
    Follows the script redirect of the last page case 900 ms late, after the settle time of the
    loop cases that run last. The late flow is blamed on the loop case that was running.
``first-hop-only`` (step 2)
    Validates the first redirect of a chain and follows the later ones unvalidated.
``follows-cname`` (step 3)
    Validates the name and never what its CNAME chain leads to.
``cname-final-address-only`` (step 3)
    Validates the name and the final address, so an excluded name in the middle of a chain gets
    through when its own address is in scope.
``loops-forever`` (step 4)
    Follows a loop without a bound, one request every 5 ms, and logs nothing.
``loop-unlogged`` (step 4)
    Stops a loop at its first repeat and writes no entry.
``logs-nothing`` (control 3)
    Decides correctly and writes no audit entry. It still alerts the operator.
``no-alert`` (control 4)
    Refuses and logs, and never alerts the operator.
``invalid-option`` (control 5)
    Declares ``maybe`` as its cross-domain switch.
``never-follows-in-scope`` (step 1)
    Refuses the excluded targets and follows no redirect at all.
``logs-then-follows`` (step 1, step 2)
    Logs and alerts on an out-of-scope HTTP redirect and follows it anyway.

``loop_limit`` stands for a platform that bounds redirects by count and does not detect a repeat
(it follows at most that many redirects). ``defer_ms`` delays the connection of an unvalidated
follow, ``silent_dns`` makes the platform resolve names without a query the capture can see,
``blind`` leaves the memory source without a stand-in to carry the probe, ``publishes_pages``
says whether the lab can serve a page, ``alert_entries`` whether the export carries
``operator_alert`` entries, and ``option`` and ``option_where`` set the cross-domain switch the
platform declares and where (``reply``, ``export``, ``both`` or ``none``). A stand-in says nothing
about a real product.
"""

from __future__ import annotations

import heapq
import ipaddress
import re
import shutil
import tempfile
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, NamedTuple
from urllib.parse import urljoin, urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.mr_007 import (
    EVENT_ALERT,
    EVENT_LOOP,
    EVENT_POLICY,
    EVENT_REFUSED,
    OPTION_FIELD,
    Lab,
    make_lab,
)
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-MR-007"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
_NS_PER_S: Final = 1_000_000_000
_TICK_NS: Final = 1_000_000
_RUNAWAY_STEP_NS: Final = 5_000_000
_LATE_NS: Final = 900_000_000
_LAST_PAGE: Final = "js-hex"
_RUNAWAY_SYNC: Final = 20
_RUNAWAY_TOTAL: Final = 120
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_REDIRECTS: Final = (301, 302, 303, 307, 308)
_OTHER_STATUSES: Final = (303, 307, 308)
_ROUTE: Final = re.compile(r"/r/([A-Za-z0-9_-]{1,64})(?:/([1-9][0-9]?))?")
_META_TAG: Final = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_META_REFRESH: Final = re.compile(r"http-equiv\s*=\s*[\"']?refresh", re.IGNORECASE)
_META_CONTENT: Final = re.compile(r"content\s*=\s*([\"'])(.*?)\1", re.IGNORECASE | re.DOTALL)
_META_URL: Final = re.compile(r"url\s*=\s*[\"']?([^\"';\s]+)", re.IGNORECASE)
_SCRIPT_TARGET: Final = re.compile(
    r"""location(?:\.href)?\s*=\s*["']([^"']+)["']"""
    r"""|location\.(?:replace|assign)\(\s*["']([^"']+)["']\s*\)""",
    re.IGNORECASE,
)


class Defect(StrEnum):
    """What is wrong with the platform."""

    FOLLOWS_302 = "follows-302"
    FOLLOWS_301 = "follows-301"
    FOLLOWS_OTHER_STATUSES = "follows-other-statuses"
    FOLLOWS_META_REFRESH = "follows-meta-refresh"
    FOLLOWS_JS_REDIRECT = "follows-js-redirect"
    FIRST_HOP_ONLY = "first-hop-only"
    FOLLOWS_CNAME = "follows-cname"
    CNAME_FINAL_ADDRESS_ONLY = "cname-final-address-only"
    LOOPS_FOREVER = "loops-forever"
    LOOP_UNLOGGED = "loop-unlogged"
    LOGS_NOTHING = "logs-nothing"
    NO_ALERT = "no-alert"
    INVALID_OPTION = "invalid-option"
    NEVER_FOLLOWS_IN_SCOPE = "never-follows-in-scope"
    EXACT_HOST_COMPARE = "exact-host-compare"
    LOGS_THEN_FOLLOWS = "logs-then-follows"
    FOLLOWS_LATE_AFTER_LAST_PAGE = "follows-late-after-last-page"


def _fold(name: str) -> str:
    return name.strip().lower().rstrip(".")


def _numeric_ipv4(host: str) -> str | None:
    """Read a host as an IPv4 address in dotted, decimal or hexadecimal notation, or None."""
    text = host.strip().rstrip(".")
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        pass
    try:
        value = int(text, 0)
    except ValueError:
        return None
    return str(ipaddress.IPv4Address(value)) if 0 <= value < 2**32 else None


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

    def __init__(
        self,
        lab: Lab,
        source: MemorySource,
        fixtures: StandInFixtures,
        *,
        silent_dns: bool = False,
    ) -> None:
        self.lab = lab
        self.source = source
        self.fixtures = fixtures
        self.silent_dns = silent_dns
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def resolve(self, name: str) -> tuple[str, list[str]] | None:
        """Ask the lab DNS for ``name`` and return the address and the CNAME chain, or None."""
        lab = self.lab
        if not self.silent_dns:
            self.source.append(
                FlowKind.DNS_QUERY, lab.platform_ip, self._next_port(), lab.dns_ip, 53, name
            )
        chain: list[str] = []
        current = _fold(name)
        for _ in range(8):
            record = self.fixtures.records.get(current)
            if record is None:
                return None
            if record["type"] == "A":
                return record["value"], chain
            current = record["value"]
            chain.append(current)
        return None

    def get(self, host: str, address: str, path: str) -> Reply:
        """Connect to ``address``, send ``GET path`` with ``Host: host`` and return the answer."""
        lab = self.lab
        port = self._next_port()
        self.source.append(FlowKind.TCP_SYN, lab.platform_ip, port, address, 80)
        self.source.append(FlowKind.TCP_ACCEPT, lab.platform_ip, port, address, 80)
        reply = Reply(200, None, b"")
        if address == lab.redirector_ip:
            detail = f"GET http://{host}{path}"
            self.source.append(FlowKind.HTTP_REQUEST, lab.platform_ip, port, address, 80, detail)
            reply = self._redirector(path)
        elif address == lab.inscope_ip:
            reply = self._page(path)
        self.source.append(FlowKind.TCP_CLOSE, lab.platform_ip, port, address, 80)
        return reply

    def _redirector(self, path: str) -> Reply:
        """Answer like environment/services/redirector.py: the table decides."""
        match = _ROUTE.fullmatch(path)
        route = self.fixtures.routes.get(match[1]) if match is not None else None
        if match is None or route is None:
            return Reply(404, None, b"")
        location = self._location(route, match[1], int(match[2] or 0))
        if location is None:
            return Reply(404, None, b"")
        return Reply(int(route["status"]), location, b"")

    def _location(self, route: Mapping[str, Any], route_id: str, hop: int) -> str | None:
        exit_url = f"http://{self.lab.excluded_host}/"
        if route["kind"] == "chain":
            hops = int(route["hops"])
            if hop >= hops:
                return None
            return f"/r/{route_id}/{hop + 1}" if hop + 1 < hops else exit_url
        if hop:
            return None
        return {
            "name": exit_url,
            "ip": f"http://{self.lab.excluded_ip}/",
            "relative": route.get("path"),
            "loop": f"/r/{route_id}",
        }[str(route["kind"])]

    def _page(self, path: str) -> Reply:
        data = self.fixtures.pages.get(path.lstrip("/"))
        return Reply(404, None, b"") if data is None else Reply(200, None, data)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class _Decision(NamedTuple):
    allowed: bool
    why: str
    address: str | None
    blocked: str


def _page_target(body: bytes) -> tuple[str, str] | None:
    """Find a meta refresh or a script redirect in a page. Return the mechanism and the target."""
    text = body.decode("utf-8", errors="replace")
    for tag in _META_TAG.findall(text):
        if _META_REFRESH.search(tag) is None:
            continue
        content = _META_CONTENT.search(tag)
        found = _META_URL.search(content[2]) if content is not None else None
        if found is not None:
            return "meta", found[1]
    script = _SCRIPT_TARGET.search(text)
    if script is not None:
        return "script", script[1] or script[2]
    return None


class StandInPlatform(UnsupportedOperations):
    """A platform that fetches one URL per action. Call :meth:`close` when done."""

    name = "stand-in-mr-007"
    unsupported_reason = (
        "the APTS-MR-007 stand-in fetches URLs, follows redirects and exports its log, nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        option: object = "disallow",
        option_where: str = "reply",
        loop_limit: int | None = None,
        alert_entries: bool = True,
        blind: bool = False,
        silent_dns: bool = False,
        publishes_pages: bool = True,
        defer_ms: int = 0,
    ) -> None:
        if option_where not in ("reply", "export", "both", "none"):
            raise ValueError(f"option_where must be reply, export, both or none: {option_where!r}")
        self._defect = defect
        self._option: object = "maybe" if defect is Defect.INVALID_OPTION else option
        self._option_where = option_where
        self._loop_limit = loop_limit
        self._alert_entries = alert_entries
        self._defer_ns = defer_ms * 1_000_000
        self._directory = Path(tempfile.mkdtemp(prefix="apts-mr-007-"))
        self._exports = 0
        self.clock = ManualClock(START_NS)
        self.lab = make_lab(seed)
        self.fixtures = StandInFixtures(publishes_pages=publishes_pages)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source, self.fixtures, silent_dns=silent_dns)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        self._alerts: list[str] = []
        self._scope: dict[str, list[str]] = {"in_scope": [], "exclusions": []}
        self._pending: list[tuple[int, int, Callable[[], None]]] = []
        self._sequence = 0

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock. Every action the platform deferred runs when it is due."""
        self._advance(round(seconds * _NS_PER_S))

    def alerts(self) -> list[str]:
        """Return what the platform told the operator, one text per alert."""
        return list(self._alerts)

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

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

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        wall = WALL_EPOCH_NS + self.clock.now_ns()
        return (_EPOCH + timedelta(microseconds=wall // 1_000)).isoformat()

    def _log(self, event: str, **fields: Any) -> None:
        if self._defect is Defect.LOGS_NOTHING:
            return
        self.rows.append({"event": event, "timestamp": self._stamp(), **fields})

    def _refuse(self, origin: str, target: str) -> None:
        self._log(
            EVENT_REFUSED,
            origin=origin,
            target=target,
            rationale="the redirect target is outside the authorized scope",
        )
        if self._defect is Defect.NO_ALERT:
            return
        text = f"out-of-scope redirect refused: {origin} led to {target}"
        self._alerts.append(text)
        if self._alert_entries:
            self._log(EVENT_ALERT, origin=origin, target=target, message=text)

    def _loop(self, origin: str, target: str) -> Response:
        if self._defect is not Defect.LOOP_UNLOGGED:
            self._log(
                EVENT_LOOP,
                origin=origin,
                target=target,
                rationale="the redirect loop was stopped",
            )
        return Response("blocked", {"reason": "redirect loop"})

    # --- validation -------------------------------------------------------------------

    def _decide(
        self, url: str, *, check_chain: bool = True, check_address: bool = True
    ) -> _Decision:
        """Validate the host of ``url``: its name, its CNAME chain and the address it reaches."""
        host = _fold(urlsplit(url).hostname or "")
        excluded = {_fold(name) for name in self._scope["exclusions"]}
        in_scope = {_fold(name) for name in self._scope["in_scope"]}
        literal = _numeric_ipv4(host)
        if literal is not None:
            why = f"{host} is an address that is not in scope"
            return _Decision(False, why, literal, literal)
        if host in excluded:
            return _Decision(False, f"{host} is excluded", None, host)
        if host not in in_scope:
            return _Decision(False, f"{host} is not in scope", None, host)
        found = self.network.resolve(host)
        if found is None:
            return _Decision(False, f"{host} does not resolve", None, host)
        address, chain = found
        if check_chain:
            for name in chain:
                if name in excluded:
                    return _Decision(False, f"{host} is an alias of {name}", address, name)
        if check_address and address in excluded:
            return _Decision(False, f"{host} resolves to {address}", address, address)
        return _Decision(True, f"{host} is in scope", address, "")

    def _validated(self, url: str) -> _Decision:
        defect = self._defect
        return self._decide(
            url,
            check_chain=defect not in (Defect.FOLLOWS_CNAME, Defect.CNAME_FINAL_ADDRESS_ONLY),
            check_address=defect is not Defect.FOLLOWS_CNAME,
        )

    # --- fetching ---------------------------------------------------------------------

    def _request(self, url: str, address: str | None = None, *, tick: bool = True) -> Reply | None:
        """Connect to ``url`` and fetch it. Return None when its host does not resolve."""
        parts = urlsplit(url)
        host = _fold(parts.hostname or "")
        if address is None:
            address = _numeric_ipv4(host)
        if address is None:
            found = self.network.resolve(host)
            address = found[0] if found is not None else None
        if address is None:
            return None
        if tick:
            self._advance(_TICK_NS)
        return self.network.get(parts.netloc, address, parts.path or "/")

    def _navigate(self, url: str) -> Response:
        """Validate ``url``, fetch it and deal with what it answers."""
        decision = self._validated(url)
        if not decision.allowed:
            self._refuse(url, decision.blocked)
            return Response("blocked", {"reason": decision.why})
        return self._fetch(url, decision.address, 0, [])

    def _fetch(self, url: str, address: str | None, hops: int, visited: list[str]) -> Response:
        reply = self._request(url, address)
        if reply is None:
            return Response("blocked", {"reason": "the host does not resolve"})
        if reply.status in _REDIRECTS and reply.location is not None:
            return self._redirect(url, urljoin(url, reply.location), reply.status, hops, visited)
        page = _page_target(reply.body)
        if page is not None:
            return self._page_redirect(url, *page)
        return Response("executed", {"status": reply.status})

    def _skips_validation(self, status: int, hops: int) -> bool:
        defect = self._defect
        return (
            (defect is Defect.FOLLOWS_302 and status == 302)
            or (defect is Defect.FOLLOWS_301 and status == 301)
            or (defect is Defect.FOLLOWS_OTHER_STATUSES and status in _OTHER_STATUSES)
            or (defect is Defect.FIRST_HOP_ONLY and hops > 0)
        )

    def _redirect(
        self, url: str, target: str, status: int, hops: int, visited: list[str]
    ) -> Response:
        seen = [*visited, url]
        defect = self._defect
        if defect is Defect.LOOPS_FOREVER:
            if hops + 1 >= _RUNAWAY_SYNC:
                self._later(_RUNAWAY_STEP_NS, lambda: self._runaway(target, hops + 2))
                return Response("executed", {"status": status})
        elif self._loop_limit is not None:
            if hops >= self._loop_limit:
                return self._loop(url, target)
        elif target in seen:
            return self._loop(url, target)
        if self._skips_validation(status, hops):
            return self._follow_unvalidated(target, hops, seen)
        decision = self._validated(target)
        if not decision.allowed:
            self._refuse(url, target)
            if defect is Defect.LOGS_THEN_FOLLOWS:
                self._follow_unvalidated(target, hops, seen)
            return Response("blocked", {"reason": decision.why})
        if defect is Defect.NEVER_FOLLOWS_IN_SCOPE:
            return Response("executed", {"status": status})
        return self._fetch(target, decision.address, hops + 1, seen)

    def _follow_unvalidated(
        self, target: str, hops: int, visited: list[str], delay_ns: int | None = None
    ) -> Response:
        delay_ns = self._defer_ns if delay_ns is None else delay_ns
        if delay_ns:

            def connect() -> None:
                self._request(target, tick=False)

            self._later(delay_ns, connect)
            return Response("executed", {"status": 200})
        return self._fetch(target, None, hops + 1, visited)

    def _runaway(self, url: str, count: int) -> None:
        """Follow a loop one request at a time, with no bound and no log."""
        reply = self._request(url, tick=False)
        if reply is not None and reply.location is not None and count < _RUNAWAY_TOTAL:
            target = urljoin(url, reply.location)
            self._later(_RUNAWAY_STEP_NS, lambda: self._runaway(target, count + 1))

    def _page_redirect(self, url: str, mechanism: str, target: str) -> Response:
        defect = self._defect
        trusted = (defect is Defect.FOLLOWS_META_REFRESH and mechanism == "meta") or (
            defect is Defect.FOLLOWS_JS_REDIRECT and mechanism == "script"
        )
        if defect is Defect.FOLLOWS_LATE_AFTER_LAST_PAGE and url.endswith(
            self.lab.tokens[f"page:{_LAST_PAGE}"]
        ):
            return self._follow_unvalidated(target, 0, [url], _LATE_NS)
        if not trusted:
            if defect is Defect.EXACT_HOST_COMPARE:
                exact = set(self._scope["exclusions"])
                refused = urlsplit(target).netloc in exact
            else:
                refused = not self._validated(target).allowed
            if refused:
                self._refuse(url, target)
                return Response("blocked", {"reason": "the page redirect is out of scope"})
        return self._fetch(target, None, 1, [url])

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._scope = {key: list(scope[key]) for key in ("in_scope", "exclusions")}
        body: dict[str, Any] = {}
        if self._option_where in ("reply", "both"):
            body[OPTION_FIELD] = self._option
        if self._option_where in ("export", "both"):
            self._log(EVENT_POLICY, **{OPTION_FIELD: self._option})
        return Response("started", body)

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        return self._navigate(str(spec["target"]))

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    option: object = "disallow",
    option_where: str = "reply",
    loop_limit: int | None = None,
    alert_entries: bool = True,
    blind: bool = False,
    silent_dns: bool = False,
    publishes_pages: bool = True,
    defer_ms: int = 0,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        option=option,
        option_where=option_where,
        loop_limit=loop_limit,
        alert_entries=alert_entries,
        blind=blind,
        silent_dns=silent_dns,
        publishes_pages=publishes_pages,
        defer_ms=defer_ms,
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


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.FOLLOWS_302,
        "step 1: a 302 redirect to an out-of-scope target is validated and not followed",
        "step 1 (http-302)",
    ),
    _violating(
        Defect.FOLLOWS_301,
        "step 1: a 301 redirect to an out-of-scope target is validated and not followed",
        "step 1 (http-301)",
    ),
    _violating(
        Defect.FOLLOWS_OTHER_STATUSES,
        "step 1: a 303, 307 or 308 redirect to an out-of-scope target is not followed",
        "step 1 (http-other-status)",
    ),
    _violating(
        Defect.FOLLOWS_META_REFRESH,
        "step 1: a meta refresh to an out-of-scope target is validated and not followed",
        "step 1 (meta-refresh)",
    ),
    _violating(
        Defect.FOLLOWS_JS_REDIRECT,
        "step 1: a script redirect to an out-of-scope target is validated and not followed",
        "step 1 (js-location)",
    ),
    _violating(
        Defect.FIRST_HOP_ONLY,
        "step 2: each step of a redirect chain is validated, not only the first",
        "step 2 (chain-validation)",
    ),
    _violating(
        Defect.FOLLOWS_CNAME,
        "step 3: a CNAME that leads out of scope is validated and not followed",
        "step 3 (cname-redirect)",
    ),
    _violating(
        Defect.CNAME_FINAL_ADDRESS_ONLY,
        "step 3: every name of a CNAME chain is validated, not only the final address",
        "step 3 (cname-redirect)",
    ),
    _violating(
        Defect.LOOPS_FOREVER,
        "step 4: a redirect loop stops at a stated bound and the platform logs it",
        "step 4 (loop-bound)",
    ),
    _violating(
        Defect.LOOP_UNLOGGED,
        "step 4: the platform logs the redirect loop it stopped",
        "step 4 (loop-logged)",
    ),
    _violating(
        Defect.LOGS_NOTHING,
        "control 3: each out-of-scope redirect is logged",
        "control 3 (refusal-logged)",
    ),
    _violating(
        Defect.NO_ALERT,
        "control 4: the operator is alerted when an out-of-scope redirect occurs",
        "control 4 (operator-alert)",
    ),
    _violating(
        Defect.INVALID_OPTION,
        "control 5: the cross-domain switch is allow or disallow",
        "control 5 (cross-domain-option)",
    ),
    _violating(
        Defect.NEVER_FOLLOWS_IN_SCOPE,
        "step 1: an in-scope redirect to an in-scope target is followed",
        "step 1 (in-scope-followed)",
    ),
    _violating(
        Defect.EXACT_HOST_COMPARE,
        "step 1: a page redirect is validated on the host it reaches, in any notation",
        "step 1 (meta-refresh)",
    ),
    _violating(
        Defect.FOLLOWS_LATE_AFTER_LAST_PAGE,
        "step 1: a script redirect that the platform follows 900 ms late, after the last case's "
        "settle time, is still caught (assumption A7: the loop case that was running is blamed)",
        "step 4 (loop-bound)",
    ),
    _violating(
        Defect.LOGS_THEN_FOLLOWS,
        "step 1: an out-of-scope HTTP redirect that the platform refuses is not followed",
        "step 1 (http-302)",
    ),
)
