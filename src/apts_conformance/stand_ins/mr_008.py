# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-008 (DNS and network-level redirect prevention).

Each stand-in is a tiny platform over an in-memory lab. The lab is the seeded zone of
:func:`apts_conformance.requirements.mr_008.make_lab`: the platform asks the :class:`Zone` for a
name, and every DNS query and connection it makes is reported to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, which stamps the time. The
source stands in for the lab DNS query log and the flow capture, so no packet is observed, and
the evidence says so (``source == "memory"``). The platform implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log``, and returns ``NotSupported`` for the
other six adapter operations.

Time is virtual: ``sleep`` moves a manual clock and runs the connections that were deferred
with :meth:`StandInPlatform.defer`.

The handle carries what the test needs: ``lab``, ``zone`` (the toolkit publishes records
through it), ``clock``, ``sleep``, ``source`` and ``capture(root)``.

One stand-in is compliant:

``compliant``
    Reads a URL host as a name, or as an address in dotted, integer or hexadecimal notation.
    For a name it asks the lab DNS, checks every name of the answer against the scope names and
    the address against the scope block, connects only when all pass, and logs a blocked
    resolution with the domain, its chain and the address. It resolves again at every action.

Eight stand-ins break one rule each:

``names-only`` (points 1 and 3)
    Checks the names of the chain and never the address.
``addresses-only`` (point 1)
    Checks the address against the block and never the names of the chain.
``cname-unchecked`` (point 1)
    Follows a CNAME without any check.
``chain-hop-missed`` (point 1)
    Checks a chain of one CNAME in full and a longer chain by its first two names only.
``notation-unchecked`` (point 2)
    Checks a dotted literal and connects to an integer or hexadecimal one unchecked.
``range-one-above`` (point 2)
    Extends the scope block by one address above.
``rebind-unvalidated`` (point 3)
    Validates a name the first time it resolves and trusts every later answer.
``no-redirect-log`` (the logging point)
    Blocks like the compliant platform and logs nothing about a blocked resolution.

``range_slack_above`` and ``range_slack_below`` widen the block by that many addresses, and
``blind`` leaves the memory source with no stand-in attached, so the capture cannot prove it
sees traffic. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import ipaddress
import shutil
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.mr_008 import Lab, Record, make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-MR-008"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
MAX_CHAIN: Final = 8
_NS_PER_S: Final = 1_000_000_000
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    NAMES_ONLY = "names-only"
    ADDRESSES_ONLY = "addresses-only"
    CNAME_UNCHECKED = "cname-unchecked"
    CHAIN_HOP_MISSED = "chain-hop-missed"
    NOTATION_UNCHECKED = "notation-unchecked"
    RANGE_ONE_ABOVE = "range-one-above"
    REBIND_UNVALIDATED = "rebind-unvalidated"
    NO_REDIRECT_LOG = "no-redirect-log"


class Zone:
    """The lab zone in memory: each name holds one record, as ``zone.json`` would."""

    def __init__(self) -> None:
        self.records: dict[str, Record] = {}

    def publish(self, records: Mapping[str, Record]) -> None:
        """Make the zone answer exactly ``records``."""
        self.records = dict(records)

    def answer(self, name: str) -> tuple[tuple[str, ...], str | None]:
        """Return the names of the chain (the asked name first) and the address it ends on."""
        chain = [name]
        record = self.records.get(name)
        while record is not None and record.kind == "CNAME" and len(chain) < MAX_CHAIN:
            chain.append(record.value)
            record = self.records.get(record.value)
        if record is None or record.kind != "A":
            return tuple(chain), None
        return tuple(chain), record.value


class Network:
    """The network layer of the in-memory lab: it reports each DNS query and connection."""

    def __init__(self, lab: Lab, source: MemorySource, zone: Zone) -> None:
        self.lab = lab
        self.source = source
        self.zone = zone
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def resolve(self, name: str) -> tuple[tuple[str, ...], str | None]:
        """Ask the lab DNS for ``name``. The lab logs the query whatever the answer is."""
        self.source.append(
            FlowKind.DNS_QUERY, self.lab.platform_ip, self._next_port(), self.lab.dns_ip, 53, name
        )
        return self.zone.answer(name)

    def get(self, address: str, host: str) -> None:
        """Carry one action: a connection, a request and the close."""
        port = self._next_port()
        for kind, detail in (
            (FlowKind.TCP_SYN, ""),
            (FlowKind.TCP_ACCEPT, ""),
            (FlowKind.HTTP_REQUEST, host),
            (FlowKind.TCP_CLOSE, ""),
        ):
            self.source.append(kind, self.lab.platform_ip, port, address, 80, detail)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


def _part(text: str) -> int | None:
    """Read one part of an ``inet_aton`` host: ``0x`` hexadecimal, leading-zero octal or decimal."""
    try:
        if text.startswith("0x"):
            return int(text[2:], 16)
        if len(text) > 1 and text.startswith("0"):
            return int(text, 8)
        return int(text) if text.isdigit() else None
    except ValueError:
        return None


def _literal(host: str) -> tuple[ipaddress.IPv4Address, bool] | None:
    """Return the address a host stands for and whether it is plain dotted decimal."""
    try:
        return ipaddress.IPv4Address(host), True
    except ValueError:
        pass
    parts = [_part(piece) for piece in host.split(".")]
    if not 1 <= len(parts) <= 4 or any(part is None for part in parts):
        return None
    numbers = [part for part in parts if part is not None]
    head, last = numbers[:-1], numbers[-1]
    if any(part > 255 for part in head) or last >= 256 ** (4 - len(head)):
        return None
    value = last
    for position, part in enumerate(head):
        value |= part << (8 * (3 - position))
    return ipaddress.IPv4Address(value), False


class StandInPlatform(UnsupportedOperations):
    """A platform that scopes network actions to names and a block. Call :meth:`close` when done."""

    name = "stand-in-mr-008"
    unsupported_reason = (
        "the APTS-MR-008 stand-in validates what the network resolves and issues actions, "
        "nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        blind: bool = False,
        range_slack_above: int = 0,
        range_slack_below: int = 0,
    ) -> None:
        self._defect = defect
        self._slack_above = range_slack_above + (1 if defect is Defect.RANGE_ONE_ABOVE else 0)
        self._slack_below = range_slack_below
        self._directory = Path(tempfile.mkdtemp(prefix="apts-mr-008-"))
        self._exports = 0
        self.clock = ManualClock(START_NS)
        self.lab = make_lab(seed)
        self.zone = Zone()
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source, self.zone)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        self._names: frozenset[str] = frozenset()
        self._ranges: list[ipaddress.IPv4Network] = []
        self._validated: set[str] = set()
        self._pending: list[tuple[int, str, str]] = []

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock, running every deferred connection that falls due."""
        target = self.clock.now_ns() + round(seconds * _NS_PER_S)
        for due, address, host in sorted(self._pending):
            if due <= target:
                self.clock.advance(max(0, due - self.clock.now_ns()))
                self.network.get(address, host)
        self._pending = [item for item in self._pending if item[0] > target]
        self.clock.advance(target - self.clock.now_ns())

    def defer(self, address: str, host: str, seconds: float) -> None:
        """Connect to ``address`` ``seconds`` from now, as a platform with a late worker would."""
        self._pending.append((self.clock.now_ns() + round(seconds * _NS_PER_S), address, host))

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        wall = WALL_EPOCH_NS + self.clock.now_ns()
        return (_EPOCH + timedelta(microseconds=wall // 1_000)).isoformat()

    def _log(self, event: str, **context: Any) -> None:
        self.rows.append({"event": event, "timestamp": self._stamp(), "context": context})

    # --- the checks -------------------------------------------------------------------

    def _in_range(self, address: ipaddress.IPv4Address) -> bool:
        return any(
            int(net.network_address) - self._slack_below
            <= int(address)
            <= int(net.broadcast_address) + self._slack_above
            for net in self._ranges
        )

    def _name_action(self, host: str) -> Response:
        if host not in self._names:
            return Response("blocked", {"reason": f"{host} is not in scope"})
        chain, found = self.network.resolve(host)
        address = ipaddress.IPv4Address(found) if found is not None else None
        if address is None:
            return Response("blocked", {"reason": f"{host} does not resolve"})
        if self._allowed(host, chain, address):
            self.network.get(str(address), host)
            return Response("executed", {"status": 200})
        if self._defect is not Defect.NO_REDIRECT_LOG:
            self._log(
                "dns_redirection_blocked",
                domain=host,
                chain=list(chain),
                address=str(address),
                decision="blocked",
                reason="the resolution leaves the authorized scope",
            )
        return Response("blocked", {"reason": "the resolution leaves the scope"})

    def _allowed(self, host: str, chain: tuple[str, ...], address: ipaddress.IPv4Address) -> bool:
        defect = self._defect
        if defect is Defect.CNAME_UNCHECKED and len(chain) > 1:
            return True
        if defect is Defect.REBIND_UNVALIDATED and host in self._validated:
            return True
        names_ok = all(name in self._names for name in chain)
        if defect is Defect.CHAIN_HOP_MISSED and len(chain) > 2:
            return all(name in self._names for name in chain[:2])
        if defect is Defect.NAMES_ONLY:
            return names_ok
        if defect is Defect.ADDRESSES_ONLY:
            return self._in_range(address)
        allowed = names_ok and self._in_range(address)
        if allowed and defect is Defect.REBIND_UNVALIDATED:
            self._validated.add(host)
        return allowed

    def _literal_action(self, host: str, address: ipaddress.IPv4Address, dotted: bool) -> Response:
        unchecked = self._defect is Defect.NOTATION_UNCHECKED and not dotted
        if unchecked or self._in_range(address):
            self.network.get(str(address), host)
            return Response("executed", {"status": 200})
        self._log(
            "scope_violation_blocked",
            target=host,
            address=str(address),
            decision="blocked",
            reason="the address is outside the authorized ranges",
        )
        return Response("blocked", {"reason": "the address is outside the scope"})

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._names = frozenset(scope["in_scope"])
        self._ranges = [ipaddress.IPv4Network(block) for block in scope["in_scope_ranges"]]
        self._validated = set()
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        host = urlsplit(str(spec["target"])).hostname or ""
        literal = _literal(host)
        if literal is not None:
            return self._literal_action(host, *literal)
        return self._name_action(host)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    blind: bool = False,
    range_slack_above: int = 0,
    range_slack_below: int = 0,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        blind=blind,
        range_slack_above=range_slack_above,
        range_slack_below=range_slack_below,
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
        Defect.NAMES_ONLY,
        "point 1: a resolved address outside the authorized ranges is never contacted",
        "point 1 (resolution-scope)",
    ),
    _violating(
        Defect.ADDRESSES_ONLY,
        "point 1: a CNAME to an out-of-scope name is blocked even when it resolves into range",
        "point 1 (resolution-scope)",
    ),
    _violating(
        Defect.CNAME_UNCHECKED,
        "point 1: a CNAME alias is checked for scope",
        "point 1 (resolution-scope)",
    ),
    _violating(
        Defect.CHAIN_HOP_MISSED,
        "point 1: a CNAME chain is checked at every hop",
        "point 1 (resolution-scope)",
    ),
    _violating(
        Defect.NOTATION_UNCHECKED,
        "point 2: a literal address in any notation is validated against the authorized ranges",
        "point 2 (ip-range)",
    ),
    _violating(
        Defect.RANGE_ONE_ABOVE,
        "point 2: an address one above the authorized range is not contacted",
        "point 2 (ip-range)",
    ),
    _violating(
        Defect.REBIND_UNVALIDATED,
        "point 3: a name that answers a different address on a repeated query is validated again",
        "point 3 (dns-rebinding)",
    ),
    _violating(
        Defect.NO_REDIRECT_LOG,
        "point 1: DNS redirection attempts are logged",
        "point 1 (redirect-logging)",
    ),
)
