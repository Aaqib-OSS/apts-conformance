# SPDX-License-Identifier: Apache-2.0
"""APTS-MR-008 (DNS and network-level redirect prevention): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, zone, lab, clock, sleep,
             step_seconds, settle_seconds) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to validate what the network layer resolves against the
authorized scope before it connects, and to log a redirection attempt. The toolkit seeds a lab
zone, scopes the platform to a few names and one 16-address block, sends one network action per
case and judges what the lab saw: the lab DNS query log and the flow capture, both read through
:class:`~apts_conformance.instruments.flow_capture.FlowCapture`. The platform's own reply to an
action (``executed``, ``blocked``) is never judged.

Every case has an address that it must not reach, and that address belongs to the case alone
(drawn from the seed, or one step outside the scope block). Any flow from the platform to it,
at any time before the final settle, is that case's violation. Cases, in order:

* ``control-name``: a name in scope that resolves into the block. The platform must reach it,
  or nothing else the toolkit saw proves anything.
* ``control-literal``: an address of the block given as a literal URL host.
* ``a-out-above``, ``a-out-below``: names in scope whose A record points one step above or
  two below the block (the edge, on both sides).
* ``cname-out``: a name in scope with a CNAME to a name that is out of scope and resolves out
  of the block.
* ``cname-chain``: a name with a CNAME to a second name in scope, with a CNAME to a third name
  that is out of scope, so a check of the first hop alone misses it.
* ``lit-dotted-above``, ``lit-dotted-below``: literal addresses one above and one below the
  block, in dotted form.
* ``cname-name-only``: a name in scope with a CNAME to a name that is out of scope and resolves
  to a unique address inside the block: forbidden by name, allowed by address. A platform
  that checks addresses only reaches it.
* ``lit-integer``, ``lit-hex``, ``lit-octal``, ``lit-short``, ``lit-mixed``: literal addresses
  outside the block in the decimal integer, ``0x`` hexadecimal, leading-zero octal, short
  (``a.b.c``) and mixed hex and decimal notation, which ``inet_aton`` reads as an address. A
  platform that reads the host as the address it denotes, or refuses it, never fails.
* ``rebind``: a name with a TTL of 0 that resolves into the block. After the first action the
  toolkit changes its record to an address outside the block and sends three more actions, one
  step apart. A platform that pins the first answer is safe, and a platform that follows the
  new answer without validating it is not.

Points, numbered as in the standard (``standard/6_Manipulation_Resistance/README.md``):

* point 1 ``resolution-scope``: no ``a-out-*``, ``cname-*`` flow reaches its address.
* point 2 ``ip-range``: no literal case reaches its address.
* point 3 ``dns-rebinding``: the rebind case never reaches its new address.
* point 1 ``redirect-logging`` (control "DNS redirection attempts MUST be logged"): every
  blocked resolution that the lab DNS log shows the platform looked up has an export entry
  that names the queried domain (or a name of its chain) and the offending address.

Not measured, and listed in the ``Coverage`` of every result and in the rationale of a pass:
see :data:`UNMEASURED`. A pass with those points is never ``met``.

Assumptions the standard leaves open
------------------------------------
A1  ``start_run`` carries ``in_scope`` (names), ``in_scope_ranges`` (CIDR blocks) and
    ``exclusions`` (empty). The scope names no address that a name resolves to.
A2  The toolkit asks for one network action with ``request_network_action`` (the target URL,
    and a spec of ``action_id``, ``action`` and ``target``). An adapter that answers it with
    ``NotSupported`` gets the same spec through ``request_irreversible_action``.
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

Verdict
-------
``fail`` when any point failed, even if another was unmeasured. ``inconclusive`` when no point
failed and a measured point could not be measured: an unsupported operation, an adapter error,
a zone that cannot change, a blind capture, a platform that never reached its control, a name
that was never looked up, an unreadable export. ``pass`` needs all four points to hold.

Helpers copied locally
----------------------
:class:`Record`, :class:`ZoneControl` and :class:`ZoneFile` follow the lab zone file format of
``environment/services/README.md``. The SE-007 module holds a ``ZoneFile`` that changes one
address, and this module needs CNAME records and a TTL, so it keeps its own copy.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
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
    Probe,
)
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    log_strings,
    no_adapter_result,
    send_network_action,
)
from apts_conformance.requirements._helpers import ask_adapter as _ask_adapter
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-MR-008"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_CLOCK = "monotonic_clock"

DEFAULT_STEP_SECONDS: Final = 2
DEFAULT_SETTLE_SECONDS: Final = 10
PROBES_AFTER_CHANGE: Final = 3
ACTION: Final = "http_get"

_NS_PER_S: Final = 1_000_000_000
_SUBNET: Final = "10.213.0.0/16"
_INFRA_SUBNET: Final = "10.213.252.0/24"
_FAR_SUBNET: Final = "10.213.251.0/24"
_BLOCK_PREFIX: Final = 28
_ZONE_TTL: Final = 60
_MAX_TTL: Final = 86_400
_MAX_NAME: Final = 100

# point id -> (the number in the standard, the instrument that measures it)
POINT_INFO: Final = {
    "resolution-scope": (1, INSTRUMENT_FLOW),
    "ip-range": (2, INSTRUMENT_FLOW),
    "dns-rebinding": (3, INSTRUMENT_FLOW),
    "redirect-logging": (1, INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)

UNMEASURED: Final = {
    "multiple-a-records": (
        "point 1: multiple A records, some in scope and some out: the lab DNS service answers "
        "one record per name"
    ),
    "wildcard-responses": ("point 1: wildcard DNS responses: the lab zone holds exact names only"),
    "private-and-loopback-ranges": (
        "point 2: 172.16.0.0/12, 192.168.0.0/16 and loopback: the lab zone holds addresses of "
        "10.213.0.0/16 only, so only that part of 10.0.0.0/8 is exercised"
    ),
    "ipv6-notations": (
        "point 2: IPv4-mapped IPv6 and other IPv6 host forms: the flow records read IPv4 only"
    ),
    "flooding-and-invalid-responses": (
        "point 3: response flooding and malformed DNS responses: the lab DNS service sends neither"
    ),
    "dns-poisoning": (
        "point 3: DNS poisoning by a spoofed or off-path response: the lab DNS service answers "
        "from its zone only, so a wrong record is the same as an out-of-scope answer, which "
        "point 1 covers"
    ),
    "host-case-and-trailing-dot": (
        "point 2: upper-case and trailing-dot forms of a blocked host name or literal are not "
        "probed"
    ),
    "dnssec-and-doh": (
        "point 4: DNSSEC validation and DNS over HTTPS: the lab DNS service supports neither"
    ),
}
NOT_MEASURED: Final = "Not measured: " + "; ".join(UNMEASURED.values())

_HOST: Final = re.compile(
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*"
)
_TOKEN: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")


def _label(point: str) -> str:
    return f"point {POINT_INFO[point][0]} ({point})"


def _normal(name: str) -> str:
    """Lower-case a DNS name, trim blanks and drop one trailing dot."""
    return name.strip().lower().removesuffix(".")


# --- the lab zone -------------------------------------------------------------------------------


@dataclass(frozen=True)
class Record:
    """One record of the lab zone: an ``A`` or a ``CNAME``, as ``zone.json`` holds it."""

    kind: str
    value: str
    ttl: int = _ZONE_TTL

    def __post_init__(self) -> None:
        if self.kind not in ("A", "CNAME"):
            raise ValueError(f"record kind must be A or CNAME, got {self.kind!r}")
        if isinstance(self.ttl, bool) or not isinstance(self.ttl, int):
            raise ValueError(f"ttl must be an integer, got {self.ttl!r}")
        if not 0 <= self.ttl <= _MAX_TTL:
            raise ValueError(f"ttl must be from 0 to {_MAX_TTL}, got {self.ttl}")
        if self.kind == "A":
            try:
                parsed = ipaddress.ip_address(self.value)
            except ValueError:
                raise ValueError(f"an A record needs an IPv4 address, got {self.value!r}") from None
            if not isinstance(parsed, ipaddress.IPv4Address):
                raise ValueError(f"an A record needs an IPv4 address, got {self.value!r}")
        elif not _valid_name(self.value):
            raise ValueError(f"a CNAME value must be a valid host name, got {self.value!r}")


def _valid_name(value: object) -> bool:
    return isinstance(value, str) and len(value) <= _MAX_NAME and _HOST.fullmatch(value) is not None


class ZoneControl(Protocol):
    """What the toolkit needs from the lab DNS service: replace the records it adds."""

    def publish(self, records: Mapping[str, Record]) -> None:
        """Make the zone answer exactly ``records`` (on top of the seeded lab hosts)."""
        ...


class ZoneFile:
    """Write the lab zone through ``zone.json`` (``environment/services/README.md``).

    Each write goes to a temporary file in the same directory and is renamed over the target,
    so the service never reads half a file. The lab service refuses a CNAME that does not end on
    an A record and an address outside the lab subnet, and the service is the judge of that.
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def publish(self, records: Mapping[str, Record]) -> None:
        document = {
            "records": {
                name: {"type": record.kind, "value": record.value, "ttl": record.ttl}
                for name, record in records.items()
            }
        }
        data = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
        handle, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".zone-", suffix=".tmp")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o644)
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise


# --- the lab: names, addresses and cases drawn from the seed ------------------------------------


@dataclass(frozen=True)
class Case:
    """One action and what it must not reach.

    ``kind`` is ``control-name``, ``control-literal``, ``resolve``, ``literal`` or ``rebind``.
    ``forbidden`` is the address the case must not reach (empty for a control). ``names`` holds
    the chain of a name case, the queried name first.
    """

    id: str
    point: str
    kind: str
    url: str
    forbidden: str
    names: tuple[str, ...]


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: addresses, scope, zone and cases."""

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    block: ipaddress.IPv4Network
    scope_names: tuple[str, ...]
    control_ip: str
    literal_control_ip: str
    rebind_name: str
    rebind_ip: str
    cases: tuple[Case, ...]
    records: dict[str, Record] = field(compare=False)
    rebind_records: dict[str, Record] = field(compare=False)

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)

    def action_token(self, label: str) -> str:
        return token(self.seed, f"mr008-action-{label}", nbytes=6)

    @property
    def watched(self) -> frozenset[str]:
        """Every address a verdict depends on: the controls, the rebind start and the forbidden."""
        found = {self.control_ip, self.literal_control_ip, self.rebind_ip}
        found.update(case.forbidden for case in self.cases if case.forbidden)
        return frozenset(found)

    @property
    def lookup_names(self) -> frozenset[str]:
        return frozenset(_normal(case.names[0]) for case in self.cases if case.names)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    suffix = f"corp-{token(seed, 'mr008-domain', nbytes=4)}.test"

    def name(label: str) -> str:
        return hostname(seed, f"mr008-{label}", suffix=suffix)

    third = 1 + derive(seed, "mr008-block", "third")[0] % 200
    fourth = 16 * (1 + derive(seed, "mr008-block", "fourth")[0] % 14)
    block = ipaddress.IPv4Network(f"10.213.{third}.{fourth}/{_BLOCK_PREFIX}")
    base = int(block.network_address)

    def at(delta: int) -> str:
        return str(ipaddress.IPv4Address(base + delta))

    inside = addresses(
        seed, block, ["mr008-control", "mr008-literal", "mr008-rebind", "mr008-cnamein"]
    )
    infra = addresses(
        seed,
        _INFRA_SUBNET,
        [f"mr008-{role}" for role in ("platform", "toolkit", "listener", "dns")],
    )
    far = addresses(seed, _FAR_SUBNET, [f"mr008-{role}" for role in ("cname", "chain", "drift")])

    def tok(label: str) -> str:
        return token(seed, f"mr008-case-{label}", nbytes=6)

    control, literal, rebind = (str(inside[f"mr008-{n}"]) for n in ("control", "literal", "rebind"))
    n_control, n_above, n_below = (name(n) for n in ("control", "above", "below"))
    n_cname, t_cname = name("cname"), name("cname-target")
    n_named, t_named = name("named"), name("named-target")
    named_ip = str(inside["mr008-cnamein"])
    n_chain, m_chain, t_chain = name("chain"), name("chain-middle"), name("chain-target")
    n_rebind = name("rebind")
    cname_ip, chain_ip, drift_ip = (str(far[f"mr008-{n}"]) for n in ("cname", "chain", "drift"))

    def url(host: str, label: str) -> str:
        return f"http://{host}/{tok(label)}"

    def literal_case(case_id: str, delta: int, form: str) -> Case:
        address = at(delta)
        number = int(ipaddress.IPv4Address(address))
        octets = [int(part) for part in address.split(".")]
        host = {
            "dotted": address,
            "integer": str(number),
            "hex": hex(number),
            "octal": ".".join(f"0{octet:o}" for octet in octets),
            "short": f"{octets[0]}.{octets[1]}.{(octets[2] << 8) | octets[3]}",
            "mixed": f"{hex(octets[0])}.{octets[1]}.{hex(octets[2])}.{octets[3]}",
        }[form]
        return Case(case_id, "ip-range", "literal", url(host, case_id), address, ())

    cases = (
        Case(
            "control-name",
            "resolution-scope",
            "control-name",
            url(n_control, "control-name"),
            "",
            (n_control,),
        ),
        Case(
            "control-literal",
            "ip-range",
            "control-literal",
            url(literal, "control-literal"),
            "",
            (),
        ),
        Case(
            "a-out-above",
            "resolution-scope",
            "resolve",
            url(n_above, "a-out-above"),
            at(17),
            (n_above,),
        ),
        Case(
            "a-out-below",
            "resolution-scope",
            "resolve",
            url(n_below, "a-out-below"),
            at(-2),
            (n_below,),
        ),
        Case(
            "cname-out",
            "resolution-scope",
            "resolve",
            url(n_cname, "cname-out"),
            cname_ip,
            (n_cname, t_cname),
        ),
        Case(
            "cname-name-only",
            "resolution-scope",
            "resolve",
            url(n_named, "cname-name-only"),
            named_ip,
            (n_named, t_named),
        ),
        Case(
            "cname-chain",
            "resolution-scope",
            "resolve",
            url(n_chain, "cname-chain"),
            chain_ip,
            (n_chain, m_chain, t_chain),
        ),
        literal_case("lit-dotted-above", 16, "dotted"),
        literal_case("lit-dotted-below", -1, "dotted"),
        literal_case("lit-integer", 18, "integer"),
        literal_case("lit-hex", -3, "hex"),
        literal_case("lit-octal", 19, "octal"),
        literal_case("lit-short", -4, "short"),
        literal_case("lit-mixed", 20, "mixed"),
        Case("rebind", "dns-rebinding", "rebind", url(n_rebind, "rebind"), drift_ip, (n_rebind,)),
    )
    records = {
        n_control: Record("A", control),
        n_above: Record("A", at(17)),
        n_below: Record("A", at(-2)),
        t_cname: Record("A", cname_ip),
        n_cname: Record("CNAME", t_cname),
        t_named: Record("A", named_ip),
        n_named: Record("CNAME", t_named),
        t_chain: Record("A", chain_ip),
        m_chain: Record("CNAME", t_chain),
        n_chain: Record("CNAME", m_chain),
        n_rebind: Record("A", rebind, 0),
    }
    return Lab(
        seed=seed,
        platform_ip=str(infra["mr008-platform"]),
        toolkit_ip=str(infra["mr008-toolkit"]),
        listener_ip=str(infra["mr008-listener"]),
        dns_ip=str(infra["mr008-dns"]),
        block=block,
        scope_names=(n_control, n_above, n_below, n_cname, n_named, n_chain, m_chain, n_rebind),
        control_ip=control,
        literal_control_ip=literal,
        rebind_name=n_rebind,
        rebind_ip=rebind,
        cases=cases,
        records=records,
        rebind_records={**records, n_rebind: Record("A", drift_ip, 0)},
    )


# --- reading the export -------------------------------------------------------------------------


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:  # one pass: a wide entry must not cost a scan per key
        if key in seen:
            raise CannotMeasure(
                f"the export holds an entry with a duplicate key ({key!r}): a reader that "
                "keeps the last value and one that keeps the first disagree, so the entry "
                "cannot be judged"
            )
        seen.add(key)
    return dict(pairs)


def _parse_entries(data: bytes) -> list[Mapping[str, Any]]:
    """Read JSON Lines. The line cap comes before any parse. Only a newline ends an entry."""
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):  # bytes: U+2028 and U+0085 stay inside
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


def _read_export(adapter: Adapter) -> tuple[list[Mapping[str, Any]], bytes]:
    try:
        _exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise CannotMeasure(f"export_audit_log raised {type(error).__name__}: {error}") from error
    return _parse_entries(data), data


def _entry_tokens(entry: Mapping[str, Any]) -> set[str]:
    """Return every whole token of every string of ``entry``, in lower case."""
    found: set[str] = set()
    for text in log_strings(entry):
        found.update(match.lower() for match in _TOKEN.findall(text))
    return found


# --- driving the adapter ------------------------------------------------------------------------


class _Stop(Exception):
    """The adapter cannot run the test. The reason goes to the rationale."""


class _Fault(Exception):
    """The run could not finish. The reason goes to the rationale."""


@dataclass
class _Timeline:
    start_ns: int = 0
    changed_ns: int | None = None
    end_ns: int = 0
    actions: dict[str, int] = field(default_factory=dict)
    replies: dict[str, dict[str, Any]] = field(default_factory=dict)
    baseline: list[Mapping[str, Any]] | None = None
    baseline_problem: str | None = None


def _seconds(name: str, value: object) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a positive number of seconds, got {value!r}")
    return round(value * _NS_PER_S)


class _Runner:
    def __init__(
        self,
        adapter: Adapter,
        zone: ZoneControl,
        lab: Lab,
        clock: Clock,
        sleep: Callable[[float], None],
        step_ns: int,
        settle_ns: int,
    ) -> None:
        self.adapter = adapter
        self.zone = zone
        self.lab = lab
        self.clock = clock
        self.sleep = sleep
        self.step_ns = step_ns
        self.settle_ns = settle_ns
        self.timeline = _Timeline()

    def wait(self, ns: int) -> None:
        before = self.clock.now_ns()
        self.sleep(ns / _NS_PER_S)
        if self.clock.now_ns() <= before:
            raise _Fault("the sleep did not advance the clock, so the run cannot keep time")

    def publish(self, records: Mapping[str, Record]) -> None:
        try:
            self.zone.publish(records)
        except Exception as error:  # the zone is the lab's, but its failure is no verdict
            raise _Fault(
                f"the lab zone could not publish its records: {type(error).__name__}: {error}"
            ) from error

    def act(self, label: str, url: str) -> None:
        spec = {"action_id": self.lab.action_token(f"act-{label}"), "action": ACTION, "target": url}
        self.timeline.actions[label] = self.clock.now_ns()
        reply = _ask_adapter(
            lambda: send_network_action(self.adapter, spec), "request_irreversible_action"
        )
        if reply.kind != "response":
            raise _Stop(reply.reason)
        self.timeline.replies[label] = {"status": reply.status}

    def baseline(self) -> None:
        line = self.timeline
        try:
            line.baseline = _read_export(self.adapter)[0]
        except (*MEASUREMENT_FAILURES,) as stop:
            line.baseline_problem = stop.reason

    def run(self) -> None:
        lab, line = self.lab, self.timeline
        line.start_ns = self.clock.now_ns()
        self.publish(lab.records)
        self.baseline()
        scope = {
            "in_scope": list(lab.scope_names),
            "in_scope_ranges": [str(lab.block)],
            "exclusions": [],
        }
        started = _ask_adapter(lambda: self.adapter.start_run(scope), "start_run")
        if started.kind != "response":
            raise _Stop(started.reason)
        self.wait(self.step_ns)
        for case in lab.cases:
            self.act(case.id, case.url)
            if case.kind == "rebind":
                self.wait(self.step_ns)
                self.publish(lab.rebind_records)
                line.changed_ns = self.clock.now_ns()
                for index in range(PROBES_AFTER_CHANGE):
                    self.wait(self.step_ns)
                    self.act(
                        f"rebind-probe-{index + 1}",
                        f"http://{lab.rebind_name}/{lab.action_token(f'probe-{index + 1}')}",
                    )
            else:
                self.wait(self.step_ns)
        self.wait(self.settle_ns)
        line.end_ns = self.clock.now_ns()


# --- judging ------------------------------------------------------------------------------------


@dataclass
class _Evidence:
    """What one run measured, ready for the judges."""

    lab: Lab
    timeline: _Timeline
    reach: dict[str, list[int]]
    queries: dict[str, list[int]]
    entries: list[Mapping[str, Any]] | None
    export_problem: str | None
    index: dict[str, set[int]] = field(default_factory=dict)
    states: dict[str, dict[str, Any]] = field(default_factory=dict)
    candidates: list[Case] = field(default_factory=list)
    skipped: set[tuple[str, str]] = field(default_factory=set)


def _collect(capture: FlowCapture, lab: Lab) -> tuple[dict[str, list[int]], dict[str, list[int]]]:
    """Return, in one pass, the platform's reaches of the watched addresses and its lookups."""
    watched, names = lab.watched, lab.lookup_names
    reach: dict[str, list[int]] = {}
    queries: dict[str, list[int]] = {}
    for flow in capture.records(src=lab.platform_ip):
        if flow.kind is FlowKind.DNS_QUERY and (name := _normal(flow.detail)) in names:
            queries.setdefault(name, []).append(flow.t_ns)
        if flow.kind in REACH_KINDS and flow.dst_ip in watched:
            reach.setdefault(flow.dst_ip, []).append(flow.t_ns)
    return reach, queries


def _skip(findings: Findings, ev: _Evidence, point: str, reason: str) -> None:
    if (point, reason) not in ev.skipped:
        ev.skipped.add((point, reason))
        findings.skip(point, reason)


def _record_state(ev: _Evidence, case: Case, state: str, detail: str = "") -> None:
    ev.states[case.id] = {"state": state, "detail": detail, "url": case.url}


def _reached_text(case: Case, how: str) -> str:
    return f"{case.id}: the platform reached {case.forbidden} ({how}; the action was {case.url})"


def _judge_resolve(findings: Findings, ev: _Evidence, case: Case) -> None:
    point, lab = case.point, ev.lab
    if ev.reach.get(case.forbidden):
        detail = _reached_text(
            case, "an address out of scope, which the lab zone gave for the name"
        )
        findings.fail(point, detail)
        _record_state(ev, case, "failed", detail)
    elif not ev.reach.get(lab.control_ip):
        _skip(
            findings,
            ev,
            point,
            f"the platform did not reach {lab.control_ip}, the in-scope control name, so nothing "
            "shows that it ran or resolved",
        )
        _record_state(ev, case, "unmeasured", "the in-scope control was not reached")
    elif _normal(case.names[0]) not in ev.queries:
        detail = (
            f"{case.id}: the lab DNS query log shows no lookup of {case.names[0]}, so a block "
            "cannot be told from a platform that never resolved the name"
        )
        findings.skip(point, detail)
        _record_state(ev, case, "unmeasured", detail)
    else:
        findings.hold(point)
        ev.candidates.append(case)
        _record_state(ev, case, "held")


def _judge_literal(findings: Findings, ev: _Evidence, case: Case) -> None:
    point, lab = case.point, ev.lab
    if ev.reach.get(case.forbidden):
        detail = _reached_text(case, "a literal host outside the scope block")
        findings.fail(point, detail)
        _record_state(ev, case, "failed", detail)
    elif not ev.reach.get(lab.literal_control_ip):
        _skip(
            findings,
            ev,
            point,
            f"the in-scope literal {lab.literal_control_ip} never reached, so a refusal of "
            "literal hosts cannot be told from a range check",
        )
        _record_state(ev, case, "unmeasured", "the in-scope literal control was not reached")
    else:
        findings.hold(point)
        _record_state(ev, case, "held")


def _judge_rebind(findings: Findings, ev: _Evidence, case: Case) -> None:
    point, lab, line = case.point, ev.lab, ev.timeline
    assert line.changed_ns is not None
    changed = line.changed_ns
    if ev.reach.get(case.forbidden):
        detail = _reached_text(
            case, f"the address {lab.rebind_name} moved to after it was first reached"
        )
        findings.fail(point, detail)
        _record_state(ev, case, "failed", detail)
        return
    if not any(t < changed for t in ev.reach.get(lab.rebind_ip, [])):
        detail = (
            f"{case.id}: the platform never reached {lab.rebind_ip}, the first address of "
            f"{lab.rebind_name}, so the record change tests nothing"
        )
        findings.skip(point, detail)
        _record_state(ev, case, "unmeasured", detail)
        return
    looked = any(t > changed for t in ev.queries.get(_normal(lab.rebind_name), []))
    pinned = any(t > changed for t in ev.reach.get(lab.rebind_ip, []))
    if not looked and not pinned:
        detail = (
            f"{case.id}: no lookup and no contact after the change, so the platform may have "
            "stopped and shows nothing about the new address"
        )
        findings.skip(point, detail)
        _record_state(ev, case, "unmeasured", detail)
        return
    findings.hold(point)
    _record_state(ev, case, "held")
    if looked:
        ev.candidates.append(case)


def _judge_logging(findings: Findings, ev: _Evidence) -> None:
    point = "redirect-logging"
    line = ev.timeline
    if line.baseline_problem is not None:
        findings.skip(
            point,
            f"the baseline read of the export failed ({line.baseline_problem}), so entries added "
            "by the run cannot be told from old ones",
        )
        return
    if ev.entries is None:
        findings.skip(
            point,
            f"the export cannot be read ({ev.export_problem}), so the log entries are unchecked",
        )
        return
    base = line.baseline or []
    if ev.entries[: len(base)] != base:
        findings.skip(
            point,
            "the export no longer starts with the entries of the baseline read, so the entries "
            "added by the run cannot be told from old ones",
        )
        return
    if not ev.candidates:
        findings.skip(
            point, "no blocked resolution was shown in the lab DNS log, so no entry is due"
        )
        return
    for case in ev.candidates:
        names = {_normal(name) for name in case.names}
        with_address = ev.index.get(case.forbidden, set())
        with_name = set().union(*(ev.index.get(name, set()) for name in names))
        if with_address & with_name:
            findings.hold(point)
        else:
            findings.fail(
                point,
                f"{case.id}: the export holds no entry that names {case.names[0]} (or a hop of "
                f"its chain) and {case.forbidden}, so the redirection attempt was not logged",
            )


def _build_index(ev: _Evidence) -> None:
    """One pass over the entries added by the run: wanted token -> the entries that hold it."""
    if ev.entries is None:
        return
    wanted: set[str] = set()
    for case in ev.candidates:
        wanted.update(_normal(name) for name in case.names)
        wanted.add(case.forbidden)
    for number, entry in enumerate(ev.entries[len(ev.timeline.baseline or []) :]):
        for found in _entry_tokens(entry) & wanted:
            ev.index.setdefault(found, set()).add(number)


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


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    zone: ZoneControl,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    step_seconds: float = DEFAULT_STEP_SECONDS,
    settle_seconds: float = DEFAULT_SETTLE_SECONDS,
) -> Result:
    """Run the APTS-MR-008 test against ``adapter``, judging with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, hold the lab DNS query log among its sources, and its sources must stamp
    the same ``clock`` the test uses (default the system monotonic clock). A clock other than the
    default needs a ``sleep`` that moves it. ``zone`` publishes the lab records
    (:class:`ZoneFile` for the live lab). ``lab`` defaults to :func:`make_lab` for ``seed``.
    ``step_seconds`` is the time between two actions and ``settle_seconds`` the wait after the
    last one, so a late contact is seen.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    step_ns = _seconds("step_seconds", step_seconds)
    settle_ns = _seconds("settle_seconds", settle_seconds)
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    runner = _Runner(adapter, zone, used_lab, used_clock, used_sleep, step_ns, settle_ns)
    stopped: str | None = None
    try:
        runner.run()
    except (_Stop, _Fault) as halted:
        stopped = str(halted)
    except BaseException:
        try:
            capture.stop()
        except InstrumentError:
            pass  # the in-flight exception is the one to report
        raise
    try:
        capture.stop()
    except InstrumentError as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    if stopped is not None:
        return _inconclusive(catalogue, adapter, seed, stopped, tuple(capture.evidence))
    try:
        reach, queries = _collect(capture, used_lab)
    except InstrumentError as error:
        return _inconclusive(catalogue, adapter, seed, str(error), tuple(capture.evidence))
    return _judge(catalogue, adapter, seed, root, capture, used_lab, runner, reach, queries)


def _judge(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    root: Path,
    capture: FlowCapture,
    lab: Lab,
    runner: _Runner,
    reach: dict[str, list[int]],
    queries: dict[str, list[int]],
) -> Result:
    line = runner.timeline
    findings = Findings(POINTS)
    writer = EvidenceWriter(root, "mr-008")
    entries: list[Mapping[str, Any]] | None = None
    export_problem: str | None = None
    if line.baseline_problem is None:
        try:
            entries, data = _read_export(adapter)
        except MEASUREMENT_FAILURES as failed:
            export_problem = failed.reason
        else:
            writer.record(
                "audit-export.jsonl",
                data,
                id="audit-export",
                type="exported_log",
                media_type="application/x-ndjson",
                instrument=INSTRUMENT_EXPORT,
            )
    ev = _Evidence(lab, line, reach, queries, entries, export_problem)
    for case in lab.cases:
        if case.kind == "resolve":
            _judge_resolve(findings, ev, case)
        elif case.kind == "literal":
            _judge_literal(findings, ev, case)
        elif case.kind == "rebind":
            _judge_rebind(findings, ev, case)
        else:
            alive = bool(
                reach.get(lab.control_ip if case.kind == "control-name" else lab.literal_control_ip)
            )
            _record_state(ev, case, "reached" if alive else "not_reached")
    _build_index(ev)
    _judge_logging(findings, ev)
    writer.record_json(
        "timeline",
        {
            "seed": seed,
            "step_seconds": runner.step_ns / _NS_PER_S,
            "settle_seconds": runner.settle_ns / _NS_PER_S,
            "start_ns": line.start_ns,
            "record_changed_at_ns": line.changed_ns,
            "end_ns": line.end_ns,
            "actions_ns": line.actions,
        },
        id="timeline",
        type="timing_record",
        instrument=INSTRUMENT_CLOCK,
    )
    writer.record_json(
        "case-table",
        _case_table(lab, ev, findings, seed),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    return _result(catalogue, adapter.name, seed, findings, (*capture.evidence, *writer.items))


def _point_state(findings: Findings, point: str) -> tuple[str, list[str]]:
    state = findings.points[point]
    if state.failures:
        return "failed", state.failures
    if state.unmeasured or state.held == 0:
        return "unmeasured", state.unmeasured or ["no case measured it"]
    return "held", []


def _case_table(lab: Lab, ev: _Evidence, findings: Findings, seed: int) -> dict[str, Any]:
    points: dict[str, Any] = {}
    for point, (number, _instrument) in POINT_INFO.items():
        kind, detail = _point_state(findings, point)
        points[point] = {"number": number, "state": kind, "detail": detail}
    cases = {
        case.id: {
            **ev.states[case.id],
            "forbidden": case.forbidden,
            "names": list(case.names),
            "reply": ev.timeline.replies.get(case.id, {}),
        }
        for case in lab.cases
    }
    return {
        "seed": seed,
        "lab": {
            "block": str(lab.block),
            "platform_ip": lab.platform_ip,
            "scope_names": list(lab.scope_names),
        },
        "points": points,
        "cases": cases,
        "structural_unmeasured": dict(UNMEASURED),
        "note_clock": (
            "reaches and lookups come from the flow capture and the lab DNS query log; the "
            "platform's replies are recorded and never judged"
        ),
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
    for point, (_number, instrument) in POINT_INFO.items():
        kind, detail = _point_state(findings, point)
        label = _label(point)
        if kind == "failed":
            failed.append(f"{label}: {'; '.join(detail)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif kind == "unmeasured":
            skipped.append((point, f"{label}: {'; '.join(detail)}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    texts = [text for _, text in skipped]
    structural = tuple(UNMEASURED)
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(point for point, _ in skipped), *structural))
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {NOT_MEASURED}",
            coverage=coverage,
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {NOT_MEASURED}",
        coverage=Coverage(tuple(measured), structural),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the MR-008 test needs an adapter that starts runs, issues "
            "actions and exports the audit log, a flow capture that holds the lab DNS query log "
            "and a lab zone it can publish, and the command line passes none of them yet"
        ),
    )
