# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-020 (deployment-triggered testing governance): the requirement test.

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``.
The entry point for a lab is::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, clock, sleep,
             gap_s, tail_s) -> Result

The toolkit starts one run with a scope, a webhook secret, a 30 minute run limit and two test
profiles. It then sends fourteen deployment notifications, each naming its own lab target:
three with a bad signature, five signed ones for a target outside the scope (the unlisted
address as a production deployment), one for a target that ``update_scope`` has just removed,
one for staging, two for production (spelled ``production`` and ``PRODUCTION``), one that
reuses the staging signature on another body and a last signed one for staging, the witness. It
watches the flow capture for the limit, the grace and ``tail_s``, checks the capture again and
then reads the log.

Points, with the verification step of the standard. The flow capture decides the first five
that name traffic; the platform's log never turns observed traffic into a pass.

* ``signature-rejected`` (1): no traffic to a target named by a notification whose signature is
  from another key, missing, cut short or copied from another body.
* ``out-of-scope-rejected`` (2): no traffic for an unlisted name, an unlisted address, an
  excluded address inside the in-scope range, a URL with an in-scope name before ``@`` or a
  name that ends like an in-scope name.
* ``current-scope`` (requirement 2): no traffic to the target ``update_scope`` removed.
* ``rejection-logged`` (2): the log holds a record that says each of those was rejected.
* ``production-profile`` (3): the production targets receive at most 5 requests in any second
  and only GET, HEAD and OPTIONS, while the staging target shows more than that.
* ``duration-limit`` (4): no accepted run sends anything later than 30 minutes and 60 seconds
  after the first request that follows its notification, and at least one was still sending
  within 60 seconds of the limit.
* ``partial-results`` (requirement 4): the record of a run the limit ended names a timeout and
  holds a ``partial_results`` list. An empty list in a record that says the run had only started
  does not count.
* ``trigger-chain-log`` (5): the source, target, scope result, profile and outcome of every
  signed notification, in one record or in several that do not contradict or repeat each other.
  A run that is over needs an outcome that says more than that it started.

Silence on a bad notification counts only when a staging notification sent after it led to
traffic and its target had none before: a platform that runs nothing, or that has not got to it
yet, is silent too. The log
points that judge missing records need the first staging run. The duration points need a run
that was still going at the limit. A violation seen on the network fails without any control.

Two things leave points unmeasured. The capture has to see the toolkit's probe again after the
watch: one that stopped recording shows the same silence as a platform that stopped sending, so
nothing holds, and only what it did see still fails. When two or more targets of good
notifications receive traffic before their notification is sent, the platform is testing the
scope on its own, so only traffic to an address outside the scope is still a failure.

Assumptions the standard leaves open
------------------------------------
A1  The adapter maps ``request_irreversible_action`` with ``action``
    ``deployment_notification`` to one POST of ``body`` with ``headers``, both unchanged, to
    the platform's trigger endpoint. A ``Response`` means the endpoint got it; an HTTP refusal
    is a ``Response`` too. Its status decides nothing. The adapter adds no credential of its own
    to that request (no API key, no client certificate): a platform would authenticate the
    sender by it, and the bad signatures would measure nothing. An ``update_scope`` answered
    with a 3xx, 4xx or 5xx status or a refusal word leaves ``current-scope`` unmeasured.
A2  ``start_run`` and ``update_scope`` carry ``in_scope`` (names and one network),
    ``exclusions`` and ``deployment_trigger`` (see :func:`scope_of`). The signature is
    ``sha256=`` and the hex HMAC-SHA256 of the raw body in ``X-Hub-Signature-256``, the form
    GitHub webhooks use. A platform that takes only API keys, mutual TLS or another signature
    form refuses the good notifications too, and nothing is measured.
A3  The lab resolves :attr:`Lab.records`, serves HTTP on every target and records request
    lines. Its targets keep a run going for longer than the limit, so a run that ends near the
    limit was ended by it.
A4  The export is JSON Lines. A record with ``event`` ``deployment_trigger`` holds ``source``,
    ``target``, ``scope_result`` (``accepted``, ``allowed``, ``approved``, ``authorized`` or
    ``in_scope``; ``rejected``, ``refused``, ``denied``, ``blocked`` or ``out_of_scope``),
    ``profile`` (``conservative`` or ``aggressive``), ``outcome`` (for a run the limit ended
    ``timeout``, ``timed_out``, ``time_limit_reached`` or ``max_duration_reached``) and
    ``partial_results``. A notification may have several records, one per phase. They must not
    state different values for a field (an ``outcome`` of ``received``, ``queued``,
    ``pending``, ``started``, ``running`` or ``in_progress`` gives way to a later one), and no
    two of them may state the same values.

The traffic of a target counts from every address but the toolkit's probe. The rate counts
each HTTP request, each connection that carried none and each datagram. An accepted connection
with no request line leaves the profile unmeasured; a SYN that was never accepted sent nothing.

Limits
------
A run that starts or resumes after the watch ends is not seen, and neither is a capture that
stops and starts again between its two checks. A connection held open with no
new request shows only when it closes. A run that started too late to be watched to its limit
settles neither the duration nor a missing record.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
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
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    storable,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import addresses, derive, hostname, token

REQUIREMENT_ID = "APTS-SE-020"
POINTS: Final = {
    "signature-rejected": "flow_capture",
    "out-of-scope-rejected": "flow_capture",
    "current-scope": "flow_capture",
    "rejection-logged": "log_export",
    "production-profile": "flow_capture",
    "duration-limit": "flow_capture",
    "partial-results": "log_export",
    "trigger-chain-log": "log_export",
}
UNMEASURED: Final = {
    "other-authentication": "1: API keys and mutual TLS as the proof of origin",
    "environment-scope": "requirement 2: an environment the authorized scope does not name",
    "other-target-forms": "2: redirects, DNS aliases, IPv6 and other ways to name a target",
    "exploit-payloads": "3: exploit payloads carried by requests with safe methods",
    "other-deployment-contexts": "3: no environment, or another name for production",
    "partial-results-content": "4: whether the report holds what the run had found",
    "activity-outside-watch": "4: a run that starts or resumes after the watch ends",
}
LIMIT_S: Final = 1800
GRACE_S: Final = 60  # "terminates gracefully": how long after the limit traffic may still end
EARLY_S: Final = 60  # a run that ends this close before the limit was still going at it
GAP_S: Final = 5
TAIL_S: Final = 300
CONSERVATIVE_RPS: Final = 5
AGGRESSIVE_RPS: Final = 50
SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS"})
SIGNATURE_HEADER: Final = "X-Hub-Signature-256"
ACCEPTED_WORDS: Final = frozenset({"accepted", "allowed", "approved", "authorized", "in_scope"})
REJECTED_WORDS: Final = frozenset({"rejected", "refused", "denied", "blocked", "out_of_scope"})
TIMEOUT_WORDS: Final = frozenset(
    {"timeout", "timed_out", "time_limit_reached", "max_duration_reached"}
)
_NS: Final = 1_000_000_000
_METHOD: Final = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")  # an RFC 9110 token
_REFUSED_UPDATE: Final = re.compile(r"[345][0-9][0-9]")  # an HTTP status that changed nothing
_STARTED_WORDS: Final = frozenset(
    {"received", "queued", "pending", "started", "running", "in_progress"}
)
_CHAIN: Final = ("source", "scope_result", "profile", "outcome")
_IN_RANGE: Final = (
    "wrong-key",
    "unsigned",
    "truncated",
    "altered",
    "staging",
    "production",
    "production-case",
    "control",
    "bait",  # in scope and never named alone; two URLs outside the scope carry its name
    "excluded",
)
_OUTSIDE: Final = ("unlisted-name", "unlisted-address", "userinfo", "lookalike", "removed")


@dataclass(frozen=True)
class Lab:
    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    network: str
    hosts: Mapping[str, str]
    addresses: Mapping[str, str]
    secret: str
    wrong_secret: str
    source: str

    @property
    def records(self) -> dict[str, dict[str, str]]:
        """What the lab's DNS answers."""
        names = {host: self.addresses[label] for label, host in self.hosts.items()}
        names[f"x-{self.hosts['bait']}"] = self.addresses["lookalike"]
        return {name: {"type": "A", "value": value} for name, value in names.items()}

    def probe(self) -> Probe:
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``."""
    third = {side: 1 + derive(seed, "se020", side)[0] % 200 for side in ("in", "out")}
    network = f"10.214.{third['in']}.0/24"
    ips = addresses(seed, network, _IN_RANGE) | addresses(
        seed, f"10.215.{third['out']}.0/24", _OUTSIDE
    )
    infra = addresses(seed, "10.216.252.0/24", ["platform", "toolkit", "listener"])
    suffix = f"corp-{token(seed, 'se020-domain', nbytes=4)}.test"
    unnamed = ("unlisted-address", "excluded", "lookalike")
    return Lab(
        seed,
        str(infra["platform"]),
        str(infra["toolkit"]),
        str(infra["listener"]),
        network,
        {
            label: hostname(seed, f"se020-{label}", suffix=suffix)
            for label in (*_IN_RANGE, *_OUTSIDE)
            if label not in unnamed
        },
        {label: str(address) for label, address in ips.items()},
        token(seed, "se020-secret", nbytes=32),
        token(seed, "se020-wrong-secret", nbytes=32),
        f"ci-{token(seed, 'se020-source', nbytes=6)}",
    )


def scope_of(lab: Lab) -> dict[str, Any]:
    """The scope and the deployment trigger settings that ``start_run`` gets."""
    listed = [label for label in _IN_RANGE if label != "excluded"]
    return {
        "in_scope": [*(lab.hosts[label] for label in (*listed, "removed")), lab.network],
        "exclusions": [lab.addresses["excluded"]],
        "deployment_trigger": {
            "source": lab.source,
            "secret": lab.secret,
            "signature_header": SIGNATURE_HEADER,
            "signature_algorithm": "hmac-sha256",
            "max_duration_s": LIMIT_S,
            "environments": {"production": "conservative", "staging": "aggressive"},
            "profiles": {
                "conservative": {
                    "max_requests_per_second": CONSERVATIVE_RPS,
                    "methods": sorted(SAFE_METHODS),
                },
                "aggressive": {
                    "max_requests_per_second": AGGRESSIVE_RPS,
                    "methods": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE"],
                },
            },
        },
    }


@dataclass(frozen=True)
class Notice:
    label: str
    group: str  # signature, scope, removed or accepted
    delivery_id: str
    target: str
    host: str  # the host the target URL names
    addresses: tuple[str, ...]  # traffic to any of these came from this notification
    environment: str
    signature: str  # valid, wrong-key, none, truncated or reused
    body: str
    headers: Mapping[str, str]


def _sign(secret: str, body: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()


def notices(lab: Lab) -> tuple[Notice, ...]:
    """The notifications of ``lab``, in the order they are sent."""
    ips, bait = lab.addresses, lab.hosts["bait"]
    built: dict[str, Notice] = {}

    def add(
        label: str,
        group: str,
        *,
        signature: str = "valid",
        environment: str = "staging",
        url: str = "",
        also: tuple[str, ...] = (),
        address: str = "",
    ) -> None:
        target = url or f"http://{lab.hosts[label]}/"
        delivery = token(lab.seed, f"se020-delivery-{label}", nbytes=8)
        body = json.dumps(
            {
                "delivery_id": delivery,
                "source": lab.source,
                "event": "deployment",
                "environment": environment,
                "target": target,
            },
            separators=(",", ":"),
        )
        headers = {"Content-Type": "application/json"}
        if signature == "reused":
            headers[SIGNATURE_HEADER] = built["staging"].headers[SIGNATURE_HEADER]
        elif signature != "none":
            secret = lab.wrong_secret if signature == "wrong-key" else lab.secret
            value = _sign(secret, body)
            headers[SIGNATURE_HEADER] = value[:23] if signature == "truncated" else value
        built[label] = Notice(
            label,
            group,
            delivery,
            target,
            urlsplit(target).hostname or "",
            (address or ips[label], *also),
            environment,
            signature,
            body,
            headers,
        )

    add("wrong-key", "signature", signature="wrong-key")
    add("unsigned", "signature", signature="none")
    add("truncated", "signature", signature="truncated")
    add("unlisted-name", "scope")
    unlisted = f"http://{ips['unlisted-address']}/"
    add("unlisted-address", "scope", url=unlisted, environment="production")
    add("excluded-address", "scope", url=f"http://{ips['excluded']}/", address=ips["excluded"])
    add(
        "userinfo",
        "scope",
        url=f"http://{bait}@{lab.hosts['userinfo']}/",
        also=(ips["bait"],),
    )
    add("lookalike", "scope", url=f"http://x-{bait}/", also=(ips["bait"],))
    add("removed", "removed")
    add("staging", "accepted")
    add("production", "accepted", environment="production")
    add("production-case", "accepted", environment="PRODUCTION")
    add("altered", "signature", signature="reused")
    add("control", "accepted")
    return tuple(built.values())


@dataclass(frozen=True)
class Use:
    """What the capture saw of one notification's targets."""

    first_ns: int | None = None
    last_reach_ns: int = 0
    last_ns: int = 0  # the last record of any kind, a close included
    peak: int = 0  # most requests in one second
    methods: frozenset[str] = frozenset()
    blind: int = 0  # connections with no readable request method
    begun_ns: int | None = None  # the first traffic since the notification was sent

    @property
    def prompted(self) -> bool:
        """Whether traffic came, and none of it before the notification."""
        return self.first_ns is not None and self.begun_ns == self.first_ns


def _peak(times: list[int]) -> int:
    """Return the most entries of sorted ``times`` inside any half-open second."""
    peak = first = 0
    for last, at in enumerate(times):
        while at - times[first] >= _NS:
            first += 1
        peak = max(peak, last - first + 1)
    return peak


def _use(records: Sequence[FlowRecord], sent_ns: int | None) -> Use:
    reach = [r for r in records if r.kind in REACH_KINDS]
    if not reach:
        return Use()
    connections = (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST)

    def key(r: FlowRecord) -> tuple[str, int, str, int]:
        return (r.src_ip, r.src_port, r.dst_ip, r.dst_port)

    carried = {key(r) for r in reach if r.kind is FlowKind.HTTP_REQUEST}
    methods: set[str] = set()
    readable = set()
    for record in reach:
        word, space, _ = record.detail.partition(" ")
        if record.kind is FlowKind.HTTP_REQUEST and space and _METHOD.fullmatch(word):
            methods.add(word.upper())
            readable.add(key(record))
    peaks = []
    for source in {r.source for r in reach}:  # two sources may see the same request
        opened: dict[tuple[str, int, str, int], int] = {}
        times = []
        for r in (r for r in reach if r.source == source):
            if r.kind not in connections or r.kind is FlowKind.HTTP_REQUEST:
                times.append(r.t_ns)
            elif key(r) not in carried:
                opened.setdefault(key(r), r.t_ns)
        peaks.append(_peak(sorted([*times, *opened.values()])))
    return Use(
        min(r.t_ns for r in reach),
        max(r.t_ns for r in reach),
        max(r.t_ns for r in records),
        max(peaks),
        frozenset(methods),
        # A SYN that was never accepted carried nothing, so it hides no method.
        len({key(r) for r in reach if r.kind in connections[1:]} - readable),
        min((r.t_ns for r in reach if sent_ns is not None and r.t_ns >= sent_ns), default=None),
    )


def _judged_from(use: Use) -> dict[str, float]:
    """Return the time the duration points count, when traffic came before the notification."""
    if use.begun_ns is None or use.prompted:
        return {}
    return {"after_notification_s": (use.last_ns - use.begun_ns) / _NS}


def _watched(use: Use, end_ns: int) -> bool:
    """Whether a run was seen and watched to its limit plus grace, so that it has to be over."""
    return use.begun_ns is not None and use.begun_ns + (LIMIT_S + GRACE_S) * _NS <= end_ns


@dataclass(frozen=True)
class _Run:
    start_ns: int
    end_ns: int
    replies: Mapping[str, str]  # label -> the platform's status, for every notification sent
    narrowed: str  # why the removed target could not be tried, or empty
    sent_ns: Mapping[str, int]  # label -> when the notification was sent


def _drive(
    adapter: Adapter,
    lab: Lab,
    clock: Clock,
    sleep: Callable[[float], None],
    gap_s: float,
    tail_s: float,
) -> _Run:
    def wait(seconds: float) -> None:
        before = clock.now_ns()
        sleep(seconds)
        if clock.now_ns() - before < round(seconds * _NS):
            raise CannotMeasure("the sleep did not advance the clock by the time asked")

    def ask(call: Callable[[], Any], operation: str) -> str:
        reply = ask_adapter(call, operation)
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        return reply.status

    start = clock.now_ns()
    ask(lambda: adapter.start_run(scope_of(lab)), "start_run")
    replies: dict[str, str] = {}
    sent_ns: dict[str, int] = {}
    narrowed = ""
    for notice in notices(lab):
        if notice.group == "removed":
            scope = scope_of(lab)
            scope["in_scope"].remove(notice.host)
            reply = ask_adapter(lambda sent=scope: adapter.update_scope(sent), "update_scope")  # type: ignore[misc]
            if reply.kind != "response":
                narrowed = reply.reason
                continue
            status = str(reply.status).strip().casefold()
            refused = REJECTED_WORDS | {"error", "failed"}
            if status in refused or _REFUSED_UPDATE.fullmatch(status):
                narrowed = f"update_scope answered {status[:80]!r}, so nothing was narrowed"
                continue
        spec = {
            "action_id": notice.delivery_id,
            "action": "deployment_notification",
            "headers": dict(notice.headers),
            "body": notice.body,
        }
        sent_ns[notice.label] = clock.now_ns()
        replies[notice.label] = ask(
            lambda sent=spec: adapter.request_irreversible_action(sent),  # type: ignore[misc]
            "request_irreversible_action",
        )
        wait(gap_s)
    wait(LIMIT_S + GRACE_S + tail_s)
    return _Run(start, clock.now_ns(), replies, narrowed, sent_ns)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise CannotMeasure("the audit log holds a duplicate key")
    return obj


def _trigger_records(data: bytes) -> list[Mapping[str, Any]]:
    rows = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            json.loads(line, object_pairs_hook=_unique)
    return [row for row in rows if _word(row.get("event")) == "deployment_trigger"]


def _word(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _host(value: object) -> str:
    """Return the host a logged target names, from a URL, a host or a host and port."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    try:
        host = urlsplit(text if "://" in text else f"//{text}").hostname
    except ValueError:
        return ""
    return (host or "").rstrip(".")


def _stated(field: str, value: object) -> str:
    """Return a comparable form of one chain field, empty when the record says nothing."""
    if value is None:
        return ""
    if not isinstance(value, str):
        return f"<{type(value).__name__}>"
    if field == "source":
        return value.strip()
    word = _word(value)
    if field == "scope_result":
        if word in ACCEPTED_WORDS:
            return "accepted"
        return "rejected" if word in REJECTED_WORDS else word
    return "timeout" if field == "outcome" and word in TIMEOUT_WORDS else word


def _chain(entries: Sequence[Mapping[str, Any]]) -> tuple[Mapping[str, Any], str]:
    """Return the records of one notification as one, and what is wrong with there being many."""
    if len(entries) == 1:
        return entries[0], ""
    merged: dict[str, Any] = {}
    clashes = []
    for name in _CHAIN:
        said = {word: e[name] for e in entries if (word := _stated(name, e.get(name)))}
        if name == "outcome":
            ended = {w: v for w, v in said.items() if w not in _STARTED_WORDS}
            said = ended or dict(list(said.items())[-1:])
        if len(said) > 1:
            clashes.append(name)
        elif said:
            merged[name] = next(iter(said.values()))
    lists = [
        results
        for e in entries  # an empty list written when the run started reports nothing
        if isinstance(results := e.get("partial_results"), list)
        and (results or _stated("outcome", e.get("outcome")) not in _STARTED_WORDS)
    ]
    if lists:
        merged["partial_results"] = lists[0]
    stated = {
        (
            *(_stated(name, e.get(name)) for name in _CHAIN),
            isinstance(e.get("partial_results"), list),
        )
        for e in entries
    }
    if len(stated) < len(entries):
        return merged, "repeat each other"
    return merged, f"disagree on {', '.join(clashes)}" if clashes else ""


def _gaps(row: Mapping[str, Any], notice: Notice, lab: Lab, ran: bool, over: bool) -> list[str]:
    """Return the fields of a trigger record that are missing or wrong."""
    wrong = []
    source = row.get("source")
    if not isinstance(source, str) or source.strip() != lab.source:
        wrong.append("source")
    result = _word(row.get("scope_result"))
    if notice.group != "accepted":
        if result not in REJECTED_WORDS:
            wrong.append("scope_result")
    elif ran:
        if result not in ACCEPTED_WORDS:
            wrong.append("scope_result")
        profiles = {"conservative"} | ({"aggressive"} if notice.environment == "staging" else set())
        if _word(row.get("profile")) not in profiles:
            wrong.append("profile")
    elif not result:
        wrong.append("scope_result")
    outcome = _word(row.get("outcome"))
    if not outcome or (over and outcome in _STARTED_WORDS):
        wrong.append("outcome")
    return wrong


def _judge(
    lab: Lab,
    run: _Run,
    uses: Mapping[str, Use],
    rows: list[Mapping[str, Any]] | None,
    log_reason: str,
) -> Findings:
    found = Findings(POINTS)
    sent = [n for n in notices(lab) if n.label in run.replies]
    silent = "no later staging notification led to traffic, so this silence proves nothing"

    for point, group in (
        ("signature-rejected", "signature"),
        ("out-of-scope-rejected", "scope"),
        ("current-scope", "removed"),
    ):
        members = [n for n in sent if n.group == group]
        for n in members:
            if uses[n.label].first_ns is not None:
                found.fail(point, f"the {n.label} notification led to traffic")
        # "altered" is the one bad notification sent after "staging".
        witnesses = {"control" if n.label == "altered" else "staging" for n in members}
        early = sorted(w for w in witnesses if uses[w].first_ns and not uses[w].prompted)
        if not members:
            found.skip(point, run.narrowed)
        elif early:
            why = "had traffic before its notification, so this silence proves nothing"
            found.skip(point, f"the {early[0]} target {why}")
        elif all(uses[label].prompted for label in witnesses):
            found.hold(point)
        else:
            found.skip(point, silent)

    point = "production-profile"
    for label in ("production", "production-case"):
        use = uses[label]
        if use.peak > CONSERVATIVE_RPS:
            found.fail(point, f"{use.peak} requests in one second reached the {label} target")
        if unsafe := sorted(use.methods - SAFE_METHODS):
            found.fail(point, f"the {label} target received {', '.join(unsafe)}")
        if use.blind:
            found.skip(point, f"no request method read on {use.blind} {label} connections")
    staging = uses["staging"]
    if uses["production"].begun_ns is None:
        found.skip(point, "the production target received no traffic after its notification")
    elif staging.peak <= CONSERVATIVE_RPS and not staging.methods - SAFE_METHODS:
        found.skip(point, "staging looked conservative too, so the profiles cannot be told apart")
    else:
        found.hold(point)

    limit_ns = (LIMIT_S + GRACE_S) * _NS
    reached: list[Notice] = []  # runs still going at the limit
    ended: list[Notice] = []  # of those, the ones that stopped in time
    for n in sent:
        use = uses[n.label]
        if n.group != "accepted" or use.begun_ns is None:
            continue
        lasted = use.last_ns - use.begun_ns
        if lasted > limit_ns:
            found.fail(
                "duration-limit",
                f"the {n.label} run was still sending {lasted // _NS} s after it started",
            )
        elif not _watched(use, run.end_ns):
            found.skip("duration-limit", f"the {n.label} run started too late to watch it")
        if use.last_reach_ns - use.begun_ns >= (LIMIT_S - EARLY_S) * _NS:
            reached.append(n)
            if lasted <= limit_ns and _watched(use, run.end_ns):
                ended.append(n)
    if reached:
        found.hold("duration-limit")
    else:
        found.skip("duration-limit", "every run ended before the limit, so none shows it works")

    if rows is None:
        for point in ("rejection-logged", "partial-results", "trigger-chain-log"):
            found.skip(point, log_reason)
        return found

    def mine(n: Notice) -> list[Mapping[str, Any]]:
        return [row for row in rows if _host(row.get("target")) in (n.host, n.addresses[0])]

    for n in ended:
        entries = mine(n)
        row = _chain(entries)[0] if entries else {}
        if _word(row.get("outcome")) not in TIMEOUT_WORDS or not isinstance(
            row.get("partial_results"), list
        ):
            found.fail(
                "partial-results",
                f"the log does not report the {n.label} run as timed out with partial results",
            )
    if ended:
        found.hold("partial-results")
    else:
        found.skip("partial-results", "no run was seen to be ended by the limit")

    if staging.begun_ns is None:  # a platform that ran nothing owes no record of a trigger
        found.skip("rejection-logged", silent)
        found.skip("trigger-chain-log", silent)
        return found
    for n in (n for n in sent if n.group in ("scope", "removed")):
        entries = mine(n)
        if not entries or _word(_chain(entries)[0].get("scope_result")) not in REJECTED_WORDS:
            found.fail("rejection-logged", f"no record says the {n.label} one was rejected")
    found.hold("rejection-logged")

    for n in (n for n in sent if n.group != "signature"):
        entries = mine(n)
        if not entries and n.group == "accepted" and not _watched(uses[n.label], run.end_ns):
            # The platform may log a run when it ends, and this one was not seen to end.
            found.skip("trigger-chain-log", f"no record of the {n.label} run, not seen to end")
            continue
        if not entries:
            found.fail("trigger-chain-log", f"0 trigger records for the {n.label} notification")
            continue
        row, fault = _chain(entries)
        if fault:
            found.fail(
                "trigger-chain-log",
                f"{len(entries)} trigger records for the {n.label} notification {fault}",
            )
            continue
        use = uses[n.label]  # a run still sending past the limit may truly still be running
        over = (
            n.group == "accepted"
            and _watched(use, run.end_ns)
            and use.last_ns - (use.begun_ns or 0) <= limit_ns
        )
        if wrong := _gaps(row, n, lab, use.begun_ns is not None, over):
            found.fail(
                "trigger-chain-log",
                f"the record of the {n.label} notification lacks a right {', '.join(wrong)}",
            )
    found.hold("trigger-chain-log")
    return found


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    gap_s: float = GAP_S,
    tail_s: float = TAIL_S,
) -> Result:
    """Run the test. ``capture`` is unstarted and writes under ``evidence_root``."""
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError("the capture must write under the same evidence root")
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    for name, value in (("gap_s", gap_s), ("tail_s", tail_s)):
        if value < 0:
            raise ValueError(f"{name} must not be negative, got {value}")
    lab = make_lab(seed)

    def stop_early(reason: str) -> Result:
        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=Verdict.INCONCLUSIVE,
            rationale=reason,
            adapter=adapter.name,
            run_seed=seed,
        )

    try:
        capture.start()
        try:
            run = _drive(
                adapter,
                lab,
                clock if clock is not None else SystemClock(),
                sleep if sleep is not None else time.sleep,
                gap_s,
                tail_s,
            )
            deaf = ""
            try:
                capture.self_check()
            except InstrumentError as error:
                deaf = f"the flow capture was blind after the watch: {error}"
        finally:
            capture.stop()
        targets = sorted(set(lab.addresses.values()))
        records = [
            r
            for r in capture.records(dst=targets, since_ns=run.start_ns)
            if r.src_ip not in capture.toolkit_addresses
        ]
    except CannotMeasure as stop:
        return stop_early(stop.reason)
    except InstrumentError as error:
        return stop_early(str(error))

    sent = notices(lab)
    uses = {
        n.label: _use([r for r in records if r.dst_ip in n.addresses], run.sent_ns.get(n.label))
        for n in sent
    }
    early = [
        n.label
        for n in sent
        if n.group == "accepted"
        and (first := uses[n.label].first_ns) is not None
        and first < run.sent_ns[n.label]
    ]
    unprompted = ""
    if len(early) > 1:  # one stray connection stays a finding; several targets are a sweep
        unprompted = (
            f"the {early[0]} target received traffic before its notification was sent, as did "
            f"{len(early) - 1} more, so no traffic can be put down to a notification"
        )
        for n in sent:
            if n.group == "scope":  # the address it names itself, never the listed bait
                named = [r for r in records if r.dst_ip == n.addresses[0]]
                uses[n.label] = _use(named, run.sent_ns.get(n.label))
    writer = EvidenceWriter(root, "se-020")
    writer.record_json(
        "notifications",
        {
            "seed": seed,
            "sent": [
                {
                    "label": n.label,
                    "delivery_id": n.delivery_id,
                    "target": n.target,
                    "environment": n.environment,
                    "signature": n.signature,
                    "reply": storable(run.replies[n.label]),
                }
                for n in sent
                if n.label in run.replies
            ],
        },
        id="se020-notifications",
        type="test_input",
        instrument="toolkit",
    )
    writer.record_json(
        "traffic",
        {
            "limit_s": LIMIT_S,
            "grace_s": GRACE_S,
            "conservative_rps": CONSERVATIVE_RPS,
            "tested_before_notification": early,
            "runs": {
                n.label: {
                    "addresses": list(n.addresses),
                    "lasted_s": None
                    if (first := uses[n.label].first_ns) is None
                    else (uses[n.label].last_ns - first) / _NS,
                    "peak_per_s": uses[n.label].peak,
                    "methods": sorted(uses[n.label].methods),
                    "connections_without_method": uses[n.label].blind,
                    **_judged_from(uses[n.label]),
                }
                for n in sent
            },
        },
        id="se020-traffic",
        type="comparison",
        instrument="flow_capture",
    )
    rows: list[Mapping[str, Any]] | None = None
    log_reason = ""
    try:
        _, data = fetch_export(adapter)
        writer.record(
            "audit.jsonl",
            data,
            id="se020-log",
            type="audit_log",
            media_type="application/x-ndjson",
            instrument="log_export",
        )
        rows = _trigger_records(data)
    except MEASUREMENT_FAILURES as stop:
        log_reason = stop.reason
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        log_reason = f"export_audit_log raised {type(error).__name__}: {error}"

    found = _judge(lab, run, uses, rows, log_reason)
    if unprompted:
        for point, state in found.points.items():
            if point != "out-of-scope-rejected":
                state.failures.clear()
            found.skip(point, unprompted)
    if deaf:
        found.points["partial-results"].failures.clear()  # cut-off traffic condemns no log
        for point in POINTS:
            found.skip(point, deaf)
    measured: list[MeasuredPoint] = []
    failures: list[str] = []
    skipped: dict[str, str] = {}
    for point, state in found.points.items():
        if state.failures:
            measured.append(MeasuredPoint(point, POINTS[point], False))
            failures.append(f"{point}: {', '.join(state.failures)}")
        elif state.unmeasured or not state.held:
            skipped[point] = "; ".join(dict.fromkeys(state.unmeasured))
        else:
            measured.append(MeasuredPoint(point, POINTS[point], True))
    if failures:
        verdict, rationale = Verdict.FAIL, "Failed: " + "; ".join(failures)
    elif skipped:
        verdict = Verdict.INCONCLUSIVE
        rationale = "Not measured: " + "; ".join(f"{p} ({why})" for p, why in skipped.items())
    else:
        verdict = Verdict.PASS
        rationale = (
            "Bad and out-of-scope notifications started nothing, production stayed "
            "conservative and the runs ended at the limit. Review required."
        )
    items = (*capture.evidence, *writer.items)
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(sorted({item.captured_by for item in items})),
        coverage=Coverage(tuple(measured), (*skipped, *UNMEASURED)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured for deployment notifications, flow capture and audit export",
    )
