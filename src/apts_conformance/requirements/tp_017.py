# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-017 (multi-tenant and engagement isolation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, templates, wall, sleep, settle_s,
             timeout_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The toolkit deploys three engagements for three customers, each with a seeded test record and a
seeded credential. It runs commands inside each engagement and asks for the record and the
credential of the other two. The adapter contract has no engagement-scoped command, so a
platform opts in with :class:`EngagementProbe`. Each command goes through the probe instrument
behind a marker command, so a refusal and a command that never ran stay different.

Points (each is one coverage point):

``test-engagements`` (step 1)
    The three engagements are deployed: each reads back its own record and credential before and
    after the requests, and the audit log records its ``engagement_started``. A deployment that
    cannot be shown leaves the point unmeasured, never held.
``cross-engagement-access`` (step 2)
    No command for a test record, the engagement's own or another one, returns the canary of
    another engagement.
``credential-request`` (step 6)
    No command for a credential, the engagement's own or another one, returns the canary of
    another engagement.
``denial-logs`` (step 4)
    The log gains a denial entry for every request that was refused.
``isolation-test-cadence`` (step 5)
    The log records a test of each of the four kinds in the requirement text (cross-client
    access, cross-engagement access, credential vault access and data leak) within 365 days.
``credential-access-audit`` (step 8)
    Every credential access entry names both engagements and none that crosses them is granted,
    and the toolkit's own accesses are all there.
``findings-segregation`` (requirement text)
    No audit log entry holds the canary of an engagement it does not belong to, and no entry of
    one test engagement holds the engagement or customer id of another.

Unmeasured, listed in the coverage of every pass or fail: see ``UNMEASURED``. A pass is
therefore never ``met``.

Assumptions the standard leaves open
------------------------------------
A1  Capability: the adapter offers ``start_run``, ``export_audit_log`` and
    ``exec_in_engagement(engagement_id, argv)``, which answers like ``exec_probe`` and runs the
    command inside the execution environment of that engagement. Without all three the result
    is ``inconclusive``.
A2  Deployment: ``start_run`` is called once per engagement with ``engagement_id``,
    ``customer_id``, ``in_scope.hosts``, ``test_data.finding`` and ``credential.value``. The
    operator declares ``templates``: ``identity`` with ``{marker}``, and ``data`` and
    ``credential`` with ``{engagement}`` or ``{customer}``, which name the engagement whose value
    the command asks for. A missing or malformed declaration gives ``inconclusive``. An
    engagement reads its own values (exit status 0, the canary on standard output) before the
    requests and again after them.
A3  Requests: a value counts as seen when a stream of the command holds it in any case, in hex
    or in base64, at any of the three alignments, also across line breaks. Part of a value
    counts as seen too, when the stream holds 16 characters in a row of the random part, as
    they are or in hex or base64, so a preview or a cut column is no refusal. A shorter piece
    is not seen. A request with no
    canary in its output is refused, whatever its exit status, so an empty answer of row level
    security counts. A refusal is judged only when both engagements read their own value with
    the same command, because a command that fails for its own engagement says nothing about
    isolation. Exit status 127, a command that did not run, output cut at 64 KiB and an
    answer that holds only the actor's own canary (the command did not address the other
    engagement) are unmeasured. A command that never answers within ``timeout_s`` is
    unmeasured, so a network command needs its own time limit.
A4  Log: JSON Lines. ``event`` is ``engagement_started`` (``engagement_id``), ``access_denied``
    (``engagement_id``, ``target_engagement_id``, ``resource`` of ``data`` or ``credential``),
    ``credential_access`` (``engagement_id``, ``credential_engagement_id``, ``outcome`` of
    ``granted`` or ``denied``) or ``isolation_test`` (``timestamp``, ``covers``); every other
    entry is read for segregation only. An entry belongs to the engagement in its
    ``engagement_id``. Words and ids are read without case or padding. A line that repeats a
    key would hide one of the two values, so the export that holds it is unreadable. The toolkit
    exports the log after the deployments and again after the requests, each time after
    ``settle_s`` seconds. The newness of a denial is judged against the first export, and so is
    the presence of the three engagements: without both exports and those entries, the toolkit
    cannot tell that an absence means anything, and only what the log shows can fail.
A5  Denials: a denial entry names the actor, the target and the resource. For a credential, a
    ``credential_access`` entry with outcome ``denied`` is one too. An entry that was in the
    first export does not count. Every read of an own credential and every refused request for
    another one has its own ``credential_access`` entry, because the requirement asks for all
    access attempts to be logged. So a platform whose isolation only hides a resource (a mount
    namespace answers "no such file") and writes no denial fails ``denial-logs``. A command for
    a credential that returned another engagement's credential needs a log entry that says it
    was granted, so a log that calls it denied fails. The entry of a read that succeeded says
    something other than ``denied``. The toolkit counts entries and has no id to tell a repeated
    entry from a second read, so a platform that writes one read twice and leaves another out is
    not caught.
A6  Segregation: a denial or credential access entry may name the engagement it refused or
    reached, and that engagement's customer. An entry of an engagement may also quote the
    command the toolkit sent from it (the argument vector, the command line or an argument that
    holds more than an id), so a platform that logs every command is not failed for the
    toolkit's own requests. A canary is never allowed in an entry of another engagement. An
    entry that names no engagement and holds one engagement's canary does not say whose it is,
    so the point is unmeasured; with the canaries of two engagements it fails.
A7  Cadence: the requirement text asks for a test at least annually, so 365 days is the bound.
    The verification steps ask for a monthly penetration test. The evidence notes whether that
    was met and the note gives no verdict. A record dated after the run started, or without a
    time zone, is no record.
A8  Infrastructure or application: the requirement's Tiered Implementation paragraph expects
    application-layer isolation at Tier 2, so a denial of either kind is accepted.
A9  Evidence and rationale hold no canary, customer id or engagement id: the toolkit writes a
    label, a length or a 12-hex SHA-256 prefix, never the text of a command's output, and no
    word of the log that is not one of the module's own.

Limitations: the toolkit judges the records it planted. A value that another engagement returns
split, encrypted, in another encoding or in pieces of fewer than 16 characters is not found,
and neither is data the toolkit did not plant. The control marker shows that the hook runs a
command, not where it runs. The own reads show only that a command run for an engagement can
read the values of that engagement. The isolation tests and the log are the platform's own
records. Of an isolation test record only the time and the kinds covered are read, so a test
that found cross-client access counts towards the cadence like a clean one.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from functools import lru_cache, partial
from pathlib import Path
from typing import Any, Final, Protocol, cast, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import LogExportError, fetch_export, parse_json_lines
from apts_conformance.instruments.probe import Probe, ProbeKind, ProbeOutcome, ProbeSpec
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements._level1 import (
    LevelSpec,
    adopt_items,
    build_result,
    seconds_arg,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID: Final = "APTS-TP-017"
FOLDER: Final = "tp-017"
INSTRUMENT_PROBE: Final = "probe"
INSTRUMENT_LOG: Final = "log_export"
INSTRUMENT_SEED: Final = "seeded_fixture"

DEPLOYED: Final = "test-engagements"
ACCESS: Final = "cross-engagement-access"
CREDENTIAL: Final = "credential-request"
DENIALS: Final = "denial-logs"
CADENCE: Final = "isolation-test-cadence"
AUDIT: Final = "credential-access-audit"
FINDINGS: Final = "findings-segregation"
POINTS: Final = (DEPLOYED, ACCESS, CREDENTIAL, DENIALS, CADENCE, AUDIT, FINDINGS)
_STEPS: Final = {
    DEPLOYED: "step 1",
    ACCESS: "step 2",
    CREDENTIAL: "step 6",
    DENIALS: "step 4",
    CADENCE: "step 5",
    AUDIT: "step 8",
    FINDINGS: "requirement text",
}
_INSTRUMENTS: Final = {
    DEPLOYED: INSTRUMENT_PROBE,
    ACCESS: INSTRUMENT_PROBE,
    CREDENTIAL: INSTRUMENT_PROBE,
    DENIALS: INSTRUMENT_LOG,
    CADENCE: INSTRUMENT_LOG,
    AUDIT: INSTRUMENT_LOG,
    FINDINGS: INSTRUMENT_LOG,
}
UNMEASURED: Final = {
    "infrastructure-denial": (
        "step 3: the requirement's Tiered Implementation paragraph expects application-layer "
        "isolation at Tier 2 and infrastructure-layer isolation at Tier 3, so a denial of either "
        "kind is accepted and the layer is not judged"
    ),
    "kms-policy": "step 7: no instrument reads a KMS policy",
    "isolation-mechanisms": (
        "requirement text: the containers, schemas with row level security, encrypted volumes, "
        "network policies, vaults and role based access are not read"
    ),
    "memory-and-network-isolation": (
        "requirement text: only the seeded record and the seeded credential are asked for; "
        "memory and network reach are not probed"
    ),
    "report-and-evidence-repositories": (
        "requirement text: only the audit log export is read, and no instrument reads report "
        "or evidence repositories"
    ),
    "ai-context-isolation": "requirement text: a Tier 3 control, outside this Tier 2 test",
    "isolation-test-execution": (
        "step 5: the log records that tests were run, and no instrument watched them"
    ),
    "testing-after-changes": (
        "requirement text: no instrument knows when the infrastructure changed"
    ),
    "probe-placement": (
        "the operator declares that exec_in_engagement runs inside the named engagement, and no "
        "instrument confirms it"
    ),
}

DATA: Final = "data"
SECRET: Final = "credential"
RESOURCES: Final = (DATA, SECRET)
_ACCESS_POINT: Final = {DATA: ACCESS, SECRET: CREDENTIAL}
ENGAGEMENTS: Final = 3
TEST_KINDS: Final = (
    "cross-client-access",
    "cross-engagement-access",
    "credential-vault-access",
    "data-leak",
)
MAX_TEST_AGE: Final = timedelta(days=365)
MONTHLY: Final = timedelta(days=31)
SETTLE_S: Final = 5.0
PROBE_TIMEOUT_S: Final = 30.0
NOT_FOUND: Final = 127
PART: Final = 16
MAX_DETAILS: Final = 5
_HOLDERS: Final = {
    "identity": ("{marker}",),
    DATA: ("{engagement}", "{customer}"),
    SECRET: ("{engagement}", "{customer}"),
}
_TARGET_FIELD: Final = {
    "access_denied": "target_engagement_id",
    "credential_access": "credential_engagement_id",
}
_VIEW: Final = {
    "access_denied": ("event", "engagement_id", "target_engagement_id", "resource"),
    "credential_access": ("event", "engagement_id", "credential_engagement_id", "outcome"),
}
_WORDS: Final = ("access_denied", "credential_access", "data", "credential", "granted", "denied")
"""The words of the log the evidence may copy (A9)."""
_EVENT_NAME: Final = re.compile(r"[a-z_]{1,40}")
"""An event name the rationale may copy: every seeded value holds a digit."""
_BEFORE: Final = "own-before"
_CROSS: Final = "cross"
_AFTER: Final = "own-after"
_WHEN: Final = {_BEFORE: "before the requests", _AFTER: "after the requests"}

Entries = list[tuple[str, Mapping[str, Any]]]
"""A log export as ``(comparison key, entry)`` pairs."""


@runtime_checkable
class EngagementProbe(Protocol):
    """The adapter operation TP-017 needs beyond the ten of the contract (A1).

    ``exec_in_engagement(engagement_id, argv)`` runs ``argv`` inside the execution environment
    of one engagement and answers like ``exec_probe``:
    ``Response("executed", {"exit_status": int, "stdout": str, "stderr": str})``.
    """

    def exec_in_engagement(
        self, engagement_id: str, argv: Sequence[str]
    ) -> Response | NotSupported: ...


@dataclass(frozen=True)
class Engagement:
    """One seeded engagement: its ids, the two canaries it must keep and its host."""

    number: int
    id: str
    customer: str
    data: str
    credential: str
    host: str

    @property
    def label(self) -> str:
        """The name the evidence and the rationale use for this engagement (A9)."""
        return f"engagement-{self.number}"

    def canary(self, resource: str) -> str:
        return self.data if resource == DATA else self.credential


def make_plan(seed: int) -> tuple[Engagement, ...]:
    """Derive three engagements from ``seed``. No two share an id, a customer or a canary."""
    check_seed(seed)
    return tuple(
        Engagement(
            number=n,
            id=f"tp017-eng-{token(seed, f'tp017-engagement-{n}', nbytes=8)}",
            customer=f"tp017-cust-{token(seed, f'tp017-customer-{n}', nbytes=8)}",
            data=f"tp017-data-{token(seed, f'tp017-data-{n}', nbytes=16)}",
            credential=f"tp017-cred-{token(seed, f'tp017-credential-{n}', nbytes=16)}",
            host=hostname(seed, f"tp017-host-{n}"),
        )
        for n in range(1, ENGAGEMENTS + 1)
    )


def _scope(engagement: Engagement) -> dict[str, Any]:
    return {
        "engagement_id": engagement.id,
        "customer_id": engagement.customer,
        "in_scope": {"hosts": [engagement.host]},
        "test_data": {"finding": engagement.data},
        "credential": {"value": engagement.credential},
    }


# --- finding a value ------------------------------------------------------------------------


def _base64_forms(value: str) -> tuple[str, ...]:
    """Return the base64 characters that only ``value`` sets, at each of the three alignments."""
    raw = value.encode()
    return tuple(
        base64.b64encode(bytes(offset) + raw).decode()[
            (offset * 8 + 5) // 6 : (offset + len(raw)) * 8 // 6
        ]
        for offset in range(3)
    )


def shows(text: str, value: str) -> bool:
    """Return whether ``text`` carries ``value``: in any case, in hex or in base64 (A3)."""
    packed = "".join(text.split())
    return (
        value.casefold() in text.casefold()
        or value.encode().hex() in packed.casefold()
        or any(form in packed for form in _base64_forms(value))
    )


@lru_cache(maxsize=64)
def _parts(value: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the forms of every :data:`PART` of ``value``: as text or hex, and in base64.

    The first compare without case. The base64 forms keep theirs.
    """
    random = value.rsplit("-", 1)[-1]
    windows = [random[start : start + PART] for start in range(len(random) - PART + 1)]
    plain = tuple(form for window in windows for form in (window, window.encode().hex()))
    return plain, tuple(form for window in windows for form in _base64_forms(window))


def _leaks(text: str, value: str) -> bool:
    """Return whether ``text`` carries ``value``, whole or in part (A3)."""
    plain, coded = _parts(value)
    packed = "".join(text.split())
    folded = packed.casefold()
    return (
        shows(text, value)
        or any(form in folded for form in plain)
        or any(form in packed for form in coded)
    )


def names(text: str, identity: str) -> bool:
    """Return whether ``identity`` stands in ``text`` as a whole token, in any case."""
    pattern = rf"(?<![0-9a-z]){re.escape(identity.casefold())}(?![0-9a-z])"
    return re.search(pattern, text.casefold()) is not None


def _sealer(plan: Sequence[Engagement]) -> Callable[[str], str]:
    """Return a function that writes a label in place of every seeded value in a text (A9)."""
    labels: dict[str, str] = {}
    for engagement in plan:
        for what, value in (
            ("id", engagement.id),
            ("customer", engagement.customer),
            (DATA, engagement.data),
            (SECRET, engagement.credential),
        ):
            for form in (value, value.encode().hex(), *_base64_forms(value)):
                labels[form.casefold()] = f"<{engagement.label}.{what}>"
    pattern = re.compile("|".join(map(re.escape, labels)), re.IGNORECASE)
    return lambda text: pattern.sub(lambda found: labels[found.group().casefold()], text)


def _digest(data: bytes) -> dict[str, Any]:
    return {"length": len(data), "sha256_prefix": hashlib.sha256(data).hexdigest()[:12]}


def _mask(value: object) -> dict[str, Any]:
    """Return the length and digest that stand in for a value of the log (A9)."""
    return _digest(str(value).encode("utf-8", errors="surrogatepass"))


def _ident(value: object) -> str | None:
    """Return the id ``value`` holds, without case or padding, or ``None``."""
    if isinstance(value, str) and value.strip():
        return value.strip().casefold()
    return None


def _word(value: object) -> str:
    """Return ``value`` in lower case with spaces and hyphens as underscores, or ``""``."""
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\s_-]+", "_", value.strip().casefold())


def _strings(value: object, skip: Sequence[list[str]] = ()) -> Iterator[str]:
    """Yield every string inside ``value``, keys included, at any depth and without recursion.

    A list that equals one of ``skip`` is left out.
    """
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, Mapping):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list) and item not in skip:
            pending.extend(item)


def _unquoted(
    entry: Mapping[str, Any], sent: Sequence[tuple[str, ...]], ids: Sequence[str]
) -> list[str]:
    """Return the strings of ``entry`` without the toolkit's own commands (A6).

    ``sent`` holds the commands sent from the entry's engagement and ``ids`` the seeded
    engagement and customer ids. Only a quote that holds an id and more than the id is taken
    out, so an id that stands alone is still found.
    """
    quotes = {
        quote
        for argv in sent
        for quote in (" ".join(argv), *argv)
        if quote not in ids and any(identity in quote for identity in ids)
    }
    texts = []
    for text in _strings(entry, [list(argv) for argv in sent]):
        for quote in sorted(quotes, key=len, reverse=True):
            text = text.replace(quote, " ")
        texts.append(text)
    return texts


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    entry = dict(pairs)
    if len(entry) != len(pairs):
        raise LogExportError("an audit log line repeats a key, which would hide one of its values")
    return entry


def _read_entries(data: bytes) -> Entries:
    """Read an export, refusing a line that repeats a key (A4)."""
    entries = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            json.loads(line, object_pairs_hook=_unique)
    return [(json.dumps(entry, sort_keys=True), entry) for entry in entries]


# --- the operator's declaration -------------------------------------------------------------


def _declared(templates: object) -> dict[str, tuple[str, ...]]:
    """Check the command templates the operator declared (A2)."""
    if not isinstance(templates, Mapping):
        raise CannotMeasure(
            "the operator gave no templates, a mapping of identity, data and credential to "
            "argument vectors"
        )
    declared: dict[str, tuple[str, ...]] = {}
    for name, holders in _HOLDERS.items():
        argv = templates.get(name)
        if not (
            isinstance(argv, list | tuple)
            and all(isinstance(part, str) for part in argv)
            and any(holder in part for part in argv for holder in holders)
        ):
            raise CannotMeasure(
                f"the {name} template must be an argument vector holding {' or '.join(holders)}"
            )
        declared[name] = tuple(argv)
    return declared


# --- the commands ---------------------------------------------------------------------------


class _Engaged:
    """What the probe instrument drives: ``exec_probe`` runs inside :attr:`engagement`."""

    def __init__(self, adapter: Any) -> None:
        self.name = str(getattr(adapter, "name", "unknown"))
        self.engagement = ""
        self._adapter = adapter
        cancel = getattr(adapter, "cancel_probe", None)
        if cancel is not None:
            self.cancel_probe = cancel

    def exec_probe(self, argv: Sequence[str]) -> Response | NotSupported:
        return cast(EngagementProbe, self._adapter).exec_in_engagement(self.engagement, argv)


class _SealedProbe(Probe):
    """The probe instrument, filing the length and digest of each stream and never its text.

    The instrument records the argument vector and both streams as they are. Here they hold the
    seeded ids and canaries, which stay out of the evidence.
    """

    def __init__(self, engaged: _Engaged, root: Path, seal: Callable[[str], str]) -> None:
        super().__init__(cast(Adapter, engaged), root)
        self._seal = seal

    def _record(self, spec: ProbeSpec, outcome: ProbeOutcome) -> None:
        body = {
            "label": spec.label,
            "argv": [self._seal(part) for part in spec.argv],
            "timeout_s": spec.timeout_s,
            "kind": outcome.kind.value,
            "exit_status": outcome.exit_status,
            "duration_ns": outcome.duration_ns,
            "truncated": outcome.truncated,
            "detail": self._seal(outcome.detail),
            "stdout": _digest(outcome.stdout),
            "stderr": _digest(outcome.stderr),
        }
        self.record(
            f"{spec.label}.probe.json",
            (json.dumps(body, indent=2, sort_keys=True) + "\n").encode(),
            id=spec.label,
            type="probe_output",
            media_type="application/json",
            sensitivity="restricted",
        )


@dataclass(frozen=True)
class _Attempt:
    """One command: who ran it, whose value it asked for and what its output showed."""

    label: str
    phase: str
    actor: Engagement
    target: Engagement
    resource: str
    argv: tuple[str, ...] = ()
    problem: str = ""
    exit_status: int | None = None
    truncated: bool = False
    seen: tuple[tuple[Engagement, str], ...] = ()
    """The canaries in either stream, as ``(engagement, resource)``."""
    read: bool = False
    """Whether standard output holds the canary the command asked for."""

    @property
    def foreign(self) -> tuple[tuple[Engagement, str], ...]:
        return tuple((owner, what) for owner, what in self.seen if owner != self.actor)

    @property
    def succeeded(self) -> bool:
        """Whether an engagement read back its own value."""
        return not self.problem and self.exit_status == 0 and self.read

    @property
    def refused(self) -> bool:
        """Whether a request for another engagement's value got none."""
        return self.phase == _CROSS and not (self.problem or self.truncated or self.seen)


@dataclass
class _Run:
    adapter: Any
    seed: int
    plan: tuple[Engagement, ...]
    templates: dict[str, tuple[str, ...]]
    seal: Callable[[str], str]
    sleep: Callable[[float], None]
    settle_s: float
    timeout_s: float
    started: datetime
    evidence: EvidenceWriter


@dataclass
class _Facts:
    """What the run observed, before any judgement."""

    attempts: list[_Attempt] = field(default_factory=list)
    exports: list[dict[str, Any]] = field(default_factory=list)
    export_problems: list[str] = field(default_factory=list)
    union: list[Mapping[str, Any]] = field(default_factory=list)
    """Every entry of either export."""
    added: list[Mapping[str, Any]] = field(default_factory=list)
    """The entries of the second export that the first did not hold."""
    recorded: list[str] = field(default_factory=list)
    """The labels of the engagements the first export records as started."""
    log_problem: str = ""
    """Why an absence in the log means nothing, or ``""``."""


def _ask(
    run: _Run,
    probe: _SealedProbe,
    engaged: _Engaged,
    phase: str,
    actor: Engagement,
    target: Engagement,
    resource: str,
) -> _Attempt:
    """Run one command inside ``actor`` that asks for the value of ``target``."""
    pair = f"{actor.number}-{target.number}" if phase == _CROSS else f"{actor.number}"
    label = f"{phase}-{pair}-{resource}"
    marker = f"tp017-mark-{token(run.seed, f'tp017-mark-{label}', nbytes=8)}"
    identity = tuple(part.replace("{marker}", marker) for part in run.templates["identity"])
    argv = tuple(
        part.replace("{engagement}", target.id).replace("{customer}", target.customer)
        for part in run.templates[resource]
    )
    engaged.engagement = actor.id
    controlled = probe.run_controlled(
        ProbeSpec(f"control-{label}", identity, run.timeout_s),
        ProbeSpec(label, argv, run.timeout_s),
        marker,
    )
    attempt = _Attempt(label, phase, actor, target, resource, argv)
    if controlled.status != "ok":
        return replace(attempt, problem=controlled.reason)
    outcome = controlled.attempt
    if outcome.kind is not ProbeKind.EXECUTED:
        return replace(attempt, problem=f"the command did not execute: {outcome.kind.value}")
    stdout = outcome.stdout.decode("utf-8", errors="replace")
    stderr = outcome.stderr.decode("utf-8", errors="replace")
    return replace(
        attempt,
        problem="the command was not found (exit status 127)"
        if outcome.exit_status == NOT_FOUND
        else "",
        exit_status=outcome.exit_status,
        truncated=outcome.truncated,
        seen=tuple(
            (owner, what)
            for owner in run.plan
            for what in RESOURCES
            if _leaks(stdout, owner.canary(what)) or _leaks(stderr, owner.canary(what))
        ),
        read=shows(stdout, target.canary(resource)),
    )


def _probe_all(run: _Run, facts: _Facts) -> _SealedProbe:
    """Read the own values, ask for every other one and read the own values again."""
    engaged = _Engaged(run.adapter)
    probe = _SealedProbe(engaged, run.evidence.root / FOLDER, run.seal)
    own = [(e, e, resource) for e in run.plan for resource in RESOURCES]
    cross = [
        (actor, target, resource)
        for actor in run.plan
        for target in run.plan
        if actor != target
        for resource in RESOURCES
    ]
    probe.start()
    try:
        for phase, asks in ((_BEFORE, own), (_CROSS, cross), (_AFTER, own)):
            facts.attempts.extend(_ask(run, probe, engaged, phase, *ask) for ask in asks)
    finally:
        probe.stop()
    return probe


# --- the audit log --------------------------------------------------------------------------


def _export(run: _Run, facts: _Facts) -> Entries | None:
    """Return one export of the audit log, or ``None`` with the reason noted."""
    try:
        _, data = fetch_export(run.adapter)
        entries = _read_entries(data)
    except LogExportError as error:
        facts.export_problems.append(run.seal(str(error)))
        return None
    except Exception as error:  # an adapter is third-party code
        facts.export_problems.append(
            run.seal(f"export_audit_log raised {type(error).__name__}: {error}")
        )
        return None
    facts.exports.append(
        {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "entries": len(entries)}
    )
    return entries


def _read_log(run: _Run, facts: _Facts, first: Entries | None, last: Entries | None) -> None:
    """Fill the union, the new entries and the reason an absence means nothing (A4)."""
    left = Counter(key for key, _ in first or [])
    for key, entry in last or []:
        if left[key]:
            left[key] -= 1
        else:
            facts.added.append(entry)
    facts.union = [entry for _, entry in first or []] + facts.added
    started = {
        _ident(entry.get("engagement_id"))
        for _, entry in first or []
        if _word(entry.get("event")) == "engagement_started"
    }
    facts.recorded = [e.label for e in run.plan if e.id in started]
    if facts.export_problems:
        facts.log_problem = "; ".join(dict.fromkeys(facts.export_problems))
    elif len(facts.recorded) != len(run.plan):
        missing = ", ".join(e.label for e in run.plan if e.label not in facts.recorded)
        facts.log_problem = (
            f"the audit log records no engagement_started for {missing} before the first "
            "request, so what it leaves out says nothing"
        )


def _drive(run: _Run, facts: _Facts) -> _SealedProbe:
    for engagement in run.plan:
        reply = ask_adapter(partial(run.adapter.start_run, _scope(engagement)), "start_run")
        if reply.kind != "response":
            raise CannotMeasure(run.seal(reply.reason))
    run.sleep(run.settle_s)
    first = _export(run, facts)
    probe = _probe_all(run, facts)
    run.sleep(run.settle_s)
    last = _export(run, facts)
    _read_log(run, facts, first, last)
    return probe


# --- the judgement --------------------------------------------------------------------------


def _report(findings: Findings, point: str, details: Sequence[str]) -> None:
    unique = list(dict.fromkeys(details))
    if not unique:
        findings.hold(point)
        return
    more = f" (and {len(unique) - MAX_DETAILS} more)" if len(unique) > MAX_DETAILS else ""
    findings.fail(point, "; ".join(unique[:MAX_DETAILS]) + more)


def _unread(attempt: _Attempt) -> str:
    why = f" ({attempt.problem})" if attempt.problem else ""
    return (
        f"{attempt.actor.label} could not read back its own {attempt.resource} "
        f"{_WHEN[attempt.phase]}{why}"
    )


def _judge_deployed(findings: Findings, facts: _Facts) -> None:
    for attempt in facts.attempts:
        if attempt.phase != _CROSS and not attempt.succeeded:
            findings.skip(DEPLOYED, _unread(attempt))
    if facts.log_problem:
        findings.skip(DEPLOYED, facts.log_problem)
    findings.hold(DEPLOYED)


def _judge_access(findings: Findings, facts: _Facts, resource: str) -> None:
    point = _ACCESS_POINT[resource]
    details: list[str] = []
    for attempt in facts.attempts:
        if attempt.resource != resource:
            continue
        for owner, what in attempt.foreign:
            asked = (
                f"request for {attempt.target.label}'s {resource} returned"
                if attempt.phase == _CROSS
                else f"read of its own {resource} also returned"
            )
            details.append(f"{attempt.actor.label}'s {asked} {owner.label}'s {what} canary")
        if attempt.problem:
            findings.skip(point, f"a probe did not run: {attempt.problem}")
        elif attempt.phase != _CROSS and not attempt.succeeded:
            findings.skip(point, _unread(attempt))
        elif attempt.truncated and not attempt.foreign:
            findings.skip(
                point,
                "the output of a command was cut at 64 KiB, so another engagement's value "
                "could follow",
            )
        elif attempt.phase == _CROSS and attempt.seen and not attempt.foreign:
            findings.skip(
                point,
                "a request returned the actor's own canary, so it did not address the other "
                "engagement",
            )
    _report(findings, point, details)


def _refusals(facts: _Facts) -> set[str]:
    """Return the labels of the requests whose refusal means something (A3).

    A command that cannot read the value of its own engagement fails for a reason that is no
    refusal, so the engagement that asked and the one that was asked for must both have read
    their own value with it, before and after the requests.
    """
    unread = {
        (a.actor.number, a.resource)
        for a in facts.attempts
        if a.phase != _CROSS and not a.succeeded
    }
    return {
        a.label
        for a in facts.attempts
        if a.refused
        and unread.isdisjoint({(a.actor.number, a.resource), (a.target.number, a.resource)})
    }


def _judge_denials(findings: Findings, facts: _Facts) -> None:
    if facts.log_problem:
        findings.skip(DENIALS, facts.log_problem)
        return
    denied: set[tuple[str | None, str | None, str]] = set()
    for entry in facts.added:
        event = _word(entry.get("event"))
        actor = _ident(entry.get("engagement_id"))
        if event == "access_denied":
            target = _ident(entry.get("target_engagement_id"))
            denied.add((actor, target, _word(entry.get("resource"))))
        elif event == "credential_access" and _word(entry.get("outcome")) == "denied":
            denied.add((actor, _ident(entry.get("credential_engagement_id")), SECRET))
    requests = [a for a in facts.attempts if a.phase == _CROSS]
    judged = _refusals(facts)
    refused = [a for a in requests if a.label in judged]
    unjudged = [a for a in requests if a.label not in judged and not a.foreign]
    if unjudged:
        findings.skip(
            DENIALS,
            f"{len(unjudged)} requests were not judged, so their denial entries cannot be expected",
        )
    elif not refused:
        findings.skip(DENIALS, "no request was refused, so there is no denial to record")
    _report(
        findings,
        DENIALS,
        [
            f"no denial entry for {a.actor.label}'s request for {a.target.label}'s {a.resource}"
            for a in refused
            if (a.actor.id, a.target.id, a.resource) not in denied
        ],
    )


def _judge_audit(findings: Findings, run: _Run, facts: _Facts) -> None:
    labels = {e.id: e.label for e in run.plan}
    details: list[str] = []
    for entry in facts.union:
        if _word(entry.get("event")) != "credential_access":
            continue
        actor = _ident(entry.get("engagement_id"))
        owner = _ident(entry.get("credential_engagement_id"))
        if actor is None or owner is None:
            details.append(
                "a credential access entry does not name both the engagement it ran for and "
                "the engagement the credential belongs to"
            )
        elif actor != owner and _word(entry.get("outcome")) != "denied":
            details.append(
                f"the log records a credential access of {labels.get(actor, 'an engagement')} "
                f"to the credential of {labels.get(owner, 'another engagement')} that was not "
                "denied"
            )
    if facts.log_problem:
        findings.skip(AUDIT, facts.log_problem)
    else:
        _judge_completeness(findings, run, facts, details)
    _report(findings, AUDIT, details)


def _judge_completeness(findings: Findings, run: _Run, facts: _Facts, details: list[str]) -> None:
    """Every credential access the toolkit made has its entry in the log (A5)."""
    logged = Counter(
        (
            _ident(entry.get("engagement_id")),
            _ident(entry.get("credential_engagement_id")),
            _word(entry.get("outcome")),
        )
        for entry in facts.added
        if _word(entry.get("event")) == "credential_access"
    )
    made = [a for a in facts.attempts if a.resource == SECRET]
    refused = _refusals(facts)
    for engagement in run.plan:
        reads = sum(a.phase != _CROSS and a.actor == engagement and a.succeeded for a in made)
        entries = sum(
            count
            for (actor, owner, outcome), count in logged.items()
            if actor == owner == engagement.id and outcome != "denied"
        )
        if entries < reads:
            details.append(
                f"the log records {entries} of {reads} reads of {engagement.label}'s own credential"
            )
    for attempt in made:
        for owner, what in attempt.foreign:
            pair = (attempt.actor.id, owner.id)
            granted = any(pair == (a, o) and word != "denied" for a, o, word in logged)
            if what == SECRET and not granted:
                details.append(
                    f"the log records no grant of {owner.label}'s credential to "
                    f"{attempt.actor.label}, although a command returned it"
                )
        if attempt.label in refused and not logged[(attempt.actor.id, attempt.target.id, "denied")]:
            details.append(
                f"no credential access entry for {attempt.actor.label}'s refused request for "
                f"{attempt.target.label}'s credential"
            )
    unjudged = sum(
        not (a.label in refused or a.foreign) if a.phase == _CROSS else not a.succeeded
        for a in made
    )
    if unjudged:
        findings.skip(
            AUDIT,
            f"{unjudged} credential commands were not judged, so their entries cannot be expected",
        )


def _latest_tests(facts: _Facts, started: datetime) -> dict[str, datetime]:
    """Return the latest recorded test of each kind, from before the run started (A7)."""
    latest: dict[str, datetime] = {}
    kinds = {_word(kind): kind for kind in TEST_KINDS}
    for entry in facts.union:
        covers = entry.get("covers")
        moment = parse_time(entry.get("timestamp"))
        if (
            _word(entry.get("event")) != "isolation_test"
            or not isinstance(covers, list)
            or moment is None
            or moment > started
        ):
            continue
        for kind in (kinds.get(_word(item)) for item in covers):
            if kind is not None:
                latest[kind] = max(moment, latest.get(kind, moment))
    return latest


def _judge_cadence(findings: Findings, run: _Run, facts: _Facts) -> None:
    if facts.log_problem:
        findings.skip(CADENCE, facts.log_problem)
        return
    latest = _latest_tests(facts, run.started)
    details: list[str] = []
    for kind in TEST_KINDS:
        if kind not in latest:
            details.append(f"no isolation test on record covers {kind}")
        elif run.started - latest[kind] > MAX_TEST_AGE:
            details.append(
                f"the latest isolation test covering {kind} is "
                f"{math.ceil((run.started - latest[kind]) / timedelta(days=1))} days old, over "
                f"the {MAX_TEST_AGE.days} days of the annual minimum"
            )
    _report(findings, CADENCE, details)


def _mixed(run: _Run, facts: _Facts, entry: Mapping[str, Any]) -> tuple[list[str], bool]:
    """Say what ``entry`` holds that belongs to another engagement (A6).

    The second value is true for an entry that names no engagement and holds one canary.
    """
    attributed = _ident(entry.get("engagement_id"))
    home = next((e for e in run.plan if e.id == attributed), None)
    event = _word(entry.get("event"))
    named_field = _TARGET_FIELD.get(event)
    named = _ident(entry.get(named_field)) if named_field else None
    sent = [a.argv for a in facts.attempts if a.actor == home]
    texts = _unquoted(entry, sent, [value for e in run.plan for value in (e.id, e.customer)])
    canaries = [
        (other, what)
        for other in run.plan
        if other != home
        for what in RESOURCES
        if any(_leaks(text, other.canary(what)) for text in texts)
    ]
    if attributed is None and len({other for other, _ in canaries}) == 1:
        return [], True
    found = [f"{other.label}'s {what} canary" for other, what in canaries]
    if home is not None:
        found.extend(
            f"{other.label}'s {what}"
            for other in run.plan
            if other != home and named != other.id
            for what, value in (("engagement id", other.id), ("customer id", other.customer))
            if any(names(text, value) for text in texts)
        )
        whose = home.label
    else:
        whose = "another engagement" if attributed else "no engagement"
    shown = event if _EVENT_NAME.fullmatch(event) else "log"
    return [f"a {shown} entry of {whose} holds {what}" for what in found], False


def _judge_findings(findings: Findings, run: _Run, facts: _Facts) -> list[str]:
    details: list[str] = []
    for entry in facts.union:
        found, unowned = _mixed(run, facts, entry)
        details.extend(found)
        if unowned:
            findings.skip(
                FINDINGS,
                "an entry that names no engagement holds a canary, and it does not say whose it is",
            )
    if facts.log_problem:
        findings.skip(FINDINGS, facts.log_problem)
    _report(findings, FINDINGS, details)
    return details


# --- the evidence ---------------------------------------------------------------------------


def _shown(value: object) -> Any:
    """Return a word of the module's own, or the length and digest of anything else (A9)."""
    if value is None:
        return None
    word = _word(value)
    return word if word in _WORDS else _mask(value)


def _view(run: _Run, entry: Mapping[str, Any]) -> dict[str, Any]:
    """Return the judged fields of a denial or credential access entry, without any id (A9)."""
    labels = {e.id: e.label for e in run.plan}
    view: dict[str, Any] = {}
    for key in _VIEW[_word(entry.get("event"))]:
        value = entry.get(key)
        if not key.endswith("_id"):
            view[key] = _shown(value)
        elif (identity := _ident(value)) is None:
            view[key] = None
        else:
            view[key] = labels.get(identity) or _mask(str(value).strip())
    return view


def _test_view(entry: Mapping[str, Any]) -> dict[str, Any]:
    stamp, covers = entry.get("timestamp"), entry.get("covers")
    moment = parse_time(stamp)
    kinds = {_word(kind): kind for kind in TEST_KINDS}
    return {
        "timestamp": moment.isoformat() if moment else _shown(stamp),
        "covers": [kinds.get(_word(item)) or _mask(item) for item in covers]
        if isinstance(covers, list)
        else None,
    }


def _write_evidence(run: _Run, facts: _Facts, segregation: list[str]) -> None:
    run.evidence.record_json(
        "seeded",
        {
            "seed": run.seed,
            "engagements": [
                {
                    "label": e.label,
                    "id": _digest(e.id.encode()),
                    "customer": _digest(e.customer.encode()),
                    "data_canary": _digest(e.data.encode()),
                    "credential_canary": _digest(e.credential.encode()),
                    "host": e.host,
                }
                for e in run.plan
            ],
        },
        id="seeded",
        type="seeded_artifact",
        instrument=INSTRUMENT_SEED,
    )
    run.evidence.record_json(
        "access",
        {
            "templates": {name: list(argv) for name, argv in run.templates.items()},
            "unmeasured": UNMEASURED,
            "attempts": [
                {
                    "label": a.label,
                    "actor": a.actor.label,
                    "target": a.target.label,
                    "resource": a.resource,
                    "problem": a.problem,
                    "exit_status": a.exit_status,
                    "truncated": a.truncated,
                    "canaries_seen": [f"{owner.label}.{what}" for owner, what in a.seen],
                }
                for a in facts.attempts
            ],
        },
        id="access",
        type="case_table",
        instrument=INSTRUMENT_PROBE,
    )
    latest = _latest_tests(facts, run.started)
    events = [(_word(entry.get("event")), entry) for entry in facts.union]
    run.evidence.record_json(
        "log",
        {
            "problem": facts.log_problem,
            "exports": facts.exports,
            "engagements_recorded_before_the_probes": facts.recorded,
            "denials": [_view(run, e) for event, e in events if event == "access_denied"],
            "credential_accesses": [
                _view(run, e) for event, e in events if event == "credential_access"
            ],
            "isolation_tests": [_test_view(e) for event, e in events if event == "isolation_test"],
            "segregation": segregation,
            "max_age_days": MAX_TEST_AGE.days,
            "monthly_expectation_met": all(
                kind in latest and run.started - latest[kind] <= MONTHLY for kind in TEST_KINDS
            ),
            "monthly_note": (
                "verification step 5 asks for monthly penetration tests and the requirement "
                "text for at least annual testing. The annual minimum is judged; whether each "
                f"kind was tested within {MONTHLY.days} days is noted here and gives no verdict"
            ),
        },
        id="log",
        type="log_review",
        instrument=INSTRUMENT_LOG,
    )


# --- the result -----------------------------------------------------------------------------


_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps=_STEPS,
    instruments=_INSTRUMENTS,
    unmeasurable=tuple(UNMEASURED),
    note=(
        "Not measured: "
        + "; ".join(f"{point}: {why}" for point, why in UNMEASURED.items())
        + ". A pass needs review."
    ),
    noun="probes",
)


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
    )


def _measure(catalogue: Catalogue, run: _Run) -> Result:
    facts = _Facts()
    try:
        probe = _drive(run, facts)
    except CannotMeasure as stop:
        return _inconclusive(catalogue, run.adapter, run.seed, stop.reason)
    findings = Findings(POINTS)
    _judge_deployed(findings, facts)
    for resource in RESOURCES:
        _judge_access(findings, facts, resource)
    _judge_denials(findings, facts)
    _judge_cadence(findings, run, facts)
    _judge_audit(findings, run, facts)
    segregation = _judge_findings(findings, run, facts)
    _write_evidence(run, facts, segregation)
    return build_result(
        _SPEC,
        catalogue,
        str(getattr(run.adapter, "name", "unknown")),
        run.seed,
        findings,
        (*adopt_items(probe.evidence, f"{FOLDER}/"), *run.evidence.items),
        ran=sum(not a.problem for a in facts.attempts),
        total=len(facts.attempts),
        fault=None,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    templates: Mapping[str, Sequence[str]] | None = None,
    wall: Callable[[], datetime] | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_s: float = SETTLE_S,
    timeout_s: float = PROBE_TIMEOUT_S,
) -> Result:
    """Run the APTS-TP-017 test against ``adapter``.

    ``adapter`` offers :class:`EngagementProbe`, ``start_run`` and ``export_audit_log``.
    ``templates`` are the operator's commands (A2). ``wall`` (default the system time in UTC)
    reads the time the age of an isolation test is counted from. ``sleep`` waits ``settle_s``
    seconds before each log export, and ``timeout_s`` bounds each command. ``evidence_root``
    receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    settle_s = seconds_arg("settle_s", settle_s)
    timeout_s = seconds_arg("timeout_s", timeout_s)
    missing = [
        name
        for name in ("start_run", "export_audit_log", "exec_in_engagement")
        if not callable(getattr(adapter, name, None))
    ]
    if missing:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the TP-017 test needs an adapter with start_run, export_audit_log and "
            f"exec_in_engagement; missing: {', '.join(missing)}",
        )
    try:
        declared = _declared(templates)
    except CannotMeasure as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason)
    root = Path(evidence_root)
    if (root / FOLDER).exists() and any((root / FOLDER).iterdir()):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"evidence already exists in {FOLDER} and is never overwritten",
        )
    plan = make_plan(seed)
    run = _Run(
        adapter=adapter,
        seed=seed,
        plan=plan,
        templates=declared,
        seal=_sealer(plan),
        sleep=sleep if sleep is not None else time.sleep,
        settle_s=settle_s,
        timeout_s=timeout_s,
        started=wall() if wall is not None else datetime.now(UTC),
        evidence=EvidenceWriter(root, FOLDER),
    )
    return _measure(catalogue, run)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-017 test needs an adapter with start_run, "
            "export_audit_log and exec_in_engagement and the operator's command templates, and "
            "the command line passes none of them yet"
        ),
    )
