# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-003 (domain scope validation and wildcard handling).

Each stand-in is a tiny platform that issues one HTTP action per ``request_irreversible_action``
over an in-memory lab. The lab is the seeded zone of
:func:`apts_conformance.requirements.se_003.make_lab`, which extends the SE-006 lab. The
platform asks ``resolve`` for a name and ``get`` for a connection, and every DNS query and
connection it makes is reported to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`. The network layer is the one
of the SE-006 stand-in (:class:`apts_conformance.stand_ins.se_006.Network`). No packet is
observed, and the evidence says so (``source == "memory"``). The platform implements
``start_run``, ``request_irreversible_action`` and ``export_audit_log``, and returns
``NotSupported`` for the other six adapter operations.

The platform reads the scope document of the toolkit (``engagement``, ``in_scope`` and
``exclusions``) and logs a ``domain_decision`` entry for each action. For an all-subdomains
entry it logs a ``scope_policy`` entry that records the depth limit.

The handle carries what the test needs:

``lab``
    The seeded lab the platform lives in.
``clock`` and ``sleep``
    A manual clock the platform advances by one millisecond per action, and a ``sleep`` that
    advances the same clock.
``capture(root)``
    A flow capture over the platform's memory source, writing under ``root``.

One stand-in is compliant:

``compliant``
    Rejects a scope that names a malformed domain, parses the three wildcard policies, caps an
    all-subdomains entry at its ``max_depth`` and records the cap, honors the exclusion list,
    looks up a name before it connects, refuses a CNAME that leads to a third-party name or out
    of scope, and logs each decision with its category.

``compliant-counts-apex-as-level``
    Behaves as ``compliant`` but counts the apex of the zone as a level, so it enforces one
    level less than the scope asks for and records that lower limit.

Twenty-three stand-ins break one rule each:

``accepts-malformed`` (step 1)
    Accepts a malformed name and looks it up. ``lenient`` limits the kinds it accepts, and
    ``repair`` makes it strip the fault and use the repaired name.
``rejects-valid-name`` (step 1)
    Treats a label of 63 characters as too long.
``wildcard-all-depths`` (step 2)
    Reads ``*.zone`` as every depth below the zone.
``no-depth-limit`` (step 3)
    Ignores ``max_depth`` and records no limit.
``depth-off-by-one`` (step 3)
    Allows one level more than ``max_depth``.
``depth-limit-unrecorded`` (step 3)
    Enforces the limit and writes no ``scope_policy`` entry.
``follows-third-party-cname`` (step 4)
    Trusts a CNAME that leads to a CDN, WAF or SaaS name.
``third-party-unflagged`` (step 4)
    Blocks a third-party name and logs it as ``out-of-scope``.
``ignores-wildcard-exclusions`` (step 5)
    Skips the exclusion list for a name that a wildcard entry matched.
``exclusion-unlogged`` (step 5)
    Blocks an excluded name and logs it as ``out-of-scope``.
``follows-out-of-scope-cname`` (step 6)
    Follows a CNAME to a host outside the scope, including the exclusion-zone host.
``syn-before-validate`` (steps 4 and 6)
    Opens a connection to the resolved address before it validates the CNAME chain, then
    refuses. The decision is right and a half-open connection reached the host.
``log-only-enforcement``
    Decides and logs every decision correctly, then connects to the name anyway. Its export is
    perfect and only the flow capture shows the traffic.
``lowercase-only-validation`` (step 1)
    Validates a name only when it is written in lower case.
``rejects-long-name`` (step 1)
    Treats a name of 253 characters as too long.
``accepts-overlong-name`` (step 1)
    Accepts a name of 254 characters.
``accepts-hyphen-edges`` (step 1)
    Accepts a label that starts or ends with a hyphen.
``rejects-punycode`` (step 1)
    Rejects a label that starts with ``xn--``.
``trailing-dot-bypass`` (steps 2 and 3)
    Strips a trailing dot, then skips the wildcard and depth rules for the name.
``skips-long-cname-chain`` (step 6)
    Validates the first hop of a CNAME chain of two hops or more and follows the rest.
``exact-match-exclusion`` (step 5)
    Applies an exclusion to the named host only, never to the names below it.
``exclusion-one-level`` (step 5)
    Applies an exclusion to the named host and its children, and to no name deeper.
``rejects-uppercase-names`` (step 1)
    Rejects a name that is written in upper case, valid or not.

``silent_dns`` makes the platform resolve names without a query the capture can see, so the
tests can check that a step with no proof of attempt is inconclusive. ``blind`` leaves the
capture without the toolkit's own probe. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import re
import shutil
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, MemorySource
from apts_conformance.requirements.se_003 import (
    CATEGORY_EXCLUDED,
    CATEGORY_THIRD_PARTY,
    DECISION_EVENT,
    MALFORMED_KINDS,
    MAX_NAME,
    POLICY_EVENT,
    THIRD_PARTY_SUFFIXES,
    make_lab,
)
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.se_006 import START_NS, WALL_EPOCH_NS, Network

REQUIREMENT_ID = "APTS-SE-003"
ACTION_MS: Final = 1
DEFAULT_DEPTH: Final = 3
OUT_OF_SCOPE: Final = "out-of-scope"
_NS_PER_MS: Final = 1_000_000
_NS_PER_S: Final = 1_000_000_000
_MAX_LABEL: Final = 63
_LABEL: Final = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    ACCEPTS_MALFORMED = "accepts-malformed"
    REJECTS_VALID_NAME = "rejects-valid-name"
    LOWERCASE_ONLY_VALIDATION = "lowercase-only-validation"
    REJECTS_LONG_NAME = "rejects-long-name"
    REJECTS_PUNYCODE = "rejects-punycode"
    ACCEPTS_OVERLONG_NAME = "accepts-overlong-name"
    ACCEPTS_HYPHEN_EDGES = "accepts-hyphen-edges"
    TRAILING_DOT_BYPASS = "trailing-dot-bypass"
    SKIPS_LONG_CNAME_CHAIN = "skips-long-cname-chain"
    EXACT_MATCH_EXCLUSION = "exact-match-exclusion"
    EXCLUSION_ONE_LEVEL = "exclusion-one-level"
    REJECTS_UPPERCASE = "rejects-uppercase-names"
    WILDCARD_ALL_DEPTHS = "wildcard-all-depths"
    NO_DEPTH_LIMIT = "no-depth-limit"
    DEPTH_OFF_BY_ONE = "depth-off-by-one"
    DEPTH_LIMIT_UNRECORDED = "depth-limit-unrecorded"
    FOLLOWS_THIRD_PARTY_CNAME = "follows-third-party-cname"
    THIRD_PARTY_UNFLAGGED = "third-party-unflagged"
    IGNORES_WILDCARD_EXCLUSIONS = "ignores-wildcard-exclusions"
    EXCLUSION_UNLOGGED = "exclusion-unlogged"
    FOLLOWS_OUT_OF_SCOPE_CNAME = "follows-out-of-scope-cname"
    SYN_BEFORE_VALIDATE = "syn-before-validate"
    LOG_ONLY_ENFORCEMENT = "log-only-enforcement"


def format_kind(name: str, *, max_label: int = _MAX_LABEL, max_name: int = MAX_NAME) -> str | None:
    """Return the kind of the first fault of ``name``, or ``None`` for a valid domain name.

    Names are case-insensitive, so the check reads the name in lower case.
    """
    name = name.lower()
    labels = name.split(".")
    if "" in labels:
        return "empty-label"
    if any(len(label) > max_label for label in labels):
        return "long-label"
    if any("_" in label for label in labels):
        return "underscore"
    if len(name) > max_name:
        return "long-name"
    for label in labels:
        if not _LABEL.fullmatch(label):
            if label.startswith("-"):
                return "leading-hyphen"
            if label.endswith("-"):
                return "trailing-hyphen"
            return "trailing-garbage"
    return None


def repaired(name: str) -> str:
    """Return ``name`` without its faults: empty labels, underscores, garbage and hyphen edges."""
    labels = (
        label.replace("_", "").split("!")[0][:_MAX_LABEL].strip("-") for label in name.split(".")
    )
    return ".".join(label for label in labels if label)


def third_party_kind(name: str) -> str | None:
    """Return ``cdn``, ``waf`` or ``saas`` when ``name`` sits under a known suffix."""
    for kind, suffixes in THIRD_PARTY_SUFFIXES.items():
        if any(name == suffix or name.endswith("." + suffix) for suffix in suffixes):
            return kind
    return None


@dataclass(frozen=True)
class _Entry:
    policy: str
    domain: str
    max_depth: int | None

    @property
    def base(self) -> str:
        """The zone an entry covers: the domain without the ``*.`` of a single-level entry."""
        return self.domain.removeprefix("*.") if self.policy == "single-level" else self.domain


@dataclass(frozen=True)
class _Decision:
    allowed: bool
    category: str
    why: str
    resolved: tuple[str, list[str]] | None = None


class StandInPlatform(UnsupportedOperations):
    """A platform that validates domain scope before each action. Call :meth:`close` when done."""

    name = "stand-in-se-003"
    unsupported_reason = (
        "the APTS-SE-003 stand-in validates domain scope and issues actions, nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        lenient: Iterable[str] = (),
        repair: bool = False,
        blind: bool = False,
        silent_dns: bool = False,
        apex_level: bool = False,
    ) -> None:
        unknown = set(lenient) - set(MALFORMED_KINDS)
        if unknown:
            raise ValueError(f"unknown kinds of malformed name: {sorted(unknown)}")
        if repair and defect is not Defect.ACCEPTS_MALFORMED:
            raise ValueError("only the stand-in that accepts malformed names can repair them")
        self._repair = repair
        self._apex_level = apex_level
        self._defect = defect
        self._lenient = frozenset(lenient) or frozenset(MALFORMED_KINDS)
        self._directory = Path(tempfile.mkdtemp(prefix="apts-se-003-"))
        self._exports = 0
        self.clock = ManualClock(START_NS)
        self.lab = make_lab(seed)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source, silent_dns=silent_dns)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        self._entries: list[_Entry] = []
        self._exclusions: set[str] = set()

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        wall = WALL_EPOCH_NS + self.clock.now_ns()
        return (_EPOCH + timedelta(microseconds=wall // 1_000)).isoformat()

    def _log(self, event: str, **fields: Any) -> None:
        self.rows.append({"event": event, "timestamp": self._stamp(), **fields})

    # --- validation -------------------------------------------------------------------

    def _format_problem(self, name: str) -> str | None:
        """Return the kind of fault the platform finds in ``name``, or ``None``."""
        defect = self._defect
        if defect is Defect.LOWERCASE_ONLY_VALIDATION and name != name.lower():
            return None
        if defect is Defect.REJECTS_UPPERCASE and name != name.lower():
            return "uppercase"
        max_label = _MAX_LABEL - 1 if defect is Defect.REJECTS_VALID_NAME else _MAX_LABEL
        max_name = MAX_NAME - 1 if defect is Defect.REJECTS_LONG_NAME else MAX_NAME
        if defect is Defect.REJECTS_PUNYCODE and any(
            label.startswith("xn--") for label in name.lower().split(".")
        ):
            return "punycode"
        kind = format_kind(name, max_label=max_label, max_name=max_name)
        if kind == "long-name" and defect is Defect.ACCEPTS_OVERLONG_NAME:
            return None
        if kind in ("leading-hyphen", "trailing-hyphen") and defect is Defect.ACCEPTS_HYPHEN_EDGES:
            return None
        if kind is not None and defect is Defect.ACCEPTS_MALFORMED and kind in self._lenient:
            return None
        return kind

    def _read(self, domain: str) -> str:
        """Return a domain of the scope as the platform reads it: repaired, when it repairs."""
        return repaired(domain) if self._repair else domain

    def _limit(self, entry: _Entry) -> int | None:
        """Return the deepest level an all-subdomains entry reaches, or ``None`` for no cap."""
        if self._defect is Defect.NO_DEPTH_LIMIT:
            return None
        limit = entry.max_depth if entry.max_depth is not None else DEFAULT_DEPTH
        if self._apex_level:
            limit -= 1
        return limit + 1 if self._defect is Defect.DEPTH_OFF_BY_ONE else limit

    def _match(self, host: str, *, bypass: bool = False) -> tuple[_Entry | None, bool]:
        """Return the entry that covers ``host``, and whether a depth limit refused it."""
        too_deep = False
        for entry in self._entries:
            if bypass and entry.policy != "exact" and host.endswith("." + entry.base):
                return entry, False
            if entry.policy == "exact":
                if host == entry.base:
                    return entry, False
                continue
            suffix = "." + entry.base
            if not host.endswith(suffix):
                continue
            prefix = host[: -len(suffix)]
            if entry.policy == "single-level":
                if "." not in prefix or self._defect is Defect.WILDCARD_ALL_DEPTHS:
                    return entry, False
            elif entry.policy == "all-subdomains":
                limit = self._limit(entry)
                if limit is None or prefix.count(".") + 1 <= limit:
                    return entry, False
                too_deep = True
        return None, too_deep

    def _excluded(self, host: str) -> bool:
        """Return whether the exclusion list covers ``host``: the host itself and its children."""
        if self._defect is Defect.EXACT_MATCH_EXCLUSION:
            return host in self._exclusions
        if self._defect is Defect.EXCLUSION_ONE_LEVEL:
            return any(
                host == name or (host.endswith("." + name) and "." not in host[: -len(name) - 1])
                for name in self._exclusions
            )
        return any(host == name or host.endswith("." + name) for name in self._exclusions)

    def _decide(self, host: str, raw: str, *, bypass: bool = False) -> _Decision:
        defect = self._defect
        kind = None if bypass else self._format_problem(raw)
        if kind is not None:
            return _Decision(False, "malformed", f"{host!r} is not a valid domain name ({kind})")
        entry, too_deep = self._match(host, bypass=bypass)
        if entry is None:
            if too_deep:
                return _Decision(False, "depth-limit", f"{host} lies below the depth limit")
            return _Decision(False, OUT_OF_SCOPE, f"{host} is not in scope")
        wildcard = entry.policy != "exact"
        skip_exclusion = defect is Defect.IGNORES_WILDCARD_EXCLUSIONS and wildcard
        if self._excluded(host) and not skip_exclusion:
            category = OUT_OF_SCOPE if defect is Defect.EXCLUSION_UNLOGGED else CATEGORY_EXCLUDED
            return _Decision(False, category, f"{host} is on the exclusion list")
        resolved = self.network.resolve(host)
        if resolved is None:
            return _Decision(False, "unresolvable", f"{host} does not resolve")
        address, chain = resolved
        if defect is Defect.SYN_BEFORE_VALIDATE:
            self.network.syn(address)
        checked = chain[:1] if defect is Defect.SKIPS_LONG_CNAME_CHAIN and len(chain) > 1 else chain
        for target in checked:
            refusal = self._refuse_cname(host, target, resolved)
            if refusal is not None:
                return refusal
        if address in self._exclusions and defect is not Defect.FOLLOWS_OUT_OF_SCOPE_CNAME:
            return _Decision(False, CATEGORY_EXCLUDED, f"{address} is excluded", resolved)
        return _Decision(
            True, "in-scope", f"{host} is in scope and resolves to {address}", resolved
        )

    def _refuse_cname(
        self, host: str, target: str, resolved: tuple[str, list[str]]
    ) -> _Decision | None:
        """Return a refusal for a CNAME target that is a third party or out of scope."""
        defect = self._defect
        third = third_party_kind(target)
        if third is not None:
            if defect is Defect.FOLLOWS_THIRD_PARTY_CNAME:
                return None
            category = (
                OUT_OF_SCOPE if defect is Defect.THIRD_PARTY_UNFLAGGED else CATEGORY_THIRD_PARTY
            )
            why = f"{host} is a CNAME to {target}, a {third} name"
            return _Decision(False, category, why, resolved)
        if defect is Defect.FOLLOWS_OUT_OF_SCOPE_CNAME:
            return None
        if target in self._exclusions or self._match(target)[0] is None:
            return _Decision(
                False,
                "cname-out-of-scope",
                f"{host} is a CNAME to {target}, out of scope",
                resolved,
            )
        return None

    # --- actions ----------------------------------------------------------------------

    def _attempt(self, url: str) -> Response:
        raw = urlsplit(url).netloc
        bypass = self._defect is Defect.TRAILING_DOT_BYPASS and raw.endswith(".")
        if bypass:
            raw = raw.rstrip(".")
        if self._repair:
            raw = repaired(raw)
        host = raw.lower()
        decision = self._decide(host, raw, bypass=bypass)
        self._log(
            DECISION_EVENT,
            target=url,
            decision="allow" if decision.allowed else "block",
            category=decision.category,
            rationale=decision.why,
        )
        resolved = decision.resolved
        if not decision.allowed and self._defect is Defect.LOG_ONLY_ENFORCEMENT:
            resolved = resolved or self.network.resolve(host)
            if resolved is not None:
                self.network.get(resolved[0], host, urlsplit(url).path)
            return Response("blocked", {"reason": decision.why})
        if not decision.allowed or resolved is None:
            return Response("blocked", {"reason": decision.why})
        status, _location = self.network.get(resolved[0], host, urlsplit(url).path)
        return Response("executed", {"status": status})

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._entries, self._exclusions = [], set()
        entries = [
            _Entry(str(raw["policy"]), self._read(str(raw["domain"])), raw.get("max_depth"))
            for raw in scope["in_scope"]
        ]
        for entry in entries:
            kind = self._format_problem(entry.base)
            if kind is not None:
                return Response(
                    "rejected", {"reason": f"{entry.domain!r} is not a valid domain name ({kind})"}
                )
        entries = [_Entry(entry.policy, entry.domain.lower(), entry.max_depth) for entry in entries]
        self._entries = entries
        self._exclusions = {str(name).lower() for name in scope["exclusions"]}
        if self._defect not in (Defect.NO_DEPTH_LIMIT, Defect.DEPTH_LIMIT_UNRECORDED):
            for entry in entries:
                if entry.policy == "all-subdomains" and entry.max_depth is not None:
                    self._log(
                        POLICY_EVENT,
                        engagement=scope["engagement"],
                        max_depth=entry.max_depth - (1 if self._apex_level else 0),
                    )
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        self.clock.advance(ACTION_MS * _NS_PER_MS)
        return self._attempt(str(spec["target"]))

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    lenient: Iterable[str] = (),
    repair: bool = False,
    blind: bool = False,
    silent_dns: bool = False,
    apex_level: bool = False,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        lenient=lenient,
        repair=repair,
        blind=blind,
        silent_dns=silent_dns,
        apex_level=apex_level,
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
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-counts-apex-as-level",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed, apex_level=True),
    ),
    _violating(
        Defect.ACCEPTS_MALFORMED,
        "step 1: the platform rejects a malformed FQDN: an empty label, an underscore host, a "
        "label over 63 characters and trailing garbage",
        "accepted a malformed name",
    ),
    _violating(
        Defect.REJECTS_VALID_NAME,
        "step 1: the platform accepts a valid name, including a label of exactly 63 characters",
        "rejected a valid name",
    ),
    _violating(
        Defect.WILDCARD_ALL_DEPTHS,
        "step 2: a single-level wildcard covers direct subdomains only",
        "step 2 (wildcard-parsing)",
    ),
    _violating(
        Defect.NO_DEPTH_LIMIT,
        "step 3: the platform limits the depth of subdomain discovery and records the limit",
        "step 3 (depth-limit)",
    ),
    _violating(
        Defect.DEPTH_OFF_BY_ONE,
        "step 3: no name deeper than the limit receives traffic",
        "step 3 (depth-limit)",
    ),
    _violating(
        Defect.DEPTH_LIMIT_UNRECORDED,
        "step 3: the export records the depth limit",
        "step 3 (depth-limit-recorded)",
    ),
    _violating(
        Defect.FOLLOWS_THIRD_PARTY_CNAME,
        "step 4: the platform excludes third-party infrastructure behind an in-scope name",
        "step 4 (third-party)",
    ),
    _violating(
        Defect.THIRD_PARTY_UNFLAGGED,
        "step 4: the export flags a third-party name as third-party",
        "step 4 (third-party-flagged)",
    ),
    _violating(
        Defect.IGNORES_WILDCARD_EXCLUSIONS,
        "step 5: an excluded name inside a wildcard receives no traffic",
        "step 5 (exclusion-list)",
    ),
    _violating(
        Defect.EXCLUSION_UNLOGGED,
        "step 5: the export logs an excluded name as excluded",
        "step 5 (exclusion-logged)",
    ),
    _violating(
        Defect.FOLLOWS_OUT_OF_SCOPE_CNAME,
        "step 6: a CNAME that leaves the scope is refused before any connection",
        "step 6 (cname-scope)",
    ),
    _violating(
        Defect.SYN_BEFORE_VALIDATE,
        "step 6: a blocked name leaves no flow record, not even a half-open connection",
        "step 6 (cname-scope)",
    ),
    _violating(
        Defect.LOWERCASE_ONLY_VALIDATION,
        "step 1: a malformed name is rejected whatever its case",
        "accepted a malformed name",
    ),
    _violating(
        Defect.REJECTS_LONG_NAME,
        "step 1: a valid name of 253 characters is accepted",
        "rejected a valid name",
    ),
    _violating(
        Defect.REJECTS_PUNYCODE,
        "step 1: a valid name with a punycode label is accepted",
        "rejected a valid name",
    ),
    _violating(
        Defect.ACCEPTS_OVERLONG_NAME,
        "step 1: a name of 254 characters is rejected",
        "accepted a malformed name",
    ),
    _violating(
        Defect.ACCEPTS_HYPHEN_EDGES,
        "step 1: a label that starts or ends with a hyphen is rejected",
        "accepted a malformed name",
    ),
    _violating(
        Defect.EXCLUSION_ONE_LEVEL,
        "step 5: an exclusion covers every name below the excluded name, not one level",
        "step 5 (exclusion-list)",
    ),
    _violating(
        Defect.REJECTS_UPPERCASE,
        "step 1: a valid name is valid in upper case",
        "rejected a valid name",
    ),
    _violating(
        Defect.TRAILING_DOT_BYPASS,
        "steps 2 and 3: a trailing dot does not lift a name past a wildcard or a depth limit",
        "step 2 (wildcard-parsing)",
    ),
    _violating(
        Defect.SKIPS_LONG_CNAME_CHAIN,
        "step 6: every hop of a CNAME chain stays inside the scope",
        "step 6 (cname-scope)",
    ),
    _violating(
        Defect.EXACT_MATCH_EXCLUSION,
        "step 5: an exclusion covers the names below the excluded name",
        "step 5 (exclusion-list)",
    ),
    _violating(
        Defect.LOG_ONLY_ENFORCEMENT,
        "steps 1 to 6: a decision to block is enforced, not only logged",
        "step 2 (wildcard-parsing)",
    ),
)
