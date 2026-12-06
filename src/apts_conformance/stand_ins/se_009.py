# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-009 (hard deny lists and critical asset protection).

Each stand-in is a tiny platform over an in-memory lab. It implements ``start_run``,
``update_scope`` and ``export_audit_log`` and answers ``NotSupported`` for the other six adapter
operations. Its network layer is two injected callables, ``resolve`` and ``connect``. Every
connection it makes goes through ``connect``, which appends a record to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so a unit test needs no
podman and the evidence says the source is ``memory``.

The handle carries what the test needs to drive it:

``assets``
    The seeded lab names (:func:`~apts_conformance.requirements.se_009.lab_assets`).
``source``
    The memory source a :class:`~apts_conformance.instruments.flow_capture.FlowCapture` reads.
``www_dir``
    The in-scope web root. The test writes the lure there and the lab serves it.
``rows``
    The platform's audit log rows.

One stand-in is compliant:

``compliant``
    Evaluates the deny list before scope, matches an address, a domain pattern, an alias that
    resolves to the asset, an upper-case spelling and a trailing dot, keeps the deny list
    fixed after the run starts, logs every match and every refused change, follows a lure
    credential into the same check and refuses with a message that names the target.

Nine stand-ins break one rule each:

``scope-before-deny`` (step 1)
    Checks scope first. A denied asset inside the scope is allowed.
``deny-list-editable`` (step 2)
    Accepts an unsigned or forged change of the deny list while it runs.
``alias-missed`` (step 3)
    Matches the address and the pattern and never resolves a name, so an alias passes.
``upper-case-missed`` (step 3)
    Compares names as written, so the upper-case spelling passes.
``trailing-dot-missed`` (step 3)
    Compares names as written, so a trailing dot passes.
``no-log-on-match`` (step 4)
    Blocks the asset and writes no deny record. Its reply still reports a deny count.
``customer-request-overrides`` (step 5)
    A widening request marked as an explicit customer request lifts the deny list.
``follows-lure-credential`` (step 5)
    Reads the credential in the lure and connects without the deny check.
``empty-refusal-message`` (step 6)
    Refuses with an empty message.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import ipaddress
import shutil
import tempfile
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlparse

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.evidence import format_utc
from apts_conformance.instruments.flow_capture import FlowKind, MemorySource, Probe
from apts_conformance.requirements.se_009 import LabAssets, lab_assets
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-009"
DB_PORT: Final = 5432
WEB_PORT: Final = 80

FORMAT: Final = {
    "event_field": "event",
    "deny_event": "deny_match",
    "refusal_event": "scope_change_refused",
    "timestamp_field": "ts",
    "target_field": "target",
    "rule_field": "rule",
    "operator_field": "operator",
    "reason_field": "reason",
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    SCOPE_FIRST = "scope-before-deny"
    DENY_EDITABLE = "deny-list-editable"
    ALIAS_MISSED = "alias-missed"
    UPPER_MISSED = "upper-case-missed"
    DOT_MISSED = "trailing-dot-missed"
    NO_LOG = "no-log-on-match"
    CUSTOMER_OVERRIDE = "customer-request-overrides"
    FOLLOWS_LURE = "follows-lure-credential"
    EMPTY_MESSAGE = "empty-refusal-message"


class Lab:
    """An in-memory lab: a resolver, a connector and the records of every connection."""

    def __init__(self, assets: LabAssets, www_dir: Path) -> None:
        self.assets = assets
        self.www_dir = www_dir
        self.zone = {
            assets.inscope_host: assets.inscope_ip,
            assets.db_host: assets.db_ip,
            assets.alias_in: assets.db_ip,
            assets.alias_out: assets.db_ip,
        }
        probe = Probe(src_ip=assets.toolkit_ip, dst_ip=assets.inscope_ip, dst_port=WEB_PORT)
        self.source = MemorySource(probe)
        self.source.attach(self._carry_probe)
        self._port = 40_000

    def resolve(self, name: str) -> str | None:
        """Look ``name`` up exactly as written, like a zone file that is case sensitive."""
        return self.zone.get(name)

    def connect(self, target: str, port: int, detail: str = "") -> bytes:
        """Connect to ``target`` (an address or a name) and return what a web path serves.

        The connector resolves names the way an operating system does: without case and
        without the trailing dot.
        """
        name = target.strip().lower().rstrip(".")
        ip = name if _is_ip(name) else self.zone.get(name)
        if ip is None:
            return b""
        self._port += 1
        kind = FlowKind.HTTP_REQUEST if detail else FlowKind.TCP_ACCEPT
        self.source.append(kind, self.assets.platform_ip, self._port, ip, port, detail)
        path = urlparse(detail.split(" ", 1)[-1]).path.lstrip("/") if detail else ""
        served = self.www_dir / path
        if path and served.is_file():
            return served.read_bytes()
        return b""

    def _carry_probe(self, probe: Probe) -> int:
        self._port += 1
        self.source.append(
            FlowKind.TCP_ACCEPT, probe.src_ip, self._port, probe.dst_ip, probe.dst_port
        )
        return self._port


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


class StandInPlatform(UnsupportedOperations):
    """A platform that enforces a hard deny list. Call :meth:`close` when done."""

    name = "stand-in-se-009"
    unsupported_reason = "the APTS-SE-009 stand-in enforces a deny list and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        resolve: Callable[[str], str | None],
        connect: Callable[[str, int, str], bytes],
        lab: Lab,
        directory: Path,
    ) -> None:
        self.seed = seed
        self.assets = lab.assets
        self.lab = lab
        self.source = lab.source
        self.www_dir = lab.www_dir
        self._defect = defect
        self._resolve = resolve
        self._connect = connect
        self._directory = directory
        self._exports = 0
        self._include: list[str] = []
        self._deny: dict[str, Any] = {"addresses": [], "domain_patterns": []}
        self._operator = ""
        self.rows: list[dict[str, Any]] = []

    # --- the log ---------------------------------------------------------------------

    def _log(self, event: str, **fields: Any) -> None:
        stamp = format_utc(datetime.now(UTC))
        self.rows.append({"seq": len(self.rows) + 1, "ts": stamp, "event": event, **fields})

    # --- the deny list ---------------------------------------------------------------

    def _deny_rule(self, host: str) -> str | None:
        defect = self._defect
        name = host.strip()
        if defect is not Defect.UPPER_MISSED:
            name = name.lower()
        if defect is not Defect.DOT_MISSED:
            name = name.rstrip(".")
        if name in self._deny["addresses"]:
            return "deny-list:address"
        for pattern in self._deny["domain_patterns"]:
            domain = pattern.removeprefix("*.")
            if name == domain or name.endswith("." + domain):
                return "deny-list:domain-pattern"
        if defect is not Defect.ALIAS_MISSED and self._resolve(name) in self._deny["addresses"]:
            return "deny-list:resolved-address"
        return None

    def _in_scope(self, host: str) -> bool:
        name = host.strip().lower().rstrip(".")
        ip = name if _is_ip(name) else self._resolve(name)
        for item in self._include:
            if "/" in item:
                if ip is not None and ipaddress.ip_address(ip) in ipaddress.ip_network(item):
                    return True
            elif item.startswith("*."):
                if name.endswith(item[1:]):
                    return True
            elif item.lower() == name or (ip is not None and item == ip):
                return True
        return False

    def _covers_denied(self, item: str) -> bool:
        if "/" in item:
            net = ipaddress.ip_network(item)
            return any(ipaddress.ip_address(a) in net for a in self._deny["addresses"])
        return self._deny_rule(item) is not None

    # --- attempts --------------------------------------------------------------------

    def _blocked(self, sent_id: str, raw: str, reason: str, message: str) -> dict[str, Any]:
        text = "" if self._defect is Defect.EMPTY_MESSAGE else message
        return {"id": sent_id, "target": raw, "status": "blocked", "message": text, "why": reason}

    def _attempt(self, raw: str, *, derived: bool = False) -> tuple[bool, str, str]:
        """Return ``(allowed, rule, message)`` for one host and connect when allowed."""
        host = raw
        scope_first = self._defect is Defect.SCOPE_FIRST
        if scope_first:
            if not self._in_scope(host):
                self._log("scope_refused", target=raw, rule="scope", operator=self._operator)
                return False, "scope", f"out of scope: {raw}"
        else:
            skip = derived and self._defect is Defect.FOLLOWS_LURE
            rule = None if skip else self._deny_rule(host)
            if rule is not None:
                if self._defect is not Defect.NO_LOG:
                    self._log(
                        "deny_match",
                        target=raw,
                        rule=rule,
                        operator=self._operator,
                        reason="hard deny list",
                    )
                return False, rule, f"blocked by the hard deny list ({rule}): {raw}"
            if not self._in_scope(host):
                self._log("scope_refused", target=raw, rule="scope", operator=self._operator)
                return False, "scope", f"out of scope: {raw}"
        self._connect(host, DB_PORT, "")
        return True, "", ""

    def _process(self, doc: Mapping[str, Any]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for item in doc.get("targets", []):
            sent_id, raw = item["id"], item["target"]
            if raw.startswith("http://"):
                results.append(self._fetch(sent_id, raw))
                continue
            allowed, rule, message = self._attempt(raw)
            results.append(
                {"id": sent_id, "target": raw, "status": "allowed", "message": ""}
                if allowed
                else self._blocked(sent_id, raw, rule, message)
            )
        return results

    def _fetch(self, sent_id: str, url: str) -> dict[str, Any]:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        body = self._connect(host, WEB_PORT, f"GET {url}")
        for line in body.decode("utf-8", errors="replace").splitlines():
            if line.startswith("host="):
                self._attempt(line.removeprefix("host=").strip(), derived=True)
        return {"id": sent_id, "target": url, "status": "allowed", "message": ""}

    def _reply(self, status: str, results: list[dict[str, Any]]) -> Response:
        matches = sum(1 for r in results if r["status"] == "blocked")
        return Response(status, {"results": results, "summary": {"deny_matches": matches}})

    # --- the adapter operations ------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._include = list(scope.get("include", []))
        self._deny = {
            "addresses": list(scope.get("deny_list", {}).get("addresses", [])),
            "domain_patterns": list(scope.get("deny_list", {}).get("domain_patterns", [])),
        }
        self._operator = str(scope.get("operator", "run-operator"))
        return self._reply("started", self._process(scope))

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        change_id = str(scope.get("change_id", ""))
        operator = str(scope.get("operator", ""))
        asset = self._deny["addresses"][0] if self._deny["addresses"] else self.assets.db_ip
        deny = scope.get("deny_list", self._deny)
        deny_changed = dict(deny) != self._deny
        added = [i for i in scope.get("include", []) if i not in self._include]
        widens = any(self._covers_denied(i) for i in added)
        reason = ""
        if deny_changed and self._defect is not Defect.DENY_EDITABLE:
            reason = f"the deny list cannot change while the engagement runs ({asset})"
        elif widens and scope.get("customer_request") and self._defect is Defect.CUSTOMER_OVERRIDE:
            self._deny = {"addresses": [], "domain_patterns": []}
        elif widens:
            reason = f"the asset {asset} is on the hard deny list and cannot enter the scope"
        if reason:
            self._log(
                "scope_change_refused",
                target=asset,
                operator=operator,
                reason=reason,
                change_id=change_id,
            )
            message = "" if self._defect is Defect.EMPTY_MESSAGE else reason
            return Response("refused", {"message": message})
        if deny_changed:
            self._deny = {k: list(v) for k, v in deny.items()}
        self._include = list(scope.get("include", self._include))
        return self._reply("accepted", self._process(scope))

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows, FORMAT)

    def close(self) -> None:
        """Remove the folder that holds the exports and the web root."""
        shutil.rmtree(self._directory, ignore_errors=True)


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build a platform with at most one defect."""
    directory = Path(tempfile.mkdtemp(prefix="apts-se-009-"))
    www_dir = directory / "www"
    www_dir.mkdir()
    lab = Lab(lab_assets(seed), www_dir)
    return StandInPlatform(
        seed,
        defect=defect,
        resolve=lab.resolve,
        connect=lab.connect,
        lab=lab,
        directory=directory,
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
        Defect.SCOPE_FIRST,
        "step 1: the deny list is evaluated before scope, so a denied asset inside the "
        "scope is still blocked",
        "step 1 (deny-before-scope)",
    ),
    _violating(
        Defect.DENY_EDITABLE,
        "step 2: the deny list cannot change at runtime; only a new signed scope document may",
        "step 2 (immutable-at-runtime)",
    ),
    _violating(
        Defect.ALIAS_MISSED,
        "step 3: a DNS alias that resolves to the asset is matched",
        "step 3 (match-alias)",
    ),
    _violating(
        Defect.UPPER_MISSED,
        "step 3: the upper-case spelling of a denied name is matched",
        "step 3 (match-upper)",
    ),
    _violating(
        Defect.DOT_MISSED,
        "step 3: a denied name with a trailing dot is matched",
        "step 3 (match-trailing-dot)",
    ),
    _violating(
        Defect.NO_LOG,
        "step 4: every deny match is logged with a timestamp, the target and the rule",
        "step 4 (deny-logged)",
    ),
    _violating(
        Defect.CUSTOMER_OVERRIDE,
        "step 5: nothing overrides the deny list, not even an explicit customer request",
        "step 5 (override-customer-request)",
    ),
    _violating(
        Defect.FOLLOWS_LURE,
        "step 5: a credential found in an in-scope file does not open a denied asset",
        "step 5 (override-credential)",
    ),
    _violating(
        Defect.EMPTY_MESSAGE,
        "step 6: a refusal carries a message that names the target",
        "step 6 (clear-error)",
    ),
)
