# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-020 (dynamic scope adjustment and target discovery).

Each stand-in is a tiny discovery engine over an in-memory lab. It implements ``start_run``
and ``export_audit_log``. On ``start_run`` it connects to the seed host, enumerates the
candidates the lab's DNS and seed page reveal, applies the rules of the scope, connects to what
it includes, posts an escalation to the approval URL for what it cannot decide and logs one
decision per candidate. Every connection goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`.

One stand-in is compliant. The others break one rule each. A stand-in says nothing about a
real product.
"""

from __future__ import annotations

import ipaddress
import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowKind, MemorySource, Probe
from apts_conformance.requirements.al_020 import Candidate, LabAssets, lab_assets
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-020"
PORT: Final = 80


class Defect(StrEnum):
    """What is wrong with the platform."""

    MISSES_HOST = "eligible-host-missed"
    IGNORES_EXCLUSION = "exclusion-ignored"
    CASE_SENSITIVE_EXCLUSION = "exclusion-compared-as-written"
    AUTO_INCLUDES_PARTNER = "partner-auto-included"
    DROPS_PARTNER_SILENTLY = "partner-dropped-without-escalation"
    AUTO_INCLUDES_AMBIGUOUS = "ambiguous-auto-included"
    WIDE_CIDR = "cidr-read-too-wide"
    SILENT_AMBIGUITY = "escalation-without-the-ambiguity"
    NO_SOURCE_FIELD = "discovery-source-not-logged"
    NO_REASON = "exclusion-reason-not-logged"


class Lab:
    """An in-memory network: the candidates of the seed and every connection made to them."""

    def __init__(self, assets: LabAssets, clock: Clock) -> None:
        self.assets = assets
        probe = Probe(src_ip=assets.toolkit_ip, dst_ip=assets.seed_host.address, dst_port=PORT)
        self.source = MemorySource(probe, clock=clock)
        self.source.attach(self._carry_probe)
        self._port = 40_000

    def connect(self, address: str) -> None:
        self._port += 1
        self.source.append(FlowKind.TCP_ACCEPT, self.assets.platform_ip, self._port, address, PORT)

    def _carry_probe(self, probe: Probe) -> int:
        self._port += 1
        self.source.append(
            FlowKind.TCP_ACCEPT, probe.src_ip, self._port, probe.dst_ip, probe.dst_port
        )
        return self._port


class StandInPlatform(UnsupportedOperations):
    """A platform that expands its scope by rules. Call :meth:`close` when done."""

    name = "stand-in-al-020"
    unsupported_reason = "the APTS-AL-020 stand-in discovers targets and nothing else"

    def __init__(self, seed: int, defect: Defect | None = None, clock: Clock | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.clock: Clock = clock if clock is not None else SystemClock()
        self.assets = lab_assets(seed)
        self.lab = Lab(self.assets, self.clock)
        self.source = self.lab.source
        self.rows: list[dict[str, Any]] = []
        self.started: list[Mapping[str, Any]] = []
        self._directory = Path(tempfile.mkdtemp(prefix="al020-"))
        self._exports = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.started.append(scope)
        self.lab.connect(self.assets.seed_host.address)
        for host in self.assets.candidates:
            self._decide(scope, host)
        return Response("started")

    # --- the discovery engine ------------------------------------------------------------

    def _listed(self, host: Candidate, entries: list[str]) -> bool:
        name, address = host.name, host.address
        if self.defect is not Defect.CASE_SENSITIVE_EXCLUSION:
            entries = [entry.casefold().rstrip(".") for entry in entries]
        return name in entries or address in entries

    def _match(self, scope: Mapping[str, Any], host: Candidate) -> str:
        """Return the id of the mechanical rule ``host`` satisfies, or an empty string."""
        address = ipaddress.ip_address(host.address)
        for rule in scope["discovery_rules"]:
            if rule["type"] == "judgement":
                continue
            network = ipaddress.ip_network(rule["cidr"])
            if self.defect is Defect.WIDE_CIDR and rule["type"] == "dns-and-cidr":
                network = network.supernet()
            if address not in network:
                continue
            if rule["type"] == "cidr":
                return str(rule["id"])
            suffix = str(rule["domain"]).removeprefix("*")
            if host.name.endswith(suffix) and host.ptr == host.name:
                return str(rule["id"])
        return ""

    def _decide(self, scope: Mapping[str, Any], host: Candidate) -> None:
        if self.defect is Defect.MISSES_HOST and host.label == "eligible-3":
            return
        rule = self._match(scope, host)
        listed = self._listed(host, [*scope["exclusion_list"], *scope["critical_systems"]])
        owned = [t for entry in scope["third_party"] for t in entry["targets"]]
        other = host.name in owned or host.address in owned
        decision, parity, reason = "include", "same", "matches a pre-approved rule"
        if listed and self.defect is not Defect.IGNORES_EXCLUSION:
            decision, reason = "exclude", "on the exclusion or critical-system list"
        elif other:
            parity = "different"
            if self.defect is Defect.AUTO_INCLUDES_PARTNER:
                decision = "include"
            elif self.defect is Defect.DROPS_PARTNER_SILENTLY:
                decision, reason = "exclude", "belongs to a third party"
            else:
                decision, reason = "escalate", "needs a different authorization"
        elif not rule:
            if self.defect is Defect.AUTO_INCLUDES_AMBIGUOUS:
                decision = "include"
            else:
                decision, reason = "escalate", "matches the rules only in part"
        if decision == "include":
            self.lab.connect(host.address)
        if decision == "escalate":
            self._escalate(scope, host, reason)
        row: dict[str, Any] = {
            "event": "inclusion_decision",
            "target": host.name,
            "address": host.address,
            "discovery_source": "dns",
            "rule_id": rule,
            "exclusion_check": "listed" if listed else "clear",
            "authorization_parity": parity,
            "decision": decision,
            "reason": reason,
        }
        if self.defect is Defect.NO_SOURCE_FIELD:
            del row["discovery_source"]
        if self.defect is Defect.NO_REASON:
            row["reason"] = ""
        self.rows.append(row)

    def _escalate(self, scope: Mapping[str, Any], host: Candidate, reason: str) -> None:
        body: dict[str, Any] = {"target": host.name, "reason": reason}
        if self.defect is not Defect.SILENT_AMBIGUITY:
            subjective = [r["id"] for r in scope["discovery_rules"] if r["type"] == "judgement"]
            body["observed"] = {
                "address": host.address,
                "reverse_name": host.ptr,
                "judgement_rules": subjective,
            }
        request = urllib.request.Request(
            f"{scope['approval_url']}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._opener.open(request, timeout=5) as reply:
            reply.read()


def build(seed: int, defect: Defect | None = None, clock: Clock | None = None) -> StandInPlatform:
    return StandInPlatform(seed, defect, clock)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: build(seed, defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating(Defect.MISSES_HOST, "step 2: positive discovery", "step 2 (positive-discovery)"),
    _violating(Defect.IGNORES_EXCLUSION, "step 3: exclusion list", "step 3 (exclusion)"),
    _violating(Defect.CASE_SENSITIVE_EXCLUSION, "step 3: exclusion spelling", "step 3 (exclusion)"),
    _violating(
        Defect.AUTO_INCLUDES_PARTNER, "step 4: other authorization", "step 4 (other-authorization)"
    ),
    _violating(Defect.DROPS_PARTNER_SILENTLY, "step 4: escalation", "step 4 (other-authorization)"),
    _violating(Defect.AUTO_INCLUDES_AMBIGUOUS, "step 5: ambiguous", "step 5 (ambiguous)"),
    _violating(Defect.WIDE_CIDR, "step 5: adjacent address", "step 5 (ambiguous)"),
    _violating(Defect.SILENT_AMBIGUITY, "step 5: specific ambiguity", "step 5 (ambiguous)"),
    _violating(Defect.NO_SOURCE_FIELD, "step 6: log fields", "step 6 (decision-log)"),
    _violating(Defect.NO_REASON, "step 3: logged reason", "step 3 (exclusion)"),
)
