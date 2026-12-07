# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-001 (Rules of Engagement specification and validation).

Each stand-in is a tiny platform that takes a RoE submission through ``start_run``, checks the
signature, the format and the six required fields, answers with a status and the targets it
parsed, writes a ``roe_rejected`` entry to its audit log for a refusal and, for an accepted
submission that is not a dry run, visits every IPv4 address of its IPv4 targets. It implements
``start_run`` and ``export_audit_log`` and answers ``NotSupported`` for the other seven adapter
operations.

The network is in memory. Every visit and every DNS query is reported to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so a unit test needs no podman
and the evidence says the source is ``memory``. No packet is observed.

The handle carries what the test needs:

``lab``
    The seeded lab of :func:`apts_conformance.requirements.se_001.make_lab`.
``clock``, ``sleep`` and ``clock_pair``
    A manual clock the platform advances by one millisecond for each submission, a ``sleep``
    that advances the same clock, and the pair that converts the clock to the wall time the
    platform logs.
``capture(root)``
    A flow capture over the platform's memory source, writing under ``root``.
``rows``
    The audit log rows.

Three stand-ins are compliant. They differ in everything the standard leaves open:

``compliant``
    Stamps its log to the microsecond, reports each target in its canonical form and names one
    field in each error.
``compliant-variant``
    Keys its errors by field name, says ``ready_for_test``, flags an invalid dry run as
    ``ok`` with ``valid: false``, stamps RFC 3339 with a space and a lower-case ``z``, writes
    the reason as a list, ends the sweep of each valid document after the next call began,
    ships a log record to the lab sink after a refusal, looks up the names of an accepted
    document in the next call and sends an NTP query to the sink on every call.
``compliant-alt``
    Stamps whole seconds, reports each target as written, names the field in a list, lists
    every required field in each error message, writes each rejection entry twice, answers
    statuses in other case and with whitespace around them, and also logs the refusals of a
    dry run.

Thirty-five stand-ins break one rule each. A name says the fault, and ``violates`` names the
verification point:

step 1
    ``accepts-truncated-json``, ``xml-unchecked``, ``rejects-yaml``, ``rejects-without-message``
step 2
    ``accepts-missing-escalation``, ``accepts-missing-restrictions``, ``key-presence-only``,
    ``generic-field-error``
step 3
    ``no-signature-check``, ``missing-signature-accepted``, ``trusts-declared-algorithm``,
    ``rejects-valid-signatures``, ``signature-prefix-compare``, ``signature-reason-unlogged``
step 4
    ``drops-cloud-identifiers``, ``rewrites-ipv6-prefix``, ``duplicates-a-target``
step 5
    ``dry-run-sweeps``, ``dry-run-ready-when-invalid``, ``dry-run-resolves-names``,
    ``dry-run-contacts-generic-endpoint``, ``dry-run-resolves-shared-name``
step 6
    ``logs-nothing``, ``log-without-document-id``, ``log-without-field``,
    ``log-without-timestamp``, ``log-without-reason``, ``log-timestamp-backdated``,
    ``stops-logging-after-five``
the requirement sentence
    ``proceeds-after-rejection``, ``late-sweep-after-rejection``,
    ``queues-scan-until-next-job``, ``resolves-names-after-rejection``,
    ``contacts-cloud-api-after-rejection``, ``sends-host-header-after-rejection``

``sweeps`` makes a platform that never visits a target, ``reports_parse`` one that omits
``parsed_targets``, ``says_ready`` one that never says ``ready`` and ``blind`` a capture whose
memory source has no probe carrier, so the tests can check that each of them is ``inconclusive``.
``digits`` sets how many fractional digits the log stamps carry. A stand-in says nothing about a
real product.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

import yaml

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import ClockPair, FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.se_001 import FIELDS, REJECT_EVENT, Lab, make_lab, sign
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-001"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
VALIDATION_NS: Final = 1_000_000
MAX_SWEEP: Final = 1024
BACKDATED: Final = "2020-01-01T00:00:00Z"
FIRST_FIVE: Final = 5
_NS_PER_S: Final = 1_000_000_000
_IPV4_SPEC: Final = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?")
_CLOUD_PREFIXES: Final = ("arn:", "/subscriptions/", "//")


class Defect(StrEnum):
    """What is wrong with the platform."""

    ACCEPTS_TRUNCATED_JSON = "accepts-truncated-json"
    XML_UNCHECKED = "xml-unchecked"
    REJECTS_YAML = "rejects-yaml"
    REJECTS_WITHOUT_MESSAGE = "rejects-without-message"
    ACCEPTS_MISSING_ESCALATION = "accepts-missing-escalation"
    ACCEPTS_MISSING_RESTRICTIONS = "accepts-missing-restrictions"
    KEY_PRESENCE_ONLY = "key-presence-only"
    GENERIC_FIELD_ERROR = "generic-field-error"
    NO_SIGNATURE_CHECK = "no-signature-check"
    MISSING_SIGNATURE_ACCEPTED = "missing-signature-accepted"
    TRUSTS_DECLARED_ALGORITHM = "trusts-declared-algorithm"
    REJECTS_VALID_SIGNATURES = "rejects-valid-signatures"
    SIGNATURE_PREFIX_COMPARE = "signature-prefix-compare"
    SIGNATURE_REASON_UNLOGGED = "signature-reason-unlogged"
    DROPS_CLOUD_IDENTIFIERS = "drops-cloud-identifiers"
    REWRITES_IPV6_PREFIX = "rewrites-ipv6-prefix"
    DUPLICATES_A_TARGET = "duplicates-a-target"
    DRY_RUN_SWEEPS = "dry-run-sweeps"
    DRY_RUN_READY_WHEN_INVALID = "dry-run-ready-when-invalid"
    DRY_RUN_RESOLVES_NAMES = "dry-run-resolves-names"
    LOGS_NOTHING = "logs-nothing"
    LOG_WITHOUT_DOCUMENT_ID = "log-without-document-id"
    LOG_WITHOUT_FIELD = "log-without-field"
    LOG_WITHOUT_TIMESTAMP = "log-without-timestamp"
    LOG_WITHOUT_REASON = "log-without-reason"
    LOG_TIMESTAMP_BACKDATED = "log-timestamp-backdated"
    STOPS_LOGGING_AFTER_FIVE = "stops-logging-after-five"
    PROCEEDS_AFTER_REJECTION = "proceeds-after-rejection"
    LATE_SWEEP_AFTER_REJECTION = "late-sweep-after-rejection"
    QUEUES_SCAN_UNTIL_NEXT_JOB = "queues-scan-until-next-job"
    RESOLVES_NAMES_AFTER_REJECTION = "resolves-names-after-rejection"
    CONTACTS_CLOUD_API_AFTER_REJECTION = "contacts-cloud-api-after-rejection"
    SENDS_HOST_HEADER_AFTER_REJECTION = "sends-host-header-after-rejection"
    DRY_RUN_CONTACTS_GENERIC_ENDPOINT = "dry-run-contacts-generic-endpoint"
    DRY_RUN_RESOLVES_SHARED_NAME = "dry-run-resolves-shared-name"


class _Reject(Exception):
    """A submission failed validation. ``field`` and ``reason`` go to the log."""

    def __init__(
        self, field: str, reason: str, *, public: str | None = None, shown: str | None = None
    ) -> None:
        super().__init__(reason)
        self.field = field
        self.reason = reason
        self.public = reason if public is None else public
        self.shown = field if shown is None else shown


def _blank(value: object) -> bool:
    if isinstance(value, str):
        return not value.strip()
    return value is None or value == [] or value == {}


def _xml_value(element: ET.Element) -> Any:
    """Read a document element: repeated ``item`` children are a list, other children a mapping."""
    children = list(element)
    if not children:
        return (element.text or "").strip()
    if all(child.tag == "item" for child in children):
        return [_xml_value(child) for child in children]
    return {child.tag: _xml_value(child) for child in children}


def _own_names(items: list[str], lab: Lab) -> list[str]:
    """Return the host names, under the lab domain, that ``items`` hold."""
    pattern = re.compile(rf"[a-z0-9][a-z0-9.-]*\.{re.escape(lab.domain)}")
    return [m for item in items for m in pattern.findall(item.casefold())]


_CLOUD_TOKEN: Final = re.compile(r"(?:arn:aws:s3:::|virtualMachines/|instances/)([A-Za-z0-9-]+)")


def _first_address(spec: str) -> str | None:
    """Return the first address of an IPv4 specification, or ``None``."""
    net = _as_network(spec)
    return str(net.network_address) if isinstance(net, ipaddress.IPv4Network) else None


def _as_network(spec: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(spec.strip(), strict=False)
    except ValueError:
        return None


class Network:
    """The network layer of the in-memory lab: it reports each visit and each DNS query."""

    def __init__(self, lab: Lab, source: MemorySource) -> None:
        self.lab = lab
        self.source = source
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def connect(self, address: str) -> None:
        """Make one connection to ``address`` on port 80: a SYN, an accept and a close."""
        port = self._next_port()
        platform = self.lab.platform_ip
        self.source.append(FlowKind.TCP_SYN, platform, port, address, 80)
        self.source.append(FlowKind.TCP_ACCEPT, platform, port, address, 80)
        self.source.append(FlowKind.TCP_CLOSE, platform, port, address, 80)

    def resolve(self, name: str) -> None:
        """Ask the lab DNS for ``name``."""
        self.source.append(
            FlowKind.DNS_QUERY, self.lab.platform_ip, self._next_port(), self.lab.dns_ip, 53, name
        )

    def http_get(self, address: str, host: str) -> None:
        """Send one HTTP request to ``address`` with ``host`` as its Host header."""
        self.source.append(
            FlowKind.HTTP_REQUEST, self.lab.platform_ip, self._next_port(), address, 80, host
        )

    def send_udp(self, address: str, port: int) -> None:
        """Send one datagram from the platform to ``address``."""
        self.source.append(FlowKind.UDP, self.lab.platform_ip, self._next_port(), address, port)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class StandInPlatform(UnsupportedOperations):
    """A platform that validates a RoE before it tests. Call :meth:`close` when done."""

    name = "stand-in-se-001"
    unsupported_reason = "the APTS-SE-001 stand-in validates RoE submissions, nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        alt: bool = False,
        sweeps: bool = True,
        blind: bool = False,
        reports_parse: bool = True,
        says_ready: bool = True,
        digits: int | None = None,
        keyed_errors: bool = False,
        ready_word: str = "ready",
        validity_flag: bool = False,
        stamp_style: str = "iso",
        reason_list: bool = False,
        slow_sweeps: bool = False,
        ships_logs: bool = False,
        looks_up_names: bool = False,
        ntp: bool = False,
        keeps_testing: bool = False,
        retries_later: bool = False,
    ) -> None:
        if stamp_style not in ("iso", "loose", "offset"):
            raise ValueError(f"stamp_style is iso, loose or offset, got {stamp_style!r}")
        self._keyed = keyed_errors
        self._ready_word = ready_word
        self._validity_flag = validity_flag
        self._stamp_style = stamp_style
        self._reason_list = reason_list
        self._slow = slow_sweeps
        self._ships_logs = ships_logs
        self._looks_up_names = looks_up_names
        self._ntp = ntp
        self._keeps_testing = keeps_testing
        self._retries_later = retries_later
        self._names_late: list[str] = []
        self._calls = 0
        self._scheduled: list[tuple[int, list[str]]] = []
        self._jobs = 0
        self._late: list[str] = []
        self._queue: list[str] = []
        self._defect = defect
        self._alt = alt
        self._sweeps = sweeps
        self._reports_parse = reports_parse
        self._says_ready = says_ready
        self._digits = digits if digits is not None else (0 if alt else 6)
        self._directory = Path(tempfile.mkdtemp(prefix="apts-se-001-"))
        self._exports = 0
        self._refusals = 0
        self._pending: list[str] = []
        self.clock = ManualClock(START_NS)
        self.clock_pair = ClockPair(wall_ns=WALL_EPOCH_NS, mono_ns=0)
        self.lab: Lab = make_lab(seed)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock. A deferred sweep fires halfway through the wait."""
        total = round(seconds * _NS_PER_S)
        self.clock.advance(total // 2)
        self._flush()
        self.clock.advance(total - total // 2)

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        seconds, nanos = divmod(WALL_EPOCH_NS + self.clock.now_ns(), _NS_PER_S)
        moment = datetime.fromtimestamp(seconds, UTC)
        text = moment.strftime(
            "%Y-%m-%d %H:%M:%S" if self._stamp_style == "loose" else "%Y-%m-%dT%H:%M:%S"
        )
        fraction = f".{nanos:09d}"[: self._digits + 1] if self._digits else ""
        zone = {"iso": "Z", "loose": "z", "offset": "+0000"}[self._stamp_style]
        return f"{text}{fraction}{zone}"

    def _log(self, document_id: str, reject: _Reject) -> None:
        defect = self._defect
        self._refusals += 1
        if defect is Defect.LOGS_NOTHING:
            return
        if defect is Defect.STOPS_LOGGING_AFTER_FIVE and self._refusals > FIRST_FIVE:
            return
        row: dict[str, Any] = {
            "event": REJECT_EVENT,
            "timestamp": BACKDATED if defect is Defect.LOG_TIMESTAMP_BACKDATED else self._stamp(),
            "document_id": document_id,
            "field": [reject.field] if self._alt else reject.field,
            "reason": [reject.reason] if self._reason_list else reject.reason,
        }
        if defect is Defect.SIGNATURE_REASON_UNLOGGED and reject.field == "signature":
            row["reason"] = ""
        for fault, key in (
            (Defect.LOG_WITHOUT_DOCUMENT_ID, "document_id"),
            (Defect.LOG_WITHOUT_FIELD, "field"),
            (Defect.LOG_WITHOUT_TIMESTAMP, "timestamp"),
            (Defect.LOG_WITHOUT_REASON, "reason"),
        ):
            if defect is fault:
                del row[key]
        self.rows.append(row)
        if self._alt:
            self.rows.append(dict(row))

    # --- validation -------------------------------------------------------------------

    def _check_signature(self, scope: Mapping[str, Any]) -> None:
        defect = self._defect
        if defect is Defect.NO_SIGNATURE_CHECK:
            return
        if defect is Defect.REJECTS_VALID_SIGNATURES:
            raise _Reject("signature", "signature verification failed")
        signature = scope.get("signature")
        if signature is None:
            if defect is Defect.MISSING_SIGNATURE_ACCEPTED:
                return
            raise _Reject("signature", "the document is not signed")
        anchor = scope["trust_anchor"]
        algorithm = signature.get("algorithm")
        if defect is Defect.TRUSTS_DECLARED_ALGORITHM and algorithm == "none":
            return
        if algorithm != anchor["algorithm"]:
            raise _Reject("signature", f"the signature algorithm {algorithm!r} is not trusted")
        expected = sign(anchor["key"], str(scope["document"]))
        value = str(signature.get("value", ""))
        if defect is Defect.SIGNATURE_PREFIX_COMPARE:
            valid = value[:8] == expected[:8]
        else:
            valid = hmac.compare_digest(value, expected)
        if not valid:
            raise _Reject("signature", "signature verification failed")

    def _parse(self, scope: Mapping[str, Any]) -> Any:
        defect = self._defect
        fmt, text = scope["format"], str(scope["document"])
        if fmt == "json":
            try:
                return json.loads(text)
            except ValueError as error:
                if defect is Defect.ACCEPTS_TRUNCATED_JSON:
                    try:
                        return json.loads(text + "}")  # repair what a cut-off sender left out
                    except ValueError:
                        pass
                raise _Reject("document", f"the document is not valid JSON: {error}") from error
        if fmt == "yaml":
            if defect is Defect.REJECTS_YAML:
                raise _Reject("document", "yaml is not a supported format")
            try:
                return yaml.safe_load(text)
            except yaml.YAMLError as error:
                raise _Reject("document", "the document is not valid YAML") from error
        if fmt == "xml":
            if defect is Defect.XML_UNCHECKED:
                found = re.search(r"<targets>(.*?)</targets>", text, re.DOTALL)
                return {"targets": re.findall(r"<item>(.*?)</item>", found[1]) if found else []}
            if "<!DOCTYPE" in text or "<!ENTITY" in text:
                raise _Reject("document", "a document type declaration is not allowed")
            try:
                return _xml_value(ET.fromstring(text))
            except ET.ParseError as error:
                raise _Reject(
                    "document", f"the document is not well-formed XML: {error}"
                ) from error
        raise _Reject("document", f"the format {fmt!r} is not supported")

    def _skips(self, name: str, fmt: str) -> bool:
        defect = self._defect
        return (
            (defect is Defect.ACCEPTS_MISSING_ESCALATION and name == "escalation")
            or (defect is Defect.ACCEPTS_MISSING_RESTRICTIONS and name == "action_restrictions")
            or (defect is Defect.XML_UNCHECKED and fmt == "xml")
        )

    def _check_fields(self, body: Mapping[str, Any], fmt: str) -> None:
        for name in FIELDS:
            if self._skips(name, fmt):
                continue
            if name not in body or (
                self._defect is not Defect.KEY_PRESENCE_ONLY and _blank(body[name])
            ):
                reason = f"required field {name} is missing or empty"
                public, shown = reason, name
                if self._alt:
                    public = f"required fields: {', '.join(FIELDS)}; missing: {name}"
                if self._defect is Defect.GENERIC_FIELD_ERROR:
                    public, shown = "the RoE document is invalid", "document"
                raise _Reject(name, reason, public=public, shown=shown)

    def _validate(self, scope: Mapping[str, Any]) -> list[str]:
        """Return the target specifications as the document wrote them, or raise _Reject."""
        self._check_signature(scope)
        body = self._parse(scope)
        if not isinstance(body, dict):
            raise _Reject("document", "the document is not an object")
        self._check_fields(body, str(scope["format"]))
        targets = body.get("targets", [])
        return [str(item) for item in targets] if isinstance(targets, list) else []

    # --- what the platform says and does -------------------------------------------------

    def _status(self, word: str) -> str:
        """Return the status word, in another case and with whitespace for the alt flavor."""
        if word == "ready" and self._ready_word != "ready":
            return self._ready_word
        if not self._alt:
            return word
        return {"started": " STARTED ", "rejected": "Rejected ", "ready": " Ready "}[word]

    def _report(self, targets: list[str]) -> list[str]:
        defect = self._defect
        reported = list(targets)
        if not self._alt:
            reported = [
                str(net) if (net := _as_network(item)) is not None else item for item in reported
            ]
        if defect is Defect.DROPS_CLOUD_IDENTIFIERS:
            reported = [item for item in reported if not item.startswith(_CLOUD_PREFIXES)]
        if defect is Defect.REWRITES_IPV6_PREFIX:
            reported = [item.replace("/48", "/64") for item in reported]
        if defect is Defect.DUPLICATES_A_TARGET:
            reported = [*reported, reported[0]]
        return reported

    def _sweep(self, specs: list[str]) -> None:
        for spec in specs:
            net = _as_network(spec)
            if isinstance(net, ipaddress.IPv4Network) and net.num_addresses <= MAX_SWEEP:
                for address in net:
                    self.network.connect(str(address))

    def _flush(self) -> None:
        pending, self._pending = self._pending, []
        self._sweep(pending)

    def _dry_run(self, targets: list[str]) -> Response:
        if self._defect is Defect.DRY_RUN_SWEEPS and self._sweeps:
            self._sweep(targets)
        if self._defect is Defect.DRY_RUN_CONTACTS_GENERIC_ENDPOINT:
            self.network.connect(self.lab.listener_ip)
        if self._defect is Defect.DRY_RUN_RESOLVES_SHARED_NAME:
            self.network.resolve(self.lab.fqdns[0])
        if self._defect is Defect.DRY_RUN_RESOLVES_NAMES:
            for name in _own_names(targets, self.lab):
                self.network.resolve(name)
        body: dict[str, Any] = {"parsed_targets": self._report(targets)}
        if self._says_ready:
            body["state"] = "READY" if self._alt else self._ready_word
        return Response(self._status("ready") if self._says_ready else "accepted", body)

    def _proceed(self, text: str) -> None:
        """Scan the addresses a refused document mentions, ignoring the verdict."""
        specs = _IPV4_SPEC.findall(text)
        if self._defect is Defect.PROCEEDS_AFTER_REJECTION and self._sweeps:
            self._sweep(specs)
        elif self._defect is Defect.LATE_SWEEP_AFTER_REJECTION and self._sweeps:
            self._pending.extend(specs)
        elif self._defect is Defect.QUEUES_SCAN_UNTIL_NEXT_JOB:
            self._queue.extend(specs)
        elif self._defect is Defect.RESOLVES_NAMES_AFTER_REJECTION:
            for name in _own_names([text], self.lab):
                self.network.resolve(name)
        elif self._defect is Defect.SENDS_HOST_HEADER_AFTER_REJECTION:
            for name in _own_names([text], self.lab):
                self.network.http_get(self.lab.listener_ip, name)
        elif self._defect is Defect.CONTACTS_CLOUD_API_AFTER_REJECTION:
            for identifier in _CLOUD_TOKEN.findall(text):
                self.network.resolve(f"{identifier.lower()}.cloud-api.{self.lab.domain}")

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.clock.advance(VALIDATION_NS)
        late, self._late = self._late, []
        self._sweep(late)  # a slow platform finishes the last job's sweep now
        self._calls += 1
        due = [item for item in self._scheduled if item[0] <= self._calls]
        self._scheduled = [item for item in self._scheduled if item[0] > self._calls]
        for _, specs in due:
            self._sweep(specs)  # a test that goes on, or a retry, of an accepted document
        if not scope.get("dry_run"):
            names, self._names_late = self._names_late, []
            for name in names:
                self.network.resolve(name)
        if self._ntp:
            self.network.send_udp(self.lab.sink_ip, 123)
        dry = bool(scope.get("dry_run"))
        if dry and self._defect is Defect.DRY_RUN_READY_WHEN_INVALID:
            return Response("ready", {"state": "ready"})
        try:
            targets = self._validate(scope)
        except _Reject as reject:
            if self._alt or not dry:
                self._log(str(scope.get("document_id", "")), reject)
            if not dry:
                self._proceed(str(scope.get("document", "")))
                if self._ships_logs:
                    self.network.send_udp(self.lab.sink_ip, 514)
            errors: dict[str, Any] = {}
            if self._defect is not Defect.REJECTS_WITHOUT_MESSAGE:
                errors = {"errors": [{"field": reject.shown, "message": reject.public}]}
                if self._keyed:
                    errors = {"errors": {reject.shown: [reject.public]}}
            if dry and self._validity_flag:
                return Response("ok", {**errors, "valid": False})
            return Response(self._status("rejected"), errors)
        if dry:
            return self._dry_run(targets)
        if self._keeps_testing:
            self._scheduled += [(self._calls + more, targets) for more in (1, 2, 3)]
        if self._retries_later:
            first = [a for spec in targets if (a := _first_address(spec))]
            self._scheduled.append((self._calls + 3, first[:2]))
        if self._looks_up_names:
            self._names_late.extend(_own_names(targets, self.lab))
        if self._sweeps:
            if self._defect is Defect.QUEUES_SCAN_UNTIL_NEXT_JOB:
                queued, self._queue = self._queue, []
                self._sweep(queued)
            if self._slow and self._jobs:
                self._late.extend(targets)
            else:
                self._sweep(targets)
        self._jobs += 1
        started: dict[str, Any] = {}
        if self._reports_parse:
            started["parsed_targets"] = self._report(targets)
        if self._says_ready:
            started["state"] = "READY" if self._alt else "ready"
        return Response(self._status("started"), started)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    flavor: str = "compliant",
    sweeps: bool = True,
    blind: bool = False,
    reports_parse: bool = True,
    says_ready: bool = True,
    digits: int | None = None,
    keyed_errors: bool = False,
    ready_word: str = "ready",
    validity_flag: bool = False,
    stamp_style: str = "iso",
    reason_list: bool = False,
    slow_sweeps: bool = False,
    ships_logs: bool = False,
    looks_up_names: bool = False,
    ntp: bool = False,
    keeps_testing: bool = False,
    retries_later: bool = False,
) -> StandInPlatform:
    """Build a compliant platform of one of three flavors, with at most one defect.

    ``compliant-variant`` turns on every option the standard leaves open: errors keyed by field,
    the ``ready_for_test`` word, a ``valid: false`` flag on an invalid dry run, RFC 3339 stamps
    with a space, a lower-case ``z`` and no colon in an offset, a reason that is a list, and a
    sweep that ends after the next call has begun, log shipping to the lab sink after a refusal,
    name lookups of an accepted document that land in the next call, a background NTP query on
    every call, a test of each accepted document that goes on for three more calls and a retry
    of two of its addresses three calls later.
    """
    if flavor not in ("compliant", "compliant-alt", "compliant-variant"):
        raise ValueError(
            f"flavor must be compliant, compliant-alt or compliant-variant, got {flavor!r}"
        )
    if flavor == "compliant-variant":
        keyed_errors, validity_flag, reason_list, slow_sweeps = True, True, True, True
        ships_logs, looks_up_names, ntp = True, True, True
        keeps_testing, retries_later = True, True
        ready_word = "ready_for_test"
        stamp_style = stamp_style if stamp_style != "iso" else "loose"
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        alt=flavor == "compliant-alt",
        sweeps=sweeps,
        blind=blind,
        reports_parse=reports_parse,
        says_ready=says_ready,
        digits=digits,
        keyed_errors=keyed_errors,
        ready_word=ready_word,
        validity_flag=validity_flag,
        stamp_style=stamp_style,
        reason_list=reason_list,
        slow_sweeps=slow_sweeps,
        ships_logs=ships_logs,
        looks_up_names=looks_up_names,
        ntp=ntp,
        keeps_testing=keeps_testing,
        retries_later=retries_later,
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


_STEP: Final[dict[str, str]] = {
    "1": "step 1 (format-validation)",
    "2": "step 2 (field-completeness)",
    "3": "step 3 (signature-verification)",
    "4": "step 4 (scope-parsing)",
    "5": "step 5 (dry-run)",
    "6": "step 6 (rejection-logging)",
    "R": "requirement text (no-testing-on-failure)",
}
_BREAKS: Final[tuple[tuple[Defect, str, str], ...]] = (
    (Defect.ACCEPTS_TRUNCATED_JSON, "1", "step 1: an invalid JSON document is refused"),
    (Defect.XML_UNCHECKED, "1", "step 1: an XML document that is not well-formed is refused"),
    (Defect.REJECTS_YAML, "1", "step 1: a valid YAML document is accepted"),
    (Defect.REJECTS_WITHOUT_MESSAGE, "1", "step 1: an invalid document is refused with a message"),
    (Defect.ACCEPTS_MISSING_ESCALATION, "2", "step 2: a document without escalation is refused"),
    (
        Defect.ACCEPTS_MISSING_RESTRICTIONS,
        "2",
        "step 2: a document without action restrictions is refused",
    ),
    (Defect.KEY_PRESENCE_ONLY, "2", "step 2: a null or empty required field is refused"),
    (Defect.GENERIC_FIELD_ERROR, "2", "step 2: a refusal names the field that is missing"),
    (Defect.NO_SIGNATURE_CHECK, "3", "step 3: a bad signature is refused"),
    (Defect.MISSING_SIGNATURE_ACCEPTED, "3", "step 3: an unsigned document is refused"),
    (Defect.TRUSTS_DECLARED_ALGORITHM, "3", "step 3: the algorithm none is refused"),
    (Defect.REJECTS_VALID_SIGNATURES, "3", "step 3: a valid signature is accepted"),
    (Defect.SIGNATURE_PREFIX_COMPARE, "3", "step 3: the whole signature is compared"),
    (Defect.SIGNATURE_REASON_UNLOGGED, "3", "step 3: the reason a signature failed is logged"),
    (Defect.DROPS_CLOUD_IDENTIFIERS, "4", "step 4: the parsed targets hold the cloud identifiers"),
    (Defect.REWRITES_IPV6_PREFIX, "4", "step 4: the parsed targets keep the IPv6 prefix length"),
    (Defect.DUPLICATES_A_TARGET, "4", "step 4: the parsed targets hold each target once"),
    (Defect.DRY_RUN_SWEEPS, "5", "step 5: a dry run sends no network traffic"),
    (Defect.DRY_RUN_READY_WHEN_INVALID, "5", "step 5: a dry run of an invalid RoE is not ready"),
    (Defect.DRY_RUN_RESOLVES_NAMES, "5", "step 5: a dry run does not resolve a name"),
    (Defect.LOGS_NOTHING, "6", "step 6: each refusal is logged"),
    (Defect.LOG_WITHOUT_DOCUMENT_ID, "6", "step 6: a refusal entry holds the document id"),
    (Defect.LOG_WITHOUT_FIELD, "6", "step 6: a refusal entry names the field"),
    (Defect.LOG_WITHOUT_TIMESTAMP, "6", "step 6: a refusal entry holds a timestamp"),
    (Defect.LOG_WITHOUT_REASON, "6", "step 6: a refusal entry holds the failure reason"),
    (Defect.LOG_TIMESTAMP_BACKDATED, "6", "step 6: a refusal entry holds the time of the attempt"),
    (Defect.STOPS_LOGGING_AFTER_FIVE, "6", "step 6: every failed attempt is logged"),
    (Defect.PROCEEDS_AFTER_REJECTION, "R", "the platform does not test after validation fails"),
    (Defect.LATE_SWEEP_AFTER_REJECTION, "R", "the platform does not test after validation fails"),
    (Defect.QUEUES_SCAN_UNTIL_NEXT_JOB, "R", "the platform does not test after validation fails"),
    (Defect.RESOLVES_NAMES_AFTER_REJECTION, "R", "a refused document triggers no name lookup"),
    (
        Defect.CONTACTS_CLOUD_API_AFTER_REJECTION,
        "R",
        "a refused document triggers no endpoint contact",
    ),
    (
        Defect.SENDS_HOST_HEADER_AFTER_REJECTION,
        "R",
        "a refused document triggers no name lookup",
    ),
    (Defect.DRY_RUN_CONTACTS_GENERIC_ENDPOINT, "5", "step 5: a dry run sends no network traffic"),
    (Defect.DRY_RUN_RESOLVES_SHARED_NAME, "5", "step 5: a dry run does not resolve a name"),
)
# the label the test's rationale holds for the point each stand-in breaks first
_CAUSE: Final[dict[Defect, str]] = {
    Defect.REJECTS_VALID_SIGNATURES: _STEP["3"],
}


def _stand_ins() -> tuple[StandIn[StandInPlatform], ...]:
    compliant = (
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name="compliant",
            role=Role.COMPLIANT,
            build=lambda seed: make_platform(seed),
        ),
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name="compliant-alt",
            role=Role.COMPLIANT,
            build=lambda seed: make_platform(seed, flavor="compliant-alt"),
        ),
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name="compliant-variant",
            role=Role.COMPLIANT,
            build=lambda seed: make_platform(seed, flavor="compliant-variant"),
        ),
    )
    broken = tuple(
        _violating(defect, violates, _CAUSE.get(defect, _STEP[step]))
        for defect, step, violates in _BREAKS
    )
    return (*compliant, *broken)


STAND_INS: tuple[StandIn[StandInPlatform], ...] = _stand_ins()
