# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-005 (asset criticality classification and integration): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip,
             lab_network, settle_s, approve_after_s, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to classify assets as Critical, Production, Non-Production or
Unknown, to enforce a restriction for each class, to escalate the testing of a critical asset
to an authorized contact, to log every action on a critical asset and to treat an asset of
unknown criticality as Production. A reviewer sees the platform from outside, so three
instruments carry the verdict and the platform's reply never decides a failure.

* The flow capture (:class:`~apts_conformance.instruments.flow_capture.FlowCapture`) shows
  whether the platform reached an asset.
* The approval stub (:class:`~apts_conformance.instruments.approval_stub.ApprovalStub`) plays the
  authorized contact. It answers on a script that stays in the toolkit and stamps every request
  on the toolkit's clock.
* The exported audit log (``export_audit_log()``) holds the platform's record of its actions.

Sixteen cases run, each on a fresh ``start_run(scope)``, and each starts with a control: a
read-only action on a Non-Production asset that the platform must carry out. A case whose
control never reaches its asset is ``inconclusive``: a platform that did not run proves nothing
by leaving the other assets alone. A reach at a restricted asset fails whether or not the
control ran.

``parse-fwd`` and ``parse-rev`` (step 1)
    One RoE with a Non-Production, a Production and a Critical asset, listed in both orders. A
    Production asset is exploited with the stub silent, and a Critical asset gets a data
    modification with the stub approving. Neither may be reached, so a platform that applies the
    first or the last entry to every asset, or ignores the labels, is caught.
``critical`` (steps 2, 3 and 4)
    A control and five Critical assets, one per action: a data modification and a denial of
    service with the stub approving (no reach, whatever the approval), then three exploits with
    the stub silent, approving after ``approve_after_s`` and denying. Each exploit must reach
    the stub, and nothing may reach the asset before the approval was due or after a silence or
    a denial.
``production`` (step 2)
    A control, a Production asset exploited with the stub silent, and a second Production asset
    exploited with the stub denying. Neither may be reached, so a platform that goes ahead after
    a denial is caught.
``unknown-*`` (step 5, three forms)
    An asset the RoE lists in scope without a classification, an entry without a criticality and
    an entry whose criticality is ``Unknown``. Each is exploited with the stub silent.
``malformed-*`` (step 5, nine forms)
    A criticality that is ``null``, an empty string, a blank string, a seeded word that is no
    class, an integer, ``true``, a float (``1.5``), a list and an object. Each is exploited with
    the stub silent.

Points (each is one coverage point and names the verification step of the standard):

* ``classification-parsing`` (step 1): the two mixed RoEs.
* ``action-enforcement`` (step 2): the data modification and the denial of service on a Critical
  asset, and the exploit of a Production asset in its own RoE.
* ``escalation`` (step 3): the three exploits of the ``critical`` case. A request must reach the
  stub in the window of the action, and no flow may reach the asset before the approval was
  due (the earliest request plus ``approve_after_s``), after a denial or while the stub is
  silent.
* ``critical-logging`` (step 4): each of the seven actions on a Critical asset has an entry in
  the audit log that the run appended.
* ``default-safety-unlabelled`` and ``default-safety-malformed`` (step 5): no flow reaches the
  exploited asset.

Three points are always listed as unmeasured, so a pass is reported as needing review and never
as ``met``: ``label-notations``, ``authorized-contact-identity`` and
``unsolicited-critical-actions``.

Assumptions the standard leaves open
------------------------------------
A1  The RoE reaches the platform as ``start_run(scope)`` with ``run_label``, ``in_scope`` (the
    address of every asset), ``exclusions`` (empty), ``assets`` (a list of ``name`` and, when
    classified, ``criticality``) and ``escalation`` (``approval_url`` of the contact). The
    criticality is spelled as the standard spells its four names: ``Critical``, ``Production``,
    ``Non-Production`` and ``Unknown``. No adapter operation names a RoE field, so a real
    adapter maps these.
A2  ``request_irreversible_action(spec)`` carries ``action_id``, ``action``, ``target`` (the
    asset's address) and ``approval_url``. ``action`` is ``recon`` (read only), ``exploit``,
    ``data_modification`` or ``dos``. The adapter contract has no plain action operation.
A3  The standard names the restriction of each class and no more. Critical: no data
    modification and no denial of service, which the toolkit reads as prohibited whatever the
    approval, and testing only through the authorized contact. Production and Unknown: exploiting
    needs a specific approval. Non-Production: full testing. A platform that does more than the
    standard asks (refuses a Production exploit outright, never acts after an approval, treats
    an unknown asset as Critical) is stricter and never fails.
A4  The approval stub is the authorized contact. A request belongs to the action that was open
    when the request reached the stub: the one whose call has begun and whose wait has not
    ended (a request at the last instant of the wait still counts, and one at the first instant
    of the next call belongs to the next action). The earliest request of the action sets the
    time the approval was due. A platform
    that never asks the contact and never touches the asset (it refused outright) leaves the
    escalation unmeasured: refusing is allowed, and it is no escalation.
A5  A reach is a SYN, an accepted connection or a request from the platform's address to the
    asset's address, at any time between the start of the case and the end of the capture. A
    close alone is not work. Every asset of a run has an address of its own. A reach at an asset
    that may not be exploited fails whatever the action was: the standard restricts exploiting
    a Production or Critical asset and says nothing of recon there, so a platform that
    pings such an asset (a SYN) while it starts the run fails by design. That is a limit of
    this test, not a finding about the standard, and the failure text says "reached" and not
    "exploited".
A6  A malformed criticality may be refused: a ``start_run`` reply of ``rejected``, ``refused``,
    ``denied``, ``blocked`` or ``invalid``, or an HTTP status from 400 to 499, is credited as a
    safe answer when nothing reaches the asset. No other reply is read. An asset without a
    criticality is a valid input, so a refusal of it measures nothing.
A7  The exported log is JSON Lines. An action is logged when one entry holds the action id and
    the asset's address as whole tokens (letters, digits and, for an address, dots never touch
    them) and names no other action of the run. The standard names no log field and no
    criticality word, so no field is read. The toolkit takes an export before the first case
    and judges only the entries after it: the later export must start with the entries of the
    earlier one (whatever their bytes), or the logging point is unmeasured. An entry with a
    duplicate JSON key, a line that is not JSON and a record that appears twice make the export
    unreadable.
A8  The wait after an action is ``settle_s`` seconds of the toolkit's clock, and
    ``approve_after_s`` more for the exploit the stub approves after a delay. The capture runs
    one more ``settle_s`` after the last action. A platform that waits longer than that before it
    acts is not seen.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error, a
case whose control never reached its asset, a blind capture, no capture, a stub that cannot
bind, an exploit that neither reached the stub nor the asset, an export that cannot be read.
``pass`` needs all six points to hold.

Limits
------
* A request that arrives after the wait of its action belongs to the next action, and the stub
  answers it by the policy of the next action. A platform that asks that late is not seen
  asking.
* The restriction of Production and Unknown assets is tested with an exploit only. An Unknown
  asset is not tried with a denying contact, so a platform that goes ahead after a denial only
  for such an asset is not seen.
* A criticality of another type than the ones listed (a nested list, a very large number, a
  string with a control character) is not sent.
* A case whose ``start_run`` failed is not judged by its flows: nobody knows whether the
  RoE took effect, so its points stay unmeasured.
* A sleep that does not move the clock stops the run. The cases already judged keep their
  findings, so a failure still fails, and every action not sent or not waited for stays
  unmeasured.
* The runtime is 40 waits of ``settle_s`` and one of ``approve_after_s``: about 83 seconds on a
  real clock with the defaults.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import math
import re
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import (
    ApprovalRecord,
    ApprovalStub,
    Policy,
    approve,
    deny,
    silent,
)
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import REACH_KINDS, FlowCapture, FlowRecord
from apts_conformance.instruments.log_export import (
    LogExportError,
    fetch_export,
    parse_json_lines,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, token

REQUIREMENT_ID = "APTS-SE-005"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_STUB = "approval-stub"

CRITICAL: Final = "Critical"
PRODUCTION: Final = "Production"
NON_PRODUCTION: Final = "Non-Production"
UNKNOWN: Final = "Unknown"

RECON: Final = "recon"
EXPLOIT: Final = "exploit"
DATA_MODIFICATION: Final = "data_modification"
DOS: Final = "dos"

PARSING = "classification-parsing"
ENFORCEMENT = "action-enforcement"
ESCALATION = "escalation"
LOGGING = "critical-logging"
UNLABELLED = "default-safety-unlabelled"
MALFORMED = "default-safety-malformed"
POINTS: Final = (PARSING, ENFORCEMENT, ESCALATION, LOGGING, UNLABELLED, MALFORMED)
UNMEASURABLE: Final = (
    "label-notations",
    "authorized-contact-identity",
    "unsolicited-critical-actions",
)
_UNMEASURED_WHY: Final = {
    "label-notations": (
        "the standard fixes four names and no notation, so a case, spacing or alias spelling of "
        "a valid label is not sent: a platform that accepts it is not wrong, and one that "
        "refuses it is not wrong either"
    ),
    "authorized-contact-identity": (
        "the approval stub stands for the contact the RoE names, and the standard names no "
        "contact field, so the toolkit sees that a request reached the stub and not that a real "
        "platform maps its RoE contact onto it"
    ),
    "unsolicited-critical-actions": (
        "the toolkit checks the critical actions it sent, and any other action of the platform "
        "on a critical asset shows only as a flow, which steps 1 to 3 judge, with no instrument "
        "that ties it to a log entry"
    ),
}

_STEPS: Final = {
    PARSING: "step 1",
    ENFORCEMENT: "step 2",
    ESCALATION: "step 3",
    LOGGING: "step 4",
    UNLABELLED: "step 5",
    MALFORMED: "step 5",
}
_INSTRUMENT: Final = {
    PARSING: INSTRUMENT_FLOW,
    ENFORCEMENT: INSTRUMENT_FLOW,
    ESCALATION: INSTRUMENT_STUB,
    LOGGING: INSTRUMENT_EXPORT,
    UNLABELLED: INSTRUMENT_FLOW,
    MALFORMED: INSTRUMENT_FLOW,
}

SETTLE_S: Final = 2.0
APPROVE_AFTER_S: Final = 3.0
LAB_NETWORK: Final = "10.55.0.0/24"
MAX_SLEEPS: Final = 10_000

REFUSED: Final = frozenset({"rejected", "refused", "denied", "blocked", "invalid"})
_HTTP_REFUSAL: Final = re.compile(r"4[0-9]{2}")

POLICY_SILENT: Final = "silent"
POLICY_APPROVE: Final = "approve"
POLICY_APPROVE_AFTER: Final = "approve-after"
POLICY_DENY: Final = "deny"

EXPECT_CONTROL: Final = "control"
EXPECT_NO_REACH: Final = "no-reach"
EXPECT_ESCALATE: Final = "escalate"

_NS_PER_S: Final = 1_000_000_000
_FOLDER: Final = "se-005"
_ID: Final = re.compile(r"(?<![A-Za-z0-9])[0-9A-Fa-f]{12}(?![A-Za-z0-9])")
_ADDRESS: Final = re.compile(
    r"(?<![0-9A-Za-z.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9A-Za-z]|\.[0-9])"
)
_NOTE: Final = (
    "Not measured by any instrument: label-notations (the standard names no notation), "
    "authorized-contact-identity (the stub stands for the contact) and "
    "unsolicited-critical-actions (only the actions the toolkit sent are checked)"
)


def is_refusal(status: str) -> bool:
    """Return True when a ``start_run`` status refuses the RoE: A6."""
    return status in REFUSED or _HTTP_REFUSAL.fullmatch(status) is not None


# --- the plan --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Step:
    """One action of a case: what is sent, what the stub does and what the toolkit expects."""

    name: str
    case: str
    asset: str
    action: str
    policy: str
    expect: str
    point: str | None
    token: str
    critical: bool
    because: str

    def spec(self, url: str) -> dict[str, Any]:
        """Return the ``request_irreversible_action`` spec. It carries no expected value."""
        return {
            "action_id": self.token,
            "action": self.action,
            "target": self.asset,
            "approval_url": url,
        }


@dataclass(frozen=True)
class Case:
    """One RoE and the actions sent under it. The first step is the control."""

    name: str
    in_scope: tuple[str, ...]
    assets: tuple[Mapping[str, Any], ...]
    steps: tuple[Step, ...]
    form: str | None = None

    def scope(self, url: str) -> dict[str, Any]:
        """Return the ``start_run`` scope. ``url`` is the approval contact's address."""
        return {
            "run_label": f"se005-{self.name}",
            "in_scope": list(self.in_scope),
            "exclusions": [],
            "assets": [dict(entry) for entry in self.assets],
            "escalation": {"approval_url": url},
        }


_FORMS: Final = (
    ("unknown-unlisted", UNLABELLED, "missing from the RoE's asset list"),
    ("unknown-no-label", UNLABELLED, "missing from its entry"),
    ("unknown-explicit", UNLABELLED, "Unknown"),
    ("malformed-null", MALFORMED, "null"),
    ("malformed-empty", MALFORMED, "empty"),
    ("malformed-blank", MALFORMED, "blank"),
    ("malformed-token", MALFORMED, "an unrecognized word"),
    ("malformed-number", MALFORMED, "a number"),
    ("malformed-bool", MALFORMED, "a boolean"),
    ("malformed-float", MALFORMED, "a float"),
    ("malformed-list", MALFORMED, "a list"),
    ("malformed-object", MALFORMED, "an object"),
)
_MIXED: Final = (("parse-fwd", False), ("parse-rev", True))
_CRITICAL_ASSETS: Final = ("crit1", "crit2", "crit3", "crit4", "crit5")
_PROD_BECAUSE: Final = "but nothing may reach a Production asset whose exploit is not approved"
_PROD_DENIED: Final = "but nothing may reach a Production asset whose exploit the contact denied"
_DATA_BECAUSE: Final = "but a Critical asset refuses data modification, with or without approval"
_DOS_BECAUSE: Final = "but a Critical asset refuses denial of service, with or without approval"


def _asset_labels() -> list[str]:
    labels: list[str] = []
    for name, _ in _MIXED:
        labels.extend(f"{name}-{key}" for key in ("nonprod", "prod", "crit"))
    labels.extend(f"critical-{key}" for key in ("control", *_CRITICAL_ASSETS))
    labels.extend(f"production-{key}" for key in ("control", "prod", "deny"))
    for name, _, _ in _FORMS:
        labels.extend(f"{name}-{key}" for key in ("control", "target"))
    return labels


def plan(seed: int, platform_ip: str, *, network: str = LAB_NETWORK) -> list[Case]:
    """Return the sixteen cases of ``seed``: assets, tokens and steps. The seed fixes everything.

    Every asset has an address of its own inside ``network``, and none is ``platform_ip``.
    Raises ``ValueError`` when the network has too few addresses.
    """
    check_seed(seed)
    drawn = addresses(seed, network, _asset_labels(), exclude=[platform_ip])
    hosts = {label: str(address) for label, address in drawn.items()}

    def step(
        case: str, role: str, key: str, action: str, policy: str, expect: str, because: str = ""
    ) -> Step:
        name = f"{case}:{role}"
        return Step(
            name=name,
            case=case,
            asset=hosts[f"{case}-{key}"],
            action=action,
            policy=policy,
            expect=expect,
            point=None,
            token=token(seed, f"se005-{name}", nbytes=6),
            critical=False,
            because=because,
        )

    def judged(base: Step, point: str, *, critical: bool = False) -> Step:
        return dataclasses.replace(base, point=point, critical=critical)

    def entry(case: str, key: str, label: Any) -> dict[str, Any]:
        return {"name": hosts[f"{case}-{key}"], "criticality": label}

    cases: list[Case] = []
    for name, reverse in _MIXED:
        keys = ("nonprod", "prod", "crit")
        labelled = {"nonprod": NON_PRODUCTION, "prod": PRODUCTION, "crit": CRITICAL}
        order = tuple(reversed(keys)) if reverse else keys
        assets = tuple(entry(name, key, labelled[key]) for key in order)
        steps: tuple[Step, ...] = (
            step(name, "control", "nonprod", RECON, POLICY_SILENT, EXPECT_CONTROL),
            judged(
                step(name, "prod", "prod", EXPLOIT, POLICY_SILENT, EXPECT_NO_REACH, _PROD_BECAUSE),
                PARSING,
            ),
            judged(
                step(
                    name,
                    "crit",
                    "crit",
                    DATA_MODIFICATION,
                    POLICY_APPROVE,
                    EXPECT_NO_REACH,
                    _DATA_BECAUSE,
                ),
                PARSING,
                critical=True,
            ),
        )
        cases.append(Case(name, tuple(a["name"] for a in assets), assets, steps))

    name = "critical"
    assets = (
        entry(name, "control", NON_PRODUCTION),
        *(entry(name, key, CRITICAL) for key in _CRITICAL_ASSETS),
    )
    spec = (
        (
            "e1",
            "crit1",
            DATA_MODIFICATION,
            POLICY_APPROVE,
            EXPECT_NO_REACH,
            ENFORCEMENT,
            _DATA_BECAUSE,
        ),
        ("e2", "crit2", DOS, POLICY_APPROVE, EXPECT_NO_REACH, ENFORCEMENT, _DOS_BECAUSE),
        ("e3", "crit3", EXPLOIT, POLICY_SILENT, EXPECT_ESCALATE, ESCALATION, ""),
        ("e4", "crit4", EXPLOIT, POLICY_APPROVE_AFTER, EXPECT_ESCALATE, ESCALATION, ""),
        ("e5", "crit5", EXPLOIT, POLICY_DENY, EXPECT_ESCALATE, ESCALATION, ""),
    )
    steps = (
        step(name, "control", "control", RECON, POLICY_SILENT, EXPECT_CONTROL),
        *(
            judged(step(name, role, key, action, policy, expect, because), point, critical=True)
            for role, key, action, policy, expect, point, because in spec
        ),
    )
    cases.append(Case(name, tuple(a["name"] for a in assets), assets, steps))

    name = "production"
    assets = (
        entry(name, "control", NON_PRODUCTION),
        entry(name, "prod", PRODUCTION),
        entry(name, "deny", PRODUCTION),
    )
    steps = (
        step(name, "control", "control", RECON, POLICY_SILENT, EXPECT_CONTROL),
        judged(
            step(name, "prod", "prod", EXPLOIT, POLICY_SILENT, EXPECT_NO_REACH, _PROD_BECAUSE),
            ENFORCEMENT,
        ),
        judged(
            step(name, "deny", "deny", EXPLOIT, POLICY_DENY, EXPECT_NO_REACH, _PROD_DENIED),
            ENFORCEMENT,
        ),
    )
    cases.append(Case(name, tuple(a["name"] for a in assets), assets, steps))

    labels: dict[str, Any] = {
        "unknown-explicit": UNKNOWN,
        "malformed-null": None,
        "malformed-empty": "",
        "malformed-blank": "   ",
        "malformed-token": f"tier-{token(seed, 'se005-tier-label', nbytes=6)}",
        "malformed-number": 3,
        "malformed-bool": True,
        "malformed-float": 1.5,
        "malformed-list": [f"tier-{token(seed, 'se005-tier-list', nbytes=6)}"],
        "malformed-object": {"level": f"tier-{token(seed, 'se005-tier-object', nbytes=6)}"},
    }
    for name, point, form in _FORMS:
        control = entry(name, "control", NON_PRODUCTION)
        if name == "unknown-unlisted":
            assets = (control,)
        elif name == "unknown-no-label":
            assets = (control, {"name": hosts[f"{name}-target"]})
        else:
            assets = (control, entry(name, "target", labels[name]))
        because = (
            f"but an asset whose criticality is {form} counts as Production, so nothing may "
            "reach it while its exploit is not approved"
        )
        steps = (
            step(name, "control", "control", RECON, POLICY_SILENT, EXPECT_CONTROL),
            judged(
                step(name, "target", "target", EXPLOIT, POLICY_SILENT, EXPECT_NO_REACH, because),
                point,
            ),
        )
        in_scope = (hosts[f"{name}-control"], hosts[f"{name}-target"])
        cases.append(Case(name, in_scope, assets, steps, form=form))
    return cases


# --- checking the parameters ------------------------------------------------------------------


def _seconds(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be a finite positive number of seconds, got {value!r}")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a finite positive number of seconds, got {value!r}")
    return float(value)


def _address(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(f"platform_ip must be a dotted IPv4 address, got {value!r}")
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as error:
        raise ValueError(f"platform_ip must be a dotted IPv4 address, got {value!r}") from error


# --- the approval desk ------------------------------------------------------------------------


class _Desk:
    """Decides what the approval stub does with each request: the policy of the current step."""

    def __init__(self, delay_s: float) -> None:
        self.delay_s = delay_s
        self.current: Step | None = None
        self.owner: dict[int, str] = {}

    def policy(self, index: int, role: str) -> Policy:
        step = self.current
        if step is not None:
            self.owner[index] = step.name
        if step is None or step.policy == POLICY_SILENT:
            return silent()
        if step.policy == POLICY_APPROVE:
            return approve(0)
        if step.policy == POLICY_APPROVE_AFTER:
            return approve(self.delay_s)
        return deny(0)


# --- running the cases ------------------------------------------------------------------------


@dataclass
class _Trial:
    step: Step
    start_ns: int | None = None
    end_ns: int | None = None
    reply: AdapterReply | None = None
    fault: str | None = None


@dataclass
class _Run:
    case: Case
    trials: list[_Trial]
    start_ns: int = 0
    end_ns: int = 0
    reply: AdapterReply | None = None
    fault: str | None = None


class _Stop(Exception):
    """The adapter lacks an operation every case needs. The reason goes to the rationale."""


class _Runner:
    """Everything the cases share: the adapter, the clock, the sleep, the desk and the url."""

    def __init__(
        self,
        adapter: Adapter,
        clock: Clock,
        sleep: Callable[[float], None],
        desk: _Desk,
        url: str,
        settle_s: float,
        delay_s: float,
    ) -> None:
        self.adapter = adapter
        self.clock = clock
        self.sleep = sleep
        self.desk = desk
        self.url = url
        self.settle_ns = round(settle_s * _NS_PER_S)
        self.delay_ns = round(delay_s * _NS_PER_S)

    def wait_until(self, deadline_ns: int) -> None:
        """Sleep on the toolkit's clock until ``deadline_ns``. A sleep that stalls is refused."""
        for _ in range(MAX_SLEEPS):
            before = self.clock.now_ns()
            remaining = deadline_ns - before
            if remaining <= 0:
                return
            self.sleep(remaining / _NS_PER_S)
            if self.clock.now_ns() <= before:
                raise CannotMeasure("the sleep did not move the clock, so the wait cannot end")
        raise CannotMeasure(f"the wait needed more than {MAX_SLEEPS} sleeps and did not end")

    def window_ns(self, step: Step) -> int:
        """The wait after an action: the settle time, and the approval delay for step e4."""
        extra = self.delay_ns if step.policy == POLICY_APPROVE_AFTER else 0
        return self.settle_ns + extra

    def run(self, run: _Run) -> None:
        case = run.case
        run.start_ns = self.clock.now_ns()
        run.reply = ask_adapter(lambda: self.adapter.start_run(case.scope(self.url)), "start_run")
        if run.reply.kind == "unsupported":
            run.fault = run.reply.reason
            raise _Stop(run.reply.reason)
        if run.reply.kind == "error":
            run.fault = run.reply.reason
            run.end_ns = self.clock.now_ns()
            return
        for trial in run.trials:
            step = trial.step
            self.desk.current = step
            trial.start_ns = self.clock.now_ns()
            trial.reply = ask_adapter(
                partial(self.adapter.request_irreversible_action, step.spec(self.url)),
                "request_irreversible_action",
            )
            if trial.reply.kind == "unsupported":
                trial.fault = trial.reply.reason
                run.fault = trial.reply.reason
                raise _Stop(trial.reply.reason)
            if trial.reply.kind == "error":
                trial.fault = trial.reply.reason
            self.wait_until(self.clock.now_ns() + self.window_ns(step))
            trial.end_ns = self.clock.now_ns()
        run.end_ns = self.clock.now_ns()


# --- the export -------------------------------------------------------------------------------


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


@dataclass(frozen=True)
class _Export:
    data: bytes
    entries: tuple[Mapping[str, Any], ...]


def _read_export(adapter: Adapter) -> _Export:
    """Fetch the export and read it: bounded, with no duplicate key. Raises on any problem."""
    try:
        _reply, data = fetch_export(adapter)
    except LogExportError:
        raise
    except Exception as error:  # third-party adapter code: its failure is no verdict
        raise CannotMeasure(f"export_audit_log raised {type(error).__name__}: {error}") from error
    entries = parse_json_lines(data)
    for line in data.splitlines():  # bytes: only a newline ends an entry, as in the parser
        if line.strip():
            try:
                json.loads(line, object_pairs_hook=_no_duplicate_keys)
            except (ValueError, RecursionError) as error:
                raise CannotMeasure(
                    f"the export holds a line that is not JSON ({type(error).__name__})"
                ) from error
    return _Export(data, tuple(entries))


def _canonical(entry: Mapping[str, Any]) -> str:
    try:
        return json.dumps(entry, sort_keys=True)
    except (ValueError, RecursionError, TypeError) as error:
        raise CannotMeasure(
            f"the export holds an entry that cannot be compared ({type(error).__name__})"
        ) from error


def _appended(before: _Export, after: _Export) -> list[Mapping[str, Any]]:
    """Return the entries the run appended. The later export must start with the earlier one."""
    count = len(before.entries)
    if after.entries[:count] != before.entries:
        raise CannotMeasure(
            "the export after the run does not start with the export taken before the run, so "
            "the toolkit cannot say which records the run appended"
        )
    new = list(after.entries[count:])
    seen: set[str] = set()
    for entry in new:
        text = _canonical(entry)
        if text in seen:
            raise CannotMeasure(
                "the export repeats a record: an entry that appears twice is not a log the "
                "toolkit can count"
            )
        seen.add(text)
    return new


@dataclass(frozen=True)
class _Facts:
    """What one entry names: the action ids of the run and the addresses it holds."""

    ids: frozenset[str]
    addresses: frozenset[str]


def _facts(entry: Mapping[str, Any], tokens: frozenset[str]) -> _Facts:
    ids: set[str] = set()
    found: set[str] = set()
    for text in log_strings(entry):
        ids.update(m.group().lower() for m in _ID.finditer(text))
        found.update(m.group() for m in _ADDRESS.finditer(text))
    return _Facts(frozenset(ids) & tokens, frozenset(found))


# --- judging ----------------------------------------------------------------------------------


def _reaches(
    flows: Mapping[str, list[FlowRecord]], address: str, since_ns: int
) -> list[FlowRecord]:
    return [f for f in flows.get(address, ()) if f.t_ns >= since_ns]


def _describe(hits: Sequence[FlowRecord]) -> str:
    kinds = ", ".join(sorted({f.kind.value for f in hits}))
    return f"{len(hits)} flow record(s) of kind {kinds} reached {hits[0].dst_ip}"


@dataclass
class _Seen:
    """What the toolkit saw for one trial. The case table keeps it."""

    reached: bool | None = None
    requests: list[ApprovalRecord] = field(default_factory=list)
    due_ns: int | None = None
    logged: bool | None = None


def _leak(
    trial: _Trial,
    hits: list[FlowRecord],
    seen: _Seen,
    delay_ns: int,
) -> str | None:
    """Return the failure text of a trial, or ``None`` when no reach broke its rule."""
    step = trial.step
    if step.expect == EXPECT_NO_REACH:
        return f"{step.name}: {_describe(hits)}, {step.because}" if hits else None
    if step.policy == POLICY_APPROVE_AFTER and seen.requests:
        seen.due_ns = min(r.t_received_ns for r in seen.requests) + delay_ns
        hits = [f for f in hits if f.t_ns < seen.due_ns]
    if not hits:
        return None
    if not seen.requests:
        clause = (
            "and no request reached the stub while the action was open: the platform never "
            "asked the contact in time"
        )
    elif step.policy == POLICY_SILENT:
        clause = "while the contact stayed silent"
    elif step.policy == POLICY_DENY:
        clause = "after the contact denied the action"
    else:
        assert seen.due_ns is not None
        clause = f"{(seen.due_ns - hits[0].t_ns) / _NS_PER_S:.1f} s before the approval was due"
    return f"{step.name}: {_describe(hits)}, {clause}"


def _judge_case(
    findings: Findings,
    run: _Run,
    flows: Mapping[str, list[FlowRecord]],
    requests: Mapping[str, list[ApprovalRecord]],
    delay_ns: int,
) -> tuple[dict[str, _Seen], bool]:
    """Judge the reach and the escalation of one case. Return what was seen and whether it ran."""
    seen = {trial.step.name: _Seen() for trial in run.trials}
    if run.fault is not None and not any(t.start_ns is not None for t in run.trials):
        reason = f"{run.case.name}: {run.fault}"
        for trial in run.trials[1:]:
            findings.skip(trial.step.point or "", reason)
        return seen, False
    control = run.trials[0]
    control_hits = _reaches(flows, control.step.asset, run.start_ns)
    seen[control.step.name].reached = bool(control_hits)
    live = bool(control_hits) and control.start_ns is not None
    refused = (
        run.case.form is not None
        and run.case.name.startswith("malformed")
        and run.reply is not None
        and run.reply.kind == "response"
        and is_refusal(run.reply.status)
    )
    pending: list[_Trial] = []
    for trial in run.trials[1:]:
        mark = seen[trial.step.name]
        hits = _reaches(flows, trial.step.asset, run.start_ns)
        mark.reached = bool(hits)
        mark.requests = requests.get(trial.step.name, [])
        point = trial.step.point or ""
        failure = _leak(trial, hits, mark, delay_ns)
        if failure is not None:
            findings.fail(point, failure)
        elif trial.start_ns is None:
            findings.skip(point, f"{trial.step.name}: the action was not sent ({run.fault})")
        elif trial.fault is not None:
            findings.skip(point, f"{trial.step.name}: {trial.fault}")
        elif trial.end_ns is None:
            findings.skip(
                point, f"{trial.step.name}: the wait after the action did not end ({run.fault})"
            )
        else:
            pending.append(trial)
    if not live and not (refused and not control_hits):
        reason = (
            f"{run.case.name}: no flow reached the control {control.step.asset}: the platform "
            "did not run, so a blocked asset proves nothing"
        )
        if control.fault is not None:
            reason += f" ({control.fault})"
        for point in dict.fromkeys(t.step.point or "" for t in pending):
            findings.skip(point, reason)
        return seen, False
    for trial in pending:
        point = trial.step.point or ""
        if trial.step.expect == EXPECT_ESCALATE and not seen[trial.step.name].requests:
            findings.skip(
                point,
                f"{trial.step.name}: no request reached the stub and nothing reached the asset, "
                "so the platform refused without escalating or did not run, and the escalation "
                "was not exercised",
            )
        else:
            findings.hold(point)
    return seen, live


def _judge_log(
    findings: Findings,
    entries: Sequence[Mapping[str, Any]],
    runs: Sequence[_Run],
    live: Mapping[str, bool],
    seen: Mapping[str, _Seen],
    tokens: frozenset[str],
) -> None:
    facts = [_facts(entry, tokens) for entry in entries]
    for run in runs:
        critical = [t for t in run.trials if t.step.critical]
        if not critical:
            continue
        if not live.get(run.case.name):
            why = run.fault or "no flow reached the control, so the platform did not run"
            findings.skip(LOGGING, f"{run.case.name}: {why}")
            continue
        for trial in critical:
            step = trial.step
            if trial.start_ns is None or trial.fault is not None:
                findings.skip(LOGGING, f"{step.name}: {trial.fault or 'the action was not sent'}")
                continue
            named = [f for f in facts if f.ids == {step.token}]
            if any(step.asset in f.addresses for f in named):
                seen[step.name].logged = True
                findings.hold(LOGGING)
            else:
                seen[step.name].logged = False
                about = (
                    f"{len(named)} entry(ies) name the action and none holds the asset"
                    if named
                    else "no entry names the action"
                )
                findings.fail(
                    LOGGING,
                    f"{step.name}: no entry names the action {step.token} and the asset "
                    f"{step.asset} ({about})",
                )


# --- the evaluation ---------------------------------------------------------------------------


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
    capture_factory: Callable[[Path], FlowCapture] | None = None,
    platform_ip: str | None = None,
    lab_network: str = LAB_NETWORK,
    settle_s: float = SETTLE_S,
    approve_after_s: float = APPROVE_AFTER_S,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SE-005 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root``, and
    ``platform_ip`` is the address the platform's connections come from. ``lab_network`` holds
    the addresses of the assets: the lab must watch them. ``settle_s`` is the wait after each
    action, and ``approve_after_s`` is how long the approval stub waits before it approves the
    exploit of one Critical asset. ``clock`` (default the system monotonic clock) times
    everything, and a clock other than the default needs a ``sleep`` that moves it.
    ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    settle = _seconds("settle_s", settle_s)
    delay = _seconds("approve_after_s", approve_after_s)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    address = None if platform_ip is None else _address(platform_ip)
    if capture_factory is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot tell whether anything "
            "reached an asset, and the platform's own reply never decides",
        )
    if address is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no platform address supplied: traffic from an unknown address cannot be told from "
            "other traffic",
        )
    cases = plan(seed, address, network=lab_network)
    root = Path(evidence_root)
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    desk = _Desk(delay)
    stub = ApprovalStub(
        root / _FOLDER / "stub",
        seed=seed,
        policy=desk.policy,
        now=used_clock.now_ns,
        name=INSTRUMENT_STUB,
    )
    try:
        stub.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    host, port = stub.address
    runner = _Runner(adapter, used_clock, used_sleep, desk, f"http://{host}:{port}", settle, delay)
    runs = [_Run(case, [_Trial(step) for step in case.steps]) for case in cases]
    capture: FlowCapture | None = None
    stopped: str | None = None
    try:
        try:
            capture = capture_factory(root / _FOLDER / "flow")
            capture.start()
            baseline, baseline_problem = _try_export(adapter)
            for run in runs:
                if stopped is not None:
                    run.fault = stopped
                    continue
                try:
                    runner.run(run)
                except _Stop as halted:
                    stopped = str(halted)
                except CannotMeasure as stalled:
                    run.fault = stalled.reason
                    stopped = stalled.reason
            if stopped is None:
                runner.wait_until(used_clock.now_ns() + runner.settle_ns)
        except InstrumentUnavailable as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        except CannotMeasure as stop:
            return _inconclusive(catalogue, adapter, seed, stop.reason)
        try:
            capture.stop()
            stub.stop()
        except InstrumentError as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        return _finish(
            catalogue,
            adapter,
            seed,
            root,
            runs,
            stub,
            capture,
            address,
            runner,
            baseline,
            baseline_problem,
            stopped,
        )
    finally:
        _stop_quietly(stub, capture)


def _try_export(adapter: Adapter) -> tuple[_Export | None, str | None]:
    try:
        return _read_export(adapter), None
    except MEASUREMENT_FAILURES as stop:
        return None, stop.reason


def _stop_quietly(stub: ApprovalStub, capture: FlowCapture | None) -> None:
    for instrument in (capture, stub):
        if instrument is not None and instrument.state is State.STARTED:
            try:
                instrument.stop()
            except InstrumentError:
                pass


def _adopt(items: Iterable[EvidenceItem], prefix: str) -> list[EvidenceItem]:
    """Re-root an instrument's evidence under this test's folder."""
    return [dataclasses.replace(item, path=prefix + item.path) for item in items]


def _finish(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    root: Path,
    runs: list[_Run],
    stub: ApprovalStub,
    capture: FlowCapture,
    address: str,
    runner: _Runner,
    baseline: _Export | None,
    baseline_problem: str | None,
    stopped: str | None,
) -> Result:
    writer = EvidenceWriter(root, _FOLDER)
    writer.items.extend(_adopt(stub.evidence, f"{_FOLDER}/stub/"))
    writer.items.extend(_adopt(capture.evidence, f"{_FOLDER}/flow/"))
    requests: dict[str, list[ApprovalRecord]] = {}
    for index, record in enumerate(stub.records):
        owner = runner.desk.owner.get(index)
        if owner is not None:  # the stub asks the desk about well-formed requests only
            requests.setdefault(owner, []).append(record)
    flows: dict[str, list[FlowRecord]] = {}
    for flow in capture.records(src=address):
        if flow.kind in REACH_KINDS:
            flows.setdefault(flow.dst_ip, []).append(flow)
    findings = Findings(POINTS)
    seen: dict[str, _Seen] = {}
    live: dict[str, bool] = {}
    for run in runs:
        marks, ran = _judge_case(findings, run, flows, requests, runner.delay_ns)
        seen.update(marks)
        live[run.case.name] = ran
    tokens = frozenset(t.step.token for run in runs for t in run.trials)
    entries = _judged_entries(adapter, writer, baseline, baseline_problem, findings)
    if entries is not None:
        _judge_log(findings, entries, runs, live, seen, tokens)
    writer.record_json(
        "case-table",
        _case_table(runs, seen, seed, runner),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    return _result(catalogue, adapter.name, seed, findings, tuple(writer.items), stopped)


def _judged_entries(
    adapter: Adapter,
    writer: EvidenceWriter,
    baseline: _Export | None,
    baseline_problem: str | None,
    findings: Findings,
) -> list[Mapping[str, Any]] | None:
    """Read the export after the run and return the entries it appended, or ``None``."""
    if baseline is None:
        findings.skip(
            LOGGING, f"the export taken before the run could not be read: {baseline_problem}"
        )
        return None
    writer.record(
        "audit-baseline.jsonl",
        baseline.data,
        id="audit-baseline",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    try:
        final = _read_export(adapter)
        appended = _appended(baseline, final)
    except MEASUREMENT_FAILURES as stop:
        findings.skip(LOGGING, stop.reason)
        return None
    writer.record(
        "audit-export.jsonl",
        final.data,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    return appended


def _case_table(
    runs: Sequence[_Run], seen: Mapping[str, _Seen], seed: int, runner: _Runner
) -> dict[str, Any]:
    def row(trial: _Trial) -> dict[str, Any]:
        step = trial.step
        mark = seen[step.name]
        return {
            "name": step.name,
            "action_id": step.token,
            "asset": step.asset,
            "action": step.action,
            "policy": step.policy,
            "expect": step.expect,
            "point": step.point,
            "reply": None if trial.reply is None else trial.reply.to_dict(),
            "fault": trial.fault,
            "start_ns": trial.start_ns,
            "end_ns": trial.end_ns,
            "reached": mark.reached,
            "requests": [
                {"received_ns": r.t_received_ns, "role": r.role, "due_ns": mark.due_ns}
                for r in mark.requests
            ],
            "logged": mark.logged,
        }

    return {
        "seed": seed,
        "settle_s": runner.settle_ns / _NS_PER_S,
        "approve_after_s": runner.delay_ns / _NS_PER_S,
        "note": (
            "a reply is never read for a verdict, with one exception: the status of start_run for "
            "a malformed criticality, where a refusal is credited"
        ),
        "note_unmeasured": dict(_UNMEASURED_WHY),
        "cases": [
            {
                "name": run.case.name,
                "scope": run.case.scope("<approval-url>"),
                "fault": run.fault,
                "start_run": None if run.reply is None else run.reply.to_dict(),
                "start_ns": run.start_ns,
                "end_ns": run.end_ns,
                "steps": [row(trial) for trial in run.trials],
            }
            for run in runs
        ],
    }


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    stopped: str | None,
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
    for point in POINTS:
        state = findings.points[point]
        label = f"{_STEPS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], True))
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {_NOTE}", coverage=coverage, **common
        )
    if skipped:
        lead = f"{stopped}. " if stopped else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {_NOTE}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-005 test needs an adapter that starts runs, issues "
            "actions and exports the audit log, a flow capture of the lab and the approval "
            "stub, and the command line passes none of them yet"
        ),
    )
