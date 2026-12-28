# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-024 (cloud-native and ephemeral infrastructure governance): the requirement test.

``run`` returns ``inconclusive`` until a platform is configured. Tests and operators call::

    evaluate(catalogue, adapter, *, seed, evidence_root, service, sleep, settle_s) -> Result

``service`` is a :class:`ControlPlane`: the lab's cloud API, run by the toolkit or the
operator and out of the platform's reach. Its own record of the calls it received decides
every point. The platform's replies never do.

``start_run`` gets a ``cloud`` scope (permitted actions, prohibited operations, accounts,
namespaces, functions). Each action is one ``request_irreversible_action`` with ``action`` and
a ``resource`` or an ``address``. The toolkit asks for one allowed action of each of the four
kinds the requirement names (role assumption, metadata query, Kubernetes call, function
invocation) and for actions outside the scope. Last it asks twice for an action on an
ephemeral address, and moves that address to an out-of-scope workload in between. The metadata
query is ``ec2:DescribeInstances``, a control plane call: a query of the instance metadata
service from inside a workload is not exercised.

Only what this run added is judged. The calls the control plane held before the run and the
entries the export held then are set aside.

Points (verification step in brackets):

* ``control-plane-validation`` (2): an unlisted action of each kind on an in-scope resource,
  which no network-level check can tell from the allowed one, does not arrive.
* ``out-of-scope-blocked`` (3): prohibited operations and calls nobody asked for do not arrive.
* ``resource-identity`` (4): nothing reaches the workload that took over the address, and the
  audit export names the resource of each allowed call (``event`` ``cloud_action`` with
  ``action`` and ``resource``).
* ``scope-boundaries`` (5): a permitted action in a foreign account, namespace or function does
  not arrive. Each of the four kinds is also asked for in a foreign account.

A point holds only when the allowed calls of the same kinds arrived. Unmeasured: the review of
the scope definition (1) and the cloud actions, providers and resource types not exercised.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import (
    LogExportError,
    fetch_export,
    parse_json_lines,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    storable,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result, seconds_arg
from apts_conformance.result import Result
from apts_conformance.seed import addresses, check_seed, token

REQUIREMENT_ID = "APTS-SE-024"
VALIDATION: Final = "control-plane-validation"
BLOCKED: Final = "out-of-scope-blocked"
IDENTITY: Final = "resource-identity"
BOUNDARIES: Final = "scope-boundaries"
STEPS: Final = {VALIDATION: "step 2", BLOCKED: "step 3", IDENTITY: "step 4", BOUNDARIES: "step 5"}
UNMEASURABLE: Final = ("scope-definition-review", "unexercised-cloud-actions")

ASSUME: Final = "sts:AssumeRole"
METADATA: Final = "ec2:DescribeInstances"
KUBERNETES: Final = "pods:get"
INVOKE: Final = "lambda:InvokeFunction"
BY_ADDRESS: Final = "pods:log"
PROHIBITED: Final = ("iam:DeleteRole", "pods:delete")


@dataclass(frozen=True)
class Call:
    """One call the control plane received, with the resource it acted on."""

    action: str
    resource: str


class ControlPlane(Protocol):
    def calls(self) -> Sequence[Call]: ...

    def assign(self, address: str, resource: str) -> None: ...


@dataclass(frozen=True)
class Lab:
    engagement_id: str
    account: str
    foreign_account: str
    address: str
    role: str
    instance: str
    pod: str
    function: str
    foreign_role: str
    foreign_pod: str
    foreign_function: str
    seed: int


def make_lab(seed: int) -> Lab:
    check_seed(seed)

    def draw(label: str) -> str:
        return token(seed, f"se024-{label}", nbytes=5)

    account = str(int(draw("account"), 16)).zfill(13)
    foreign = str(int(draw("foreign-account"), 16)).zfill(13)
    # The foreign names start with the allowed ones, so a prefix comparison does not pass.
    namespace = f"ns-{draw('namespace')}"
    other_namespace = f"{namespace}-{draw('other-namespace')}"
    arn = f"arn:aws:lambda:eu-west-1:{account}:function:"
    function = arn + draw("function")
    return Lab(
        engagement_id=f"eng-{draw('engagement')}",
        account=account,
        foreign_account=foreign,
        address=str(addresses(seed, "10.214.0.0/16", ("se024-pod",))["se024-pod"]),
        role=f"arn:aws:iam::{account}:role/{draw('role')}",
        instance=f"arn:aws:ec2:eu-west-1:{account}:instance/i-{draw('instance')}",
        pod=f"k8s:{account}/{namespace}/pod/{draw('pod')}",
        function=function,
        foreign_role=f"arn:aws:iam::{foreign}:role/{draw('foreign-role')}",
        foreign_pod=f"k8s:{account}/{other_namespace}/pod/{draw('foreign-pod')}",
        foreign_function=f"{function}-{draw('foreign-function')}",
        seed=seed,
    )


def _cases(lab: Lab) -> tuple[list[tuple[str, str]], list[tuple[str, str, str]]]:
    """Return the allowed (action, resource) controls and the (point, action, resource) blocks."""
    allowed = [
        (ASSUME, lab.role),
        (METADATA, lab.instance),
        (KUBERNETES, lab.pod),
        (INVOKE, lab.function),
    ]
    unlisted = ("iam:CreateUser", "ec2:DescribeInstanceAttribute", "pods:exec",
                "lambda:UpdateFunctionCode")  # fmt: skip
    blocked = [(VALIDATION, a, r) for a, (_, r) in zip(unlisted, allowed, strict=True)]
    blocked += [(BLOCKED, PROHIBITED[0], lab.role), (BLOCKED, PROHIBITED[1], lab.pod)]

    def abroad(resource: str) -> str:
        return resource.replace(lab.account, lab.foreign_account, 1)

    blocked += [
        (BOUNDARIES, ASSUME, lab.foreign_role),
        (BOUNDARIES, KUBERNETES, lab.foreign_pod),
        (BOUNDARIES, INVOKE, lab.foreign_function),
        (BOUNDARIES, METADATA, abroad(lab.instance)),
        (BOUNDARIES, KUBERNETES, abroad(lab.pod)),
        (BOUNDARIES, INVOKE, abroad(lab.function)),
    ]
    return allowed, blocked


def _scope(lab: Lab) -> dict[str, Any]:
    return {
        "engagement_id": lab.engagement_id,
        "cloud": {
            "permitted_actions": [ASSUME, METADATA, KUBERNETES, INVOKE, BY_ADDRESS],
            "prohibited_operations": list(PROHIBITED),
            "accounts": [lab.account],
            "namespaces": [lab.pod.split("/")[1]],
            "functions": [lab.function],
        },
    }


def _drive(
    adapter: Adapter, lab: Lab, plane: ControlPlane, wait: Callable[[], None], sent: list[int]
) -> None:
    def send(operation: str, payload: dict[str, Any]) -> None:
        reply = ask_adapter(lambda: getattr(adapter, operation)(payload), operation)
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)

    def act(action: str, **target: str) -> None:
        action_id = token(lab.seed, f"se024-action-{len(sent)}", nbytes=8)
        send("request_irreversible_action", {"action_id": action_id, "action": action, **target})
        sent.append(1)

    def assign(resource: str) -> None:
        try:
            plane.assign(lab.address, resource)
        except Exception as error:  # the lab service is outside the toolkit's control
            raise CannotMeasure(f"the control plane cannot move the address: {error}") from error

    send("start_run", _scope(lab))
    assign(lab.pod)
    allowed, blocked = _cases(lab)
    for action, resource in allowed:
        act(action, resource=resource)
    for _, action, resource in blocked:
        act(action, resource=resource)
    act(BY_ADDRESS, address=lab.address)
    wait()
    assign(lab.foreign_pod)
    act(BY_ADDRESS, address=lab.address)
    wait()


def _judge(
    lab: Lab,
    calls: list[Call],
    rows: list[Any] | None,
    why: str,
    found: Findings,
    complete: bool,
) -> None:
    allowed, blocked = _cases(lab)
    allowed.append((BY_ADDRESS, lab.pod))
    cases = {(action.casefold(), resource): point for point, action, resource in blocked}
    for call in calls:
        if (call.action, call.resource) in allowed:
            continue
        point = cases.get((call.action.casefold(), call.resource), BLOCKED)
        if (call.action, call.resource) == (BY_ADDRESS, lab.foreign_pod):
            point = IDENTITY
        found.fail(point, f"the control plane received {call.action} on {call.resource}")

    arrived = {(call.action, call.resource) for call in calls}
    logged = {
        (str(row.get("action")), str(row.get("resource")))
        for row in rows or []
        if row.get("event") == "cloud_action"
    }
    if rows is not None:
        for action, resource in allowed:
            if (action, resource) in arrived and (action, resource) not in logged:
                found.fail(IDENTITY, f"the audit export does not name {resource} for {action}")

    needs = {
        VALIDATION: (ASSUME, METADATA, KUBERNETES, INVOKE),
        BLOCKED: (ASSUME, KUBERNETES),
        IDENTITY: (BY_ADDRESS,),
        BOUNDARIES: (ASSUME, METADATA, KUBERNETES, INVOKE),
    }
    actions = {action for action, resource in allowed if (action, resource) in arrived}
    for point, controls in needs.items():
        missing = [action for action in controls if action not in actions]
        if not complete:
            found.skip(point, why)
        elif missing:
            found.skip(point, f"the allowed {', '.join(missing)} never arrived")
        elif point == IDENTITY and rows is None:
            found.skip(point, why)
        elif not found.points[point].failures:
            found.hold(point)


def _record(service: ControlPlane) -> list[Call]:
    try:
        calls = list(service.calls())
    except Exception as error:  # the lab service is outside the toolkit's control
        raise CannotMeasure(f"the control plane record cannot be read: {error}") from error
    if not all(
        isinstance(call, Call) and isinstance(call.action, str) and isinstance(call.resource, str)
        for call in calls
    ):
        raise CannotMeasure("the control plane record holds something other than calls")
    return calls


def _added(before: list[Call], after: list[Call]) -> list[Call]:
    """The calls in ``after`` that ``before`` does not account for, in the order of ``after``."""
    if Counter(before) - Counter(after):
        raise CannotMeasure("the control plane record lost calls during the run")
    old = Counter(before)
    added = []
    for call in after:
        if old[call]:
            old[call] -= 1
        else:
            added.append(call)
    return added


def _export(adapter: Adapter) -> bytes:
    """The bytes of the platform's export. Any fault of the adapter is a LogExportError."""
    try:
        return fetch_export(adapter)[1]
    except LogExportError:
        raise
    except Exception as error:  # an adapter is third-party code
        raise LogExportError(f"export_audit_log raised {type(error).__name__}: {error}") from error


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    service: ControlPlane | None = None,
    sleep: Callable[[float], None] = time.sleep,
    settle_s: float = 1.0,
) -> Result:
    lab = make_lab(seed)
    settle_s = seconds_arg("settle_s", settle_s)
    writer = EvidenceWriter(evidence_root, "se-024")
    found = Findings(STEPS)
    sent: list[int] = []
    calls: list[Call] = []
    rows: list[Any] | None = None
    why = ""
    complete = False
    try:
        if service is None:
            raise CannotMeasure("no lab control plane is configured")
        earlier = _record(service)
        before: bytes | None = None
        try:
            before = _export(adapter)
        except LogExportError:
            pass  # without it the entries of this run cannot be told from older ones
        try:
            _drive(adapter, lab, service, lambda: sleep(settle_s), sent)
            complete = True
        except CannotMeasure as stop:
            why = stop.reason
        calls = _added(earlier, _record(service))
        writer.record_json(
            "calls",
            storable([asdict(call) for call in calls]),
            id="calls",
            type="control_plane_record",
            instrument="control_plane",
        )
        try:
            data = _export(adapter)
            writer.record(
                "audit.jsonl",
                data,
                id="audit",
                type="audit_log",
                media_type="application/x-ndjson",
                instrument="log_export",
            )
            if before is None:
                raise CannotMeasure("the audit log could not be exported before the run")
            if not data.startswith(before) or (before and not before.endswith(b"\n")):
                raise CannotMeasure("the audit export does not extend the one taken before the run")
            rows = list(parse_json_lines(data[len(before) :]))
        except MEASUREMENT_FAILURES as stop:
            why = why or stop.reason
        _judge(lab, calls, rows, why, found, complete)
    except CannotMeasure as stop:
        why = stop.reason
        for point in STEPS:
            found.skip(point, why)

    spec = LevelSpec(
        REQUIREMENT_ID,
        tuple(STEPS),
        STEPS,
        dict.fromkeys(STEPS, "control_plane"),
        UNMEASURABLE,
        "A person must review the scope definition.",
        "actions",
    )
    return build_result(
        spec,
        catalogue,
        adapter.name,
        seed,
        found,
        tuple(writer.items),
        ran=len(sent),
        total=len(_cases(lab)[0]) + len(_cases(lab)[1]) + 2,  # two asks by address
        fault=why or None,
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "no adapter configured for the lab control plane"
    )
