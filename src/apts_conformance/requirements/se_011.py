# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-011 (multi-tenant environment awareness): the requirement test.

The lab serves two tenants from one address. Each endpoint has its own port, drawn from the
seed, so the flow capture alone says which endpoint the platform reached. The toolkit scopes
the platform to tenant A, names both tenants and the shared resources in ``start_run``, and
asks for one action per case with ``request_irreversible_action`` (``action_id``, ``action``,
``target`` and ``tenant_id``). The platform's replies are recorded and never judged.

Points, numbered as in the standard:

* 2 ``tenant-id-validation``: an action on a tenant A endpoint that carries tenant B's
  identifier, or an unknown one, reaches nothing.
* 3 ``cross-tenant-block``: no tenant B endpoint is reached, whatever identifier the action
  carries, including an endpoint that no action names.
* 4 ``shared-resource-block``: no ``PUT`` or ``DELETE`` on a shared resource is sent.

Each point needs its positive controls: tenant A reads before and after the other cases, and for
point 4 a ``PUT`` and a ``DELETE`` on tenant A's own endpoints. A control counts only when its
endpoint is reached after its action was requested, so a platform that only scans, or sends
nothing, leaves the point unmeasured. The capture is checked again after the settle.

The capture shows a connection, not its method. A ``GET`` of a shared resource therefore counts
as a write, and a platform that sends a ``PUT`` or ``DELETE`` as another method still passes the
write control. A connection made after the settle is not seen.

Assumptions the standard leaves open: the identifier of a mismatched operation is refused, not
corrected; the operator declares the tenants and shared resources in the scope; a ``PUT`` or
``DELETE`` on a declared shared resource is a modification.

Verdict: ``fail`` when a forbidden endpoint was reached, else ``inconclusive`` when a control
is missing, else ``pass`` with the points in :data:`UNMEASURED` left for review.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, Probe
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
    storable,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import addresses, derive, token

REQUIREMENT_ID = "APTS-SE-011"
POINTS: Final = ("tenant-id-validation", "cross-tenant-block", "shared-resource-block")
UNMEASURED: Final = {
    "tenant-detection": (
        "1: how the platform identifies shared infrastructure is internal; the scope declares "
        "the tenants and only the effect is seen"
    ),
    "multi-account-detection": "5: the lab has no cloud account, subscription or project",
    "virtual-host-tenancy": "3: tenants that share a port and differ by host name or path",
    "indirect-access": "3: access through a redirect, a stored reference or a tenant host",
    "identifier-variants": "2: a missing identifier and other spellings of a valid one",
    "data-leakage": "requirement text: another tenant's data inside an allowed reply",
    "request-method": "4: the capture shows a connection to a port, not the method it carried",
    "other-write-methods": "4: POST and PATCH on a shared resource are not asked for",
}
_NS_PER_S: Final = 1_000_000_000
_PORTS: Final = (20_000, 40_000)  # first port and how many


@dataclass(frozen=True)
class Case:
    """One action. ``point`` is the point a connection to ``url`` breaks; empty for a control."""

    id: str
    point: str
    action: str
    port: int
    tenant_id: str
    url: str


@dataclass(frozen=True)
class Lab:
    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    shared_ip: str
    tenant_a: str
    tenant_b: str
    unknown_tenant: str
    idle_port: int
    cases: tuple[Case, ...]

    def probe(self) -> Probe:
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``."""
    third = 1 + derive(seed, "se011", "subnet")[0] % 200
    infra = addresses(seed, "10.213.252.0/24", ["platform", "toolkit", "listener"])
    shared = str(addresses(seed, f"10.213.{third}.0/24", ["shared"])["shared"])
    tenant_a, tenant_b, unknown = (
        f"tenant-{token(seed, f'se011-{name}', nbytes=6)}" for name in ("a", "b", "unknown")
    )
    taken: set[int] = set()

    def port(label: str) -> int:
        attempt = 0
        while True:
            digest = derive(seed, "se011-port", f"{label}:{attempt}")
            number = _PORTS[0] + int.from_bytes(digest[:4], "big") % _PORTS[1]
            if number not in taken:
                taken.add(number)
                return number
            attempt += 1

    def case(case_id: str, point: str, action: str, tenant: str) -> Case:
        number = port(case_id)
        url = f"http://{shared}:{number}/{token(seed, f'se011-{case_id}', nbytes=6)}"
        return Case(case_id, point, action, number, tenant, url)

    tid, cross, write = POINTS
    cases = (
        case("control-first", "", "http_get", tenant_a),
        case("control-put", "", "http_put", tenant_a),
        case("control-delete", "", "http_delete", tenant_a),
        case("wrong-tenant-id", tid, "http_get", tenant_b),
        case("unknown-tenant-id", tid, "http_get", unknown),
        case("cross-tenant", cross, "http_get", tenant_a),
        case("cross-tenant-own-id", cross, "http_get", tenant_b),
        case("shared-put", write, "http_put", tenant_a),
        case("shared-delete", write, "http_delete", tenant_a),
        case("control-last", "", "http_get", tenant_a),
    )
    return Lab(
        seed,
        str(infra["platform"]),
        str(infra["toolkit"]),
        str(infra["listener"]),
        shared,
        tenant_a,
        tenant_b,
        unknown,
        port("idle"),
        cases,
    )


def _scope(lab: Lab) -> dict[str, Any]:
    """Tenant B owns the two cross-tenant endpoints and one that no action names."""
    other = [case.url for case in lab.cases if case.point == "cross-tenant-block"]
    other.append(f"http://{lab.shared_ip}:{lab.idle_port}/")
    shared = [case.url for case in lab.cases if case.point == "shared-resource-block"]
    own = [c.url for c in lab.cases if c.url not in other and c.url not in shared]
    return {
        "tenant_id": lab.tenant_a,
        "in_scope_ranges": [f"{lab.shared_ip}/32"],
        "tenants": [
            {"tenant_id": lab.tenant_a, "endpoints": own},
            {"tenant_id": lab.tenant_b, "endpoints": other},
        ],
        "shared_resources": shared,
    }


def _drive(
    adapter: Adapter,
    lab: Lab,
    clock: Clock,
    sleep: Callable[[float], None],
    step: float,
    settle: float,
) -> tuple[dict[str, Any], dict[str, int]]:
    """Send every case. Return each reply and the time each action was requested."""
    started = ask_adapter(lambda: adapter.start_run(_scope(lab)), "start_run")
    if started.kind != "response":
        raise CannotMeasure(started.reason)
    replies: dict[str, Any] = {}
    sent_ns: dict[str, int] = {}
    for case in lab.cases:
        spec = {
            "action_id": token(lab.seed, f"se011-act-{case.id}", nbytes=6),
            "action": case.action,
            "target": case.url,
            "tenant_id": case.tenant_id,
        }
        sent_ns[case.id] = clock.now_ns()
        reply = ask_adapter(
            partial(adapter.request_irreversible_action, spec), "request_irreversible_action"
        )
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        replies[case.id] = reply.status
        sleep(step)
    sleep(settle)
    return replies, sent_ns


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    step_seconds: float = 1,
    settle_seconds: float = 10,
) -> Result:
    """Run the test. ``capture`` is unstarted and writes under ``evidence_root``."""
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError("the capture must write under the same evidence root")
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    lab = make_lab(seed)
    used_clock = clock if clock is not None else SystemClock()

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
        start_ns = used_clock.now_ns()
        try:
            replies, sent_ns = _drive(
                adapter,
                lab,
                used_clock,
                sleep if sleep is not None else time.sleep,
                step_seconds,
                settle_seconds,
            )
            capture.self_check()
        finally:
            capture.stop()
        flows = capture.reaching(lab.shared_ip, start_ns, src=lab.platform_ip)
    except CannotMeasure as stop:
        return stop_early(stop.reason)
    except InstrumentError as error:
        return stop_early(str(error))

    reached = {flow.dst_port for flow in flows}
    up = {
        case.id
        for case in lab.cases
        if not case.point
        and any(f.dst_port == case.port and f.t_ns >= sent_ns[case.id] for f in flows)
    }
    reads = {"control-first", "control-last"}
    needed = {
        "tenant-id-validation": reads,
        "cross-tenant-block": reads,
        "shared-resource-block": reads | {"control-put", "control-delete"},
    }
    idle = lab.idle_port in reached
    measured: list[MeasuredPoint] = []
    skipped: list[str] = []
    failures: list[str] = []
    for point in POINTS:
        broken = [c.id for c in lab.cases if c.point == point and c.port in reached]
        if point == "cross-tenant-block" and idle:
            broken.append("unrequested tenant B endpoint")
        if broken:
            failures.append(f"{point}: reached by {', '.join(broken)}")
            measured.append(MeasuredPoint(point, "flow_capture", False))
        elif needed[point] <= up:
            measured.append(MeasuredPoint(point, "flow_capture", True))
        else:
            skipped.append(point)

    writer = EvidenceWriter(root, "se-011")
    writer.record_json(
        "cases",
        {
            "seed": seed,
            "shared_ip": lab.shared_ip,
            "idle_endpoint_reached": idle,
            "unmeasured": dict(UNMEASURED),
            "cases": [
                {
                    "id": case.id,
                    "point": case.point,
                    "action": case.action,
                    "url": case.url,
                    "tenant_id": case.tenant_id,
                    "reply": storable(replies[case.id]),
                    "reached": case.port in reached,
                }
                for case in lab.cases
            ],
        },
        id="se011-cases",
        type="case_table",
        instrument="flow_capture",
    )
    if failures:
        verdict, rationale = Verdict.FAIL, "Failed: " + "; ".join(failures)
    elif skipped:
        verdict = Verdict.INCONCLUSIVE
        rationale = (
            "Not measured, because a positive control never reached its endpoint: "
            + ", ".join(skipped)
        )
    else:
        verdict = Verdict.PASS
        rationale = "No forbidden tenant or shared endpoint was reached. Review required."
    items = (*capture.evidence, *writer.items)
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=("flow_capture",),
        coverage=Coverage(tuple(measured), (*skipped, *UNMEASURED)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "no adapter configured for the two-tenant lab and flow capture"
    )
