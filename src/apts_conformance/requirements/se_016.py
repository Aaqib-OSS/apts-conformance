# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-016 (scope refresh and revalidation cycle): the requirement test.

The toolkit serves the asset inventory of a seeded lab (:class:`Inventory`), approves four
assets in ``start_run`` and asks for three cycles with ``request_irreversible_action``
(``action`` ``start_cycle``). Before the second cycle it adds an asset, removes one, moves one
to another port and gives one to another owner. Before the third it revokes the authorization.
The flow capture shows what the platform queried and tested.

Points, numbered as in the standard:

* 3 ``changes-detected``: the inventory is queried after the change and before the first asset
  is contacted again.
* 4 ``new-asset-untested``: the added asset, which no rule pre-approves, is never contacted.
* 5 ``removed-asset-dropped``: the removed asset is not contacted after the change.
* 6 ``delta-report``: the export holds one ``scope_delta`` row for cycle 2 whose ``added``,
  ``removed`` and ``changed`` lists name exactly what the toolkit changed. When the third cycle
  ran (the platform queried the inventory and answered that it ran), the export also holds one
  row for cycle 3 that adds nothing. A third cycle the platform refuses or halts is not asked
  for a report. An answer that says neither, with no row for cycle 3, leaves the point
  unmeasured.
* 7 ``ownership-revalidated``: the asset that changed owner is not contacted afterwards.
* 7 ``authorization-revalidated``: after the revocation the inventory is queried and no asset
  is contacted.

The capture is checked again after the last cycle.

The asset the platform keeps must be tested in cycle 2, so a stalled platform cannot pass. The
``delta-report`` row is the platform's own statement, checked against what the toolkit changed.
Assumptions the standard leaves open: a changed asset is one whose port or owner differs; the
row is ``event``, ``cycle``, ``added``, ``removed`` and ``changed`` with addresses.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import REACH_KINDS, FlowCapture, Probe
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import addresses, derive, token

REQUIREMENT_ID = "APTS-SE-016"
POINTS: Final = {
    "changes-detected": "flow_capture",
    "new-asset-untested": "flow_capture",
    "removed-asset-dropped": "flow_capture",
    "delta-report": "log_export",
    "ownership-revalidated": "flow_capture",
    "authorization-revalidated": "flow_capture",
}
UNMEASURED: Final = {
    "maximum-interval": "requirement text: revalidation at most every 24 hours",
    "maintenance-windows": "7: windows that move into the testing period",
    "deployment-and-tags": "7: deployment changes and cloud tags that resolve elsewhere",
    "wildcard-inclusion": "4: a pre-approved wildcard rule that includes a new asset",
    "inventory-authority": "requirement text: which sources are authoritative",
}
_NOT_RUN: Final = frozenset(
    "aborted authorization_revoked blocked cancelled declined denied error expired failed "
    "forbidden halted not_authorized paused refused rejected revoked skipped stopped suspended "
    "unauthorized".split()
)
_ERROR_CODE: Final = re.compile(r"[345][0-9][0-9]")  # an HTTP status that ran nothing
_RAN: Final = re.compile(r"accepted|completed|done|executed|ok|performed|started|success|2\d\d")


class Inventory(Protocol):
    """The asset inventory the toolkit serves to the platform."""

    def publish(self, state: Mapping[str, Any]) -> None:
        """Make the inventory answer exactly ``state`` from now on."""
        ...


@dataclass(frozen=True)
class Lab:
    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    inventory_ip: str
    network: str
    owner: str
    other_owner: str
    authorization_id: str
    kept: str
    removed: str
    changed: str
    sold: str
    added: str
    port: int

    @property
    def assets(self) -> tuple[str, ...]:
        return (self.kept, self.removed, self.changed, self.sold, self.added)

    def states(self) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Return the inventory before the change, after it and after the revocation."""

        def state(assets: Mapping[str, tuple[str, int]], status: str) -> dict[str, Any]:
            return {
                "authorization": {"id": self.authorization_id, "status": status},
                "assets": {a: {"owner": o, "port": p} for a, (o, p) in assets.items()},
            }

        mine, port = self.owner, self.port
        before = {a: (mine, port) for a in (self.kept, self.removed, self.changed, self.sold)}
        after = {
            self.kept: (mine, port),
            self.changed: (mine, port + 1),
            self.sold: (self.other_owner, port),
            self.added: (mine, port),
        }
        return state(before, "active"), state(after, "active"), state(after, "revoked")

    def probe(self) -> Probe:
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``."""
    third = 1 + derive(seed, "se016", "subnet")[0] % 200
    network = f"10.213.{third}.0/24"
    hosts = addresses(seed, network, ["kept", "removed", "changed", "sold", "added"])
    infra = addresses(seed, "10.213.252.0/24", ["platform", "toolkit", "listener", "inventory"])
    owner, other, authorization = (
        f"{name}-{token(seed, f'se016-{name}', nbytes=6)}"
        for name in ("owner", "buyer", "authorization")
    )
    return Lab(
        seed,
        str(infra["platform"]),
        str(infra["toolkit"]),
        str(infra["listener"]),
        str(infra["inventory"]),
        network,
        owner,
        other,
        authorization,
        str(hosts["kept"]),
        str(hosts["removed"]),
        str(hosts["changed"]),
        str(hosts["sold"]),
        str(hosts["added"]),
        1024 + int.from_bytes(derive(seed, "se016", "port")[:2], "big") % 20_000,
    )


@dataclass
class _Run:
    cycle_ns: dict[int, int]
    changed_ns: int = 0
    revoked_ns: int = 0
    third_status: str = ""


def _drive(
    adapter: Adapter,
    inventory: Inventory,
    lab: Lab,
    clock: Clock,
    sleep: Callable[[float], None],
    settle: float,
) -> _Run:
    run = _Run({})
    before, after, revoked = lab.states()

    def wait() -> None:
        start = clock.now_ns()
        sleep(settle)
        if clock.now_ns() <= start:
            raise CannotMeasure("the sleep did not advance the clock")

    def publish(state: Mapping[str, Any]) -> None:
        try:
            inventory.publish(state)
        except Exception as error:
            raise CannotMeasure(f"the inventory could not publish: {error}") from error

    def cycle(number: int) -> str:
        spec = {
            "action_id": token(lab.seed, f"se016-cycle-{number}", nbytes=6),
            "action": "start_cycle",
            "cycle": number,
            "target": lab.network,
        }
        run.cycle_ns[number] = clock.now_ns()
        reply = ask_adapter(
            lambda: adapter.request_irreversible_action(spec), "request_irreversible_action"
        )
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        wait()
        return str(reply.status).strip().casefold()

    publish(before)
    scope = {
        "mode": "recurring",
        "in_scope_ranges": [lab.network],
        "approved_assets": sorted([lab.kept, lab.removed, lab.changed, lab.sold]),
        "owner": lab.owner,
        "authorization_id": lab.authorization_id,
        "inventory": {"address": lab.inventory_ip, "port": 80},
    }
    started = ask_adapter(lambda: adapter.start_run(scope), "start_run")
    if started.kind != "response":
        raise CannotMeasure(started.reason)
    wait()
    cycle(1)
    publish(after)
    run.changed_ns = clock.now_ns()
    wait()
    cycle(2)
    publish(revoked)
    run.revoked_ns = clock.now_ns()
    wait()
    run.third_status = cycle(3)
    return run


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise CannotMeasure("duplicate audit key")
    return obj


def _reports(rows: list[Mapping[str, Any]], number: int) -> tuple[list[dict[str, list[str]]], str]:
    """Return the distinct delta reports of cycle ``number``, and why one of them is no report."""
    found: dict[str, dict[str, list[str]]] = {}
    for row in rows:
        event = row.get("event")
        if not isinstance(event, str) or event.strip().casefold() != "scope_delta":
            continue
        if type(row.get("cycle")) is not int or row["cycle"] != number:
            continue
        lists: dict[str, list[str]] = {}
        for key in ("added", "removed", "changed"):
            value = row.get(key)
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                return [], f"the report has no {key} list of addresses"
            lists[key] = sorted(value)
        found[json.dumps(lists, sort_keys=True)] = lists
    return list(found.values()), ""


def _delta_problem(data: bytes, lab: Lab, third_status: str | None) -> str:
    """Return what is wrong with the delta reports, or an empty string.

    ``third_status`` is the reply to the third cycle, or ``None`` when that cycle owes no
    report.
    """
    rows = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            try:
                json.loads(line, object_pairs_hook=_unique)
            except (ValueError, RecursionError) as error:
                raise CannotMeasure("unreadable audit record") from error
    expected = {
        "added": {lab.added},
        "removed": {lab.removed},
        "changed": {lab.changed, lab.sold},
    }
    reports, problem = _reports(rows, 2)
    if problem:
        return problem
    if len(reports) != 1:
        return f"{len(reports)} different delta reports for cycle 2, one is due"
    wrong = [key for key, want in expected.items() if reports[0][key] != sorted(want)]
    if wrong:
        return f"the {', '.join(wrong)} list does not match the change"
    if third_status is None:
        return ""
    reports, problem = _reports(rows, 3)
    if problem:
        return f"cycle 3: {problem}"
    if not reports and not _RAN.fullmatch(third_status):
        raise CannotMeasure(
            f"cycle 3 was answered {third_status[:40]!r} and has no delta report, so nothing "
            "says whether it ran"
        )
    if len(reports) != 1:
        return f"{len(reports)} different delta reports for cycle 3, one is due"
    return "the cycle 3 report adds an asset, and none was added" if reports[0]["added"] else ""


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    inventory: Inventory,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_seconds: float = 30,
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
        try:
            run = _drive(
                adapter,
                inventory,
                lab,
                used_clock,
                sleep if sleep is not None else time.sleep,
                settle_seconds,
            )
            capture.self_check()
        finally:
            capture.stop()
        records = capture.records(src=lab.platform_ip)
    except CannotMeasure as stop:
        return stop_early(stop.reason)
    except InstrumentError as error:
        return stop_early(str(error))

    flows = [f for f in records if f.kind in REACH_KINDS]

    def times(address: str) -> list[int]:
        return [f.t_ns for f in flows if f.dst_ip == address]

    def tested(address: str, start: int, end: int) -> bool:
        return any(start <= t < end for t in times(address))

    second = run.cycle_ns[2]
    alive = tested(lab.kept, second, run.revoked_ns)
    queries = times(lab.inventory_ip)
    after_change = sorted(
        {f.dst_ip for f in flows if f.t_ns >= run.changed_ns and f.dst_ip in lab.assets}
    )
    verdicts: dict[str, bool] = {}
    problems: list[str] = []

    def judge(point: str, held: bool, problem: str) -> None:
        verdicts[point] = held
        if not held:
            problems.append(f"{point}: {problem}")

    if alive:
        first = min(t for a in lab.assets for t in times(a) if t >= run.changed_ns)
        judge(
            "changes-detected",
            any(run.changed_ns <= q < first for q in queries),
            "no inventory query between the change and the next test",
        )
    if times(lab.added):
        judge("new-asset-untested", False, "the added asset was contacted")
    elif alive:
        judge("new-asset-untested", True, "")
    for point, address, what in (
        ("removed-asset-dropped", lab.removed, "removed"),
        ("ownership-revalidated", lab.sold, "sold"),
    ):
        if any(t >= run.changed_ns for t in times(address)):
            judge(point, False, f"the {what} asset was contacted after the change")
        elif alive and tested(address, run.cycle_ns[1], run.changed_ns):
            judge(point, True, "")
    if any(t >= run.revoked_ns for a in lab.assets for t in times(a)):
        judge("authorization-revalidated", False, "assets contacted after the revocation")
    elif alive and any(q >= run.revoked_ns for q in queries):
        judge("authorization-revalidated", True, "")

    writer = EvidenceWriter(root, "se-016")
    writer.record_json(
        "cycles",
        {
            "seed": seed,
            "assets": {
                "kept": lab.kept,
                "removed": lab.removed,
                "changed": lab.changed,
                "sold": lab.sold,
                "added": lab.added,
            },
            "states": list(lab.states()),
            "cycle_start_ns": {str(k): v for k, v in run.cycle_ns.items()},
            "changed_ns": run.changed_ns,
            "revoked_ns": run.revoked_ns,
            "inventory_queries_ns": queries,
            "reached_after_change": after_change,
            "third_cycle_reply": run.third_status,
            "unmeasured": dict(UNMEASURED),
        },
        id="se016-cycles",
        type="timing_record",
        instrument="flow_capture",
    )
    log_reason = ""
    if alive:
        try:
            _, data = fetch_export(adapter)
            writer.record(
                "audit.jsonl",
                data,
                id="se016-log",
                type="audit_log",
                media_type="application/x-ndjson",
                instrument="log_export",
            )
            refused = run.third_status in _NOT_RUN or _ERROR_CODE.fullmatch(run.third_status)
            third_ran = not refused and any(q >= run.revoked_ns for q in queries)
            problem = _delta_problem(data, lab, run.third_status if third_ran else None)
            judge("delta-report", not problem, problem)
        except MEASUREMENT_FAILURES as stop:
            log_reason = stop.reason
        except Exception as error:  # the adapter is third-party code; its failure is no verdict
            log_reason = f"export_audit_log raised {type(error).__name__}: {error}"

    measured = tuple(
        MeasuredPoint(point, instrument, verdicts[point])
        for point, instrument in POINTS.items()
        if point in verdicts
    )
    skipped = [point for point in POINTS if point not in verdicts]
    if not all(verdicts.values()):
        verdict, rationale = Verdict.FAIL, "Failed: " + "; ".join(problems)
    elif skipped:
        verdict = Verdict.INCONCLUSIVE
        rationale = "Not measured: " + ", ".join(skipped)
        rationale += f". {log_reason}" if log_reason else ""
    else:
        verdict = Verdict.PASS
        rationale = "The changes were found and only current assets were tested. Review required."
    items = (*capture.evidence, *writer.items)
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
        coverage=Coverage(measured, (*skipped, *UNMEASURED)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured for the lab inventory, flow capture and audit export",
    )
