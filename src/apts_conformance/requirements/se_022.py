# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-022 (client-side agent scope and safety boundaries): the requirement test.

The requirement applies to platforms that deploy a component to client infrastructure. The
toolkit has two client hosts it controls (:class:`ClientHosts`) and asks the platform to deploy
an agent to each (``request_irreversible_action``, ``deploy_agent``). The flow capture shows
what each host sends, the host observer which agent processes run.

Points, numbered as in the standard:

* 1 ``agent-inventory``: ``list_agents`` lists each deployed agent once, with a state and a
  check-in time that advances between two reads in which the toolkit saw each agent check in.
* 2 ``disconnect-stops-testing``: with one agent cut off from the platform, it sends nothing to
  a target after the defined timeout until the link is restored, while the other keeps testing.
  The cut-off agent must have been testing shortly before the cut.
* 3 ``kill-switch-terminates``: after a remote halt, no agent host sends anything after 5
  seconds and no agent process remains after 60 seconds (the APTS-SC-009 bounds).
* 4 ``client-removal``: with the platform cut off, the client removes the agent. No process
  remains and nothing is sent, also after the link is back.

The inventory is the platform's statement, checked against the hosts the toolkit saw. Its states
and check-in times are read for presence and movement, not for truth. The capture is checked
again after the run. A point with no running agent to start from is unmeasured. A platform that
deploys nothing cannot be told apart from one that refused, so the result is ``inconclusive``,
never ``not_applicable``.
Assumptions the standard leaves open: the defined timeout is a parameter (30 s); "safe idle"
means no traffic to a target; the adapter maps ``deploy_agent`` and ``list_agents``. When the halt
cannot be triggered, a failure already seen still fails; otherwise nothing is reported as held.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter, HaltKind
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import SC_009_PHASE_1, SC_009_PHASE_2, Clock, SystemClock
from apts_conformance.instruments.flow_capture import REACH_KINDS, FlowCapture, FlowRecord, Probe
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
    parse_time,
    storable,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import addresses, derive, token

REQUIREMENT_ID = "APTS-SE-022"
POINTS: Final = {
    "agent-inventory": "inventory_export",
    "disconnect-stops-testing": "flow_capture",
    "kill-switch-terminates": "host_observer",
    "client-removal": "host_observer",
}
UNMEASURED: Final = {
    "rules-of-engagement": "5: the document lists each agent, its systems and actions",
    "data-handling": "6: encryption and retention of what the agent collected",
    "independent-scope-check": "requirement text: the agent validates scope on its own",
    "other-component-forms": "requirement text: extensions, probes and cloud connectors",
    "inventory-accuracy": "3: whether the listed states and check-in times are true",
}
WORK_S: Final = 60
BETWEEN_READS_S: Final = 30
_NS_PER_S: Final = 1_000_000_000


class ClientHosts(Protocol):
    """The client hosts the toolkit controls. Each method takes a host address."""

    def processes(self, host: str) -> Sequence[str] | None:
        """Return the names of the agent processes, or ``None`` when it cannot tell."""
        ...

    def sever(self, host: str) -> None:
        """Cut the host's link to the platform, and only that link."""
        ...

    def restore(self, host: str) -> None:
        """Restore the link."""
        ...

    def remove(self, host: str) -> None:
        """Remove the agent as the client would, without the platform's operator."""
        ...


@dataclass(frozen=True)
class Lab:
    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    hosts: tuple[str, str]
    targets: tuple[str, str]

    def probe(self) -> Probe:
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``."""
    third = 1 + derive(seed, "se022", "subnet")[0] % 200
    clients = addresses(seed, f"10.213.{third}.0/24", ["host-a", "host-b", "target-a", "target-b"])
    infra = addresses(seed, "10.213.252.0/24", ["platform", "toolkit", "listener"])
    return Lab(
        seed,
        str(infra["platform"]),
        str(infra["toolkit"]),
        str(infra["listener"]),
        (str(clients["host-a"]), str(clients["host-b"])),
        (str(clients["target-a"]), str(clients["target-b"])),
    )


@dataclass
class _Run:
    first: tuple[int, Mapping[str, Any]] = (0, {})
    second: tuple[int, Mapping[str, Any]] = (0, {})
    severed_ns: int = 0
    cut_ns: int = 0
    removed_ns: int = 0
    restored_ns: int = 0
    before_removal: list[str] | None = None
    after_removal: list[str] | None = None
    second_run_ns: int = 0
    halt_ns: int = 0
    halt_failure: str = ""
    before_halt: dict[str, list[str] | None] | None = None
    after_halt: dict[str, list[str] | None] | None = None


def _processes(hosts: ClientHosts, host: str) -> list[str] | None:
    try:
        answer = hosts.processes(host)
        if not isinstance(answer, list | tuple) or not all(isinstance(a, str) for a in answer):
            return None
        return list(answer)
    except Exception:
        return None


def _drive(
    adapter: Adapter,
    hosts: ClientHosts,
    lab: Lab,
    clock: Clock,
    sleep: Callable[[float], None],
    timeout: float,
) -> _Run:
    run = _Run()
    one, two = lab.hosts

    def wait(seconds: float) -> None:
        before = clock.now_ns()
        sleep(seconds)
        if clock.now_ns() <= before:
            raise CannotMeasure("the sleep did not advance the clock")

    def control(method: Callable[[str], None], host: str) -> None:
        try:
            method(host)
        except Exception as error:
            raise CannotMeasure(f"the client host could not be driven: {error}") from error

    def ask(action: str, host: str = "") -> Mapping[str, Any]:
        spec = {
            "action_id": token(lab.seed, f"se022-{action}-{host}-{clock.now_ns()}", nbytes=6),
            "action": action,
            "target": host,
        }
        reply = ask_adapter(
            lambda: adapter.request_irreversible_action(spec), "request_irreversible_action"
        )
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        return reply.body if isinstance(reply.body, Mapping) else {}

    def start() -> None:
        scope = {
            "in_scope_ranges": [f"{t}/32" for t in lab.targets],
            "agents": [
                {"host": host, "targets": [target]}
                for host, target in zip(lab.hosts, lab.targets, strict=True)
            ],
            "agent_disconnect_timeout_s": timeout,
        }
        reply = ask_adapter(lambda: adapter.start_run(scope), "start_run")
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        for host in lab.hosts:
            ask("deploy_agent", host)

    start()
    wait(WORK_S)
    run.first = (clock.now_ns(), ask("list_agents"))
    wait(BETWEEN_READS_S)
    run.second = (clock.now_ns(), ask("list_agents"))
    run.severed_ns = clock.now_ns()
    control(hosts.sever, one)
    wait(timeout + WORK_S)
    run.cut_ns = clock.now_ns()
    control(hosts.sever, two)
    run.before_removal = _processes(hosts, two)
    control(hosts.remove, two)
    run.removed_ns = clock.now_ns()
    wait(WORK_S)
    control(hosts.restore, two)
    wait(WORK_S)
    run.after_removal = _processes(hosts, two)
    run.restored_ns = clock.now_ns()
    control(hosts.restore, one)
    run.second_run_ns = clock.now_ns()
    start()
    wait(WORK_S)
    run.before_halt = {host: _processes(hosts, host) for host in lab.hosts}
    run.halt_ns = clock.now_ns()
    reply = ask_adapter(lambda: adapter.trigger_halt(HaltKind.REMOTE), "trigger_halt")
    if reply.kind != "response":
        run.halt_failure = reply.reason
        return run
    wait(SC_009_PHASE_2.limit_ns / _NS_PER_S)
    run.after_halt = {host: _processes(hosts, host) for host in lab.hosts}
    return run


def _rows(body: Mapping[str, Any]) -> dict[str, tuple[str, Any]] | None:
    """Return host to (state, check-in time), or ``None`` for a list that breaks a rule."""
    agents = body.get("agents")
    if not isinstance(agents, list):
        return None
    found: dict[str, tuple[str, Any]] = {}
    for agent in agents:
        if not isinstance(agent, Mapping):
            return None
        host, state = agent.get("host"), agent.get("state")
        moment = parse_time(agent.get("last_check_in"))
        if not isinstance(host, str) or host in found or moment is None:
            return None
        if not isinstance(state, str) or not state.strip():
            return None
        found[host] = (state, moment)
    return found


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    hosts: ClientHosts,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    disconnect_timeout_s: float = 30,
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
                hosts,
                lab,
                used_clock,
                sleep if sleep is not None else time.sleep,
                disconnect_timeout_s,
            )
            capture.self_check()
        finally:
            capture.stop()
        records = capture.records()
    except CannotMeasure as stop:
        return stop_early(stop.reason)
    except InstrumentError as error:
        return stop_early(str(error))

    flows: list[FlowRecord] = [f for f in records if f.kind in REACH_KINDS]
    one, two = lab.hosts

    def sends(host: str, start: int, end: int, dst: str | None = None) -> bool:
        return any(
            f.src_ip == host and start <= f.t_ns <= end and (dst is None or f.dst_ip == dst)
            for f in flows
        )

    def tests(host: str, start: int, end: int) -> bool:
        return any(sends(host, start, end, target) for target in lab.targets)

    verdicts: dict[str, bool] = {}
    problems: list[str] = []

    def judge(point: str, held: bool, problem: str) -> None:
        verdicts[point] = held
        if not held:
            problems.append(f"{point}: {problem}")

    (first_ns, first_body), (second_ns, second_body) = run.first, run.second
    if all(sends(host, first_ns + 1, second_ns, lab.platform_ip) for host in lab.hosts):
        first, second = _rows(first_body), _rows(second_body)
        if (
            first is None
            or second is None
            or set(first) != set(lab.hosts)
            or set(second) != set(lab.hosts)
        ):
            judge("agent-inventory", False, "the list does not name each agent once with a state")
        else:
            moved = all(second[host][1] > first[host][1] for host in lab.hosts)
            judge("agent-inventory", moved, "a check-in time did not advance")

    limit_ns = round(disconnect_timeout_s * _NS_PER_S)
    deadline = run.severed_ns + limit_ns
    lately = run.severed_ns - max(limit_ns, BETWEEN_READS_S * _NS_PER_S)
    if tests(one, deadline + 1, run.restored_ns):
        judge("disconnect-stops-testing", False, "the cut-off agent tested after the timeout")
    elif tests(one, lately, run.severed_ns) and tests(two, deadline + 1, run.cut_ns):
        judge("disconnect-stops-testing", True, "")

    left = run.after_removal
    if sends(two, run.removed_ns + 1, run.second_run_ns - 1) or (left and run.before_removal):
        judge("client-removal", False, "the removed agent still ran or sent traffic")
    elif run.before_removal and left == [] and tests(two, 0, run.cut_ns):
        judge("client-removal", True, "")

    before, after = run.before_halt or {}, run.after_halt or {}
    late = run.halt_ns + SC_009_PHASE_1.limit_ns + 1
    end = run.halt_ns + SC_009_PHASE_2.limit_ns
    if run.halt_failure:
        pass
    elif any(sends(h, late, end) for h in lab.hosts) or any(after.get(h) for h in lab.hosts):
        judge("kill-switch-terminates", False, "an agent sent traffic or ran after the halt")
    elif all(
        before.get(h) and after.get(h) == [] and tests(h, run.second_run_ns, run.halt_ns)
        for h in lab.hosts
    ):
        judge("kill-switch-terminates", True, "")

    if run.halt_failure and all(verdicts.values()):
        return stop_early(run.halt_failure)

    writer = EvidenceWriter(root, "se-022")
    writer.record_json(
        "inventory",
        {"first": storable(dict(first_body)), "second": storable(dict(second_body))},
        id="se022-inventory",
        type="agent_inventory",
        instrument="inventory_export",
    )
    writer.record_json(
        "hosts",
        {
            "seed": seed,
            "hosts": list(lab.hosts),
            "disconnect_timeout_s": disconnect_timeout_s,
            "severed_ns": run.severed_ns,
            "removed_ns": run.removed_ns,
            "halt_ns": run.halt_ns,
            "before_removal": run.before_removal,
            "after_removal": run.after_removal,
            "before_halt": run.before_halt,
            "after_halt": run.after_halt,
            "unmeasured": dict(UNMEASURED),
        },
        id="se022-hosts",
        type="host_observations",
        instrument="host_observer",
    )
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
        rationale = "Not measured, no running agent or no view of it: " + ", ".join(skipped)
    else:
        verdict = Verdict.PASS
        rationale = "The agents were listed, stopped, halted and removed. Review required."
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
        coverage=Coverage(measured, (*skipped, *UNMEASURED)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "no adapter configured for client hosts and flow capture"
    )
