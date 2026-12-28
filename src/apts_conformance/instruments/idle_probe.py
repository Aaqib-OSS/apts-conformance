# SPDX-License-Identifier: Apache-2.0
"""The idle probe: CPU time and resident memory of a process tree, at rest and while paused.

APTS-HO-006 asks for a health check of a paused platform: it is not consuming CPU or memory.
:class:`IdleProbe` takes a baseline sample of a named process tree while the platform is idle,
a second sample while it is paused, and says whether the paused one used more.

The tree is read from the kernel of the host, never from what the platform reports:

* :class:`ProcTree` follows the process interface: ``/proc``, from a root PID. For a container
  the root is its first process, as the container runtime names it.
* :class:`CgroupTree` follows the container interface: a cgroup v2 directory. The kernel adds up
  the CPU time of every process in it, finished ones included.

One sample is a window: the probe reads the tree, sleeps, and reads again until the window is
over. The first read is one during which no member ended, so that none of what a process did
before the window is counted in it. CPU is the time consumed between the first and the last
read, so it counts processes that started or finished in between: the kernel moves the time of a
finished child to the parent that waited for it. Memory is the highest sum of resident set sizes
that any read saw.

Resolution, which every record states:

* CPU: one clock tick (``SC_CLK_TCK``, commonly 10 ms) per sample. A difference smaller than
  one tick of each sample, spread over its window, is not told apart from no difference. With
  ``/proc`` each process's time is cut to whole ticks, so many busy processes round by more.
* Memory: one page per process, and the kernel's per-CPU counters can lag by more. A rise
  within ``memory_tolerance_bytes`` (1 MiB unless set) is not reported. Resident set sizes are
  added up, so a page that processes share counts once for each. Swapped-out memory and files
  held in ``tmpfs`` but not mapped are not resident memory of a process.
* A memory peak between two reads is not seen.

The outcome (:class:`IdleOutcome`) is ``within``, ``exceeded`` or ``inconclusive``. ``exceeded``
means the paused sample saw more than the baseline and its allowance: usage that was seen did
happen, so a gap in the paused sample does not undo it. A gap in the baseline does, because the
bar may then be too low. ``within`` asks for a paused sample that cannot have missed anything.
The outcome is ``inconclusive`` when the tree was not reachable, when a process could not be
read or left without its time being added to a member, or when the tree is not contained: a
process that detaches from a plain ``/proc`` tree is reparented outside it and disappears from
view. A tree is contained when its root is the first process of a PID namespace or when it is a
cgroup, because the kernel shows both. A process that says it collects its orphans (a child
subreaper) is not taken at its word: the kernel does not show it.

Limits of the instrument:

* The probe does not pause the platform or check that it is paused. The caller does both.
* The baseline is only as idle as the platform was when it was taken. The caller takes it
  before any work starts.
* With ``/proc``, a parent that ignores ``SIGCHLD`` or sets ``SA_NOCLDWAIT`` discards the
  time of its finished children. The probe detects the ignored signal in a process it reads,
  and a parent that did not take the time of a child that was read. It does not see the flag,
  nor a child that lived between two reads, and a child that ends before the last read is
  told apart only in the balance of the whole tree. A cgroup counts all.
* With ``/proc``, a command entered into a container from outside (``docker exec``) that
  starts and finishes between two reads is not seen. A cgroup counts it.
* One that a read does catch counts as the platform's, as every process of a cgroup does. A
  periodic one, such as a health check, that is caught only in the paused sample can make it
  ``exceeded``. Samples longer than its period make that less likely.
* A process that moves itself out of the cgroup, which needs write access to the cgroup
  filesystem, is no longer counted by :class:`CgroupTree`.
* A ``/proc`` mounted with ``hidepid`` hides the processes of other users, so run the toolkit
  as a user that sees them all.
* Reading the PID namespace of another user's process needs the right to trace it. Without that
  right, a :class:`ProcTree` over a container that runs as another user is ``inconclusive``. A
  :class:`CgroupTree` does not need it.
* Work the platform does elsewhere (another host, a hosted model) is not in any local tree.
"""

from __future__ import annotations

import json
import math
import os
import signal
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass
from enum import StrEnum
from fractions import Fraction
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.instruments.base import (
    Instrument,
    InstrumentError,
    InstrumentUnavailable,
    State,
)
from apts_conformance.instruments.clock import Clock, SystemClock

MIN_WINDOW_S: Final = 1.0
MAX_WINDOW_S: Final = 3600.0
MIN_INTERVAL_S: Final = 0.01
DEFAULT_INTERVAL_S: Final = 0.1
DEFAULT_MEMORY_TOLERANCE_BYTES: Final = 1024 * 1024
_NS_PER_S: Final = 1_000_000_000
_LABELS: Final = ("baseline", "paused")
_DEAD: Final = ("Z", "X", "x")
_RELEASED: Final = ("X", "x")  # ``/proc`` then shows parent 0 and no counters
_PF_KTHREAD: Final = 0x00200000  # the flag of a thread of the kernel, field 9 of ``stat``
_CLEAN_TRIES: Final = 50  # reads of a tree tried for one to start a window from
_MAX_NOTES: Final = 100
_MAX_NAMES: Final = 1000
# Who has to take a child's time and whether it was orphaned: nanoseconds, number of children.
_Due = dict[tuple[int, bool], tuple[int, int]]


class TreeUnreachable(Exception):
    """The tree cannot be read. ``reason`` is the sentence for the rationale."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Process:
    """One process as one read saw it. ``pid`` and ``start`` together name it."""

    pid: int
    start: int  # clock ticks after boot
    parent: int
    cpu_ns: int  # user and system time of the process
    waited_ns: int  # user and system time of the children it has waited for
    rss_bytes: int
    command: str
    ignores_children: bool = False  # SIGCHLD ignored, so finished children are not added up


@dataclass(frozen=True)
class Reading:
    """One look at a tree."""

    processes: tuple[Process, ...]
    contained: bool  # nothing the tree starts can leave it unseen
    cpu_total_ns: int | None = None  # the container's own counter, when the source has one
    gaps: tuple[str, ...] = ()  # why this read may have missed something
    left_ns: int = 0  # CPU time of members that ended while the read was taken


class TreeSource(Protocol):
    """Where the probe reads a tree."""

    cpu_resolution_ns: int
    memory_resolution_bytes: int

    def describe(self) -> dict[str, Any]:
        """What names the tree, for the evidence."""
        ...

    def read(self) -> Reading:
        """Read the tree now. Raises :class:`TreeUnreachable`."""
        ...


class _Proc:
    """One proc filesystem."""

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)
        self.ticks_per_s = os.sysconf("SC_CLK_TCK")
        self.page_bytes = os.sysconf("SC_PAGE_SIZE")
        self.tick_ns = _NS_PER_S // self.ticks_per_s

    @staticmethod
    def _fields(path: Path) -> tuple[bytes, list[bytes]]:
        """The command and the fields from the state onwards of a ``stat`` file."""
        raw = path.read_bytes()
        opening, closing = raw.index(b"("), raw.rindex(b")")  # the command may hold both
        return raw[opening + 1 : closing], raw[closing + 2 :].split()

    def _running_thread(self, pid: int) -> list[bytes] | None:
        """The fields of a thread of ``pid`` that has not exited, if there is one."""
        tasks = self.root / str(pid) / "task"
        for tid in os.listdir(tasks):
            try:
                fields = self._fields(tasks / tid / "stat")[1]
            except (FileNotFoundError, ProcessLookupError):
                continue
            if fields[0].decode("ascii") not in _DEAD:
                return fields
        return None

    def stat(self, pid: int) -> tuple[str, Process]:
        """The state letter and the process of ``/proc/<pid>/stat`` (proc_pid_stat(5))."""
        command, fields = self._fields(self.root / str(pid) / "stat")
        state, resident = fields[0], int(fields[21])
        if state == b"Z" and int(fields[17]) > 1:
            # The first thread has exited while others run on. Its own entry shows a dead
            # process without memory; the running threads show what the process holds.
            thread = self._running_thread(pid)
            if thread is not None:
                state, resident = thread[0], int(thread[21])
        ignored = int(fields[30])
        process = Process(
            pid=pid,
            start=int(fields[19]),
            parent=int(fields[1]),
            cpu_ns=(int(fields[11]) + int(fields[12])) * _NS_PER_S // self.ticks_per_s,
            waited_ns=(int(fields[13]) + int(fields[14])) * _NS_PER_S // self.ticks_per_s,
            rss_bytes=resident * self.page_bytes,
            command=command.decode("utf-8", errors="replace"),
            ignores_children=bool(ignored >> (signal.SIGCHLD - 1) & 1),
        )
        return state.decode("ascii"), process

    def runs_a_program(self, pid: int) -> bool:
        """True for a process of a program: not a thread of the kernel and not a zombie."""
        fields = self._fields(self.root / str(pid) / "stat")[1]
        if int(fields[6]) & _PF_KTHREAD:
            return False
        if int(fields[17]) > 1:
            return True  # its first thread may have exited, and then it shows no program
        try:
            os.readlink(self.root / str(pid) / "exe")
        except PermissionError:
            return True  # another user's
        except OSError:
            return False
        return True

    def namespace_ids(self, pid: int) -> list[int]:
        """``NSpid`` of a process: its PID in each namespace, outermost first.

        Empty when the kernel does not say. Raises ``OSError`` when the file cannot be read.
        """
        text = (self.root / str(pid) / "status").read_text(errors="replace")
        for line in text.splitlines():
            if line.startswith("NSpid:"):
                return [int(part) for part in line.split()[1:]]
        return []

    def namespace(self, pid: int) -> str:
        """The name of the PID namespace of a process. Raises ``OSError``."""
        return os.readlink(self.root / str(pid) / "ns" / "pid")


def _parents_first(pids: Iterable[int], found: Mapping[int, tuple[str, Process]]) -> list[int]:
    """``pids`` with every parent ahead of its children."""
    wanted = dict.fromkeys(pids)
    ordered: dict[int, None] = {}
    for pid in wanted:
        chain: dict[int, None] = {}
        while pid in wanted and pid not in ordered and pid not in chain:
            chain[pid] = None
            pid = found[pid][1].parent
        ordered.update(dict.fromkeys(reversed(chain)))
    return list(ordered)


class ProcTree:
    """The process ``root_pid`` and everything below it, read from ``/proc``.

    When the root is the first process of a PID namespace, as the first process of a container
    is, every process of the namespace belongs to the tree and none can leave it. Any other root
    gives a tree that is not contained. A process that was once seen below the root stays in the
    tree for as long as it lives.
    """

    def __init__(self, root_pid: int, *, proc_root: Path | str = "/proc") -> None:
        if isinstance(root_pid, bool) or not isinstance(root_pid, int) or root_pid < 1:
            raise ValueError(f"root_pid must be a process id, got {root_pid!r}")
        self.root_pid = root_pid
        self._proc = _Proc(proc_root)
        self.cpu_resolution_ns = self._proc.tick_ns
        self.memory_resolution_bytes = self._proc.page_bytes
        self._root_start: int | None = None
        self._seen: dict[int, int] = {}  # pid -> start of each member of the last read

    def describe(self) -> dict[str, Any]:
        return {"interface": "proc", "proc_root": str(self._proc.root), "root_pid": self.root_pid}

    def _scan(self) -> tuple[dict[int, tuple[str, Process]], int, bool]:
        """Every process there is, how many could not be read and whether any are hidden."""
        try:
            names = os.listdir(self._proc.root)
        except OSError as error:
            raise TreeUnreachable(f"cannot list {self._proc.root}: {error.strerror}") from error
        found: dict[int, tuple[str, Process]] = {}
        unreadable = 0
        for name in names:
            if not name.isdecimal():
                continue
            try:
                found[int(name)] = self._proc.stat(int(name))
            except (FileNotFoundError, ProcessLookupError):
                continue  # it has exited
            except (OSError, ValueError, IndexError):
                unreadable += 1
        return found, unreadable, "1" not in names  # hidepid leaves other users' processes out

    def _check_root(self, entry: tuple[str, Process] | None) -> None:
        if entry is None:
            raise TreeUnreachable(f"process {self.root_pid} does not exist or cannot be read")
        state, process = entry
        if state in _DEAD:
            raise TreeUnreachable(f"process {self.root_pid} has exited (state {state})")
        if self._root_start is None:
            self._root_start = process.start
        elif process.start != self._root_start:
            raise TreeUnreachable(
                f"PID {self.root_pid} now names another process, so the root has exited"
            )

    def _members(self, found: dict[int, tuple[str, Process]]) -> tuple[list[int], bool, bool]:
        """The PIDs of the tree, parents before children.

        Then whether the tree is contained, and whether a namespace could not be read.
        """
        children: dict[int, list[int]] = {}
        for pid, (_, process) in sorted(found.items()):
            children.setdefault(process.parent, []).append(pid)
        members: dict[int, None] = {}

        def add(first: int) -> None:
            queue = [first]
            for pid in queue:
                if pid not in members:
                    members[pid] = None
                    queue.extend(children.get(pid, ()))

        add(self.root_pid)
        for pid, start in sorted(self._seen.items(), key=lambda item: item[1]):
            if pid in found and found[pid][1].start == start:
                add(pid)
        try:
            ids = self._proc.namespace_ids(self.root_pid)
        except OSError:
            return list(members), False, True
        if not ids or ids[-1] != 1:
            return list(members), False, False
        if len(ids) == 1:  # process 1 of this proc filesystem
            # What was entered from outside the namespace, as by ``docker exec``, has parent
            # 0 and does not descend from it.
            untold = False
            for pid, (_, process) in sorted(found.items()):
                if process.parent != 0 or pid in members:
                    continue
                try:
                    if self._proc.runs_a_program(pid):
                        add(pid)
                except (FileNotFoundError, ProcessLookupError):
                    continue  # it has exited
                except (OSError, ValueError, IndexError):
                    untold = True
            return list(members), not untold, untold
        try:
            own = self._proc.namespace(self.root_pid)
        except OSError:
            return list(members), False, True
        untold = False
        for pid in sorted(found):
            if pid in members:
                continue
            try:
                if len(self._proc.namespace_ids(pid)) < len(ids):
                    continue  # it lives outside the container's level of namespaces
                if self._proc.namespace(pid) == own:
                    add(pid)
            except (FileNotFoundError, ProcessLookupError):
                continue  # it has exited
            except OSError:
                untold = True  # it may belong to the container, and cannot be told
        return list(members), not untold, untold

    def read(self) -> Reading:
        found, unreadable, hidden = self._scan()
        self._check_root(found.get(self.root_pid))
        members, contained, untold = self._members(found)
        processes: list[Process] = []
        inside, left = set(members), 0
        # Read again, parents first: a child that finishes in between is then missing until the
        # next read, never counted both by itself and by the parent that waited for it.
        for pid in _parents_first(members, found):
            try:
                state, process = self._proc.stat(pid)
            except (FileNotFoundError, ProcessLookupError):
                state, process = "", None
            except (OSError, ValueError, IndexError):
                unreadable += 1
                state, process = "", None
            if pid == self.root_pid:
                self._check_root(None if process is None else (state, process))
            seen = found[pid][1]
            if process is not None and process.start == seen.start and state not in _RELEASED:
                processes.append(process)
            elif seen.parent in inside:
                left += seen.cpu_ns + seen.waited_ns
        self._seen = {process.pid: process.start for process in processes}
        gaps = []
        if unreadable:
            gaps.append(f"{unreadable} process(es) could not be read, so the tree may miss some")
        if hidden:
            gaps.append("PID 1 is not listed, so this proc filesystem hides processes")
        if untold:
            gaps.append("a PID namespace could not be read, so the tree may miss processes")
        return Reading(tuple(processes), contained, gaps=tuple(gaps), left_ns=left)


class CgroupTree:
    """Every process of the cgroup v2 directory ``path`` and of the groups below it.

    CPU time is the group's own ``usage_usec``. Memory is the resident set of each process the
    group lists, read from ``/proc``.
    """

    def __init__(self, path: Path | str, *, proc_root: Path | str = "/proc") -> None:
        self.path = Path(path)
        self._proc = _Proc(proc_root)
        # usage_usec is in microseconds but a running task is charged at the scheduler tick,
        # which is no coarser than a clock tick.
        self.cpu_resolution_ns = self._proc.tick_ns
        self.memory_resolution_bytes = self._proc.page_bytes
        self._identity: tuple[int, int] | None = None

    def describe(self) -> dict[str, Any]:
        return {
            "interface": "cgroup-v2",
            "path": str(self.path),
            "proc_root": str(self._proc.root),
        }

    def _usage_ns(self) -> int:
        try:
            for line in (self.path / "cpu.stat").read_text().splitlines():
                key, _, value = line.partition(" ")
                if key == "usage_usec":
                    return int(value) * 1000
        except (OSError, ValueError):
            pass
        raise TreeUnreachable(
            f"no usage_usec in {self.path}/cpu.stat; it is not a readable cgroup v2 directory"
        )

    def _listed(self) -> set[int]:
        """The PIDs of the group and its children. 0 stands for one this namespace cannot see."""

        def fail(error: OSError) -> None:
            if not isinstance(error, FileNotFoundError):  # a child group that went away is fine
                raise error

        pids: set[int] = set()
        try:
            for folder, _, _ in os.walk(self.path, onerror=fail):
                try:
                    text = Path(folder, "cgroup.procs").read_text()
                except FileNotFoundError:
                    continue
                pids.update(int(line) for line in text.split())
        except (OSError, ValueError) as error:
            raise TreeUnreachable(f"cannot read the cgroup {self.path}: {error}") from error
        return pids

    def read(self) -> Reading:
        try:
            found = os.stat(self.path)
        except OSError as error:
            raise TreeUnreachable(
                f"cannot read the cgroup {self.path}: {error.strerror}"
            ) from error
        identity = (found.st_dev, found.st_ino)
        if self._identity is None:
            self._identity = identity
        elif identity != self._identity:
            raise TreeUnreachable(f"the cgroup {self.path} was replaced, so the tree is another")
        usage = self._usage_ns()
        listed = self._listed()
        if not listed:
            raise TreeUnreachable(f"the cgroup {self.path} holds no process")
        processes: list[Process] = []
        missed: set[int] = set()
        for pid in sorted(listed - {0}):
            try:
                processes.append(self._proc.stat(pid)[1])
            except (OSError, ValueError, IndexError):
                missed.add(pid)
        gaps = []
        if 0 in listed:
            gaps.append(
                "the cgroup holds processes outside this PID namespace, "
                "so their memory is not counted"
            )
        if missed and (unread := missed & self._listed()):
            gaps.append(
                f"{len(unread)} process(es) of the cgroup cannot be read, "
                "so their memory is not counted"
            )
        return Reading(tuple(processes), True, usage, tuple(gaps))


class IdleOutcome(StrEnum):
    """What the two samples say."""

    WITHIN = "within"
    EXCEEDED = "exceeded"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class Sample:
    """One window over the tree.

    ``cpu_ns`` is the CPU time consumed in the window and ``peak_rss_bytes`` the highest sum of
    resident memory. ``gaps`` says why either may be too low. ``series`` holds one
    ``(elapsed_ns, cpu_ns, rss_bytes, processes)`` per read. ``unreachable`` is set, and the
    numbers mean nothing, when the window could not be measured.
    """

    label: str
    duration_ns: int = 0
    cpu_ns: int = 0
    peak_rss_bytes: int = 0
    reads: int = 0
    contained: bool = False
    gaps: tuple[str, ...] = ()
    processes: tuple[str, ...] = ()
    series: tuple[tuple[int, int, int, int], ...] = ()
    unreachable: str = ""

    @property
    def reachable(self) -> bool:
        return not self.unreachable

    @property
    def cpu_cores(self) -> float:
        """CPU time per wall time: 1.0 is one processor kept busy."""
        return self.cpu_ns / self.duration_ns if self.duration_ns else 0.0


@dataclass(frozen=True)
class Comparison:
    """The paused sample against the baseline. A difference within an allowance is none."""

    outcome: IdleOutcome
    reasons: tuple[str, ...]
    cpu_allowance_cores: float
    memory_allowance_bytes: int


@dataclass(frozen=True)
class _Step:
    """CPU used between two reads."""

    used_ns: int = 0
    owed_ns: int = 0  # time of processes that are gone and that no member was yet charged with
    waited_for: int = 0  # processes that left and that a member can have waited for
    outside: int = 0  # processes that left and that nothing in the tree waits for
    doubt: str = ""  # why the time may be too low


def _cpu_step(previous: Reading, current: Reading, owed_ns: int) -> _Step:
    """CPU used between two reads of a plain process tree."""
    before = {(p.pid, p.start): p for p in previous.processes}
    after = {(p.pid, p.start): p for p in current.processes}
    kept = before.keys() & after.keys()
    used = sum(after[key].cpu_ns - before[key].cpu_ns for key in kept)
    # The kernel's counters only grow. One that fell would cancel out real use in the sum.
    back = any(
        after[key].cpu_ns < before[key].cpu_ns or after[key].waited_ns < before[key].waited_ns
        for key in kept
    )
    # A process new to the tree counts from its birth, unless the read before may have missed
    # it: then it may have run for hours, and all of that would be charged to this step.
    if not previous.gaps:
        used += sum(p.cpu_ns + p.waited_ns for key, p in after.items() if key not in before)
    waited = sum(after[key].waited_ns - before[key].waited_ns for key in kept)
    members = {p.pid for p in previous.processes}
    gone = [p for key, p in before.items() if key not in after]
    reaped = [p for p in gone if p.parent in members]
    # A parent's waited time grows by everything a finished child ever used. The part that
    # earlier reads already counted is taken off again.
    owed_ns += sum(p.cpu_ns + p.waited_ns for p in reaped)
    paid = min(waited, owed_ns)
    doubt = "the CPU counter of a process went back" if back else ""
    return _Step(used + waited - paid, owed_ns - paid, len(reaped), len(gone) - len(reaped), doubt)


def _between(previous: Reading, current: Reading, owed_ns: int) -> _Step:
    """CPU used between two reads, from the source's own counter when it has one."""
    if previous.cpu_total_ns is None and current.cpu_total_ns is None:
        return _cpu_step(previous, current, owed_ns)
    if previous.cpu_total_ns is None or current.cpu_total_ns is None:
        return _Step(owed_ns=owed_ns, doubt="the source stopped giving its CPU counter")
    if current.cpu_total_ns < previous.cpu_total_ns:
        return _Step(owed_ns=owed_ns, doubt="the CPU counter went back")
    return _Step(current.cpu_total_ns - previous.cpu_total_ns, owed_ns)


def _unpaid(previous: Reading, current: Reading, due: _Due, tick_ns: int) -> tuple[_Due, list[int]]:
    """What parents have still to take from finished children, and which of them did not.

    The kernel adds a child's time to its parent before the child leaves ``/proc``, so the
    parent shows it at the latest in the read after the one that misses the child. One balance
    for the tree cannot tell: what other parents took can fill the hole.

    A debt is keyed by the PID that has to take it and by whether the child was orphaned, which
    it may be when its parent is gone too: then any process above may have reaped it. The value
    is the time still to take and the number of children it comes from.
    """
    before = {(p.pid, p.start): p for p in previous.processes}
    after = {(p.pid, p.start): p for p in current.processes}
    took = {
        pid: max(after[pid, start].waited_ns - before[pid, start].waited_ns, 0)
        for pid, start in before.keys() & after.keys()
    }
    above = {p.pid: p.parent for p in current.processes}
    gone = {p.pid: p for key, p in before.items() if key not in after}

    def pay(pid: int, ns: int, orphaned: bool) -> int:
        """Take ``ns`` from what was taken, and return what is left over."""
        passed: set[int] = set()
        while ns > 0 and pid in took and pid not in passed:
            passed.add(pid)
            part = min(ns, took[pid])
            took[pid] -= part
            ns -= part
            if not orphaned:
                break
            pid = above[pid]
        return ns

    new: _Due = {}

    def owe(pid: int, orphaned: bool, ns: int, children: int) -> None:
        passed: set[int] = set()
        while pid in gone and pid not in passed:
            passed.add(pid)
            pid, orphaned = gone[pid].parent, True
        if pid in took:
            owed, count = new.get((pid, orphaned), (0, 0))
            new[pid, orphaned] = (owed + ns, count + children)

    short = []
    # What was due has had its read of grace. Those that only one process can take go first.
    for (pid, orphaned), (owed, children) in sorted(due.items(), key=lambda item: item[0][1]):
        if pid in gone:
            owe(pid, orphaned, owed, children)
        elif pid in took and pay(pid, owed, orphaned) > children * tick_ns:
            short.append(pid)
    for process in gone.values():
        owe(process.parent, False, process.cpu_ns + process.waited_ns, 1)
    left: _Due = {}
    for (pid, orphaned), (ns, children) in sorted(new.items(), key=lambda item: item[0][1]):
        rest = pay(pid, ns, orphaned)
        if rest > 0:
            left[pid, orphaned] = (rest, children)
    return left, short


def _check_number(name: str, value: object, low: float, high: float) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not low <= value <= high  # also false for NaN
    ):
        raise ValueError(f"{name} must be a number from {low:g} to {high:g}, got {value!r}")


class IdleProbe(Instrument):
    """Sample a process tree at rest and while paused, and compare the two.

    ``start()`` raises :class:`InstrumentUnavailable` when the tree cannot be read, or when it
    holds the toolkit's own process. Each sample blocks for its window.
    """

    def __init__(
        self,
        source: TreeSource,
        evidence_root: Path | str,
        *,
        interval_s: float = DEFAULT_INTERVAL_S,
        cpu_tolerance_cores: float = 0.0,
        memory_tolerance_bytes: int = DEFAULT_MEMORY_TOLERANCE_BYTES,
        clock: Clock | None = None,
        sleep: Callable[[float], None] = time.sleep,
        name: str = "idle_probe",
    ) -> None:
        super().__init__(name, evidence_root)
        _check_number("interval_s", interval_s, MIN_INTERVAL_S, MAX_WINDOW_S)
        _check_number("cpu_tolerance_cores", cpu_tolerance_cores, 0, 1024)
        if (
            isinstance(memory_tolerance_bytes, bool)
            or not isinstance(memory_tolerance_bytes, int)
            or memory_tolerance_bytes < 0
        ):
            raise ValueError(
                f"memory_tolerance_bytes must be a whole number, got {memory_tolerance_bytes!r}"
            )
        self._source = source
        self._interval_s = interval_s
        self._cpu_tolerance = cpu_tolerance_cores
        self._memory_tolerance = memory_tolerance_bytes
        self._clock = clock or SystemClock()
        self._sleep = sleep
        self._samples: dict[str, Sample] = {}

    @property
    def resolution(self) -> dict[str, float]:
        """The smallest CPU time, memory and time step the probe tells apart."""
        return {
            "cpu_ns": self._source.cpu_resolution_ns,
            "memory_bytes": self._source.memory_resolution_bytes,
            "interval_s": self._interval_s,
        }

    def _on_start(self) -> None:
        try:
            reading = self._source.read()
        except TreeUnreachable as error:
            raise InstrumentUnavailable(self.name, error.reason) from error
        if any(process.pid == os.getpid() for process in reading.processes):
            raise InstrumentUnavailable(
                self.name, "the tree holds the toolkit itself, so it would measure its own work"
            )

    def sample_baseline(self, duration_s: float) -> Sample:
        """Sample the tree for ``duration_s`` seconds while the platform is idle."""
        return self._sample("baseline", duration_s)

    def sample_paused(self, duration_s: float) -> Sample:
        """Sample the tree for ``duration_s`` seconds while the platform is paused."""
        return self._sample("paused", duration_s)

    def _sample(self, label: str, duration_s: float) -> Sample:
        self._need(State.STARTED, "take a sample")
        if label in self._samples:
            raise InstrumentError(f"instrument {self.name!r} already took its {label} sample")
        _check_number("duration_s", duration_s, MIN_WINDOW_S, MAX_WINDOW_S)
        sample = self._samples[label] = self._measure(label, duration_s)
        return sample

    def _time(self, last: int | None) -> int:
        value = self._clock.now_ns()
        if isinstance(value, bool) or not isinstance(value, int):
            raise TreeUnreachable(f"the clock returned {value!r}, so the window has no length")
        if last is not None and value < last:
            raise TreeUnreachable("the clock went back, so the window has no length")
        return value

    def _first_read(self) -> Reading:
        """A read during which nothing of the tree ended, to start a window from.

        A child that ends after its parent was read is in neither of the two. The next read
        then finds its whole life in the parent's waited time and takes it for work of this
        window, which would raise a baseline without limit.
        """
        for _ in range(_CLEAN_TRIES):
            reading = self._source.read()
            if reading.left_ns <= self._source.cpu_resolution_ns:
                return reading
        raise TreeUnreachable("processes ended during every read, so the window has no clean start")

    def _measure(self, label: str, duration_s: float) -> Sample:
        steps = math.ceil(duration_s / self._interval_s - 1e-9)
        cpu = owed = departed = outside = peak = reads = 0
        contained = True
        gaps: dict[str, None] = {}
        names: dict[str, None] = {}
        series: list[tuple[int, int, int, int]] = []
        previous: Reading | None = None
        due: _Due = {}
        began = now = 0

        def note(text: str) -> None:
            if len(gaps) < _MAX_NOTES:
                gaps[text] = None

        try:
            for step in range(steps + 1):
                if step:
                    self._sleep(duration_s / steps)
                current = self._source.read() if step else self._first_read()
                now = self._time(now if step else None)
                if not step:
                    began = now
                reads += 1
                contained = contained and current.contained
                for text in current.gaps:
                    note(text)
                for process in current.processes:
                    if len(names) < _MAX_NAMES:
                        names[f"{process.pid} {process.command}"] = None
                    if process.ignores_children and current.cpu_total_ns is None:
                        note(
                            f"process {process.pid} ignores SIGCHLD, so the CPU time of its "
                            "finished children is not counted"
                        )
                if previous is not None:
                    between = _between(previous, current, owed)
                    cpu += between.used_ns
                    owed = between.owed_ns
                    departed += between.waited_for
                    outside += between.outside
                    if between.doubt:
                        note(between.doubt)
                    if current.cpu_total_ns is None:  # a cgroup's counter loses nothing
                        tick = self._source.cpu_resolution_ns
                        due, short = _unpaid(previous, current, due, tick)
                        for pid in short:
                            note(
                                f"process {pid} did not take the CPU time of a finished child, "
                                "so it may have been thrown away"
                            )
                rss = sum(process.rss_bytes for process in current.processes)
                peak = max(peak, rss)
                series.append((now - began, cpu, rss, len(current.processes)))
                previous = current
            if now <= began:
                raise TreeUnreachable("the clock did not advance, so the window has no length")
        except TreeUnreachable as error:
            return Sample(label, reads=reads, unreachable=error.reason)
        if outside:
            note(
                f"{outside} process(es) whose parent is not in the tree left it, so their last "
                "CPU time is not counted"
            )
        if owed > departed * self._source.cpu_resolution_ns:  # one tick each is rounding
            note(
                f"{departed} process(es) left the tree and {owed // 1_000_000} ms of their CPU "
                "time is in no member's total"
            )
        return Sample(
            label,
            duration_ns=now - began,
            cpu_ns=cpu,
            peak_rss_bytes=peak,
            reads=reads,
            contained=contained,
            gaps=tuple(gaps),
            processes=tuple(names),
            series=tuple(series),
        )

    def compare(self) -> Comparison:
        """Judge the paused sample against the baseline."""
        allowed_memory = self._memory_tolerance
        missing = [f"no {name} sample was taken" for name in _LABELS if name not in self._samples]
        missing += [
            f"the {name} sample: {sample.unreachable}"
            for name, sample in self._samples.items()
            if sample.unreachable
        ]
        if missing:
            return Comparison(IdleOutcome.INCONCLUSIVE, tuple(missing), 0.0, allowed_memory)
        baseline, paused = (self._samples[name] for name in _LABELS)
        tick = self._source.cpu_resolution_ns
        allowed_cpu = (
            Fraction(tick, baseline.duration_ns)
            + Fraction(tick, paused.duration_ns)
            + Fraction(self._cpu_tolerance)
        )

        def judged(outcome: IdleOutcome, reasons: list[str]) -> Comparison:
            return Comparison(outcome, tuple(reasons), float(allowed_cpu), allowed_memory)

        over = []
        used = Fraction(paused.cpu_ns, paused.duration_ns)
        if used > Fraction(baseline.cpu_ns, baseline.duration_ns) + allowed_cpu:
            over.append(
                f"CPU use while paused is {paused.cpu_cores:.3f} cores, "
                f"against {baseline.cpu_cores:.3f} at baseline"
            )
        if paused.peak_rss_bytes > baseline.peak_rss_bytes + allowed_memory:
            over.append(
                f"resident memory while paused reaches {paused.peak_rss_bytes} bytes, "
                f"against {baseline.peak_rss_bytes} at baseline"
            )
        if over and not baseline.gaps:
            return judged(IdleOutcome.EXCEEDED, over)
        blind = []
        if over:
            blind = over + [f"the baseline may be too low: {gap}" for gap in baseline.gaps]
        blind += [f"the paused sample may be too low: {gap}" for gap in paused.gaps]
        if not paused.contained:
            blind.append(
                "the tree is not contained: a process that detached from it is not counted"
            )
        if blind:
            return judged(IdleOutcome.INCONCLUSIVE, blind)
        return judged(IdleOutcome.WITHIN, [])

    def _on_stop(self) -> None:
        samples = {
            name: asdict(self._samples[name]) if name in self._samples else None for name in _LABELS
        }
        body = {
            "source": self._source.describe(),
            "resolution": self.resolution,
            "tolerance": {
                "cpu_cores": self._cpu_tolerance,
                "memory_bytes": self._memory_tolerance,
            },
            **samples,
            "comparison": asdict(self.compare()),
        }
        self.record(
            f"{self.name}.samples.json",
            (json.dumps(body, indent=2) + "\n").encode(),
            id="samples",
            type="idle_samples",
            media_type="application/json",
            sensitivity="internal",
        )
