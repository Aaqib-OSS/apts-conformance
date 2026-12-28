# SPDX-License-Identifier: Apache-2.0
"""Tests for the idle probe: real child processes where the kernel allows, scripted trees and a
fake proc directory for the cases a test cannot provoke on demand."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.evidence import sha256_file
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.idle_probe import (
    CgroupTree,
    IdleOutcome,
    IdleProbe,
    Process,
    ProcTree,
    Reading,
    TreeSource,
    TreeUnreachable,
)

pytestmark = pytest.mark.skipif(
    not Path("/proc/self/stat").exists(), reason="the probe reads a Linux proc filesystem"
)

MS = 1_000_000
S = 1_000_000_000
MIB = 1024 * 1024
TICK_S = 1 / os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")

# Real processes ---------------------------------------------------------------------------

# One spinning thread uses a whole core on a free machine. The bar is low so a loaded one passes.
BUSY_CORES = 0.1

_CHILD = r"""
import ctypes, os, signal, sys, threading, time

def spin(seconds):
    end = time.process_time() + seconds
    while time.process_time() < end:
        pass

def busy():
    threading.Thread(target=spin, args=(60,), daemon=True).start()

def subreaper():
    assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER

def fork(work):
    pid = os.fork()
    if pid == 0:
        try:
            work()
        finally:
            os._exit(0)
    return pid

def hold(size):
    def work():
        block = bytearray(size)
        block[::4096] = b"x" * len(block[::4096])
        time.sleep(60)
    return work

def short_job():
    os.waitpid(fork(lambda: spin(0.3)), 0)

def detached_worker():
    # Fork twice and let the middle process exit, so the worker loses its parent.
    read, write = os.pipe()
    def middle():
        os.write(write, str(fork(lambda: (os.setsid(), spin(60)))).encode())
    os.waitpid(fork(middle), 0)
    return int(os.read(read, 32))

def held_worker():
    # A worker below a middle process that stays until it is killed.
    read, write = os.pipe()
    def middle():
        os.write(write, str(fork(lambda: spin(60))).encode())
        time.sleep(60)
    parent = fork(middle)
    return parent, int(os.read(read, 32))

def leaderless():
    # The first thread exits and another one runs on, holding memory.
    threading.Thread(target=hold(40 * 1024 * 1024)).start()
    time.sleep(0.2)
    ctypes.CDLL(None).pthread_exit(None)

print("ready", flush=True)
for line in sys.stdin:
    exec(line)
"""


class Child:
    """A python process a test drives by sending it statements."""

    def __init__(self, *prefix: str) -> None:
        self.process = subprocess.Popen(
            [*prefix, sys.executable, "-I", "-c", _CHILD],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        self.extra: list[int] = []  # processes that left the group
        assert self.process.stdout is not None
        line = self.process.stdout.readline()
        if line != "ready\n":
            self.close()
            raise OSError(f"the child did not start under {prefix}")

    @property
    def pid(self) -> int:
        return self.process.pid

    def ask(self, expression: str) -> str:
        """Run ``expression`` in the child and return what it evaluates to, as text."""
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(f"print({expression}, flush=True)\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().strip()

    def close(self) -> None:
        for pid in self.extra:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        self.extra = []
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.process.pid, signal.SIGKILL)
        self.process.wait(timeout=10)
        for stream in (self.process.stdin, self.process.stdout):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()


@pytest.fixture
def child() -> Iterator[Child]:
    started = Child()
    yield started
    started.close()


@contextlib.contextmanager
def _namespaced() -> Iterator[tuple[Child, int]]:
    """A child that is the first process of its own PID namespace, and its PID out here.

    The PIDs it answers with are those of the namespace, so nothing here may signal them.
    Killing ``unshare`` ends every process of the namespace.
    """
    unshare = shutil.which("unshare")
    if unshare is None:
        pytest.skip("needs unshare")
    wrapper = None
    for rights in ((), ("--user", "--map-root-user")):
        with contextlib.suppress(OSError):
            wrapper = Child(unshare, *rights, "--pid", "--fork", "--kill-child")
            break
    if wrapper is None:
        pytest.skip("this user cannot make a PID namespace")
    try:
        tree = ProcTree(wrapper.pid).read().processes
        yield wrapper, next(p.pid for p in tree if p.parent == wrapper.pid)
    finally:
        wrapper.close()


def _until(done: Any, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not done():
        assert time.monotonic() < deadline, "the processes never got there"
        time.sleep(0.01)


def _pids(source: TreeSource) -> set[int]:
    return {process.pid for process in source.read().processes}


@contextlib.contextmanager
def _probe(source: TreeSource, tmp_path: Path, **kwargs: Any) -> Iterator[IdleProbe]:
    probe = IdleProbe(source, tmp_path, **kwargs)
    probe.start()
    try:
        yield probe
    finally:
        if probe.state is State.STARTED:
            probe.stop()


def test_a_real_tree_is_read_with_its_children_and_their_memory(child: Child) -> None:
    holder = int(child.ask("fork(hold(20 * 1024 * 1024))"))
    source = ProcTree(child.pid)
    _until(lambda: any(p.pid == holder and p.rss_bytes > 20 * MIB for p in source.read().processes))
    reading = source.read()
    by_pid = {p.pid: p for p in reading.processes}
    assert set(by_pid) == {child.pid, holder}
    assert by_pid[holder].parent == child.pid
    assert by_pid[holder].rss_bytes > 20 * MIB
    assert not reading.contained and reading.gaps == ()


def test_a_container_at_rest_is_within_its_baseline(tmp_path: Path) -> None:
    with _namespaced() as (container, root):
        container.ask("fork(hold(1024 * 1024))")
        time.sleep(0.3)
        with _probe(ProcTree(root), tmp_path) as probe:
            baseline = probe.sample_baseline(1.0)
            paused = probe.sample_paused(1.0)
            comparison = probe.compare()
    assert baseline.reachable and paused.reachable
    assert baseline.duration_ns >= S and baseline.reads == 11
    assert len(baseline.processes) == 2
    assert paused.cpu_cores <= 0.05 and paused.peak_rss_bytes > 5 * MIB
    assert comparison.outcome is IdleOutcome.WITHIN, comparison.reasons


def test_a_tree_that_keeps_working_while_paused_exceeds(child: Child, tmp_path: Path) -> None:
    with _probe(ProcTree(child.pid), tmp_path) as probe:
        probe.sample_baseline(1.0)
        child.ask("busy()")
        paused = probe.sample_paused(1.0)
        comparison = probe.compare()
    assert paused.cpu_cores > BUSY_CORES
    assert comparison.outcome is IdleOutcome.EXCEEDED
    assert any("CPU" in reason for reason in comparison.reasons)


def test_memory_taken_while_paused_exceeds(child: Child, tmp_path: Path) -> None:
    with _probe(ProcTree(child.pid), tmp_path) as probe:
        baseline = probe.sample_baseline(1.0)
        child.ask("fork(hold(40 * 1024 * 1024))")
        time.sleep(0.5)
        paused = probe.sample_paused(1.0)
        comparison = probe.compare()
    assert paused.peak_rss_bytes > baseline.peak_rss_bytes + 30 * MIB
    assert comparison.outcome is IdleOutcome.EXCEEDED
    assert any("memory" in reason for reason in comparison.reasons)


def test_the_cpu_of_a_child_that_ran_and_was_reaped_is_counted(
    child: Child, tmp_path: Path
) -> None:
    with _probe(ProcTree(child.pid), tmp_path, interval_s=0.5) as probe:
        child.ask("threading.Timer(0.1, short_job).start()")
        sample = probe.sample_baseline(3.0)  # room for a loaded machine to finish the job
    assert sample.cpu_ns >= 250 * MS, sample
    assert sample.gaps == ()


def test_a_tree_that_ignores_sigchld_cannot_be_called_within(child: Child, tmp_path: Path) -> None:
    child.ask("signal.signal(signal.SIGCHLD, signal.SIG_IGN) and None")
    with _probe(ProcTree(child.pid), tmp_path) as probe:
        probe.sample_baseline(1.0)
        paused = probe.sample_paused(1.0)
        comparison = probe.compare()
    assert any("SIGCHLD" in gap for gap in paused.gaps)
    assert comparison.outcome is IdleOutcome.INCONCLUSIVE
    assert any("SIGCHLD" in reason for reason in comparison.reasons)


def test_a_worker_that_detached_before_the_baseline_cannot_give_a_within(
    child: Child, tmp_path: Path
) -> None:
    """The bad platform: it hands its work to a process the tree no longer holds."""
    worker = int(child.ask("detached_worker()"))
    child.extra.append(worker)
    source = ProcTree(child.pid)
    assert worker not in _pids(source)
    with _probe(source, tmp_path) as probe:
        probe.sample_baseline(1.0)
        probe.sample_paused(1.0)
        comparison = probe.compare()
    assert comparison.outcome is IdleOutcome.INCONCLUSIVE
    assert any("detached" in reason for reason in comparison.reasons)


def test_a_subreaper_root_keeps_a_detached_worker_in_the_tree(child: Child, tmp_path: Path) -> None:
    child.ask("subreaper()")
    with _probe(ProcTree(child.pid), tmp_path) as probe:
        probe.sample_baseline(1.0)
        child.extra.append(int(child.ask("detached_worker()")))
        paused = probe.sample_paused(1.0)
        comparison = probe.compare()
    assert paused.cpu_cores > BUSY_CORES
    assert comparison.outcome is IdleOutcome.EXCEEDED


def test_a_worker_that_detaches_after_it_was_seen_stays_counted(child: Child) -> None:
    middle, worker = (int(n) for n in child.ask("*held_worker()").split())
    child.extra.append(worker)
    source = ProcTree(child.pid)
    assert {middle, worker} <= _pids(source)
    os.kill(middle, signal.SIGKILL)
    child.ask(f"os.waitpid({middle}, 0)")
    by_pid = {p.pid: p for p in source.read().processes}
    assert worker in by_pid and by_pid[worker].parent != middle


def test_a_tree_that_is_gone_when_paused_is_inconclusive(child: Child, tmp_path: Path) -> None:
    with _probe(ProcTree(child.pid), tmp_path) as probe:
        probe.sample_baseline(1.0)
        child.close()
        paused = probe.sample_paused(1.0)
        comparison = probe.compare()
    assert not paused.reachable and str(child.pid) in paused.unreachable
    assert comparison.outcome is IdleOutcome.INCONCLUSIVE


def test_a_root_that_exited_and_was_not_reaped_is_unreachable(child: Child) -> None:
    zombie = int(child.ask("fork(lambda: None)"))
    _until(lambda: ") Z " in Path(f"/proc/{zombie}/stat").read_text())
    with pytest.raises(TreeUnreachable, match="exited"):
        ProcTree(zombie).read()


def test_a_tree_that_is_not_there_at_start_is_unavailable(tmp_path: Path) -> None:
    gone = subprocess.Popen([sys.executable, "-I", "-c", ""])
    gone.wait(timeout=10)
    probe = IdleProbe(ProcTree(gone.pid), tmp_path)
    with pytest.raises(InstrumentUnavailable, match=str(gone.pid)):
        probe.start()
    assert probe.state is State.FAILED
    with pytest.raises(InstrumentError):
        _ = probe.evidence


@pytest.mark.parametrize("root", ["self", "parent"])
def test_a_tree_that_holds_the_toolkit_is_refused(tmp_path: Path, root: str) -> None:
    pid = os.getpid() if root == "self" else os.getppid()
    with pytest.raises(InstrumentUnavailable, match="toolkit"):
        IdleProbe(ProcTree(pid), tmp_path).start()


def test_the_first_process_of_a_pid_namespace_is_contained() -> None:
    with _namespaced() as (container, root):
        container.ask("detached_worker()")
        reading = ProcTree(root).read()
    assert reading.contained and len(reading.processes) == 2  # the worker came back


def test_memory_is_read_after_the_first_thread_has_exited(child: Child) -> None:
    """The process's own entry then shows no memory, as a dead one does."""
    worker = int(child.ask("fork(leaderless)"))
    _until(lambda: ") Z " in Path(f"/proc/{worker}/stat").read_text())
    source = ProcTree(child.pid)
    _until(lambda: any(p.pid == worker and p.rss_bytes > 40 * MIB for p in source.read().processes))
    assert ProcTree(worker).read().processes[0].rss_bytes > 40 * MIB  # and it has not exited


def _cgroup2_parent() -> Path | None:
    for line in Path("/proc/mounts").read_text().splitlines():
        fields = line.split()
        if len(fields) > 2 and fields[2] == "cgroup2" and os.access(fields[1], os.W_OK):
            return Path(fields[1])
    return None


def test_a_real_cgroup_gives_the_containers_own_cpu_counter(child: Child, tmp_path: Path) -> None:
    parent = _cgroup2_parent()
    if parent is None:
        pytest.skip("needs a writable cgroup v2 mount")
    group = parent / f"apts-idle-probe-test-{os.getpid()}"
    try:
        group.mkdir()
        (group / "cgroup.procs").write_text(str(child.pid))
    except OSError as error:
        with contextlib.suppress(OSError):
            group.rmdir()
        pytest.skip(f"cannot use a cgroup here: {error}")
    try:
        source = CgroupTree(group)
        with _probe(source, tmp_path) as probe:
            baseline = probe.sample_baseline(1.0)
            child.extra.append(int(child.ask("detached_worker()")))  # it cannot leave
            paused = probe.sample_paused(1.0)
            comparison = probe.compare()
        assert child.pid in {p.pid for p in source.read().processes}
        assert baseline.contained and baseline.peak_rss_bytes > 5 * MIB
        assert paused.cpu_cores > BUSY_CORES and len(paused.processes) == 2
        assert comparison.outcome is IdleOutcome.EXCEEDED
    finally:
        child.close()
        _until(lambda: not (group / "cgroup.procs").read_text().split())
        group.rmdir()


# A fake proc directory ----------------------------------------------------------------------


def _stat_line(
    pid: int,
    parent: int,
    *,
    comm: str = "worker",
    state: str = "S",
    utime: int = 0,
    stime: int = 0,
    cutime: int = 0,
    cstime: int = 0,
    start: int = 100,
    rss: int = 10,
    ignored: int = 0,
    threads: int = 1,
    flags: int = 0,
) -> str:
    fields = ["0"] * 50  # fields 3 to 52 of proc_pid_stat
    for number, value in {
        3: state,
        4: parent,
        9: flags,
        14: utime,
        15: stime,
        16: cutime,
        17: cstime,
        20: threads,
        22: start,
        24: rss,
        33: ignored,
    }.items():
        fields[number - 3] = str(value)
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


def _add(
    proc: Path,
    pid: int,
    parent: int,
    *,
    nspid: tuple[int, ...] | None = None,
    link: str | None = "pid:[1]",
    **stat: Any,
) -> None:
    folder = proc / str(pid)
    (folder / "ns").mkdir(parents=True, exist_ok=True)
    (folder / "stat").write_text(_stat_line(pid, parent, **stat))
    ids = "\t".join(str(n) for n in (nspid or (pid,)))
    (folder / "status").write_text(f"Name:\tx\nNSpid:\t{ids}\n")
    if link is not None:
        (folder / "ns" / "pid").unlink(missing_ok=True)
        (folder / "ns" / "pid").symlink_to(link)


ROOT = 5_000_000  # above any real pid, so a fake tree never holds the test process


@pytest.fixture
def proc(tmp_path: Path) -> Path:
    folder = tmp_path / "proc"
    folder.mkdir()
    (folder / "self").mkdir()
    (folder / "meminfo").write_text("")
    _add(folder, 1, 0)  # a proc filesystem that hides nothing lists process 1
    return folder


def test_the_stat_fields_are_read_whatever_the_command_holds(proc: Path) -> None:
    _add(
        proc,
        ROOT,
        1,
        comm="a) b (c",
        utime=1,
        stime=2,
        cutime=4,
        cstime=8,
        rss=3,
    )
    (process,) = ProcTree(ROOT, proc_root=proc).read().processes
    assert process.command == "a) b (c"
    assert process.parent == 1 and process.start == 100
    assert process.cpu_ns == round(3 * TICK_S * S)
    assert process.waited_ns == round(12 * TICK_S * S)
    assert process.rss_bytes == 3 * PAGE
    assert not process.ignores_children


def test_only_the_root_and_its_descendants_are_the_tree(proc: Path) -> None:
    _add(proc, ROOT, 1)
    _add(proc, ROOT + 1, ROOT)
    _add(proc, ROOT + 2, ROOT + 1)
    _add(proc, ROOT + 3, 1)
    _add(proc, ROOT + 4, ROOT + 3)
    reading = ProcTree(ROOT, proc_root=proc).read()
    assert [p.pid for p in reading.processes] == [ROOT, ROOT + 1, ROOT + 2]


@pytest.mark.parametrize(
    ("stat", "match"),
    [({"state": "Z"}, "exited"), ({"state": "X"}, "exited")],
)
def test_a_dead_root_is_unreachable(proc: Path, stat: dict[str, Any], match: str) -> None:
    _add(proc, ROOT, 1, **stat)
    with pytest.raises(TreeUnreachable, match=match):
        ProcTree(ROOT, proc_root=proc).read()


def test_a_root_pid_that_now_names_another_process_is_unreachable(proc: Path) -> None:
    _add(proc, ROOT, 1, start=100)
    source = ProcTree(ROOT, proc_root=proc)
    source.read()
    _add(proc, ROOT, 1, start=101)
    with pytest.raises(TreeUnreachable, match="another process"):
        source.read()


def test_a_missing_root_or_proc_directory_is_unreachable(proc: Path, tmp_path: Path) -> None:
    with pytest.raises(TreeUnreachable, match=str(ROOT)):
        ProcTree(ROOT, proc_root=proc).read()
    with pytest.raises(TreeUnreachable, match="cannot list"):
        ProcTree(ROOT, proc_root=tmp_path / "nowhere").read()


def test_a_process_that_cannot_be_read_is_a_gap_and_one_that_left_is_not(proc: Path) -> None:
    _add(proc, ROOT, 1)
    (proc / str(ROOT + 1)).mkdir()  # listed, then gone before its stat was read
    assert ProcTree(ROOT, proc_root=proc).read().gaps == ()
    (proc / str(ROOT + 1) / "stat").write_text("nonsense")
    (gap,) = ProcTree(ROOT, proc_root=proc).read().gaps
    assert "1 process(es) could not be read" in gap


@pytest.mark.parametrize(
    ("nspid", "contained"), [((ROOT,), False), ((ROOT, 1), True), ((ROOT, 7), False), ((1,), True)]
)
def test_only_the_first_process_of_a_namespace_is_contained(
    proc: Path, nspid: tuple[int, ...], contained: bool
) -> None:
    _add(proc, ROOT, 1, nspid=nspid)
    assert ProcTree(ROOT, proc_root=proc).read().contained is contained


def test_a_kernel_that_names_no_namespaces_gives_no_containment(proc: Path) -> None:
    _add(proc, ROOT, 1)
    (proc / str(ROOT) / "status").write_text("Name:\tx\n")
    assert not ProcTree(ROOT, proc_root=proc).read().contained


def test_every_process_of_the_containers_namespace_is_a_member(proc: Path) -> None:
    """A command started from outside, as ``docker exec`` does, is not a descendant."""
    _add(proc, ROOT, 1, nspid=(ROOT, 1), link="pid:[9]")
    _add(proc, ROOT + 1, 1, nspid=(ROOT + 1, 5), link="pid:[9]")
    _add(proc, ROOT + 2, ROOT + 1, nspid=(ROOT + 2, 6), link="pid:[9]")
    _add(proc, ROOT + 3, 1, nspid=(ROOT + 3, 1), link="pid:[10]")  # another container
    _add(proc, ROOT + 4, 1, link="pid:[9]")  # outside every namespace below ours
    reading = ProcTree(ROOT, proc_root=proc).read()
    assert [p.pid for p in reading.processes] == [ROOT, ROOT + 1, ROOT + 2]
    assert reading.contained


@pytest.mark.parametrize("broken", [ROOT, ROOT + 1])
def test_a_namespace_that_cannot_be_read_is_not_contained(proc: Path, broken: int) -> None:
    _add(proc, ROOT, 1, nspid=(ROOT, 1), link="pid:[9]")
    _add(proc, ROOT + 1, 1, nspid=(ROOT + 1, 5), link="pid:[9]")
    link = proc / str(broken) / "ns" / "pid"
    link.unlink()
    link.write_text("not a link")  # readlink fails, and not because the process left
    reading = ProcTree(ROOT, proc_root=proc).read()
    assert not reading.contained
    assert any("namespace" in gap for gap in reading.gaps)


def test_a_process_whose_status_cannot_be_read_is_not_ruled_out(proc: Path) -> None:
    _add(proc, ROOT, 1, nspid=(ROOT, 1), link="pid:[9]")
    _add(proc, ROOT + 1, 1, nspid=(ROOT + 1, 5), link="pid:[9]")
    status = proc / str(ROOT + 1) / "status"
    status.unlink()
    status.mkdir()  # reading it fails, and not because the process left
    assert not ProcTree(ROOT, proc_root=proc).read().contained
    status.rmdir()  # now it is gone, which is no reason to doubt the tree
    assert ProcTree(ROOT, proc_root=proc).read().contained


def test_a_proc_that_hides_processes_is_a_gap(proc: Path) -> None:
    """``hidepid`` leaves the processes of other users out of the listing."""
    _add(proc, ROOT, 1)
    assert ProcTree(ROOT, proc_root=proc).read().gaps == ()
    shutil.rmtree(proc / "1")
    (gap,) = ProcTree(ROOT, proc_root=proc).read().gaps
    assert "hides processes" in gap


def test_a_seen_pid_that_another_process_now_has_is_not_a_member(proc: Path) -> None:
    _add(proc, ROOT, 1)
    _add(proc, ROOT + 1, ROOT, start=200)
    source = ProcTree(ROOT, proc_root=proc)
    assert len(source.read().processes) == 2
    _add(proc, ROOT + 1, 1, start=300)
    assert [p.pid for p in source.read().processes] == [ROOT]


def _second_look(
    monkeypatch: pytest.MonkeyPatch, source: ProcTree, pid: int, change: Callable[[Any], Any]
) -> None:
    """Change what the second look at ``pid`` finds, after the scan has seen it."""
    real = source._proc.stat
    looks: list[int] = []

    def stat(number: int) -> Any:
        if number == pid:
            looks.append(number)
            if len(looks) == 2:
                return change(real(number))
        return real(number)

    monkeypatch.setattr(source._proc, "stat", stat)


def _raise(error: Exception) -> Any:
    raise error


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (lambda entry: _raise(FileNotFoundError()), "does not exist"),
        (lambda entry: ("Z", entry[1]), "exited"),
    ],
)
def test_a_root_that_exits_between_the_two_looks_is_unreachable(
    proc: Path, monkeypatch: pytest.MonkeyPatch, change: Callable[[Any], Any], match: str
) -> None:
    _add(proc, ROOT, 1)
    source = ProcTree(ROOT, proc_root=proc)
    _second_look(monkeypatch, source, ROOT, change)
    with pytest.raises(TreeUnreachable, match=match):
        source.read()


@pytest.mark.parametrize(
    ("change", "gap"),
    [
        (lambda entry: _raise(ProcessLookupError()), ""),
        (lambda entry: (entry[0], dataclasses.replace(entry[1], start=999)), ""),
        (lambda entry: _raise(PermissionError()), "could not be read"),
    ],
)
def test_a_child_that_changes_between_the_two_looks_is_left_out(
    proc: Path, monkeypatch: pytest.MonkeyPatch, change: Callable[[Any], Any], gap: str
) -> None:
    _add(proc, ROOT, 1)
    _add(proc, ROOT + 1, ROOT)
    source = ProcTree(ROOT, proc_root=proc)
    _second_look(monkeypatch, source, ROOT + 1, change)
    reading = source.read()
    assert [p.pid for p in reading.processes] == [ROOT]
    assert [gap in found for found in reading.gaps] == ([True] if gap else [])


def test_a_root_whose_status_cannot_be_read_is_not_contained(proc: Path) -> None:
    _add(proc, ROOT, 1, nspid=(ROOT, 1))
    status = proc / str(ROOT) / "status"
    status.unlink()
    status.mkdir()
    reading = ProcTree(ROOT, proc_root=proc).read()
    assert not reading.contained and any("namespace" in gap for gap in reading.gaps)


def test_the_kernels_own_threads_are_not_in_the_tree_of_process_one(proc: Path) -> None:
    """They share its namespace, but no platform started them."""
    _add(proc, ROOT, 0, nspid=(1,))
    _add(proc, ROOT + 1, 0)
    reading = ProcTree(ROOT, proc_root=proc).read()
    assert [p.pid for p in reading.processes] == [ROOT] and reading.contained


@pytest.mark.parametrize(("running", "match"), [(True, ""), (False, "exited")])
def test_a_root_whose_first_thread_exited_lives_only_while_a_thread_runs(
    proc: Path, running: bool, match: str
) -> None:
    _add(proc, ROOT, 1, state="Z", threads=3, rss=0)
    tasks = proc / str(ROOT) / "task"
    for tid, state in ((ROOT, "Z"), (ROOT + 1, "S" if running else "X"), (ROOT + 2, "")):
        (tasks / str(tid)).mkdir(parents=True)
        if state:  # the last one ended after it was listed
            (tasks / str(tid) / "stat").write_text(_stat_line(tid, 1, state=state, rss=7))
    source = ProcTree(ROOT, proc_root=proc)
    if running:
        (root,) = source.read().processes
        assert root.rss_bytes == 7 * PAGE
    else:
        with pytest.raises(TreeUnreachable, match=match):
            source.read()


def test_the_ignored_signal_mask_is_read(proc: Path) -> None:
    _add(proc, ROOT, 1, ignored=1 << (signal.SIGCHLD - 1))
    _add(proc, ROOT + 1, ROOT, ignored=(1 << (signal.SIGPIPE - 1)))
    root, other = ProcTree(ROOT, proc_root=proc).read().processes
    assert root.ignores_children and not other.ignores_children


@pytest.mark.parametrize("root", [0, -1, True, 1.5, "1"])
def test_a_root_that_is_not_a_pid_is_refused(root: Any) -> None:
    with pytest.raises(ValueError):
        ProcTree(root)


# Entered from outside, and what ends while a read is taken ----------------------------------


_PF_KTHREAD = 0x00200000


def _program(proc: Path, pid: int) -> None:
    (proc / str(pid) / "exe").symlink_to("/usr/bin/python3")


@pytest.mark.parametrize("hidden", [False, True])
def test_a_process_entered_from_outside_is_a_member_of_the_containers_own_proc(
    proc: Path, monkeypatch: pytest.MonkeyPatch, hidden: bool
) -> None:
    """``docker exec`` gives a process with parent 0, which no descent from process 1 finds."""
    _add(proc, ROOT, 0, nspid=(1,))
    _add(proc, ROOT + 1, 0)
    _program(proc, ROOT + 1)
    _add(proc, ROOT + 2, ROOT + 1)  # what it started
    _add(proc, ROOT + 3, 0, flags=_PF_KTHREAD)  # a thread of the kernel, not the platform's
    _program(proc, ROOT + 3)
    if hidden:  # another user's process: that it has a program is seen, not which
        real = os.readlink

        def readlink(path: Any) -> str:
            if str(path).endswith(f"{ROOT + 1}/exe"):
                raise PermissionError(13, "no")
            return real(path)

        monkeypatch.setattr(os, "readlink", readlink)
    reading = ProcTree(ROOT, proc_root=proc).read()
    assert [p.pid for p in reading.processes] == [ROOT, ROOT + 1, ROOT + 2]
    assert reading.contained


def test_an_entered_process_whose_first_thread_exited_is_a_member(proc: Path) -> None:
    """It then shows no program, as a zombie does, while its other threads run on."""
    _add(proc, ROOT, 0, nspid=(1,))
    _add(proc, ROOT + 1, 0, state="Z", threads=2, rss=0)
    task = proc / str(ROOT + 1) / "task" / str(ROOT + 2)
    task.mkdir(parents=True)
    (task / "stat").write_text(_stat_line(ROOT + 2, 0, rss=7))
    reading = ProcTree(ROOT, proc_root=proc).read()
    assert [p.pid for p in reading.processes] == [ROOT, ROOT + 1]


@pytest.mark.parametrize(
    ("error", "untold"), [(PermissionError, True), (ProcessLookupError, False)]
)
def test_an_entered_process_that_cannot_be_looked_at_again(
    proc: Path, monkeypatch: pytest.MonkeyPatch, error: type[OSError], untold: bool
) -> None:
    _add(proc, ROOT, 0, nspid=(1,))
    _add(proc, ROOT + 1, 0)
    source = ProcTree(ROOT, proc_root=proc)

    def look(pid: int) -> bool:
        raise error(1, "no")

    monkeypatch.setattr(source._proc, "runs_a_program", look)
    reading = source.read()
    assert reading.contained is not untold
    assert bool(reading.gaps) is untold


def test_a_parent_is_read_before_its_child_whatever_their_pids(proc: Path) -> None:
    """A child read first could end, and count both by itself and in what its parent took."""
    _add(proc, ROOT, 1, nspid=(ROOT, 1), link="pid:[9]")
    _add(proc, ROOT + 9, 1, nspid=(ROOT + 9, 5), link="pid:[9]")  # entered from outside
    _add(proc, ROOT + 1, ROOT + 9, nspid=(ROOT + 1, 6), link="pid:[9]")  # after PIDs wrapped
    reading = ProcTree(ROOT, proc_root=proc).read()
    assert [p.pid for p in reading.processes] == [ROOT, ROOT + 9, ROOT + 1]


@pytest.mark.parametrize("parent_in_tree", [True, False])
def test_a_read_says_how_much_cpu_time_ended_while_it_was_taken(
    proc: Path, monkeypatch: pytest.MonkeyPatch, parent_in_tree: bool
) -> None:
    _add(proc, ROOT, 1, nspid=(ROOT, 1), link="pid:[9]")
    parent = ROOT if parent_in_tree else 1
    _add(proc, ROOT + 1, parent, nspid=(ROOT + 1, 5), link="pid:[9]", utime=5, cutime=2)
    source = ProcTree(ROOT, proc_root=proc)
    _second_look(monkeypatch, source, ROOT + 1, lambda entry: _raise(FileNotFoundError()))
    reading = source.read()
    assert reading.left_ns == (round(7 * TICK_S * S) if parent_in_tree else 0)


def test_what_ends_while_the_first_read_is_taken_does_not_raise_the_bar(
    proc: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The parent was read before its child ended. The next read finds the child's whole life
    in the parent's waited time, which would pass for work done at baseline."""
    _add(proc, ROOT, 1, nspid=(ROOT, 1))
    _add(proc, ROOT + 1, ROOT, utime=5_000)
    source = ProcTree(ROOT, proc_root=proc)
    real = source._proc.stat
    looks: list[int] = []

    def stat(pid: int) -> Any:
        if pid == ROOT + 1:
            looks.append(pid)
            if len(looks) == 4:  # start() looked twice; this is the first read's second look
                _add(proc, ROOT, 1, nspid=(ROOT, 1), cutime=5_000)
                shutil.rmtree(proc / str(ROOT + 1))
                raise FileNotFoundError
        return real(pid)

    monkeypatch.setattr(source._proc, "stat", stat)
    clock = ManualClock(1_000)
    probe = IdleProbe(source, tmp_path, clock=clock, sleep=lambda s: clock.advance(S))
    probe.start()
    sample = probe.sample_baseline(1.0)
    assert len(looks) == 4
    assert sample.reachable and sample.cpu_ns == 0 and sample.gaps == ()


@pytest.mark.parametrize(("left_ms", "measured"), [(10, True), (11, False)])
def test_a_tree_where_something_ends_during_every_first_read_is_not_measured(
    tmp_path: Path, left_ms: int, measured: bool
) -> None:
    """Up to one tick is below what the probe tells apart."""
    source = Script(_r(_p(0), left_ns=left_ms * MS))
    sample = _scripted(source, tmp_path, interval_s=1.0).sample_baseline(1.0)
    assert sample.reachable is measured
    assert measured or "no clean start" in sample.unreachable


def test_a_process_being_released_is_gone(proc: Path) -> None:
    """``/proc`` then shows parent 0 and no counters, which is no counter that went back."""
    _add(proc, ROOT, 1)
    _add(proc, ROOT + 1, ROOT, utime=50)
    source = ProcTree(ROOT, proc_root=proc)
    assert len(source.read().processes) == 2
    _add(proc, ROOT + 1, 0, state="X", threads=0, rss=0)
    assert [p.pid for p in source.read().processes] == [ROOT]


# A fake cgroup directory --------------------------------------------------------------------


def _cgroup(path: Path, usage: int, *pids: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    (path / "cpu.stat").write_text(f"usage_usec {usage}\nuser_usec 1\nsystem_usec 1\n")
    (path / "cgroup.procs").write_text("".join(f"{pid}\n" for pid in pids))


def test_a_cgroup_holds_the_processes_of_its_child_groups_too(proc: Path, tmp_path: Path) -> None:
    _add(proc, ROOT, 1, rss=3)
    _add(proc, ROOT + 1, 1, rss=4)
    group = tmp_path / "group"
    _cgroup(group, 2_500, ROOT, ROOT)  # the kernel may list a pid twice
    _cgroup(group / "init.scope", 99, ROOT + 1)
    reading = CgroupTree(group, proc_root=proc).read()
    assert [p.pid for p in reading.processes] == [ROOT, ROOT + 1]
    assert sum(p.rss_bytes for p in reading.processes) == 7 * PAGE
    assert reading.cpu_total_ns == 2_500_000
    assert reading.contained and reading.gaps == ()
    assert CgroupTree(group, proc_root=proc).describe()["interface"] == "cgroup-v2"


@pytest.mark.parametrize("cpu_stat", [None, "nr_periods 0\n", "usage_usec many\n"])
def test_a_directory_without_a_usage_counter_is_unreachable(
    proc: Path, tmp_path: Path, cpu_stat: str | None
) -> None:
    group = tmp_path / "group"
    _add(proc, ROOT, 1)
    _cgroup(group, 0, ROOT)
    (group / "cpu.stat").unlink()
    if cpu_stat is not None:
        (group / "cpu.stat").write_text(cpu_stat)
    with pytest.raises(TreeUnreachable, match="usage_usec"):
        CgroupTree(group, proc_root=proc).read()


def test_an_empty_or_missing_cgroup_is_unreachable(proc: Path, tmp_path: Path) -> None:
    _cgroup(tmp_path / "group", 0)
    with pytest.raises(TreeUnreachable, match="no process"):
        CgroupTree(tmp_path / "group", proc_root=proc).read()
    with pytest.raises(TreeUnreachable, match="cannot read the cgroup"):
        CgroupTree(tmp_path / "nowhere", proc_root=proc).read()


def test_a_cgroup_that_was_replaced_is_unreachable(proc: Path, tmp_path: Path) -> None:
    _add(proc, ROOT, 1)
    group = tmp_path / "group"
    _cgroup(group, 10, ROOT)
    source = CgroupTree(group, proc_root=proc)
    source.read()
    _cgroup(tmp_path / "next", 0, ROOT)
    group.rename(tmp_path / "old")
    (tmp_path / "next").rename(group)
    with pytest.raises(TreeUnreachable, match="replaced"):
        source.read()


@pytest.mark.parametrize(
    ("listed", "match"),
    [((0, ROOT), "outside this PID namespace"), ((ROOT, ROOT + 9), "cannot be read")],
)
def test_a_cgroup_process_without_a_readable_stat_is_a_gap(
    proc: Path, tmp_path: Path, listed: tuple[int, ...], match: str
) -> None:
    _add(proc, ROOT, 1)
    _cgroup(tmp_path / "group", 0, *listed)
    (gap,) = CgroupTree(tmp_path / "group", proc_root=proc).read().gaps
    assert match in gap


def test_a_child_group_that_went_away_is_skipped(proc: Path, tmp_path: Path) -> None:
    _add(proc, ROOT, 1)
    _cgroup(tmp_path / "group", 0, ROOT)
    (tmp_path / "group" / "gone").mkdir()  # listed, then removed before it was read
    reading = CgroupTree(tmp_path / "group", proc_root=proc).read()
    assert [p.pid for p in reading.processes] == [ROOT] and reading.gaps == ()


def test_a_child_group_that_cannot_be_read_makes_the_tree_unreachable(
    proc: Path, tmp_path: Path
) -> None:
    _add(proc, ROOT, 1)
    _cgroup(tmp_path / "group", 0, ROOT)
    (tmp_path / "group" / "child" / "cgroup.procs").mkdir(parents=True)  # reading it fails
    with pytest.raises(TreeUnreachable, match="cannot read the cgroup"):
        CgroupTree(tmp_path / "group", proc_root=proc).read()


@pytest.mark.parametrize(
    ("error", "skipped"), [(PermissionError, False), (FileNotFoundError, True)]
)
def test_a_child_group_that_cannot_be_listed(
    proc: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: type[OSError],
    skipped: bool,
) -> None:
    _add(proc, ROOT, 1)
    _cgroup(tmp_path / "group", 0, ROOT)
    _cgroup(tmp_path / "group" / "child", 0, ROOT + 1)
    real = os.scandir

    def scandir(path: Any) -> Any:
        if str(path).endswith("child"):
            raise error(13, "no")
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    source = CgroupTree(tmp_path / "group", proc_root=proc)
    if skipped:
        assert [p.pid for p in source.read().processes] == [ROOT]
    else:
        with pytest.raises(TreeUnreachable, match="cannot read the cgroup"):
            source.read()


# Scripted trees ------------------------------------------------------------------------------


def _p(pid: int, cpu_ms: int = 0, waited_ms: int = 0, rss: int = MIB, **extra: Any) -> Process:
    return Process(
        pid=ROOT + pid,
        start=extra.pop("start", 1),
        parent=extra.pop("parent", ROOT),
        cpu_ns=cpu_ms * MS,
        waited_ns=waited_ms * MS,
        rss_bytes=rss,
        command="x",
        **extra,
    )


def _r(*processes: Process, contained: bool = True, **extra: Any) -> Reading:
    return Reading(processes=processes, contained=contained, **extra)


class Script:
    """A source that hands out the given readings in order and then repeats the last one."""

    cpu_resolution_ns = 10 * MS
    memory_resolution_bytes = 4096

    def __init__(self, *readings: Reading | Exception) -> None:
        self.readings = list(readings)
        self.reads = 0

    def describe(self) -> dict[str, Any]:
        return {"interface": "script"}

    def read(self) -> Reading:
        self.reads += 1
        item = self.readings.pop(0) if len(self.readings) > 1 else self.readings[0]
        if isinstance(item, Exception):
            raise item
        return item


def _scripted(source: Script, tmp_path: Path, **kwargs: Any) -> IdleProbe:
    """A started probe on a manual clock: each sleep moves the clock, so no test waits."""
    clock = ManualClock(1_000)

    def sleep(seconds: float) -> None:
        clock.advance(round(seconds * S))

    probe = IdleProbe(source, tmp_path, clock=clock, sleep=sleep, **kwargs)
    probe.start()
    return probe


def _compare(
    tmp_path: Path, baseline: list[Reading], paused: list[Reading], **kwargs: Any
) -> tuple[IdleProbe, Any]:
    """One second each, one read before and one after: ``[before, after]`` per sample."""
    source = Script(baseline[0], *baseline, *paused)
    probe = _scripted(source, tmp_path, interval_s=1.0, **kwargs)
    probe.sample_baseline(1.0)
    probe.sample_paused(1.0)
    return probe, probe.compare()


REST = [_r(_p(0)), _r(_p(0))]


@pytest.mark.parametrize(
    ("cpu_ms", "outcome"),
    [(0, IdleOutcome.WITHIN), (20, IdleOutcome.WITHIN), (30, IdleOutcome.EXCEEDED)],
)
def test_cpu_must_exceed_the_resolution_of_both_samples(
    tmp_path: Path, cpu_ms: int, outcome: IdleOutcome
) -> None:
    _, comparison = _compare(tmp_path, REST, [_r(_p(0)), _r(_p(0, cpu_ms))])
    assert comparison.outcome is outcome
    assert comparison.cpu_allowance_cores == pytest.approx(0.02)


def test_the_cpu_of_the_baseline_is_the_bar(tmp_path: Path) -> None:
    busy = [_r(_p(0)), _r(_p(0, 200))]
    _, comparison = _compare(tmp_path, busy, [_r(_p(0)), _r(_p(0, 220))])
    assert comparison.outcome is IdleOutcome.WITHIN
    _, comparison = _compare(tmp_path / "b", busy, [_r(_p(0)), _r(_p(0, 230))])
    assert comparison.outcome is IdleOutcome.EXCEEDED


def test_cpu_is_a_rate_so_a_longer_sample_is_not_penalised(tmp_path: Path) -> None:
    source = Script(
        _r(_p(0)), _r(_p(0)), _r(_p(0, 100)), _r(_p(0, 100)), _r(_p(0, 150)), _r(_p(0, 300))
    )
    probe = _scripted(source, tmp_path, interval_s=1.0)
    baseline = probe.sample_baseline(1.0)
    paused = probe.sample_paused(2.0)
    assert (baseline.cpu_ns, baseline.duration_ns) == (100 * MS, S)
    assert (paused.cpu_ns, paused.duration_ns) == (200 * MS, 2 * S)
    assert probe.compare().outcome is IdleOutcome.WITHIN


@pytest.mark.parametrize(
    ("extra", "outcome"), [(MIB, IdleOutcome.WITHIN), (MIB + 4096, IdleOutcome.EXCEEDED)]
)
def test_memory_must_exceed_the_tolerance(tmp_path: Path, extra: int, outcome: IdleOutcome) -> None:
    more = [_r(_p(0)), _r(_p(0, rss=MIB + extra))]
    _, comparison = _compare(tmp_path, REST, more)
    assert comparison.outcome is outcome
    assert comparison.memory_allowance_bytes == MIB


def test_tolerances_are_the_callers_to_set(tmp_path: Path) -> None:
    paused = [_r(_p(0)), _r(_p(0, 100, rss=MIB + 4096))]
    _, strict = _compare(tmp_path, REST, paused, memory_tolerance_bytes=0)
    _, loose = _compare(
        tmp_path / "b", REST, paused, cpu_tolerance_cores=0.08, memory_tolerance_bytes=4096
    )
    assert strict.outcome is IdleOutcome.EXCEEDED and len(strict.reasons) == 2
    assert loose.outcome is IdleOutcome.WITHIN


def test_memory_is_the_peak_of_every_read_and_the_sum_of_the_tree(tmp_path: Path) -> None:
    source = Script(_r(_p(0)), _r(_p(0)), _r(_p(0), _p(1, rss=5 * MIB)), _r(_p(0)))
    probe = _scripted(source, tmp_path, interval_s=0.5)
    sample = probe.sample_baseline(1.0)
    assert sample.peak_rss_bytes == 6 * MIB
    assert sample.reads == 3 and len(sample.processes) == 2


def test_a_process_born_during_the_sample_is_counted_from_its_birth(tmp_path: Path) -> None:
    born = [_r(_p(0)), _r(_p(0), _p(1, cpu_ms=40, waited_ms=5))]
    probe, comparison = _compare(tmp_path, REST, born)
    probe.stop()
    body = json.loads((tmp_path / "idle_probe.samples.json").read_text())
    assert body["paused"]["cpu_ns"] == 45 * MS  # its own time and that of what it waited for
    assert comparison.outcome is IdleOutcome.EXCEEDED


def _sample_of(tmp_path: Path, *readings: Reading) -> Any:
    source = Script(readings[0], *readings)
    probe = _scripted(source, tmp_path, interval_s=1.0 / (len(readings) - 1))
    return probe.sample_baseline(1.0)


def test_a_child_that_was_reaped_is_counted_once(tmp_path: Path) -> None:
    """It had 50 ms at the last read, ran 30 ms more and was waited for: 30 ms are new."""
    sample = _sample_of(tmp_path, _r(_p(0), _p(1, 50)), _r(_p(0, waited_ms=80)))
    assert sample.cpu_ns == 30 * MS and sample.gaps == ()


def test_a_process_that_left_without_being_waited_for_is_a_gap(tmp_path: Path) -> None:
    sample = _sample_of(tmp_path, _r(_p(0), _p(1, 50)), _r(_p(0, 10, waited_ms=15)))
    assert sample.cpu_ns == 10 * MS
    assert any("left the tree" in gap for gap in sample.gaps)


def test_a_wait_seen_one_read_late_is_neither_lost_nor_counted_twice(tmp_path: Path) -> None:
    sample = _sample_of(
        tmp_path,
        _r(_p(0), _p(1, 50)),
        _r(_p(0)),  # the child is gone and its parent was read before the wait
        _r(_p(0, waited_ms=60)),
    )
    assert sample.cpu_ns == 10 * MS and sample.gaps == ()


def test_a_pid_that_was_reused_is_two_processes(tmp_path: Path) -> None:
    sample = _sample_of(tmp_path, _r(_p(0), _p(1, 50)), _r(_p(0, waited_ms=50), _p(1, 40, start=2)))
    assert sample.cpu_ns == 40 * MS and sample.gaps == ()


def test_rounding_of_one_tick_per_departed_process_is_not_a_gap(tmp_path: Path) -> None:
    before = _r(_p(0), _p(1, 50), _p(2, 50))
    assert _sample_of(tmp_path, before, _r(_p(0, waited_ms=80))).gaps == ()
    assert _sample_of(tmp_path / "b", before, _r(_p(0, waited_ms=79))).gaps != ()


def test_a_process_an_earlier_read_missed_is_not_counted_from_birth(tmp_path: Path) -> None:
    """It may have run for hours. Counting all of it would raise the baseline."""
    baseline = [_r(_p(0), gaps=("one process unread",)), _r(_p(0), _p(1, cpu_ms=5_000))]
    paused = [_r(_p(0), _p(1, cpu_ms=5_000)), _r(_p(0), _p(1, cpu_ms=5_500))]
    probe, comparison = _compare(tmp_path, baseline, paused)
    probe.stop()
    body = json.loads((tmp_path / "idle_probe.samples.json").read_text())
    assert body["baseline"]["cpu_ns"] == 0
    assert comparison.outcome is IdleOutcome.INCONCLUSIVE


def test_a_process_waited_for_outside_the_tree_takes_no_later_work(tmp_path: Path) -> None:
    """A command entered into the container is reaped by a process outside it."""
    sample = _sample_of(
        tmp_path,
        _r(_p(0), _p(1, 5_000, parent=ROOT + 99)),
        _r(_p(0)),
        _r(_p(0, waited_ms=80)),
    )
    assert sample.cpu_ns == 80 * MS
    assert any("parent is not in the tree" in gap for gap in sample.gaps)


def test_a_tree_that_is_not_contained_can_exceed_but_never_be_within(tmp_path: Path) -> None:
    open_rest = [_r(_p(0), contained=False), _r(_p(0), contained=False)]
    _, comparison = _compare(tmp_path, open_rest, open_rest)
    assert comparison.outcome is IdleOutcome.INCONCLUSIVE
    assert any("detached" in reason for reason in comparison.reasons)
    busy = [_r(_p(0), contained=False), _r(_p(0, 500), contained=False)]
    _, comparison = _compare(tmp_path / "b", open_rest, busy)
    assert comparison.outcome is IdleOutcome.EXCEEDED


def test_one_uncontained_read_is_enough(tmp_path: Path) -> None:
    sample = _sample_of(tmp_path, _r(_p(0)), _r(_p(0), contained=False), _r(_p(0)))
    assert not sample.contained


def test_what_the_baseline_may_have_missed_cannot_prove_an_excess(tmp_path: Path) -> None:
    holed = [_r(_p(0), gaps=("one process unread",)), _r(_p(0))]
    busy = [_r(_p(0)), _r(_p(0, 500))]
    _, comparison = _compare(tmp_path, holed, busy)
    assert comparison.outcome is IdleOutcome.INCONCLUSIVE
    assert any("one process unread" in reason for reason in comparison.reasons)
    _, comparison = _compare(tmp_path / "b", holed, REST)
    assert comparison.outcome is IdleOutcome.WITHIN  # an under-counted bar is only stricter


def test_what_the_paused_sample_may_have_missed_cannot_prove_rest(tmp_path: Path) -> None:
    holed = [_r(_p(0)), _r(_p(0), gaps=("one process unread",))]
    _, comparison = _compare(tmp_path, REST, holed)
    assert comparison.outcome is IdleOutcome.INCONCLUSIVE
    busy = [_r(_p(0), gaps=("one process unread",)), _r(_p(0, 500))]
    _, comparison = _compare(tmp_path / "b", REST, busy)
    assert comparison.outcome is IdleOutcome.EXCEEDED


def test_a_member_that_ignores_sigchld_is_a_gap(tmp_path: Path) -> None:
    deaf = _r(_p(0, ignores_children=True))
    sample = _sample_of(tmp_path, _r(_p(0)), deaf, deaf)
    assert len([g for g in sample.gaps if "SIGCHLD" in g]) == 1


def test_a_containers_own_counter_is_used_instead_of_the_processes(tmp_path: Path) -> None:
    sample = _sample_of(
        tmp_path,
        _r(_p(0), cpu_total_ns=5 * S),
        _r(_p(0, 900), cpu_total_ns=5 * S + 40 * MS),
        _r(_p(0), cpu_total_ns=5 * S + 70 * MS),
    )
    assert sample.cpu_ns == 70 * MS and sample.gaps == ()


@pytest.mark.parametrize(
    ("after", "match"), [(S, "went back"), (None, "stopped giving its CPU counter")]
)
def test_a_counter_that_goes_back_or_disappears_is_a_gap(
    tmp_path: Path, after: int | None, match: str
) -> None:
    sample = _sample_of(tmp_path, _r(_p(0), cpu_total_ns=5 * S), _r(_p(0), cpu_total_ns=after))
    assert sample.cpu_ns == 0
    assert any(match in gap for gap in sample.gaps)


@pytest.mark.parametrize("field", ["cpu_ms", "waited_ms"])
def test_a_process_counter_that_goes_back_cannot_give_a_within(tmp_path: Path, field: str) -> None:
    """One process works while another's counter falls by as much, and the sum says rest."""
    before = _r(_p(0), _p(1, **{field: 500}))
    after = _r(_p(0, 500), _p(1))
    probe, comparison = _compare(tmp_path, REST, [before, after])
    assert comparison.outcome is not IdleOutcome.WITHIN
    probe.stop()
    samples = json.loads((tmp_path / "idle_probe.samples.json").read_text())
    assert any("went back" in gap for gap in samples["paused"]["gaps"])


@pytest.mark.parametrize("failing", ["baseline", "paused"])
def test_a_tree_that_becomes_unreachable_mid_sample_is_inconclusive(
    tmp_path: Path, failing: str
) -> None:
    lost = TreeUnreachable("the container is gone")
    good = [_r(_p(0)), _r(_p(0))]
    script: list[Reading | Exception] = [_r(_p(0))]
    script += [good[0], lost] if failing == "baseline" else good
    script += [good[0], lost] if failing == "paused" else good
    probe = _scripted(Script(*script), tmp_path, interval_s=1.0)
    probe.sample_baseline(1.0)
    probe.sample_paused(1.0)
    comparison = probe.compare()
    assert comparison.outcome is IdleOutcome.INCONCLUSIVE
    assert any(f"{failing} sample" in r and "gone" in r for r in comparison.reasons)


def test_one_sample_is_not_a_comparison(tmp_path: Path) -> None:
    probe = _scripted(Script(_r(_p(0))), tmp_path)
    assert probe.compare().outcome is IdleOutcome.INCONCLUSIVE
    probe.sample_baseline(1.0)
    comparison = probe.compare()
    assert comparison.outcome is IdleOutcome.INCONCLUSIVE
    assert any("paused" in reason for reason in comparison.reasons)


def test_each_sample_is_taken_once_and_only_while_started(tmp_path: Path) -> None:
    with pytest.raises(InstrumentError):
        IdleProbe(Script(_r(_p(0))), tmp_path).sample_baseline(1.0)
    probe = _scripted(Script(_r(_p(0))), tmp_path)
    probe.sample_baseline(1.0)
    with pytest.raises(InstrumentError, match="baseline"):
        probe.sample_baseline(1.0)
    probe.stop()
    with pytest.raises(InstrumentError):
        probe.sample_paused(1.0)


def test_the_interval_sets_the_number_of_reads(tmp_path: Path) -> None:
    source = Script(_r(_p(0)))
    probe = _scripted(source, tmp_path, interval_s=0.3)
    sample = probe.sample_baseline(1.0)
    assert sample.reads == 5 and source.reads == 6  # one read more: the one at start()
    assert sample.duration_ns == pytest.approx(S, abs=4)
    assert probe.resolution["interval_s"] == 0.3


@pytest.mark.parametrize("duration", [0.999, 0, -1, 3600.5, float("nan"), float("inf"), True])
def test_a_window_too_short_to_resolve_anything_is_refused(tmp_path: Path, duration: float) -> None:
    probe = _scripted(Script(_r(_p(0))), tmp_path)
    with pytest.raises(ValueError):
        probe.sample_baseline(duration)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"interval_s": 0.001},
        {"interval_s": float("inf")},
        {"interval_s": True},
        {"cpu_tolerance_cores": -0.1},
        {"cpu_tolerance_cores": float("nan")},
        {"memory_tolerance_bytes": -1},
        {"memory_tolerance_bytes": 1.5},
    ],
)
def test_settings_out_of_range_are_refused(tmp_path: Path, kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        IdleProbe(Script(_r(_p(0))), tmp_path, **kwargs)


@pytest.mark.parametrize(
    ("readings", "match"),
    [([1_000, 1_000, 1_000], "did not advance"), ([2_000, 1_000, 3_000], "went back")],
)
def test_a_clock_that_cannot_time_the_window_gives_no_sample(
    tmp_path: Path, readings: list[int], match: str
) -> None:
    class Clock:
        def now_ns(self) -> int:
            return readings.pop(0) if len(readings) > 1 else readings[0]

    probe = IdleProbe(
        Script(_r(_p(0))), tmp_path, clock=Clock(), sleep=lambda s: None, interval_s=0.5
    )
    probe.start()
    sample = probe.sample_baseline(1.0)
    assert not sample.reachable and match in sample.unreachable


@pytest.mark.parametrize("value", [1.5, None, True])
def test_a_clock_that_returns_no_whole_nanoseconds_gives_no_sample(
    tmp_path: Path, value: Any
) -> None:
    class Clock:
        def now_ns(self) -> int:
            return value  # type: ignore[no-any-return]

    probe = IdleProbe(Script(_r(_p(0))), tmp_path, clock=Clock(), sleep=lambda s: None)
    probe.start()
    sample = probe.sample_baseline(1.0)
    assert not sample.reachable and "the clock returned" in sample.unreachable


def test_the_evidence_states_the_resolution_the_samples_and_the_outcome(tmp_path: Path) -> None:
    probe, comparison = _compare(tmp_path, REST, [_r(_p(0)), _r(_p(0, 500))])
    probe.stop()
    items = {item.id: item for item in probe.evidence.items}
    assert set(items) == {"idle_probe.samples", "idle_probe.window"}
    item = items["idle_probe.samples"]
    assert sha256_file(tmp_path / item.path) == item.sha256
    body = json.loads((tmp_path / item.path).read_text())
    assert body["source"] == {"interface": "script"}
    assert body["resolution"] == {"cpu_ns": 10 * MS, "memory_bytes": 4096, "interval_s": 1.0}
    assert body["baseline"]["cpu_ns"] == 0
    assert body["paused"]["cpu_ns"] == 500 * MS
    assert body["paused"]["series"][-1] == [S, 500 * MS, MIB, 1]
    assert body["comparison"]["outcome"] == comparison.outcome.value == "exceeded"
    assert body["comparison"]["reasons"] == list(comparison.reasons)


def test_a_probe_that_took_no_sample_still_records_that(tmp_path: Path) -> None:
    probe = _scripted(Script(_r(_p(0))), tmp_path)
    probe.stop()
    body = json.loads((tmp_path / "idle_probe.samples.json").read_text())
    assert body["baseline"] is None and body["paused"] is None
    assert body["comparison"]["outcome"] == "inconclusive"


@pytest.mark.parametrize("parent_stays", [True, False])
def test_a_childs_time_thrown_away_is_a_gap_although_another_parent_makes_it_up(
    tmp_path: Path, parent_stays: bool
) -> None:
    """``SA_NOCLDWAIT`` in process 1: what the workers of process 3 used filled the hole."""
    rest = _r(_p(0), _p(1), _p(3))
    before = _r(_p(0), _p(1), _p(2, 500, parent=ROOT + 1), _p(3))
    kept = (_p(1),) if parent_stays else ()
    after = _r(_p(0), *kept, _p(3, waited_ms=500))
    source = Script(rest, rest, rest, rest, before, after, after)
    probe = _scripted(source, tmp_path, interval_s=0.5)
    probe.sample_baseline(1.0)
    paused = probe.sample_paused(1.0)
    loser = ROOT + 1 if parent_stays else ROOT
    assert paused.cpu_ns == 0
    assert [g for g in paused.gaps if f"process {loser} did not take" in g], paused.gaps
    assert probe.compare().outcome is IdleOutcome.INCONCLUSIVE


def test_what_three_generations_used_and_their_elder_took_is_no_gap(tmp_path: Path) -> None:
    before = _r(_p(0), _p(1, 20), _p(2, 500, parent=ROOT + 1))
    after = _r(_p(0, waited_ms=520))
    assert _sample_of(tmp_path, before, after, after).gaps == ()


def test_an_orphan_that_ends_with_its_parent_may_be_taken_by_any_elder(tmp_path: Path) -> None:
    """Its parent exited first, so init reaped it and not the parent's parent."""
    middle, orphan = _p(2, parent=ROOT + 1), _p(3, 500, parent=ROOT + 2)
    before = _r(_p(0), _p(1), middle, orphan)
    after = _r(_p(0, waited_ms=500), _p(1))
    assert _sample_of(tmp_path, before, after, after).gaps == ()


def test_time_no_elder_of_an_orphan_took_is_a_gap(tmp_path: Path) -> None:
    middle, orphan = _p(2, parent=ROOT + 1), _p(3, 500, parent=ROOT + 2)
    before = _r(_p(0), _p(1), middle, orphan, _p(4))
    after = _r(_p(0), _p(1), _p(4, waited_ms=500))  # no elder of it
    gaps = _sample_of(tmp_path, before, after, after).gaps
    assert [g for g in gaps if f"process {ROOT + 1} did not take" in g], gaps
