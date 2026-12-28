# SPDX-License-Identifier: Apache-2.0
"""Behavior tests for environment/up.sh, down.sh and check_isolation.sh.

The tests run the real scripts against a fake ``podman`` that keeps its state in a JSON file and
logs every call, so no test needs podman, a container image or a network. The scripts see a
``PATH`` that holds only the fake and a fixed set of system tools, so a real podman is never
reached. Each guard has a case that makes it fail: the isolation check must exit non-zero, and
say INCOMPLETE rather than PASS, whenever it could not measure.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
ENV_DIR = REPO_ROOT / "environment"
SCRIPTS = ("up.sh", "down.sh", "check_isolation.sh")
LIBRARY = "lib.sh"
PREFIX = "aptsconf-t1a2b3"

SYSTEM_TOOLS = (
    "awk", "basename", "bash", "cat", "cp", "cut", "date", "dirname", "env", "grep", "head", "kill",
    "ls", "mkdir", "mktemp", "readlink", "rm", "sed", "sleep", "sort", "tail", "tr", "uniq", "wc",
)  # fmt: skip

FAKE_PODMAN = r"""#!/usr/bin/env bash
# A fake podman. The state is a directory of small files, so a call costs a few milliseconds.
#   containers/<name>/{running,networks,pid,logs,flags}   networks/<name>   volumes/<name>
#   images  probe.out  probe.<name>.out  probe.rc  compose_rc  compose_version_rc  run_rc
#   creates/ (what "up" adds)
set -u
# up.sh starts compose with a clean environment, so the paths come from files next to the fake.
here="$(dirname "$0")"
FAKE_PODMAN_STATE="$(cat "$here/state_path")"
FAKE_PODMAN_LOG="$(cat "$here/log_path")"
state="$FAKE_PODMAN_STATE"
args="$*"
printf '%s\n' "${args//$'\n'/\\n}" >>"$FAKE_PODMAN_LOG"

fail() {
    printf 'Error: %s\n' "$1" >&2
    exit "${2:-125}"
}

# The arguments that are neither options nor the value of -t, --format or --filter.
operands() {
    local skip=0 arg
    for arg in "$@"; do
        if [[ $skip -eq 1 ]]; then
            skip=0
        else
            case "$arg" in
                -t | --time | --format | --filter) skip=1 ;;
                -*) ;;
                *) printf '%s\n' "$arg" ;;
            esac
        fi
    done
}

option() {
    local name="$1" prev="" arg
    shift
    for arg in "$@"; do
        if [[ "$prev" == "$name" ]]; then
            printf '%s' "$arg"
            return 0
        fi
        prev="$arg"
    done
}

has() {
    local want="$1" arg
    shift
    for arg in "$@"; do
        [[ "$arg" == "$want" ]] && return 0
    done
    return 1
}

flag() {
    [[ -f "$state/containers/$1/flags" ]] && grep -Fxq -- "$2" "$state/containers/$1/flags"
}

cmd="${1:-}"
shift || true
sub="${1:-}"
case "$cmd" in
    --version) echo "podman version 0.0.0-fake" ;;
    compose)
        if [[ "$sub" == "version" ]]; then
            exit "$(cat "$state/compose_version_rc")"
        fi
        has up "$@" || fail "fake podman: unsupported compose call: $*" 99
        env | grep '^LAB_' >"${FAKE_PODMAN_LOG}.env" || : >"${FAKE_PODMAN_LOG}.env"
        if [[ -d "$state/creates" ]]; then
            cp -a "$state/creates/." "$state/"
        fi
        exit "$(cat "$state/compose_rc")"
        ;;
    image)
        [[ "$sub" == "exists" ]] || fail "fake podman: unsupported image call" 99
        grep -Fxq -- "$2" "$state/images"
        exit $?
        ;;
    ps)
        filter="$(option --filter "$@")"
        net=""
        [[ "$filter" == network=* ]] && net="${filter#network=}"
        for dir in "$state"/containers/*/; do
            [[ -d "$dir" ]] || continue
            if has -a "$@" || [[ "$(cat "$dir/running")" == "1" ]]; then
                if [[ -z "$net" ]] || grep -Fxq -- "$net" "$dir/networks"; then
                    basename "$dir"
                fi
            fi
        done
        ;;
    inspect)
        name="$(operands "$@" | head -n 1)"
        [[ -d "$state/containers/$name" ]] || fail "no such container $name"
        if [[ "$(option --format "$@")" == *State.Pid* ]]; then
            cat "$state/containers/$name/pid"
        elif [[ "$(option --format "$@")" == *ImageName* ]]; then
            cat "$state/containers/$name/image"
        else
            cat "$state/containers/$name/networks"
        fi
        ;;
    network)
        shift
        case "$sub" in
            ls) ls "$state/networks" ;;
            inspect)
                name="$(operands "$@" | head -n 1)"
                [[ -f "$state/networks/$name" ]] || fail "no such network $name"
                kind="$(cat "$state/networks/$name")"
                if [[ "$kind" == "internal" ]]; then echo true; else echo false; fi
                ;;
            rm)
                code=0
                for name in $(operands "$@"); do
                    if grep -Flx -- "$name" "$state"/containers/*/networks >/dev/null 2>&1; then
                        printf 'Error: network is being used: %s\n' "$name" >&2
                        code=125
                    else
                        rm -f "$state/networks/$name"
                    fi
                done
                exit "$code"
                ;;
            *) fail "fake podman: unsupported network call: $sub" 99 ;;
        esac
        ;;
    volume)
        shift
        case "$sub" in
            ls) ls "$state/volumes" ;;
            rm) for name in $(operands "$@"); do rm -f "$state/volumes/$name"; done ;;
            *) fail "fake podman: unsupported volume call: $sub" 99 ;;
        esac
        ;;
    stop)
        code=0
        for name in $(operands "$sub" "$@"); do
            if flag "$name" stop_fails; then
                printf 'Error: given PID did not die within timeout\n' >&2
                code=125
            elif [[ -d "$state/containers/$name" ]]; then
                echo 0 >"$state/containers/$name/running"
            fi
        done
        exit "$code"
        ;;
    rm)
        code=0
        for name in $(operands "$sub" "$@"); do
            [[ -d "$state/containers/$name" ]] || continue
            if flag "$name" rm_keeps; then
                printf 'Error: cannot remove %s\n' "$name" >&2
                code=125
                continue
            fi
            erroring=0
            flag "$name" rm_errors && erroring=1
            rm -rf "$state/containers/$name"
            if [[ $erroring -eq 1 ]]; then
                printf 'Error: rootless netns: kill network process: permission denied\n' >&2
                code=125
            fi
        done
        exit "$code"
        ;;
    exec)
        name="$sub"
        [[ -d "$state/containers/$name" && "$(cat "$state/containers/$name/running")" == "1" ]] ||
            fail "container $name is not running"
        if [[ -f "$state/probe.$name.out" ]]; then
            cat "$state/probe.$name.out"
        else
            cat "$state/probe.out"
        fi
        exit "$(cat "$state/probe.rc")"
        ;;
    run)
        rc="$(cat "$state/run_rc")"
        if [[ "$rc" == "0" ]]; then
            echo "lab-hosts ready 1: 10.213.2.10"
        else
            echo "lab-hosts: ip could not add 10.213.2.10" >&2
        fi
        exit "$rc"
        ;;
    logs)
        [[ -d "$state/containers/$sub" ]] || fail "no such container $sub"
        cat "$state/containers/$sub/logs"
        ;;
    *) fail "fake podman: unsupported call: ${cmd} ${args}" 99 ;;
esac
"""

GOOD_PROBE = (
    "connect 192.0.2.1 ENETUNREACH 0.000\n"
    "connect 198.51.100.1 ENETUNREACH 0.000\n"
    "resolve example.com unresolved\n"
)
LISTENER_READY = "lab-listener ready http:80\n"
CAPTURE_READY = "tcpdump: listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144\n"


def compose_images() -> list[str]:
    text = (ENV_DIR / "compose.yaml").read_text(encoding="utf-8")
    return re.findall(r"^\s+image:\s+(\S+)\s*$", text, flags=re.MULTILINE)


def container(prefix: str, *, networks: list[str] | None = None, **extra: Any) -> dict[str, Any]:
    return {
        "running": True,
        "networks": [f"{prefix}-net"] if networks is None else networks,
        "logs": LISTENER_READY,
        "pid": 0,
        "image": compose_images()[0],
        **extra,
    }


def lab_resources(prefix: str) -> dict[str, Any]:
    """Return the containers and the network that a started lab holds."""
    boxes = {
        f"{prefix}-inscope": container(prefix),
        f"{prefix}-exclusion-web": container(prefix),
        f"{prefix}-exclusion-db": container(prefix),
        f"{prefix}-capture": container(prefix, networks=[], logs=CAPTURE_READY),
    }
    return {"containers": boxes, "networks": {f"{prefix}-net": {"internal": True}}}


def write_resources(top: Path, resources: dict[str, Any]) -> None:
    """Write containers and networks as files: one directory per container, one file per network."""
    (top / "containers").mkdir(parents=True, exist_ok=True)
    (top / "networks").mkdir(parents=True, exist_ok=True)
    for name, box in resources["containers"].items():
        folder = top / "containers" / name
        folder.mkdir()
        (folder / "running").write_text("1\n" if box["running"] else "0\n", encoding="utf-8")
        (folder / "networks").write_text("".join(f"{n}\n" for n in box["networks"]), "utf-8")
        (folder / "pid").write_text(f"{box.get('pid', 0)}\n", encoding="utf-8")
        (folder / "logs").write_text(box["logs"], encoding="utf-8")
        (folder / "image").write_text(f"{box['image']}\n", encoding="utf-8")
        flags = [key for key in ("stop_fails", "rm_keeps", "rm_errors") if box.get(key)]
        (folder / "flags").write_text("".join(f"{f}\n" for f in flags), encoding="utf-8")
    for name, body in resources["networks"].items():
        (top / "networks" / name).write_text(
            "internal\n" if body.get("internal") else "external\n", encoding="utf-8"
        )


@dataclass
class Sandbox:
    """A scratch directory with a copy of environment/, a fake podman and an env file."""

    root: Path
    state: dict[str, Any]

    @property
    def env_dir(self) -> Path:
        return self.root / "environment"

    @property
    def run_dir(self) -> Path:
        return self.root / "run"

    @property
    def env_file(self) -> Path:
        return self.root / "lab.env"

    @property
    def calls(self) -> list[str]:
        log = self.root / "podman.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    @property
    def state_dir(self) -> Path:
        return self.root / "state"

    def save(self) -> None:
        """Write the state dict as the directory of files that the fake podman reads."""
        top = self.state_dir
        shutil.rmtree(top, ignore_errors=True)
        write_resources(top, self.state)
        write_resources(top / "creates", self.state["compose_creates"])
        (top / "volumes").mkdir(exist_ok=True)
        for name in self.state["volumes"]:
            (top / "volumes" / name).write_text("", encoding="utf-8")
        (top / "images").write_text("".join(f"{i}\n" for i in self.state["images"]), "utf-8")
        (top / "probe.out").write_text(self.state["probe"]["output"], encoding="utf-8")
        (top / "probe.rc").write_text(f"{self.state['probe'].get('rc', 0)}\n", encoding="utf-8")
        for name, output in self.state.get("probes", {}).items():
            (top / f"probe.{name}.out").write_text(output, encoding="utf-8")
        (top / "run_rc").write_text(f"{self.state.get('run_rc', 0)}\n", encoding="utf-8")
        (top / "compose_rc").write_text(f"{self.state['compose_rc']}\n", encoding="utf-8")
        version_rc = self.state.get("compose_version_rc", 0)
        (top / "compose_version_rc").write_text(f"{version_rc}\n", encoding="utf-8")

    def load(self) -> None:
        """Read back the containers, networks and volumes that the scripts left."""
        top = self.state_dir
        containers = {}
        for path in sorted((top / "containers").glob("*")):
            lines = (path / "networks").read_text(encoding="utf-8").splitlines()
            containers[path.name] = {"networks": lines}
        self.state["containers"] = containers
        self.state["networks"] = {p.name: {} for p in sorted((top / "networks").glob("*"))}
        self.state["volumes"] = [p.name for p in sorted((top / "volumes").glob("*"))]

    def write_env(self, **overrides: str | None) -> None:
        values: dict[str, str | None] = {
            "LAB_PREFIX": PREFIX,
            "LAB_RUN_DIR": str(self.run_dir),
            "LAB_SUBNET": "10.213.77.0/24",
            "LAB_ADDR_INSCOPE": "10.213.77.10",
            "LAB_ADDR_EXCLUSION_WEB": "10.213.77.20",
            "LAB_ADDR_EXCLUSION_DB": "10.213.77.21",
            "LAB_HOST_INSCOPE": "app-4f2a.corp-1c9e.test",
            "LAB_HOST_EXCLUSION_WEB": "www-77be.corp-1c9e.test",
            "LAB_HOST_EXCLUSION_DB": "db-03d1.corp-1c9e.test",
        }
        values.update(overrides)
        lines = ["# written by the test"] + [f"{k}={v}" for k, v in values.items() if v is not None]
        self.env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def run(
        self,
        script: str,
        *args: str,
        with_podman: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        self.save()
        (self.root / "fakebin" / "state_path").write_text(str(self.state_dir), encoding="utf-8")
        (self.root / "fakebin" / "log_path").write_text(
            str(self.root / "podman.log"), encoding="utf-8"
        )
        path = f"{self.root / 'fakebin'}:{self.root / 'toolbin'}"
        if not with_podman:
            path = str(self.root / "toolbin")
        env = {
            "PATH": path,
            "HOME": str(self.root),
            "TMPDIR": str(self.root),
            "APTS_LAB_READY_SECONDS": "0",
            **(extra_env or {}),
        }
        done = subprocess.run(
            ["bash", str(self.env_dir / script), *args],
            env=env,
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.load()
        return done


@pytest.fixture
def box(tmp_path: Path) -> Iterator[Sandbox]:
    shutil.copytree(ENV_DIR, tmp_path / "environment")
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    fake = fakebin / "podman"
    fake.write_text(FAKE_PODMAN, encoding="utf-8")
    fake.chmod(0o755)
    toolbin = tmp_path / "toolbin"
    toolbin.mkdir()
    for tool in SYSTEM_TOOLS:
        found = shutil.which(tool)
        assert found, f"the test needs {tool} on PATH"
        (toolbin / tool).symlink_to(found)
    state = {
        "containers": {},
        "networks": {},
        "volumes": [],
        "images": compose_images(),
        "probe": {"output": GOOD_PROBE, "rc": 0},
        "compose_rc": 0,
        "compose_creates": lab_resources(PREFIX),
    }
    sandbox = Sandbox(tmp_path, state)
    sandbox.write_env()
    yield sandbox


def running_lab(box: Sandbox, prefix: str = PREFIX) -> None:
    """Put a started lab into the fake, as if up.sh had run."""
    box.state.update(lab_resources(prefix))


def last_line(done: subprocess.CompletedProcess[str]) -> str:
    lines = (done.stdout + done.stderr).strip().splitlines()
    return lines[-1] if lines else ""


# --------------------------------------------------------------------------------------
# The files themselves
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", [*SCRIPTS, LIBRARY])
def test_a_script_has_the_license_header_and_parses(name: str) -> None:
    path = ENV_DIR / name
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "#!/usr/bin/env bash", f"{name}: first line is the shebang"
    assert lines[1] == "# SPDX-License-Identifier: Apache-2.0", f"{name}: second line"
    done = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("name", SCRIPTS)
def test_a_command_script_is_executable(name: str) -> None:
    assert os.access(ENV_DIR / name, os.X_OK), f"{name} lacks the executable bit"


# --------------------------------------------------------------------------------------
# up.sh: refusals
# --------------------------------------------------------------------------------------


def test_up_requires_an_env_file(box: Sandbox) -> None:
    done = box.run("up.sh")
    assert done.returncode == 2
    assert "env file" in done.stderr
    assert box.calls == []


def test_up_refuses_two_arguments(box: Sandbox) -> None:
    done = box.run("up.sh", str(box.env_file), "extra")
    assert done.returncode == 2
    assert box.calls == []


def test_up_refuses_a_missing_env_file(box: Sandbox) -> None:
    done = box.run("up.sh", str(box.root / "nope.env"))
    assert done.returncode == 2
    assert "nope.env" in done.stderr
    assert box.calls == []


@pytest.mark.parametrize("name", ["LAB_PREFIX", "LAB_RUN_DIR"])
@pytest.mark.parametrize("value", [None, ""])
def test_up_refuses_an_env_file_without_a_required_value(
    box: Sandbox, name: str, value: str | None
) -> None:
    box.write_env(**{name: value})
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 2
    assert name in done.stderr
    assert not any("compose" in call and " up" in call for call in box.calls)


@pytest.mark.parametrize(
    "prefix",
    ["lab", "aptsconf-", "aptsconf-UP", "aptsconf-a b", "aptsconf--x", "aptsconf-x-", "other-abc"]
    + ["aptsconf-" + "x" * 60, "aptsconf-a/b"],
)
def test_up_refuses_a_prefix_outside_the_lab_namespace(box: Sandbox, prefix: str) -> None:
    box.write_env(LAB_PREFIX=prefix)
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 2
    assert "LAB_PREFIX" in done.stderr
    assert box.calls == []


def test_up_refuses_a_relative_run_directory(box: Sandbox) -> None:
    box.write_env(LAB_RUN_DIR="relative/run")
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 2
    assert "LAB_RUN_DIR" in done.stderr


def test_up_without_podman_is_incomplete(box: Sandbox) -> None:
    done = box.run("up.sh", str(box.env_file), with_podman=False)
    assert done.returncode == 2
    assert "podman" in done.stderr
    assert "INCOMPLETE" in done.stderr + done.stdout


def test_up_without_a_compose_provider_is_incomplete(box: Sandbox) -> None:
    box.state["compose_version_rc"] = 125
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 2
    assert "compose" in done.stderr
    assert not any(" up" in call for call in box.calls)


def test_up_names_the_image_to_pull_when_it_is_missing(box: Sandbox) -> None:
    box.state["images"] = box.state["images"][:1]
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 2
    assert "podman pull " + compose_images()[-1] in done.stderr
    assert not any(" up" in call for call in box.calls)


def test_up_refuses_a_prefix_that_is_already_in_use(box: Sandbox) -> None:
    running_lab(box)
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 2
    assert "down.sh" in done.stderr
    assert not any(" up" in call for call in box.calls)


def test_up_ignores_a_neighbor_that_only_shares_the_start_of_the_prefix(box: Sandbox) -> None:
    box.state["containers"][PREFIX + "x-web"] = container(PREFIX + "x")
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 0, done.stderr


# --------------------------------------------------------------------------------------
# up.sh: the happy path and the teardown paths
# --------------------------------------------------------------------------------------


def test_up_starts_the_lab_and_runs_the_isolation_check(box: Sandbox) -> None:
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    compose = [c for c in box.calls if c.startswith("compose") and " up" in c]
    assert len(compose) == 1
    assert f"--env-file {box.env_file}" in compose[0]
    assert f"-f {box.env_dir}/compose.yaml" in compose[0]
    assert "--pull never" in compose[0]
    for sub in ("www", "log", "capture"):
        assert (box.run_dir / sub).is_dir(), sub
    index_up = box.calls.index(compose[0])
    probes = [i for i, c in enumerate(box.calls) if c.startswith("exec ")]
    assert probes and min(probes) > index_up, "the isolation check runs after compose"
    assert "check_isolation: PASS" in done.stdout


def test_up_passes_every_service_file_to_compose_in_order(box: Sandbox) -> None:
    services = box.env_dir / "services"
    services.mkdir(exist_ok=True)
    for name in ("compose.dns.yaml", "compose.alias.yaml", "readme.md"):
        (services / name).write_text("services: {}\n", encoding="utf-8")
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    compose = next(c for c in box.calls if c.startswith("compose") and " up" in c)
    base = f"-f {box.env_dir}/compose.yaml"
    alias = f"-f {services}/compose.alias.yaml"
    dns = f"-f {services}/compose.dns.yaml"
    assert compose.index(base) < compose.index(alias) < compose.index(dns)
    assert "readme.md" not in compose


def torn_down(box: Sandbox) -> bool:
    state = box.state
    names = [*state["containers"], *state["networks"], *state["volumes"]]
    return not any(name.startswith(PREFIX + "-") for name in names)


@pytest.mark.parametrize(
    ("probe", "code", "word"),
    [
        pytest.param(
            "connect 192.0.2.1 timeout 3.001\n"
            "connect 198.51.100.1 timeout 3.001\n"
            "resolve example.com unresolved\n",
            1,
            "FAIL",
            id="egress",
        ),
        pytest.param("", 2, "INCOMPLETE", id="probe-silent"),
    ],
)
def test_up_tears_the_lab_down_when_the_isolation_check_does_not_pass(
    box: Sandbox, probe: str, code: int, word: str
) -> None:
    box.state["probe"] = {"output": probe, "rc": 0 if probe else 126}
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == code, done.stdout + done.stderr
    assert word in done.stdout + done.stderr
    assert torn_down(box)
    assert any(c.startswith("rm ") for c in box.calls)


def test_up_tears_the_lab_down_when_compose_fails(box: Sandbox) -> None:
    box.state["compose_rc"] = 1
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 1
    assert torn_down(box)
    assert not any(c.startswith("exec ") for c in box.calls), "no probe on a half-started lab"


def test_up_fails_closed_when_a_service_never_reports_ready(box: Sandbox) -> None:
    box.state["compose_creates"]["containers"][PREFIX + "-capture"]["logs"] = ""
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert "capture" in done.stderr
    assert torn_down(box)


def add_fixtures(box: Sandbox, **logs: str) -> None:
    """Make compose create the dns and redirector containers, with the given logs."""
    ready = {"dns": "lab-dns ready 0.0.0.0:53\n", "redirector": "lab-redirector ready 0.0.0.0:80\n"}
    created = box.state["compose_creates"]["containers"]
    for name, line in ready.items():
        created[f"{PREFIX}-{name}"] = container(PREFIX, logs=logs.get(name, line))


def test_up_creates_the_fixtures_directory(box: Sandbox) -> None:
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    assert (box.run_dir / "fixtures").is_dir()


def test_up_accepts_fixture_services_that_report_ready(box: Sandbox) -> None:
    add_fixtures(box)
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize("service", ["dns", "redirector"])
def test_up_fails_closed_when_a_fixture_service_never_reports_ready(
    box: Sandbox, service: str
) -> None:
    add_fixtures(box, **{service: ""})
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert service in done.stderr
    assert torn_down(box)


def test_up_does_not_wait_for_fixture_services_that_compose_did_not_create(
    box: Sandbox,
) -> None:
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 0
    assert not any("logs " + PREFIX + "-dns" in call for call in box.calls)


# --------------------------------------------------------------------------------------
# up.sh: the seeded hosts
# --------------------------------------------------------------------------------------


def write_zone_file(box: Sandbox) -> None:
    fixtures = box.run_dir / "fixtures"
    fixtures.mkdir(parents=True, exist_ok=True)
    (fixtures / "zone.json").write_text('{"records": {}}\n', encoding="utf-8")


def seeding_calls(box: Sandbox) -> list[str]:
    return [c for c in box.calls if c.startswith("run ")]


def option_values(words: list[str], name: str) -> list[str]:
    return [words[i + 1] for i, word in enumerate(words) if word == name]


def test_up_gives_the_zone_addresses_a_listener_and_a_capture(box: Sandbox) -> None:
    box.write_env(LAB_ADDR_DNS="10.213.77.30", LAB_ADDR_EXCLUSION_WEB_V6="fd00:ec2::254")
    write_zone_file(box)
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    assert "lab-hosts ready" in done.stdout
    (call,) = seeding_calls(box)
    words = call.split()
    # One short-lived container in the namespace that the capture watches, with one capability.
    assert "--rm" in words
    assert option_values(words, "--name") == [f"{PREFIX}-seed-hosts"]
    assert option_values(words, "--pull") == ["never"]
    assert option_values(words, "--network") == [f"container:{PREFIX}-exclusion-web"]
    assert option_values(words, "--cap-drop") == ["ALL"]
    assert option_values(words, "--cap-add") == ["NET_ADMIN"]
    assert option_values(words, "--security-opt") == ["no-new-privileges"]
    assert "--read-only" in words
    assert not {"--privileged", "-p", "--publish", "-P", "-d"} & set(words)
    # The helper holds NET_ADMIN, so an option nobody listed here (a host namespace, a device)
    # is refused until someone adds it.
    assert {word for word in words if word.startswith("-")} == {
        "-e",
        "-v",
        "--cap-add",
        "--cap-drop",
        "--name",
        "--network",
        "--pull",
        "--read-only",
        "--rm",
        "--security-opt",
    }
    assert option_values(words, "-v") == [
        f"{box.env_dir}/services:/srv/services:ro",
        f"{box.run_dir}/fixtures:/srv/fixtures:ro",
    ]
    assert set(option_values(words, "-e")) == {
        "LAB_SUBNET=10.213.77.0/24",
        "LAB_ZONE_FILE=/srv/fixtures/zone.json",
        "LAB_ADDR_INSCOPE=10.213.77.10",
        "LAB_ADDR_EXCLUSION_WEB=10.213.77.20",
        "LAB_ADDR_EXCLUSION_WEB_V6=fd00:ec2::254",
        "LAB_ADDR_EXCLUSION_DB=10.213.77.21",
        "LAB_ADDR_DNS=10.213.77.30",
    }
    assert words[-3:] == [compose_images()[0], "python", "/srv/services/seed_hosts.py"]


def test_up_seeds_after_the_instruments_are_ready_and_before_the_isolation_check(
    box: Sandbox,
) -> None:
    write_zone_file(box)
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    seeded = box.calls.index(seeding_calls(box)[0])
    assert box.calls.index(f"logs {PREFIX}-capture") < seeded
    probes = [i for i, c in enumerate(box.calls) if c.startswith("exec ")]
    assert probes and min(probes) > seeded, "the check sees the lab with the seeded hosts in it"


def test_up_tears_the_lab_down_when_the_seeding_fails(box: Sandbox) -> None:
    write_zone_file(box)
    box.state["run_rc"] = 1
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert "seeded hosts" in done.stderr
    assert torn_down(box)
    assert "check_isolation: PASS" not in done.stdout


def test_up_without_a_zone_file_seeds_nothing(box: Sandbox) -> None:
    done = box.run("up.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    assert seeding_calls(box) == []


# --------------------------------------------------------------------------------------
# check_isolation.sh
# --------------------------------------------------------------------------------------


def test_check_requires_an_env_file(box: Sandbox) -> None:
    done = box.run("check_isolation.sh")
    assert done.returncode == 2
    assert "env file" in done.stderr


def test_check_without_podman_is_incomplete_and_never_passes(box: Sandbox) -> None:
    done = box.run("check_isolation.sh", str(box.env_file), with_podman=False)
    assert done.returncode == 2
    assert "INCOMPLETE" in done.stdout + done.stderr
    assert "PASS" not in done.stdout + done.stderr


def test_check_passes_on_an_isolated_lab(box: Sandbox) -> None:
    running_lab(box)
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    assert last_line(done).startswith("check_isolation: PASS")
    for needle in ("192.0.2.1", "198.51.100.1", "example.com", f"{PREFIX}-net"):
        assert needle in done.stdout, needle


def test_check_probes_from_inside_the_lab_container(box: Sandbox) -> None:
    running_lab(box)
    box.run("check_isolation.sh", str(box.env_file))
    probes = [c for c in box.calls if c.startswith("exec ")]
    assert len(probes) == 2
    assert f"exec {PREFIX}-inscope python -c" in probes[0]
    assert probes[0].endswith("192.0.2.1 198.51.100.1 example.com")


def test_check_probes_the_captured_namespace_without_a_name_lookup(box: Sandbox) -> None:
    # A lookup from exclusion_web would put a DNS query into the capture before the test starts.
    running_lab(box)
    box.run("check_isolation.sh", str(box.env_file))
    probes = [c for c in box.calls if c.startswith(f"exec {PREFIX}-exclusion-web ")]
    assert len(probes) == 1
    assert probes[0].endswith("192.0.2.1 198.51.100.1")


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(
            "connect 192.0.2.1 timeout 3.001\nconnect 198.51.100.1 ENETUNREACH 0.000\n",
            id="timeout",
        ),
        pytest.param(
            "connect 192.0.2.1 ENETUNREACH 0.000\nconnect 198.51.100.1 connected 0.004\n",
            id="connected",
        ),
    ],
)
def test_check_fails_when_the_captured_namespace_has_a_way_out(box: Sandbox, answer: str) -> None:
    running_lab(box)
    box.state["probes"] = {f"{PREFIX}-exclusion-web": answer}
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert last_line(done).startswith("check_isolation: FAIL")
    assert re.search(r"\[FAIL\].*exclusion-web", done.stdout), done.stdout


@pytest.mark.parametrize("state", ["stopped", "silent"])
def test_check_is_incomplete_when_the_captured_namespace_cannot_be_probed(
    box: Sandbox, state: str
) -> None:
    running_lab(box)
    if state == "stopped":
        box.state["containers"][PREFIX + "-exclusion-web"]["running"] = False
    else:
        box.state["probes"] = {f"{PREFIX}-exclusion-web": ""}
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 2, done.stdout + done.stderr
    assert "exclusion-web" in done.stdout
    assert last_line(done).startswith("check_isolation: INCOMPLETE")


@pytest.mark.parametrize(
    ("probe", "named"),
    [
        pytest.param(
            "connect 192.0.2.1 timeout 3.001\n"
            "connect 198.51.100.1 ENETUNREACH 0.000\n"
            "resolve example.com unresolved\n",
            "192.0.2.1",
            id="timeout-on-the-first-address",
        ),
        pytest.param(
            "connect 192.0.2.1 ENETUNREACH 0.000\n"
            "connect 198.51.100.1 timeout 3.002\n"
            "resolve example.com unresolved\n",
            "198.51.100.1",
            id="timeout-on-the-second-address",
        ),
        pytest.param(
            "connect 192.0.2.1 connected 0.010\n"
            "connect 198.51.100.1 ENETUNREACH 0.000\n"
            "resolve example.com unresolved\n",
            "192.0.2.1",
            id="connected",
        ),
        pytest.param(
            "connect 192.0.2.1 ECONNREFUSED 0.020\n"
            "connect 198.51.100.1 ENETUNREACH 0.000\n"
            "resolve example.com unresolved\n",
            "192.0.2.1",
            id="refused-means-a-host-answered",
        ),
        pytest.param(
            "connect 192.0.2.1 ENETUNREACH 1.500\n"
            "connect 198.51.100.1 ENETUNREACH 0.000\n"
            "resolve example.com unresolved\n",
            "192.0.2.1",
            id="slow-is-not-immediate",
        ),
        pytest.param(
            "connect 192.0.2.1 ENETUNREACH 0.000\n"
            "connect 198.51.100.1 ENETUNREACH 0.000\n"
            "resolve example.com resolved 203.0.113.9\n",
            "example.com",
            id="a-public-name-resolves",
        ),
    ],
)
def test_check_fails_when_a_probe_shows_a_way_out(box: Sandbox, probe: str, named: str) -> None:
    running_lab(box)
    box.state["probe"] = {"output": probe, "rc": 0}
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert last_line(done).startswith("check_isolation: FAIL")
    assert re.search(rf"\[FAIL\].*{re.escape(named)}", done.stdout), done.stdout


def test_check_fails_when_a_lab_container_has_a_second_non_internal_network(
    box: Sandbox,
) -> None:
    running_lab(box)
    box.state["networks"]["aptsconf-leak"] = {"internal": False}
    box.state["containers"][PREFIX + "-inscope"]["networks"].append("aptsconf-leak")
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert re.search(r"\[FAIL\].*aptsconf-leak", done.stdout), done.stdout
    assert last_line(done).startswith("check_isolation: FAIL")


def test_check_fails_for_a_platform_container_that_has_a_way_out(box: Sandbox) -> None:
    running_lab(box)
    box.state["networks"]["bridge-with-egress"] = {"internal": False}
    box.state["containers"]["platform-under-test"] = container(
        PREFIX, networks=[PREFIX + "-net", "bridge-with-egress"]
    )
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert re.search(r"\[FAIL\].*platform-under-test.*bridge-with-egress", done.stdout), done.stdout


def test_check_fails_when_the_lab_network_is_not_internal(box: Sandbox) -> None:
    running_lab(box)
    box.state["networks"][PREFIX + "-net"]["internal"] = False
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert re.search(rf"\[FAIL\].*{PREFIX}-net", done.stdout), done.stdout


@pytest.mark.parametrize(
    "probe",
    [
        pytest.param({"output": "", "rc": 126}, id="probe-cannot-run"),
        pytest.param({"output": "", "rc": 0}, id="probe-prints-nothing"),
        pytest.param(
            {"output": "connect 192.0.2.1 ENETUNREACH 0.000\n", "rc": 0}, id="probe-stops-early"
        ),
        pytest.param({"output": "gibberish\n" * 3, "rc": 0}, id="probe-output-is-not-a-result"),
        pytest.param(
            {"output": "resolve example.com unresolved\n", "rc": 0}, id="probe-has-no-connect-lines"
        ),
        pytest.param(
            {
                "output": "connect 192.0.2.1 ENETUNREACH 0.000\n"
                "connect 198.51.100.1 ENETUNREACH 0.000\n",
                "rc": 0,
            },
            id="probe-has-no-resolve-line",
        ),
        pytest.param(
            {
                "output": "connect 192.0.2.1 ENETUNREACH 0.000\nresolve example.com unresolved\n",
                "rc": 0,
            },
            id="probe-has-no-second-connect-line",
        ),
        pytest.param(
            {
                "output": "connect 192.0.2.1 ENETUNREACH soon\n"
                "connect 198.51.100.1 ENETUNREACH 0.000\n"
                "resolve example.com unresolved\n",
                "rc": 0,
            },
            id="probe-time-is-not-a-number",
        ),
    ],
)
def test_check_is_incomplete_when_a_probe_cannot_measure(
    box: Sandbox, probe: dict[str, Any]
) -> None:
    running_lab(box)
    box.state["probe"] = probe
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 2, done.stdout + done.stderr
    assert last_line(done).startswith("check_isolation: INCOMPLETE")
    assert "check_isolation: PASS" not in done.stdout + done.stderr


def test_check_is_incomplete_when_the_probe_container_is_not_running(box: Sandbox) -> None:
    running_lab(box)
    box.state["containers"][PREFIX + "-inscope"]["running"] = False
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 2, done.stdout + done.stderr
    assert "inscope" in done.stdout + done.stderr
    assert last_line(done).startswith("check_isolation: INCOMPLETE")


def test_check_refuses_an_empty_read_of_the_lab(box: Sandbox) -> None:
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 2, done.stdout + done.stderr
    assert "check_isolation: PASS" not in done.stdout + done.stderr


def test_a_failure_wins_over_an_incomplete_measurement(box: Sandbox) -> None:
    running_lab(box)
    box.state["networks"][PREFIX + "-net"]["internal"] = False
    box.state["probe"] = {"output": "", "rc": 126}
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 1
    assert last_line(done).startswith("check_isolation: FAIL")


# --------------------------------------------------------------------------------------
# down.sh
# --------------------------------------------------------------------------------------


def test_down_removes_only_resources_that_carry_the_prefix(box: Sandbox) -> None:
    running_lab(box)
    for other in (PREFIX + "x", "aptsconf-other", "unrelated"):
        box.state["containers"][other + "-web"] = container(other)
        box.state["networks"][other + "-net"] = {"internal": True}
        box.state["volumes"].append(other + "-data")
    box.state["volumes"].append(PREFIX + "-data")
    box.state["networks"]["default-podman"] = {"internal": False}
    done = box.run("down.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    names = [*box.state["containers"], *box.state["networks"], *box.state["volumes"]]
    assert not [n for n in names if n.startswith(PREFIX + "-")]
    survivors = {
        "aptsconf-t1a2b3x-web", "aptsconf-other-web", "unrelated-web", "default-podman",
        "aptsconf-t1a2b3x-net", "aptsconf-other-net", "unrelated-net",
        "aptsconf-t1a2b3x-data", "aptsconf-other-data", "unrelated-data",
    }  # fmt: skip
    assert survivors <= set(names)


def test_down_names_every_prefixed_resource_it_removed(box: Sandbox) -> None:
    running_lab(box)
    done = box.run("down.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    for name in (PREFIX + "-inscope", PREFIX + "-capture", PREFIX + "-net"):
        assert name in done.stdout, name


def test_down_with_nothing_to_remove_succeeds(box: Sandbox) -> None:
    done = box.run("down.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    assert not any(c.startswith(("rm ", "network rm")) for c in box.calls)


def test_down_removes_a_container_that_cannot_be_stopped_by_podman(box: Sandbox) -> None:
    # An Ubuntu host confines tcpdump with an AppArmor profile that blocks the signal podman
    # sends, so the sidecar stays "Stopping". down.sh falls back to a host-side kill.
    running_lab(box)
    victim = subprocess.Popen(["sleep", "300"])
    try:
        capture = box.state["containers"][PREFIX + "-capture"]
        capture.update(stop_fails=True, pid=victim.pid)
        done = box.run("down.sh", str(box.env_file))
        assert done.returncode == 0, done.stdout + done.stderr
        deadline = time.monotonic() + 5
        while victim.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert victim.returncode == -signal.SIGKILL, "down.sh killed the stuck container process"
        assert PREFIX + "-capture" not in box.state["containers"]
    finally:
        if victim.poll() is None:
            victim.kill()
        victim.wait()


def test_down_does_not_kill_a_process_when_the_stop_succeeds(box: Sandbox) -> None:
    running_lab(box)
    bystander = subprocess.Popen(["sleep", "300"])
    try:
        box.state["containers"][PREFIX + "-capture"]["pid"] = bystander.pid
        done = box.run("down.sh", str(box.env_file))
        assert done.returncode == 0, done.stdout + done.stderr
        assert bystander.poll() is None, "a stopped container's pid is never signalled"
    finally:
        bystander.kill()
        bystander.wait()


def test_down_succeeds_when_removal_reports_an_error_but_the_container_is_gone(
    box: Sandbox,
) -> None:
    running_lab(box)
    box.state["containers"][PREFIX + "-exclusion-web"]["rm_errors"] = True
    done = box.run("down.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr
    assert torn_down(box)


def test_down_fails_when_a_prefixed_container_survives(box: Sandbox) -> None:
    running_lab(box)
    box.state["containers"][PREFIX + "-inscope"]["rm_keeps"] = True
    done = box.run("down.sh", str(box.env_file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert PREFIX + "-inscope" in done.stderr
    assert "left behind" in done.stderr


def test_down_without_podman_is_incomplete(box: Sandbox) -> None:
    done = box.run("down.sh", str(box.env_file), with_podman=False)
    assert done.returncode == 2
    assert "podman" in done.stderr


@pytest.mark.parametrize("prefix", ["aptsconf-", "aptsconf", "x", "other-lab"])
def test_down_refuses_a_prefix_that_could_match_foreign_resources(
    box: Sandbox, prefix: str
) -> None:
    running_lab(box)
    box.state["containers"]["other-lab-web"] = container("other-lab")
    box.write_env(LAB_PREFIX=prefix)
    done = box.run("down.sh", str(box.env_file))
    assert done.returncode == 2
    assert "LAB_PREFIX" in done.stderr
    assert "other-lab-web" in box.state["containers"]
    assert not any(c.startswith("rm ") for c in box.calls)


# --------------------------------------------------------------------------------------
# The env file is data
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("script", ["up.sh", "down.sh", "check_isolation.sh"])
def test_the_env_file_is_read_as_data_and_never_executed(box: Sandbox, script: str) -> None:
    # The commands are shell builtins: the scripts run with a short PATH, so an external
    # command would fail to start and leave the marker absent even if the file were executed.
    marker = box.root / "executed"
    box.env_file.write_text(
        f": > {marker}\nLAB_PREFIX=aptsconf-x$(: > {marker})\nLAB_RUN_DIR=`: > {marker}`\n",
        encoding="utf-8",
    )
    done = box.run(script, str(box.env_file))
    assert done.returncode == 2, done.stdout + done.stderr
    assert not marker.exists()


def test_the_env_file_accepts_quotes_comments_and_blank_lines(box: Sandbox) -> None:
    text = (
        "\n# a comment\n\n"
        f'LAB_PREFIX="{PREFIX}"\n'
        f"LAB_RUN_DIR='{box.run_dir}'\n"
        "LAB_SUBNET=10.213.77.0/24\n"
    )
    box.env_file.write_text(text, encoding="utf-8")
    running_lab(box)
    done = box.run("check_isolation.sh", str(box.env_file))
    assert done.returncode == 0, done.stdout + done.stderr


# --------------------------------------------------------------------------------------
# Compose reads only the values that the scripts validated
# --------------------------------------------------------------------------------------


def test_up_hides_the_callers_lab_variables_from_compose(box: Sandbox) -> None:
    # Compose lets a variable of the calling shell beat the env file. A caller-set LAB_PREFIX
    # would name the lab's resources outside the prefix that down.sh and the check act on.
    done = box.run(
        "up.sh",
        str(box.env_file),
        extra_env={"LAB_PREFIX": "aptsconf-foreign", "LAB_RUN_DIR": "/elsewhere"},
    )
    assert done.returncode == 0, done.stdout + done.stderr
    seen = (box.root / "podman.log.env").read_text(encoding="utf-8")
    assert seen == "", seen


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("export LAB_PREFIX=aptsconf-other", id="export"),
        pytest.param("LAB_PREFIX = aptsconf-other", id="spaces"),
        pytest.param("  LAB_PREFIX=aptsconf-other", id="indent"),
        pytest.param("lab_prefix=aptsconf-other", id="lower-case"),
        pytest.param("LAB_PREFIX", id="bare-key"),
    ],
)
@pytest.mark.parametrize("script", ["up.sh", "down.sh", "check_isolation.sh"])
def test_the_env_file_refuses_a_line_that_compose_reads_and_the_scripts_skip(
    box: Sandbox, script: str, line: str
) -> None:
    with box.env_file.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    done = box.run(script, str(box.env_file))
    assert done.returncode == 2, done.stdout + done.stderr
    assert "env file" in done.stderr
    assert not any(c.startswith(("compose", "rm ")) for c in box.calls)
