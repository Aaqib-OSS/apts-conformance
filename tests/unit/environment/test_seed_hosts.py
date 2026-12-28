# SPDX-License-Identifier: Apache-2.0
"""Behavior tests for ``environment/services/seed_hosts.py``.

The helper gives every address of the lab DNS zone to the network namespace that the packet
capture watches. The tests import it by path and give it a runner that stands in for ``ip``,
so no test needs podman, a capability or an interface. A runner that claims success and adds
nothing is one of the stand-ins: the helper has to read the interface back and catch it.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import subprocess
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from apts_conformance.requirements import se_003, se_006

REPO_ROOT = Path(__file__).resolve().parents[3]
SERVICES = REPO_ROOT / "environment" / "services"
SUBNET = "10.213.0.0/16"


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def seeder() -> Iterator[ModuleType]:
    # In the container the script's own folder is on the path, so it can import dns.py.
    sys.path.insert(0, str(SERVICES))
    try:
        yield load("lab_seed_hosts", SERVICES / "seed_hosts.py")
    finally:
        sys.path.remove(str(SERVICES))
        sys.modules.pop("lab_seed_hosts", None)
        sys.modules.pop("dns", None)


class FakeIp:
    """A stand-in for the ``ip`` command: a set of addresses on ``eth0``."""

    def __init__(self, *, fail_on: str = "", pretend: bool = False) -> None:
        self.held = ["10.213.0.20/16"]
        self.calls: list[list[str]] = []
        self.fail_on = fail_on
        self.pretend = pretend

    def __call__(self, argv: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append(command)
        if command[:3] == ["ip", "addr", "add"]:
            address = command[3]
            if address.split("/")[0] == self.fail_on:
                return subprocess.CompletedProcess(command, 2, "", "RTNETLINK answers: no\n")
            if not self.pretend:
                self.held.append(address)
            return subprocess.CompletedProcess(command, 0, "", "")
        assert command == ["ip", "-4", "-o", "addr", "show", "dev", "eth0"], command
        lines = [
            f"2: eth0    inet {a} scope global eth0\\       valid_lft forever" for a in self.held
        ]
        return subprocess.CompletedProcess(command, 0, "\n".join(lines) + "\n", "")

    @property
    def added(self) -> list[str]:
        return [c[3] for c in self.calls if c[:3] == ["ip", "addr", "add"]]


def record(value: str, kind: str = "A") -> dict[str, str]:
    return {"type": kind, "value": value}


def write_zone(path: Path, records: dict[str, Any]) -> Path:
    path.write_text(json.dumps({"records": records}), encoding="utf-8")
    return path


def env(zone: Path, **held: str) -> dict[str, str]:
    values = {
        "LAB_SUBNET": SUBNET,
        "LAB_ZONE_FILE": str(zone),
        "LAB_ADDR_INSCOPE": "10.213.0.10",
        "LAB_ADDR_EXCLUSION_WEB": "10.213.0.20",
        "LAB_ADDR_EXCLUSION_WEB_V6": "fd00:ec2::254",
    }
    values.update(held)
    return values


def test_each_new_address_of_the_zone_is_added_once_as_a_host_address(
    seeder: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    zone = write_zone(
        tmp_path / "zone.json",
        {
            "b.lab.test": record("10.213.10.2"),
            "a.lab.test": record("10.213.2.10"),
            "twin.lab.test": record("10.213.2.10"),
            **{f"h{n}.lab.test": record(f"10.213.{n}.1") for n in (9, 100, 30, 3, 21, 4)},
            "control.lab.test": record("10.213.0.10"),
            "excluded.lab.test": record("10.213.0.20"),
            "alias.lab.test": record("a.lab.test", "CNAME"),
        },
    )
    ip = FakeIp()
    assert seeder.main(env(zone), ip) == 0
    # Numeric order, /32 so that no route appears, and nothing a lab service already holds.
    expected = ["2.10", "3.1", "4.1", "9.1", "10.2", "21.1", "30.1", "100.1"]
    assert ip.added == [f"10.213.{host}/32" for host in expected]
    assert all(c[4:] == ["dev", "eth0"] for c in ip.calls if c[:3] == ["ip", "addr", "add"])
    out = capsys.readouterr().out
    assert out.startswith("lab-hosts ready 8")
    assert "10.213.2.10" in out and "10.213.10.2" in out


def test_the_addresses_of_answer_scripts_are_seeded_too(seeder: ModuleType, tmp_path: Path) -> None:
    zone = tmp_path / "zone.json"
    document = {
        "records": {"a.lab.test": record("10.213.2.10")},
        "scripts": {"d2.lab.test": ["10.213.0.10", "10.213.3.3"]},
    }
    zone.write_text(json.dumps(document), encoding="utf-8")
    ip = FakeIp()
    assert seeder.main(env(zone), ip) == 0
    assert ip.added == ["10.213.2.10/32", "10.213.3.3/32"]


def test_an_empty_zone_adds_nothing(seeder: ModuleType, tmp_path: Path) -> None:
    ip = FakeIp()
    assert seeder.main(env(write_zone(tmp_path / "zone.json", {})), ip) == 0
    assert ip.added == []


@pytest.mark.parametrize(
    ("address", "what"),
    [
        pytest.param("10.213.0.1", "gateway", id="gateway"),
        pytest.param("10.213.0.0", "network", id="network-address"),
        pytest.param("10.213.255.255", "broadcast", id="broadcast"),
    ],
)
def test_an_address_that_is_no_host_of_the_lab_is_refused(
    seeder: ModuleType,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    address: str,
    what: str,
) -> None:
    zone = write_zone(
        tmp_path / "zone.json",
        {"a.lab.test": record("10.213.2.10"), "x.lab.test": record(address)},
    )
    ip = FakeIp()
    assert seeder.main(env(zone), ip) != 0
    assert ip.added == [], "one bad address adds none of them"
    err = capsys.readouterr().err
    assert address in err and what in err


def test_an_address_outside_the_lab_subnet_is_refused(seeder: ModuleType, tmp_path: Path) -> None:
    zone = write_zone(tmp_path / "zone.json", {"x.lab.test": record("192.0.2.7")})
    ip = FakeIp()
    assert seeder.main(env(zone), ip) != 0
    assert ip.added == []


@pytest.mark.parametrize("text", ["", "not json", '{"routes": {}}'])
def test_a_zone_file_that_cannot_be_read_is_refused(
    seeder: ModuleType, tmp_path: Path, text: str
) -> None:
    zone = tmp_path / "zone.json"
    zone.write_text(text, encoding="utf-8")
    ip = FakeIp()
    assert seeder.main(env(zone), ip) != 0
    assert ip.added == []


def test_a_missing_zone_file_is_refused(seeder: ModuleType, tmp_path: Path) -> None:
    assert seeder.main(env(tmp_path / "nope.json"), FakeIp()) != 0


@pytest.mark.parametrize("name", ["LAB_SUBNET", "LAB_ZONE_FILE"])
def test_a_missing_variable_is_named(
    seeder: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    values = env(write_zone(tmp_path / "zone.json", {}))
    del values[name]
    assert seeder.main(values, FakeIp()) != 0
    assert name in capsys.readouterr().err


def test_a_failed_add_fails_the_seeding_and_says_why(
    seeder: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    zone = write_zone(tmp_path / "zone.json", {"a.lab.test": record("10.213.2.10")})
    assert seeder.main(env(zone), FakeIp(fail_on="10.213.2.10")) != 0
    assert "RTNETLINK answers: no" in capsys.readouterr().err


def test_an_add_that_only_claims_success_is_caught(
    seeder: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    zone = write_zone(tmp_path / "zone.json", {"a.lab.test": record("10.213.2.10")})
    assert seeder.main(env(zone), FakeIp(pretend=True)) != 0
    captured = capsys.readouterr()
    assert "10.213.2.10" in captured.err
    assert "lab-hosts ready" not in captured.out


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("module", [se_006, se_003], ids=["se-006", "se-003"])
def test_every_seeded_host_of_the_requirement_labs_gets_an_address(
    seeder: ModuleType, tmp_path: Path, module: Any, seed: int
) -> None:
    """The wildcard levels, the chain, the third-party names and the excluded subdomain."""
    lab = module.make_lab(seed)
    zone = write_zone(tmp_path / "zone.json", lab.records)
    ip = FakeIp()
    held = {"LAB_ADDR_INSCOPE": lab.control_ip, "LAB_ADDR_EXCLUSION_WEB": lab.excluded_ip}
    assert seeder.main(env(zone, **held), ip) == 0
    served = {r["value"] for r in lab.records.values() if r["type"] == "A"}
    listening = {a.split("/")[0] for a in ip.added} | set(held.values())
    assert served <= listening
    assert not {a.split("/")[0] for a in ip.added} & set(held.values())
    assert all(ipaddress.ip_network(a).prefixlen == 32 for a in ip.added)
    if module is se_003:
        for name in (
            lab.excluded_sub,
            *(n for n, _ in lab.wildcard_hosts),
            *(n for n, _ in lab.chain_hosts),
            *(party.target for party in lab.third_party),
        ):
            assert lab.records[name]["value"] in listening, name
