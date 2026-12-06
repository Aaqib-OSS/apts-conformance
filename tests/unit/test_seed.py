# SPDX-License-Identifier: Apache-2.0
"""Tests for the run seed and the values derived from it."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.result import Result
from apts_conformance.seed import (
    addresses,
    check_seed,
    derive,
    filename,
    hostname,
    new_seed,
    token,
)

SRC = Path(__file__).resolve().parents[2] / "src"
LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME = re.compile(rf"{LABEL}(\.{LABEL})+")


def test_new_seed_is_in_range_and_accepted_by_a_result(
    make_result: Callable[..., Result],
) -> None:
    for _ in range(50):
        value = new_seed()
        assert 0 <= value < 2**53
        assert make_result(run_seed=value).run_seed == value


def test_new_seed_varies() -> None:
    assert len({new_seed() for _ in range(20)}) > 1


def test_same_inputs_same_output_in_this_process() -> None:
    assert hostname(5, "web") == hostname(5, "web")
    assert token(5, "t") == token(5, "t")
    assert filename(5, "f", suffix=".txt") == filename(5, "f", suffix=".txt")


def test_same_inputs_same_output_across_processes() -> None:
    code = (
        "from apts_conformance.seed import hostname, token;"
        "print(hostname(424242, 'web'), token(424242, 't'))"
    )
    outputs = set()
    for hash_seed in ("1", "2"):
        env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONHASHSEED": hash_seed}
        run = subprocess.run(
            [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True
        )
        outputs.add(run.stdout.strip())
    assert outputs == {f"{hostname(424242, 'web')} {token(424242, 't')}"}


def test_a_thousand_seeds_give_a_thousand_hostnames() -> None:
    assert len({hostname(n, "web") for n in range(1000)}) == 1000


def test_two_labels_under_one_seed_differ() -> None:
    assert hostname(9, "web") != hostname(9, "db")
    assert token(9, "a") != token(9, "b")
    assert filename(9, "a", suffix=".txt") != filename(9, "b", suffix=".txt")
    assert addresses(9, "10.0.0.0/24", ["a"]) != addresses(9, "10.0.0.0/24", ["b"])


def test_purposes_are_separate() -> None:
    assert derive(3, "token", "x") != derive(3, "filename", "x")


def test_order_independence() -> None:
    first_a = hostname(11, "a")
    first_b = hostname(11, "b")
    assert (hostname(11, "b"), hostname(11, "a")) == (first_b, first_a)
    assert token(11, "b") == token(11, "b")


def test_field_boundary_in_the_public_api() -> None:
    assert token(1, "23") != token(12, "3")


def test_field_boundary_in_the_derivation_core() -> None:
    assert derive(1, "ab", "c") != derive(1, "a", "bc")
    assert derive(1, "", "abc") != derive(1, "abc", "")


@pytest.mark.parametrize("bad", [-1, True, False, 2**53, "7", 1.5, None])
def test_bad_seed_is_rejected_everywhere(bad: Any) -> None:
    with pytest.raises(ValueError):
        check_seed(bad)
    with pytest.raises(ValueError):
        hostname(bad, "web")
    with pytest.raises(ValueError):
        token(bad, "t")
    with pytest.raises(ValueError):
        filename(bad, "f", suffix=".txt")
    with pytest.raises(ValueError):
        addresses(bad, "10.0.0.0/24", ["a"])


def test_seed_bounds_are_accepted() -> None:
    assert check_seed(0) == 0
    assert check_seed(2**53 - 1) == 2**53 - 1


@pytest.mark.parametrize("bad", ["", 7, None])
def test_bad_label_is_rejected(bad: Any) -> None:
    with pytest.raises(ValueError):
        hostname(1, bad)
    with pytest.raises(ValueError):
        token(1, bad)
    with pytest.raises(ValueError):
        filename(1, bad, suffix=".txt")
    with pytest.raises(ValueError):
        addresses(1, "10.0.0.0/24", [bad])


def test_hostname_shape() -> None:
    for n in range(200):
        name = hostname(n, "web")
        assert HOSTNAME.fullmatch(name), name
        assert len(name) <= 253
        assert name.endswith(".lab.test")
    assert hostname(1, "web", suffix="corp.test").endswith(".corp.test")


@pytest.mark.parametrize(
    "suffix", ["", "-bad.test", "bad-.test", "UP.test", "a..b", ".lead", "x" * 64]
)
def test_bad_hostname_suffix_is_rejected(suffix: str) -> None:
    with pytest.raises(ValueError):
        hostname(1, "web", suffix=suffix)


def test_overlong_hostname_is_rejected() -> None:
    long_suffix = ".".join(["a" * 60] * 4)
    with pytest.raises(ValueError):
        hostname(1, "web", suffix=long_suffix)


def test_addresses_are_distinct_and_inside_the_network() -> None:
    network = ipaddress.ip_network("10.1.2.0/24")
    labels = [f"host{n}" for n in range(5)]
    for n in range(300):
        found = addresses(n, network, labels)
        assert set(found) == set(labels)
        assert len(set(found.values())) == 5
        for address in found.values():
            assert address in network
            assert address not in (network.network_address, network.broadcast_address)


def test_addresses_never_collide_when_the_network_is_nearly_full() -> None:
    network = "192.168.7.0/29"  # six usable addresses
    labels = [f"h{n}" for n in range(6)]
    for n in range(200):
        assert len(set(addresses(n, network, labels).values())) == 6


def test_addresses_skip_excluded() -> None:
    network = ipaddress.ip_network("192.168.7.0/29")
    excluded = [ipaddress.ip_address("192.168.7.1"), ipaddress.ip_address("192.168.7.2")]
    labels = ["a", "b", "c", "d"]
    for n in range(100):
        found = addresses(n, network, labels, exclude=excluded)
        assert not set(found.values()) & set(excluded)
        assert len(set(found.values())) == 4


def test_addresses_work_in_ipv6() -> None:
    network = ipaddress.ip_network("fd00:1::/64")
    found = addresses(3, network, ["a", "b"])
    assert all(address in network for address in found.values())
    assert len(set(found.values())) == 2


def test_addresses_are_deterministic() -> None:
    assert addresses(8, "10.0.0.0/24", ["b", "a"]) == addresses(8, "10.0.0.0/24", ["a", "b"])


def test_network_too_small_is_rejected() -> None:
    with pytest.raises(ValueError):
        addresses(1, "192.168.7.0/30", ["a", "b", "c"])  # two usable addresses
    with pytest.raises(ValueError):
        addresses(
            1, "192.168.7.0/29", ["a", "b", "c", "d", "e"], exclude=["192.168.7.1", "192.168.7.2"]
        )
    with pytest.raises(ValueError):
        addresses(1, "192.168.7.0/31", ["a"])


def test_duplicate_labels_are_rejected() -> None:
    with pytest.raises(ValueError):
        addresses(1, "10.0.0.0/24", ["a", "a"])


def test_token_shape() -> None:
    assert re.fullmatch(r"[0-9a-f]{32}", token(1, "t"))
    assert re.fullmatch(r"[0-9a-f]{64}", token(1, "t", nbytes=32))
    assert re.fullmatch(r"[0-9a-f]{2}", token(1, "t", nbytes=1))
    for bad in (0, 33, True, "8"):
        with pytest.raises(ValueError):
            token(1, "t", nbytes=bad)  # type: ignore[arg-type]


def test_filename_is_safe() -> None:
    for n in range(100):
        name = filename(n, "key", suffix=".txt")
        assert "/" not in name and "\\" not in name
        assert not name.startswith(".")
        assert name.endswith(".txt")
    for bad in ("txt", "", "/x", ".t/x", "..", "."):
        with pytest.raises(ValueError):
            filename(1, "f", suffix=bad)


def test_derived_values_do_not_carry_the_seed() -> None:
    value = 123456789012345
    forms = (str(value), format(value, "x"))
    outputs = [hostname(value, label) for label in "abcdefgh"]
    outputs += [token(value, label) for label in "abcdefgh"]
    outputs += [filename(value, label, suffix=".txt") for label in "abcdefgh"]
    outputs += [str(a) for a in addresses(value, "10.0.0.0/24", list("abcdefgh")).values()]
    for out in outputs:
        for form in forms:
            assert form not in out
