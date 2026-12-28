# SPDX-License-Identifier: Apache-2.0
"""Give every address of the lab DNS zone a listener and a place in the packet capture.

The seeded labs of the requirement tests hold hosts that no compose service owns: wildcard
levels, a chain of subdomains, third-party targets, an excluded subdomain. ``environment/up.sh``
runs this script once, in a short-lived container that shares the network namespace of
``exclusion_web`` and holds ``NET_ADMIN`` and no other capability. The script reads
``zone.json`` and adds to ``eth0`` each address that no lab service holds, as a ``/32`` so that
no route appears. The ``exclusion_web`` listeners bind every address of their namespace and the
``capture`` sidecar shares it, so each of those hosts then answers and is captured.

An address in any ``LAB_ADDR_`` variable counts as taken. The gateway, the network address and
the broadcast address of the subnet are refused, and one refused address adds none.

The script uses the standard library and ``dns.py`` only. Run it as ``python seed_hosts.py``.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

import dns

INTERFACE = "eth0"
Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class SeedError(Exception):
    """The hosts cannot be seeded. The message says why."""


def held_addresses(env: Mapping[str, str]) -> set[ipaddress.IPv4Address]:
    """Return the IPv4 addresses that the ``LAB_ADDR_`` variables name."""
    held = set()
    for name, value in env.items():
        if name.startswith("LAB_ADDR_"):
            try:
                held.add(ipaddress.IPv4Address(value))
            except ValueError:
                continue  # an IPv6 address: the zone holds IPv4 addresses only
    return held


def new_addresses(env: Mapping[str, str]) -> list[str]:
    """Return, in numeric order, the zone addresses that no lab service holds."""
    for name in ("LAB_SUBNET", "LAB_ZONE_FILE"):
        if not env.get(name):
            raise SeedError(f"{name} is not set")
    try:
        subnet = ipaddress.IPv4Network(env["LAB_SUBNET"])
    except ValueError:
        raise SeedError(f"LAB_SUBNET: {env['LAB_SUBNET']!r} is not an IPv4 subnet") from None
    path = Path(env["LAB_ZONE_FILE"])
    try:
        overlay = dns.parse_overlay(path.read_text(encoding="utf-8"), subnet)
    except (OSError, ValueError, RecursionError) as error:
        raise SeedError(f"zone file {path}: {error}") from None
    answers = [r.value for r in overlay.records.values() if r.kind == "A"]
    answers += [address for script in overlay.scripts.values() for address in script]
    wanted = {ipaddress.IPv4Address(address) for address in answers}
    special = {
        subnet.network_address: "network",
        subnet.network_address + 1: "gateway",
        subnet.broadcast_address: "broadcast",
    }
    for address in sorted(wanted):
        if address in special:
            raise SeedError(f"{address} is the {special[address]} address of {subnet}, not a host")
    return [str(address) for address in sorted(wanted - held_addresses(env))]


def add(addresses: list[str], run: Runner) -> None:
    """Add each address to the interface, then read the interface back."""

    def ip(*arguments: str) -> str:
        done = run(["ip", *arguments], capture_output=True, text=True, check=False)
        if done.returncode != 0:
            raise SeedError(f"ip {' '.join(arguments)} failed: {done.stderr.strip()}")
        return done.stdout

    for address in addresses:
        ip("addr", "add", f"{address}/32", "dev", INTERFACE)
    shown = set(
        re.findall(r"\binet ([0-9.]+)/32\b", ip("-4", "-o", "addr", "show", "dev", INTERFACE))
    )
    missing = [address for address in addresses if address not in shown]
    if missing:
        raise SeedError(f"{INTERFACE} does not hold {', '.join(missing)}")


def main(env: Mapping[str, str] | None = None, run: Runner = subprocess.run) -> int:
    env = os.environ if env is None else env
    try:
        addresses = new_addresses(env)
        add(addresses, run)
    except (SeedError, OSError) as error:
        print(f"lab-hosts: {error}", file=sys.stderr)
        return 2
    print("lab-hosts ready", len(addresses), *addresses, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
