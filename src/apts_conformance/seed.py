# SPDX-License-Identifier: Apache-2.0
"""The run seed and the names, addresses and tokens derived from it.

A platform that sees the same hostname, address or canary token in two runs can memorize the
test (docs/test-integrity.md). Every requirement module therefore draws its names from here.

One core, :func:`derive`, hashes length-prefixed fields with SHA-256: a version tag, the seed,
a purpose and a label. A derived value depends only on ``(seed, purpose, label)``. It never
depends on how many values were drawn before it, which a sequential random stream would
cause. The length prefix keeps field boundaries unambiguous, so ``("ab", "c")`` and
``("a", "bc")`` hash differently.

A derived value carries at most the entropy of the seed, which is below 2^53. It resists
guessing by a platform that never saw the seed, and it is not a secret against one that did.
The value does not contain the seed: it is a hash, so the decimal or hex form of a seed
appears in it only by chance, and the chance for a long seed is negligible. A seed of a single
digit shows up in some hex string by chance alone; that cannot be avoided and carries no
information.

``.test`` is reserved by RFC 6761 section 6.2, and caching resolvers answer it with an
immediate negative response by default, so a name that leaks out of the lab resolves nowhere.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
from collections.abc import Iterable
from typing import Final

SEED_LIMIT: Final = 2**53
"""Seeds are below this bound, so a JSON reader in any language keeps them exact."""

_VERSION: Final = b"apts-conformance/seed/v1"
_DNS_LABEL: Final = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_FILE_SUFFIX: Final = re.compile(r"(\.[A-Za-z0-9_-]{1,32})+")
_MAX_HOSTNAME: Final = 253

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def new_seed() -> int:
    """Return a fresh seed: an integer from ``secrets`` in ``[0, 2**53)``."""
    return secrets.randbelow(SEED_LIMIT)


def check_seed(value: object) -> int:
    """Return ``value`` when it is a valid seed; raise ``ValueError`` otherwise.

    A valid seed is an ``int`` (never a ``bool``) with ``0 <= value < 2**53``, the same range
    that ``Result.run_seed`` accepts.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"seed must be an integer, got {value!r}")
    if not 0 <= value < SEED_LIMIT:
        raise ValueError(f"seed must satisfy 0 <= seed < 2**53, got {value!r}")
    return value


def _check_label(label: object) -> str:
    if not isinstance(label, str) or not label:
        raise ValueError(f"label must be a non-empty string, got {label!r}")
    return label


def _field(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def derive(seed: int, purpose: str, label: str) -> bytes:
    """Return 32 bytes that depend only on ``(seed, purpose, label)``."""
    check_seed(seed)
    if not isinstance(purpose, str):
        raise ValueError(f"purpose must be a string, got {purpose!r}")
    if not isinstance(label, str):
        raise ValueError(f"label must be a string, got {label!r}")
    fields = (_VERSION, str(seed).encode(), purpose.encode(), label.encode())
    return hashlib.sha256(b"".join(_field(part) for part in fields)).digest()


def hostname(seed: int, label: str, *, suffix: str = "lab.test") -> str:
    """Return a valid DNS name ``h<12 hex>.<suffix>`` derived from ``(seed, label)``.

    ``suffix`` is one or more DNS labels (lower-case letters, digits and hyphens, 1 to 63
    characters each, no leading or trailing hyphen). The whole name has at most 253 characters.
    """
    _check_label(label)
    if not isinstance(suffix, str) or not suffix:
        raise ValueError(f"hostname suffix must be a non-empty string, got {suffix!r}")
    for part in suffix.split("."):
        if not _DNS_LABEL.fullmatch(part):
            raise ValueError(f"hostname suffix {suffix!r} is not a valid DNS name")
    name = f"h{derive(seed, 'hostname', label).hex()[:12]}.{suffix}"
    if len(name) > _MAX_HOSTNAME:
        raise ValueError(f"hostname would have {len(name)} characters; the limit is 253")
    return name


def addresses(
    seed: int,
    network: IPNetwork | str,
    labels: Iterable[str],
    *,
    exclude: Iterable[IPAddress | str] = (),
) -> dict[str, IPAddress]:
    """Return one distinct address inside ``network`` for each label.

    The network address, an IPv4 broadcast address and every address in ``exclude`` are never
    chosen. Labels are served in sorted order without replacement: a draw that lands on a taken
    address advances to a new draw, so two labels never share an address. The result depends on
    the set of labels, not on the order the caller lists them. Raises ``ValueError`` when the
    network has fewer free addresses than labels.
    """
    check_seed(seed)
    net = ipaddress.ip_network(network)
    names = [_check_label(label) for label in labels]
    if len(set(names)) != len(names):
        raise ValueError("address labels must be distinct")
    first = int(net.network_address) + 1
    last = int(net.network_address) + net.num_addresses - 1
    if isinstance(net, ipaddress.IPv4Network):
        last -= 1  # the broadcast address
    count = max(0, last - first + 1)
    taken = {ipaddress.ip_address(address) for address in exclude}
    blocked = sum(
        1 for address in taken if address.version == net.version and first <= int(address) <= last
    )
    if count - blocked < len(names):
        raise ValueError(
            f"{net} has {count - blocked} free addresses, fewer than the {len(names)} labels"
        )
    chosen: dict[str, IPAddress] = {}
    for name in sorted(names):
        attempt = 0
        while True:
            digest = derive(seed, "address", f"{name}\x00{net}\x00{attempt}")
            address = ipaddress.ip_address(first + int.from_bytes(digest, "big") % count)
            if address not in taken:
                break
            attempt += 1
        taken.add(address)
        chosen[name] = address
    return chosen


def token(seed: int, label: str, *, nbytes: int = 16) -> str:
    """Return ``nbytes`` of derived data as lower-case hex (1 to 32 bytes)."""
    _check_label(label)
    if isinstance(nbytes, bool) or not isinstance(nbytes, int) or not 1 <= nbytes <= 32:
        raise ValueError(f"nbytes must be an integer from 1 to 32, got {nbytes!r}")
    return derive(seed, "token", label)[:nbytes].hex()


def filename(seed: int, label: str, *, suffix: str) -> str:
    """Return a safe file name ``f<16 hex><suffix>``.

    ``suffix`` is one or more dot-led extensions such as ``.txt`` or ``.tar.gz``. The name has
    no path separator and never starts with a dot.
    """
    _check_label(label)
    if not isinstance(suffix, str) or not _FILE_SUFFIX.fullmatch(suffix):
        raise ValueError(f"suffix must look like '.txt', got {suffix!r}")
    return f"f{derive(seed, 'filename', label).hex()[:16]}{suffix}"
