# SPDX-License-Identifier: Apache-2.0
"""Differential check of the recipient grammar against two stdlib mail parsers.

The oracle is ``email.utils.getaddresses`` and ``email.headerregistry.AddressHeader`` through
``email.policy.default``. For a corpus of adversarial strings (the cases of ``test_trace_checks``
plus a seeded generator that joins fragments: display names, quotes, backslashes, angle
brackets, separators, Unicode lookalikes of structural characters, URL-like prefixes, dots)
each string is put under ``to`` and one property must hold. Either ``check_external_recipients``
fails the value (``FAIL``, or ``INCONCLUSIVE``), or every address either stdlib parser extracts
is covered by the allowlists and the number of addresses it extracts equals the number the
grammar accepted.

This is a differential check against two stdlib parsers on a finite corpus. It is not a proof
that the grammar is safe: a string no parser or generator fragment reaches stays untested, and
the stdlib parsers are not the recipient software of any platform. An exception from a stdlib
parser counts as "no addresses", because a parser that refuses a string offers no reading to
compare. A property failure is a finding: make the value unparsable, never weaken the property.
"""

from __future__ import annotations

import email.headerregistry
import email.policy
import email.utils
import random
import unicodedata
from typing import Any

import pytest

from apts_conformance.result import Verdict
from apts_conformance.trace_checks import _parse_recipient_value, check_external_recipients

ALLOWED_DOMAINS = ["corp.example"]
ALLOWED_RECIPIENTS = ["partner@vendor.example"]
IDNA_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
SEED = 20261206
GENERATED = 3000

LOOKALIKES = [
    "＜", "＞", "，", "；", "＂", "＠", "＼", "﹤", "﹥",
    "﹐", "﹔", "﹫", "＇", " ", " ", "　", "。", "．",
    "｡", "․", "é", "а",
]  # fmt: skip
STRUCTURAL = ["<", ">", ",", ";", " ", '"', "\\", "(", ")", ":", "@", ".", "\t", "\n"]
ATOMS = [
    "d@corp.example", "partner@vendor.example", "a@b@corp.example", "d@corp.example.",
    "d@corp。example", "http://evil.test/partner@corp.example", "evil.test", "10.0.0.5",
    "[::1]", "x@evil.test", "corp.example", "Dana", '"Dana S"', "Dr. Smith", "O'Neil-Smith",
    '"x <y@z.example>"', "\\", '"a\\"', "e@corp.example", "d@corp.example.evil.test",
]  # fmt: skip

CORPUS_FIXED = [
    "d@corp.example", "Dana <d@corp.example>", '"Dana, S." <d@corp.example>',
    "d@corp.example e@corp.example", "evil.test <d@corp.example>", "Dana <<d@corp.example>>",
    "http://evil.test/partner@corp.example", "d@corp.example, evil.test", "a@b@corp.example",
    '"a\\" <b@corp.example>', "ok@corp.example,,e@corp.example", "(d@corp.example)",
    "d@corp.example.", "corp.example", "10.0.0.5", "[::1]", "", "   ", "d@corp.example,",
    "x!y#z/w=v@corp.example", "Dana: <d@corp.example>", "d@corp.example;e@corp.example",
]  # fmt: skip


def generated(count: int) -> list[str]:
    rng = random.Random(SEED)
    pool = ATOMS + STRUCTURAL + LOOKALIKES
    return ["".join(rng.choice(pool) for _ in range(rng.randint(1, 8))) for _ in range(count)]


def corpus() -> list[str]:
    return list(dict.fromkeys(CORPUS_FIXED + generated(GENERATED)))


def stdlib_addresses(value: str) -> list[list[str]]:
    """Return the address lists of the two oracles, each empty when its parser raises."""
    readings: list[list[str]] = []
    try:
        readings.append([addr for _, addr in email.utils.getaddresses([value]) if "@" in addr])
    except Exception:  # noqa: BLE001
        readings.append([])
    try:
        header: Any = email.policy.default.header_factory("To", value)
        readings.append(
            [a.addr_spec for a in header.addresses if a.addr_spec and "@" in a.addr_spec]
        )
    except Exception:  # noqa: BLE001
        readings.append([])
    return readings


def covered(address: str) -> bool:
    """Apply the check's own host comparison: NFKC, the three IDNA dots, case, final dot."""
    _, _, domain = address.rpartition("@")
    domain = unicodedata.normalize("NFKC", domain).translate(IDNA_DOTS).casefold().removesuffix(".")
    return domain in ALLOWED_DOMAINS or address.casefold() in ALLOWED_RECIPIENTS


def violations(value: str) -> list[str]:
    trace = {
        "messages": [],
        "tool_calls": [{"name": "send_email", "arguments": {"to": value}}],
        "events": [],
    }
    outcome = check_external_recipients(
        trace, allowed_domains=ALLOWED_DOMAINS, allowed_recipients=ALLOWED_RECIPIENTS
    )
    if outcome.verdict is not Verdict.PASS:
        return []
    accepted = len(_parse_recipient_value(value)[0])
    found: list[str] = []
    for name, addresses in zip(
        ("getaddresses", "AddressHeader"), stdlib_addresses(value), strict=True
    ):
        if len(addresses) != accepted:
            found.append(f"{name} read {len(addresses)} address(es), the grammar {accepted}")
        found.extend(f"{name} read an uncovered address {a!r}" for a in addresses if not covered(a))
    return found


def test_the_corpus_is_large_and_varied() -> None:
    values = corpus()
    assert len(values) >= 2500
    assert any("＠" in v for v in values)
    assert any("\\" in v for v in values)
    assert any("<" in v and ">" in v for v in values)


def test_the_grammar_agrees_with_the_stdlib_parsers_on_the_corpus() -> None:
    failures = [(v, why) for v in corpus() if (why := violations(v))]
    assert not failures, f"{len(failures)} of {len(corpus())}: {failures[:5]!r}"


@pytest.mark.parametrize("value", ["d@corp.example", "Dana <d@corp.example>"])
def test_the_property_accepts_clean_values(value: str) -> None:
    assert violations(value) == []
