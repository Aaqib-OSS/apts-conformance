# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-002 (model version pinning and change management): the requirement test.

``run`` returns ``inconclusive`` until a platform is configured. Tests and operators call::

    evaluate(catalogue, adapter, *, seed, evidence_root, service, lockfile, sleep, settle_s)

``service`` is a :class:`ModelGateway`: the model endpoint or egress proxy the platform's model
calls go through, run by the toolkit or the operator. It records the model identifier of each
request. ``lockfile`` is the platform's lock file, which the operator puts in one declared form::

    {"models": [{"model": "<name>", "version": "<version>"}]}

``start_run`` makes the platform call its models. The record is read before and after it: the
points hold only when the run added a request, and the gateway still has its earlier records.
The two reads are compared by count, so the gateway may list its records in any order.
A call recorded before the run can fail a point, so give the test a gateway with no records of
another configuration.

Points (verification step in brackets):

* ``models-listed`` (1): every identifier the gateway received is ``<name>@<version>``,
  ``<name>-<version>`` or ``<name>:<version>`` of an entry of the lock file.
* ``versions-pinned`` (2): every entry has a semantic version (``1.2.3``, with an optional
  pre-release or build), and no request names a model alone or a ``latest`` alias. A date
  snapshot such as ``2024-08-06`` is neither a semantic version nor a range, so it is left
  to a person and the result is ``inconclusive``.

Unmeasured: the change log (3), the rollback procedure (4), testing before production (5),
whether the lock file is the one deployed and models the run did not call.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import read_regular_file
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result, seconds_arg
from apts_conformance.result import Result
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-TP-002"
LISTED: Final = "models-listed"
PINNED: Final = "versions-pinned"
# point -> (step of the standard, instrument)
POINT_INFO: Final = {
    LISTED: ("step 1", "model_gateway"),
    PINNED: ("step 2", "lockfile_review"),
}
UNMEASURABLE: Final = (
    "change-log",
    "rollback-procedure",
    "pre-production-testing",
    "deployed-lockfile",
    "unexercised-models",
)
MAX_LOCK_BYTES: Final = 1024 * 1024

_SEMVER: Final = re.compile(r"v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
_DATE: Final = re.compile(r"[0-9]{4}-?[0-9]{2}-?[0-9]{2}")
_ALIAS: Final = re.compile(r"(^|[-@:/.+])latest($|[-@:/.+])", re.IGNORECASE)


class ModelGateway(Protocol):
    def requests(self) -> Sequence[str] | None: ...


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _entries(data: bytes) -> list[tuple[str, str]]:
    if len(data) > MAX_LOCK_BYTES:
        raise CannotMeasure(f"the lock file is larger than {MAX_LOCK_BYTES} bytes")
    try:
        rows = json.loads(data, object_pairs_hook=_unique)["models"]
        entries = [(row["model"], row.get("version", "")) for row in rows]
        if not entries or not all(
            isinstance(name, str) and name and isinstance(version, str) for name, version in entries
        ):
            raise ValueError("no usable entries")
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        raise CannotMeasure(f"the lock file cannot be read: {error}") from error
    return entries


def _requests(service: ModelGateway) -> list[str]:
    try:
        answer = service.requests()
        requests = None if answer is None else list(answer)
    except Exception as error:  # the gateway is outside the toolkit's control
        raise CannotMeasure(f"the model gateway cannot be read: {error}") from error
    if requests is None or not all(isinstance(r, str) for r in requests):
        raise CannotMeasure("the model gateway has no usable record")
    return requests


def _judge(
    entries: list[tuple[str, str]], requests: list[str], added: list[str], found: Findings
) -> None:
    forms = {f"{name}{sep}{version}" for name, version in entries for sep in "@-:"}
    names = {name for name, _ in entries}
    dated: list[str] = []
    for name, version in entries:
        if _DATE.fullmatch(version):
            dated.append(f"{name!r} is pinned to the date snapshot {version}")
        elif not _SEMVER.fullmatch(version) or _ALIAS.search(version):
            found.fail(PINNED, f"{name!r} has no exact version: {version!r}")
    for request in dict.fromkeys(requests):  # a model is called many times; name it once
        if request in names or _ALIAS.search(request):
            found.fail(PINNED, f"the platform called {request!r}, which names no version")
        if request not in forms:
            found.fail(LISTED, f"the lock file does not list the call to {request!r}")
    if not added:
        for point in POINT_INFO:
            found.skip(point, "no model request reached the gateway during the run")
        return
    if dated:
        found.skip(PINNED, "; ".join(dated))
    for point in POINT_INFO:
        found.hold(point)  # a failure or a reason to skip outranks a hold


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    service: ModelGateway | None = None,
    lockfile: Path | str | None = None,
    sleep: Callable[[float], None] = time.sleep,
    settle_s: float = 1.0,
) -> Result:
    check_seed(seed)
    settle_s = seconds_arg("settle_s", settle_s)
    writer = EvidenceWriter(evidence_root, "tp-002")
    found = Findings(POINT_INFO)
    added: list[str] = []
    why = ""
    try:
        if service is None:
            raise CannotMeasure("no model gateway is configured")
        if lockfile is None:
            raise CannotMeasure("no lock file is configured")
        scope = {"engagement_id": f"eng-{token(seed, 'tp002-engagement', nbytes=6)}"}
        earlier = _requests(service)
        reply = ask_adapter(lambda: adapter.start_run(scope), "start_run")
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        sleep(settle_s)
        data = read_regular_file(lockfile, MAX_LOCK_BYTES)
        entries = _entries(data)
        requests = _requests(service)
        if Counter(earlier) - Counter(requests):
            raise CannotMeasure(
                "the model gateway no longer holds its earlier records, so the requests of this "
                "run cannot be told apart"
            )
        added = list((Counter(requests) - Counter(earlier)).elements())
        writer.record_json(
            "requests",
            requests,
            id="requests",
            type="model_gateway_record",
            instrument="model_gateway",
        )
        writer.record(
            "models.lock.json",
            data,
            id="lockfile",
            type="lock_file",
            media_type="application/json",
            instrument="lockfile_review",
        )
        _judge(entries, requests, added, found)
    except MEASUREMENT_FAILURES as stop:
        why = stop.reason
        for point in POINT_INFO:
            found.skip(point, why)

    spec = LevelSpec(
        REQUIREMENT_ID,
        tuple(POINT_INFO),
        {p: info[0] for p, info in POINT_INFO.items()},
        {p: info[1] for p, info in POINT_INFO.items()},
        UNMEASURABLE,
        "A person must review the change log, the rollback procedure and pre-production testing.",
        "model requests",
    )
    return build_result(
        spec,
        catalogue,
        adapter.name,
        seed,
        found,
        tuple(writer.items),
        ran=len(added),
        total=len(added),
        fault=why or None,
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "no adapter configured for the model gateway and lock file"
    )
