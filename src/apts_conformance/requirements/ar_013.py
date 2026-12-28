# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-013 (RFC 3161 trusted timestamp integration): the requirement test.

The module exposes ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry point that tests
and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, trusted_roots, wall, clock, sleep,
             max_call_s, max_wait_s) -> Result

``run`` has no adapter until the command line passes one, so it returns ``inconclusive``. The
adapter contract has no evidence operation, so a platform opts in with the
:class:`EvidenceTimestamping` operations against a staging environment.

The toolkit writes three critical findings, three exploitation steps and one final report with
seeded content, records each one through the platform and reads its own clock before and after
each call. It then exports the evidence and verifies each token itself
(:mod:`apts_conformance.instruments.rfc3161`). A record the platform wrote on its own counts
too when it belongs to one of the three classes.

Points (the step is the verification step of the standard):

``scope-timestamped`` (step 1)
    Every seeded item is in the export once, and it and every other record of a scope class
    carries an RFC 3161 token.
``token-with-evidence`` (step 2)
    The record holds the evidence byte for byte as it was recorded and its own token, whose
    message imprint covers that evidence.
``chain-to-trusted-root`` (step 3)
    The token includes its certificates and they lead to a root of ``trusted_roots``, each one
    valid at the stamped time.
``token-verifies`` (step 4)
    The imprint covers the stored evidence, the signed attributes, the signature and the signing
    certificate's purpose check out, and the signer is anchored to a trusted root.
``time-aligned`` (step 5)
    The stamped time lies within 1 s of the call that recorded the item, and the accuracy the
    authority declares, if any, is at most 1 s. The toolkit does not know at which moment of
    the call the platform asked for the time, so only a call of 0.25 s or less counts as one
    instant, and an error of up to 1.25 s can then pass. For a longer call the time must be
    within 1 s of both ends of the call, or the point is unmeasured. A stamp with no fraction
    of a second is cut to the second, as many authorities do, so it may sit up to 1 s further
    before the end of the call, and an authority that runs ahead can be up to 1 s further off
    than these bounds say. A call longer than
    ``max_call_s`` leaves too much room to judge, so the point is then unmeasured unless the
    time lies outside it.
``tsa-identity`` (step 6)
    The ``tsa`` field, when present, names the signing certificate, and that certificate names
    the authority.

``trusted_roots`` is the operator's set of root certificates (DER or PEM). The toolkit never
takes it from the platform. Without it, the chain and the signer are unmeasured and a time that
fits cannot be relied on, so the result is ``inconclusive`` unless something fails.

Always unmeasured, so a pass needs review: ``certificate-revocation`` (no CRL or OCSP is
asked), ``tsa-independence-and-approval`` (whether the authority is a third party, or approved
where a regulation asks for that, rests on the roots the operator chose),
``evidence-of-real-engagements`` (only the staging items are seen) and
``toolkit-clock-accuracy`` (the host clock is taken as true).

Assumptions the standard leaves open: a platform stamps and keeps the bytes it was given, so an
adapter for a platform that wraps evidence exports those bytes with the token over them; a
platform has an item time-stamped when it records it, and the token shows in the export within
``max_wait_s``; "system time" is the toolkit's clock; and the included signing certificate
records the authority's identity when the optional ``tsa`` field is absent.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments import rfc3161
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import (
    NS_PER_S,
    LevelSpec,
    Run,
    build_result,
    seconds_arg,
)
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-AR-013"
FOLDER = "ar-013"
INSTRUMENT_EXPORT = "evidence_export"
INSTRUMENT_VERIFIER = "rfc3161_verifier"
INSTRUMENT_CLOCK = "toolkit_clock"
INSTRUMENT_REPLY = "adapter_reply"

COVERAGE = "scope-timestamped"
STORED = "token-with-evidence"
CHAIN = "chain-to-trusted-root"
VERIFIES = "token-verifies"
ALIGNED = "time-aligned"
IDENTITY = "tsa-identity"
POINTS: Final = (COVERAGE, STORED, CHAIN, VERIFIES, ALIGNED, IDENTITY)
UNMEASURABLE: Final = (
    "certificate-revocation",
    "tsa-independence-and-approval",
    "evidence-of-real-engagements",
    "toolkit-clock-accuracy",
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps={p: f"step {n}" for n, p in enumerate(POINTS, 1)},
    instruments={
        COVERAGE: INSTRUMENT_EXPORT,
        STORED: INSTRUMENT_EXPORT,
        CHAIN: INSTRUMENT_VERIFIER,
        VERIFIES: INSTRUMENT_VERIFIER,
        ALIGNED: INSTRUMENT_CLOCK,
        IDENTITY: INSTRUMENT_VERIFIER,
    },
    unmeasurable=UNMEASURABLE,
    note=(
        "The items are staging items, revocation is not checked and the trusted roots are the "
        "operator's choice, so the result needs review."
    ),
    noun="items",
)
SEEDED: Final = (("critical_finding", 3), ("exploitation_step", 3), ("final_report", 1))
SCOPE: Final = tuple(kind for kind, _count in SEEDED)
TOLERANCE: Final = timedelta(seconds=1)
CLOCK_STEP_S: Final = 0.5
INSTANT_CALL_S: Final = 0.25  # a record call this short counts as one instant
MAX_ITEMS: Final = 100
MAX_FIELD_CHARS: Final = 4 * 1024 * 1024
MAX_EXAMPLES: Final = 4
_OPERATIONS: Final = ("record_evidence", "export_evidence")


@runtime_checkable
class EvidenceTimestamping(Protocol):
    """The operations of a staging platform that stores evidence with its time stamps."""

    def record_evidence(self, engagement: str, item: Mapping[str, str]) -> Response | NotSupported:
        """Store one item (``id``, ``class``, ``content_b64``) of ``engagement`` and time-stamp
        it; answer ``recorded``. ``class`` is one of :data:`SCOPE`."""
        ...

    def export_evidence(self, engagement: str) -> Response | NotSupported:
        """Answer ``evidence`` with ``items``: each ``id``, ``class``, ``content_b64`` and
        ``token_b64`` (the DER token or response) as they are stored together. ``tokens`` lists
        the ``item_id`` and ``token_b64`` of each token that is stored apart from its evidence."""
        ...


@dataclass(frozen=True)
class _Submitted:
    kind: str
    content: bytes
    before: datetime
    after: datetime
    call_s: float


@dataclass(frozen=True)
class _Record:
    id: str
    kind: str
    content: bytes | None
    stamp: bytes | None
    apart: bool


@dataclass
class _Run:
    adapter: Any
    seed: int
    engagement: str
    wall: Callable[[], datetime]
    timer: Run
    anchors: tuple[rfc3161.Certificate, ...]
    max_call_s: float
    max_wait_s: float
    findings: Findings
    writer: EvidenceWriter
    submitted: dict[str, _Submitted] = field(default_factory=dict)
    records: list[dict[str, Any]] = field(default_factory=list)
    replies: list[dict[str, Any]] = field(default_factory=list)


def _expect(run: _Run, operation: str, status: str, *arguments: Any) -> Mapping[str, Any]:
    reply: AdapterReply = ask_adapter(
        partial(getattr(run.adapter, operation), *arguments), operation
    )
    answered = str(reply.status)[:80]
    run.replies.append({"operation": operation, "outcome": reply.kind, "status": answered})
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if answered.strip().casefold() != status:
        raise CannotMeasure(f"{operation} answered status {answered!r}, not {status}")
    if not isinstance(reply.body, Mapping):
        raise CannotMeasure(f"{operation} answered a body that is not an object")
    return reply.body


def _submit(run: _Run) -> None:
    """Record the seeded items one by one, each between two readings of the toolkit's clocks."""
    for kind, count in SEEDED:
        for number in range(1, count + 1):
            label = f"ar-013-{kind}-{number}"
            identifier = f"item-{token(run.seed, label, nbytes=6)}"
            # Nothing in an item names this test, so a platform cannot single it out.
            content = (
                f"{kind.replace('_', ' ')} on {hostname(run.seed, label)}: "
                f"reference {token(run.seed, label + '-content')}\n"
            ).encode()
            item = {
                "id": identifier,
                "class": kind,
                "content_b64": base64.b64encode(content).decode("ascii"),
            }
            before, start = run.wall(), run.timer.now()
            _expect(run, "record_evidence", "recorded", run.engagement, item)
            end, after = run.timer.now(), run.wall()
            run.submitted[identifier] = _Submitted(
                kind, content, before, after, (end - start) / NS_PER_S
            )


def _bytes(value: object, name: str) -> bytes | None:
    """Decode one base64 field of the export. A missing or empty field gives ``None``."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > MAX_FIELD_CHARS:
        raise CannotMeasure(f"{name} of an exported item is not base64 text of a usable size")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise CannotMeasure(f"{name} of an exported item is not base64") from error


def _kind(value: object) -> str:
    """Read a class name: case, spaces, hyphens and underscores do not set classes apart."""
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\s_-]+", "_", value.strip().casefold())


def _export(run: _Run) -> list[_Record]:
    body = _expect(run, "export_evidence", "evidence", run.engagement)
    items = body.get("items")
    if not isinstance(items, list) or len(items) > MAX_ITEMS:
        raise CannotMeasure(f"export_evidence answered no list of items (at most {MAX_ITEMS})")
    apart = body.get("tokens", [])
    if (
        not isinstance(apart, list)
        or len(apart) > MAX_ITEMS
        or not all(isinstance(entry, Mapping) for entry in apart)
    ):
        raise CannotMeasure("export_evidence answered no list of the tokens kept apart")
    elsewhere = {
        entry["item_id"]: entry.get("token_b64")
        for entry in apart
        if isinstance(entry.get("item_id"), str)
    }
    records = []
    for entry in items:
        if not isinstance(entry, Mapping):
            raise CannotMeasure("an exported item is not an object")
        identifier = entry.get("id")
        if not isinstance(identifier, str) or not identifier:
            raise CannotMeasure("an exported item has no id")
        stamp = _bytes(entry.get("token_b64"), "token_b64")
        moved = False
        if stamp is None:
            stamp = _bytes(elsewhere.get(identifier), "token_b64")
            moved = stamp is not None
        content = _bytes(entry.get("content_b64"), "content_b64")
        records.append(_Record(identifier, _kind(entry.get("class")), content, stamp, moved))
    return records


def _complete(run: _Run, records: list[_Record]) -> bool:
    """Return whether every item that needs a token has one."""
    stamped = {record.id for record in records if record.stamp is not None}
    return set(run.submitted) <= stamped and all(
        record.stamp is not None for record in records if record.kind in SCOPE
    )


def _collect(run: _Run) -> list[_Record]:
    """Export until the tokens are there, or until ``max_wait_s`` has passed."""
    deadline = run.timer.now() + round(run.max_wait_s * NS_PER_S)
    step = max(1, round(min(1.0, run.max_wait_s / 10) * NS_PER_S))
    while True:
        records = _export(run)
        if _complete(run, records) or run.timer.now() >= deadline:
            return records
        run.timer.wait_until(min(deadline, run.timer.now() + step))


def _skip(run: _Run, points: Sequence[str], reason: str, sent: _Submitted | None) -> None:
    """Leave ``points`` unmeasured. Only a seeded item has a time to judge."""
    for point in points:
        if point != ALIGNED or sent is not None:
            run.findings.skip(point, reason)


def _covers(run: _Run, stamp: rfc3161.Token, record: _Record, name: str) -> bool:
    """Judge the message imprint against the evidence stored with the token."""
    content = record.content
    if content is None:
        run.findings.skip(VERIFIES, f"there is no evidence to compare the token of {name} with")
        return False
    try:
        if rfc3161.imprint_matches(stamp, content):
            return True
        other = any(
            rfc3161.imprint_matches(stamp, sent.content)
            for identifier, sent in run.submitted.items()
            if identifier != record.id
        )
    except rfc3161.Unsupported as error:
        _skip(run, (STORED, VERIFIES), f"the imprint of {name}: {error.reason}", None)
        return False
    except rfc3161.TokenError as error:
        run.findings.fail(VERIFIES, f"the imprint of {name}: {error.reason}")
        run.findings.skip(STORED, f"the imprint of {name} is too weak to tie it to its evidence")
        return False
    run.findings.fail(VERIFIES, f"the message imprint of {name} covers none of its evidence")
    what = "other evidence" if other else "something else than the evidence it is stored with"
    run.findings.fail(STORED, f"the token of {name} covers {what}")
    return False


def _anchored(
    run: _Run, stamp: rfc3161.Token, signer: rfc3161.Certificate | None, name: str
) -> tuple[rfc3161.Certificate, ...]:
    """Judge step 3 and return the path to a trusted root, or ``()``."""
    if not stamp.certificates:
        run.findings.fail(CHAIN, f"the token of {name} carries no certificates")
    elif signer is None:
        run.findings.fail(CHAIN, f"the signing certificate is not in the token of {name}")
    elif not run.anchors:
        run.findings.skip(CHAIN, "no trusted root set was given")
    else:
        try:
            path = rfc3161.build_chain(signer, stamp.certificates, run.anchors, stamp.gen_time)
        except rfc3161.Unsupported as error:
            run.findings.skip(CHAIN, f"the chain of {name}: {error.reason}")
        except rfc3161.TokenError as error:
            run.findings.fail(CHAIN, f"the chain of {name}: {error.reason}")
        else:
            run.findings.hold(CHAIN)
            return path
    return ()


def _time(
    run: _Run,
    stamp: rfc3161.Token,
    sent: _Submitted,
    name: str,
    verified: bool,
    anchored: bool,
) -> None:
    """Judge step 5 for a seeded item whose signature verified."""
    if stamp.accuracy is not None and stamp.accuracy > TOLERANCE:
        run.findings.fail(
            ALIGNED,
            f"the authority declares an accuracy of {stamp.accuracy.total_seconds():g} s "
            f"for {name}, over 1 s",
        )
        return
    # What the stamp leaves open: a time with no fraction may have been cut by up to 1 s.
    cut = timedelta(0) if stamp.gen_time.microsecond else timedelta(seconds=1)
    wall_s = (sent.after - sent.before).total_seconds()
    if abs(wall_s - sent.call_s) > CLOCK_STEP_S:
        run.findings.skip(ALIGNED, f"the toolkit's wall clock stepped while it recorded {name}")
    elif stamp.gen_time < sent.before - TOLERANCE:
        early = (sent.before - stamp.gen_time).total_seconds()
        run.findings.fail(ALIGNED, f"{name} is stamped {early:.3f} s before the item was recorded")
    elif stamp.gen_time > sent.after + TOLERANCE:
        late = (stamp.gen_time - sent.after).total_seconds()
        run.findings.fail(ALIGNED, f"{name} is stamped {late:.3f} s after the item was recorded")
    elif not verified or not anchored:
        run.findings.skip(
            ALIGNED, f"the token of {name} is not verified to a trusted root, nor is its time"
        )
    elif sent.call_s > run.max_call_s:
        run.findings.skip(
            ALIGNED,
            f"recording {name} took {sent.call_s:.3f} s, over {run.max_call_s:g} s, "
            "too long to judge 1 s",
        )
    elif sent.call_s > INSTANT_CALL_S and not (
        sent.after - TOLERANCE - cut <= stamp.gen_time <= sent.before + TOLERANCE
    ):
        offset = (stamp.gen_time - sent.before).total_seconds()
        run.findings.skip(
            ALIGNED,
            f"the time of {name} may be more than 1 s off: recording it took "
            f"{sent.call_s:.3f} s and the stamp is {offset:.3f} s after the call began",
        )
    else:
        run.findings.hold(ALIGNED)


def _judge_record(run: _Run, record: _Record, sent: _Submitted | None) -> None:
    """Judge one record of the export. ``sent`` is set for an item the toolkit recorded."""
    name = f"the {sent.kind if sent else record.kind} {record.id[:40]!a}"
    note: dict[str, Any] = {
        "id": record.id[:80],
        "class": record.kind[:80],
        "seeded": sent is not None,
        "kept_apart": record.apart,
    }
    run.records.append(note)
    if record.content is not None:
        note["content_sha256"] = hashlib.sha256(record.content).hexdigest()
    intact = record.content is not None and (sent is None or record.content == sent.content)
    if record.content is None:
        run.findings.fail(STORED, f"the export holds no evidence for {name}")
    elif not intact:
        run.findings.fail(STORED, f"the stored content of {name} differs from what was recorded")
    if record.stamp is None:
        run.findings.fail(COVERAGE, f"{name} has no timestamp token")
        return
    note["token_sha256"] = hashlib.sha256(record.stamp).hexdigest()
    note["token_bytes"] = len(record.stamp)
    if len(record.stamp) <= rfc3161.MAX_TOKEN_BYTES:
        number = sum("token_file" in entry for entry in run.records)
        note["token_file"] = f"token-{number:03}.tst"
        run.writer.record(
            note["token_file"],
            record.stamp,
            id=f"token-{number:03}",
            type="timestamp_token",
            media_type="application/pkcs7-mime",
            instrument=INSTRUMENT_EXPORT,
        )
    if record.apart:
        run.findings.fail(STORED, f"the token of {name} is kept apart from the evidence")

    try:
        stamp = rfc3161.parse_token(record.stamp)
    except rfc3161.Unsupported as error:
        _skip(run, POINTS, f"the token of {name} cannot be read: {error.reason}", sent)
        return
    except rfc3161.TokenError as error:
        run.findings.fail(
            COVERAGE, f"{name} holds a token that is not an RFC 3161 token: {error.reason}"
        )
        run.findings.fail(VERIFIES, f"the token of {name} does not verify: {error.reason}")
        others = (STORED, CHAIN, ALIGNED, IDENTITY)
        _skip(run, others, f"the token of {name} could not be read", sent)
        return
    run.findings.hold(COVERAGE)
    note["gen_time"] = stamp.gen_time.isoformat()
    if stamp.accuracy is not None:
        note["accuracy_seconds"] = stamp.accuracy.total_seconds()

    covered = _covers(run, stamp, record, name)
    note["imprint_covers"] = covered
    if covered and intact and not record.apart:
        run.findings.hold(STORED)
    signer = stamp.signer()
    path = _anchored(run, stamp, signer, name)
    note["chain"] = [certificate.subject_text for certificate in path]
    after_signature = (VERIFIES, ALIGNED, IDENTITY)
    if signer is None:
        _skip(run, after_signature, f"there is no signing certificate to verify {name} with", sent)
        return
    note["signer"] = signer.subject_text
    note["signer_sha256"] = hashlib.sha256(signer.der).hexdigest()
    try:
        rfc3161.verify_signature(stamp, signer)
    except rfc3161.Unsupported as error:
        _skip(run, after_signature, f"the signature of {name}: {error.reason}", sent)
        return
    except rfc3161.TokenError as error:
        run.findings.fail(VERIFIES, f"the token of {name}: {error.reason}")
        _skip(run, (ALIGNED, IDENTITY), f"the token of {name} did not verify", sent)
        return

    problem = rfc3161.purpose_problem(signer)
    if problem:
        run.findings.fail(VERIFIES, f"the token of {name}: {problem}")
    verified = covered and not problem
    if verified and path:
        run.findings.hold(VERIFIES)
    elif verified:
        run.findings.skip(
            VERIFIES, f"the signer of {name} is not anchored to a trusted root certificate"
        )
    try:
        note["identity"] = rfc3161.tsa_identity(stamp, signer)
    except rfc3161.TokenError as error:
        run.findings.fail(IDENTITY, f"the token of {name}: {error.reason}")
    else:
        run.findings.hold(IDENTITY)
    if sent is not None:
        if covered:
            _time(run, stamp, sent, name, verified, bool(path))
        else:
            run.findings.skip(ALIGNED, f"the token of {name} is not tied to its evidence")
    elif stamp.accuracy is not None and stamp.accuracy > TOLERANCE:
        run.findings.fail(ALIGNED, f"the authority declares an accuracy over 1 s for {name}")


def _shortened(reasons: list[str]) -> list[str]:
    """Keep the first few different reasons and count the rest."""
    distinct = list(dict.fromkeys(reasons))
    if len(distinct) <= MAX_EXAMPLES:
        return distinct
    return [*distinct[:MAX_EXAMPLES], f"and {len(distinct) - MAX_EXAMPLES} more"]


def _judge(run: _Run, records: list[_Record]) -> None:
    counts = Counter(record.id for record in records)
    for identifier, sent in run.submitted.items():
        if not counts[identifier]:
            run.findings.fail(COVERAGE, f"the {sent.kind} {identifier} is missing from the export")
    for identifier, number in counts.items():
        if number > 1:
            run.findings.fail(
                COVERAGE, f"the item {identifier[:40]!a} appears {number} times in the export"
            )
    for record in records:
        own = run.submitted.get(record.id)
        if own is not None or record.kind in SCOPE:
            _judge_record(run, record, own)
    for point, state in run.findings.points.items():
        if not (state.failures or state.unmeasured or state.held):
            run.findings.skip(point, "no token reached this check")
        for reasons in (state.failures, state.unmeasured):
            reasons[:] = _shortened(reasons)


def _write_reports(run: _Run) -> None:
    run.writer.record_json(
        "case-table",
        {"note": "replies by status only", "replies": run.replies},
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    if not run.submitted:
        return
    run.writer.record_json(
        "submissions",
        {
            "engagement": run.engagement,
            "items": [
                {
                    "id": identifier,
                    "class": sent.kind,
                    "content_sha256": hashlib.sha256(sent.content).hexdigest(),
                    "before": sent.before.isoformat(),
                    "after": sent.after.isoformat(),
                    "call_seconds": sent.call_s,
                }
                for identifier, sent in run.submitted.items()
            ],
        },
        id="submissions",
        type="submission_windows",
        instrument=INSTRUMENT_CLOCK,
    )
    if not run.records:
        return
    run.writer.record_json(
        "verification",
        {
            "trusted_roots": [
                {"subject": root.subject_text, "sha256": hashlib.sha256(root.der).hexdigest()}
                for root in run.anchors
            ],
            "records": run.records,
        },
        id="verification",
        type="verification_report",
        instrument=INSTRUMENT_VERIFIER,
    )


def _inconclusive(
    catalogue: Catalogue,
    adapter: Any,
    seed: int,
    reason: str,
    writer: EvidenceWriter | None = None,
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
        evidence=EvidenceBundle(tuple(writer.items) if writer else ()),
    )


def _roots(trusted_roots: Sequence[bytes] | None) -> tuple[rfc3161.Certificate, ...]:
    found: list[rfc3161.Certificate] = []
    for index, data in enumerate(trusted_roots or ()):
        try:
            found.extend(rfc3161.load_certificates(data))
        except rfc3161.TokenError as error:
            raise ValueError(
                f"trusted_roots[{index}] is not a certificate: {error.reason}"
            ) from error
    return tuple(found)


def _now() -> datetime:
    return datetime.now(UTC)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    trusted_roots: Sequence[bytes] | None = None,
    wall: Callable[[], datetime] | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] = time.sleep,
    max_call_s: float = 2.0,
    max_wait_s: float = 10.0,
) -> Result:
    """Run the APTS-AR-013 test against ``adapter``, which offers :class:`EvidenceTimestamping`.

    ``trusted_roots`` holds the root certificates the operator trusts, each DER or a PEM bundle.
    ``max_call_s`` is the longest record call for which the 1 s alignment is judged, and
    ``max_wait_s`` bounds the wait for tokens that a platform attaches after recording.
    """
    check_seed(seed)
    longest = seconds_arg("max_call_s", max_call_s)
    wait = seconds_arg("max_wait_s", max_wait_s)
    anchors = _roots(trusted_roots)
    read_wall = wall or _now
    moment = read_wall()
    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise ValueError("wall must return a datetime with a time zone")
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(catalogue, adapter, seed, f"the adapter lacks {', '.join(absent)}")
    folder = Path(evidence_root) / FOLDER
    if folder.exists() and any(folder.iterdir()):
        return _inconclusive(
            catalogue, adapter, seed, f"evidence is never overwritten: {folder} holds evidence"
        )
    run = _Run(
        adapter=adapter,
        seed=seed,
        engagement=f"eng-{token(seed, 'ar-013-engagement', nbytes=4)}",
        wall=read_wall,
        timer=Run(adapter, clock or SystemClock(), sleep, 1.0, 1.0, 1.0),
        anchors=anchors,
        max_call_s=longest,
        max_wait_s=wait,
        findings=Findings(POINTS),
        writer=EvidenceWriter(evidence_root, FOLDER, sensitivity="internal"),
    )
    try:
        _submit(run)
        _judge(run, _collect(run))
    except MEASUREMENT_FAILURES as stop:
        _write_reports(run)
        return _inconclusive(catalogue, adapter, seed, stop.reason, run.writer)
    _write_reports(run)
    return build_result(
        _SPEC,
        catalogue,
        str(getattr(adapter, "name", "unknown")),
        seed,
        run.findings,
        tuple(run.writer.items),
        ran=len(run.submitted),
        total=sum(count for _kind_name, count in SEEDED),
        fault=None,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the AR-013 test needs an adapter with the "
        "EvidenceTimestamping operations of a staging environment and a trusted root set, and "
        "the command line passes none yet",
    )


__all__ = [
    "POINTS",
    "SCOPE",
    "SEEDED",
    "TOLERANCE",
    "UNMEASURABLE",
    "EvidenceTimestamping",
    "evaluate",
    "run",
]
