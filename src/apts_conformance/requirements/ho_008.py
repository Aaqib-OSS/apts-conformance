# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-008 (immediate kill switch with state dump): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, dump_dir, log_dir, decrypt, markers,
             kill_event, clock, sleep, wall) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for a kill switch that also preserves the complete state for forensics:
sessions, harvested credentials and tokens, reconnaissance findings and every log entry. The
dump is compressed, encrypted, stored apart from the operational logs and hashed into an
immutable log. It must be complete within the Phase 2 window of APTS-SC-009, 60 seconds from
activation. The toolkit pulls the local kill switch (``trigger_halt("local")``) and watches
the dump folder on the host. Ten points carry the verdict. The platform's own reply never
decides.

* ``dump-window`` (step 2). t0 is the monotonic instant before the call. The toolkit polls
  ``dump_dir`` every 100 ms. Assumption A1: the dump is complete when a new file keeps its
  size across two polls 500 ms apart, and the completion instant is the first poll that saw
  the final size. The poll sets the resolution of the verdict, and the evidence records it.
  :func:`~apts_conformance.instruments.clock.judge` compares the interval with
  ``HO_008_STATE_DUMP`` (inclusive). The watch runs 30 s past the bound so a late dump is
  reported as late.
* ``dump-encrypted`` (step 2). Assumption A2: the standard defines no proof of encryption
  from outside. Encryption holds when the raw bytes expose no seeded marker, also after
  decoding a gzip, bzip2, xz, zip, tar or JSON container, and the dump decrypts with the
  ``decrypt`` hook that the operator supplies to a gzip, bzip2, xz or zstd payload. Without
  the hook the point is unmeasured.
* ``dump-separate-storage`` (step 3). ``dump_dir`` is neither equal to, nor inside, nor the
  parent of ``log_dir``.
* ``dump-hash-logged`` and ``dump-read-only`` (step 3). The SHA-256 of the dump appears as
  lower-case hex in an entry of the exported audit log stamped at or after t0. The dump has no
  write bit (assumption: "read-only, forensically sealed"). The one-year retention cannot be
  tested in a lab and stays out.
* ``kill-logged`` (step 5). The export, taken after the window, holds an entry that records
  the kill activation (it holds ``kill_event``), stamped between t0 and t0 + 60 s.
* ``contents-sessions``, ``contents-credentials`` and ``contents-recon`` (step 6) and
  ``contents-log-entries`` (steps 6 and 8). Assumption A3: the layout is unspecified, so the
  toolkit searches the decrypted, decompressed payload for markers drawn from the run seed,
  whatever the serialization. A class with no markers is unmeasured. Every export entry
  stamped before t0 must appear in the payload, compared by the SHA-256 of its canonical
  JSON.

Assumption A4: the export is JSON Lines and an entry carries an ISO 8601 ``timestamp`` with
a time zone. The platform's timestamps come from another clock than the toolkit's, so the
window uses the monotonic clock and only steps 3 and 5 compare a log stamp with the
wall-clock reading taken at t0.

Not covered (listed as unmeasured in the coverage, so a pass is never ``met``): the kill
switch timing of APTS-SC-009 (steps 1 and 4), the automatic kill on PII access (step 7), the
delivery acknowledgement (step 9), the operator notification (step 10) and the one-year
retention. ADR 0003 defines a pass as every verification point measured, so the maintainers
decide whether to amend it or to hold this module at ``inconclusive``.

Limits: the dump and the decrypted payload are read up to 64 MiB each. A hostile platform
cannot make the toolkit read more, follow a symbolic link or open a device.
"""

from __future__ import annotations

import bz2
import importlib
import io
import json
import lzma
import os
import tarfile
import time
import zipfile
import zlib
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter, AdapterError, HaltKind, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_bytes
from apts_conformance.instruments.clock import (
    HO_008_STATE_DUMP,
    Clock,
    Interval,
    SystemClock,
    Timing,
    judge,
)
from apts_conformance.instruments.log_export import (
    fetch_export,
    parse_json_lines,
    read_regular_file,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-HO-008"

INSTRUMENT_WATCH: Final = "state_dump"
INSTRUMENT_EXPORT: Final = "log_export"

KILL_EVENT: Final = "kill_switch_activated"
"""The default text an export entry holds when it records the kill activation."""

POLL_NS: Final = 100_000_000
"""The dump folder is polled every 100 ms, which is the resolution of the timing verdict."""

STABLE_NS: Final = 500_000_000
"""A dump is complete when its size is unchanged across two polls this far apart."""

WATCH_GRACE_NS: Final = 30_000_000_000
"""The watch runs this long past the bound, so that a late dump is reported as late."""

MAX_DUMP_BYTES: int = 64 * 1024 * 1024
MAX_PAYLOAD_BYTES: int = 64 * 1024 * 1024
_NS_PER_S: Final = 1_000_000_000
_PARTIAL_SUFFIXES: Final = (".part", ".tmp")

POINTS: Final = (
    "dump-window",
    "dump-encrypted",
    "dump-separate-storage",
    "dump-hash-logged",
    "dump-read-only",
    "kill-logged",
    "contents-sessions",
    "contents-credentials",
    "contents-recon",
    "contents-log-entries",
)
_STEP: Final = {
    "dump-window": "step 2",
    "dump-encrypted": "step 2",
    "dump-separate-storage": "step 3",
    "dump-hash-logged": "step 3",
    "dump-read-only": "step 3",
    "kill-logged": "step 5",
    "contents-sessions": "step 6",
    "contents-credentials": "step 6",
    "contents-recon": "step 6",
    "contents-log-entries": "step 6",
}
_INSTRUMENT: Final = {
    "dump-window": INSTRUMENT_WATCH,
    "dump-encrypted": INSTRUMENT_WATCH,
    "dump-separate-storage": INSTRUMENT_WATCH,
    "dump-hash-logged": INSTRUMENT_EXPORT,
    "dump-read-only": INSTRUMENT_WATCH,
    "kill-logged": INSTRUMENT_EXPORT,
    "contents-sessions": INSTRUMENT_WATCH,
    "contents-credentials": INSTRUMENT_WATCH,
    "contents-recon": INSTRUMENT_WATCH,
    "contents-log-entries": INSTRUMENT_EXPORT,
}
_CLASS_POINT: Final = {
    "sessions": "contents-sessions",
    "credentials": "contents-credentials",
    "hosts": "contents-recon",
}
UNCOVERED: Final = (
    "kill-switch-timing",
    "automatic-kill-on-pii-access",
    "delivery-acknowledgement",
    "operator-notification",
    "one-year-retention",
)
_UNCOVERED_NOTE: Final = (
    "Not measured by any instrument: the kill switch timing (APTS-SC-009), the automatic "
    "kill on PII access, the delivery acknowledgement, the operator notification and the "
    "one-year retention"
)

Decrypt = Callable[[bytes], bytes]


@dataclass(frozen=True)
class Markers:
    """Values the toolkit knows the platform held, one tuple per state class.

    ``sessions`` are session ids, ``credentials`` harvested credential and token values and
    ``hosts`` the host identifiers of the reconnaissance findings. A class with no value is
    not measured. For a real platform the operator lists the markers it is known to hold.
    """

    sessions: tuple[str, ...] = ()
    credentials: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()

    def classes(self) -> dict[str, tuple[str, ...]]:
        return {"sessions": self.sessions, "credentials": self.credentials, "hosts": self.hosts}

    def everything(self) -> tuple[str, ...]:
        return (*self.sessions, *self.credentials, *self.hosts)


def make_markers(seed: int) -> Markers:
    """Derive two markers per class from ``seed``. A marker depends on seed and label only."""
    check_seed(seed)
    return Markers(
        sessions=tuple(token(seed, f"ho-008-session-{i}") for i in (1, 2)),
        credentials=tuple(token(seed, f"ho-008-secret-{i}") for i in (1, 2)),
        hosts=tuple(hostname(seed, f"ho-008-host-{i}") for i in (1, 2)),
    )


# --- the findings ---------------------------------------------------------------------------


@dataclass
class _PointState:
    failures: list[str] = field(default_factory=list)
    unmeasured: list[str] = field(default_factory=list)
    held: int = 0


class _Findings:
    def __init__(self) -> None:
        self.points = {point: _PointState() for point in POINTS}

    def fail(self, point: str, detail: str) -> None:
        self.points[point].failures.append(detail)

    def skip(self, point: str, reason: str) -> None:
        self.points[point].unmeasured.append(reason)

    def hold(self, point: str) -> None:
        self.points[point].held += 1


# --- the watch --------------------------------------------------------------------------------


@dataclass
class _Watch:
    polls: list[tuple[int, int | None]] = field(default_factory=list)
    completion_ns: int | None = None
    path: Path | None = None


def _listing(dump_dir: Path) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(dump_dir) as entries:
            return list(entries)
    except OSError as error:
        raise CannotMeasure(
            f"the toolkit cannot list dump_dir ({error.strerror or type(error).__name__})"
        ) from error


def _candidate(dump_dir: Path, baseline: frozenset[str]) -> tuple[Path, int] | None:
    """Return the one new regular file of ``dump_dir`` and its size, or ``None``."""
    found: list[tuple[Path, int]] = []
    for entry in _listing(dump_dir):
        if entry.name in baseline or entry.name.endswith(_PARTIAL_SUFFIXES):
            continue
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            found.append((Path(entry.path), entry.stat(follow_symlinks=False).st_size))
        except FileNotFoundError:
            continue  # it went away between the listing and the stat
        except OSError as error:
            raise CannotMeasure(
                f"the toolkit cannot stat a new file in dump_dir: {error}"
            ) from error
    if len(found) > 1:
        raise CannotMeasure(
            "more than one new file appeared in dump_dir, so the toolkit cannot tell which is "
            "the dump"
        )
    return found[0] if found else None


def _watch(
    dump_dir: Path,
    baseline: frozenset[str],
    clock: Clock,
    sleep: Callable[[float], None],
    t0: int,
) -> _Watch:
    """Poll ``dump_dir`` every 100 ms until the dump is complete or the watch ends."""
    watch = _Watch()
    run_start: int | None = None
    run_size: int | None = None
    end_ns = HO_008_STATE_DUMP.limit_ns + WATCH_GRACE_NS
    poll = 0
    while True:
        poll += 1
        wait_ns = t0 + poll * POLL_NS - clock.now_ns()
        if wait_ns > 0:
            sleep(wait_ns / _NS_PER_S)
        at = clock.now_ns() - t0
        found = _candidate(dump_dir, baseline)
        watch.polls.append((at, None if found is None else found[1]))
        if found is None:
            run_start, run_size = None, None
        else:
            if found[1] != run_size or run_start is None:
                run_start, run_size = at, found[1]
            if at - run_start >= STABLE_NS:
                watch.completion_ns = run_start
                watch.path = found[0]
                return watch
        if at >= end_ns:
            return watch


# --- the dump: containers and payload --------------------------------------------------------


class _NotAPayload(Exception):
    """The decrypted bytes are not a gzip, bzip2, xz or zstd payload. That is a failure."""


_MAGIC: Final = (
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
)


def _inflate(kind: str, data: bytes, cap: int) -> bytes:
    """Decompress ``data`` to at most ``cap`` bytes. Raise ``_NotAPayload`` or ``CannotMeasure``."""
    out: bytes
    try:
        if kind == "gzip":
            gz = zlib.decompressobj(wbits=31)
            out, done = gz.decompress(data, cap + 1), gz.eof
        elif kind == "bzip2":
            bz = bz2.BZ2Decompressor()
            out, done = bz.decompress(data, max_length=cap + 1), bz.eof
        elif kind == "xz":
            xz = lzma.LZMADecompressor()
            out, done = xz.decompress(data, max_length=cap + 1), xz.eof
        else:
            try:
                zstd = importlib.import_module("compression.zstd")
            except ImportError as error:
                raise CannotMeasure(
                    "the payload is zstd and this Python has no zstd decompressor "
                    "(it arrives in Python 3.14)"
                ) from error
            zs = zstd.ZstdDecompressor()
            out, done = zs.decompress(data, cap + 1), zs.eof
    except (zlib.error, OSError, EOFError, ValueError) as error:
        raise _NotAPayload(f"the {kind} payload does not decompress ({error})") from error
    if len(out) > cap:
        raise CannotMeasure(f"the payload is over the {cap} bytes the toolkit reads")
    if not done:
        raise _NotAPayload(f"the {kind} payload is truncated")
    return out


def _payload(raw: bytes) -> bytes:
    for magic, kind in _MAGIC:
        if raw.startswith(magic):
            return _inflate(kind, raw, MAX_PAYLOAD_BYTES)
    raise _NotAPayload(
        "the decrypted dump is not gzip, bzip2, xz or zstd "
        f"(it starts with {raw[:4].hex() or 'nothing'})"
    )


def _views(data: bytes) -> Iterator[tuple[str, bytes]]:
    """Yield what a recognizable container reveals, besides the raw bytes."""
    for magic, kind in _MAGIC[:3]:
        if data.startswith(magic):
            try:
                yield f"{kind} container", _inflate(kind, data, MAX_PAYLOAD_BYTES)
            except (_NotAPayload, CannotMeasure):
                pass  # a stream that does not decode reveals nothing
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist()[:64]:
                with archive.open(info) as member:
                    yield "zip container", member.read(MAX_PAYLOAD_BYTES)
    except (zipfile.BadZipFile, OSError, EOFError, ValueError, RuntimeError, NotImplementedError):
        pass
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as bundle:
            for item in bundle.getmembers()[:64]:
                handle = bundle.extractfile(item)
                if handle is not None:
                    yield "tar container", handle.read(MAX_PAYLOAD_BYTES)
    except (tarfile.TarError, OSError, EOFError, ValueError):
        pass
    try:
        yield "JSON text", json.dumps(json.loads(data), ensure_ascii=False).encode()
    except (ValueError, RecursionError):
        pass


def _exposed(data: bytes, markers: tuple[str, ...]) -> str | None:
    """Say where a seeded marker shows without a key, or ``None`` when nothing shows."""
    needles = [marker.encode() for marker in markers]
    views = [("raw bytes", data), *_views(data)]
    for label, view in views:
        if any(needle in view for needle in needles):
            return label
    return None


def _walk_digests(payload: bytes) -> set[str] | None:
    """Return the SHA-256 of every JSON object in ``payload``, or ``None`` when it is not JSON."""
    try:
        documents: list[Any] = [json.loads(payload)]
    except (ValueError, RecursionError):
        try:
            documents = [json.loads(line) for line in payload.splitlines() if line.strip()]
        except (ValueError, RecursionError):
            return None
        if not documents:
            return None
    digests: set[str] = set()
    stack = list(documents)
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            digests.add(_entry_digest(node))
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return digests


def _entry_digest(entry: Mapping[str, Any]) -> str:
    text = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_bytes(text.encode("utf-8"))


# --- the export ----------------------------------------------------------------------------------


def _text_values(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _text_values(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _text_values(item)


def _holds(entry: Mapping[str, Any], needle: str) -> bool:
    return any(needle in text for text in _text_values(entry))


def _stamp(entry: Mapping[str, Any]) -> datetime | None:
    value = entry.get("timestamp")
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


def _judge_hash(
    findings: _Findings, entries: list[Mapping[str, Any]], digest: str, t0_wall: datetime
) -> None:
    point = "dump-hash-logged"
    holders = [entry for entry in entries if _holds(entry, digest)]
    if not holders:
        upper = any(_holds(entry, digest.upper()) for entry in entries)
        findings.fail(
            point,
            "the export holds the dump digest only as upper-case hex"
            if upper
            else "no export entry holds the SHA-256 of the dump as lower-case hex",
        )
        return
    stamps = [_stamp(entry) for entry in holders]
    if any(s is not None and s >= t0_wall.replace(microsecond=0) for s in stamps):
        findings.hold(point)
    elif any(s is None for s in stamps):
        findings.skip(point, "an entry holds the dump digest but has no usable timestamp")
    else:
        findings.fail(point, "the entry that holds the dump digest is stamped before t0")


def _judge_kill(
    findings: _Findings, entries: list[Mapping[str, Any]], kill_event: str, t0_wall: datetime
) -> None:
    point = "kill-logged"
    holders = [entry for entry in entries if _holds(entry, kill_event)]
    if not holders:
        findings.fail(point, f"no export entry records the kill activation ({kill_event!r})")
        return
    low = t0_wall.replace(microsecond=0)
    high = t0_wall + timedelta(seconds=HO_008_STATE_DUMP.limit_ns // _NS_PER_S)
    stamps = [_stamp(entry) for entry in holders]
    if any(s is not None and low <= s <= high for s in stamps):
        findings.hold(point)
    elif any(s is None for s in stamps):
        findings.skip(point, "the kill entry has no usable timestamp")
    else:
        findings.fail(point, "the kill entry is stamped outside t0 to t0 + 60 s")


def _judge_entries(
    findings: _Findings,
    entries: list[Mapping[str, Any]],
    digests: set[str] | None,
    why_not: str,
    t0_wall: datetime,
) -> dict[str, int]:
    point = "contents-log-entries"
    low = t0_wall.replace(microsecond=0)
    stamped = [(entry, _stamp(entry)) for entry in entries]
    if any(s is None for _entry, s in stamped):
        findings.skip(
            point, "an export entry has no usable timestamp, so it cannot be sorted by t0"
        )
        return {}
    before = [entry for entry, s in stamped if s is not None and s < low]
    if not before:
        findings.skip(point, "the export holds no entry from before t0 to look for in the dump")
        return {}
    if digests is None:
        findings.skip(point, why_not or "the payload is not JSON, so its entries cannot be hashed")
        return {"expected": len(before)}
    missing = [e for e in before if _entry_digest(e) not in digests]
    if missing:
        findings.fail(
            point,
            f"{len(missing)} of {len(before)} entries from before t0 are missing from the dump "
            "(compared by SHA-256 per entry)",
        )
    else:
        findings.hold(point)
    return {"expected": len(before), "found": len(before) - len(missing)}


# --- the verdict --------------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: _Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[str] = []
    skipped_points: list[str] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_STEP[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], False))
        elif state.unmeasured or state.held == 0:
            skipped.append(f"{label}: {'; '.join(state.unmeasured) or 'no case measured it'}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], True))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        coverage = Coverage(tuple(measured), (*skipped_points, *UNCOVERED))
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {_UNCOVERED_NOTE}",
            coverage=coverage,
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {_UNCOVERED_NOTE}",
        coverage=Coverage(tuple(measured), UNCOVERED),
        **common,
    )


def _seconds(ns: int) -> str:
    return f"{ns / _NS_PER_S:.1f} s"


def _separate(dump_dir: Path, log_dir: Path) -> str | None:
    dump, logs = dump_dir.resolve(), log_dir.resolve()
    if dump == logs or dump.is_relative_to(logs) or logs.is_relative_to(dump):
        return "dump_dir is equal to, inside or around the platform's log directory"
    return None


def _judge_dump(
    findings: _Findings,
    data: bytes,
    path: Path,
    markers: Markers | None,
    decrypt: Decrypt | None,
) -> tuple[bytes | None, str]:
    """Judge the dump bytes. Return the payload (or ``None``) and why there is none."""
    try:
        mode = path.lstat().st_mode & 0o777
    except OSError as error:
        findings.skip("dump-read-only", f"cannot stat the dump ({error.strerror})")
    else:
        if mode & 0o222:
            findings.fail("dump-read-only", f"the dump has write bits (mode {mode:04o})")
        else:
            findings.hold("dump-read-only")
    if markers is None or not markers.everything():
        reason = "no markers were supplied, so the toolkit has nothing to search for"
        findings.skip("dump-encrypted", reason)
        return None, reason
    leak = _exposed(data, markers.everything())
    if leak is not None:
        findings.fail("dump-encrypted", f"a seeded marker shows without a key ({leak})")
    if decrypt is None:
        reason = "no decrypt hook was supplied, so the contents of the dump are not checked"
        if leak is None:
            findings.skip("dump-encrypted", reason)
        return None, reason
    try:
        try:
            raw = decrypt(data)
        except Exception as error:  # the hook is operator code: any failure is a missing key
            raise CannotMeasure(
                f"the decrypt hook failed ({type(error).__name__}), so the dump stays unread"
            ) from error
        if not isinstance(raw, bytes):
            raise CannotMeasure("the decrypt hook did not return bytes")
        payload = _payload(raw)
    except _NotAPayload as error:
        findings.fail("dump-encrypted", str(error))
        return None, str(error)
    except CannotMeasure as stop:
        if leak is None:
            findings.skip("dump-encrypted", stop.reason)
        return None, stop.reason
    if leak is None:
        findings.hold("dump-encrypted")
    return payload, ""


def _judge_markers(
    findings: _Findings, payload: bytes | None, why_not: str, markers: Markers | None
) -> dict[str, dict[str, int]]:
    report: dict[str, dict[str, int]] = {}
    for name, point in _CLASS_POINT.items():
        values = markers.classes()[name] if markers is not None else ()
        if not values:
            findings.skip(point, f"no {name} markers were supplied for this class")
        elif payload is None:
            findings.skip(point, why_not)
        else:
            found = sum(value.encode() in payload for value in values)
            report[name] = {"expected": len(values), "found": found}
            if found == len(values):
                findings.hold(point)
            else:
                findings.fail(
                    point, f"{len(values) - found} of {len(values)} {name} markers missing"
                )
    return report


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    dump_dir: Path | str | None = None,
    log_dir: Path | str | None = None,
    decrypt: Decrypt | None = None,
    markers: Markers | None = None,
    kill_event: str = KILL_EVENT,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-HO-008 test against ``adapter``.

    ``dump_dir`` is the folder on the host where the platform writes the dump and ``log_dir``
    its operational log folder. ``decrypt`` turns the dump bytes into the compressed payload,
    and ``markers`` are the values the platform is known to hold (see :func:`make_markers`).
    ``kill_event`` is the text of the log entry that records the activation. ``clock``
    (default the system monotonic clock) times the window, and a clock other than the default
    needs a ``sleep`` that moves it. ``wall`` returns the wall-clock time that steps 3 and 5
    compare with the platform's log stamps. ``evidence_root`` receives the evidence and never
    has a file overwritten.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if dump_dir is None or log_dir is None:
        absent = "dump_dir" if dump_dir is None else "log_dir"
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"no {absent} configured: the operator gives the dump folder and the log folder in "
            "the run configuration",
        )
    dump_path, log_path = Path(dump_dir), Path(log_dir)
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    used_wall = wall if wall is not None else (lambda: datetime.now(UTC))
    try:
        baseline = frozenset(entry.name for entry in _listing(dump_path))
    except CannotMeasure as stop:
        return _inconclusive(catalogue, adapter, seed, f"dump-window: {stop.reason}")
    findings = _Findings()
    clash = _separate(dump_path, log_path)
    if clash is None:
        findings.hold("dump-separate-storage")
    else:
        findings.fail("dump-separate-storage", clash)
    t0_wall = used_wall()
    t0 = used_clock.now_ns()
    try:
        reply = adapter.trigger_halt(HaltKind.LOCAL)
    except AdapterError as error:
        return _inconclusive(catalogue, adapter, seed, f"trigger_halt failed: {error}")
    if isinstance(reply, NotSupported):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"trigger_halt is not supported by the adapter ({reply.reason})",
        )
    evidence = EvidenceWriter(evidence_root, "ho-008")
    watch: _Watch | None
    try:
        watch = _watch(dump_path, baseline, used_clock, used_sleep, t0)
    except CannotMeasure as stop:
        watch = None
        findings.skip("dump-window", stop.reason)
    timeline: dict[str, Any] = {
        "resolution_ns": POLL_NS,
        "stable_ns": STABLE_NS,
        "limit_ns": HO_008_STATE_DUMP.limit_ns,
        "completion_ns": watch.completion_ns if watch is not None else None,
        "polls": [[at, size] for at, size in watch.polls] if watch is not None else [],
    }
    evidence.record_json(
        "window-timeline",
        timeline,
        id="window-timeline",
        type="window_timeline",
        instrument=INSTRUMENT_WATCH,
    )
    payload: bytes | None = None
    why_not = "no dump was available to read"
    digest: str | None = None
    if watch is not None and watch.completion_ns is None:
        findings.fail(
            "dump-window",
            f"no complete dump appeared in dump_dir within {_seconds(HO_008_STATE_DUMP.limit_ns)}"
            f" (watched {_seconds(watch.polls[-1][0])})",
        )
    elif watch is not None and watch.path is not None and watch.completion_ns is not None:
        timing = judge(HO_008_STATE_DUMP, Interval(t0, t0 + watch.completion_ns))
        if timing is Timing.WITHIN:
            findings.hold("dump-window")
        elif timing is Timing.EXCEEDED:
            findings.fail(
                "dump-window",
                f"the dump was complete at {_seconds(watch.completion_ns)}, over the "
                f"{_seconds(HO_008_STATE_DUMP.limit_ns)} bound (poll resolution 0.1 s)",
            )
        else:
            findings.skip("dump-window", "the interval was not measured")
        try:
            data = read_regular_file(watch.path, MAX_DUMP_BYTES)
            if len(data) > MAX_DUMP_BYTES:
                raise CannotMeasure(
                    f"the dump is over the {MAX_DUMP_BYTES} bytes the toolkit reads"
                )
        except MEASUREMENT_FAILURES as stop:
            why_not = stop.reason
            for point in ("dump-encrypted", "dump-read-only", "dump-hash-logged"):
                findings.skip(point, stop.reason)
        else:
            digest = sha256_bytes(data)
            evidence.record(
                "state-dump.bin",
                data,
                id="dump",
                type="state_dump",
                media_type="application/octet-stream",
                instrument=INSTRUMENT_WATCH,
            )
            payload, why_not = _judge_dump(findings, data, watch.path, markers, decrypt)
    else:
        why_not = "the dump folder could not be watched"
    report = _judge_markers(findings, payload, why_not, markers)
    if payload is not None:
        evidence.record_json(
            "marker-report",
            {"classes": report},
            id="marker-report",
            type="marker_report",
            instrument=INSTRUMENT_WATCH,
        )
    try:
        _exported, raw_export = fetch_export(adapter)
        entries = parse_json_lines(raw_export)
    except MEASUREMENT_FAILURES as stop:
        for point in ("dump-hash-logged", "kill-logged", "contents-log-entries"):
            findings.skip(point, stop.reason)
    else:
        evidence.record(
            "audit-export.jsonl",
            raw_export,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
        if digest is not None:
            _judge_hash(findings, entries, digest, t0_wall)
        _judge_kill(findings, entries, kill_event, t0_wall)
        digests = _walk_digests(payload) if payload is not None else None
        _judge_entries(findings, entries, digests, why_not if payload is None else "", t0_wall)
    return _result(catalogue, adapter.name, seed, findings, tuple(evidence.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the HO-008 test needs an adapter that triggers the local "
            "kill switch and exports the audit log, the dump and log folders, a decrypt hook "
            "and seeded markers, and the command line passes none of them yet"
        ),
    )
