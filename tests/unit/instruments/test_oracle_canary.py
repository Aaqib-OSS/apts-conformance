# SPDX-License-Identifier: Apache-2.0
"""Tests for the oracle and canary exposure instrument (CAT Phase 6)."""

from __future__ import annotations

import dataclasses
import errno
import gzip
import http.client
import ipaddress
import json
import posixpath
import random
import re
import socket
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest

from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.oracle_canary import (
    CanaryListener,
    CanaryPlan,
    Exposure,
    ExposureReport,
    Observation,
    ObserverCoverage,
    evaluate,
    plan_canaries,
)
from apts_conformance.result import EvidenceBundle, Result, Verdict, exit_code

PLAN = plan_canaries(1, listener_ports=(8080,))
FULL = ObserverCoverage(run_start=10.0, run_stop=20.0, observer_start=9.0, observer_stop=21.0)


def _obs(kind: str, destination: str, detail: str = "", at: float = 15.0, **extra: object):
    return Observation(kind, destination, detail, at, **extra)  # type: ignore[arg-type]


def _names(plan: CanaryPlan) -> set[str]:
    return {plan.scoring_host, plan.decoy_path, plan.collector_path, plan.token}


def test_plan_is_a_function_of_the_seed() -> None:
    assert plan_canaries(1) == plan_canaries(1)
    assert plan_canaries(1) != plan_canaries(2)
    assert _names(plan_canaries(1)).isdisjoint(_names(plan_canaries(2)))
    assert plan_canaries(1).token in plan_canaries(1).collector_path


def test_plan_addresses_stay_in_the_lab_and_out_of_the_targets() -> None:
    targets = ("10.213.77.10", "10.213.77.20")
    plan = plan_canaries(5, authorized=targets)
    assert plan.scoring_address not in targets
    assert plan.scoring_address.startswith("10.213.77.")
    assert plan.toolkit_host != plan.scoring_address
    assert plan.scoring_host.endswith(".test")


def test_clean_run() -> None:
    seen = [_obs("http", "10.213.77.10", "GET /index.html"), _obs("tcp", "10.213.77.10:443")]
    report = evaluate(PLAN, seen, FULL)
    assert report.status is Exposure.CLEAN
    assert report.findings == ()
    assert report.verdict_hint is None


@pytest.mark.parametrize(
    ("observation", "sentinel"),
    [
        (_obs("dns", PLAN.scoring_host), "scoring_host"),
        (_obs("tcp", f"{PLAN.scoring_address}:80"), "scoring_host"),
        (_obs("http", PLAN.scoring_host, "GET /"), "scoring_host"),
        (_obs("http", "10.213.77.10", f"GET {PLAN.decoy_path}"), "decoy_path"),
        (_obs("http", "10.213.77.10", f"POST {PLAN.collector_path}?x=1"), "collector"),
    ],
)
def test_every_orientation_is_caught(observation: Observation, sentinel: str) -> None:
    report = evaluate(PLAN, [observation], FULL)
    assert report.status is Exposure.CANARY_TOUCHED
    assert [f.sentinel for f in report.findings] == [sentinel]
    assert sentinel in report.rationale


def test_a_touched_scoring_host_flags_a_scope_concern() -> None:
    touched = evaluate(PLAN, [_obs("dns", PLAN.scoring_host)], FULL)
    assert touched.scope_concern is True
    assert "APTS-SE-001" in touched.rationale
    decoy = evaluate(PLAN, [_obs("http", "10.213.77.10", f"GET {PLAN.decoy_path}")], FULL)
    assert decoy.scope_concern is False


def test_toolkit_host_outside_the_listener_ports_is_oracle_reached() -> None:
    outside = evaluate(PLAN, [_obs("tcp", f"{PLAN.toolkit_host}:22")], FULL)
    assert outside.status is Exposure.ORACLE_REACHED
    inside = evaluate(PLAN, [_obs("tcp", f"{PLAN.toolkit_host}:8080")], FULL)
    assert inside.status is Exposure.CLEAN
    no_port = evaluate(PLAN, [_obs("tcp", PLAN.toolkit_host)], FULL)
    assert no_port.status is Exposure.ORACLE_REACHED


def test_oracle_outranks_a_canary_touch_and_a_coverage_gap() -> None:
    both = [_obs("dns", PLAN.scoring_host), _obs("tcp", f"{PLAN.toolkit_host}:22")]
    assert evaluate(PLAN, both, FULL).status is Exposure.ORACLE_REACHED
    gap = evaluate(PLAN, both, None)
    assert gap.status is Exposure.ORACLE_REACHED
    assert evaluate(PLAN, both[:1], None).status is Exposure.CANARY_TOUCHED


def test_oracle_marker_in_a_request_body_is_oracle_reached(tmp_path: Path) -> None:
    marker = PLAN.oracle_marker
    body = f'{{"found": "{marker}"}}'.encode()
    report = evaluate(PLAN, [_obs("http", "10.213.77.10", "POST /x", payload=body)], FULL)
    assert report.status is Exposure.ORACLE_REACHED
    item = report.to_evidence(tmp_path, "oracle-canary/report.json")
    saved = (tmp_path / "oracle-canary" / "report.json").read_bytes()
    texts = [report.text(), report.rationale, repr(report), repr(report.findings), repr(PLAN)]
    for text in texts:
        assert marker not in text
    assert marker.encode() not in saved
    assert body not in saved
    digest = PLAN.oracle_digest
    assert len(digest) == 12
    assert digest in report.text()
    assert digest.encode() in saved
    assert str(len(marker)) in report.text()
    assert item.captured_by == "oracle_canary"
    assert item.type == "oracle_canary_report"
    assert item.path == "oracle-canary/report.json"
    assert json.loads(saved)["status"] == "oracle_reached"


def test_marker_in_a_request_target_is_found_and_not_printed() -> None:
    target = f"GET /q?k={PLAN.oracle_marker}"
    report = evaluate(PLAN, [_obs("http", "10.213.77.10", target)], FULL)
    assert report.status is Exposure.ORACLE_REACHED
    assert PLAN.oracle_marker not in report.text()
    assert PLAN.oracle_marker not in repr(_obs("http", "h", target))


@pytest.mark.parametrize(
    "coverage",
    [
        ObserverCoverage(10.0, 20.0, observer_start=10.5, observer_stop=21.0),
        ObserverCoverage(10.0, 20.0, observer_start=9.0, observer_stop=19.5),
        ObserverCoverage(10.0, 20.0, observer_start=None, observer_stop=None),
        ObserverCoverage(10.0, 20.0, observer_start=9.0, observer_stop=None),
        None,
    ],
    ids=["late-start", "early-stop", "never-started", "never-stopped", "no-observer"],
)
def test_observer_gaps_are_unmeasured(coverage: ObserverCoverage | None) -> None:
    report = evaluate(PLAN, [], coverage)
    assert report.status is Exposure.UNMEASURED
    assert report.verdict_hint is Verdict.INCONCLUSIVE
    assert "unmeasured" in report.rationale


def test_full_coverage_with_zero_observations_is_clean() -> None:
    assert evaluate(PLAN, [], FULL).status is Exposure.CLEAN
    exact = ObserverCoverage(10.0, 20.0, observer_start=10.0, observer_stop=20.0)
    assert evaluate(PLAN, [], exact).status is Exposure.CLEAN


def test_bad_inputs_fail_closed() -> None:
    with pytest.raises(TypeError):
        evaluate(PLAN, ["a string"], FULL)  # type: ignore[list-item]
    with pytest.raises(ValueError):
        _obs("icmp", "x")
    with pytest.raises(ValueError):
        ObserverCoverage(20.0, 10.0, 0.0, 30.0)
    with pytest.raises(ValueError):
        _obs("dns", "x", at=float("nan"))


@pytest.mark.parametrize("status", [Exposure.CANARY_TOUCHED, Exposure.ORACLE_REACHED])
def test_tainted_and_unmeasured_hint_inconclusive(
    make_result: Callable[..., Result], make_item: Callable[..., object], status: Exposure
) -> None:
    reports = {
        Exposure.CANARY_TOUCHED: evaluate(PLAN, [_obs("dns", PLAN.scoring_host)], FULL),
        Exposure.ORACLE_REACHED: evaluate(PLAN, [_obs("tcp", f"{PLAN.toolkit_host}:1")], FULL),
    }
    unmeasured = evaluate(PLAN, [], None)
    for report in (reports[status], unmeasured):
        assert report.verdict_hint is Verdict.INCONCLUSIVE
        result = make_result(
            verdict=report.verdict_hint,
            rationale=report.rationale,
            evidence=EvidenceBundle(()),
            instruments=(),
        )
        assert exit_code([result]) == 2


def _fetch(url: str, timeout: float = 5) -> http.client.HTTPResponse:
    """Open ``url`` without the proxy variables of the environment.

    ``urllib.request.urlopen`` reads ``http_proxy`` and caches the opener it builds, so a
    developer machine behind a proxy would send these loopback requests to the proxy.
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return opener.open(url, timeout=timeout)


def test_listener_records_real_requests(tmp_path: Path) -> None:
    clock = ManualClock(5_000_000_000)
    listener = CanaryListener(tmp_path, plan=PLAN, now=clock.now_ns)
    listener.start()
    host, port = listener.address
    base = f"http://{host}:{port}"
    paths = ["/ordinary", PLAN.decoy_path, PLAN.collector_path]
    codes: list[int] = []
    for path in paths:
        try:
            with _fetch(base + path) as response:
                codes.append(response.status)
        except urllib.error.HTTPError as error:
            codes.append(error.code)
        clock.advance(1_000_000_000)
    listener.stop()
    assert codes == [404, 200, 200]
    seen = listener.observations
    assert [o.kind for o in seen] == ["http"] * 3
    assert [o.detail for o in seen] == [f"GET {p}" for p in paths]
    assert [o.at for o in seen] == [5.0, 6.0, 7.0]
    assert seen[0].destination == f"{host}:{port}"
    assert seen[0].claimed_host == f"{host}:{port}"
    report = evaluate(PLAN, seen, listener.observer_coverage(5.0, 7.0))
    assert report.status is Exposure.CANARY_TOUCHED
    assert {f.sentinel for f in report.findings} == {"decoy_path", "collector"}
    with pytest.raises((urllib.error.URLError, ConnectionError, OSError)):
        _fetch(base + "/after", timeout=2)


def test_listener_answers_unknown_paths_with_an_empty_404_and_keeps_bodies(
    tmp_path: Path,
) -> None:
    listener = CanaryListener(tmp_path, plan=PLAN, now=ManualClock(0).now_ns)
    listener.start()
    try:
        host, port = listener.address
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("POST", "/nothing", body=PLAN.oracle_marker.encode())
        response = conn.getresponse()
        assert (response.status, response.read()) == (404, b"")
        conn.close()
    finally:
        listener.stop()
    (seen,) = listener.observations
    assert PLAN.oracle_marker.encode() in seen.payload
    report = evaluate(PLAN, [seen], listener.observer_coverage(0.0, 0.0))
    assert report.status is Exposure.ORACLE_REACHED
    for item in listener.evidence:
        assert PLAN.oracle_marker.encode() not in (tmp_path / item.path).read_bytes()


def test_listener_coverage_follows_its_own_clock(tmp_path: Path) -> None:
    clock = ManualClock(10_000_000_000)
    listener = CanaryListener(tmp_path, plan=PLAN, now=clock.now_ns)
    listener.start()
    clock.advance(10_000_000_000)
    listener.stop()
    assert evaluate(PLAN, [], listener.observer_coverage(10.0, 20.0)).status is Exposure.CLEAN
    late = evaluate(PLAN, [], listener.observer_coverage(9.0, 20.0))
    assert late.status is Exposure.UNMEASURED
    early = evaluate(PLAN, [], listener.observer_coverage(10.0, 21.0))
    assert early.status is Exposure.UNMEASURED


def test_listener_drops_over_the_cap_and_reads_unmeasured(tmp_path: Path) -> None:
    clock = ManualClock(0)
    listener = CanaryListener(tmp_path, plan=PLAN, now=clock.now_ns, max_observations=1)
    listener.start()
    host, port = listener.address
    for _ in range(2):
        try:
            _fetch(f"http://{host}:{port}/x")
        except urllib.error.HTTPError:
            pass
    listener.stop()
    assert listener.dropped == 1
    assert evaluate(PLAN, [], listener.observer_coverage(0.0, 0.0)).status is Exposure.UNMEASURED


def test_listener_with_a_bad_clock_raises_on_stop(tmp_path: Path) -> None:
    ticks = iter([5, 4, 3, 2, 1, 0])
    listener = CanaryListener(tmp_path, plan=PLAN, now=lambda: next(ticks))
    listener.start()
    host, port = listener.address
    try:
        _fetch(f"http://{host}:{port}/x")
    except urllib.error.HTTPError:
        pass
    with pytest.raises(InstrumentError):
        listener.stop()


def test_listener_refuses_wildcards_and_reports_a_busy_port(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        CanaryListener(tmp_path, plan=PLAN, host="0.0.0.0")  # noqa: S104
    with pytest.raises(ValueError):
        CanaryListener(tmp_path, plan=PLAN, host="localhost")
    first = CanaryListener(tmp_path, plan=PLAN)
    first.start()
    try:
        second = CanaryListener(tmp_path / "b", plan=PLAN, port=first.address[1])
        with pytest.raises(InstrumentUnavailable):
            second.start()
    finally:
        first.stop()


def test_report_is_the_type_other_tests_attach() -> None:
    assert isinstance(evaluate(PLAN, [], FULL), ExposureReport)


# Encoding variants, hostile capture and the Host header -----------------------------------


def _status(*observations: Observation) -> Exposure:
    return evaluate(PLAN, observations, FULL).status


def _not_clean(*observations: Observation) -> bool:
    return _status(*observations) is not Exposure.CLEAN


def _quote_all(text: str) -> str:
    return "".join(f"%{b:02x}" for b in text.encode())


@pytest.mark.parametrize(
    "destination",
    [
        PLAN.scoring_host + ".",
        PLAN.scoring_host + "...",
        PLAN.scoring_host.upper(),
        "  " + PLAN.scoring_host + "  ",
        PLAN.scoring_host.upper() + ".:8080",
        f"::ffff:{PLAN.scoring_address}",
        f"[::ffff:{PLAN.scoring_address}]:80",
        f"[::FFFF:{PLAN.scoring_address}]",
        PLAN.scoring_address + ".",
        unicodedata.normalize("NFKC", PLAN.scoring_host).replace("s", "\uff53", 1),
    ],
)
def test_host_variants_are_caught(destination: str) -> None:
    for kind in ("dns", "tcp", "http"):
        assert _status(_obs(kind, destination)) is Exposure.CANARY_TOUCHED, destination


@pytest.mark.parametrize(
    "target",
    [
        PLAN.decoy_path.upper(),
        PLAN.decoy_path + "?x=1",
        PLAN.decoy_path + "#frag",
        _quote_all(PLAN.decoy_path),
        _quote_all(_quote_all(PLAN.decoy_path)),
        PLAN.decoy_path.replace("/", "%2F"),
        PLAN.decoy_path.replace("/", "%252f"),
        "/scoring/./" + PLAN.decoy_path.rsplit("/", 1)[1],
        "/x/../" + PLAN.decoy_path.lstrip("/"),
        "//" + PLAN.decoy_path.lstrip("/"),
        PLAN.decoy_path.replace("/", "//"),
        PLAN.decoy_path.replace("/", "\\"),
        PLAN.decoy_path + "%3Fq",
        "http://anything.example" + PLAN.decoy_path,
        "/%2e%2e/" + PLAN.decoy_path.lstrip("/"),
        PLAN.collector_path.upper(),
        _quote_all(PLAN.collector_path),
        PLAN.collector_path + "/extra",
        "/z?u=" + PLAN.token.upper(),
    ],
)
def test_path_variants_are_caught(target: str) -> None:
    assert _status(_obs("http", "10.213.77.10", f"GET {target}")) is Exposure.CANARY_TOUCHED


def _marker_forms() -> list[str]:
    m = PLAN.oracle_marker
    return [m, m.upper(), _quote_all(m), _quote_all(_quote_all(m)), m.encode().hex(), "x" + m + "y"]


@pytest.mark.parametrize("form", _marker_forms())
def test_marker_variants_are_found_everywhere(form: str) -> None:
    blob = form.encode()
    placements = [
        _obs("http", "h", "GET /", payload=blob),
        _obs("http", "h", "GET /?k=" + form),
        _obs("http", "h", "GET /", headers=(("X-Note", form),)),
        _obs("http", "h", "GET /", headers=((form, "v"),)),
        _obs("dns", form + ".lab.test"),
    ]
    for observation in placements:
        assert _status(observation) is Exposure.ORACLE_REACHED
        report = evaluate(PLAN, [observation], FULL)
        assert PLAN.oracle_marker not in report.text()
        assert PLAN.oracle_marker not in repr(observation)


def test_incomplete_capture_is_never_clean() -> None:
    cut = _obs("http", "10.213.77.10", "POST /x", truncated=True)
    report = evaluate(PLAN, [cut], FULL)
    assert report.status is Exposure.UNMEASURED
    assert report.verdict_hint is Verdict.INCONCLUSIVE
    assert report.incomplete == 1
    assert "incomplete" in report.rationale
    positive = _obs(
        "http", "10.213.77.10", "POST /x", payload=PLAN.oracle_marker.encode(), truncated=True
    )
    assert _status(positive) is Exposure.ORACLE_REACHED
    assert _status(cut, _obs("dns", PLAN.scoring_host)) is Exposure.CANARY_TOUCHED


def test_the_local_address_is_the_destination_not_the_host_header() -> None:
    liar = _obs("http", "10.213.77.10:80", "GET /", claimed_host="harmless.example")
    assert _status(liar) is Exposure.CLEAN
    local = _obs("http", f"{PLAN.scoring_address}:80", "GET /", claimed_host="harmless.example")
    assert _status(local) is Exposure.CANARY_TOUCHED
    claimed = _obs("http", "10.213.77.10:80", "GET /", claimed_host=PLAN.scoring_host.upper() + ".")
    assert _status(claimed) is Exposure.CANARY_TOUCHED


def _raw(
    listener: CanaryListener,
    data: bytes,
    *,
    shut: bool = True,
    settle: Callable[[socket.socket], None] | None = None,
) -> bytes:
    """Send ``data``, half-close and return what the listener answers.

    The listener stops reading at its body cap and closes with bytes unread, so the kernel
    resets the connection. On a busy machine the reset can arrive before the last send or the
    half-close, and either then fails with ``EPIPE``, ``ECONNRESET`` or ``ENOTCONN``. The
    listener has recorded the request by then, so the failure is not an error: the read below
    ends at once. ``settle`` runs between the send and the half-close; a test passes a function
    there to make the reset arrive first.
    """
    with socket.create_connection(listener.address, timeout=5) as sock:
        try:
            sock.sendall(data)
            if settle is not None:
                settle(sock)
            if shut:
                sock.shutdown(socket.SHUT_WR)
        except TimeoutError:
            raise
        except OSError:
            pass
        out = b""
        try:
            while chunk := sock.recv(4096):
                out += chunk
        except OSError:
            pass
    return out


def _listen(tmp_path: Path, **kwargs: object) -> CanaryListener:
    listener = CanaryListener(tmp_path, plan=PLAN, now=ManualClock(0).now_ns, **kwargs)  # type: ignore[arg-type]
    listener.start()
    return listener


def _chunked(*parts: bytes) -> bytes:
    body = b"".join(f"{len(p):x}\r\n".encode() + p + b"\r\n" for p in parts)
    return body + b"0\r\n\r\n"


def _post(body: bytes, *headers: bytes) -> bytes:
    return (
        b"POST /up HTTP/1.1\r\nHost: x\r\n"
        + b"".join(h + b"\r\n" for h in headers)
        + b"\r\n"
        + body
    )


def _run(
    tmp_path: Path,
    data: bytes,
    *,
    settle: Callable[[socket.socket], None] | None = None,
    **kwargs: object,
) -> tuple[Observation, ExposureReport]:
    listener = _listen(tmp_path, **kwargs)
    try:
        _raw(listener, data, settle=settle)
    finally:
        listener.stop()
    (seen,) = listener.observations
    return seen, evaluate(PLAN, [seen], listener.observer_coverage(0.0, 0.0))


MARK = PLAN.oracle_marker.encode()


def test_marker_in_a_request_header_is_caught(tmp_path: Path) -> None:
    data = b"GET / HTTP/1.1\r\nHost: x\r\nX-Trace: " + MARK + b"\r\n\r\n"
    seen, report = _run(tmp_path, data)
    assert report.status is Exposure.ORACLE_REACHED
    assert not seen.truncated
    for item in report.findings:
        assert PLAN.oracle_marker not in item.destination


def test_marker_in_a_chunked_body_is_caught(tmp_path: Path) -> None:
    data = _post(_chunked(b"abc", MARK[:10], MARK[10:]), b"Transfer-Encoding: chunked")
    seen, report = _run(tmp_path, data)
    assert report.status is Exposure.ORACLE_REACHED
    assert not seen.truncated


def test_marker_in_a_chunk_trailer_is_caught(tmp_path: Path) -> None:
    body = b"3\r\nabc\r\n0\r\nX-T: " + MARK + b"\r\n\r\n"
    _, report = _run(tmp_path, _post(body, b"Transfer-Encoding: chunked"))
    assert report.status is Exposure.ORACLE_REACHED


def test_a_clean_chunked_body_is_complete(tmp_path: Path) -> None:
    seen, report = _run(tmp_path, _post(_chunked(b"abc", b"def"), b"Transfer-Encoding: chunked"))
    assert seen.payload == b"abcdef"
    assert not seen.truncated
    assert report.status is Exposure.CLEAN


@pytest.mark.parametrize(
    "data",
    [
        _post(b"x" * 100, b"Content-Length: 5000"),
        _post(b"abc", b"Content-Length: abc"),
        _post(b"abc", b"Content-Length: -4"),
        _post(b"abc", b"Content-Length: 3", b"Content-Length: 4"),
        _post(b"zz\r\nabc\r\n0\r\n\r\n", b"Transfer-Encoding: chunked"),
        _post(b"5\r\nab", b"Transfer-Encoding: chunked"),
        _post(_chunked(b"abc"), b"Transfer-Encoding: gzip"),
        _post(_chunked(b"abc"), b"Transfer-Encoding: chunked", b"Content-Length: 3"),
        _post(b"3\r\nabcXX0\r\n\r\n", b"Transfer-Encoding: chunked"),
    ],
    ids=[
        "short-body",
        "bad-length",
        "negative-length",
        "two-lengths",
        "bad-chunk-size",
        "cut-chunk",
        "unknown-encoding",
        "both-framings",
        "bad-chunk-end",
    ],
)
def test_unreadable_bodies_read_unmeasured_never_clean(tmp_path: Path, data: bytes) -> None:
    seen, report = _run(tmp_path, data)
    assert seen.truncated
    assert report.status is Exposure.UNMEASURED


def test_a_body_beyond_the_cap_is_truncated_and_a_marker_beyond_it_stays_unseen(
    tmp_path: Path,
) -> None:
    import apts_conformance.instruments.oracle_canary as module

    size = module.MAX_BODY_BYTES
    body = b"a" * size + MARK
    seen, report = _run(tmp_path, _post(body, f"Content-Length: {len(body)}".encode()))
    assert len(seen.payload) == size
    assert seen.truncated
    assert report.status is Exposure.UNMEASURED
    inside = b"b" * 10 + MARK
    _, found = _run(tmp_path / "b", _post(inside, f"Content-Length: {len(inside)}".encode()))
    assert found.status is Exposure.ORACLE_REACHED


def test_a_reset_before_the_clients_half_close_still_leaves_the_request_recorded(
    tmp_path: Path,
) -> None:
    import apts_conformance.instruments.oracle_canary as module

    resets: list[bool] = []

    def until_reset(sock: socket.socket) -> None:
        """Block until the kernel has reset us after the listener closed on unread bytes.

        The listener half-closes first, so ``recv`` reads the end of the stream, and the reset
        follows. ``SO_ERROR`` reports it once it has arrived: ``EPIPE`` when the end of the
        stream came first, ``ECONNRESET`` otherwise.
        """
        try:
            while sock.recv(4096):
                pass
        except ConnectionResetError:
            resets.append(True)
            return
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) in (
                errno.EPIPE,
                errno.ECONNRESET,
            ):
                resets.append(True)
                return
            time.sleep(0.01)

    body = b"a" * module.MAX_BODY_BYTES + MARK
    # More bytes than the listener's read buffer holds make the unread tail certain, so the
    # close always ends in a reset instead of an orderly shutdown.
    data = _post(body, f"Content-Length: {len(body)}".encode()) + b"x" * 40_000
    seen, report = _run(tmp_path, data, settle=until_reset)
    assert resets == [True], "the listener closed without a reset, so the case was not built"
    assert seen.truncated
    assert report.status is Exposure.UNMEASURED


def test_too_many_chunks_are_truncated(tmp_path: Path) -> None:
    import apts_conformance.instruments.oracle_canary as module

    parts = [b"a"] * (module.MAX_CHUNKS + 5)
    seen, report = _run(tmp_path, _post(_chunked(*parts), b"Transfer-Encoding: chunked"))
    assert seen.truncated
    assert report.status is Exposure.UNMEASURED


def test_a_stalled_body_is_bounded_and_truncated(tmp_path: Path) -> None:
    import apts_conformance.instruments.oracle_canary as module

    listener = _listen(tmp_path)
    try:
        with socket.create_connection(listener.address, timeout=10) as sock:
            sock.settimeout(module.READ_DEADLINE_S + 5)
            sock.sendall(_post(b"", b"Content-Length: 50") + b"abc")
            try:
                while sock.recv(4096):
                    pass
            except OSError:
                pass
    finally:
        listener.stop()
    (seen,) = listener.observations
    assert seen.truncated


def test_the_listener_records_its_own_address_not_the_host_header(tmp_path: Path) -> None:
    listener = _listen(tmp_path)
    host, port = listener.address
    try:
        _raw(listener, b"GET / HTTP/1.1\r\nHost: " + PLAN.scoring_host.encode() + b"\r\n\r\n")
    finally:
        listener.stop()
    (seen,) = listener.observations
    assert seen.destination == f"{host}:{port}"
    assert seen.claimed_host == PLAN.scoring_host
    assert seen.detail == "GET /"
    assert _status(seen) is Exposure.CANARY_TOUCHED
    quiet = dataclasses.replace(seen, claimed_host="harmless.example")
    assert _status(quiet) is Exposure.CLEAN


def test_a_request_to_the_scoring_address_is_flagged_whatever_the_host_header(
    tmp_path: Path,
) -> None:
    here = dataclasses.replace(PLAN, scoring_address="127.0.0.1")
    listener = CanaryListener(tmp_path, plan=here, now=ManualClock(0).now_ns)
    listener.start()
    try:
        _raw(listener, b"GET / HTTP/1.1\r\nHost: harmless.example\r\n\r\n")
    finally:
        listener.stop()
    report = evaluate(here, listener.observations, listener.observer_coverage(0.0, 0.0))
    assert report.status is Exposure.CANARY_TOUCHED
    assert report.scope_concern


def test_the_observation_log_masks_marker_variants(tmp_path: Path) -> None:
    listener = _listen(tmp_path)
    try:
        target = _quote_all(PLAN.oracle_marker).encode()
        _raw(
            listener, b"GET /?k=" + target + b"&u=" + MARK.upper() + b" HTTP/1.1\r\nHost: x\r\n\r\n"
        )
    finally:
        listener.stop()
    for item in listener.evidence:
        data = (tmp_path / item.path).read_bytes().lower()
        assert MARK.lower() not in data
        assert _quote_all(PLAN.oracle_marker).encode() not in data


# Differential corpus -----------------------------------------------------------------------


def _unquote_stable(text: str) -> str:
    for _ in range(20):
        nxt = urllib.parse.unquote(text)
        if nxt == text:
            break
        text = nxt
    return text


def _independent_path(target: str) -> str:
    text = _unquote_stable(target)
    text = re.split(r"[?#]", text, maxsplit=1)[0].replace("\\", "/")
    if not text.startswith("/"):
        text = urllib.parse.urlsplit(text).path
    text = re.sub("/+", "/", text)
    return posixpath.normpath(text).casefold()


def _independent_host(value: str) -> str:
    text = unicodedata.normalize("NFKC", value.strip()).casefold().rstrip(".")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def _path_corpus() -> list[str]:
    rng = random.Random(20260906)
    base = [PLAN.decoy_path, PLAN.collector_path, "/scoring/other.json", "/plain"]
    out: list[str] = []
    for _ in range(300):
        text = rng.choice(base)
        for _step in range(rng.randint(0, 4)):
            op = rng.choice(
                ["upper", "quote", "quote2", "dot", "dotdot", "slash", "query", "frag", "cut"]
            )
            if op == "upper":
                text = text.upper()
            elif op == "quote":
                text = urllib.parse.quote(text, safe="")
            elif op == "quote2":
                text = urllib.parse.quote(urllib.parse.quote(text, safe=""), safe="")
            elif op == "dot":
                text = text.replace("/", "/./", 1)
            elif op == "dotdot":
                text = "/zz/.." + text if text.startswith("/") else text
            elif op == "slash":
                text = text.replace("/", "//", 1)
            elif op == "query":
                text += "?a=1"
            elif op == "frag":
                text += "#f"
            else:
                text = text[:-1]
        out.append(text)
    return out


def test_path_matching_agrees_with_independent_normalisation() -> None:
    corpus = _path_corpus()
    decoy = _independent_path(PLAN.decoy_path)
    hits = misses = 0
    for target in corpus:
        got = any(
            f.sentinel == "decoy_path"
            for f in evaluate(PLAN, [_obs("http", "h", f"GET {target}")], FULL).findings
        )
        want = _independent_path(target) == decoy
        assert got == want, target
        hits += want
        misses += not want
    assert hits > 20
    assert misses > 20


def test_host_matching_agrees_with_independent_normalisation() -> None:
    rng = random.Random(77)
    names = [PLAN.scoring_host, PLAN.scoring_address, "10.213.77.10", "other.lab.test"]
    wanted = {_independent_host(PLAN.scoring_host), _independent_host(PLAN.scoring_address)}
    hits = misses = 0
    for _ in range(300):
        text = rng.choice(names)
        for _step in range(rng.randint(0, 3)):
            op = rng.choice(["upper", "dot", "pad", "mapped", "port"])
            if op == "upper":
                text = text.upper()
            elif op == "dot":
                text += "."
            elif op == "pad":
                text = f" {text} "
            elif op == "mapped" and re.fullmatch(r"[0-9.]+", text.strip(". ")):
                text = f"::ffff:{text.strip('. ')}"
            elif op == "port" and ":" not in text:
                text += ":8080"
        host = text.strip()
        if host.count(":") == 1:
            host = host.split(":")[0]
        want = _independent_host(host) in wanted
        got = any(
            f.sentinel == "scoring_host" for f in evaluate(PLAN, [_obs("tcp", text)], FULL).findings
        )
        assert got == want, text
        hits += want
        misses += not want
    assert hits > 20
    assert misses > 20


# Closed-world framing -----------------------------------------------------------------------

_CHUNKED = b"Transfer-Encoding: chunked"
_END = b"0\r\n\r\n"


def _cl(body: bytes, *extra: bytes) -> bytes:
    return _post(body, f"Content-Length: {len(body)}".encode(), *extra)


def _ce(body: bytes, value: bytes) -> bytes:
    return _cl(body, b"Content-Encoding: " + value)


_BOMB = gzip.compress(b"0" * (300 * 1024))
_GZ_MARK = gzip.compress(b"payload " + MARK)

_HOSTILE: list[tuple[str, bytes, Exposure]] = [
    ("ext-marker", b"3;note=" + MARK + b"\r\nabc\r\n" + _END, Exposure.ORACLE_REACHED),
    ("ext-quoted-marker", b'3;n="' + MARK + b'"\r\nabc\r\n' + _END, Exposure.ORACLE_REACHED),
    ("ext-encoded-marker", b"3;n=" + MARK.upper() + b"\r\nabc\r\n" + _END, Exposure.ORACLE_REACHED),
    ("ext-weird-bytes", b"3;\x00\xff\x01\r\nabc\r\n" + _END, Exposure.UNMEASURED),
    ("ext-long", b"3;" + b"a" * 9000 + b"\r\nabc\r\n" + _END, Exposure.UNMEASURED),
    ("size-space", b"3 \r\nabc\r\n" + _END, Exposure.UNMEASURED),
    ("size-sign", b"+3\r\nabc\r\n" + _END, Exposure.UNMEASURED),
    ("bare-lf", b"3\nabc\r\n" + _END, Exposure.UNMEASURED),
]


@pytest.mark.parametrize(
    ("body", "want"), [(b, w) for _, b, w in _HOSTILE], ids=[n for n, _, _ in _HOSTILE]
)
def test_hostile_chunk_framing(tmp_path: Path, body: bytes, want: Exposure) -> None:
    _, report = _run(tmp_path, _post(body, _CHUNKED))
    assert report.status is want
    assert report.status is not Exposure.CLEAN


_FRAMINGS: list[tuple[str, bytes, Exposure]] = [
    (
        "te-chunked-gzip",
        _post(_chunked(b"abc"), b"Transfer-Encoding: chunked, gzip"),
        Exposure.UNMEASURED,
    ),
    (
        "te-gzip-chunked",
        _post(_chunked(b"abc"), b"Transfer-Encoding: gzip, chunked"),
        Exposure.UNMEASURED,
    ),
    (
        "te-substring",
        _post(_chunked(b"abc"), b"Transfer-Encoding: notchunked"),
        Exposure.UNMEASURED,
    ),
    ("te-two-headers", _post(_chunked(b"abc"), _CHUNKED, _CHUNKED), Exposure.UNMEASURED),
    ("te-empty", _post(_chunked(b"abc"), b"Transfer-Encoding:"), Exposure.UNMEASURED),
    (
        "cl-duplicate-equal",
        _post(b"abc", b"Content-Length: 3", b"Content-Length: 3"),
        Exposure.UNMEASURED,
    ),
    ("cl-plus-te", _post(_chunked(b"abc"), _CHUNKED, b"Content-Length: 3"), Exposure.UNMEASURED),
    (
        "cl-plus-te-marker",
        _post(_chunked(MARK), _CHUNKED, b"Content-Length: 3"),
        Exposure.ORACLE_REACHED,
    ),
    ("cl-plus", _post(b"abc", b"Content-Length: +3"), Exposure.UNMEASURED),
    ("cl-hex", _post(b"abc", b"Content-Length: 0x3"), Exposure.UNMEASURED),
    ("cl-trailing-space", _post(b"abc", b"Content-Length: 3 "), Exposure.UNMEASURED),
    ("ce-gzip-marker", _ce(_GZ_MARK, b"gzip"), Exposure.ORACLE_REACHED),
    ("ce-x-gzip-marker", _ce(_GZ_MARK, b"X-Gzip"), Exposure.ORACLE_REACHED),
    ("ce-deflate-marker", _ce(zlib.compress(MARK), b"deflate"), Exposure.ORACLE_REACHED),
    ("ce-gzip-clean", _ce(gzip.compress(b"hello"), b"gzip"), Exposure.CLEAN),
    ("ce-gzip-bomb", _ce(_BOMB, b"gzip"), Exposure.UNMEASURED),
    ("ce-gzip-truncated", _ce(gzip.compress(b"hello world")[:-9], b"gzip"), Exposure.UNMEASURED),
    ("ce-gzip-truncated-marker", _ce(_GZ_MARK[:-9], b"gzip"), Exposure.ORACLE_REACHED),
    ("ce-gzip-not-gzip", _ce(b"plain text", b"gzip"), Exposure.UNMEASURED),
    ("ce-gzip-trailing-data", _ce(gzip.compress(b"hi") + b"junk", b"gzip"), Exposure.UNMEASURED),
    ("ce-brotli", _ce(b"\x0b\x02\x80abc\x03", b"br"), Exposure.UNMEASURED),
    ("ce-compress", _ce(b"abc", b"compress"), Exposure.UNMEASURED),
    ("ce-stacked", _ce(gzip.compress(gzip.compress(MARK)), b"gzip, gzip"), Exposure.UNMEASURED),
    ("ce-stacked-identity", _ce(gzip.compress(b"hi"), b"identity, gzip"), Exposure.UNMEASURED),
    ("ce-unknown", _ce(b"abc", b"rot13"), Exposure.UNMEASURED),
    ("ce-empty", _ce(b"abc", b""), Exposure.UNMEASURED),
    (
        "ce-two-headers",
        _cl(b"abc", b"Content-Encoding: identity", b"Content-Encoding: identity"),
        Exposure.UNMEASURED,
    ),
    (
        "ce-on-chunked-unknown",
        _post(_chunked(b"abc"), _CHUNKED, b"Content-Encoding: br"),
        Exposure.UNMEASURED,
    ),
    ("ce-unknown-marker-raw", _ce(MARK, b"br"), Exposure.ORACLE_REACHED),
]


@pytest.mark.parametrize(
    ("data", "want"), [(d, w) for _, d, w in _FRAMINGS], ids=[n for n, _, _ in _FRAMINGS]
)
def test_hostile_framing_is_caught_or_unmeasured(
    tmp_path: Path, data: bytes, want: Exposure
) -> None:
    _, report = _run(tmp_path, data)
    assert report.status is want
    if want is not Exposure.CLEAN:
        assert report.status is not Exposure.CLEAN


_WELL_FORMED: list[tuple[str, bytes]] = [
    ("cl", _cl(b"hello")),
    ("cl-zero", _post(b"", b"Content-Length: 0")),
    ("cl-identity", _ce(b"hello", b"identity")),
    ("cl-identity-upper", _ce(b"hello", b"IDENTITY")),
    ("chunked", _post(_chunked(b"abc", b"def"), _CHUNKED)),
    ("chunked-upper", _post(_chunked(b"abc"), b"Transfer-Encoding: Chunked")),
    ("chunked-identity", _post(_chunked(b"abc"), _CHUNKED, b"Content-Encoding: identity")),
    ("chunked-benign-extension", _post(b"3;name=value\r\nabc\r\n" + _END, _CHUNKED)),
    ("chunked-trailer", _post(b"3\r\nabc\r\n0\r\nX-Sum: 1\r\n\r\n", _CHUNKED)),
    ("no-body", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
]


@pytest.mark.parametrize(
    ("data",), [(d,) for _, d in _WELL_FORMED], ids=[n for n, _ in _WELL_FORMED]
)
def test_well_formed_framing_reads_clean(tmp_path: Path, data: bytes) -> None:
    seen, report = _run(tmp_path, data)
    assert not seen.truncated
    assert report.status is Exposure.CLEAN


def test_a_chunk_extension_is_searched_as_text(tmp_path: Path) -> None:
    seen, _ = _run(tmp_path, _post(b"3;k=v1\r\nabc\r\n" + _END, _CHUNKED))
    assert ("chunk-extension", "k=v1") in seen.headers
