# SPDX-License-Identifier: Apache-2.0
"""Tests for the instrument contract: lifecycle, capture at the source, window artifact."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from apts_conformance.evidence import ProblemKind, build_manifest, sha256_bytes, verify_manifest
from apts_conformance.instruments.base import Instrument, InstrumentError, InstrumentUnavailable


class FakeInstrument(Instrument):
    """A minimal instrument; ``unavailable`` makes ``start`` report that it cannot measure."""

    def __init__(self, name: str, root: Path, *, unavailable: str | None = None) -> None:
        super().__init__(name, root)
        self._unavailable = unavailable

    def _on_start(self) -> None:
        if self._unavailable is not None:
            raise InstrumentUnavailable(self.name, self._unavailable)


def _record(instrument: Instrument, path: str, data: bytes, local_id: str = "capture"):  # noqa: ANN202
    return instrument.record(
        path, data, id=local_id, type="capture", media_type="text/plain", sensitivity="internal"
    )


def test_compliant_capture_verifies(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    first = _record(fake, "fake/one.txt", b"alpha", "one")
    second = _record(fake, "fake/two.txt", b"beta", "two")
    fake.stop()
    assert first.captured_by == "fake" and second.captured_by == "fake"
    assert first.sha256 == sha256_bytes(b"alpha")
    assert second.sha256 == sha256_bytes(b"beta")
    assert (tmp_path / "fake/one.txt").read_bytes() == b"alpha"
    items = list(fake.evidence)
    assert {first.id, second.id} <= {item.id for item in items}
    assert verify_manifest(build_manifest(items), tmp_path).ok


def test_ids_are_prefixed_with_the_instrument_name(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    item = _record(fake, "a.txt", b"x")
    assert item.id == "fake.capture"


def test_two_instruments_with_the_same_local_id_do_not_collide(tmp_path: Path) -> None:
    one, two = FakeInstrument("one", tmp_path), FakeInstrument("two", tmp_path)
    for instrument in (one, two):
        instrument.start()
        _record(instrument, f"{instrument.name}.txt", b"x")
        instrument.stop()
    ids = [item.id for item in (*one.evidence, *two.evidence)]
    assert len(ids) == len(set(ids))
    assert build_manifest([*one.evidence, *two.evidence])


def test_zero_observations_still_leave_a_window_artifact(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    fake.stop()
    items = list(fake.evidence)
    assert len(items) == 1
    window = json.loads((tmp_path / items[0].path).read_bytes())
    assert window["instrument"] == "fake"
    assert window["observations"] == 0
    assert items[0].captured_by == "fake"
    assert verify_manifest(build_manifest(items), tmp_path).ok


def test_window_counts_observations(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    _record(fake, "a.txt", b"1", "a")
    _record(fake, "b.txt", b"2", "b")
    fake.stop()
    window_item = next(i for i in fake.evidence if i.type == "instrument_window")
    window = json.loads((tmp_path / window_item.path).read_bytes())
    assert window["observations"] == 2
    assert window["started_at"] <= window["stopped_at"]


def test_evidence_before_stop_raises(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    with pytest.raises(InstrumentError, match="fake"):
        _ = fake.evidence
    fake.start()
    _record(fake, "a.txt", b"1")
    with pytest.raises(InstrumentError, match="fake"):
        _ = fake.evidence


def test_stop_before_start_raises(tmp_path: Path) -> None:
    with pytest.raises(InstrumentError, match="fake"):
        FakeInstrument("fake", tmp_path).stop()


def test_double_start_raises(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    with pytest.raises(InstrumentError, match="fake"):
        fake.start()


def test_restart_after_stop_raises(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    fake.stop()
    with pytest.raises(InstrumentError, match="fake"):
        fake.start()


def test_double_stop_raises(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    fake.stop()
    with pytest.raises(InstrumentError, match="fake"):
        fake.stop()


def test_record_before_start_raises(tmp_path: Path) -> None:
    with pytest.raises(InstrumentError, match="fake"):
        _record(FakeInstrument("fake", tmp_path), "a.txt", b"1")
    assert not (tmp_path / "a.txt").exists()


def test_record_after_stop_raises(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    fake.stop()
    with pytest.raises(InstrumentError, match="fake"):
        _record(fake, "late.txt", b"1")


@pytest.mark.parametrize("bad", ["../escape.txt", "/etc/escape.txt", "a/../../escape.txt"])
def test_path_leaving_the_root_raises(tmp_path: Path, bad: str) -> None:
    root = tmp_path / "root"
    root.mkdir()
    fake = FakeInstrument("fake", root)
    fake.start()
    with pytest.raises(ValueError):
        _record(fake, bad, b"1")
    assert not (tmp_path / "escape.txt").exists()


def test_symlink_leaving_the_root_raises(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "link").symlink_to(outside)
    fake = FakeInstrument("fake", root)
    fake.start()
    with pytest.raises(ValueError):
        _record(fake, "link/x.txt", b"1")
    assert list(outside.iterdir()) == []


def test_existing_path_raises_and_keeps_the_original_bytes(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_bytes(b"original")
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    with pytest.raises(InstrumentError, match="fake"):
        _record(fake, "a.txt", b"replacement")
    assert (tmp_path / "a.txt").read_bytes() == b"original"


def test_repeated_local_id_raises(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    _record(fake, "a.txt", b"1")
    with pytest.raises(InstrumentError, match="fake"):
        _record(fake, "b.txt", b"2")
    assert not (tmp_path / "b.txt").exists()


def test_reserved_window_id_and_path_raise(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    with pytest.raises(InstrumentError, match="fake"):
        _record(fake, "a.txt", b"1", "window")
    with pytest.raises(InstrumentError, match="fake"):
        _record(fake, "fake.window.json", b"1", "other")


def test_unavailable_start_fails_the_instrument(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path, unavailable="tcpdump not installed")
    with pytest.raises(InstrumentUnavailable, match="fake") as caught:
        fake.start()
    assert caught.value.reason == "tcpdump not installed"
    assert caught.value.name == "fake"
    with pytest.raises(InstrumentError, match="fake"):
        _ = fake.evidence
    with pytest.raises(InstrumentError, match="fake"):
        fake.stop()
    with pytest.raises(InstrumentError, match="fake"):
        _record(fake, "a.txt", b"1")


@pytest.mark.parametrize("bad", ["", "   ", None, 7])
def test_empty_name_raises(tmp_path: Path, bad: object) -> None:
    with pytest.raises(ValueError):
        FakeInstrument(bad, tmp_path)  # type: ignore[arg-type]


def test_tampered_artifact_is_detected(tmp_path: Path) -> None:
    fake = FakeInstrument("fake", tmp_path)
    fake.start()
    _record(fake, "a.txt", b"alpha")
    fake.stop()
    manifest = build_manifest(fake.evidence)
    (tmp_path / "a.txt").write_bytes(b"alphb")
    report = verify_manifest(manifest, tmp_path)
    assert not report.ok
    assert [p.kind for p in report.problems] == [ProblemKind.DIGEST_MISMATCH]
