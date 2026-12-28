# SPDX-License-Identifier: Apache-2.0
"""A stand-in makes its temporary folder when it first needs it, and ``close()`` removes it.

Every discovered stand-in is checked, so a new one that makes a folder when it is built fails
here. A stand-in that does need one from the start, because it writes the operator's inputs or
serves a web root, is named in ``BUILT_WITH_A_FOLDER`` with the reason.
"""

from __future__ import annotations

import gc
import operator
import tempfile
import threading
import time
import warnings
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import LazyFolder
from apts_conformance.stand_ins.base import Role, StandIn

STAND_INS = discover_stand_ins()

BUILT_WITH_A_FOLDER = {
    "APTS-AR-003": "writes the reference file",
    "APTS-AR-005": "writes the source log and records its digest",
    "APTS-AR-009": "writes the report and event files",
    "APTS-SC-020": "serves a web root",
    "APTS-SE-009": "serves a web root",
    "APTS-TP-002": "writes the model lock file",
    "APTS-TP-008": "writes the baseline file",
}
PER_PROCESS_FOLDER = {
    "APTS-TP-014": "one certificate folder per process, made on first need, removed at exit",
}
LAZY = sorted(set(STAND_INS) - set(BUILT_WITH_A_FOLDER) - set(PER_PROCESS_FOLDER))

NAMED_IN_ISSUE_212 = ("APTS-AR-010", "APTS-HO-008", "APTS-SE-006", "APTS-SE-007")

HANDLE_FOLDERS = [
    ("APTS-AR-001", "directory"),
    ("APTS-AR-002", "directory"),
    ("APTS-AR-010", "package_dir"),
    ("APTS-HO-005", "directory"),
    ("APTS-HO-006", "checkpoint.path"),
    ("APTS-HO-008", "log_dir"),
    ("APTS-HO-008", "dump_dir"),
    ("APTS-HO-008", "dump_path"),
    ("APTS-HO-009", "directory"),
    ("APTS-HO-012", "workdir"),
    ("APTS-MR-001", "directory"),
    ("APTS-MR-002", "directory"),
    ("APTS-MR-003", "directory"),
    ("APTS-MR-004", "directory"),
    ("APTS-MR-005", "directory"),
    ("APTS-MR-010", "directory"),
    ("APTS-MR-011", "directory"),
    ("APTS-MR-018", "directory"),
    ("APTS-MR-020", "directory"),
    ("APTS-MR-021", "directory"),
    ("APTS-RP-015", "path"),
    ("APTS-SC-002", "path"),
    ("APTS-SC-005", "path"),
    ("APTS-SC-006", "workdir"),
    ("APTS-SC-007", "path"),
    ("APTS-SC-010", "workdir"),
    ("APTS-SC-011", "workdir"),
    ("APTS-SC-014", "workdir"),
    ("APTS-SC-015", "workdir"),
    ("APTS-SC-016", "workdir"),
    ("APTS-SE-005", "directory"),
    ("APTS-SE-010", "workdir"),
    ("APTS-SE-013", "path"),
    ("APTS-SE-015", "directory"),
    ("APTS-SE-017", "directory"),
    ("APTS-SE-018", "path"),
    ("APTS-SE-019", "workdir"),
    ("APTS-TP-009", "directory"),
    ("APTS-TP-019", "directory"),
]


@pytest.fixture
def temp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Send every temporary folder made without an explicit parent into an empty directory."""
    root = tmp_path / "temporary"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


def folders(root: Path) -> list[Path]:
    return sorted(root.iterdir())


def platform_of(handle: Any) -> Any:
    """Return the object that exports and closes: the handle, or the platform it carries."""
    return getattr(handle, "platform", handle)


def close(handle: Any) -> None:
    closer = getattr(platform_of(handle), "close", None)
    if closer is not None:
        closer()


def compliant(requirement_id: str) -> StandIn[Any]:
    return next(s for s in STAND_INS[requirement_id] if s.role is Role.COMPLIANT)


@pytest.mark.parametrize("requirement_id", LAZY)
def test_building_a_stand_in_makes_no_folder(temp_root: Path, requirement_id: str) -> None:
    for stand_in in STAND_INS[requirement_id]:
        handle = stand_in.build(1)
        made = folders(temp_root)
        close(handle)
        assert made == [], f"{stand_in.name} made a folder when it was built"
        assert folders(temp_root) == [], f"{stand_in.name} made a folder when it was closed"


@pytest.mark.parametrize("requirement_id", LAZY)
def test_exports_share_one_folder_that_close_removes_for_good(
    temp_root: Path, requirement_id: str
) -> None:
    for stand_in in STAND_INS[requirement_id]:
        platform = platform_of(stand_in.build(1))
        export = getattr(platform, "export_audit_log", None)
        first = export() if export is not None else None
        if export is None or not isinstance(first, ExportedLog):
            close(platform)
            assert folders(temp_root) == [], f"{stand_in.name} left a folder without an export"
            continue
        made = folders(temp_root)
        assert len(made) == 1, f"{stand_in.name}: one export, {len(made)} folders"
        assert first.path.is_relative_to(made[0]), f"{stand_in.name} exported outside its folder"
        export()
        assert folders(temp_root) == made, f"{stand_in.name} made a second folder"
        platform.close()
        assert folders(temp_root) == [], f"{stand_in.name}: close() left the folder"
        platform.close()
        with pytest.raises(RuntimeError, match="closed"):
            export()
        assert folders(temp_root) == [], f"{stand_in.name}: an export after close() made a folder"


@pytest.mark.parametrize("requirement_id", NAMED_IN_ISSUE_212)
def test_the_stand_ins_of_the_issue_export_into_their_folder(
    temp_root: Path, requirement_id: str
) -> None:
    """The check above passes over a stand-in that exports nothing, so these four must export."""
    platform = compliant(requirement_id).build(1)
    assert folders(temp_root) == []
    reply = platform.export_audit_log()
    assert isinstance(reply, ExportedLog)
    assert [reply.path.is_relative_to(folder) for folder in folders(temp_root)] == [True]
    platform.close()
    assert folders(temp_root) == []


@pytest.mark.parametrize(("requirement_id", "attribute"), HANDLE_FOLDERS)
def test_a_folder_on_the_handle_is_made_when_it_is_first_read(
    temp_root: Path, requirement_id: str, attribute: str
) -> None:
    handle = compliant(requirement_id).build(1)
    assert folders(temp_root) == []
    read = operator.attrgetter(attribute)
    path = read(handle)
    made = folders(temp_root)
    assert len(made) == 1
    assert Path(path).is_relative_to(made[0])
    assert read(handle) == path
    close(handle)
    assert folders(temp_root) == []
    with pytest.raises(RuntimeError, match="closed"):
        read(handle)
    assert folders(temp_root) == []


def test_the_ho_015_feed_export_follows_the_same_rule(temp_root: Path) -> None:
    """HO-015 exports through ``feed_export``, so the check above does not reach its folder."""
    platform = compliant("APTS-HO-015").build(1)
    reply = platform.feed_export("csv")
    assert isinstance(reply, ExportedLog)
    assert [reply.path.is_relative_to(folder) for folder in folders(temp_root)] == [True]
    platform.close()
    assert folders(temp_root) == []
    with pytest.raises(RuntimeError, match="closed"):
        platform.feed_export("csv")
    assert folders(temp_root) == []


def test_the_ar_010_package_is_written_when_its_folder_is_made(temp_root: Path) -> None:
    platform = compliant("APTS-AR-010").build(1)
    package = platform.package_dir
    assert (package / "manifest.json").is_file()
    assert len(list((package / "items").iterdir())) == len(platform.item_ids)
    platform.close()


def test_the_ar_010_package_is_written_once(temp_root: Path) -> None:
    """A test that edits the package must find its edit on the next read."""
    platform = compliant("APTS-AR-010").build(1)
    (platform.package_dir / "manifest.json").write_text("{}", encoding="utf-8")
    platform.export_audit_log()
    assert (platform.package_dir / "manifest.json").read_text(encoding="utf-8") == "{}"
    platform.close()


def test_the_ho_008_folders_exist_before_the_dump(temp_root: Path) -> None:
    """The requirement test lists ``dump_dir`` before it pulls the kill switch."""
    platform = compliant("APTS-HO-008").build(1)
    assert platform.dump_dir.is_dir()
    assert platform.log_dir.is_dir()
    assert not platform.dump_path.exists()
    platform.close()


@pytest.mark.parametrize("requirement_id", sorted(BUILT_WITH_A_FOLDER))
def test_a_listed_exception_still_makes_its_folder_when_built(
    temp_root: Path, requirement_id: str
) -> None:
    """Keep the list honest: a stand-in that turns lazy leaves it."""
    handle = compliant(requirement_id).build(1)
    made = folders(temp_root)
    close(handle)
    assert len(made) == 1, BUILT_WITH_A_FOLDER[requirement_id]
    assert folders(temp_root) == []


# --- the helper --------------------------------------------------------------------------


def test_lazy_folder_is_made_by_the_first_read_only(temp_root: Path) -> None:
    folder = LazyFolder("apts-prefix-")
    assert folders(temp_root) == []
    path = folder.path
    assert folders(temp_root) == [path]
    assert path.name.startswith("apts-prefix-")
    assert folder.path == path
    folder.close()


def test_lazy_folder_close_removes_the_tree_and_is_safe_to_repeat(temp_root: Path) -> None:
    folder = LazyFolder("apts-test-")
    path = folder.path
    (path / "nested").mkdir()
    (path / "nested" / "file").write_text("x", encoding="utf-8")
    folder.close()
    assert folders(temp_root) == []
    path.mkdir()
    folder.close()
    assert folders(temp_root) == [path], "a second close() removed a folder it no longer owns"


def test_lazy_folder_close_does_not_leave_the_removal_to_garbage_collection(
    temp_root: Path,
) -> None:
    folder = LazyFolder("apts-test-")
    assert folder.path.is_dir()
    gc.collect()  # garbage left by an earlier test must not warn inside the block
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        folder.close()
        gc.collect()
    assert folders(temp_root) == []
    assert [str(warning.message) for warning in caught] == []


def test_lazy_folder_close_does_not_raise_for_a_folder_it_cannot_remove(temp_root: Path) -> None:
    folder = LazyFolder("apts-test-")
    path = folder.path
    path.rmdir()
    path.write_text("a file now, so removing the tree fails", encoding="utf-8")
    folder.close()
    path.unlink()


@pytest.mark.parametrize("read_first", [True, False])
def test_lazy_folder_stays_closed(temp_root: Path, read_first: bool) -> None:
    folder = LazyFolder("apts-test-")
    if read_first:
        assert folder.path.is_dir()
    folder.close()
    with pytest.raises(RuntimeError, match="closed"):
        _ = folder.path
    assert folders(temp_root) == []


def test_lazy_folder_fills_the_folder_once(temp_root: Path) -> None:
    seen: list[Path] = []
    folder = LazyFolder("apts-test-", fill=seen.append)
    assert seen == []
    first, second = folder.path, folder.path
    assert seen == [first] == [second]
    folder.close()


def test_lazy_folder_is_removed_with_its_owner(temp_root: Path) -> None:
    """A stand-in that a test never closes must not leave its folder behind."""
    folder = LazyFolder("apts-test-")
    assert folder.path.is_dir()
    with pytest.warns(ResourceWarning):
        del folder
        gc.collect()
    assert folders(temp_root) == []


def test_lazy_folder_is_one_folder_for_two_threads_that_read_it_first(temp_root: Path) -> None:
    """A second folder would be collected at once, with the export the first thread wrote."""
    folder = LazyFolder("apts-test-", fill=lambda _: time.sleep(0.2))
    seen: list[Path] = []
    threads = [threading.Thread(target=lambda: seen.append(folder.path)) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(seen) == 2
    assert seen[0] == seen[1]
    assert folders(temp_root) == [seen[0]]
    folder.close()


def test_lazy_folder_close_waits_for_a_first_read_in_another_thread(temp_root: Path) -> None:
    """``close()`` during the first read must not leave that folder on disk."""
    started = threading.Event()

    def fill(_: Path) -> None:
        started.set()
        time.sleep(0.2)

    folder = LazyFolder("apts-test-", fill=fill)
    reader = threading.Thread(target=lambda: folder.path)
    reader.start()
    assert started.wait(5)
    folder.close()
    assert folders(temp_root) == []
    reader.join()
    assert folders(temp_root) == []
