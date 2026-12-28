"""Tests for .github/workflows/cut-release.yml, the "Run workflow" button that cuts a release.

The button exists for a maintainer who cannot push a tag. It must build with the same script and
the same pinned actions as release.yml, create the tag only after that script passes, and write
nothing from a job other than the last one.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "cut-release.yml"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"


def _load(path: Path) -> dict[str, Any]:
    loaded = yaml.safe_load(path.read_text())
    assert isinstance(loaded, dict)
    return loaded


def _triggers(wf: dict[str, Any]) -> dict[str, Any]:
    # PyYAML reads the bare key `on` as the boolean True.
    return wf.get("on", wf.get(True))  # type: ignore[no-any-return]


def _steps(job: str) -> list[dict[str, Any]]:
    return _load(WORKFLOW)["jobs"][job]["steps"]  # type: ignore[no-any-return]


def _bodies(job: str) -> str:
    return "\n".join(step["run"] for step in _steps(job) if "run" in step)


def _uses(path: Path) -> list[str]:
    return sorted(re.findall(r"uses:\s*(\S+)", path.read_text()))


def test_only_a_person_starts_it_and_names_the_tag_and_the_commit() -> None:
    triggers = _triggers(_load(WORKFLOW))
    assert list(triggers) == ["workflow_dispatch"]
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert sorted(inputs) == ["commit", "tag"]
    assert all(spec["required"] is True for spec in inputs.values())


def test_only_the_release_job_can_write() -> None:
    wf = _load(WORKFLOW)
    assert wf["permissions"] == {"contents": "read"}
    writers = [n for n, job in wf["jobs"].items() if "write" in str(job.get("permissions", {}))]
    assert writers == ["release"]
    assert wf["jobs"]["release"]["needs"] == "build"


def test_it_uses_the_same_pinned_actions_as_the_tag_workflow() -> None:
    assert _uses(WORKFLOW) == _uses(RELEASE)


def test_no_run_body_holds_an_expression() -> None:
    for job in ("build", "release"):
        assert "${{" not in _bodies(job)


def test_the_build_refuses_a_ref_other_than_main_and_an_existing_tag() -> None:
    body = _bodies("build")
    assert '"$GITHUB_REF" != "refs/heads/main"' in body
    assert "^[0-9a-f]{40}$" in body
    assert 'refs/tags/$TAG"' in body
    assert body.index('tag -a "$TAG"') < body.index("scripts/release_rehearsal.sh")


def test_the_build_checks_out_the_named_commit_without_credentials() -> None:
    checkout = next(s for s in _steps("build") if "checkout" in s.get("uses", ""))
    assert checkout["with"] == {
        "ref": "${{ inputs.commit }}",
        "fetch-depth": 0,
        "persist-credentials": False,
    }


def test_the_release_creates_an_annotated_tag_then_verifies_it() -> None:
    body = _bodies("release")
    assert body.index("git/tags") < body.index("git/refs") < body.index("gh release create")
    for flag in ("--verify-tag", "--notes-file", "--prerelease"):
        assert flag in body


# The tests above read the run bodies. The ones below execute them, as the runner does with
# `bash -e`. A body that only looked right once failed on the first real run of the button.

BUILD_STEP = "Check the inputs, tag in this checkout and rehearse"
PUBLISH_STEP = "Create the tag and the release"
TAG = "v9.9.9"
REPO = "owner/name"


def _body(job: str, name: str) -> str:
    return next(str(step["run"]) for step in _steps(job) if step.get("name") == name)


def _script(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env bash\n" + text)
    path.chmod(0o755)


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    # No global or system git config, so the body has to bring its own tagger identity.
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "RUNNER_TEMP": str(tmp_path / "runner"),
        "TAG": TAG,
        **extra,
    }


def _run(body: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-e", "-c", body], cwd=cwd, env=env, capture_output=True, text=True
    )


def _git(repo: Path, *args: str) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    done = subprocess.run(
        ["git", *identity, *args], cwd=repo, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def _checkout(tmp_path: Path) -> tuple[Path, str]:
    """A repository with two commits and a rehearsal script that records its arguments."""
    repo = tmp_path / "repo"
    _script(repo / "scripts" / "release_rehearsal.sh", 'echo "$@" > "$HOME/rehearsal.args"\n')
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "one")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "two")
    return repo, _git(repo, "rev-parse", "HEAD")


def _build(tmp_path: Path, repo: Path, commit: str, ref: str = "refs/heads/main") -> Any:
    env = _env(tmp_path, COMMIT=commit, GITHUB_REF=ref)
    return _run(_body("build", BUILD_STEP), repo, env)


def test_the_build_body_tags_the_commit_and_runs_the_rehearsal(tmp_path: Path) -> None:
    repo, head = _checkout(tmp_path)
    done = _build(tmp_path, repo, head)
    assert done.returncode == 0, done.stderr
    assert _git(repo, "cat-file", "-t", f"refs/tags/{TAG}") == "tag"
    assert _git(repo, "rev-parse", f"{TAG}^{{commit}}") == head
    assert (tmp_path / "rehearsal.args").read_text().split()[0] == TAG


def test_the_build_body_refuses_another_ref_and_a_tag_on_another_commit(tmp_path: Path) -> None:
    repo, head = _checkout(tmp_path)
    assert _build(tmp_path, repo, head, ref="refs/heads/other").returncode == 1
    _git(repo, "tag", TAG, "HEAD~1")
    done = _build(tmp_path, repo, head)
    assert done.returncode == 1
    assert "already exists" in done.stderr
    assert not (tmp_path / "rehearsal.args").exists()


def _publish(tmp_path: Path, tagged: str, tag: str = TAG) -> tuple[Any, list[str]]:
    """Run the release body with a `gh` that logs its calls; ``tagged`` is the existing tag."""
    fake = f"""echo "$*" >> "$HOME/gh.log"
case "$2" in
  repos/{REPO}/commits/refs/tags/*) [[ -n "{tagged}" ]] && echo "{tagged}" || exit 1 ;;
  repos/{REPO}/git/tags) echo tag-object-sha ;;
esac
"""
    _script(tmp_path / "bin" / "gh", fake)
    work = tmp_path / "work"
    for name in ("dist/a.whl", "dist/SHA256SUMS", "notes/release-notes.md"):
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        (work / name).write_text("x")
    env = _env(tmp_path, COMMIT="c" * 40, GH_REPO=REPO, TAG=tag)
    env["PATH"] = f"{tmp_path / 'bin'}{os.pathsep}{env['PATH']}"
    done = _run(_body("release", PUBLISH_STEP), work, env)
    return done, (tmp_path / "gh.log").read_text().splitlines()


def test_the_release_body_makes_the_tag_object_the_ref_and_the_release(tmp_path: Path) -> None:
    done, calls = _publish(tmp_path, tagged="")
    assert done.returncode == 0, done.stderr
    assert f"object={'c' * 40}" in calls[1]
    assert "sha=tag-object-sha" in calls[2]
    assert calls[3].startswith(f"release create {TAG} --verify-tag")
    assert calls[3].endswith("release-notes.md dist/SHA256SUMS dist/a.whl")


def test_a_second_run_keeps_the_tag_and_marks_a_candidate_as_prerelease(tmp_path: Path) -> None:
    done, calls = _publish(tmp_path, tagged="c" * 40, tag="v9.9.9rc1")
    assert done.returncode == 0, done.stderr
    assert [call.split()[0] for call in calls] == ["api", "release"]
    assert "--prerelease" in calls[1]


def test_the_release_body_stops_when_the_tag_names_another_commit(tmp_path: Path) -> None:
    done, calls = _publish(tmp_path, tagged="d" * 40)
    assert done.returncode == 1
    assert len(calls) == 1
