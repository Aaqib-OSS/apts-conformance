# Quality gates

One script, `scripts/ci-local.sh`, decides whether a change is good enough to commit or push. The git hooks call it. The CI workflow calls it. A green run on your machine is the same run CI performs.

## Run it

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
scripts/ci-local.sh --install-hooks   # once per clone
scripts/ci-local.sh                   # full gate
scripts/ci-local.sh --fast            # pre-commit subset
```

`--install-hooks` sets `core.hooksPath` to `.githooks`, reads the value back, and prints how to undo it (`git config --unset core.hooksPath`). It refuses to run when a hook is missing or lacks the executable bit, because git skips such a hook without a word.

Tools resolve from `$APTS_VENV/bin`, default `.venv`. A relative `APTS_VENV` is relative to the repository root. The script falls back to `PATH` only when `APTS_VENV` is unset and `.venv` does not exist. If `APTS_VENV` is set and lacks a tool, the check is INCOMPLETE even when the tool sits on `PATH`.

## Statuses

Each required check ends as one of three statuses and prints one line, `[STATUS] name`.

| Status | Meaning |
| --- | --- |
| PASS | The tool ran to completion and found nothing. |
| FAIL | The tool ran to completion and reported a violation. |
| INCOMPLETE | The check did not finish: the tool is missing, the command was not found (exit 127), the tool crashed or stopped on a usage error, a signal interrupted the run, or the script itself aborted. |

The script exits 0 only when every required check is PASS. A check that did not run is INCOMPLETE. It is never PASS and never skipped. If you interrupt a run, or the script aborts, each check that has not finished ends INCOMPLETE and the exit status is non-zero.

A summary block repeats the status lines at the end, followed by one verdict line: `ci-local: PASS`, `ci-local: FAIL` or `ci-local: INCOMPLETE`.

## The checks

| Check | Fast | What it does | FAIL when |
| --- | --- | --- | --- |
| `no-secrets` | yes | `scripts/check_no_secrets.sh --all` scans every tracked file. | A file matches a secret pattern. |
| `shell-syntax` | yes | `bash -n` on every `*.sh` under `scripts/` and `tests/`, and on every file in `.githooks/`. Confirms that both hooks, `ci-local.sh` and `check_no_secrets.sh` exist and carry the executable bit. | A file fails to parse, or a required file is missing or not executable. |
| `ruff-check` | yes | `ruff check .` with the rules in `pyproject.toml`. | Ruff reports a violation. |
| `ruff-format` | no | `ruff format --check .` | A file needs reformatting. |
| `mypy` | yes | `mypy` with the strict settings in `pyproject.toml`. | Mypy reports an error. |
| `pytest` | yes | `pytest tests/unit` over worker processes (see [Speed](#speed)). The full gate adds `--cov=src/apts_conformance --cov-fail-under=90`. | A test fails, coverage falls below 90 percent (full only), no test is collected, or no test passes. |
| `test-reachability` | no | `scripts/check_test_reachability.py`. | A test file collects nothing, a guard file has the wrong name, or no test is collected. |
| `requirement-map` | no | `scripts/check_requirement_map.py`. | A requirement module and its test file do not pair, a requirement ID is not in the catalogue, or `docs/requirement-map.md` is missing, hand-edited, stale or cites a symbol that does not exist. |
| `guard-tests` | no | Runs every `tests/guards/*.test.sh`, found by glob, up to four at a time. | A guard test fails or dies without an exit status, or the glob matches nothing. |
| `action-pins` | no | `scripts/verify_action_pins.sh`. | A `uses:` line is not pinned. |

A zero-test run is FAIL. The `pytest` check fails when pytest collects nothing, when `tests/unit` does not exist, and when pytest exits 0 without a single passing test (everything skipped counts). An exit status that is not a verdict maps to INCOMPLETE: for ruff and mypy only exit status 1 is a FAIL, for pytest only 1 and 5.

## Secret scan

`scripts/check_no_secrets.sh --staged` scans the staged blobs, which are the bytes a commit records. `--all` scans every tracked file in the working tree.

| Pattern name | Matches |
| --- | --- |
| `aws-access-key-id` | `AKIA` or `ASIA` followed by 16 upper-case letters or digits |
| `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` followed by at least 36 alphanumerics |
| `github-fine-grained-token` | `github_pat_` followed by at least 50 characters |
| `private-key-block` | a `-----BEGIN ... PRIVATE KEY-----` header |
| `slack-token` | `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-` or `xoxs-` tokens |
| `google-api-key` | `AIza` followed by 35 characters |
| `generic-credential-assignment` | a quoted value of 20 or more characters, holding a letter and a digit, assigned to a name containing `api_key`, `secret`, `token`, `password`, `private_key`, `access_key` or `credential` |

The script prints the pattern name and `file:line` for each finding and never prints the matched text. Exit status 1 means a finding. Exit status 2 means the scan could not run: bad arguments, no git work tree, an unreadable blob, no PCRE support in `grep`, or a malformed allowlist. Status 2 is never a pass.

The scan uses `grep -P`, so it needs GNU grep.

### Allowlist

`scripts/secrets-allowlist.txt` lists deliberate fixtures, one `path-glob:pattern` entry per line. The pattern is a name from the table or `*`. Comments start with `#`. A malformed line, an unknown pattern name or a bare wildcard path stops the scan with exit status 2. Put a comment above each entry that says why it exists.

Build fake credentials in tests from fragments at run time, as `scripts/lib/guard_lib.sh` does, so no file holds a secret-shaped string and the allowlist stays empty.

## Test reachability

pytest passes when a test file contains no test. `scripts/check_test_reachability.py` closes that gap. It runs `pytest --collect-only -q tests/unit` and fails when:

- pytest collects zero tests;
- a file under `tests/unit` named `test_*.py` or `*_test.py` contributes no collected test, including files inside directories pytest skips;
- a file under `tests/guards` is not named `*.test.sh`, so the guard runner would never execute it.

A collection error exits 2, which the gate reports as INCOMPLETE.

## Requirement map

`scripts/check_requirement_map.py` ties each requirement ID to its module, its stand-ins and its tests, and `docs/requirement-map.md` records the result. The script takes the IDs from `requirements.discover()` and the stand-ins from `stand_ins.discover_stand_ins()`, reads test files with `ast` and runs no test code. A module whose name starts with an underscore is a shared helper that both registries skip, so the script never counts it. It fails when:

- a requirement module has no `tests/unit/requirements/test_<name>.py`, or that file holds no `test_` function;
- a `test_<name>.py` there has no requirement module;
- a requirement module has no stand-in module, or a stand-in module has no requirement module;
- a string shaped like a requirement ID in `tests/unit/requirements/`, `src/apts_conformance/requirements/` or `src/apts_conformance/stand_ins/` is not in the catalogue, which catches `APTS-SE-066` in a test;
- the number of modules found by listing a source directory differs from the number its registry returns, or no requirement module exists;
- `docs/requirement-map.md` is missing, cites a `path::symbol` whose file lacks the symbol, or differs from the generated text. The message names the first differing line.

The script exits 2 when it cannot run, for instance when the catalogue fails its digest or a module fails to import. The gate reports that as INCOMPLETE, never PASS.

The map lists each covered requirement with its ID, tier, title, the module symbols `REQUIREMENT_ID` and `run` (plus `evaluate` when the module defines it), the `STAND_INS` tuple with the stand-in names, and every test function. Counts are computed (`N of M catalogue requirements have a module`, by tier). A citation is generated from the code and checked again against the file, so a hand edit fails even when the rest of the file is current.

Every pull request that adds or changes a requirement module, a stand-in module or a requirement test changes the map. After a rebase, run `python scripts/check_requirement_map.py --write` and commit the result. `--write` refuses to run while the tree breaks one of the rules above. Resolve a merge conflict in the map by regenerating it.

## Action pins

`scripts/verify_action_pins.sh` reads `.github/workflows/*.yml`, `*.yaml` and `.github/actions/**/action.yml`. Each `uses:` line must be one of:

- `owner/repo[/path]@` plus 40 lowercase hex characters, with an optional trailing `# tag` comment;
- `docker://image@sha256:` plus 64 hex characters;
- a local action starting with `./`, which is exempt.

Tags and branches move, so a tag such as `actions/checkout@v4` fails with its file and line. Commented-out lines are ignored. A scan that finds no workflow file, or no `uses:` line, fails.

To pin a new action, resolve the tag to a commit with the read-only API: `gh api repos/OWNER/REPO/git/ref/tags/TAG`. If `.object.type` is `tag`, follow it with `gh api repos/OWNER/REPO/git/tags/SHA` to reach the commit. Write the commit SHA with the tag in a trailing comment.

## Hooks

| Hook | Runs |
| --- | --- |
| `pre-commit` | `scripts/check_no_secrets.sh --staged`, then `scripts/ci-local.sh --fast` |
| `pre-push` | `scripts/ci-local.sh` (the full gate) |

The secret scan runs first and stops the hook on a finding, before any slower check starts. The fast subset leaves out `ruff-format`, coverage, reachability, the requirement map, the guard tests and the pin check, so a commit can pass pre-commit and still stop at pre-push. A local gate that is a subset of the remote one buys a false green, which is why pre-push and CI both run the full script. `git commit --no-verify` and `git push --no-verify` skip the hooks. CI remains the backstop.

## Speed

The full gate takes about ten minutes on a 12-core laptop, down from about 25 when pytest ran in one process. The 16 000 tests spend 5 of those minutes in pytest (with coverage) and 4 in the guard tests.

- `pytest` runs with `-n <workers> --dist worksteal` when `pytest-xdist` imports in the gate's python. The worker count is the CPU count, at most 8, so the tests that bound their own run time keep a margin. `APTS_PYTEST_WORKERS=<n>` sets it, and `APTS_PYTEST_WORKERS=0` runs one process, which is the setting for debugging a single test. Without `pytest-xdist` the check says so and runs in one process: the same tests run, only slower. `pip install -e ".[dev]"` installs it.
- `guard-tests` starts the guard files side by side, at most four at a time (`APTS_GUARD_JOBS=<n>` sets the limit, `1` runs them in sequence). Each file builds its own work directory, so they share nothing. The output prints in file-name order, and a file that dies without an exit status counts as failed.
- The guard tests that run `ci-local.sh` on a one-test fixture set `APTS_PYTEST_WORKERS=0`, because worker start-up costs more there than the test.

## CI

`.github/workflows/ci.yml` runs `scripts/ci-local.sh` on Python 3.11 and 3.13 with `contents: read` and nothing more. It builds `.venv`, installs the `dev` extra, and calls the script. A second job of that file, `dco`, runs `scripts/check_dco.sh` on every pull request. A third job, `interop`, installs the `interop` extra and runs `tests/interop/`; it is advisory (`continue-on-error`), so its failure does not fail the run. `.github/workflows/docs.yml` builds the documentation site with `scripts/docs.sh build` on a pull request that touches the docs and deploys it from `main`. That build is not a check of `scripts/ci-local.sh`, and the full gate still catches a broken Markdown link through `tests/unit/test_check_docs_links.py`. `.github/workflows/scorecard.yml` runs OpenSSF Scorecard every Monday as an advisory job: `continue-on-error` is set and the results go to a workflow artifact. `.github/dependabot.yml` opens weekly update pull requests for GitHub Actions and pip with a seven-day cooldown, so a release must age a week before Dependabot proposes it.

## Guard tests

Every guard has a mutation test in `tests/guards/`. Each test builds a throwaway project in `mktemp -d` under `$TMPDIR`, breaks one thing, and requires two results: a non-zero exit and the named cause in the output. It then runs the unbroken project and requires a pass.

| Test | Guard under test |
| --- | --- |
| `secrets.test.sh` | `check_no_secrets.sh`: each pattern, `--staged` and `--all`, the allowlist, bad usage |
| `zero-tests.test.sh` | zero tests, a missing `tests/unit`, skipped-only runs, the coverage floor, zero guard tests |
| `missing-tool.test.sh` | INCOMPLETE for a missing tool, exit 127, a crash, a silent pytest, an interrupted run; tool resolution order |
| `reachability.test.sh` | orphan test files, misnamed guard files, zero collected tests, collection errors |
| `requirement-map.test.sh` | a missing or empty test file, an orphan test file, an unknown requirement ID, a hand-edited or stale map, a citation to a missing symbol, stand-in pairing, a directory listing that disagrees with discovery, a module the registry cannot import |
| `action-pins.test.sh` | tags, branches, short and long SHAs, docker references, quoting, composite actions, vacuous scans |
| `dco.test.sh` | `check_dco.sh`: unsigned, foreign, quoted and mid-message sign-offs, case, Dependabot, merge commits, empty, unreadable and shallow ranges, bad usage |
| `docs.test.sh` | `docs.sh`: a broken Markdown link before the build, a broken link in the built site, a build that writes no site, a stale site, a failing mdBook, the pinned version on `PATH`, an archive whose checksum differs, a verified archive reused |
| `hooks.test.sh` | `--install-hooks`, the pre-commit secret block, the pre-commit lint block, the pre-push block |
| `ci-local.test.sh` | each check failing through the gate, several failures at once, an aborted script, bad arguments |
| `speed.test.sh` | pytest workers (explicit, off, default, a python without xdist, a failing and a skipped-only suite under workers), guard files run side by side, their output order, a failing guard file, one that dies without an exit status |

Fake credentials come from fragments joined at run time. Shared helpers live in `scripts/lib/guard_lib.sh`, which every test sources. The helper clears the `GIT_*` environment, so a test started from inside a hook cannot touch the real repository, and it points git at no global config.

To add a guard, write `tests/guards/<name>.test.sh`, source the helper, call `fixture_new`, break the fixture, assert the exit status and the named cause, restore with `fx_restore`, and assert the pass. End the file with `guard_done`, which fails when no assertion ran. Name the file `*.test.sh` or the reachability check rejects it.

After you change a guard, mutate it and run its test: the test must go red. Restore the file and the test must go green.

## Limits

- The secret scan is pattern based. It misses a credential with no known shape. Rotate any secret that reached a commit.
- The pin check verifies the format of a reference. It does not confirm that the SHA belongs to the tag in the comment. Check that with the read-only API calls above.
- The requirement map shows that every module has a test file and that the map matches the tree. It does not judge the tests. The stand-in discrimination tests and review do that.
- No separate gate step compares the pinned catalogue with its upstream source. The digest in `standard/catalogue.lock.json` is checked each time the catalogue loads, which includes the `requirement-map` check.
