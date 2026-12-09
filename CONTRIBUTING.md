# Contributing to apts-conformance

Thank you for helping. This project builds executable tests for the OWASP Autonomous Penetration Testing Standard (APTS). Small, well-tested pull requests get reviewed fast. Large ones wait.

Everyone who takes part agrees to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to help

| You want to | Start here |
| --- | --- |
| Write a test for a requirement | Pick an open issue labelled [`requirement`](https://github.com/vladimirrott/apts-conformance/issues?q=is%3Aopen+label%3Arequirement), say in the thread that you are taking it, then follow [docs/adding-a-test.md](docs/adding-a-test.md). |
| Try a small first task | Filter the issues by [`easy`](https://github.com/vladimirrott/apts-conformance/issues?q=is%3Aopen+label%3Aeasy). |
| Fix a typo or sharpen the docs | Open a pull request. No issue needed. |
| Report a bug | Fill in the [bug form](https://github.com/vladimirrott/apts-conformance/issues/new?template=bug_report.yml). |
| Ask for a test the tracker lacks | Fill in the [test request form](https://github.com/vladimirrott/apts-conformance/issues/new?template=test_request.yml). |
| Review a pull request | Comment on any open pull request. A second reader of a stand-in or an assumption always helps. |

## Scope

- The toolkit adds no requirements. Every test maps to one existing APTS requirement. To propose a new requirement, use the APTS repository.
- Tests run from the outside. A test talks to the platform through an adapter and judges it with the toolkit's own instruments. See [docs/architecture.md](docs/architecture.md).
- Never run anything from this repository against a system you lack written authorization to test. Use isolated labs with no internet egress.

## Set up

You need Python 3.11 or newer.

```sh
# Fork the repository on GitHub, then clone your fork
git clone https://github.com/<your-github-username>/apts-conformance.git
cd apts-conformance
git remote add upstream https://github.com/vladimirrott/apts-conformance.git

python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
scripts/ci-local.sh --install-hooks
```

`scripts/ci-local.sh` runs the same checks as CI. [docs/quality-gates.md](docs/quality-gates.md) lists them.

While you work, run only the tests you touch, for example `python -m pytest tests/unit/requirements/test_ar_012.py -q`. Run the whole gate, `scripts/ci-local.sh`, before you push. It takes about ten minutes on a laptop with 8 or more cores, and the pre-push hook runs it for you once you install the hooks.

To preview a change under `docs/`, run `scripts/docs.sh serve` and open the address it prints. The script checks every link first. On Linux x86_64 it downloads the pinned mdBook once. Elsewhere it tells you to run `cargo install mdbook --version 0.5.4 --locked`. [docs/maintainers.md](docs/maintainers.md#documentation-site) describes the site.

## Workflow

1. Fork the repository and create a branch.
2. Make one small, reviewable change.
3. Write or update tests. A pull request without tests for its behavior change does not merge.
4. Add a changelog fragment under `changelog.d/` (see [Changelog](#changelog)).
5. Commit with `git commit -s` so that each commit carries a sign-off (see [Sign off your commits](#sign-off-your-commits)).
6. Open a pull request and fill in the template.

Branch names say what the branch does:

```text
test/ar-012-tamper-cases
fix/catalogue-hash-check
docs/adding-a-test
```

### Test-driven development

Write the failing test first. Run it and watch it fail for the reason you expect. Then write the smallest change that makes it pass. In the pull request, paste the command you ran and the failing line it printed before the change. A reviewer uses that line to see that the test can go red.

### Commits and merging

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `chore:`, `ci:`. Keep the subject under 72 characters and write it in the imperative.

Maintainers squash-merge. The merged commit title is the pull request title plus the pull request number, for example `test: detect a deleted entry in AR-012 logs (#12)`. Give the pull request a Conventional Commits title and you need not do more.

### Sign off your commits

Every commit in a pull request carries a `Signed-off-by` line with your name and the email address you commit with:

```text
Signed-off-by: Ada Lovelace <ada@example.org>
```

The line certifies the [Developer Certificate of Origin](https://developercertificate.org/) (DCO), version 1.1: you wrote the change, or you have the right to submit it under the project's license. The DCO is not a CLA. You assign no copyright and sign no document.

Add the line with `git commit -s`. If you forgot it on your last commit, run `git commit --amend -s --no-edit`. Your tools can add it for you: VS Code has the setting `git.alwaysSignOff`, the JetBrains commit dialog has a "Sign-off commit" box, and `git config --global alias.cs "commit -s"` gives you a short command.

The `dco` check reads every commit that the pull request adds. It fails when a commit has no sign-off, when the sign-off carries another email address than the commit's author, and when the words sit in the middle of a sentence instead of the trailer block at the end of the message. Merge commits do not count. A commit you make in the GitHub web editor carries a sign-off as well, because the repository requires one for web commits.

When the check fails, sign off the commits you already pushed:

```sh
git fetch https://github.com/vladimirrott/apts-conformance.git main
git rebase --signoff FETCH_HEAD
git push --force-with-lease
```

To keep your personal address out of the history, set `user.email` to the noreply address that your GitHub email settings show (`ID+username@users.noreply.github.com`). The sign-off then carries that address. [ADR 0007](docs/decisions/0007-developer-certificate-of-origin.md) records why the project uses the DCO.

## Requirement IDs and standard version

- Use the plain requirement ID from the catalogue, such as `APTS-SE-006`. Never use the versioned form `APTS-v0.1.0-SE-006`.
- A result carries the standard version in a separate `standard_version` field. The pinned catalogue sets its value.
- Each test module covers one requirement. Name it after the ID: `ar_012.py` for APTS-AR-012.
- Every test names a requirement ID that exists in the pinned catalogue. A test that cites an unknown ID fails the checks.
- Do not edit `standard/apts_requirements.json` or `schemas/harness/*.json`. They are unmodified copies, and their lock files hold the digests. Updating a copy is its own pull request: replace the file, update the lock file and `NOTICE`, and say which upstream commit you pinned.

The reasons are in [ADR 0006](docs/decisions/0006-requirement-id-and-standard-version.md).

## Adding a test

[docs/adding-a-test.md](docs/adding-a-test.md) walks through the steps. Every requirement module needs a compliant stand-in and a violating stand-in, so the test can prove it goes green on one and red on the other. Read [docs/test-integrity.md](docs/test-integrity.md) before you design a test that touches the environment.

## Issues

Open an issue before a large change. Small fixes can go straight to a pull request.

Issues follow one format:

- **Tests first.** A section that names the failing test you would write before any fix. For a new test, it lists the cases and the verdict each case must produce.
- **Where.** The file and line, plus the commit SHA you looked at.
- **Why it matters.** The requirement ID and what goes wrong without the change.
- **Scope.** What the change covers and what it leaves out.
- **One difficulty label.** Maintainers apply one of `easy`, `medium`, `hard` or `tedious`, never two.

The issue forms under `.github/ISSUE_TEMPLATE/` ask for these fields. Say in the thread that you are taking an issue before you start, so two people do not build the same thing.

Report security problems through the private channel in [SECURITY.md](SECURITY.md), never in a public issue.

## Changelog

The project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

A user-visible change adds one fragment file under `changelog.d/`, named `<issue-number>-<short-slug>.md`, in one of the sections `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed` or `Security`. Pure refactors, internal test changes and CI-only changes add a fragment whose section is `none`, so the omission is visible to the reviewer. Fragments keep parallel pull requests from conflicting on `CHANGELOG.md`; the release step folds them into a versioned section. [changelog.d/README.md](changelog.d/README.md) has the format.

## AI-assisted contributions

AI-assisted contributions are accepted when you disclose them. APTS and the Agent Security Regression Harness use the same policy.

If an AI tool generated or substantially changed any part of your contribution (code, tests, documentation, fixtures), say so in the pull request description. The disclosure names:

- the tool
- the parts of the contribution it produced or changed
- how you reviewed the output
- the tests and checks you ran

You stay responsible for every line you submit. Submit nothing you cannot explain, did not review or did not test. Maintainers may ask for changes to, or close, a pull request that looks like unreviewed generated output, is too large to review or lacks a human who can answer review questions. The tool never counts as the author.

## Licensing

The project is licensed under [Apache-2.0](LICENSE). By submitting a contribution you agree to license it under Apache-2.0, as section 5 of that license provides, and you confirm you have the right to submit it. The `Signed-off-by` line on each commit records that confirmation (see [Sign off your commits](#sign-off-your-commits)). The project asks for no CLA.

Third-party material stays under its own license. [NOTICE](NOTICE) lists it.

## Questions

Search the [existing issues](https://github.com/vladimirrott/apts-conformance/issues) first, then open a new one.
