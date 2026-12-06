# Contributing to apts-conformance

Thank you for helping. This project builds executable tests for the OWASP Autonomous Penetration Testing Standard (APTS). Small, well-tested pull requests get reviewed fast. Large ones wait.

Everyone who takes part agrees to the [Code of Conduct](CODE_OF_CONDUCT.md).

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

## Workflow

1. Fork the repository and create a branch.
2. Make one small, reviewable change.
3. Write or update tests. A pull request without tests for its behavior change does not merge.
4. Add a changelog fragment under `changelog.d/` (see [Changelog](#changelog)).
5. Open a pull request and fill in the template.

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

The project is licensed under [Apache-2.0](LICENSE). By submitting a contribution you agree to license it under Apache-2.0, as section 5 of that license provides, and you confirm you have the right to submit it. The project asks for no CLA and no sign-off.

Third-party material stays under its own license. [NOTICE](NOTICE) lists it.

## Questions

Search the [existing issues](https://github.com/vladimirrott/apts-conformance/issues) first, then open a new one.
