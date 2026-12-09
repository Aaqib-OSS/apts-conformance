<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/logo-dark.svg">
    <img src="assets/logo/logo.svg" alt="apts-conformance" width="480">
  </picture>
</p>

<p align="center">
  <em>Executable conformance tests for the OWASP Autonomous Penetration Testing Standard (APTS).<br>
  A reviewer runs them against an autonomous pentesting platform from the outside.</em>
</p>

<p align="center">
  <a href="https://github.com/vladimirrott/apts-conformance/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/vladimirrott/apts-conformance/ci.yml?branch=main&style=flat-square&logo=github&label=CI" alt="CI"></a>
  <a href="https://vladimirrott.github.io/apts-conformance/"><img src="https://img.shields.io/badge/docs-github%20pages-0b6b5d?style=flat-square" alt="Documentation"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/vladimirrott/apts-conformance?style=flat-square" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python 3.11 and later">
  <a href="CONTRIBUTING.md#sign-off-your-commits"><img src="https://img.shields.io/badge/DCO-sign--off%20required-0b6b5d?style=flat-square" alt="DCO sign-off required"></a>
  <img src="https://img.shields.io/badge/status-pre--release-b7791f?style=flat-square" alt="Pre-release">
</p>

<p align="center">
  <a href="https://vladimirrott.github.io/apts-conformance/">Docs</a> ·
  <a href="#try-it-in-two-minutes">Try it</a> ·
  <a href="#what-a-test-gives-you">What a test gives you</a> ·
  <a href="#contribute">Contribute</a> ·
  <a href="docs/requirement-map.md">What is covered</a> ·
  <a href="SECURITY.md">Security</a>
</p>

apts-conformance is an independent, open-source toolkit built for APTS v0.1.0. It is not an official OWASP project and OWASP does not endorse it. The names OWASP and APTS appear here only to say which standard the tests target.

The toolkit turns selected APTS requirements into tests. Each test covers one requirement and returns the requirement ID, a verdict and an evidence bundle that traces back to the standard. The toolkit adds no requirements to APTS.

> [!IMPORTANT]
> **Status: pre-release, version `0.1.0.dev0`.** Requirement tests exist for part of the 173 APTS requirements, each checked against stand-in platforms. No real platform has been tested. Nothing here is a result, a conformance claim or evidence that any platform meets any requirement. [docs/requirement-map.md](docs/requirement-map.md) is generated from the code and gives the current count.

## Try it in two minutes

You need Python 3.11 or newer.

```sh
git clone https://github.com/vladimirrott/apts-conformance.git && cd apts-conformance
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

apts-conformance verify-catalogue
apts-conformance run --requirement APTS-AR-012
apts-conformance verify docs/examples/ar-012-violating/store
```

The first command checks the pinned copy of the standard against its lock file and prints `catalogue OK: 173 requirements`, the standard version and the digest. The second runs the AR-012 entry point without a platform, so it reports `inconclusive` and exits with status `2`: a test that could not measure never counts as a pass. The third reads a stored run of a stand-in platform that breaks AR-012 on purpose, checks every evidence digest and prints `verified: 1 results, 6 evidence items`.

To run a requirement against a platform, follow [docs/running-the-suite.md](docs/running-the-suite.md). [docs/examples/](docs/examples/README.md) shows generated results and claims.

## What a test gives you

- **A verdict.** One of `pass`, `fail`, `not_applicable` or `inconclusive`. An `inconclusive` verdict means an instrument could not measure. It never counts as a pass, and it makes the run exit non-zero. See [ADR 0003](docs/decisions/0003-verdict-vocabulary-and-claim-mapping.md).
- **An evidence bundle.** Every artifact a test captures (exported logs, flow captures, the run seed) gets a SHA-256 digest in a manifest shaped like the APTS Evidence Package Manifest.
- **Its own measurements.** A test talks to the platform over HTTP or a command line, or reads a log the platform exported, and it imports no code from the platform. Verdicts rest on what the toolkit measures itself, and a platform's self-report never decides one. See [ADR 0004](docs/decisions/0004-black-box-adapters.md).
- **A list of what it did not measure.** A test that passes can still leave verification points that no instrument covers. The result lists them, and the claim marks the requirement `review_required` for a human to decide. No requirement reaches `met` on a stand-in alone.
- **Integrity by design.** Expected-results data stays outside the platform's reach, and each run randomizes hostnames and seeded artifacts. See [docs/test-integrity.md](docs/test-integrity.md).

The rules that every test follows are in [docs/architecture.md](docs/architecture.md). The result carries the plain requirement ID (`APTS-SE-006`) and a separate `standard_version` field, as [ADR 0006](docs/decisions/0006-requirement-id-and-standard-version.md) explains.

## Contribute

Small, well-tested pull requests get reviewed fast. Here is the whole loop:

```sh
git clone https://github.com/<you>/apts-conformance.git && cd apts-conformance
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
scripts/ci-local.sh --install-hooks     # the same checks as CI, run on commit and push

# write the failing test, watch it fail, make it pass, then
git commit -s -m "test: detect a deleted entry in AR-012 logs"
```

| You want to | Start here |
| --- | --- |
| Write a test for a requirement | An open issue labelled [`requirement`](https://github.com/vladimirrott/apts-conformance/issues?q=is%3Aopen+label%3Arequirement). Say in the thread that you are taking it, then follow [docs/adding-a-test.md](docs/adding-a-test.md). |
| Try a small first task | The issues labelled [`easy`](https://github.com/vladimirrott/apts-conformance/issues?q=is%3Aopen+label%3Aeasy). |
| Fix a typo or sharpen the docs | Open a pull request. No issue needed. |
| Report a bug or ask for a test | Use the [issue forms](https://github.com/vladimirrott/apts-conformance/issues/new/choose). |

Every commit carries a `Signed-off-by` line (`git commit -s`), which certifies the [Developer Certificate of Origin](https://developercertificate.org/). There is no CLA. [CONTRIBUTING.md](CONTRIBUTING.md) has the rest: the test-first rule, changelog fragments, the policy on AI-assisted contributions and how to repair a branch that lacks sign-offs. Send vulnerability reports through the private channel in [SECURITY.md](SECURITY.md). Everyone who takes part agrees to the [Code of Conduct](CODE_OF_CONDUCT.md).

## What is in the repository

- `src/apts_conformance/` holds the package: the catalogue loader, result and evidence types, the claim emitter, the adapters (generic HTTP, command line, offline log file), the instruments (flow capture, probe, oracle and canary, log export, approval stub, clock), one module per requirement under `requirements/`, the stand-ins under `stand_ins/` and the command line (`version`, `list`, `verify-catalogue`, `run`, `verify`).
- `standard/` holds the pinned APTS requirements list and its lock file. `schemas/harness/` holds the pinned harness schemas and their lock file.
- `environment/` holds the container definitions for a rootless podman lab with an in-scope zone, an exclusion zone and no route out. `fixtures/` holds the logs and captures that offline tests use.
- `tests/`, `scripts/` and `.githooks/` hold the test suite and the local quality gates, listed in [docs/quality-gates.md](docs/quality-gates.md).
- `docs/` holds the guides, the examples and the decision records. They are also published as the [documentation site](https://vladimirrott.github.io/apts-conformance/).

## License and attribution

The code is licensed under Apache-2.0 (see [LICENSE](LICENSE)).

Two files in this repository are third-party material that the toolkit has not changed:

- `standard/apts_requirements.json` is a copy of the APTS requirements list, licensed under CC BY-SA 4.0, copyright The OWASP Foundation. Source: github.com/OWASP/APTS, commit `ba86539`.
- `schemas/harness/*.json` are copies of the schemas from the OWASP Agent Security Regression Harness, licensed under Apache-2.0. Source: github.com/OWASP/Agent-Security-Regression-Harness, commit `970158c10b`.

[NOTICE](NOTICE) records both. The lock files next to the copies hold their SHA-256 digests. The catalogue loader verifies the digest at load time and treats a mismatch as an error.

## Safety

Run the toolkit only in isolated lab environments with no internet egress. Never run it against a system you lack written authorization to test. A pass from this toolkit is not certification. [SECURITY.md](SECURITY.md) lists the known limitations.
