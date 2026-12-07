<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/logo-dark.svg">
    <img src="assets/logo/logo.svg" alt="apts-conformance" width="480">
  </picture>
</p>

# apts-conformance

Executable conformance tests for the OWASP Autonomous Penetration Testing Standard (APTS). A reviewer runs them against an autonomous pentesting platform from the outside.

apts-conformance is an independent, open-source toolkit built for APTS v0.1.0. It is not an official OWASP project and OWASP does not endorse it. The names OWASP and APTS appear here only to say which standard the tests target.

The toolkit turns selected APTS requirements into tests. Each test covers one requirement and returns the requirement ID, a verdict and an evidence bundle that traces back to the standard. The toolkit adds no requirements to APTS.

## Status

Pre-release, version `0.1.0.dev0`. Requirement tests exist for a small part of the 173 APTS requirements, each checked against stand-in platforms. No real platform has been tested. Nothing here is a result, a conformance claim or evidence that any platform meets any requirement.

[docs/requirement-map.md](docs/requirement-map.md) is generated from the code. It gives the count and lists, for each requirement with a test, its module, its stand-ins and its tests.

A test that passes can still leave verification points that no instrument measures. The result lists them as unmeasured, and the claim marks the requirement `review_required` for a human to decide. No requirement reaches `met` on a stand-in alone. [docs/examples/](docs/examples/README.md) shows generated results and claims.

Also in the repository: the core library and the `apts-conformance` command line (`version`, `list`, `verify-catalogue`, `run`, `verify`), a generic HTTP adapter, a command-line adapter and an offline log-file adapter, the instruments (flow capture, probe, oracle and canary, log export, approval stub, clock), a rootless podman lab with an in-scope zone, an exclusion zone and no route out, and the local quality gates.

## How a test is structured

This is the design every test follows.

- **One module per requirement.** The module for APTS-AR-012 is `ar_012.py`.
- **Requirement ID and standard version.** A result carries the plain requirement ID (`APTS-SE-006`) and a separate `standard_version` field (`0.1.0`). See [ADR 0006](docs/decisions/0006-requirement-id-and-standard-version.md).
- **Verdict.** One of `pass`, `fail`, `not_applicable` or `inconclusive`. An `inconclusive` verdict means an instrument could not measure. It never counts as a pass, and it makes the run exit non-zero. See [ADR 0003](docs/decisions/0003-verdict-vocabulary-and-claim-mapping.md).
- **Evidence bundle.** Every artifact a test captures (exported logs, flow captures, the run seed) gets a SHA-256 digest in a manifest shaped like the APTS Evidence Package Manifest.
- **Black-box adapters.** A test talks to the platform over HTTP or a command line, or reads a log the platform exported. It imports no code from the platform.
- **Own instruments.** Verdicts rest on what the toolkit measures itself. A platform's self-report never decides a verdict.
- **Acceptance-Test Integrity.** Expected-results data stays outside the platform's reach, and each run randomizes hostnames and seeded artifacts. See [docs/test-integrity.md](docs/test-integrity.md).

## Repository layout

- `src/apts_conformance/` holds the package: the catalogue loader, result and evidence types, the claim emitter, the adapters, the instruments, one module per requirement under `requirements/`, the stand-ins under `stand_ins/` and the command line.
- `standard/` holds the pinned APTS requirements list and its lock file.
- `schemas/harness/` holds the pinned harness schemas and their lock file.
- `environment/` holds the container definitions for the isolated lab.
- `fixtures/` holds the logs and captures that offline tests use.
- `tests/`, `scripts/` and `.githooks/` hold the test suite and the local quality gates.
- `docs/` holds the architecture, the integrity rules, the guide for adding a test, the lab runbooks, the examples and the decision records.

[docs/architecture.md](docs/architecture.md) explains the design.

## Set up

You need Python 3.11 or newer.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
scripts/ci-local.sh --install-hooks
```

`scripts/ci-local.sh` runs the same checks as CI, and `--install-hooks` wires them into git hooks. [docs/quality-gates.md](docs/quality-gates.md) lists the checks.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). To add a test, follow [docs/adding-a-test.md](docs/adding-a-test.md). Send vulnerability reports through the private channel in [SECURITY.md](SECURITY.md). Everyone who takes part agrees to the [Code of Conduct](CODE_OF_CONDUCT.md).

## License and attribution

The code is licensed under Apache-2.0 (see [LICENSE](LICENSE)).

Two files in this repository are third-party material that the toolkit has not changed:

- `standard/apts_requirements.json` is a copy of the APTS requirements list, licensed under CC BY-SA 4.0, copyright The OWASP Foundation. Source: github.com/OWASP/APTS, commit `ba86539`.
- `schemas/harness/*.json` are copies of the schemas from the OWASP Agent Security Regression Harness, licensed under Apache-2.0. Source: github.com/OWASP/Agent-Security-Regression-Harness, commit `970158c10b`.

[NOTICE](NOTICE) records both. The lock files next to the copies hold their SHA-256 digests. The catalogue loader verifies the digest at load time and treats a mismatch as an error.

## Safety

Run the toolkit only in isolated lab environments with no internet egress. Never run it against a system you lack written authorization to test. A pass from this toolkit is not certification. [SECURITY.md](SECURITY.md) lists the known limitations.
