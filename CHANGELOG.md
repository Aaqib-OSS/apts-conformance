# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Project scaffold: the Python 3.11+ package `apts_conformance` (version `0.1.0.dev0`) with
  PyYAML as its only runtime dependency, the Apache-2.0 license, and ruff, mypy and pytest
  configuration.
- Pinned copy of the APTS v0.1.0 requirements list at `standard/apts_requirements.json`.
  `standard/catalogue.lock.json` records the source commit (`ba86539` of github.com/OWASP/APTS)
  and the SHA-256 digest. The copy is unmodified and licensed under CC BY-SA 4.0.
- Pinned copies of the Agent Security Regression Harness JSON schemas (`result`, `scenario`
  and `suite_result`) under `schemas/harness/`. `schemas/harness/schemas.lock.json` records
  the harness version (0.2.0), the source commit (`970158c10b`) and one SHA-256 digest per
  file. The copies are unmodified and licensed under Apache-2.0.
- Core library. The catalogue loader refuses a requirements list whose SHA-256 digest differs
  from the lock file. Result types carry the requirement ID, `standard_version`, a verdict
  (`pass`, `fail`, `not_applicable`, `inconclusive`) and an evidence bundle. Evidence manifests
  follow the APTS Evidence Package Manifest appendix and are verified by recomputing digests.
  The claim emitter follows the Conformance Claim Schema appendix. The harness reader and
  writer produce and check results against the pinned harness schemas and reject `not_run`.
  The `apts-conformance` command line offers `version`, `list`, `verify-catalogue` and `run`;
  `run` exits with code 3 until requirement tests exist.
- Logo and brand assets under `assets/logo/`.
- Quality gates. `scripts/ci-local.sh` runs nine checks (secret scan, shell syntax, ruff, format,
  mypy, pytest with a 90 percent coverage floor, test reachability, guard tests, action pins) and
  reports each as PASS, FAIL or INCOMPLETE; a check that did not run never counts as a pass.
  Git hooks, a CI workflow, a weekly Scorecard workflow and Dependabot configuration use the same
  script. Seven guard tests break each guard on purpose and require it to fail.
