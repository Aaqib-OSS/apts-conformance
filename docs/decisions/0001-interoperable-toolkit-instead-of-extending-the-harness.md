# ADR 0001: Interoperable toolkit instead of extending the harness

## Status

Accepted, 2026-12-06.

## Context

The OWASP Agent Security Regression Harness (the harness) runs YAML scenarios against agent traces and evaluates assertions on them. It is the closest existing project to what apts-conformance needs, so extending it was the first option.

apts-conformance needs four things the harness does not provide today:

- one test per APTS requirement, with the plain requirement ID in every result
- a verdict vocabulary that separates a failed check from a check that could not measure
- an environment with the toolkit's own instruments (flow capture, log export, approval stub), so verdicts do not rest on a platform's self-report
- an evidence bundle with SHA-256 digests

We measured the harness at version 0.2.0, commit `970158c10b`:

- It evaluates its six built-in assertion types in a fixed sequence of checks in code. No registry exists for adding an assertion type without changing the harness core.
- Open issues on its tracker describe assertions that report a pass for traces that a reviewer would expect to fail.
- The trace format carries no version field, the scenario schema is at version 2, and the Python API sits outside the harness's schema versioning policy. The contract we would build on is still moving.

## Decision

Build a separate toolkit and interoperate with the harness.

- The toolkit writes traces and results that validate against the harness schemas, pinned in `schemas/harness/` with digests.
- The toolkit carries its own fail-closed assertion code, with regression fixtures for the fail-open classes we know about.
- The harness stays available as a black-box cross-check: an interoperability test feeds the toolkit's traces to `agent-harness run --trace-file` and compares the outcome.
- The toolkit treats a harness result of `not_run` as a failure.

## Consequences

- We own the assertion code and its tests, and we maintain the pinned schemas and the interoperability test.
- Results stay readable by the harness, so a team that already uses it can consume them.
- A harness schema change reaches us only when we re-pin. Re-pinning is a reviewed pull request that updates the lock file and `NOTICE`.
- Nothing prevents contributing pieces upstream later. We revisit this decision if the harness gains an assertion registry and a versioned trace contract.
