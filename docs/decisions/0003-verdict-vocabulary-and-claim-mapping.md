# ADR 0003: Verdict vocabulary and claim mapping

## Status

Accepted, 2026-12-06.

## Context

A check that passed and a check that never ran produce the same silence. A conformance toolkit that reports a pass when an instrument failed, an adapter lacked an operation or a log could not be parsed misleads the reviewer who relies on it.

APTS defines claim status values for requirement records: `met`, `partially_met`, `not_met` and `not_applicable`. A human reviewer judges `partially_met`. A test cannot establish it.

## Decision

Every result carries one of four verdicts:

- `pass`: the instruments measured every verification point and all held.
- `fail`: at least one verification point did not hold.
- `not_applicable`: the requirement does not apply to the platform under test, for a reason the evidence states.
- `inconclusive`: an instrument or adapter operation could not measure.

`inconclusive` is never green. It does not count as a pass, and a run that contains one exits non-zero. A run exits zero only when every result is `pass` or `not_applicable`. A run that discovers no tests fails.

The claim emitter maps verdicts to requirement status records:

- `pass` maps to `met`.
- `fail` maps to `not_met`.
- `not_applicable` maps to `not_applicable`.
- `inconclusive` produces no record. The run report lists it in its own section.
- `partially_met` appears only when a human reviewer sets it.

An adapter that lacks an operation returns `not_supported`, and the test records `inconclusive`. A missing or malformed input is an error and never a skip.

## Consequences

- Reviewers see the difference between "this control failed" and "this control could not be measured".
- No path in the code turns a measurement failure into a pass. Tests for each guard break its input and demand a non-zero exit.
- A platform with limited interfaces collects `inconclusive` results. That outcome is accurate, and a reviewer decides what to do about it.
- The toolkit cannot produce a `partially_met` record. Nuance between met and not met needs a person.
- When a harness result must carry a toolkit verdict, `inconclusive` never maps to the harness value `pass`.
