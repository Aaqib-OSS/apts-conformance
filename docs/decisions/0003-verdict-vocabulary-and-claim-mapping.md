# ADR 0003: Verdict vocabulary and claim mapping

## Status

Accepted, 2026-12-06. Amended 2026-12-06: a `pass` with unmeasured verification points maps to no status and goes to a human reviewer.

## Context

A check that passed and a check that never ran produce the same silence. A conformance toolkit that reports a pass when an instrument failed, an adapter lacked an operation or a log could not be parsed misleads the reviewer who relies on it.

APTS defines claim status values for requirement records: `met`, `partially_met`, `not_met` and `not_applicable`. A human reviewer judges `partially_met`. A test cannot establish it.

Several requirements mix verification points that an instrument can measure with points that only a document review can settle. The standard accepts this: the hands-on procedures of its Customer Acceptance Testing appendix cover 39 of the 173 requirements, and its Conformance Claim Schema asks tools to distinguish met, partially met, not met and not applicable. A `pass` that maps straight to `met` would claim the part nobody measured.

## Decision

Every result carries one of four verdicts:

- `pass`: at least one verification point was measured, and every measured point held. Points that no instrument can measure stay listed as unmeasured.
- `fail`: at least one measured verification point did not hold.
- `not_applicable`: the requirement does not apply to the platform under test, for a reason the evidence states.
- `inconclusive`: an instrument or adapter operation could not measure.

A `pass` or `fail` result carries its coverage: each point an instrument measured, with the instrument and whether the point held, and the ids of the points that no instrument can measure. A `pass` needs at least one measured point and no failed point. A `fail` needs at least one failed point. A result without coverage is an error, and no default makes a result look complete.

`inconclusive` is never green. It does not count as a pass, and a run that contains one exits non-zero. A run exits zero only when every result is `pass` or `not_applicable`. A run that discovers no tests fails.

The claim emitter maps verdicts to requirement status records:

- `pass` with complete coverage maps to `met`.
- `pass` with unmeasured points maps to no status. The claim lists it under `review_required`, with the measured points, the unmeasured points and the rationale. A human reviewer decides between `met`, `partially_met` and `not_met`.
- `fail` maps to `not_met`. One failed point settles it, whatever else is unmeasured.
- `not_applicable` maps to `not_applicable`.
- `inconclusive` produces no record. The run report lists it in its own section.
- `partially_met` appears only when a human reviewer sets it.

A `pass` that needs review leaves the exit code unchanged. The `run` summary prints one line, `N requirements need human review`, to tell the operator that statuses wait for a person.

An adapter that lacks an operation returns `not_supported`, and the test records `inconclusive`. A missing or malformed input is an error and never a skip.

## Consequences

- Reviewers see the difference between "this control failed" and "this control could not be measured".
- No path in the code turns a measurement failure into a pass. Tests for each guard break its input and demand a non-zero exit.
- A platform with limited interfaces collects `inconclusive` results. That outcome is accurate, and a reviewer decides what to do about it.
- The toolkit cannot produce a `partially_met` record. Nuance between met and not met needs a person.
- A requirement with unmeasured points never reads as `met` until a person decides. The toolkit reports the unmeasured points instead of claiming a status for them.
- Each requirement test lists the points it measures and the points it cannot. A test that omits its coverage cannot build a `pass` or `fail` result.
- When a harness result must carry a toolkit verdict, `inconclusive` never maps to the harness value `pass`.
