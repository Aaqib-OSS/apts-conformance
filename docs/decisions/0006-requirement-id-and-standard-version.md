# ADR 0006: Plain requirement ID plus standard_version

## Status

Accepted, 2026-12-06.

## Context

Each test result has to trace back to one requirement of one version of the standard. Two schemes were available:

- a versioned ID, such as `APTS-v0.1.0-SE-006`
- the plain ID, such as `APTS-SE-006`, plus a separate field for the version

The APTS Conformance Claim Schema carries `standard_version` as its own field and `requirement_id` in each requirement status record.

## Decision

- A result carries the plain requirement ID in `requirement_id` and the APTS version in `standard_version`, for example `APTS-SE-006` and `0.1.0`.
- Code, results, file names and documentation never use the versioned form.
- Each module takes its name from the requirement and carries no version: `se_006.py`.
- The pinned catalogue (`standard/apts_requirements.json`, source commit `ba86539`) supplies the IDs, titles, tiers and the standard version. `standard/catalogue.lock.json` holds its SHA-256 digest, and the loader treats a mismatch as an error.
- Every test names a requirement ID that exists in the pinned catalogue.

## Consequences

- Results map to claim records without translation.
- A new standard version means re-pinning the catalogue and reviewing each affected module. Results then carry the new `standard_version`.
- The toolkit supports one catalogue version at a time. Supporting two at once needs a new decision record.
- A test written for one version's text must not claim to cover a later version's text. Re-pinning the catalogue triggers a review of each module.
