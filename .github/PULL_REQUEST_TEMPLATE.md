Fixes #

<!-- Link the issue above. Small fixes can skip it. -->

## What

<!-- Describe the change in one or two paragraphs. -->

## Why

<!-- State the problem the change solves. -->

## Requirement IDs touched

<!-- List plain IDs such as APTS-AR-012 and APTS-SE-006. Write "none" if the change touches no requirement. -->

## Tests

- [ ] I wrote the failing test first and watched it fail.
- [ ] A test for each new behavior now passes.
- [ ] I ran `scripts/ci-local.sh` and it passed.

Failing run before the change (command and the failing line):

```text

```

Passing run after the change:

```text

```

## Changelog

- [ ] I added a fragment under `changelog.d/` (see `changelog.d/README.md`).
- [ ] This change needs no release note, and the fragment says `none` with a reason (pure refactor, internal test change or CI-only change).

## AI assistance

- [ ] I did not use AI assistance.
- [ ] I used AI assistance and filled in the fields below.

If you used AI assistance:

- Tool(s) used:
- Parts of the contribution the tool produced or changed:
- How I reviewed the output:
- Tests or checks I ran:

## Checklist

- [ ] The pull request title follows Conventional Commits.
- [ ] Every commit carries a `Signed-off-by` line (`git commit -s`, see `CONTRIBUTING.md`).
- [ ] I did the self-review and can explain every line I added.
- [ ] Every test names a requirement ID that exists in the pinned catalogue.
- [ ] Expected values stay in the toolkit process and every name or address in a test comes from the run seed (see `docs/test-integrity.md`).
- [ ] I did not edit `standard/` or `schemas/harness/`, or this pull request exists to re-pin them.
