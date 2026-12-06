# Changelog fragments

A pull request that changes user-visible behavior adds one file here. The author writes the
release note, the reviewer comments on its wording like any other line, and the release step
folds every fragment into `CHANGELOG.md`. Parallel pull requests never edit the same file, so
they do not conflict on the changelog. `README.md` is this page and is not a fragment.

## Write one

Name the file `changelog.d/<issue-number>-<short-slug>.md`, for example
`changelog.d/9-ar-012-chain-verifier.md`. The first line is the section. A blank line follows.
The rest is the entry:

```
Added

- The AR-012 hash chain verifier reports the first broken index and why it broke. Closes #9.
```

- The section is exactly one of `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed` or `Security`.
- Say what a user sees, in the present tense, and name the command, exit code, file or message.
- One entry per file. A pull request with two user-visible changes adds two files.
- No heading inside the entry. The release step owns the headings.

## When there is nothing to write

A pure refactor, an internal test change or a CI-only change still adds a fragment, so the
omission is a choice the reviewer can read. The first line is `none`, a blank line follows, and
the body gives the reason:

```
none

Internal test helper rename; no user-visible change.
```

The release step drops `none` fragments from the release notes.

## Release

`scripts/assemble_changelog.py vX.Y.Z` folds every fragment, and any entry left under
`[Unreleased]`, into a new dated `## [X.Y.Z]` section of `CHANGELOG.md`. It groups the entries
by section, drops the `none` fragments, deletes every fragment it read and refuses a fragment
with an unknown section or an empty body before it changes anything. The maintainer runs it
in the release pull request, as `docs/releasing.md` describes.
