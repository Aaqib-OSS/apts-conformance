# ADR 0007: Developer Certificate of Origin instead of a CLA

## Status

Accepted, 2026-12-08.

## Context

Until this record, the project asked contributors for nothing beyond the terms of Apache-2.0. Section 5 of the license already licenses a contribution under the license unless its author says otherwise. Outside contributors now send pull requests, and a maintainer who merges one has no record in the history that the author had the right to submit it.

Three options were open:

- keep the implicit license grant and record nothing
- ask for a Contributor License Agreement, which means a document to sign and a bot to track the signatures
- ask for a Developer Certificate of Origin sign-off on each commit

The DCO costs a contributor one flag, `git commit -s`, and needs no document and no bot. The check is a short script that the repository tests like any other guard.

## Decision

- Every commit that a pull request adds carries a `Signed-off-by` trailer whose email address matches the commit's author, compared without regard to case. The name may differ.
- The `dco` job in `.github/workflows/ci.yml` runs `scripts/check_dco.sh` on every pull request and fails with the commands that repair the branch.
- The script reads every commit of the pull request, not only the tip. It skips merge commits, accepts the pairing that Dependabot uses (it authors as its noreply address and signs off as `support@github.com`), and refuses a range it cannot read, so a shallow clone or a wrong ref never passes.
- `tests/guards/dco.test.sh` builds throwaway repositories and requires a failure for an unsigned commit, a foreign sign-off, a quoted sign-off, an empty range and an unreadable range.
- The repository requires a sign-off for commits made in the GitHub web editor.
- A squash merge uses the pull request title as the title and the commit messages of the pull request as the body, so every sign-off reaches `main`. Before this record the body held the pull request description, and a sign-off would have stayed on the branch.
- The history before this record stays as it is. The check reads pull request ranges only, so nobody rewrites an old commit.
- The `dco` check does not appear in the default-branch ruleset, because the ruleset has no pull request rule. A maintainer merges a pull request only when `dco` is green, and signs off their own commits.

## Consequences

- A contributor adds `-s` to `git commit`, and a first-time contributor learns about it from the failing check or from CONTRIBUTING.md.
- The project holds no signed documents and runs no bot.
- A pull request opened before this record has commits without a sign-off. Its next push runs the check, and the contributor repairs the branch with the three commands in the log.
- Moving to a required status check later means adding `dco` to the ruleset together with the pull request rule. [docs/maintainers.md](../maintainers.md) lists the settings.
- A project that wants the Linux Foundation's legal terms for relicensing would need a CLA, and this record would then be superseded.
