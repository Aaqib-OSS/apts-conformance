# Maintainer runbook

[SECURITY.md](https://github.com/vladimirrott/apts-conformance/blob/main/SECURITY.md) promises a private reporting path and three deadlines. The issue chooser sends reporters to that path and turns off blank issues. Those promises hold only while the repository settings match. A drifted setting shows up in no test, so the reporter finds it first. This page lists each setting with its intended value, where to find it, a read-only command that prints it and the command that fixes it.

Every command outside a "Fix" heading is a `GET`. A Fix block changes the repository and needs admin access. Run the checks first, read the output, then decide.

Set these once in your shell:

```sh
R=vladimirrott/apts-conformance
```

`gh` must be logged in with a token that can read the repository settings. The commands print no token.

## Check status on the live repository

The checks below ran against the live repository on 2026-12-06. The repository is private, and some endpoints answer only for public repositories or paid plans.

| Setting | Live result |
| --- | --- |
| Private vulnerability reporting | HTTP 404, see the entry |
| Ruleset | HTTP 403, plan limit, see the entry |
| Merge settings | ran, one field differs (`squash_merge_commit_title`) |
| Secret scanning and push protection | `security_and_analysis` is `null`, see the entry |
| Dependabot security updates | ran, prints `false` |
| Labels | ran, `test-request` and `tedious` are missing |

Each jq filter below also ran offline against hand-made JSON, once with a passing document and once per failure it must catch. The hand-made documents follow the field names in GitHub's REST reference. They are not copies of a real response.

## Private vulnerability reporting

Intended value: enabled. The `Security report` link in `.github/ISSUE_TEMPLATE/config.yml` and the first line of the reporting section in SECURITY.md depend on it.

Where: repository Settings, Code security, "Private vulnerability reporting".

Check:

```sh
gh api "repos/$R/private-vulnerability-reporting" --jq '.enabled'
```

It prints `true`. Any other output, including an error, means the check failed.

Offline red and green of the test `.enabled == true`:

```text
{"enabled":true}   -> true
{"enabled":false}  -> false (exit 1)
```

Unverified: the live repository answered HTTP 404 for this endpoint, so no real `{"enabled": ...}` body was seen. GitHub offers the feature on public repositories. Confirm the output once the repository is public, and confirm in the UI that the "Report a vulnerability" button shows on the Security tab.

### Fix

```sh
gh api --method PUT "repos/$R/private-vulnerability-reporting"
```

The call returns 204. Run the check again. `--method DELETE` on the same path disables the feature.

## Ruleset on the default branch

Intended value: one active branch ruleset that targets the default branch, has an empty bypass list and holds these rules.

| Rule type | Name in the UI |
| --- | --- |
| `deletion` | Restrict deletions |
| `non_fast_forward` | Block force pushes |
| `pull_request` | Require a pull request before merging |
| `required_status_checks` | Require status checks to pass before merging |

The required checks are the two matrix jobs of `.github/workflows/ci.yml`: `gate (python 3.11)` and `gate (python 3.13)`. The names come from the `name:` field of the job, so a rename in the workflow breaks the rule until the ruleset follows.

Where: repository Settings, Rules, Rulesets.

Check:

```sh
gh api "repos/$R/rulesets"                      # list, note the id
ID=<id>
out="$(gh api "repos/$R/rulesets/$ID")" && jq -r '
def want: ["deletion","non_fast_forward","pull_request","required_status_checks"];
def checks: ["gate (python 3.11)","gate (python 3.13)"];
[ (if .enforcement == "active" then empty else "enforcement is \(.enforcement), want active" end),
  (if .target == "branch" and ((.conditions.ref_name.include // []) | index("~DEFAULT_BRANCH")) then empty else "ruleset does not target the default branch" end),
  (if (.bypass_actors | length) == 0 then empty else "bypass_actors holds \(.bypass_actors | length) entries, want 0" end),
  ((want - [.rules[].type])[] | "missing rule type \(.)"),
  ((checks - [.rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context])[] | "missing required check \(.)")
] | if length == 0 then "OK" else .[] end' <<<"$out"
```

It prints `OK`, or one line per difference.

Offline red and green, with hand-made rulesets:

```text
intended ruleset               -> OK
deletion rule removed          -> missing rule type deletion
enforcement set to disabled    -> enforcement is disabled, want active
one bypass actor added         -> bypass_actors holds 1 entries, want 0
only the 3.11 check required   -> missing required check gate (python 3.13)
```

Unverified: the live repository answered HTTP 403 ("Upgrade to GitHub Pro or make this repository public"), so no real ruleset response was read, and the jq filter has met only hand-made JSON. Compare the filter with a real response before you trust it. Unverified: whether the UI accepts an empty bypass list. Confirm it when you create the ruleset, and write the result here. The API accepts `"bypass_actors": []` per the [rulesets reference](https://docs.github.com/en/rest/repos/rules).

### Fix

Create the ruleset once (201). Use `PUT "repos/$R/rulesets/$ID"` with the fields to change when one exists.

```sh
gh api --method POST "repos/$R/rulesets" --input - <<'JSON'
{
  "name": "main",
  "target": "branch",
  "enforcement": "active",
  "bypass_actors": [],
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "pull_request", "parameters": {
        "required_approving_review_count": 0,
        "dismiss_stale_reviews_on_push": false,
        "require_code_owner_review": false,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false } },
    { "type": "required_status_checks", "parameters": {
        "strict_required_status_checks_policy": false,
        "required_status_checks": [
          { "context": "gate (python 3.11)" },
          { "context": "gate (python 3.13)" } ] } }
  ]
}
JSON
```

The review count is a maintainer decision. Raise it when a second maintainer exists. Run the check again.

## Merge settings

Intended value: squash only, with the pull request title as the commit title and the commit messages of the pull request as the body. [CONTRIBUTING.md](https://github.com/vladimirrott/apts-conformance/blob/main/CONTRIBUTING.md) tells contributors that maintainers squash-merge and that the merged title is the pull request title plus its number. The body keeps every `Signed-off-by` trailer, so the sign-offs reach `main`.

| Field | Value |
| --- | --- |
| `allow_squash_merge` | `true` |
| `allow_merge_commit` | `false` |
| `allow_rebase_merge` | `false` |
| `squash_merge_commit_title` | `PR_TITLE` |
| `squash_merge_commit_message` | `COMMIT_MESSAGES` |
| `delete_branch_on_merge` | `true` |

Where: repository Settings, General, Pull Requests.

Check:

```sh
out="$(gh api "repos/$R")" && jq -r '
[ ["allow_squash_merge", true], ["allow_merge_commit", false], ["allow_rebase_merge", false],
  ["squash_merge_commit_title", "PR_TITLE"], ["squash_merge_commit_message", "COMMIT_MESSAGES"],
  ["delete_branch_on_merge", true] ] as $want
| . as $r
| [ $want[] | select($r[.[0]] != .[1]) | "\(.[0]) is \($r[.[0]]), want \(.[1])" ]
| if length == 0 then "OK" else .[] end' <<<"$out"
```

Live output on 2026-12-06:

```text
squash_merge_commit_title is COMMIT_OR_PR_TITLE, want PR_TITLE
```

`COMMIT_OR_PR_TITLE` uses the commit title when a pull request holds one commit and the pull request title otherwise. That breaks the promise in CONTRIBUTING.md for single-commit pull requests. The same filter prints `OK` for a document that holds the intended values.

### Fix

```sh
gh api --method PATCH "repos/$R" \
  -F allow_squash_merge=true -F allow_merge_commit=false -F allow_rebase_merge=false \
  -f squash_merge_commit_title=PR_TITLE -f squash_merge_commit_message=COMMIT_MESSAGES \
  -F delete_branch_on_merge=true
```

GitHub rejects some title and message pairs. Read the [repository reference](https://docs.github.com/en/rest/repos/repos#update-a-repository) for the allowed pairs if the call fails.

## Secret scanning and push protection

Intended value: both enabled.

Where: repository Settings, Code security.

Check:

```sh
out="$(gh api "repos/$R")" && jq -r '
[ ["secret_scanning","enabled"], ["secret_scanning_push_protection","enabled"] ] as $want
| . as $r
| [ $want[] | select(($r.security_and_analysis[.[0]].status // "absent") != .[1]) | "\(.[0]) is \($r.security_and_analysis[.[0]].status // "absent"), want \(.[1])" ]
| if length == 0 then "OK" else .[] end' <<<"$out"
```

Live output on 2026-12-06 (the `security_and_analysis` object is `null`):

```text
secret_scanning is absent, want enabled
secret_scanning_push_protection is absent, want enabled
```

A hand-made document with both statuses `enabled` prints `OK`.

Unverified: whether a private repository on the current plan can enable either feature. Confirm in the UI. If it cannot, the repository relies on `scripts/check_no_secrets.sh`, which the pre-commit hook and `scripts/ci-local.sh` run.

### Fix

```sh
gh api --method PATCH "repos/$R" --input - <<'JSON'
{ "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" } } }
JSON
```

## Dependabot security updates

Intended value: enabled.

Where: repository Settings, Code security, "Dependabot security updates".

Check:

```sh
gh api "repos/$R/automated-security-fixes" --jq '.enabled'
```

It prints `true`. Live output on 2026-12-06: `false`.

### Fix

```sh
gh api --method PUT "repos/$R/automated-security-fixes"
```

The call returns 204. `--method DELETE` on the same path disables the feature. The feature needs the dependency graph, which a private repository may have to switch on first. Unverified: confirm in the UI.

## Developer Certificate of Origin

[ADR 0007](decisions/0007-developer-certificate-of-origin.md) records the decision. The `dco` job of `.github/workflows/ci.yml` runs `scripts/check_dco.sh BASE HEAD` on every pull request and fails when a commit lacks a `Signed-off-by` trailer from its author. The log of a failing run prints the three commands that repair the branch, so a reply to the contributor can point at the log.

Run the same check on a local branch before you merge or push it:

```sh
bash scripts/check_dco.sh origin/main HEAD
```

It prints `dco: N commits in A..B each carry their author's sign-off` and exits 0, or names each unsigned commit and exits 1.

Rules to keep in mind:

- A pull request opened before the check existed runs it on its next push. Ask the contributor to run the commands from the log. Do not sign off for them: the trailer is the author's own statement.
- A squash merge keeps each commit message of the pull request, trailers included, in the body of the merged commit. Read the message before you confirm the merge.
- Commits that a maintainer pushes straight to `main` are not checked by CI. Sign them off anyway with `git commit -s`.
- `dco` is not a required status check, because the default-branch ruleset has no pull request rule. When the ruleset gains that rule, add `dco` to its required checks together with `gate (python 3.11)` and `gate (python 3.13)`.

### Web commit sign-off

Intended value: `web_commit_signoff_required` is `true`, so a commit made in the GitHub web editor carries the sign-off that the `dco` job looks for.

Check:

```sh
gh api "repos/$R" --jq '.web_commit_signoff_required'
```

It prints `true`.

### Fix

```sh
gh api -X PATCH "repos/$R" -F web_commit_signoff_required=true
```

## Documentation site

The pages under `docs/` are published as a site at <https://vladimirrott.github.io/apts-conformance/>. `book.toml` and `docs/SUMMARY.md` define an mdBook, `theme/` holds its stylesheet, and `scripts/docs.sh build` builds it into `book/`. The `docs` workflow (`.github/workflows/docs.yml`) runs that script on every pull request that touches the docs and deploys the result on a push to `main`. The script checks every relative link of the Markdown files before it builds and every link of the built pages after, so a broken link fails the pull request.

Preview the site on your machine with `scripts/docs.sh serve`.

Intended value: GitHub Pages is enabled and its source is GitHub Actions, so `build_type` is `workflow`.

Check:

```sh
gh api "repos/$R/pages" --jq '.build_type'
```

It prints `workflow`. HTTP 404 means Pages is off.

### Fix

```sh
gh api -X POST "repos/$R/pages" -f build_type=workflow
```

If a site exists with another source, send `-X PUT` instead of `-X POST`. Then run the `docs` workflow from the Actions tab, or push a docs change, to deploy.

### Raise the mdBook version

1. Pick the release at <https://github.com/rust-lang/mdBook/releases> and read its notes.
2. Read the digest of the Linux archive. The output starts with `sha256:`.

   ```sh
   gh api repos/rust-lang/mdBook/releases/tags/vX.Y.Z \
     --jq '.assets[] | select(.name == "mdbook-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz") | .digest'
   ```

3. Put the new version and digest into `MDBOOK_VERSION` and `MDBOOK_SHA256` in `scripts/docs.sh`, and replace the old version everywhere else it appears:

   ```sh
   sed -i 's/0\.5\.4/X.Y.Z/g' scripts/docs.sh tests/guards/docs.test.sh
   ```

4. Run `scripts/docs.sh build`, which downloads the archive, checks it against the pin, builds the site and checks its links, then run `bash tests/guards/docs.test.sh`. A version left behind in the guard test turns it red.

## Labels

Intended value: these six labels exist. `bug` and `test-request` are applied by the issue forms (`labels:` on line 4 of each file in `.github/ISSUE_TEMPLATE/`). The four difficulty labels `easy`, `medium`, `hard` and `tedious` come from the Issues section of CONTRIBUTING.md. A form that names a missing label files the issue without it.

Where: the Issues tab, Labels.

Check:

```sh
gh api --paginate "repos/$R/labels" --jq '.[].name' > labels.txt && \
for l in bug test-request easy medium hard tedious; do
  grep -qxF "$l" labels.txt || echo "missing label $l"
done; rm -f labels.txt
```

No output means all six exist. Live output on 2026-12-06:

```text
missing label test-request
missing label tedious
```

### Fix

```sh
gh label create test-request --repo "$R" --description "Propose a test for one APTS requirement" --color 1d76db
gh label create tedious --repo "$R" --description "Large but mechanical work" --color 5319e7
```

Create only the labels the check reports.

## Files the quality gates added

| File | What it does | Who reads the output |
| --- | --- | --- |
| `.github/dependabot.yml` | Opens weekly update pull requests for GitHub Actions and pip, with a seven-day cooldown. | The maintainer who reviews and squash-merges the pull requests on Mondays. |
| `.github/workflows/scorecard.yml` | Runs the scorecard analysis every Monday. It is advisory (`continue-on-error`), so a low score never blocks a merge. It uploads `results.sarif` as a workflow artifact kept 30 days. | A maintainer who opens the artifact from the workflow run. Nobody is notified. |
| `.github/CODEOWNERS` | Names the maintainer as owner of every file, so GitHub requests a review on each pull request. It does not require that review, and `tests/unit/test_github_metadata.py` pins it. | The maintainer, in the review requests. |
| `.github/workflows/docs.yml` | Builds the documentation site with `scripts/docs.sh build` on every pull request that touches the docs, and deploys it to GitHub Pages on a push to `main`. See [Documentation site](#documentation-site). | The contributor whose docs change fails the build. |
| `scripts/check_docs_links.py` | Fails when a relative link of a Markdown file, or a link of a built page, does not resolve, or when a page under `docs/` links to a file outside the folder. `scripts/docs.sh` runs it, and `tests/unit/test_check_docs_links.py` runs it over the repository, so the full gate catches a broken link. | The contributor whose change breaks a link. |
| `scripts/check_dco.sh` | Fails when a commit in a range has no `Signed-off-by` trailer from its author. It runs as the `dco` job of `.github/workflows/ci.yml` on every pull request, and `tests/guards/dco.test.sh` pins its behavior. | The contributor whose pull request fails the job. |
| `scripts/docs.sh` | Builds or serves the documentation site with the mdBook version pinned by number and SHA-256. It checks the links before and after the build, and `tests/guards/docs.test.sh` pins its behavior. | The contributor who previews the site, and the `docs` workflow. |
| `scripts/verify_action_pins.sh` | Fails when a `uses:` line in a workflow is not pinned to a commit SHA or an image digest. It runs as the `action-pins` check of `scripts/ci-local.sh`, so the pre-push hook and CI run it. | The contributor whose change fails the gate. |

Check the pins offline:

```sh
bash scripts/verify_action_pins.sh
```

It prints `verify_action_pins: OK, 15 pinned reference(s), 0 local, 4 file(s)` and exits 0 on main. [docs/quality-gates.md](quality-gates.md) describes the full gate and its mutation tests.

## Handling a private report

SECURITY.md sets three deadlines, counted in calendar days:

1. Acknowledge the report within 3 days of receipt.
2. Triage within 7 days: reproduce it, rate the severity and tell the reporter whether the project accepts it.
3. Ship a fix within 30 days of triage.

Every maintainer with admin access receives the report. The first maintainer to see it acknowledges it in the advisory thread and says so to the others. A report arrives as a draft advisory under the repository Security tab, Advisories. It stays private to the maintainers and the reporter until a maintainer publishes it. The SECURITY.md text also promises an agreed disclosure date, credit for the reporter unless they decline, and a new date with a reason when a target slips.

List open drafts:

```sh
gh api "repos/$R/security-advisories?state=triage" --jq '.[] | [.ghsa_id, .state, .created_at, .summary] | @tsv'
```

Unverified: the advisory workflow was not run on this repository, because private vulnerability reporting answered 404. GitHub's documentation describes the current steps for the temporary private fork, the CVE request and publication. Read it and follow it instead of a copy here:

- [Repository security advisories](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/about-repository-security-advisories)
- [Creating a repository security advisory](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/create-repository-advisory)
- [REST API for repository security advisories](https://docs.github.com/en/rest/security-advisories/repository-advisories)
- [Coordinated disclosure](https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/coordinated-disclosure)

Confirm the `state=triage` filter against the REST reference before relying on the list command.

## Out of scope

This page changes nothing by itself. It covers no organization-level setting.
