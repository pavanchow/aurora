# OpenSSF Scorecard

Aurora runs the official [`ossf/scorecard-action`][action] on pushes to `main`
and once a week. The workflow is `.github/workflows/scorecard.yml`. Pushes to
other branches do not publish a score, because Scorecard evaluates the default
branch.

There are 2 triggers, 1 job and 4 steps. The analysis job grants 3 permission
scopes and has a 20-minute timeout. The weekly schedule is `23 4 * * 1`; the
SARIF artifact is kept for 5 days. Pinned action versions are checkout 7.0.1,
Scorecard 2.6.0, upload-artifact 7.0.2 and upload-sarif 4.39.5. A published
score is between 0 and 10.

The job checks out the repository without saving the token in git config and
runs Scorecard in SARIF mode. It uploads `results.sarif` to GitHub code
scanning, keeps a copy as a workflow artifact for five days, and sets
`publish_results: true` so the result appears in the [OpenSSF Scorecard
viewer][viewer] and its public API. The uploads use `if: always()` so a
publication error still leaves the local SARIF report available.

## Permissions

The workflow grants no permissions by default. The analysis job has only:

| Permission | Use |
| --- | --- |
| `contents: read` | Checkout and repository content |
| `security-events: write` | Upload the SARIF result to code scanning |
| `id-token: write` | OIDC token for publishing signed results to OpenSSF |

There are no repository secrets or personal access tokens. Scorecard's
publication service rejects workflows with workflow-level write permissions, a
top-level environment, or another job holding `id-token: write`. Keep those
properties when changing this file. Fine-grained token permissions for a
private repository would need additional read scopes; this is a public
repository.

The workflow default permission set is empty (0 scopes); only the analysis job
grants the 3 listed scopes. Both upload steps use `if: always()`, so the 1
SARIF report still reaches 2 destinations after a failed publication.

## README badge

After the first successful run on `main`, add this line to the README badge
area. It is not added here because this change does not edit the README.

```markdown
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/pavanchow/aurora/badge)](https://scorecard.dev/viewer/?uri=github.com/pavanchow/aurora)
```

The badge is populated by the same run that sets `publish_results: true`. A
push to `main`, or the weekly schedule, starts the next run. Do not trigger it
from a pull request or another branch.

## Results and limits

View the latest published score on the [Scorecard viewer][viewer] or the
repository's **Security → Code scanning** page. The workflow artifact shows
the raw SARIF for five days. Scorecard is an assessment of repository
practices; it does not test the kernel or replace a source audit.

Some checks read branch protection settings and workflow files. The scoped
`GITHUB_TOKEN` is the official setup for a public repository. If classic
branch protection results are missing, use repository rulesets, which the
default token can read, or review the token permissions needed for that extra
setting rather than adding a broad write token. A score can change because
repository settings changed even when the source did not.

[action]: https://github.com/ossf/scorecard-action
[viewer]: https://scorecard.dev/viewer/?uri=github.com/pavanchow/aurora
