# GitHub collaborator access review

The separate `github_review.py` adapter compares observed collaborator roles against a human-approved access matrix. It is deliberately **read-only**. The default offline lab uses fictional accounts.

## Offline exercise

```bash
mkdir private
python github_review.py --expected fixtures/github-expected.json --inventory fixtures/github-observed.json --out private/github-lab-review.json
```

Investigate the findings (including excessive access, an unapproved collaborator, and a missing approved collaborator). The script returns exit 1 for review items, exit 0 for no findings, or exit 2 for an invalid input/API/output error. Unknown, missing, or custom observed roles require human review.

## Optional actual repository review

Use a personal repository or another repository you have explicit permission to review. Install the official GitHub CLI and authenticate securely using the official workflow. The existing credential is handled by `gh`; IAMGuard accepts no token arguments and contains no embedded credentials.

Create `private/expected.json` yourself using only authorized role policy. Example schema (fictional values):

```json
{"example-owner":"admin","example-developer":"write"}
```

Then run from the repository root, replacing OWNER/REPO with an authorized GitHub.com repository:

```bash
gh auth status
python github_review.py --expected private/expected.json --repo OWNER/REPO --out private/github-live-review.json
```

The adapter requests the REST collaborator list via GET and paginates using GitHub CLI. It compares standard roles read, triage, write, maintain, and admin as a coarse ordering for review only. It does not guess custom role permissions. The endpoint requires appropriate repository access (write, maintain or admin according to GitHub's documentation). For an organization-owned repository the caller also needs to be an organization member; review the official docs for token-type requirements.

The list reflects collaborators visible to the authenticated caller and may include access inherited through organization or team roles. It cannot tell all sources of access apart from this endpoint alone. The tool does not infer MFA, employment, ownership of a grant, or identity-provider data.

**Privacy:** The output contains real usernames if you run a live query. Store it locally under `private/` and do not publish it or credential material in GitHub. Keep a private, authorized review record; publish only fictional examples or carefully redacted results approved by the owner. Never automatically revoke a collaborator because of a report.

## References

- [GitHub REST documentation: list repository collaborators](https://docs.github.com/en/rest/collaborators/collaborators#list-repository-collaborators)
- [GitHub CLI: gh api](https://cli.github.com/manual/gh_api)

The adapter's GET method, pagination parser, error behavior and comparison logic are tested using mocked API pages. Live credentials were not used during project development.
