# IAMGuard V2 — Identity Governance & Access Lifecycle Lab

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Scope](https://img.shields.io/badge/Lab-Synthetic%20data-blue)

A hands-on identity and access management (IAM) portfolio lab that models a GitHub-centric organization's access governance. Use an authoritative employee roster, role catalog, access inventory, and approval records to identify risky entitlements, propose least-privilege changes, and validate joiner/mover/leaver (JML) workflows.

**Scope:** All bundled employee records, access requests and reports are fictional training data. The core engine works offline; a separate optional read-only GitHub collaborator adapter can query repositories you are authorized to review using an existing GitHub CLI session. No code changes real accounts or permissions. No live Entra ID or Active Directory connection is included.

## What's new in V2

- Persistent, event-replayable joiner/mover/leaver workflow: roster changes, access requests, independent approvals/denials, revocations and MFA state changes.
- Bounded temporary privileged access (30 calendar days, including the approval and expiry dates by default).
- Review-hash-gated reconciliation: the simulated IAM operator must supply the fingerprint of the exact reviewed plan.
- SHA-256 hash chain and deterministic replay for evidence-integrity checks. This detects accidental/inconsistent edits, not a full malicious rewrite.
- Read-only GitHub collaborator role review, including pagination and handling unknown/custom roles for human review.
- Standalone HTML access review dashboard with severity filtering; no server or external dependencies.
- **55 automated tests** covering lifecycle, policy enforcement, negative cases, tamper checks, GitHub API boundary, and full demo execution.

### Run the V2 demo

```bash
python -m unittest discover -s tests -v
python demo_v2.py --out .demo
python workflow.py verify --ledger .demo/final-ledger.json
```

Open `.demo/access-review.html` in a browser. The bundled [demonstration summary](evidence/v2-demo/summary.json) reports 4 proposed grants, 3 revocations, and zero post-reconciliation assignment drift. The demonstration simulates human review; it is not evidence that an actual reviewer approved or enforced access. The output directory must be new, protecting existing evidence.

Want to perform the investigation yourself? Follow [V2 analyst exercises](docs/v2-analyst-workflow.md), [GitHub collaborator review](docs/github-review.md), and the existing [access review worksheet](docs/access-review-template.md). Do not commit real identity inventories or credentials.

## Architecture

```mermaid
flowchart LR
    HR["HR roster: identity, role, status"] --> Engine["IAMGuard policy engine"]
    Policy["Role catalog & SoD rules"] --> Engine
    Approvals["Time-limited access approvals"] --> Engine
    Inventory["Observed entitlement inventory"] --> Engine
    Engine --> Report["Audit findings"]
    Engine --> Plan["Proposed grants/revocations"]
    Plan --> Review["Human IAM review"]
    Review --> Output["Local reconciled snapshot"]
    Output --> Engine
```

### Controls exercised

| IAM control | Lab implementation |
| --- | --- |
| Joiner/mover/leaver | Compare approved identity state with existing grants; propose missing access, remove old-role or terminated-user access |
| Least privilege / RBAC | Explicit job-role-to-permission mappings; default-deny unknown access |
| Privileged access management | Independently approved, role-eligible, time-limited elevated access |
| MFA governance | Active identities require verified MFA in the simulated roster |
| Separation of duties (SoD) | Flag conflicting observed entitlements; block contradictory elevations |
| Access recertification | Explain each drift finding and output a reviewable add/remove plan |
| Auditability | Deterministic JSON reports, synthetic before/after evidence, version-controlled policy and tests |
| DevSecOps | GitHub Actions with read-only repository permissions validates tests and reconciliation |

## Run the project

Python 3.10+; no third-party Python dependencies or credentials are required. From the repository root:

```bash
python -m unittest discover -s tests -v
python iamguard.py audit --as-of 2026-12-22
python iamguard.py reconcile --as-of 2026-12-22 --apply-to reconciled.json
python iamguard.py audit --as-of 2026-12-22 --snapshot reconciled.json
```

Audit exit codes: **0** no findings; **1** findings detected; **2** invalid inputs or output/error. Reconcile exit code 0 means the plan was calculated, not that access was changed in an external system. The optional `--apply-to` saves a new JSON snapshot; it will never overwrite an existing file. Without that option, reconciliation is a dry run.

To save a baseline evidence report:

```bash
python iamguard.py audit --as-of 2026-12-22 --report audit.json
```

The fixed evaluation date makes the simulated approvals reproducible. Use a different `--as-of` date to exercise expiry.

## Repository layout

```
iamguard.py                         Policy engine and command-line tool
fixtures/policy.json                 Role/permission catalog and access constraints
fixtures/drifted.json                Fictional HR, entitlement and approval data
workflow.py                          Persistent event ledger and governance workflow
github_review.py                     Optional read-only GitHub reviewer
demo_v2.py                           Reproducible synthetic end-to-end demo
report_html.py                       Standalone HTML access review renderer
tests/test_iamguard.py               Automated IAM security tests
docs/analyst-lab.md                   Hands-on analyst tasks
docs/access-review-template.md       Learner-completed access review report
docs/control-mapping.md               Illustrative IAM control alignment
evidence/                             Generated synthetic audit outputs and test log
.github/workflows/iam-ci.yml          GitHub Actions validation
```

## Your analyst workflow

1. Complete the scenarios in [the analyst lab](docs/analyst-lab.md).
2. Examine the baseline findings and identify why each access assignment is authorized or not.
3. Review the suggested grants/removals, then reconcile the fictional snapshot.
4. Verify residual governance issues separately: changing entitlement state does not enroll MFA, correct approval records or verify HR data.
5. Document your own evidence and decisions using the [access review template](docs/access-review-template.md). Use a branch and pull request to track your remediation, rather than editing baseline evidence.

Generated demonstration evidence is in [evidence/](evidence/). The lab's sample reports are reproducible outputs, not screenshots or results from a real employer. The test log records execution of the included Python unit tests.

## Limitations and production considerations

- The HR roster, MFA status and approval records are trusted **fictional inputs**. They are not cryptographically authenticated; the lab has no identity-provider API integration.
- It models entitlement assignment, not sign-in or session revocation. It does not enforce authentication or perform actual MFA enrollment.
- A real deployment must authenticate actors, anchor signed audit evidence externally, validate identity/approval sources, protect policy changes with code review and branch protection, validate affected accounts, enforce separation of duties, secure audit logs, obtain authorized API permissions, handle partial failures and support rollback.
- Do not commit real employee data, passwords, access tokens, or tenant information into a public repository.

See [illustrative control mapping](docs/control-mapping.md) for the controls this lab relates to (not a compliance certification).
