# Analyst Lab — Identity governance operations

**Scenario:** You are the IAM analyst for a fictional engineering company. HR changed several worker records, while the application inventory still contains old entitlements. Your manager asks you to reconcile access without over-provisioning.

## Mission 1: Access review
1. Create a branch: `git switch -c analyst/access-review`.
2. Open `fixtures/policy.json` and identify job roles, their approved permissions, temporary elevations, and incompatible permissions.
3. Inspect `fixtures/drifted.json` for the employee lifecycle and approval records.
4. Run `python iamguard.py audit --as-of 2026-12-22 --report audit.json`.
5. Identify the joiner, mover, leaver, orphan, missing MFA, excess privilege and SoD findings. For each, record what evidence proves it and what to confirm with an application owner.

## Mission 2: Least-privilege remediation
1. Review proposed adds/removes; verify that the terminated and orphan identities do not receive access.
2. Determine which elevated permission should remain, and why. Check requester versus approver, approval dates, eligible role, MFA, and employee status.
3. Generate a new local reconciled snapshot, never edit baseline evidence:
   `python iamguard.py reconcile --as-of 2026-12-22 --apply-to reconciled.json`.
4. Re-run the audit on the reconciled snapshot. Explain why remaining governance findings are not fixed merely by changing grants.
5. Advance the evaluation date to 2027-01-01. Investigate the new expiry-related change.

## Mission 3: Provisioning and access request
On your branch, make a **copy** of the fictional snapshot called `analyst-snapshot.json`.
1. Add an active new support identity with MFA set to true and no assignments. Determine which entitlements are proposed.
2. Change an existing fictional engineer's job role to support. Determine what would be revoked and granted.
3. Create a fictional elevated request for an eligible engineer; use a distinct active IAM approver, valid dates, and a unique ticket. Run the review. Compare outcomes when the subject attempts self-approval or the approval expires.
4. Add a test for one of your changes.
5. Complete the access review report with your investigation and evidence, then commit only synthetic files and open a pull request. Review CI results before merging.

## Completion criteria
- You can justify each grant and revocation with specific evidence.
- You distinguish an approved permanent role grant from an approved temporary privilege.
- You validate the local reconciliation and explain residual MFA/approval issues.
- You retain baseline evidence unchanged and demonstrate your own work in Git.
- You clearly describe synthetic scope and do not claim real Entra or GitHub production administration.

**Optional authorized extension:** In a personal test environment, export non-sensitive entitlement data from a GitHub or Entra test tenant, adapt a separate local fixture format, and compare to the simulated policy. Do not upload real collaborator identities, logs, secrets, or company information. Actual enforcement requires a separate authenticated integration and administrative approval.
