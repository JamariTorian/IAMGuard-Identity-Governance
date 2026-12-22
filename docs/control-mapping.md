# Illustrative IAM control alignment

This is a conceptual mapping to commonly referenced NIST SP 800-53 Rev. 5 control identifiers. The lab demonstrates related logic on synthetic data; it does not prove compliance or implement the full controls.

| Control | Related project activity | Evidence / gap |
| --- | --- | --- |
| AC-2 Account Management | Joiner/mover/leaver lifecycle, review and reconciliation | Synthetic roster, plan and before/after report; no real account management |
| AC-5 Separation of Duties | Detect conflicting entitlements and self-approval | SoD and self-approval tests; no independent real approver |
| AC-6 Least Privilege | Job-role access baseline and temporary elevation expiry | Policy and drift reports; no enforcement outside lab |
| IA-2 Identification and Authentication | Require an MFA-present flag before access | Missing-MFA test; no actual MFA verification |
| AU-6 Audit Record Review, Analysis, and Reporting | Review findings and evidence | Local JSON reports; no tamper-resistant logging |
| CA-7 Continuous Monitoring | Test policy changes and check drift in CI | GitHub workflow source; no real continuous identity monitoring |

Reference: NIST SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations, https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final

## V2 supplementary evidence
- AC-2 / AC-6: event-replayed joiner, mover, leaver and temporary elevation workflows; reviewed-plan hash gating.
- AC-5: distinct simulated reviewer, explicit approval/denial and conflicting-entitlement tests.
- AU-6 / AU-9: synthetic event chains and evidence manifest support review and inconsistency checks; they are not immutable or digitally signed.
- CA-7: optional read-only GitHub collaborator comparison when authorized; this is a periodic snapshot, not continuous production monitoring.
