# Security model and limitations

## Assets and trust boundaries

- HR snapshot: authoritative fictional roster and MFA-present indicators.
- Policy: reviewed role matrix, conflicting permissions and maximum grant duration.
- Event ledger: local snapshots plus chronological events and SHA-256 consistency hashes.
- GitHub integration: separate read-only query using authenticated GitHub CLI; no write actions.
- Evidence: synthetic committed samples only; analyst/private outputs ignored.

## Threats and implemented controls

| Threat | Control in the lab |
|---|---|
| Excess/obsolete role entitlements | Desired versus observed reconciliation |
| Self-approved elevation | Separate active MFA-enabled approver role |
| Stale reviewed plan | Exact plan digest required for the operator event |
| Reuse of a ticket or pending duplicate | Unique ticket, pending-request validation |
| Mover/leaver retaining temporary approval | Approval invalidation and pending cancellation on lifecycle change |
| Stale MFA status | Missing-MFA gate and revocation proposal |
| Silent event edits | Deterministic replay and chained SHA-256 checks |
| Unknown GitHub custom role | Review finding rather than assumed access |
| API failure mistaken for clean review | Nonzero error and no success report |

## Not production-ready

This lab trusts inputs and simulated actor labels (including the HR and operator labels). A real platform must authenticate every actor, verify source-of-truth records and approval authenticity, manage access with service identities scoped to authorized resources, and use tamper-resistant signed/external audit storage. An attacker who can rewrite the entire local ledger and all hashes can construct a different valid chain. No actual account, role, MFA, token or collaborator mutation occurs. No automatic production access issuance. Separate validation and human approvals must precede any production write integration.
