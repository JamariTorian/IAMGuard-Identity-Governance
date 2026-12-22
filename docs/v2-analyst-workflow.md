# V2 analyst practical — lifecycle and privileged access

You are reviewing a synthetic organization after a new engineer joins, an engineer transfers to support, and a former engineer leaves. The new engineer also requests temporary repository administration.

## Step 1 — initialize the local ledger

Create files under the ignored private directory:

```bash
mkdir private
python workflow.py init --day 2026-12-22 --out private/ledger-00.json
python workflow.py verify --ledger private/ledger-00.json
```

The roster, approvals, and observed assignments are separate. A roster change alone does not silently change application grants. The local event format is intentionally inspectable JSON.

## Step 2 — process the fictional lifecycle and access ticket

Inspect `fixtures/workflow-events.json`. Observe the actors, ticket, identity status, business role, requested permission, justification, and duration. Replay the existing events:

```bash
python workflow.py replay --ledger private/ledger-00.json --events fixtures/workflow-events.json --out private/ledger-01.json
python workflow.py verify --ledger private/ledger-01.json
python workflow.py review --ledger private/ledger-01.json --day 2026-12-22 --out private/plan-01.json
```

The review exits 1 if there are findings. Open the report, verify role eligibility, separation of duties, approval and termination. Determine which additions/removals are justified and why. Record your own findings in the worksheet.

## Step 3 — reviewed remediation

Inspect the proposed plan and record your review. Save a new fictional event (replace PLACEHOLDER with the exact `plan_hash` from your saved plan):

```json
{
  "kind": "RECONCILE",
  "actor": "lab-iam-operator",
  "day": "2026-12-22",
  "reviewed_plan_hash": "PLACEHOLDER"
}
```

Save the event as `private/reconcile-event.json`, then:

```bash
python workflow.py append --ledger private/ledger-01.json --events private/reconcile-event.json --out private/ledger-02.json
python workflow.py verify --ledger private/ledger-02.json
python workflow.py review --ledger private/ledger-02.json --day 2026-12-22
```

If the plan or evaluation date changed since review, a stale hash must be rejected. The ledger files are persistent versions; always write to a new filename.

## Step 4 — validate lifecycle and approval controls

Try a self-approval, expired privilege, excessive duration, missing MFA, and mover effect in a separate branch or fresh ledger. Record accepted or rejected results and why. Review the ledger on 2026-12-29 to examine expiry. Test whether modifying a copy of an event or stored snapshot causes replay verification to reject it. Avoid modifying baseline evidence.

## Step 5 — GitHub access review

Follow [GitHub review instructions](github-review.md) using synthetic fixtures first. If reviewing your own authorized test repository, keep inventory and expected role policy private. Never automatically revoke access based solely on a finding.

## Deliverable (complete yourself)

Complete the existing [access-review worksheet](access-review-template.md) and add a supplemental section:
- HR event ID or ledger event index
- Request ticket, actor, decision rationale and expiry
- Reviewed plan SHA-256 and result
- Replay verification count
- GitHub inventory provenance (synthetic or private authorized read-only review)
- Open governance risks and proposed follow-up

Human-authored assessment and evidence are your portfolio contribution. A simulated actor value is not authentication.
