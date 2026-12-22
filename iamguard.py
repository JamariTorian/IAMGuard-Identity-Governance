"""IAMGuard: deterministic, offline identity governance and access reconciliation."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path


def load(path: Path) -> dict:
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    with path.open(encoding="utf-8") as handle:
        return json.load(handle, object_pairs_hook=unique_keys)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def parse_day(value: str) -> date:
    require(isinstance(value, str), "Date must be YYYY-MM-DD")
    result = date.fromisoformat(value)
    require(result.isoformat() == value, "Date must be YYYY-MM-DD")
    return result


def validate(policy: dict, snapshot: dict) -> None:
    """Reject malformed input rather than guessing an entitlement."""
    limit = policy.get("max_elevation_days", 30)
    require(type(limit) is int and 1 <= limit <= 365, "Invalid elevation limit")
    permissions = set(policy["permissions"])
    roles = policy["roles"]
    privileged = policy["privileged"]
    conflicts = policy["conflicts"]
    require(len(permissions) == len(policy["permissions"]), "Duplicate permission")
    require(set(privileged) <= permissions, "Unknown privileged permission")
    for role, grants in roles.items():
        require(set(grants) <= permissions, f"Unknown permission in role {role}")
        require(not set(grants) & set(privileged), f"Privileged grant cannot be permanent: {role}")
    for permission, eligible_roles in privileged.items():
        require(set(eligible_roles) <= set(roles), f"Unknown eligible role for {permission}")
    for pair in conflicts:
        require(len(pair) == 2 and len(set(pair)) == 2 and set(pair) <= permissions, "Invalid SoD pair")
        require(all(not set(pair) <= set(grants) for grants in roles.values()), "Conflicting baseline role")
    users = snapshot["identities"]
    require(len({u["id"] for u in users}) == len(users), "Duplicate identity")
    for u in users:
        require(isinstance(u["id"], str) and bool(u["id"]), "Invalid identity")
        require(u["role"] in roles, f"Unknown role for {u['id']}")
        require(u["status"] in {"active", "terminated"}, f"Unknown status for {u['id']}")
        require(type(u["mfa"]) is bool, f"MFA must be a boolean for {u['id']}")
    observed = [(a["identity"], a["permission"]) for a in snapshot["assignments"]]
    require(all(isinstance(i, str) and isinstance(p, str) for i, p in observed), "Invalid assignment")
    require(len(set(observed)) == len(observed), "Duplicate assignment")
    approvals = snapshot["approvals"]
    require(len({a["ticket"] for a in approvals}) == len(approvals), "Duplicate approval ticket")
    for a in approvals:
        require(all(isinstance(a[k], str) and bool(a[k].strip()) for k in ("ticket", "identity", "permission", "approved_by")), "Invalid approval field")
        require(parse_day(a["approved_on"]) <= parse_day(a["expires_on"]), "Approval expiry precedes approval")


def analyze(policy: dict, snapshot: dict, as_of: date) -> dict:
    """Derive least-privilege access, findings and a proposed reconciliation."""
    validate(policy, snapshot)
    users = {u["id"]: u for u in snapshot["identities"]}
    roles = policy["roles"]
    eligible = policy["privileged"]
    conflict_pairs = [set(pair) for pair in policy["conflicts"]]
    observed = {(a["identity"], a["permission"]) for a in snapshot["assignments"]}
    desired = set()
    findings = []

    def finding(code, identity, severity, detail, permission=None):
        findings.append(dict(code=code, identity=identity, permission=permission, severity=severity, detail=detail))

    def enabled(user):
        return bool(user and user["status"] == "active" and user["mfa"])

    for uid, user in sorted(users.items()):
        if user["status"] == "active" and not user["mfa"]:
            finding("MFA_MISSING", uid, "high", "Verify MFA enrollment before enabling access.")
        if enabled(user):
            desired.update((uid, p) for p in roles[user["role"]])

    baseline = desired.copy()
    for approval in sorted(snapshot["approvals"], key=lambda a: a["ticket"]):
        uid, permission, approver = approval["identity"], approval["permission"], approval["approved_by"]
        person, reviewer = users.get(uid), users.get(approver)
        reason = None
        if not enabled(person):
            reason = "Subject is unknown, inactive or missing MFA."
        elif approver == uid:
            reason = "Self-approval is prohibited."
        elif not enabled(reviewer) or reviewer["role"] != "iam_approver":
            reason = "Approver is not an active MFA-enabled IAM approver."
        elif permission not in eligible or person["role"] not in eligible[permission]:
            reason = "Permission or subject role is not eligible for temporary elevation."
        elif not (parse_day(approval["approved_on"]) <= as_of <= parse_day(approval["expires_on"])):
            reason = "Approval is expired or not yet effective."
        elif (parse_day(approval["expires_on"]) - parse_day(approval["approved_on"])).days + 1 > policy.get("max_elevation_days", 30):
            reason = "Approval exceeds the maximum permitted elevation duration."
        if reason:
            finding("INVALID_APPROVAL", uid, "high", f"{approval['ticket']}: {reason}", permission)
        else:
            desired.add((uid, permission))

    # Preserve non-conflicting job-role baseline; suppress conflicting elevation(s).
    for uid in sorted(users):
        grants = {p for u, p in desired if u == uid}
        blocked = set()
        for pair in conflict_pairs:
            if pair <= grants:
                blocked |= pair - {p for u, p in baseline if u == uid}
        for permission in sorted(blocked):
            desired.remove((uid, permission))
            finding("SOD_APPROVAL_BLOCKED", uid, "high", "Conflicting temporary elevation suppressed.", permission)

    for uid, permission in sorted(observed - desired):
        person = users.get(uid)
        if person is None:
            code, detail = "ORPHAN_ACCESS", "No corresponding identity in HR snapshot."
        elif person["status"] == "terminated":
            code, detail = "TERMINATED_ACCESS", "Revoke former employee access."
        elif not person["mfa"]:
            code, detail = "MFA_ACCESS", "Access exists without required MFA."
        elif permission not in policy["permissions"]:
            code, detail = "UNKNOWN_PERMISSION", "Permission is not in the managed catalog; investigate."
        elif permission in eligible:
            code, detail = "UNAPPROVED_PRIVILEGE", "No effective eligible approval for elevated access."
        else:
            code, detail = "EXCESS_ACCESS", "Permission is outside the current role baseline."
        severity = "critical" if code in {"ORPHAN_ACCESS", "TERMINATED_ACCESS", "UNAPPROVED_PRIVILEGE"} else "high"
        finding(code, uid, severity, detail, permission)

    for uid, permission in sorted(desired - observed):
        finding("MISSING_ACCESS", uid, "medium", "Grant only after verifying the role and request.", permission)

    for uid in sorted({u for u, _ in observed}):
        grants = {p for u, p in observed if u == uid}
        for pair in conflict_pairs:
            if pair <= grants:
                finding("SOD_CONFLICT", uid, "high", "Conflicting permissions: " + ", ".join(sorted(pair)))

    def records(items):
        return [{"identity": u, "permission": p} for u, p in sorted(items)]

    severity_counts = {level: sum(f["severity"] == level for f in findings) for level in ("critical", "high", "medium")}
    return {
        "as_of": as_of.isoformat(),
        "identities": len(users),
        "observed_assignments": len(observed),
        "desired_assignments": len(desired),
        "severity_counts": severity_counts,
        "findings": findings,
        "plan": {"add": records(desired - observed), "remove": records(observed - desired)},
        "desired": records(desired),
    }


def write_new(path: Path, value: dict) -> None:
    """Never overwrite the source of evidence or any existing file."""
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2)
        handle.write("\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["audit", "reconcile"])
    parser.add_argument("--policy", type=Path, default=Path("fixtures/policy.json"))
    parser.add_argument("--snapshot", type=Path, default=Path("fixtures/drifted.json"))
    parser.add_argument("--as-of", required=True, help="Evaluation date, YYYY-MM-DD")
    parser.add_argument("--report", type=Path, help="Save JSON audit to a new file")
    parser.add_argument("--apply-to", type=Path, help="Reconcile only: write a NEW local snapshot; never changes real access")
    args = parser.parse_args(argv)
    if args.command == "audit" and args.apply_to:
        parser.error("--apply-to is only available for reconcile")
    try:
        policy, snapshot = load(args.policy), load(args.snapshot)
        report = analyze(policy, snapshot, parse_day(args.as_of))
        if args.report:
            write_new(args.report, report)
        if args.apply_to:
            updated = {**snapshot, "assignments": report["desired"]}
            write_new(args.apply_to, updated)
        print(json.dumps(report, indent=2))
        return 1 if args.command == "audit" and report["findings"] else 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"Input/output error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
