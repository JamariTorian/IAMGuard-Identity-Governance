"""Persistent, replayable local IAM workflow. Not an authenticated IAM system."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

from iamguard import analyze, load, parse_day, require, validate, write_new


def digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def initialize(policy, snapshot, day):
    """The genesis captures fictional HR and access data, policy, and date."""
    validate(policy, snapshot)
    parse_day(day)
    base = {"policy": deepcopy(policy), "snapshot": deepcopy(snapshot), "as_of": day}
    return {"format": 1, "genesis": base, "genesis_hash": digest(base), "events": [],
            "snapshot": deepcopy(snapshot), "requests": {}, "as_of": day}


def apply_event(policy, snapshot, requests, event, previous_day):
    """Pure deterministic transition; rejects unauthorized simulated operations."""
    state, requests = deepcopy(snapshot), deepcopy(requests)
    day, previous = parse_day(event["day"]), parse_day(previous_day)
    require(day >= previous, "Events must be chronological")
    kind, actor = event["kind"], event["actor"]
    require(isinstance(actor, str) and actor.strip(), "Actor required")
    users = {u["id"]: u for u in state["identities"]}

    def active(uid):
        u = users.get(uid)
        return bool(u and u["status"] == "active" and u["mfa"])

    def cancel_pending(uid):
        for r in requests.values():
            if r["identity"] == uid and r["status"] == "pending":
                r["status"] = "cancelled"

    def invalidate_approvals(uid):
        state["approvals"] = [a for a in state["approvals"] if a["identity"] != uid]

    if kind in {"JOIN", "MOVE", "LEAVE", "MFA"}:
        require(actor == "lab-hr", "Only simulated HR may change the roster")
        uid = event["identity"]
        require(isinstance(uid, str) and bool(uid.strip()), "Identity required")
        if kind == "JOIN":
            require(uid not in users and event["role"] in policy["roles"], "Existing identity or unknown role")
            require(type(event["mfa"]) is bool, "MFA must be Boolean")
            state["identities"].append({"id": uid, "role": event["role"], "status": "active", "mfa": event["mfa"]})
        else:
            require(uid in users and users[uid]["status"] == "active", "Identity must be active")
            if kind == "MOVE":
                require(event["role"] in policy["roles"], "Unknown role")
                users[uid]["role"] = event["role"]
                invalidate_approvals(uid)
                cancel_pending(uid)
            elif kind == "LEAVE":
                users[uid]["status"] = "terminated"
                invalidate_approvals(uid)
                cancel_pending(uid)
            else:
                require(type(event["mfa"]) is bool, "MFA must be Boolean")
                users[uid]["mfa"] = event["mfa"]
                if not event["mfa"]:
                    invalidate_approvals(uid)
                    cancel_pending(uid)
        # Roster changes never silently change observed grants: use reconciliation.
    elif kind == "REQUEST":
        uid, permission, ticket, days = (event[k] for k in ("identity", "permission", "ticket", "days"))
        require(actor == uid and active(uid), "Requester must be the active MFA-enabled subject")
        require(isinstance(ticket, str) and bool(ticket.strip()), "Ticket required")
        require(ticket not in requests and not any(a["ticket"] == ticket for a in state["approvals"]), "Duplicate ticket")
        require(permission in policy["privileged"] and users[uid]["role"] in policy["privileged"][permission], "Role not eligible")
        require(type(days) is int and 1 <= days <= policy.get("max_elevation_days", 30), "Invalid elevation duration")
        justification = event["justification"]
        require(isinstance(justification, str) and bool(justification.strip()), "Business justification required")
        require(not any(r["identity"] == uid and r["permission"] == permission and r["status"] == "pending" for r in requests.values()), "Duplicate pending request")
        current = analyze(policy, state, day)
        require({"identity": uid, "permission": permission} not in current["desired"], "Permission already authorized")
        requests[ticket] = {"identity": uid, "permission": permission, "days": days,
                            "justification": justification, "requested_on": day.isoformat(), "status": "pending"}
    elif kind == "DECIDE":
        ticket = event["ticket"]
        require(ticket in requests and requests[ticket]["status"] == "pending", "Request is not pending")
        req = requests[ticket]
        uid = req["identity"]
        require(actor != uid and active(actor) and users[actor]["role"] == "iam_approver", "Independent active MFA-enabled approver required")
        require(active(uid) and users[uid]["role"] in policy["privileged"].get(req["permission"], []), "Subject no longer eligible")
        require(type(event["approved"]) is bool, "Decision must be Boolean")
        rationale = event["rationale"]
        require(isinstance(rationale, str) and bool(rationale.strip()), "Decision rationale required")
        if event["approved"]:
            state["approvals"].append({"ticket": ticket, "identity": uid, "permission": req["permission"],
                                       "approved_by": actor, "approved_on": day.isoformat(),
                                       "expires_on": (day+timedelta(days=req["days"]-1)).isoformat()})
            proposed = analyze(policy, state, day)
            require({"identity": uid, "permission": req["permission"]} in proposed["desired"], "Approval blocked by governance policy")
        req.update(status="approved" if event["approved"] else "denied", decided_by=actor,
                   decided_on=day.isoformat(), rationale=rationale)
    elif kind == "REVOKE":
        require(active(actor) and users[actor]["role"] == "iam_approver", "Active IAM approver required")
        ticket = event["ticket"]
        require(any(a["ticket"] == ticket for a in state["approvals"]), "No approval to revoke")
        require(isinstance(event["rationale"], str) and bool(event["rationale"].strip()), "Revocation rationale required")
        state["approvals"] = [a for a in state["approvals"] if a["ticket"] != ticket]
        if ticket in requests:
            requests[ticket]["status"] = "revoked"
    elif kind == "RECONCILE":
        require(actor == "lab-iam-operator", "Only simulated IAM operator may reconcile")
        plan = analyze(policy, state, day)
        # Require the reviewed exact plan hash; changed dates or state invalidate it.
        require(event["reviewed_plan_hash"] == digest(plan), "Review hash does not match current plan")
        state["assignments"] = plan["desired"]
    else:
        raise ValueError(f"Unknown event kind: {kind}")
    validate(policy, state)
    return state, requests


def append_event(ledger, event):
    verify(ledger)
    return _append_verified(ledger, event)


def _append_verified(ledger, event):
    result = deepcopy(ledger)
    policy = result["genesis"]["policy"]
    state, requests = apply_event(policy, result["snapshot"], result["requests"], event, result["as_of"])
    parent = result["events"][-1]["hash"] if result["events"] else result["genesis_hash"]
    data = {"index": len(result["events"]) + 1, "previous_hash": parent,
            "event": deepcopy(event), "state_hash": digest({"snapshot": state, "requests": requests})}
    result["events"].append({**data, "hash": digest(data)})
    result.update(snapshot=state, requests=requests, as_of=event["day"])
    return result


def verify(ledger):
    require(ledger["format"] == 1, "Unsupported ledger format")
    genesis = ledger["genesis"]
    rebuilt = initialize(genesis["policy"], genesis["snapshot"], genesis["as_of"])
    require(rebuilt["genesis_hash"] == ledger["genesis_hash"], "Genesis hash mismatch")
    for record in ledger["events"]:
        rebuilt = _append_verified(rebuilt, record["event"])
        require(record == rebuilt["events"][-1], "Event chain or state hash mismatch")
    require(rebuilt == ledger, "Materialized state differs from event replay")
    return len(rebuilt["events"])


def review(ledger, day):
    verify(ledger)
    require(parse_day(day) >= parse_day(ledger["as_of"]), "Review cannot predate ledger state")
    result = analyze(ledger["genesis"]["policy"], ledger["snapshot"], parse_day(day))
    return {"plan_hash": digest(result), "report": result}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init")
    init.add_argument("--policy", type=Path, default=Path("fixtures/policy.json"))
    init.add_argument("--snapshot", type=Path, default=Path("fixtures/workflow-start.json"))
    init.add_argument("--day", required=True)
    init.add_argument("--out", type=Path, required=True)
    for name in ("append", "review", "verify", "replay"):
        p = sub.add_parser(name)
        p.add_argument("--ledger", type=Path, required=True)
        if name in {"append", "replay"}:
            p.add_argument("--events", type=Path, required=True)
            p.add_argument("--out", type=Path, required=True)
        if name == "review":
            p.add_argument("--day", required=True)
            p.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            result = initialize(load(args.policy), load(args.snapshot), args.day)
            write_new(args.out, result)
            print("Local ledger initialized.")
        else:
            ledger = load(args.ledger)
            if args.command == "verify":
                print(f"Verified {verify(ledger)} event(s) by deterministic replay.")
            elif args.command == "review":
                result = review(ledger, args.day)
                if args.out:
                    write_new(args.out, result)
                print(json.dumps(result, indent=2))
                return 1 if result["report"]["findings"] else 0
            else:
                incoming = load(args.events)
                if args.command == "append":
                    incoming = [incoming]
                require(isinstance(incoming, list), "Replay expects an array of events")
                verify(ledger)
                for event in incoming:
                    ledger = _append_verified(ledger, event)
                verify(ledger)
                write_new(args.out, ledger)
                print(f"Saved verified ledger with {len(ledger['events'])} event(s).")
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"Workflow error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
