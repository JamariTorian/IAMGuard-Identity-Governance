"""Read-only GitHub collaborator review. Live inventory is optional and private."""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from iamguard import load, require, write_new

ROLE_RANK = {"read": 1, "triage": 2, "write": 3, "maintain": 4, "admin": 5}
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}\Z")


def fetch_inventory(repo, runner=subprocess.run):
    """Use existing GitHub CLI authentication; GET only. Never receives a token."""
    require(isinstance(repo, str) and REPO.fullmatch(repo) and repo.split("/")[1] not in {".", ".."}, "Expected owner/repository")
    result = runner(
        ["gh", "api", "--hostname", "github.com", "--method", "GET", "--paginate",
         "-H", "Accept: application/vnd.github+json",
         f"repos/{repo}/collaborators?affiliation=all&per_page=100"],
        capture_output=True, text=True, check=True, timeout=60, env={**os.environ, "GH_PROMPT_DISABLED": "1"},
    )
    # gh versions differ in pagination formatting. Without --slurp, REST
    # responses are sequential JSON arrays, sometimes adjacent without newlines.
    decoder = json.JSONDecoder()
    remaining = result.stdout.strip()
    require(bool(remaining), "Empty API response")
    people = []
    while remaining:
        page, end = decoder.raw_decode(remaining)
        require(isinstance(page, list), "Unexpected paginated inventory")
        people.extend(page)
        remaining = remaining[end:].lstrip()
    return people


def analyze_inventory(expected, entries):
    require(isinstance(expected, dict) and all(isinstance(u, str) and u.strip() and r in ROLE_RANK for u, r in expected.items()), "Invalid expected roles")
    approved = {u.casefold(): r for u, r in expected.items()}
    require(len(approved) == len(expected), "Duplicate expected login")
    require(isinstance(entries, list), "Inventory must be a list")
    observed = {}
    for e in entries:
        login, role = e["login"], e.get("role_name")
        require(isinstance(login, str) and login.strip(), "Missing collaborator login")
        uid = login.casefold()
        require(uid not in observed, "Duplicate collaborator login")
        # Do not infer custom/unknown roles from base permission booleans.
        observed[uid] = role
    findings = []
    for uid in sorted(approved.keys() | observed.keys()):
        want, have = approved.get(uid), observed.get(uid)
        if uid not in observed:
            code = "MISSING_COLLABORATOR"
        elif uid not in approved:
            code = "UNAPPROVED_COLLABORATOR"
        elif not isinstance(have, str) or have not in ROLE_RANK:
            code = "UNKNOWN_ROLE_REVIEW_REQUIRED"
        elif have == want:
            continue
        elif ROLE_RANK[have] > ROLE_RANK[want]:
            code = "POTENTIALLY_EXCESS_ROLE"
        else:
            code = "ROLE_BELOW_EXPECTED"
        findings.append({"login": uid, "finding": code, "expected_role": want, "observed_role": have,
                         "recommendation": "Verify authorization and grant source with repository owner before changing access."})
    return {"expected_count": len(approved), "observed_count": len(observed), "findings": findings,
            "limitations": ["No access changes made.", "MFA, employment status, and exact organization/team grant source are not inferred.",
                            "Standard-role ordering is a review heuristic, not an exhaustive fine-grained privilege analysis."]}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--expected", type=Path, required=True)
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--inventory", type=Path, help="Use fixture JSON or a local inventory")
    source.add_argument("--repo", help="Authorized GitHub.com owner/repo; requires authenticated gh")
    p.add_argument("--out", type=Path, required=True, help="New local report file; keep real inventory private")
    args = p.parse_args(argv)
    try:
        result = analyze_inventory(load(args.expected), fetch_inventory(args.repo) if args.repo else load(args.inventory))
        result["source"] = "live GitHub collaborator query" if args.repo else "local input; verify provenance"
        write_new(args.out, result)
        print(f"Reviewed {result['observed_count']} collaborator(s); {len(result['findings'])} item(s) require review. Report saved locally.")
        return 1 if result["findings"] else 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        # Avoid printing CLI stderr: it could contain private endpoint details.
        print("Review failed. Verify input format, gh authentication/permissions, or output path.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
