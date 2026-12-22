from copy import deepcopy
from datetime import date
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from iamguard import analyze, load

ROOT = Path(__file__).resolve().parents[1]
DAY = date(2026, 12, 22)


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.policy = load(ROOT / "fixtures/policy.json")
        self.snapshot = load(ROOT / "fixtures/drifted.json")

    def analyze(self):
        return analyze(self.policy, self.snapshot, DAY)

    def keys(self, which):
        return {(a["identity"], a["permission"]) for a in self.analyze()["plan"][which]}

    def test_joiner_missing_entitlement(self):
        self.assertIn(("taylor", "tickets.read"), self.keys("add"))

    def test_mover_removes_old_role_permission(self):
        self.assertIn(("taylor", "repo.write"), self.keys("remove"))

    def test_leaver_removes_all_access(self):
        self.assertIn(("casey", "repo.write"), self.keys("remove"))

    def test_orphan_access(self):
        self.assertIn(("unknown-user", "repo.admin"), self.keys("remove"))

    def test_missing_mfa(self):
        self.assertIn(("morgan", "tickets.read"), self.keys("remove"))

    def test_valid_independent_approval_retained(self):
        desired = self.analyze()["desired"]
        self.assertIn({"identity": "jordan", "permission": "repo.admin"}, desired)

    def test_self_approval_denied(self):
        self.assertIn(("sam", "repo.admin"), self.keys("remove"))

    def test_approval_duration_limit(self):
        self.snapshot["approvals"][0]["expires_on"] = "2027-01-01"
        self.assertIn(("jordan", "repo.admin"), self.keys("remove"))
        self.assertTrue(any(f["code"] == "INVALID_APPROVAL" and "duration" in f["detail"] for f in self.analyze()["findings"]))

    def test_expiry_revokes_access(self):
        report = analyze(self.policy, self.snapshot, date(2027, 1, 1))
        self.assertIn({"identity": "jordan", "permission": "repo.admin"}, report["plan"]["remove"])

    def test_ineligible_approval_and_sod(self):
        report = self.analyze()
        self.assertIn(("riley", "billing.approve"), self.keys("remove"))
        self.assertTrue(any(f["code"] == "SOD_CONFLICT" for f in report["findings"]))

    def test_conflicting_eligible_elevation_blocked(self):
        self.policy["privileged"]["billing.approve"].append("finance")
        self.assertIn(("riley", "billing.approve"), self.keys("remove"))
        self.assertTrue(any(f["code"] == "SOD_APPROVAL_BLOCKED" for f in self.analyze()["findings"]))

    def test_disabled_approver(self):
        next(u for u in self.snapshot["identities"] if u["id"] == "avery")["mfa"] = False
        self.assertIn(("jordan", "repo.admin"), self.keys("remove"))

    def test_future_approval(self):
        a = self.snapshot["approvals"][0]
        a["approved_on"] = "2026-12-23"
        self.assertIn(("jordan", "repo.admin"), self.keys("remove"))

    def test_unknown_entitlement(self):
        self.snapshot["assignments"].append({"identity": "jordan", "permission": "unknown"})
        self.assertIn(("jordan", "unknown"), self.keys("remove"))

    def test_invalid_role_fails_closed(self):
        self.snapshot["identities"][0]["role"] = "superuser"
        with self.assertRaises(ValueError):
            self.analyze()

    def test_duplicate_assignment_fails_closed(self):
        self.snapshot["assignments"].append(self.snapshot["assignments"][0])
        with self.assertRaises(ValueError):
            self.analyze()

    def test_reconcile_idempotent(self):
        first = self.analyze()
        self.snapshot["assignments"] = first["desired"]
        self.assertEqual({"add": [], "remove": []}, self.analyze()["plan"])

    def test_input_not_mutated(self):
        before = deepcopy(self.snapshot)
        self.analyze()
        self.assertEqual(before, self.snapshot)

    def test_clean_snapshot(self):
        self.snapshot["assignments"] = self.analyze()["desired"]
        self.snapshot["approvals"] = self.snapshot["approvals"][:1]
        next(u for u in self.snapshot["identities"] if u["id"] == "morgan")["status"] = "terminated"
        self.assertEqual([], self.analyze()["findings"])

    def test_cli_exit_codes_and_nonoverwrite(self):
        base = [sys.executable, str(ROOT / "iamguard.py")]
        flags = ["--as-of", DAY.isoformat()]
        self.assertEqual(1, subprocess.run(base + ["audit"] + flags, cwd=ROOT, capture_output=True).returncode)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "reconciled.json"
            cmd = base + ["reconcile"] + flags + ["--apply-to", str(path)]
            self.assertEqual(0, subprocess.run(cmd, cwd=ROOT, capture_output=True).returncode)
            self.assertTrue(path.exists())
            original = path.read_bytes()
            self.assertEqual(2, subprocess.run(cmd, cwd=ROOT, capture_output=True).returncode)
            self.assertEqual(original, path.read_bytes())


if __name__ == "__main__":
    unittest.main()
