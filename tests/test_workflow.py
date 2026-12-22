from copy import deepcopy
from pathlib import Path
import unittest

from iamguard import load, analyze
from workflow import initialize, append_event, verify, review

ROOT = Path(__file__).resolve().parents[1]
DAY = "2026-12-22"


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.policy = load(ROOT/"fixtures/policy.json")
        self.snapshot = load(ROOT/"fixtures/workflow-start.json")
        self.ledger = initialize(self.policy, self.snapshot, DAY)
        self.events = load(ROOT/"fixtures/workflow-events.json")

    def play(self, count=5):
        ledger = self.ledger
        for event in self.events[:count]:
            ledger = append_event(ledger, event)
        return ledger

    def test_genesis_clean(self):
        self.assertEqual(0, verify(self.ledger))
        self.assertEqual([], review(self.ledger, DAY)["report"]["findings"])

    def test_join_move_leave_planning(self):
        ledger = self.play(3)
        plan = review(ledger, DAY)["report"]["plan"]
        added = {(a["identity"], a["permission"]) for a in plan["add"]}
        removed = {(a["identity"], a["permission"]) for a in plan["remove"]}
        self.assertEqual({("jamie","repo.read"),("jamie","repo.write"),("taylor","tickets.read")}, added)
        self.assertEqual({("casey","repo.read"),("casey","repo.write"),("taylor","repo.write")}, removed)

    def test_request_and_decision(self):
        ledger = self.play()
        self.assertEqual(5, verify(ledger))
        self.assertEqual("approved", ledger["requests"]["LAB-201"]["status"])
        self.assertIn({"identity":"jamie","permission":"repo.admin"}, review(ledger, DAY)["report"]["plan"]["add"])

    def test_valid_deny(self):
        event = {**self.events[4], "approved": False}
        ledger = append_event(self.play(4), event)
        self.assertEqual("denied", ledger["requests"]["LAB-201"]["status"])
        self.assertEqual([], ledger["snapshot"]["approvals"])

    def test_self_approval_rejected(self):
        with self.assertRaises(ValueError):
            append_event(self.play(4), {**self.events[4], "actor":"jamie"})

    def test_unauthorized_approval_rejected(self):
        with self.assertRaises(ValueError):
            append_event(self.play(4), {**self.events[4], "actor":"taylor"})

    def test_request_requires_justification(self):
        with self.assertRaises(ValueError):
            append_event(self.play(3), {**self.events[3], "justification":" "})

    def test_max_duration(self):
        with self.assertRaises(ValueError):
            append_event(self.play(3), {**self.events[3], "days":31})

    def test_duplicate_pending_request(self):
        with self.assertRaises(ValueError):
            append_event(self.play(4), {**self.events[3], "ticket":"OTHER"})

    def test_unauthorized_hr_operation(self):
        with self.assertRaises(ValueError):
            append_event(self.ledger, {**self.events[0], "actor":"casey"})

    def test_move_cancels_pending_request(self):
        event = {"kind":"MOVE","actor":"lab-hr","day":DAY,"identity":"jamie","role":"support"}
        ledger = append_event(self.play(4), event)
        self.assertEqual("cancelled", ledger["requests"]["LAB-201"]["status"])
        with self.assertRaises(ValueError):
            append_event(ledger, self.events[4])

    def test_leave_invalidates_approval(self):
        event = {"kind":"LEAVE","actor":"lab-hr","day":DAY,"identity":"jamie"}
        ledger = append_event(self.play(), event)
        self.assertEqual([], ledger["snapshot"]["approvals"])

    def test_mfa_loss_invalidates_approval(self):
        event = {"kind":"MFA","actor":"lab-hr","day":DAY,"identity":"jamie","mfa":False}
        ledger = append_event(self.play(), event)
        self.assertEqual([], ledger["snapshot"]["approvals"])
        self.assertTrue(any(f["code"]=="MFA_MISSING" for f in review(ledger, DAY)["report"]["findings"]))

    def test_revocation(self):
        event = {"kind":"REVOKE","actor":"avery","day":DAY,"ticket":"LAB-201","rationale":"Maintenance completed"}
        ledger = append_event(self.play(), event)
        self.assertEqual("revoked", ledger["requests"]["LAB-201"]["status"])
        self.assertEqual([], ledger["snapshot"]["approvals"])

    def test_expiry_uses_inclusive_end_date(self):
        ledger = self.play()
        self.assertIn({"identity":"jamie","permission":"repo.admin"}, review(ledger,"2026-12-28")["report"]["desired"])
        self.assertNotIn({"identity":"jamie","permission":"repo.admin"}, review(ledger,"2026-12-29")["report"]["desired"])

    def test_out_of_order_event(self):
        with self.assertRaises(ValueError):
            append_event(self.ledger, {**self.events[0], "day":"2026-12-21"})

    def test_stale_plan_hash_rejected(self):
        with self.assertRaises(ValueError):
            append_event(self.play(), {"kind":"RECONCILE","actor":"lab-iam-operator","day":DAY,"reviewed_plan_hash":"wrong"})

    def test_reconcile_reviewed_plan(self):
        ledger = self.play()
        event = {"kind":"RECONCILE","actor":"lab-iam-operator","day":DAY,"reviewed_plan_hash":review(ledger,DAY)["plan_hash"]}
        ledger = append_event(ledger,event)
        self.assertEqual(6,verify(ledger))
        self.assertEqual({"add":[],"remove":[]},review(ledger,DAY)["report"]["plan"])

    def test_plan_hash_changes_with_date(self):
        ledger=self.play()
        self.assertNotEqual(review(ledger,DAY)["plan_hash"],review(ledger,"2026-12-23")["plan_hash"])

    def test_modified_snapshot_detected(self):
        ledger=self.play()
        ledger["snapshot"]["assignments"]=[]
        with self.assertRaises(ValueError):
            verify(ledger)

    def test_modified_event_detected(self):
        ledger=self.play()
        ledger["events"][0]["event"]["identity"]="other"
        with self.assertRaises(ValueError):
            verify(ledger)

    def test_modified_hash_detected(self):
        ledger=self.play()
        ledger["events"][0]["hash"]="forged"
        with self.assertRaises(ValueError):
            verify(ledger)

    def test_state_is_immutable(self):
        before=deepcopy(self.ledger)
        self.play()
        self.assertEqual(before,self.ledger)
