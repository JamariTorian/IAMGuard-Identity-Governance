import json
from pathlib import Path
from types import SimpleNamespace
import subprocess
import unittest

from github_review import analyze_inventory, fetch_inventory
from iamguard import load

ROOT=Path(__file__).resolve().parents[1]


class GitHubReviewTests(unittest.TestCase):
    def setUp(self):
        self.expected=load(ROOT/"fixtures/github-expected.json")
        self.observed=load(ROOT/"fixtures/github-observed.json")

    def test_expected_drift(self):
        report=analyze_inventory(self.expected,self.observed)
        self.assertEqual({"POTENTIALLY_EXCESS_ROLE","UNAPPROVED_COLLABORATOR","MISSING_COLLABORATOR"},
                         {f["finding"] for f in report["findings"]})

    def test_clean_inventory(self):
        self.assertEqual([],analyze_inventory({"Lab-Admin":"admin"},[{"login":"lab-admin","role_name":"admin"}])["findings"])

    def test_unknown_role_not_inferred(self):
        report=analyze_inventory({"user":"write"},[{"login":"user","role_name":"custom","permissions":{"push":True}}])
        self.assertEqual("UNKNOWN_ROLE_REVIEW_REQUIRED",report["findings"][0]["finding"])

    def test_duplicate_login_rejected(self):
        with self.assertRaises(ValueError):
            analyze_inventory({"user":"write"},[{"login":"User","role_name":"read"},{"login":"user","role_name":"write"}])

    def test_missing_role_unknown(self):
        self.assertEqual("UNKNOWN_ROLE_REVIEW_REQUIRED",analyze_inventory({"user":"write"},[{"login":"user"}])["findings"][0]["finding"])

    def test_paginated_read_only_adapter(self):
        pages=[[{"login":"a","role_name":"admin"}],[{"login":"b","role_name":"read"}]]
        def runner(cmd,**kwargs):
            self.assertEqual("GET",cmd[cmd.index("--method")+1])
            self.assertIn("--paginate",cmd)
            self.assertNotIn("--slurp",cmd)
            self.assertIn("repos/owner/repo/collaborators?affiliation=all&per_page=100",cmd)
            self.assertTrue(kwargs["check"])
            return SimpleNamespace(stdout="".join(json.dumps(page) for page in pages))
        self.assertEqual(pages[0]+pages[1],fetch_inventory("owner/repo",runner))

    def test_invalid_repository_rejected_before_api(self):
        def runner(*args,**kwargs):
            self.fail("Invalid input must not call gh")
        for repo in ("../repo","owner/../repo","-option/repo","owner/.."):
            with self.assertRaises(ValueError):
                fetch_inventory(repo,runner)

    def test_api_error_not_reported_as_clean(self):
        def runner(*args,**kwargs):
            raise subprocess.CalledProcessError(1,args[0])
        with self.assertRaises(subprocess.CalledProcessError):
            fetch_inventory("owner/repo",runner)

    def test_empty_api_output_fails_closed(self):
        def runner(*args,**kwargs):
            return SimpleNamespace(stdout="")
        with self.assertRaises(ValueError):
            fetch_inventory("owner/repo",runner)

    def test_valid_empty_inventory(self):
        def runner(*args,**kwargs):
            return SimpleNamespace(stdout="[]")
        self.assertEqual([],fetch_inventory("owner/repo",runner))
