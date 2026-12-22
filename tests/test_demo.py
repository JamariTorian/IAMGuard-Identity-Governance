from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from demo_v2 import demo
from iamguard import load
from workflow import verify
from report_html import render


class DemoTests(unittest.TestCase):
    def test_end_to_end(self):
        with TemporaryDirectory() as td:
            path=Path(td)/"demo"
            demo(path)
            summary=load(path/"summary.json")
            self.assertEqual(6,summary["verified_events"])
            self.assertEqual((0,0),(summary["post_additions"],summary["post_revocations"]))
            self.assertEqual(3,summary["github_review_items"])
            self.assertEqual(6,verify(load(path/"final-ledger.json")))
            self.assertTrue((path/"access-review.html").exists())
            with self.assertRaises(FileExistsError):
                demo(path)

    def test_report_escapes_content(self):
        report={"as_of":"2026-12-22","severity_counts":{"critical":0,"high":1,"medium":0},
                "findings":[{"severity":"high","identity":"<script>alert(1)</script>","permission":None,"code":"TEST","detail":"Review"}]}
        manifest={"pre_additions":0,"pre_revocations":0,"post_additions":0,"post_revocations":0,"verified_events":0}
        output=render(report,report,{"findings":[]},manifest)
        self.assertIn("&lt;script&gt;",output)
        self.assertNotIn("<script>alert(1)</script>",output)
