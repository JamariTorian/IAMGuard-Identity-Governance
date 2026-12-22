"""Generate a complete fictional IAM review and audit evidence in a new directory."""
import argparse
from pathlib import Path
from iamguard import load, write_new
from workflow import append_event, initialize, review, verify
from github_review import analyze_inventory
from report_html import render

ROOT = Path(__file__).resolve().parent
DAY = "2026-12-22"


def demo(output: Path):
    output.mkdir(parents=True, exist_ok=False)
    ledger = initialize(load(ROOT/"fixtures/policy.json"), load(ROOT/"fixtures/workflow-start.json"), DAY)
    write_new(output/"genesis-ledger.json",ledger)
    for event in load(ROOT/"fixtures/workflow-events.json"):
        ledger=append_event(ledger,event)
    pre=review(ledger,DAY)
    write_new(output/"pre-reconciliation.json",pre)
    write_new(output/"pre-ledger.json",ledger)
    event={"kind":"RECONCILE","actor":"lab-iam-operator","day":DAY,"reviewed_plan_hash":pre["plan_hash"]}
    # Demonstration of the simulated operator step, not real human approval.
    ledger=append_event(ledger,event)
    post=review(ledger,DAY)
    write_new(output/"final-ledger.json",ledger)
    write_new(output/"post-reconciliation.json",post)
    write_new(output/"expiry-review.json",review(ledger,"2026-12-29"))
    github=analyze_inventory(load(ROOT/"fixtures/github-expected.json"),load(ROOT/"fixtures/github-observed.json"))
    github["source"]="synthetic collaborator fixture"
    write_new(output/"github-access-review.json",github)
    manifest={"data":"synthetic demo only","verified_events":verify(ledger),
              "pre_additions":len(pre["report"]["plan"]["add"]),"pre_revocations":len(pre["report"]["plan"]["remove"]),
              "post_additions":len(post["report"]["plan"]["add"]),"post_revocations":len(post["report"]["plan"]["remove"]),
              "github_review_items":len(github["findings"])}
    write_new(output/"summary.json",manifest)
    with (output/"access-review.html").open("x",encoding="utf-8") as f:
        f.write(render(pre["report"],post["report"],github,manifest))
    print(f"Generated synthetic review: {output}")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    demo(args.out)
