"""Create a standalone, escaped HTML access review from synthetic reports."""
from html import escape


def render(before, after, github, manifest):
    def esc(value):
        return escape(str(value if value is not None else "—"), quote=True)
    finding_rows = "".join(
        f'<tr data-severity="{esc(f["severity"])}"><td><span class="severity {esc(f["severity"])}">{esc(f["severity"])}</span></td>'
        f'<td>{esc(f["identity"])}</td><td>{esc(f["permission"])}</td><td>{esc(f["code"])}</td><td>{esc(f["detail"])}</td></tr>'
        for f in before["findings"]
    )
    github_rows = "".join(f'<tr><td>{esc(f["login"])}</td><td>{esc(f["expected_role"])}</td><td>{esc(f["observed_role"])}</td><td>{esc(f["finding"])}</td></tr>' for f in github["findings"])
    cards="".join(f'<div class="metric"><small>{esc(title)}</small><strong>{esc(value)}</strong></div>' for title,value in [
        ("Grants proposed",manifest["pre_additions"]),("Revocations proposed",manifest["pre_revocations"]),
        ("Post-review drift",manifest["post_additions"]+manifest["post_revocations"]),
        ("Verified events",manifest["verified_events"])])
    bars="".join(
        f'<div class="barline"><span>{sev.title()}</span><div class="track"><div class="initial {sev}" style="width:{min(100,100*before["severity_counts"][sev]/max(1,len(before["findings"]))):.0f}%"></div></div><b>{esc(before["severity_counts"][sev])} → {esc(after["severity_counts"][sev])}</b></div>'
        for sev in ("critical","high","medium"))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>IAMGuard | Access Review</title>
<style>
:root {{color-scheme:dark;--bg:#0d1725;--panel:#142336;--edge:#2b3c50;--fg:#ecf1f6;--muted:#a6b6c6;--accent:#5ee0ba}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);font:15px system-ui,sans-serif;color:var(--fg)}}
main{{max-width:1200px;margin:auto;padding:32px 24px 60px}}header{{border-bottom:1px solid var(--edge);padding-bottom:22px;margin-bottom:22px}}
.brand{{font-weight:700;color:var(--accent);letter-spacing:.04em}} h1{{font-size:clamp(28px,4vw,42px);margin:10px 0}}h2{{font-size:19px;margin:0 0 16px}}
p,small{{color:var(--muted)}} .metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:18px}}
.metric,.panel{{background:var(--panel);border:1px solid var(--edge);border-radius:12px;padding:20px}} .metric strong{{display:block;font-size:35px;margin-top:8px;color:var(--accent)}} .panel{{margin:16px 0}}
.barline{{display:grid;grid-template-columns:90px 1fr 65px;align-items:center;gap:12px;margin:12px 0}} .track{{height:12px;border-radius:6px;background:#24374b;overflow:hidden}} .initial{{height:100%}} .critical{{background:#e56d76}}.high{{background:#e9ac6a}}.medium{{background:#e3ca6d}}
table{{border-collapse:collapse;width:100%;text-align:left;min-width:650px}}td,th{{padding:12px;border-bottom:1px solid var(--edge)}}th{{color:var(--muted);font-size:13px}}.scroll{{overflow:auto}}.severity{{display:inline-block;border-radius:6px;padding:4px 8px;color:#111827;font-weight:650;text-transform:capitalize}}
label{{color:var(--muted)}}select{{background:#0d1725;border:1px solid var(--edge);color:var(--fg);padding:8px;border-radius:6px;margin:0 0 12px 8px}} footer{{color:var(--muted);font-size:13px;margin-top:24px}}
</style></head><body><main>
<header><div class="brand">IAMGuard / Governance</div><h1>Identity access review</h1><p>Fictional lab · Evaluation date {esc(before["as_of"])} · No live identities modified</p></header>
<div class="metrics">{cards}</div>
<section class="panel"><h2>Finding counts: before → after</h2>{bars}
<p>Reconciliation changes simulated assignments only; MFA and approval issues require separate validation.</p></section>
<section class="panel"><h2>Baseline findings</h2><label for="filter">Severity</label><select id="filter"><option value="all">All severities</option><option>critical</option><option>high</option><option>medium</option></select><div class="scroll"><table><thead><tr><th>Severity</th><th>Identity</th><th>Permission</th><th>Finding</th><th>Details</th></tr></thead><tbody id="findings">{finding_rows}</tbody></table></div></section>
<section class="panel"><h2>GitHub collaborator review — synthetic input</h2><div class="scroll"><table><thead><tr><th>Collaborator</th><th>Expected role</th><th>Observed role</th><th>Review item</th></tr></thead><tbody>{github_rows}</tbody></table></div><p>Confirm membership, business approval and permission source before acting. The review tool does not change GitHub permissions.</p></section>
<footer>Training evidence only. Hash replay detects ordinary edit inconsistency; it is not a signed, immutable audit log.</footer></main>
<script>document.getElementById("filter").addEventListener("change",function(){{for(const row of document.querySelectorAll("#findings tr")){{row.hidden=this.value!=="all"&&row.dataset.severity!==this.value;}}}});</script></body></html>"""
