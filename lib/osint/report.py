"""Render report.md from findings.json (so it can be regenerated after add-finding)."""
import json
from collections import defaultdict
from pathlib import Path

from .guard import redact

CONF_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW (lead)": 2, "appendix": 3, None: 4}


def md(s):
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def render(run_dir):
    run_dir = Path(run_dir)
    D = json.loads((run_dir / "findings.json").read_text())
    self_mode = D["mode"] == "self-audit"
    if not self_mode:
        D = redact(D)
    F = D["findings"]
    meta = D.get("meta", {})
    L = [f"# OSINT report: {D['type']} / {D['target']}\n"]
    L.append(f"**Purpose:** {D['purpose']}  \n**Scope:** public information only; no cookies, logins, breach data about others, or face recognition. "
             f"{'Self-audit: personal details about the owner are reported in full.' if self_mode else 'Private details of other people are filtered.'}  \n"
             f"**Run folder:** `{run_dir}`  \n**Retrieved:** {meta.get('finished', '')}  \n")
    exp = [f for f in F if f["category"] == "exposure"]
    acc = [f for f in F if f["category"] == "account"]
    # ---------------- verdict
    if self_mode:
        c = meta.get("account_counts", {})
        top = sorted(exp, key=lambda f: (-(f.get("severity") or 0), CONF_ORDER.get(f["confidence"], 4)))[:3]
        L.append("## Verdict\n")
        L.append(f"- {len(exp)} exposure finding(s) across {len({f.get('pii_type') for f in exp})} detail types; {len(acc)} account lead(s) "
                 f"(HIGH {c.get('HIGH', 0)}, MEDIUM {c.get('MEDIUM', 0)}, LOW {c.get('LOW (lead)', 0)}, {c.get('appendix', 0)} in the appendix).")
        for f in top:
            L.append(f"- Worst: {f['claim'][:170]} (severity {f.get('severity')}).")
        L.append("- Anyone can reproduce every item below with no login. Fix order is in section 2.\n")
    else:
        v = meta.get("verdict")
        L.append("## Verdict\n")
        if v:
            L.append(f"- **{v['label']}**: {', '.join(v['red_flags']) or 'no red flag in the checks that ran'}. {v['note']}")
        L.append(f"- {len(F)} finding(s). Absence of a hit is never reported as absence of an account.\n")
    # ---------------- personal details (self-audit, at the top)
    if self_mode:
        L.append("## 1. Personal details exposed\n")
        L.append("Everything here was found with public, no-login sources. If a script found it, anyone can.\n")
        L.append("| Detail | Exposed at | How found | Confidence | Remove or limit |\n|---|---|---|---|---|")
        for f in sorted(exp, key=lambda f: (-(f.get("severity") or 0), CONF_ORDER.get(f["confidence"], 4), f.get("pii_type") or "")):
            L.append(f"| **{md(f.get('pii_type'))}**: {md(f['claim'])} | {md(f.get('url') or '')} | {md(f.get('how') or f.get('tool'))} | {md(f['confidence'])} ({f.get('score')}) | {md(f.get('fix') or '')} |")
        if not exp:
            L.append("| none found | | | | |")
        L.append("")
        g = meta.get("git")
        if g:
            L.append("### Git commit identities (own public repos)\n")
            L.append(f"{g['repos_cloned']} repos mirrored (blobless), {g['forks_skipped']} forks skipped. Identities that look like the owner (name match) are findings above; other contributors are counted, not profiled.\n")
            L.append("| Name | Email | Commits | Repos | First | Last | Timezones |\n|---|---|---|---|---|---|---|")
            for a in g["authors"]:
                mine = any(f.get("pii_type") == "email in git commits" and a["email"] in f["claim"] for f in exp)
                if not mine and "noreply" not in a["email"]:
                    continue
                tz = ", ".join(f"{k}({v})" for k, v in sorted(a["tz"].items(), key=lambda x: -x[1])[:3])
                L.append(f"| {md(a['name'])} | {md(a['email'])} | {a['commits']} | {len(a['repos'])} | {a['first'][:10]} | {a['last'][:10]} | {tz} |")
            if g.get("patch_header"):
                L.append(f"\nProof the header is public: `https://github.com/<owner>/{g['patch_header']['repo']}/commit/{g['patch_header']['sha']}....patch` starts with:\n\n```\n{g['patch_header']['head']}\n```\n")
        # ranked fix list
        L.append("## 2. Fix this (ranked by exposure)\n")
        groups = defaultdict(list)
        for f in exp:
            groups[f.get("fix") or ""].append(f)
        ranked = sorted(groups.items(), key=lambda kv: (-max((x.get("severity") or 0) for x in kv[1]), -len(kv[1])))
        for i, (fix, fs) in enumerate(ranked, 1):
            if not fix:
                continue
            what = "; ".join(sorted({f.get("pii_type") or "" for f in fs}))
            L.append(f"{i}. **{what}** (severity {max((x.get('severity') or 0) for x in fs)}, {len(fs)} finding(s)). {fix}")
        L.append("")
    # ---------------- sensitive topics (self-audit, local only)
    topics = defaultdict(list)
    for f in F:
        if f["category"] == "topic":
            topics[f["topic"]].append(f)
    for title, fs in topics.items():
        L.append(f"## {title}\n")
        L.append(f"Confidential: this section exists only in this local report. {meta.get('topic_notes', {}).get(title, '')}\n")
        L.append("| Source | Result | Exact URL | Detail |\n|---|---|---|---|")
        order = {"found": 0, "not checked": 1, "not found": 2}
        for f in sorted(fs, key=lambda f: order.get(f.get("result"), 3)):
            L.append(f"| {md(f.get('source'))} | **{f.get('result')}** | {md(f.get('url') or '')} | {md(f.get('how') or '')} |")
        found = [f for f in fs if f.get("result") == "found"]
        L.append(f"\n**Summary:** {len(found)} source(s) with a match, {sum(1 for f in fs if f.get('result') == 'not found')} checked with no match, {sum(1 for f in fs if f.get('result') == 'not checked')} not checked (see table).\n")
        rm = (D.get("topic_removal") or {}).get(title) or meta.get("topic_removal", {}).get(title, [])
        if rm:
            L.append("**How to request removal or limit exposure:**\n")
            L.extend(f"- {r}" for r in rm)
            L.append("")
    # ---------------- accounts
    L.append(f"## {'3' if self_mode else '3'}. Accounts and leads by confidence\n")
    L.append("Score 0-100 for 'account X belongs to the seed'. HIGH needs 70+ and two independent signal families; HTTP-level hits alone are capped at LEAD. Canary sites are scored 0.\n")
    byh = defaultdict(list)
    for f in acc:
        byh[f.get("handle")].append(f)
    for h, fs in byh.items():
        L.append(f"### {h}\n")
        L.append("| Platform | URL | Confidence | Score | Owner-known | Signals |\n|---|---|---|---|---|---|")
        for f in sorted(fs, key=lambda f: (CONF_ORDER.get(f["confidence"], 4), -(f.get("score") or 0))):
            L.append(f"| {md(f.get('platform'))} | {md(f.get('url'))} | {f['confidence']} | {f.get('score')} | {'yes' if f.get('known') else ''} | {md('; '.join(f.get('signals', []))[:200])} |")
        L.append("")
    if not acc:
        L.append("_No account findings._\n")
    # ---------------- info
    info = [f for f in F if f["category"] in ("info", "verdict")]
    if info:
        L.append("## 4. Other findings\n")
        L.append("| Claim | Source | Tool | Confidence |\n|---|---|---|---|")
        for f in info:
            L.append(f"| {md(f['claim'])[:300]} | {md(f.get('url') or '')} | {md(f.get('tool'))} | {f['confidence']} |")
        L.append("")
    # ---------------- not found
    L.append("## 5. Not found and not checked\n")
    L.append("| Item | Reason |\n|---|---|")
    for n in D["not_found"]:
        L.append(f"| {md(n['item'])} | {md(n['reason'])} |")
    for a in meta.get("appendix", [])[:0]:
        pass
    if meta.get("appendix"):
        L.append(f"| {len(meta['appendix'])} low-score or canary-flagged site hits | below 15 points or the canary handle also 'matched' there (see findings.json meta.appendix) |")
    L.append("| LinkedIn, Instagram, X search, Meta Ad Library, Google Ads Transparency, Telegram Web | manual-only by policy: see browser_steps.md |")
    L.append("| Etherscan, urlscan, VirusTotal, Helius, Breadcrumbs, Arkham | needs free key (macOS Keychain `osint-<service>`) or paid; not used in this run |")
    L.append("")
    # ---------------- conflicts
    L.append("## 6. Conflicts between sources\n")
    L.append("\n".join(f"- {c}" for c in D["conflicts"]) if D["conflicts"] else "_None detected._")
    L.append("")
    # ---------------- manual
    L.append("## 7. Manual follow-ups (exact URLs)\n")
    for m in D["manual"]:
        L.append(f"- {m['url']}: {m['why']}")
    L.append(f"- Logged-in browser checks (done by the AI assistant or the user): `{run_dir}/browser_steps.md`")
    L.append("")
    # ---------------- method
    L.append("## 8. Method\n")
    L.append(f"- Run time {D.get('runtime_s')} s. Tools: " + ", ".join(f"{k} {v}" for k, v in meta.get("versions", {}).items()))
    cache_hits = meta.get("cache_hits", 0)
    L.append(f"- Cached calls: {cache_hits}. External calls and tool invocations are in `log.jsonl`; raw output in `raw/`; evidence hashes in `evidence/*.sha256`.")
    if meta.get("canary"):
        L.append(f"- Canary handle `{meta['canary']['handle']}` flagged {len(meta['canary']['sites'])} site(s) as false positives for this run: {', '.join(meta['canary']['sites'][:20])}.")
    if meta.get("provisional"):
        L.append(f"- {len(meta['provisional'])} email(s) were provisionally added to the self-audit allowlist for this run because they appear as author in the owner's own repos under their name; no other address was enumerated.")
    L.append("- Not implemented in v0.1: ENS/SNS resolution, company registries, Wayback bulk URLs (waymore), SpiderFoot runs (installed, allowlist-guarded, not part of the default chains).")
    p = run_dir / "report.md"
    p.write_text("\n".join(L) + "\n")
    return p
