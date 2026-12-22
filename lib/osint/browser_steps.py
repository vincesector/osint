"""browser_steps.md: URLs the AI assistant (or the user) reads in the user's own browser.
Scripts never touch these sources and never receive cookies."""
import urllib.parse as up

from .core import ROOT

RULES = """## Rules (read before opening anything)

1. **Never feed cookies or sessions to any tool.** These steps are read by the AI assistant or the user in the user's own browser, one page at a time. Nothing here is scripted.
2. **Human pace, no sweeps.** One page, read it, wait 5 to 10 seconds, next page. No loops over result lists, no pagination marathons, at most ~25 page loads per run.
3. **LinkedIn: remind the user to switch to private browsing mode first** (Me > Settings > Visibility > Profile viewing options > Private mode), and view only the pages listed. No clicking through other people's profiles.
4. **Never open stories, DMs, or anything that marks "seen"** (Instagram stories, X DMs, Telegram chats, LinkedIn messages).
5. **Instagram: a few public profile views only**, never automated sweeps, never logged-in scraping.
6. Read-only. Do not like, follow, connect, message, or save anything.
7. Record each result with `osint-run add-finding` (see the end of this file), then regenerate the report.
"""


def q(s):
    return up.quote_plus(s)


def build(run, allow=None):
    allow = allow or {}
    L = [f"# Browser steps for {run.dir.name}\n", f"Purpose: {run.purpose}\n", RULES]
    n = [0]

    def step(title, url, extract, note=""):
        n[0] += 1
        L.append(f"- [ ] **{n[0]}. {title}**  \n  URL: {url}  \n  Extract: {extract}" + (f"  \n  Note: {note}" if note else ""))

    if run.mode == "self-audit":
        hs = allow.get("handles", [])
        pages = allow.get("browser_pages", {})
        xs = pages.get("x") or hs[:2]
        city = allow.get("private_seeds", {}).get("city", "")
        L.append("## A. X (logged in; this is the owner's own account view plus public search)\n")
        for h in xs:
            step(f"X profile @{h}", f"https://x.com/{h}", "display name, bio, location field, link in bio, join date, pinned post, whether protected, follower/following counts",
                 "Compare with what a logged-out visitor sees (open once in a private window if needed).")
            step(f"X posts that may leak location/family/routine from @{h}",
                 f"https://x.com/search?q={q('from:' + h + ' (' + (city + ' OR ' if city else '') + 'wife OR husband OR daughter OR son OR birthday OR \"my city\" OR airport OR home)')}&f=live",
                 "any post naming city/neighbourhood, family members, workplace, schedule, travel, or showing a house/street; list URL + date only, do not copy others' details")
        step("X mentions of the handles by others", f"https://x.com/search?q={q(' OR '.join('"' + h + '"' for h in hs))}&f=top", "who links the handle to a real name, employer, or city")
        L.append("\n## B. LinkedIn (**switch to private browsing mode first**)\n")
        for u in pages.get("linkedin", []):
            step("Own LinkedIn public profile", u, "what a viewer sees: full name, headline, location, employer history, education, photo, contact info section (email/phone/birthday), connections count",
                 "Remind the user: private mode ON. View this one page only.")
        step("LinkedIn public-visibility settings (the user's own click)", "https://www.linkedin.com/public-profile/settings", "which sections are visible to non-members and search engines", "Read only; any change is the user's decision.")
        L.append("\n## C. Instagram (a few public views, never automated)\n")
        for h in pages.get("instagram", []):
            step(f"Instagram {h}", f"https://www.instagram.com/{h}/", "bio, external link, business contact buttons (email/phone/address), category, location tags on the grid; do not open stories")
        L.append("\n## D. Ads transparency (company/brand pages tied to him)\n")
        for brand in pages.get("brands", []):
            step(f"Meta Ad Library: {brand}", f"https://www.facebook.com/ads/library/?active_status=all&ad_type=all&country=ALL&q={q(brand)}&search_type=keyword_unordered",
                 "advertiser page names, 'About' info, any legal/business name or contact shown; first-run dates")
            step(f"Google Ads Transparency Center: {brand}", f"https://adstransparency.google.com/?region=anywhere&query={q(brand)}", "verified advertiser legal name if any ad exists")
        L.append("\n## E. Telegram\n")
        for h in pages.get("telegram", []):
            step(f"Telegram public preview t.me/s/{h}", f"https://t.me/s/{h}", "only works if it is a channel; recent posts, name, bio, linked phone/username hints")
            step(f"Telegram profile page t.me/{h}", f"https://t.me/{h}", "name, bio, photo shown to anyone with the link")
        L.append("\n## F. The user's own account pages (the user decides, the assistant only reads)\n")
        step("Google 'Results about you'", "https://myactivity.google.com/results-about-you", "does it list your phone/address/email; request removal there")
        step("Have I Been Pwned (type each own email)", "https://haveibeenpwned.com/", "breach list per address (by hand: the address is typed by the user, never scripted)")
    else:
        t = run.target
        L.append("## A. X\n")
        step(f"X profile {t}", f"https://x.com/{t}", "bio, location, link, join date, pinned post, counts")
        step(f"X recent posts {t}", f"https://x.com/search?q={q('from:' + t)}&f=live", "last ~10 posts, dates")
        L.append("\n## B. LinkedIn (**private browsing mode first**)\n")
        step("LinkedIn search", f"https://www.linkedin.com/search/results/all/?keywords={q(t)}", "public-professional facts only: role, employer, tenure; one or two pages")
        L.append("\n## C. Ads and channels\n")
        step("Meta Ad Library", f"https://www.facebook.com/ads/library/?active_status=all&ad_type=all&country=ALL&q={q(t)}&search_type=keyword_unordered", "advertiser pages, ad count, creative claims")
        step("Google Ads Transparency", f"https://adstransparency.google.com/?region=anywhere&query={q(t)}", "advertiser legal name, regions, ad formats")
        step("Telegram public channel", f"https://t.me/s/{t}", "20 recent posts, dates, views; only if it is a channel")
        step("Instagram (a few public views)", f"https://www.instagram.com/{t}/", "bio, link; never stories")
    extra = [b for b in run.browser if not b["section"].startswith(("X", "LinkedIn"))]
    if extra:
        L.append("\n## G. Case-specific lookups (single lookups, results stay in this local run)\n")
        for b in extra:
            step(b["section"].replace("Sensitive topic: ", ""), b["url"], b["extract"], b.get("note", ""))
    L.append(f"""
## Recording results

```
{ROOT}/bin/osint-run add-finding <run_dir> --category exposure|account|info --claim "..." --url URL \\
    --confidence HIGH|MEDIUM|"LOW (lead)" --pii-type "..." --severity 1-5 --how "read in browser" --fix "..."
{ROOT}/bin/osint-run report <run_dir>
```
""")
    p = run.dir / "browser_steps.md"
    p.write_text("\n".join(L))
    return p
