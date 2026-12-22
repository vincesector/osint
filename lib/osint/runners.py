"""Per-target-type runners. T1 person/brand, T2 domain, T3 wallet, T4 media, T5 link, T6 self-audit."""
import hashlib, json, random, re, string, subprocess, urllib.parse
from collections import Counter
from pathlib import Path

from . import sources as S, tools as T
from .core import ROOT, CACHE, keychain, TOOLS_BIN, now
from .score import Candidates, score_all, norm_url

NOREPLY = S.NOREPLY
FREE = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "me.com",
        "proton.me", "protonmail.com", "pm.me", "aol.com", "gmx.com", "uol.com.br", "bol.com.br", "msn.com"}

FIX = {
    "git_email": ("GitHub > Settings > Emails: tick 'Keep my email addresses private' and 'Block command line pushes that expose my email'. "
                  "Then `git config --global user.email '<id>+<user>@users.noreply.github.com'` on every machine. Existing commits keep the old address: "
                  "to remove it, rewrite history (`git filter-repo --mailmap`), force-push, and accept that clones and forks keep copies. Treat the address as burned either way."),
    "git_tz": "Commit timestamps carry a UTC offset. Set `TZ=UTC` for git (`export TZ=UTC` in your shell profile, or `git -c ... commit --date`) if you do not want a region hint. Low impact alone.",
    "ssh_keys": "GitHub publishes SSH public keys by design. The risk is key reuse: the same key on other services links accounts. Use one key per service and delete old keys in GitHub > Settings > SSH keys.",
    "gh_profile": "Edit or empty the field at github.com/settings/profile.",
    "telegram": "Telegram > Settings > Edit profile: trim name and bio. Settings > Privacy and Security > Phone number: 'Nobody'. A public @username page shows name, bio and photo to anyone.",
    "bluesky": "Bluesky Settings > Edit profile. Posts and profile are public by design.",
    "gravatar": "gravatar.com > My profile: delete the profile or remove the fields. Any site using your email shows this card.",
    "whois": "Turn on WHOIS/RDAP privacy at the registrar (most .xyz registrars include it). Current RDAP shows what is public today.",
    "site": "Edit or remove the item on the page; then ask search engines to refresh (Google Search Console > Removals) and check Wayback copies.",
    "stale_account": "Delete the account or set it to private; stale accounts leak old bios and get taken over.",
    "breach": "Change the password on every service in the list, use a unique one per service, turn on 2FA, and check haveibeenpwned.com by hand for the full list.",
    "x_profile": "x.com > Settings > Your account > Account information; trim the bio; Settings > Privacy and safety > Discoverability: turn off email and phone discovery.",
    "search": "Request removal at google.com/search?q=results+about+you (Results about you) or the page owner; then re-check in a month.",
}


def _fp_name_match(n, variants):
    n = (n or "").strip().lower()
    for v in variants:
        v = v.strip().lower()
        if not v:
            continue
        if len(v) <= 6:
            if n == v:
                return True
        elif v in n or (len(n) > 6 and n in v):
            return True
    return False


# ------------------------------------------------------------------ username / profile phase
def canary_handle():
    return "zq" + "".join(random.choices(string.ascii_lowercase + string.digits, k=11))


def light_profiles(run, handle, cands, seed, texts):
    """Direct platform lookups that return real profile data. Registers candidates and seed-side facts."""
    def reg(platform, url, ids, tool, links=()):
        e = cands.add({"tool": tool, "platform": platform, "pkey": platform.lower(), "handle": handle, "url": url,
                       "ids": {k: v for k, v in ids.items() if v}, "ids_links": list(links)})
        return e
    u = S.github_user(run, handle)
    if u:
        ids = {"uid": u["id"], "created_at": u["created_at"], "fullname": u.get("name"), "location": u.get("location"),
               "image": u.get("avatar_url"), "bio": u.get("bio"), "company": u.get("company"), "blog": u.get("blog"),
               "twitter": u.get("twitter_username"), "email": u.get("email")}
        reg("GitHub", u["html_url"], ids, "github-api", [x for x in (u.get("blog"),) if x])
        texts.append((u["html_url"], "GitHub profile", json.dumps({k: v for k, v in ids.items() if k != "image"})))
    m = S.memory_lol(run, handle)
    if m:
        a = m[0]
        reg("X", f"https://x.com/{handle}", {"uid": a.get("id_str") or a.get("id"), "names": json.dumps(a.get("screen_names"))}, "memory.lol")
    b = S.bluesky(run, handle)
    if b:
        reg("Bluesky", f"https://bsky.app/profile/{b['handle']}", {"uid": b.get("did"), "fullname": b.get("displayName"),
            "created_at": b.get("createdAt"), "image": b.get("avatar"), "bio": b.get("description")}, "bluesky-api")
        texts.append((f"https://bsky.app/profile/{b['handle']}", "Bluesky profile", f"{b.get('displayName')} {b.get('description')}"))
    t = S.telegram(run, handle)
    if t:
        reg("Telegram", f"https://t.me/{handle}", {"fullname": t["title"], "bio": t["bio"], "image": t["image"],
                                                    "kind": "channel" if t["is_channel"] else "user/bot"}, "t.me")
        texts.append((f"https://t.me/{handle}", "Telegram public page", f"{t['title']} {t['bio']} {t['extra']}"))
    tw = S.twitch(run, handle)
    if tw:
        socials = [s["url"] for s in ((tw.get("channel") or {}).get("socialMedias") or [])]
        reg("Twitch", f"https://twitch.tv/{handle}", {"uid": tw.get("id"), "fullname": tw.get("displayName"),
            "created_at": tw.get("createdAt"), "bio": tw.get("description"), "image": tw.get("profileImageURL")}, "twitch-gql", socials)
    yt = T.ytdlp_meta(run, f"https://www.youtube.com/@{handle}")
    if yt and (yt.get("channel_id") or yt.get("id")):
        reg("YouTube", yt.get("channel_url") or f"https://www.youtube.com/@{handle}",
            {"uid": yt.get("channel_id") or yt.get("id"), "fullname": yt.get("channel") or yt.get("title"), "bio": yt.get("description"),
             "followers": yt.get("channel_follower_count")}, "yt-dlp")
        texts.append((f"https://www.youtube.com/@{handle}", "YouTube channel", f"{yt.get('title')} {yt.get('description')}"))
    return u


def username_phase(run, handles, cands, top=1500):
    canary = canary_handle()
    run.log(phase="canary", canary=canary)
    canary_sites = set()
    for fn in (lambda: T.maigret(run, canary, top), lambda: T.sherlock(run, canary)):
        canary_sites |= {h["pkey"] for h in fn()}
    bb, _ = T.blackbird(run, [canary])
    canary_sites |= {h["pkey"] for h in bb}
    counts = {}
    for h in handles:
        for fn in (T.maigret, T.sherlock):
            hits = fn(run, h, top) if fn is T.maigret else fn(run, h)
            counts[h.lower()] = counts.get(h.lower(), 0) + len(hits)
            for x in hits:
                cands.add(x)
    bb, _ = T.blackbird(run, list(handles))
    for x in bb:
        cands.add(x)
    run.canary = {"handle": canary, "sites": sorted(canary_sites)}
    return canary_sites, counts


def account_findings(run, scored, allow, handles_count):
    known = {norm_url(u) for u in allow.get("known_accounts", [])}
    n = {"HIGH": 0, "MEDIUM": 0, "LOW (lead)": 0, "appendix": 0}
    ADULT = ("xvideos", "porn", "xhamster", "chaturbate", "onlyfans", "fansly", "redtube", "xnxx", "youporn", "adult")
    for e in scored:
        if e["label"] != "appendix" and any(a in e["pkey"] for a in ADULT):
            e["label"], e["note"] = "appendix", "adult site on a common handle: not listed"
    for e in sorted(scored, key=lambda x: -x["score"]):
        n[e["label"]] += 1
        if e["label"] == "appendix":
            continue
        is_known = norm_url(e["url"]) in known if e.get("url") else False
        run.finding("account", f"{e['platform']} account '{e['handle']}' matches the seed", url=e.get("url"),
                    tool="+".join(sorted(e["tools"])), confidence=e["label"], score=e["score"],
                    signals=[f"{k}: {v}" for k, v in e["signals"].items()], handle=e["handle"], platform=e["platform"],
                    known=is_known, ids={k: v for k, v in e["ids"].items() if k not in ("image",)})
    appx = [e for e in scored if e["label"] == "appendix"]
    run.appendix = [{"platform": e["platform"], "handle": e["handle"], "url": e.get("url"), "score": e["score"],
                     "note": e.get("note", "")} for e in appx]
    return n


def seed_context(run, allow):
    return {"handles": {h.lower() for h in allow.get("handles", [])}, "domains": {d.lower() for d in allow.get("domains", [])},
            "urls": set(), "names": set(allow.get("name_variants", [])),
            "avatars": set(), "locations": {allow.get("private_seeds", {}).get("city", "")} - {""},
            "rename_sites": set(), "ssh_sites": set()}


# ------------------------------------------------------------------ pii scan (self-audit)
def pii_seeds(allow):
    p = allow.get("private_seeds", {})
    seeds = []
    for n in allow.get("name_variants", []):
        seeds.append(("full name / name variant", n, n))
    if p.get("city"):
        seeds.append(("city", p["city"], p["city"]))
    if p.get("phone_e164"):
        d = re.sub(r"\D", "", p["phone_e164"])
        seeds.append(("phone number", p["phone_e164"], re.compile(r"\D?".join(re.escape(c) for c in d[2:]))))
    if p.get("born"):
        y, m, dd = p["born"].split("-")
        mon = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"][int(m) - 1]
        seeds.append(("date of birth", p["born"], re.compile(rf"({y}-{m}-{dd}|{dd}/{m}/{y}|0?{int(dd)}\s+{mon}\w*\s+{y}|{mon}\w*\s+0?{int(dd)},?\s+{y})", re.I)))
    for e in allow.get("emails", []):
        seeds.append(("email address", e, e))
    return seeds


def pii_scan(run, allow, texts):
    hits = []
    for url, label, text in texts:
        if not text:
            continue
        low = text.lower()
        for kind, shown, pat in pii_seeds(allow):
            ok = bool(pat.search(text)) if hasattr(pat, "search") else (pat.lower() in low)
            if ok:
                hits.append((kind, shown, url, label))
    seen = set()
    for kind, shown, url, label in hits:
        k = (kind, shown, url)
        if k in seen:
            continue
        seen.add(k)
        fix = FIX["site"] if "page" in label.lower() or "site" in label.lower() else FIX["gh_profile"] if "GitHub" in label else \
            FIX["telegram"] if "Telegram" in label else FIX["bluesky"] if "Bluesky" in label else FIX["site"]
        run.finding("exposure", f"{kind} '{shown}' appears publicly in: {label}", url=url, tool="pii_scan",
                    confidence="HIGH", score=90, pii_type=kind, how=f"string match of a known own detail in {label}",
                    severity=4 if kind in ("phone number", "date of birth") else 3, fix=fix)


# ------------------------------------------------------------------ T6 self audit
def t6_self_audit(run, allow, top=1500, skip_heavy=False):
    handles = allow["handles"]
    texts, cands, seed = [], Candidates(), seed_context(run, allow)
    run.log(phase="0", handles=handles)

    # --- phase 1: light platform lookups (real profile data)
    gh = {}
    for h in handles:
        u = light_profiles(run, h, cands, seed, texts)
        if u:
            gh[h] = u
            if u.get("blog"):
                blog = u["blog"] if u["blog"].startswith("http") else "https://" + u["blog"]
                seed["domains"].add(urllib.parse.urlparse(blog).netloc.lower().removeprefix("www."))
            if u.get("name"):
                seed["names"].add(u["name"])
            if u.get("location"):
                seed["locations"].add(u["location"])

    # --- phase 1b: heavy username sweeps (sequential, one process at a time)
    canary_sites, counts = set(), {}
    if not skip_heavy:
        canary_sites, counts = username_phase(run, handles, cands, top)

    # --- phase 2: GitHub deep audit of the account in the allowlist that owns repos
    git_res = None
    for h in handles:
        if h in gh and gh[h].get("public_repos", 0) > 0:
            ex = S.github_extras(run, h)
            for k in ex["keys"]:
                fp = S.fingerprint_ssh(k)
                run.finding("exposure", f"GitHub publishes {len(ex['keys'])} SSH public key(s) for {h} (fingerprint {fp})",
                            url=f"https://github.com/{h}.keys", tool="github", confidence="HIGH", score=95, pii_type="SSH public key",
                            how="GET github.com/<user>.keys (public by design)", severity=2, fix=FIX["ssh_keys"])
                break
            if ex["gpg"]:
                run.finding("exposure", f"GitHub publishes a GPG key for {h}", url=f"https://github.com/{h}.gpg", tool="github",
                            confidence="HIGH", score=95, pii_type="GPG key", how=".gpg endpoint", severity=1, fix="GitHub > Settings > SSH and GPG keys: delete the GPG key if you do not sign commits with it. A public key is harmless alone but its UID can carry a name and email.")
            for o in ex["orgs"]:
                run.finding("exposure", f"Public GitHub organisation membership: {o['login']}", url=f"https://github.com/{o['login']}",
                            tool="github", confidence="HIGH", score=90, pii_type="employer / org membership",
                            how="users/<user>/orgs", severity=2, fix="GitHub > the org's People page > make your membership private.")
            for sa in ex["social_accounts"]:
                run.finding("exposure", f"Linked account on GitHub profile: {sa.get('provider')} {sa.get('url')}", url=sa.get("url"),
                            tool="github", confidence="HIGH", score=95, pii_type="linked account", how="users/<user>/social_accounts",
                            severity=1, fix=FIX["gh_profile"])
                seed.setdefault("urls_extra", set()).add(norm_url(sa["url"]))
            git_res = S.git_audit(run, h)
            ev = ex["event_commit_authors"]
            git_res["event_authors"] = ev
            # attribute authors to the owner
            variants = set(allow.get("name_variants", [])) | set(allow.get("handles", [])) | {gh[h].get("name") or ""}
            for a in git_res["authors"]:
                em, nm = a["email"], a["name"]
                if NOREPLY.search(em) or em.endswith("@localhost") or "bot" in nm.lower():
                    continue
                dom = em.split("@")[-1].lower()
                mine = _fp_name_match(nm, variants) or em.lower() in {x.lower() for x in allow.get("emails", [])}
                if not mine:
                    run.nf(f"git contributor on a repo of {h}", f"another contributor ({a['commits']} commit records, email domain {dom}): recorded as a count only, not profiled")
                    continue
                sev = 4 if dom in FREE else 3
                tz = ", ".join(f"{k}({v})" for k, v in sorted(a["tz"].items(), key=lambda x: -x[1])[:3])
                ent = git_res.get("patch_evidence")
                f = run.finding("exposure", f"Commit author email {em} (name '{nm}') is visible in {a['commits']} commit records across {len(a['repos'])} public repo(s)",
                                url=f"https://github.com/{h}?tab=repositories", tool="git log (bare mirrors) + .patch", confidence="HIGH" if mine else "MEDIUM",
                                score=95 if mine else 55, pii_type="email in git commits", severity=sev if mine else 2,
                                how=f"git log --all on {len(a['repos'])} of {git_res['repos_cloned']} repos; same header visible at commit .patch URLs",
                                fix=FIX["git_email"], attributed_to_owner=mine, commits=a["commits"], repos=a["repos"][:8],
                                first=a["first"], last=a["last"], tz=tz, evidence=ent)
                if mine and em.lower() not in {x.lower() for x in allow.get("emails", [])}:
                    run.guard.provisional_email(em, "git author in own repos, name match")
                    run.provisional = getattr(run, "provisional", []) + [em]
            alltz = Counter()
            for a in git_res["authors"]:
                if _fp_name_match(a["name"], variants):
                    alltz.update(a["tz"])
            if alltz:
                top3 = ", ".join(f"UTC{k} ({v} commits)" for k, v in alltz.most_common(3))
                run.finding("exposure", f"Commit timezone offsets leak a region/rhythm hint: {top3}", url=f"https://github.com/{h}",
                            tool="git log", confidence="LOW (lead)", score=30, pii_type="timezone", severity=2,
                            how="UTC offset in every commit timestamp (also in .patch headers)", fix=FIX["git_tz"])
            for c in ev:
                if c["email"] and not NOREPLY.search(c["email"]):
                    run.finding("exposure", f"Recent public push events expose author email {c['email']}", url=f"https://api.github.com/users/{h}/events/public",
                                tool="github events API", confidence="HIGH", score=90, pii_type="email in git commits", severity=4 if c["email"].split('@')[-1] in FREE else 3,
                                how="GET /users/<user>/events/public (PushEvent payload)", fix=FIX["git_email"])
                    break
            run.git = git_res
    # GitHub profile fields as exposures
    for h, u in gh.items():
        for field, label in (("name", "real name"), ("location", "location"), ("company", "employer"), ("blog", "website"), ("email", "public email"), ("bio", "bio"), ("twitter_username", "linked X handle")):
            if u.get(field):
                run.finding("exposure", f"GitHub profile {h} shows {label}: {u[field]}", url=u["html_url"], tool="github api", confidence="HIGH",
                            score=95, pii_type=label, how="GET /users/<user>", severity=3 if field in ("name", "location", "email") else 2,
                            fix=FIX["gh_profile"])
    # --- phase 2b: link pages the persona published
    pages = []
    for h, u in gh.items():
        if u.get("blog"):
            pages.append(u["blog"] if u["blog"].startswith("http") else "https://" + u["blog"])
    for d in allow.get("domains", []):
        pages.append(f"https://{d}")
    for url in dict.fromkeys(pages):
        pf = S.page_facts(run, url, "site")
        if not pf:
            continue
        texts.append((url, "own site page", " ".join([pf.get("title") or "", pf.get("description") or "", pf["text_sample"]] + pf["emails"] + pf["phones"] + [json.dumps(pf["jsonld"])])))
        for l in pf["links"]:
            seed.setdefault("urls_extra", set()).add(norm_url(l))
        for e in pf["emails"]:
            run.finding("exposure", f"Email address {e} is published on {url}", url=url, tool="page fetch", confidence="HIGH", score=95,
                        pii_type="email on website", how="mailto/regex on page HTML", severity=3, fix=FIX["site"])
        for ph in pf["phones"]:
            run.finding("exposure", f"Phone number {ph} is published on {url}", url=url, tool="page fetch", confidence="HIGH", score=95,
                        pii_type="phone number", how="tel: link", severity=5, fix=FIX["site"])
        for jl in pf["jsonld"]:
            run.finding("exposure", f"Structured data (JSON-LD) on {url} exposes: {json.dumps(jl)[:300]}", url=url, tool="page fetch", confidence="HIGH",
                        score=95, pii_type="structured identity data", how="application/ld+json block", severity=3, fix=FIX["site"])
    _site_exif(run, pages)
    # --- domains lite
    for d in allow.get("domains", []):
        domain_lite(run, d, self_mode=True, texts=texts)

    # --- emails
    emails = list(dict.fromkeys(list(allow.get("emails", [])) + getattr(run, "provisional", [])))
    for e in emails:
        dom = e.split("@")[1]
        g = S.gravatar(run, e)
        if g:
            run.finding("exposure", f"Gravatar profile exists for {e}: display name '{g.get('displayName')}', location '{g.get('currentLocation')}', "
                        f"{len(g.get('accounts', []))} linked account(s)", url=g.get("profileUrl"), tool="gravatar", confidence="HIGH", score=95,
                        pii_type="gravatar profile", how="md5(email).json", severity=3, fix=FIX["gravatar"])
            texts.append((g.get("profileUrl") or "gravatar", "Gravatar profile", json.dumps(g)))
        else:
            run.nf(f"Gravatar for {e}", "no profile")
        s = S.github_email_search(run, e)
        if s["users_with_public_email"]:
            run.finding("exposure", f"{e} is the public email of GitHub user(s): {', '.join(s['users_with_public_email'])}", url="https://github.com/search?type=users",
                        tool="github search API", confidence="HIGH", score=95, pii_type="email on GitHub profile", how="search/users?q=<email>+in:email",
                        severity=3, fix=FIX["gh_profile"])
        if s["total_commits"]:
            run.finding("exposure", f"{e} appears as author email on {s['total_commits']} public commits (repos: {', '.join(s['commit_repos'][:5])})",
                        url="https://github.com/search?type=commits", tool="github search API", confidence="HIGH", score=90,
                        pii_type="email in git commits", how="search/commits?q=author-email:<email>", severity=3, fix=FIX["git_email"])
        if S.openpgp(run, e):
            run.finding("exposure", f"A PGP key is published on keys.openpgp.org for {e}", url="https://keys.openpgp.org", tool="keys.openpgp.org",
                        confidence="HIGH", score=90, pii_type="PGP key", how="vks by-email lookup", severity=1, fix="keys.openpgp.org > manage your key > delete.")
        br = S.xposedornot(run, e)
        if br:
            run.finding("exposure", f"{e} appears in {len(br)} known breach(es): {', '.join(br[:12])}", url="https://xposedornot.com", tool="xposedornot (free, no key)",
                        confidence="HIGH", score=90, pii_type="breach exposure", how="free no-key breach check, own allowlisted email only",
                        severity=4, fix=FIX["breach"])
        elif br == []:
            run.nf(f"Breach check for {e}", "no breaches reported by XposedOrNot (a single free source; also check HIBP by hand)")
        run.add_manual(f"https://haveibeenpwned.com/", f"Type {e} by hand: the most complete breach list")
        if not skip_heavy:
            res = T.user_scanner_email(run, e)
            reg = [r for r in res if str(r.get("status", "")).lower() in ("registered", "found", "exists", "true")] if res else []
            if reg:
                names = sorted({str(r.get("site_name") or r.get("site") or r.get("module")) for r in reg})
                run.finding("exposure", f"{e} is registered on {len(names)} service(s) (user-scanner email modules): {', '.join(names[:25])}", url=None,
                            tool="user-scanner", confidence="MEDIUM", score=50, pii_type="accounts registered with this email",
                            how="sign-up/reset flow probes, quiet modules only (no adult/dating/loud)", severity=2,
                            fix="Delete accounts you do not use; sites that leak 'email exists' on reset are a fingerprinting vector you cannot fix yourself.", registered=names)
            elif res is not None:
                run.nf(f"user-scanner email {dom}", "no registered services reported (modules often fail silently; absence proves nothing)")
            bb, eh = T.blackbird(run, [], [e])
            for em, names in eh.items():
                if names:
                    run.finding("exposure", f"Blackbird email module: {em} registered on {len(names)}: {', '.join(names[:20])}", tool="blackbird",
                                confidence="MEDIUM", score=45, pii_type="accounts registered with this email", severity=2,
                                how="Blackbird --email (self-audit only)", fix="Delete unused accounts.")

    # --- seed-side facts and scoring
    seed["urls"] |= seed.get("urls_extra", set())
    known_n = {norm_url(u) for u in allow.get("known_accounts", [])}
    imgs = {}
    for e in cands.c.values():
        e["is_known"] = norm_url(e["url"]) in known_n if e.get("url") else False
        im = e["ids"].get("image")
        if im and len(imgs) < 45 and im not in imgs:
            imgs[im] = S.sha256_url(run, im)
    seed["avatar_hash"] = imgs
    seed["avatars"] = {imgs[e["ids"]["image"]] for e in cands.c.values() if e["is_known"] and e["ids"].get("image") and imgs.get(e["ids"]["image"])}
    # commit-identity link: a handle that authors commits in the owner's own repos
    for a in (getattr(run, "git", None) or {}).get("authors", []):
        m = re.match(r"(?:\d+\+)?([^@]+)@users\.noreply\.github\.com", a["email"])
        if m:
            for k, e in cands.c.items():
                if k[0] == "github" and k[1] == m.group(1).lower() and not e["is_known"]:
                    e["signals"]["one_way_link"] = "appears as commit author in the owner's own repos"
    scored = score_all(cands, canary_sites, seed, counts)
    n = account_findings(run, scored, allow, counts)
    run.account_counts = n
    # wayback first captures for known/HIGH/MEDIUM
    cap = 0
    for f in [f for f in run.findings if f["category"] == "account" and f["confidence"] in ("HIGH", "MEDIUM") and f.get("url")][:10]:
        rows = S.wayback_first(run, f["url"])
        if rows:
            f["wayback_first"] = rows[0][0]
            f["wayback_url"] = f"https://web.archive.org/web/{rows[0][0]}/{rows[0][2]}"
            cap += 1
    pii_scan(run, allow, texts)
    topic_check(run, allow, archived_urls=[f"x.com/{h}" for h in (allow.get("browser_pages", {}).get("x") or handles[:2])] + [f"{d}" for d in allow.get("domains", [])])
    # vendor-side manual links: people-search opt-outs
    manual_optouts(run, allow)
    return scored


def _site_exif(run, pages):
    seen = 0
    for url in dict.fromkeys(pages):
        j = run.dir / "raw" / "page"
        for f in j.glob("*.json"):
            d = json.loads(f.read_text())
            if d.get("url") != url:
                continue
            for img in d.get("images", []):
                if seen >= 8 or not re.search(r"\.(jpe?g|png|webp|heic|tiff?)(\?|$)", img, re.I):
                    continue
                r = run.fetch(img, "exifimg", "profile", max_bytes=6_000_000)
                if r["status"] != 200:
                    continue
                seen += 1
                # exiftool needs bytes on disk; refetch raw bytes
                import urllib.request
                try:
                    data = urllib.request.urlopen(urllib.request.Request(img, headers={"User-Agent": "Mozilla/5.0"}), timeout=25).read(6_000_000)
                except Exception:
                    continue
                p = run.raw("exif_images", f"img{seen}{Path(urllib.parse.urlparse(img).path).suffix or '.bin'}", data)
                ex = T.exiftool(run, p)
                bad = {k: v for k, v in ex.items() if re.search(r"GPS|Make|Model|Serial|Owner|Artist|Copyright|Creator|By-line|Software|Author", k, re.I)}
                if bad:
                    run.finding("exposure", f"Image {img} carries metadata: {json.dumps(bad)[:300]}", url=img, tool="exiftool", confidence="HIGH",
                                score=95, pii_type="image metadata (EXIF/XMP)", severity=4 if any("GPS" in k for k in bad) else 2,
                                how="exiftool -j -G -a -s on the downloaded file", fix="Strip metadata before publishing: `exiftool -all= file`.")
    if seen:
        run.log(phase="exif", images=seen)
    else:
        run.nf("EXIF of site images", "no downloadable images found on the pages fetched")


def manual_optouts(run, allow):
    items = [
        ("https://myactivity.google.com/results-about-you", "Google 'Results about you': scan for your phone, address, email and request removal"),
        ("https://haveibeenpwned.com/", "Breach check by hand for each own email"),
        ("https://www.google.com/search?q=%22" + urllib.parse.quote(allow.get("handles", ["x"])[0]) + "%22", "Search each handle as a phrase; look at page 1-3 for old profiles"),
        ("https://support.google.com/websearch/troubleshooter/9685456", "Google removal request (personal contact info, doxxing, outdated content)"),
        ("https://www.spokeo.com/optout", "US people-search brokers (Spokeo, Whitepages, BeenVerified, Radaris, MyLife): only relevant if they show you; each has an opt-out form"),
        ("https://www.rocketreach.co/opt-out", "Professional-contact brokers (RocketReach, Apollo, Lusha, ZoomInfo, Hunter): likely to carry work email and LinkedIn; opt-out forms exist for each"),
        ("https://eur-lex.europa.eu/eli/reg/2016/679/oj", "GDPR Art. 17 erasure requests, for people covered by the GDPR"),
    ]
    for u, why in items:
        run.add_manual(u, why)


# ------------------------------------------------------------------ T2 domain
def domain_lite(run, domain, self_mode=False, texts=None):
    rd = S.rdap(run, domain)
    if rd:
        ev = rd["events"]
        ents = [e for e in rd["entities"] if any(v for k, v in e["vcard"].items() if k in ("fn", "email", "tel", "adr") and v and "redact" not in str(v).lower())]
        run.finding("info", f"{domain} registered {ev.get('registration', '?')[:10]}, expires {ev.get('expiration', '?')[:10]}; status {rd['status']}; NS {', '.join(rd['nameservers'][:3])}",
                    url=f"https://rdap.org/domain/{domain}", tool="rdap", confidence="HIGH", score=95)
        if self_mode and ents:
            run.finding("exposure", f"RDAP for {domain} exposes registrant-style contact data: {json.dumps(ents)[:300]}", url=f"https://rdap.org/domain/{domain}",
                        tool="rdap", confidence="HIGH", score=95, pii_type="WHOIS/RDAP contact data", severity=4, how="rdap.org", fix=FIX["whois"])
        elif self_mode:
            run.nf(f"RDAP contact data for {domain}", "registrant fields redacted or absent (good)")
    rec = T.dnsx_records(run, domain)
    if rec:
        run.finding("info", f"DNS for {domain}: A={rec.get('a')} MX={rec.get('mx')} NS={rec.get('ns')} TXT={str(rec.get('txt'))[:200]}",
                    tool="dnsx", confidence="HIGH", score=95, url=None)
        if self_mode and rec.get("txt"):
            for t in rec["txt"]:
                for e in re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", t):
                    run.finding("exposure", f"Email {e} appears in a DNS TXT record of {domain}", tool="dnsx", confidence="HIGH", score=95,
                                pii_type="email in DNS", severity=3, how="TXT record", fix="Remove the TXT record content at your DNS host.")
    subs = T.subfinder(run, domain)
    hosts = [domain] + [s for s in subs if s != domain][:40]
    if subs:
        run.finding("info", f"{len(subs)} subdomain(s) from passive sources: {', '.join(subs[:15])}", tool="subfinder", confidence="MEDIUM", score=55)
    pr = T.httpx_probe(run, hosts)
    for p in pr[:10]:
        run.finding("info", f"{p.get('url')} -> {p.get('status_code')} '{p.get('title')}' tech={p.get('tech')}", url=p.get("url"), tool="httpx",
                    confidence="HIGH", score=90)
    rows = S.wayback_first(run, domain)
    if rows:
        run.finding("info", f"First Wayback capture of {domain}: {rows[0][0][:8]}", url=f"https://web.archive.org/web/{rows[0][0]}/{rows[0][2]}",
                    tool="wayback", confidence="HIGH", score=90)
    for path in ("/.well-known/security.txt", "/humans.txt"):
        r = run.fetch(f"https://{domain}{path}", "page", "profile", max_bytes=20000)
        if r["status"] == 200 and len(r["body"]) < 20000 and "<html" not in r["body"][:200].lower():
            run.finding("exposure" if self_mode else "info", f"{path} on {domain} is public: {r['body'][:200]!r}", url=f"https://{domain}{path}", tool="page fetch",
                        confidence="HIGH", score=95, pii_type="contact data in well-known file", severity=2, how="GET", fix=FIX["site"])
    if not self_mode:
        S.page_facts(run, f"https://{domain}", "site")


# ------------------------------------------------------------------ T1 person / brand
def t1_person(run, allow, handles, top=1500):
    cands, seed, texts = Candidates(), seed_context(run, {"handles": handles}), []
    for h in handles:
        light_profiles(run, h, cands, seed, texts)
    canary_sites, counts = username_phase(run, handles, cands, top)
    scored = score_all(cands, canary_sites, seed, counts)
    run.account_counts = account_findings(run, scored, allow, counts)
    for h in handles:
        run.add_browser("X", f"https://x.com/{h}", "bio, location text, link, join date, pinned post, follower count (profile only)")
        run.add_browser("X", f"https://x.com/search?q=from%3A{h}&f=live", "last ~10 posts, dates, any contact or location mentions")
        run.add_manual(f"https://www.instagram.com/{h}/", "Instagram: manual public view only, a few profiles, never automated")
        run.add_manual(f"https://www.linkedin.com/search/results/all/?keywords={h}", "LinkedIn search (private browsing mode)")
    return scored


# ------------------------------------------------------------------ T3 wallet
def t3_wallet(run, addr):
    ev = re.fullmatch(r"0x[0-9a-fA-F]{40}", addr)
    sol = re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", addr)
    if ev:
        r = run.fetch(f"https://eth.blockscout.com/api/v2/addresses/{addr}", "blockscout", "chain", headers={"Accept": "application/json"})
        j = r["json"] or {}
        if r["status"] == 200:
            run.finding("info", f"Blockscout: {'contract' if j.get('is_contract') else 'EOA'}, balance {int(j.get('coin_balance') or 0) / 1e18:.4f} ETH, name tag {j.get('name') or 'none'}, ens {j.get('ens_domain_name') or 'none'}",
                        url=f"https://eth.blockscout.com/address/{addr}", tool="blockscout", confidence="HIGH", score=90)
        else:
            run.nf(f"Blockscout {addr}", f"HTTP {r['status']}")
        t = run.fetch(f"https://eth.blockscout.com/api/v2/addresses/{addr}/counters", "blockscout", "chain")
        if t["json"]:
            run.finding("info", f"Counters: {json.dumps(t['json'])}", url=f"https://eth.blockscout.com/address/{addr}", tool="blockscout", confidence="HIGH", score=90)
        g = run.fetch(f"https://api.gopluslabs.io/api/v1/address_security/{addr}?chain_id=1", "goplus", "scam")
        if g["json"] and g["json"].get("result"):
            flags = {k: v for k, v in g["json"]["result"].items() if v not in ("0", 0, "", None, [])}
            run.finding("info", f"GoPlus address security flags: {flags or 'none raised'}", tool="goplus", confidence="MEDIUM", score=55)
        k = keychain("etherscan")
        if k:
            e = run.fetch(f"https://api.etherscan.io/v2/api?chainid=1&module=account&action=txlist&address={addr}&page=1&offset=10&sort=asc&apikey={k}", "etherscan", "chain")
            run.finding("info", f"Etherscan first 10 tx fetched: status {e['status']}", tool="etherscan", confidence="HIGH", score=90)
        else:
            run.nf("Etherscan V2 history", "needs free key (Keychain item osint-etherscan)")
        run.nf("Breadcrumbs / Arkham attribution", "needs key (not configured)")
    elif sol:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [addr]}).encode()
        r = run.fetch("https://api.mainnet-beta.solana.com", "solana-rpc", "chain", method="POST", data=body, headers={"Content-Type": "application/json"})
        if r["json"] and "result" in r["json"]:
            run.finding("info", f"Solana balance {r['json']['result']['value'] / 1e9:.4f} SOL", url=f"https://solscan.io/account/{addr}", tool="solana public RPC", confidence="HIGH", score=90)
        sg = run.fetch("https://api.mainnet-beta.solana.com", "solana-rpc", "chain", method="POST",
                       data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getSignaturesForAddress", "params": [addr, {"limit": 5}]}).encode(),
                       headers={"Content-Type": "application/json"})
        if sg["json"] and sg["json"].get("result") is not None:
            run.finding("info", f"{len(sg['json']['result'])} recent signature(s) fetched (limit 5)", tool="solana public RPC", confidence="HIGH", score=85)
        if not keychain("helius"):
            run.nf("Helius parsed history", "needs free key (Keychain item osint-helius)")
        run.add_manual(f"https://solscan.io/account/{addr}", "Solscan labels and funded-by (free to browse)")
    else:
        run.nf(addr, "not a recognised EVM or Solana address format (ENS/SNS resolution not implemented in v0.1)")
    run.add_manual(f"https://www.google.com/search?q=%22{addr}%22", "web search the address string")
    run.add_manual(f"https://platform.arkhamintelligence.com/explorer/address/{addr}", "Arkham UI (login = your account, manual)")


# ------------------------------------------------------------------ T4 media
def t4_media(run, target):
    p = Path(target).expanduser()
    if not p.exists() and target.startswith("http"):
        out = run.dir / "evidence" / "download"
        out.mkdir(exist_ok=True)
        from .core import run_tool
        run_tool(run, "yt-dlp", ["yt-dlp", "--no-playlist", "--no-warnings", "-o", str(out / "%(id)s.%(ext)s"), "--write-info-json", target], timeout=600)
        files = [f for f in out.iterdir() if f.suffix not in (".json",)]
        if not files:
            run.nf(target, "yt-dlp could not fetch the public URL")
            return
        p = files[0]
    if not p.exists():
        run.nf(target, "file not found")
        return
    sha = hashlib.sha256(p.read_bytes()).hexdigest()
    run.finding("info", f"sha256 {sha}", tool="sha256", confidence="HIGH", score=100)
    ex = T.exiftool(run, p)
    keys = {k: v for k, v in ex.items() if re.search(r"Date|GPS|Make|Model|Software|Creator|Author|Duration|ImageSize|Codec|Encoder", k)}
    run.finding("info", f"Metadata: {json.dumps(keys)[:700]}" if keys else "No informative metadata (platforms strip EXIF; empty proves nothing)",
                tool="exiftool", confidence="HIGH", score=90)
    from .core import run_tool
    rc, so, se = run_tool(run, "ffprobe", ["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", str(p)], timeout=60)
    run.raw("ffprobe", "probe.json", so)
    run.nf("C2PA content credentials", "c2patool not installed (optional)")
    for name, u in (("Google Lens", "https://lens.google.com/"), ("Bing Visual Search", "https://www.bing.com/visualsearch"),
                    ("Yandex Images", "https://yandex.com/images/"), ("TinEye", "https://tineye.com/"), ("Baidu", "https://graph.baidu.com/")):
        run.add_manual(u, f"Reverse image search: provenance of scene/logo/screenshot only; never to identify a person ({name})")


# ------------------------------------------------------------------ T5 link / scam check
def t5_link(run, url, brand=None):
    chain, cur = [url], url
    for _ in range(8):
        r = run.fetch(cur, "redirect", 0, no_redirect=True, timeout=15)
        loc = (r.get("headers") or {}).get("Location") or (r.get("headers") or {}).get("location")
        if r["status"] in (301, 302, 303, 307, 308) and loc:
            cur = urllib.parse.urljoin(cur, loc)
            chain.append(cur)
        else:
            break
    final = cur
    host = urllib.parse.urlparse(final).hostname or ""
    run.finding("info", f"Redirect chain ({len(chain)} hop(s)): {' -> '.join(chain)}", url=url, tool="curl-style fetch", confidence="HIGH", score=95)
    reg = ".".join(host.split(".")[-2:])
    rd = S.rdap(run, reg)
    red = []
    if rd:
        reg_date = rd["events"].get("registration", "")[:10]
        run.finding("info", f"{reg} registered {reg_date}", tool="rdap", confidence="HIGH", score=90)
        if reg_date and reg_date >= now()[:4] and reg_date > f"{int(now()[:4])}-{max(int(now()[5:7]) - 3, 1):02d}":
            red.append("domain registered in the last ~3 months")
    lists = ROOT / "cache" / "lists"
    hit = None
    for f in lists.glob("*.txt") if lists.exists() else []:
        if re.search(rf"^{re.escape(host)}$", f.read_text(), re.M | re.I):
            hit = f.name
    mm = lists / "metamask_blacklist.json"
    if mm.exists() and host in json.loads(mm.read_text()).get("blacklist", []):
        hit = "metamask eth-phishing-detect"
    if hit:
        red.append(f"host listed in offline phishing list: {hit}")
    elif not lists.exists():
        run.nf("offline phishing lists", "not downloaded yet: run `osint-run update-lists`")
    g = run.fetch(f"https://api.gopluslabs.io/api/v1/phishing_site?url={urllib.parse.quote(final, safe='')}", "goplus", "scam")
    if g["json"] and g["json"].get("result"):
        if g["json"]["result"].get("phishing_site") == 1:
            red.append("GoPlus: phishing_site=1")
        run.finding("info", f"GoPlus phishing check: {g['json']['result']}", tool="goplus", confidence="MEDIUM", score=55)
    if brand:
        tw = T.dnstwist(run, brand)
        if any(d.get("domain") == host for d in tw if isinstance(d, dict)):
            red.append(f"host is a lookalike of {brand}")
    rows = S.wayback_first(run, host)
    run.finding("info", f"First Wayback capture of {host}: {rows[0][0][:8] if rows else 'none'}", tool="wayback", confidence="MEDIUM", score=60)
    if not rows:
        red.append("no Wayback history")
    pr = T.httpx_probe(run, [final])
    for p in pr[:1]:
        run.finding("info", f"httpx: {p.get('status_code')} '{p.get('title')}' tech={p.get('tech')} cdn={p.get('cdn_name')}", url=final, tool="httpx", confidence="HIGH", score=90)
    for svc, key in (("VirusTotal", "virustotal"), ("urlscan.io (unlisted)", "urlscan")):
        if not keychain(key):
            run.nf(svc, f"needs free key (Keychain item osint-{key})")
    verdict = "BLOCK" if any("listed" in r or "phishing_site" in r for r in red) else "CAUTION" if red else "NO RED FLAGS FOUND"
    run.verdict = {"label": verdict, "red_flags": red, "note": "This never means safe. Do not open the link in your own browser; never sign anything."}
    run.finding("verdict", f"{verdict}: {', '.join(red) or 'no red flag in the checks that ran'}", url=url, tool="t5", confidence="MEDIUM", score=60)


def update_lists():
    d = ROOT / "cache" / "lists"
    d.mkdir(parents=True, exist_ok=True)
    import urllib.request
    out = {}
    for name, url in (("metamask_blacklist.json", "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json"),
                      ("phishing_database_active.txt", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt")):
        try:
            data = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "osint-local"}), timeout=60).read()
            (d / name).write_bytes(data)
            out[name] = len(data)
        except Exception as e:
            out[name] = f"failed: {e}"
    return out


def t2_company(run, domain):
    domain_lite(run, domain)
    T.theharvester(run, domain)
    fn = run.dir / "raw" / "theHarvester" / (re.sub(r"\W", "_", domain) + ".json")
    if fn.exists():
        try:
            d = json.loads(fn.read_text())
            emails = d.get("emails", [])
            if emails:
                run.finding("info", f"theHarvester (passive sources) found {len(emails)} email(s) on the domain: {', '.join(emails[:10])}", tool="theHarvester",
                            confidence="MEDIUM", score=55, url=None)
            run.finding("info", f"theHarvester: {len(d.get('hosts', []))} host(s), {len(d.get('ips', []))} IP(s) from explicit passive sources", tool="theHarvester", confidence="MEDIUM", score=55)
        except Exception:
            pass
    from .core import run_tool
    rc, so, se = run_tool(run, "amass", ["amass", "enum", "-passive", "-d", domain, "-timeout", "2", "-silent", "-nocolor"], timeout=300, cache_ttl=86400)
    names = sorted({l.split()[0] for l in so.splitlines() if l.strip() and domain in l})
    if names:
        run.finding("info", f"amass (passive) names: {len(names)}; sample {', '.join(names[:10])}", tool="amass", confidence="MEDIUM", score=55)
    tw = T.dnstwist(run, domain)
    reg = [t["domain"] for t in tw if isinstance(t, dict) and t.get("domain") and t["domain"] != domain]
    if reg:
        run.finding("info", f"{len(reg)} registered lookalike domain(s) (dnstwist --registered): {', '.join(reg[:15])}", tool="dnstwist", confidence="MEDIUM", score=55,
                    url=None)


# ------------------------------------------------------------------ sensitive topic checks (self-audit only, local report)
def topic_check(run, allow, archived_urls=()):
    """Generic: for each topic in the local allowlist, query free public sources for name variants + terms.
    Sources that cannot be automated become browser steps / search queries for the assistant."""
    for t in allow.get("topics", []):
        title, terms = t["title"], t["terms"]
        names = [n for n in allow.get("name_variants", []) if len(n.split()) >= 2][:5]
        names += [h for h in allow.get("handles", [])]
        def rec(source, result, url=None, how="", n=None):
            run.finding("topic", f"{source}: {result}", url=url, tool=source, confidence="HIGH" if result == "found" else "MEDIUM",
                        score=90, topic=title, source=source, result=result, how=how, n=n)
        # 1. CourtListener API (needs a free token)
        tok = keychain("courtlistener")
        if tok:
            hit = 0
            for nm in names[:3]:
                q = urllib.parse.quote(f'"{nm}"')
                r = run.fetch(f"https://www.courtlistener.com/api/rest/v4/search/?q={q}&type=r", "courtlistener", "default", headers={"Authorization": f"Token {tok}"})
                c = (r["json"] or {}).get("count", 0) if r["status"] == 200 else None
                if c:
                    hit += c
                    rec("CourtListener/RECAP", "found", f"https://www.courtlistener.com/?q={q}&type=r", f"{c} docket result(s) for '{nm}'", c)
            if not hit:
                rec("CourtListener/RECAP", "not found", None, "no federal docket results for the name variants (API)")
        else:
            rec("CourtListener/RECAP", "not checked", "https://www.courtlistener.com/", "API needs a free token (Keychain osint-courtlistener); the website blocks scripts, so it is a browser step")
            for nm in names[:3]:
                run.add_browser("Sensitive topic: US court dockets", f"https://www.courtlistener.com/?q={urllib.parse.quote(chr(34) + nm + chr(34))}&type=r",
                                t.get("browser_extract", "party-name matches only; court, case number, year"))
        for nm in names[:2]:
            qq = urllib.parse.quote_plus(chr(34) + nm + chr(34))
            run.add_browser("Sensitive topic: US docket mirrors (Justia)", f"https://dockets.justia.com/search?q={qq}", "party-name matches only; court, docket number, filing year, nature of suit")
            run.add_browser("Sensitive topic: US docket mirrors (UniCourt free preview)", f"https://unicourt.com/search?q={qq}", "party-name matches only; free preview, no sign-in")
        # 2. Wayback: archived copies of own public pages, grep for terms
        hits, checked = [], 0
        for base in archived_urls:
            q = urllib.parse.quote(base, safe="")
            r = run.fetch(f"https://web.archive.org/cdx/search/cdx?url={q}&matchType=prefix&output=json&limit=15&filter=statuscode:200&collapse=urlkey&fl=timestamp,original", "wayback", "wayback")
            for ts, orig in (r["json"][1:] if r["status"] == 200 and isinstance(r["json"], list) else [])[:6]:
                if checked >= 18:
                    break
                p = run.fetch(f"https://web.archive.org/web/{ts}id_/{orig}", "wayback-page", "wayback", max_bytes=600_000)
                checked += 1
                if p["status"] == 200 and any(re.search(rf"\b{re.escape(w)}\b", p["body"], re.I) for w in terms if len(w) > 3):
                    hits.append(f"https://web.archive.org/web/{ts}/{orig}")
        if hits:
            for u in hits[:5]:
                rec("Wayback copies of own pages", "found", u, "a term from the topic list appears in this archived copy of an own page: read it in context")
        else:
            rec("Wayback copies of own pages", "not found", None, f"{checked} archived copies of own site/profile pages scanned for the terms; JS-rendered X pages mostly archive without post text")
        # 3. searches for the assistant
        q = ["# Search queries for the assistant (any web search). Record each source with add-finding --category topic.\n"]
        yr, ctry = t.get("year"), t.get("country")
        for nm in names[:4]:
            for tm in terms:
                q.append(f'"{nm}" {tm}')
            q.append(f'"{nm}" {ctry} {yr}')
        q += [f'site:courtlistener.com "{n}"' for n in names[:3]] + [f'site:dockets.justia.com "{n}"' for n in names[:3]] + [f'site:unicourt.com "{n}"' for n in names[:2]]
        q += [x.format(year=yr, name0=names[0]) for x in t.get("extra_queries", [])]
        (run.dir / "search_queries.md").write_text("\n".join(q) + "\n")
        run.add_manual("https://www.courtlistener.com/", "US federal dockets (RECAP): browser step lists exact queries")
        for m in t.get("manual", []):
            run.add_manual(m["url"], m["why"])
