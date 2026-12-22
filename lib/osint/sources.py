"""Light public-API sources. Each returns plain dicts and records not-found/manual items on the run."""
import hashlib, html, json, os, re, subprocess, urllib.parse
from collections import Counter, defaultdict
from pathlib import Path

from .core import ROOT, CACHE, keychain

H_JSON = {"Accept": "application/json"}
NOREPLY = re.compile(r"(users\.noreply\.github\.com|noreply@github\.com|noreply@|no-reply@)", re.I)


def _meta(body, prop):
    m = re.search(r'<meta[^>]+(?:property|name)="%s"[^>]+content="([^"]*)"' % re.escape(prop), body, re.I)
    return html.unescape(m.group(1)).strip() if m else None


# ---------------- GitHub
def github_user(run, h):
    r = run.fetch(f"https://api.github.com/users/{h}", "github", "profile", headers=H_JSON)
    if r["status"] == 404:
        run.nf(f"GitHub user {h}", "no such user")
        return None
    if r["status"] != 200 or not r["json"]:
        run.nf(f"GitHub user {h}", f"HTTP {r['status']} (rate limit 60/h unauthenticated?)")
        return None
    u = r["json"]
    run.raw("github", f"user_{h}.json", u)
    return u


def github_extras(run, h):
    out = {}
    k = run.fetch(f"https://github.com/{h}.keys", "github", "profile")
    out["keys"] = [x for x in k["body"].splitlines() if x.startswith(("ssh-", "ecdsa-", "sk-"))] if k["status"] == 200 else []
    g = run.fetch(f"https://github.com/{h}.gpg", "github", "profile")
    out["gpg"] = "BEGIN PGP PUBLIC KEY BLOCK" in g["body"] if g["status"] == 200 else False
    for ep in ("orgs", "social_accounts"):
        r = run.fetch(f"https://api.github.com/users/{h}/{ep}", "github", "profile", headers=H_JSON)
        out[ep] = r["json"] if r["status"] == 200 and isinstance(r["json"], list) else []
    ev = run.fetch(f"https://api.github.com/users/{h}/events/public?per_page=100", "github", "default", headers=H_JSON)
    commits = []
    if ev["status"] == 200 and isinstance(ev["json"], list):
        for e in ev["json"]:
            if e.get("type") == "PushEvent":
                for c in e["payload"].get("commits", []):
                    a = c.get("author", {})
                    commits.append({"name": a.get("name"), "email": a.get("email"), "repo": e["repo"]["name"]})
    out["event_commit_authors"] = commits
    return out


def fingerprint_ssh(pub):
    try:
        r = subprocess.run(["ssh-keygen", "-lf", "-"], input=pub, capture_output=True, text=True, timeout=10)
        return r.stdout.split()[1] if r.returncode == 0 else None
    except Exception:
        return None


def git_audit(run, owner, name_variants=()):
    """Clone owner's non-fork public repos as bare, blob-less mirrors and read commit metadata."""
    repos, page = [], 1
    while page <= 3:
        r = run.fetch(f"https://api.github.com/users/{owner}/repos?per_page=100&type=owner&page={page}", "github",
                      "default", headers=H_JSON)
        if r["status"] != 200 or not isinstance(r["json"], list):
            run.nf(f"GitHub repos of {owner}", f"HTTP {r['status']}")
            break
        repos += r["json"]
        if len(r["json"]) < 100:
            break
        page += 1
    own = [x for x in repos if not x.get("fork")]
    forks = len(repos) - len(own)
    run.raw("git", "repos.json", [{"name": x["name"], "fork": x["fork"], "private": x["private"], "pushed": x["pushed_at"],
                                  "created": x["created_at"], "desc": x.get("description")} for x in repos])
    agg = defaultdict(lambda: {"count": 0, "repos": set(), "first": None, "last": None, "tz": Counter(), "role": set()})
    gitdir = CACHE / "git" / owner
    gitdir.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ASKPASS": "/usr/bin/true"}
    last_sha = None
    for x in own:
        name = x["name"]
        dest = gitdir / f"{name}.git"
        run.guard.check_url(x["clone_url"])
        from .core import LIMITER
        LIMITER.wait("github.com")
        try:
            if dest.exists():
                subprocess.run(["git", "-c", "credential.helper=", "-C", str(dest), "fetch", "-q", "--all"],
                               env=env, capture_output=True, timeout=300)
            else:
                subprocess.run(["git", "-c", "credential.helper=", "clone", "-q", "--bare", "--filter=blob:none",
                                x["clone_url"], str(dest)], env=env, capture_output=True, timeout=300)
            lg = subprocess.run(["git", "-C", str(dest), "log", "--all", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%aI%x1f%cI"],
                                capture_output=True, text=True, timeout=120).stdout
        except Exception as e:
            run.nf(f"git log {owner}/{name}", f"clone failed: {e}")
            continue
        run.log(tool="git", url=x["clone_url"], status=200 if lg else 0)
        for line in lg.splitlines():
            sha, an, ae, cn, ce, ad, cd = line.split("\x1f")
            if not last_sha:
                last_sha = (name, sha)
            for role, n, e, d in (("author", an, ae, ad), ("committer", cn, ce, cd)):
                a = agg[(n, e.lower())]
                a["count"] += 1
                a["repos"].add(name)
                a["role"].add(role)
                a["first"] = d if not a["first"] or d < a["first"] else a["first"]
                a["last"] = d if not a["last"] or d > a["last"] else a["last"]
                a["tz"][d[-6:]] += 1
    authors = [{"name": k[0], "email": k[1], "commits": v["count"], "repos": sorted(v["repos"]),
                "first": v["first"], "last": v["last"], "tz": dict(v["tz"]), "roles": sorted(v["role"])}
               for k, v in agg.items()]
    authors.sort(key=lambda a: -a["commits"])
    res = {"repos_total": len(repos), "repos_cloned": len(own), "forks_skipped": forks, "authors": authors}
    # one real .patch fetch proves the header is public
    if last_sha:
        p = run.fetch(f"https://github.com/{owner}/{last_sha[0]}/commit/{last_sha[1]}.patch", "github", "default")
        if p["status"] == 200:
            head = p["body"][:600]
            res["patch_header"] = {"repo": last_sha[0], "sha": last_sha[1][:10], "head": head.split("\n---")[0][:400]}
            res["patch_evidence"] = run.evidence(f"patch-{last_sha[0]}", head, "txt", p["url"])
    run.raw("git", "authors.json", res)
    return res


# ---------------- other platforms
def memory_lol(run, handle):
    r = run.fetch(f"https://api.memory.lol/v1/tw/{handle}", "memory.lol", "profile", headers=H_JSON)
    if r["status"] == 200 and r["json"] and r["json"].get("accounts"):
        run.raw("memory.lol", f"{handle}.json", r["json"])
        return r["json"]["accounts"]
    run.nf(f"memory.lol {handle}", "no record in the public 60-day window" if r["status"] in (200, 404) else f"HTTP {r['status']}")
    return []


def bluesky(run, handle):
    for actor in (handle, f"{handle}.bsky.social"):
        r = run.fetch(f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={urllib.parse.quote(actor)}",
                      "bluesky", "profile", headers=H_JSON)
        if r["status"] == 200 and r["json"]:
            run.raw("bluesky", f"{handle}.json", r["json"])
            return r["json"]
    run.nf(f"Bluesky {handle}", "no profile on public AppView")
    return None


def telegram(run, handle):
    r = run.fetch(f"https://t.me/{handle}", "telegram", "profile")
    if r["status"] != 200:
        run.nf(f"Telegram {handle}", f"HTTP {r['status']}")
        return None
    b = r["body"]
    title = re.search(r'class="tgme_page_title"[^>]*>\s*(?:<span[^>]*>)?(.*?)</', b, re.S)
    if not title:
        run.nf(f"Telegram {handle}", "no public page (no such user/channel, or private)")
        return None
    desc = re.search(r'class="tgme_page_description[^"]*"[^>]*>(.*?)</div>', b, re.S)
    extra = re.search(r'class="tgme_page_extra"[^>]*>(.*?)</div>', b, re.S)
    strip = lambda s: html.unescape(re.sub(r"<[^>]+>", " ", s or "")).strip()
    d = {"title": strip(title.group(1)), "bio": strip(desc.group(1)) if desc else "", "extra": strip(extra.group(1)) if extra else "",
         "image": _meta(b, "og:image")}
    d["is_channel"] = bool(re.search(r"subscribers|members", d["extra"], re.I))
    run.raw("telegram", f"{handle}.json", d)
    return d


def twitch(run, handle):
    q = json.dumps({"query": 'query{user(login:"%s"){id displayName createdAt description profileImageURL(width:300) '
                             'channel{socialMedias{name title url}}}}' % handle}).encode()
    r = run.fetch("https://gql.twitch.tv/gql", "twitch", "profile", method="POST", data=q,
                  headers={"Client-ID": "kimne78kx3ncx6brgo4mv6wki5h1ko", "Content-Type": "application/json"})
    u = ((r["json"] or {}).get("data") or {}).get("user") if r["json"] else None
    if u:
        run.raw("twitch", f"{handle}.json", u)
        return u
    run.nf(f"Twitch {handle}", "no such user" if r["status"] == 200 else f"HTTP {r['status']}")
    return None


def wayback_first(run, url):
    q = urllib.parse.quote(url, safe="")
    r = run.fetch(f"https://web.archive.org/cdx/search/cdx?url={q}&output=json&limit=3&fl=timestamp,statuscode,original",
                  "wayback", "wayback")
    rows = r["json"][1:] if r["status"] == 200 and isinstance(r["json"], list) else []
    if r["status"] == 429:
        run.nf(f"Wayback {url}", "rate limited (429), cool-off applied")
    return rows


def gravatar(run, email):
    md5 = hashlib.md5(email.strip().lower().encode()).hexdigest()
    r = run.fetch(f"https://en.gravatar.com/{md5}.json", "gravatar", "profile", headers=H_JSON)
    if r["status"] == 200 and r["json"]:
        run.raw("gravatar", f"{md5}.json", r["json"])
        return r["json"].get("entry", [None])[0]
    return None


def github_email_search(run, email):
    r = run.fetch(f"https://api.github.com/search/users?q={urllib.parse.quote(email)}+in:email", "github", "default", headers=H_JSON)
    users = [i["login"] for i in (r["json"] or {}).get("items", [])] if r["status"] == 200 else []
    c = run.fetch(f"https://api.github.com/search/commits?q=author-email:{urllib.parse.quote(email)}&per_page=5", "github", "default",
                  headers={**H_JSON, "Accept": "application/vnd.github+json"})
    repos = sorted({i["repository"]["full_name"] for i in (c["json"] or {}).get("items", [])}) if c["status"] == 200 and c["json"] else []
    return {"users_with_public_email": users, "commit_repos": repos, "commit_status": c["status"], "total_commits": (c["json"] or {}).get("total_count")}


def openpgp(run, email):
    r = run.fetch(f"https://keys.openpgp.org/vks/v1/by-email/{urllib.parse.quote(email)}", "openpgp", "profile")
    return r["status"] == 200 and "BEGIN PGP" in r["body"]


def xposedornot(run, email):
    """Free no-key breach check (HIBP-style). Self-audit, allowlisted address only (guard enforces)."""
    run.guard.check_email(email)
    r = run.fetch(f"https://api.xposedornot.com/v1/check-email/{urllib.parse.quote(email)}", "xposedornot", "profile", headers=H_JSON)
    if r["status"] == 200 and r["json"] and r["json"].get("breaches"):
        run.raw("xposedornot", f"{hashlib.sha1(email.encode()).hexdigest()[:8]}.json", r["json"])
        return sorted({b for sub in r["json"]["breaches"] for b in (sub if isinstance(sub, list) else [sub])})
    if r["status"] in (200, 404):
        return []
    run.nf(f"XposedOrNot {email.split('@')[1]}", f"HTTP {r['status']}")
    return None


# ---------------- pages
def page_facts(run, url, label="page"):
    """Fetch a page the persona published; pull contact/identity facts."""
    r = run.fetch(url, "page", "profile", max_bytes=1_500_000)
    if r["status"] != 200:
        run.nf(f"{label} {url}", f"HTTP {r['status']}")
        return None
    b = r["body"]
    facts = {"url": url, "title": _meta(b, "og:title") or (re.search(r"<title[^>]*>(.*?)</title>", b, re.S) or [None, ""])[1].strip(),
             "description": _meta(b, "og:description") or _meta(b, "description"), "image": _meta(b, "og:image")}
    facts["emails"] = sorted(set(re.findall(r"mailto:([^\"'?>\s]+)", b)) | set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z.]{2,}", re.sub(r"<[^>]+>", " ", b))))
    facts["emails"] = [e for e in facts["emails"] if not e.lower().endswith((".png", ".jpg", ".svg", ".webp"))][:10]
    facts["phones"] = sorted(set(re.findall(r"tel:([+\d\s().-]{7,20})", b)))[:5]
    facts["links"] = sorted({urllib.parse.urldefrag(m)[0] for m in re.findall(r'href="(https?://[^"]+)"', b)})[:80]
    facts["rel_me"] = re.findall(r'rel="me"[^>]*href="([^"]+)"|href="([^"]+)"[^>]*rel="me"', b)
    ld = re.findall(r'<script[^>]+application/ld\+json[^>]*>(.*?)</script>', b, re.S)
    people = []
    for blob in ld:
        try:
            j = json.loads(blob)
            for node in (j if isinstance(j, list) else j.get("@graph", [j])):
                if isinstance(node, dict) and node.get("@type") in ("Person", "Organization"):
                    people.append({k: node.get(k) for k in ("@type", "name", "jobTitle", "address", "email", "telephone", "sameAs", "worksFor", "birthDate") if node.get(k)})
        except Exception:
            pass
    facts["jsonld"] = people
    facts["text_sample"] = re.sub(r"\s+", " ", html.unescape(re.sub(r"<(script|style)[^>]*>.*?</\1>|<[^>]+>", " ", b, flags=re.S)))[:1500]
    imgs = re.findall(r'<img[^>]+src="([^"]+)"', b)
    facts["images"] = [urllib.parse.urljoin(url, i) for i in imgs][:12]
    run.raw("page", f"{hashlib.sha1(url.encode()).hexdigest()[:10]}.json", facts)
    return facts


# ---------------- registries

def rdap(run, domain):
    r = run.fetch(f"https://rdap.org/domain/{domain}", "rdap", "rdap", headers={"Accept": "application/rdap+json"})
    if r["status"] != 200 or not r["json"]:
        run.nf(f"RDAP {domain}", f"HTTP {r['status']}")
        return None
    j = r["json"]
    ev = {e["eventAction"]: e["eventDate"] for e in j.get("events", [])}
    ents = []
    for e in j.get("entities", []):
        vc = (e.get("vcardArray") or [None, []])[1]
        if set(e.get("roles") or []) <= {"registrar", "reseller", "abuse"}:
            continue
        ents.append({"roles": e.get("roles"), "vcard": {x[0]: x[3] for x in vc if len(x) > 3 and isinstance(x[3], (str, list))}})
    run.raw("rdap", f"{domain}.json", j)
    return {"events": ev, "status": j.get("status"), "nameservers": [n["ldhName"] for n in j.get("nameservers", [])], "entities": ents}


def sha256_url(run, url):
    """Exact file hash of an avatar image (no face recognition, no embeddings)."""
    import urllib.request
    from .core import LIMITER, UA
    try:
        run.guard.check_url(url)
        LIMITER.wait(urllib.parse.urlparse(url).hostname or "")
        data = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=20).read(2_000_000)
        run.log(tool="avatar-hash", url=url, status=200)
        return hashlib.sha256(data).hexdigest()
    except Exception:
        return None
