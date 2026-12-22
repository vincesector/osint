"""Guarded wrappers around third-party tools; each returns normalized results."""
import csv, io, json, re, shutil
from pathlib import Path

from .core import ROOT, run_tool, tool_version, TTL

BLACKBIRD = ROOT / "tools" / "blackbird"
HARVESTER = ROOT / "tools" / "theHarvester" / ".venv" / "bin" / "theHarvester"
SPIDERFOOT = ROOT / "tools" / "spiderfoot"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\x1b\]8;;[^\x1b]*\x1b\\")


def _site(s):
    return re.sub(r"\s*\[.*?\]|\s*\(.*?\)", "", s).strip().lower()


def maigret(run, handle, top=1500):
    out = run.dir / "raw" / "maigret" / handle
    out.mkdir(parents=True, exist_ok=True)
    argv = ["maigret", handle, "--top-sites", str(top), "--no-recursion", "--no-autoupdate", "--no-progressbar",
            "--no-color", "--timeout", "20", "-n", "40", "-J", "simple", "-fo", str(out)]
    rc, so, se = run_tool(run, "maigret", argv, timeout=1500, cache_ttl=TTL["profile"], cache_key=f"maigret {handle} {top}", outdir=out)
    hits = []
    f = out / f"report_{handle}_simple.json"
    if not f.exists():
        run.nf(f"Maigret {handle}", f"no report (rc={rc})")
        return hits
    data = json.loads(f.read_text())
    for site, d in data.items():
        st = d.get("status", {})
        if st.get("status") != "Claimed":
            continue
        ids = st.get("ids") or {}
        hits.append({"tool": "maigret", "platform": site, "pkey": _site(site), "handle": handle,
                     "url": st.get("url") or d.get("url_user"), "ids": ids, "tags": st.get("tags", []),
                     "ids_usernames": d.get("ids_usernames") or {}, "ids_links": d.get("ids_links") or [],
                     "rank": d.get("rank")})
    return hits


def sherlock(run, handle):
    out = run.dir / "raw" / "sherlock" / handle
    out.mkdir(parents=True, exist_ok=True)
    argv = ["sherlock", handle, "--csv", "--folderoutput", str(out), "--no-color", "--print-found", "--timeout", "20"]
    rc, so, se = run_tool(run, "sherlock", argv, timeout=900, cache_ttl=TTL["profile"], cache_key=f"sherlock {handle}", outdir=out)
    hits = []
    f = out / f"{handle}.csv"
    if not f.exists():
        run.nf(f"Sherlock {handle}", f"no csv (rc={rc})")
        return hits
    for row in csv.DictReader(io.StringIO(f.read_text())):
        if row.get("exists") == "Claimed":
            hits.append({"tool": "sherlock", "platform": row["name"], "pkey": _site(row["name"]), "handle": handle,
                         "url": row["url_user"], "ids": {}, "tags": []})
    return hits


def blackbird(run, handles=(), emails=()):
    """Username sweep over the frozen WhatsMyName data. Email mode: guard allows self-audit allowlisted only."""
    hits, ehits = [], {}
    for h in handles:
        res = BLACKBIRD / "results"
        shutil.rmtree(res, ignore_errors=True)
        argv = [str(BLACKBIRD / ".venv" / "bin" / "python"), "blackbird.py", "-u", h, "--json", "--no-update", "--no-nsfw"]
        rc, so, se = run_tool(run, "blackbird", argv, cwd=BLACKBIRD, timeout=900)
        got = list(res.rglob("*.json")) if res.exists() else []
        if not got:
            continue
        data = json.loads(got[0].read_text())
        run.raw("blackbird", f"{h}.json", data)
        for d in data:
            if d.get("status") == "FOUND":
                hits.append({"tool": "blackbird", "platform": d["name"], "pkey": _site(d["name"]), "handle": h,
                             "url": d["url"], "ids": {}, "tags": [d.get("category")], "metadata": d.get("metadata")})
        shutil.rmtree(res, ignore_errors=True)
    for e in emails:
        res = BLACKBIRD / "results"
        shutil.rmtree(res, ignore_errors=True)
        argv = [str(BLACKBIRD / ".venv" / "bin" / "python"), "blackbird.py", "-e", e, "--json", "--no-update", "--no-nsfw"]
        run_tool(run, "blackbird", argv, cwd=BLACKBIRD, timeout=900)
        got = list(res.rglob("*.json")) if res.exists() else []
        if got:
            data = json.loads(got[0].read_text())
            run.raw("blackbird", f"email_{re.sub(r'[^a-z0-9]', '_', e)}.json", data)
            ehits[e] = [d["name"] for d in data if d.get("status") == "FOUND"]
        shutil.rmtree(res, ignore_errors=True)
    return hits, ehits


def user_scanner_email(run, email, categories=("dev", "creator", "community", "social", "entertainment", "gaming",
                                                 "music", "news", "shopping", "jobs", "learning", "hosting", "other")):
    """Self-audit email modules. Quiet categories only (no adult, dating, CRM); never --allow-loud."""
    out = run.dir / "raw" / "user-scanner"
    out.mkdir(parents=True, exist_ok=True)
    fn = out / f"{re.sub(r'[^a-z0-9]', '_', email)}.json"
    argv = ["user-scanner", "-e", email, "-c", *categories, "--no-nsfw", "-f", "json", "-o", str(fn), "-t", "15"]
    rc, so, se = run_tool(run, "user-scanner", argv, timeout=900, cache_ttl=TTL["profile"], cache_key=f"user-scanner e {email}", outdir=out)
    if not fn.exists():
        run.nf(f"user-scanner {email.split('@')[1]}", f"no json output (rc={rc})")
        return []
    try:
        data = json.loads(fn.read_text())
    except Exception:
        return []
    return data if isinstance(data, list) else data.get("results", [])


def ytdlp_meta(run, url):
    argv = ["yt-dlp", "--skip-download", "--dump-single-json", "--flat-playlist", "--playlist-end", "1", "--no-warnings",
            "--socket-timeout", "20", url]
    rc, so, se = run_tool(run, "yt-dlp", argv, timeout=120, cache_ttl=TTL["profile"])
    if rc != 0 or not so.strip():
        run.nf(f"yt-dlp {url}", (se.strip().splitlines() or ["no output"])[-1][:140])
        return None
    try:
        d = json.loads(so.splitlines()[0] if so.lstrip().startswith("{") else so)
    except Exception:
        return None
    return d


def dnsx_records(run, domain):
    argv = ["dnsx", "-silent", "-json", "-a", "-aaaa", "-mx", "-ns", "-txt", "-cname", "-resp"]
    run.guard.check_tool("dnsx", argv)
    import subprocess, os
    from .core import TOOLS_BIN
    r = subprocess.run([str(TOOLS_BIN / "dnsx"), *argv[1:]], input=domain + "\n", capture_output=True, text=True, timeout=60)
    run.log(tool="dnsx", argv=argv, rc=r.returncode)
    run.raw("dnsx", f"{domain}.json", r.stdout)
    try:
        return json.loads(r.stdout.splitlines()[0]) if r.stdout.strip() else None
    except Exception:
        return None


def subfinder(run, domain):
    argv = ["subfinder", "-d", domain, "-silent", "-json", "-timeout", "20", "-max-time", "3"]
    rc, so, se = run_tool(run, "subfinder", argv, timeout=240, cache_ttl=TTL["ct"])
    subs = []
    for line in so.splitlines():
        try:
            subs.append(json.loads(line)["host"])
        except Exception:
            pass
    return sorted(set(subs))


def httpx_probe(run, hosts):
    from .core import TOOLS_BIN
    import subprocess
    argv = ["httpx", "-silent", "-json", "-title", "-tech-detect", "-status-code", "-tls-grab", "-timeout", "10", "-no-color"]
    run.guard.check_tool("httpx", argv)
    r = subprocess.run([str(TOOLS_BIN / "httpx"), *argv[1:]], input="\n".join(hosts) + "\n", capture_output=True, text=True, timeout=180)
    run.log(tool="httpx", argv=argv, rc=r.returncode)
    run.raw("httpx", "probe.json", r.stdout)
    out = []
    for line in r.stdout.splitlines():
        try:
            out.append(json.loads(line))
        except Exception:
            pass
    return out


def theharvester(run, domain, sources="crtsh,certspotter,hackertarget,rapiddns,otx,waybackarchive"):
    fn = run.dir / "raw" / "theHarvester" / re.sub(r"\W", "_", domain)
    fn.parent.mkdir(parents=True, exist_ok=True)
    argv = ["theHarvester", "-d", domain, "-b", sources, "-l", "200", "-f", str(fn), "-q"]
    rc, so, se = run_tool(run, "theHarvester", [str(HARVESTER), *argv[1:]], timeout=600, cache_ttl=TTL["ct"])
    return rc


def dnstwist(run, domain):
    argv = ["dnstwist", "--registered", "--format", "json", domain]
    rc, so, se = run_tool(run, "dnstwist", argv, timeout=300, cache_ttl=TTL["dns"])
    try:
        return json.loads(so)
    except Exception:
        return []


def exiftool(run, path):
    rc, so, se = run_tool(run, "exiftool", ["exiftool", "-j", "-G", "-a", "-s", str(path)], timeout=60)
    try:
        return json.loads(so)[0]
    except Exception:
        return {}


def versions():
    import subprocess
    out = subprocess.run(["uv", "tool", "list"], capture_output=True, text=True).stdout
    v = {}
    for line in out.splitlines():
        m = re.match(r"^(\S+) v?(\S+)$", line.strip())
        if m and m.group(1) in ("maigret", "sherlock-project", "dnstwist", "waymore", "yt-dlp", "user-scanner"):
            v[m.group(1)] = m.group(2)
    v["blackbird"] = "antoniaci/blackbird git (no release)"
    for k, cmd in {"exiftool": ["exiftool", "-ver"], "subfinder": ["subfinder", "-version"], "dnsx": ["dnsx", "-version"],
                   "httpx": ["httpx", "-version"], "amass": ["amass", "-version"]}.items():
        m = re.search(r"v?(\d+\.\d+(?:\.\d+)?)", tool_version(cmd))
        v[k] = m.group(1) if m else "?"
    return v
