"""Run folder, rate limiting, cache, guarded HTTP, findings store. Stdlib only."""
import hashlib, json, os, re, subprocess, threading, time, urllib.request, urllib.error, urllib.parse
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS_BIN = ROOT / "tools" / "bin"
CACHE = ROOT / "cache"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) osint-local/0.1 (+personal due diligence)"

TTL = {"dns": 6 * 3600, "rdap": 6 * 3600, "ct": 24 * 3600, "wayback": 7 * 86400,
       "profile": 7 * 86400, "chain": 300, "labels": 30 * 86400, "scam": 900, "ads": 86400, "default": 6 * 3600}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slugify(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:48] or "x"


def keychain(service):
    """Free API keys live in macOS Keychain items named osint-<service>. Returns None when absent."""
    try:
        r = subprocess.run(["security", "find-generic-password", "-s", f"osint-{service}", "-w"],
                           capture_output=True, text=True, timeout=10)
        return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None
    except Exception:
        return None


def load_limits():
    lim = {}
    for line in (ROOT / "limits.yaml").read_text().splitlines():
        line = line.split("#")[0].strip()
        if ":" in line:
            k, v = line.split(":", 1)
            lim[k.strip()] = float(v)
    return lim


class RateLimiter:
    def __init__(self):
        self.lim, self.last, self.lock, self.cool = load_limits(), {}, threading.Lock(), {}

    def wait(self, host):
        gap = self.lim.get(host, self.lim.get("default", 1.0))
        while True:
            with self.lock:
                t = time.time()
                ready = max(self.last.get(host, 0) + gap, self.cool.get(host, 0))
                if t >= ready:
                    self.last[host] = t
                    return
                sleep = ready - t
            time.sleep(min(sleep, 5))

    def cooloff(self, host, secs=60):
        with self.lock:
            self.cool[host] = time.time() + secs


LIMITER = RateLimiter()


class Cache:
    @staticmethod
    def _path(source, key):
        return CACHE / source / (hashlib.sha1(key.encode()).hexdigest() + ".json")

    @staticmethod
    def get(source, key, ttl):
        p = Cache._path(source, key)
        if not p.exists():
            return None
        try:
            d = json.loads(p.read_text())
        except Exception:
            return None
        return d if time.time() - d["fetched_ts"] < ttl else None

    @staticmethod
    def put(source, key, payload):
        p = Cache._path(source, key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"fetched_at": now(), "fetched_ts": time.time(), "key": key, **payload}))


class Run:
    def __init__(self, ttype, target, purpose, mode="standard", fresh=False, allowlist=None):
        from .guard import Guard, GuardError
        if len((purpose or "").strip()) < 8:
            raise GuardError("purpose line required (--purpose)")
        date = datetime.now().strftime("%Y-%m-%d")
        self.dir = ROOT / "runs" / f"{date}_{ttype}_{slugify(target)}"
        n = 1
        base = self.dir
        while self.dir.exists():
            n += 1
            self.dir = Path(f"{base}-{n}")
        for sub in ("raw", "evidence"):
            (self.dir / sub).mkdir(parents=True)
        self.type, self.target, self.purpose, self.mode, self.fresh = ttype, target, purpose, mode, fresh
        self.guard = Guard(self, allowlist or {})
        self.findings, self.not_found, self.manual, self.browser, self.conflicts, self.tools_used = [], [], [], [], [], {}
        self.lock = threading.Lock()
        self._fid, self._eid = 0, 0
        self.started = time.time()
        (self.dir / "00_purpose.md").write_text(
            f"# Purpose\n\n{purpose}\n\n- target type: {ttype}\n- target: {target}\n- guardrail profile: {mode}\n"
            f"- started: {now()}\n- scope: public information only; no cookies, no logins, no breach data about other people, no face recognition\n")
        with open(ROOT / "ledger.jsonl", "a") as f:
            f.write(json.dumps({"ts": now(), "purpose": purpose, "type": ttype, "target": target, "run": str(self.dir)}) + "\n")

    # ---- logging and storage
    def log(self, **kw):
        with self.lock, open(self.dir / "log.jsonl", "a") as f:
            f.write(json.dumps({"ts": now(), **kw}) + "\n")

    def raw(self, tool, name, data):
        d = self.dir / "raw" / tool
        d.mkdir(parents=True, exist_ok=True)
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, (dict, list)):
            p.write_text(json.dumps(data, indent=1, ensure_ascii=False))
        elif isinstance(data, bytes):
            p.write_bytes(data)
        else:
            p.write_text(str(data))
        return p

    def evidence(self, slug, content, ext="txt", url=None):
        with self.lock:
            self._eid += 1
            eid = f"EV-{self._eid:03d}"
        b = content if isinstance(content, bytes) else str(content).encode()
        p = self.dir / "evidence" / f"{eid}_{slugify(slug)}.{ext}"
        p.write_bytes(b)
        sha = hashlib.sha256(b).hexdigest()
        (p.with_suffix(p.suffix + ".sha256")).write_text(f"{sha}  {p.name}\n{url or ''}\n")
        return eid, sha

    def finding(self, category, claim, url=None, tool=None, confidence=None, score=None, signals=None,
                evidence=None, **extra):
        with self.lock:
            self._fid += 1
            f = {"id": f"F-{self._fid:03d}", "category": category, "claim": claim, "url": url, "tool": tool,
                 "retrieved": now(), "confidence": confidence, "score": score, "signals": signals or [], **extra}
            if evidence:
                f["evidence_id"], f["sha256"] = evidence
            self.findings.append(f)
        return f

    def nf(self, item, reason):
        with self.lock:
            self.not_found.append({"item": item, "reason": reason})

    def add_manual(self, url, why):
        with self.lock:
            if not any(m["url"] == url for m in self.manual):
                self.manual.append({"url": url, "why": why})

    def add_browser(self, section, url, extract, note=""):
        with self.lock:
            self.browser.append({"section": section, "url": url, "extract": extract, "note": note})

    def save(self):
        (self.dir / "findings.json").write_text(json.dumps({
            "purpose": self.purpose, "type": self.type, "target": self.target, "mode": self.mode,
            "findings": self.findings, "not_found": self.not_found, "manual": self.manual,
            "browser": self.browser, "conflicts": self.conflicts, "tools": self.tools_used, "meta": getattr(self, "meta", {}),
            "runtime_s": round(time.time() - self.started)}, indent=1, ensure_ascii=False))

    # ---- guarded HTTP
    def fetch(self, url, source, ttl="default", headers=None, method="GET", data=None, timeout=25,
              max_bytes=3_000_000, no_redirect=False):
        """Returns dict(status, body, json, cached, url). Never raises."""
        self.guard.check_url(url)
        host = urllib.parse.urlparse(url).hostname or ""
        ttl_s = TTL.get(ttl, ttl) if isinstance(ttl, str) else ttl
        key = f"{method} {url} {data}"
        if not self.fresh and method == "GET":
            c = Cache.get(source, key, ttl_s)
            if c:
                self.log(tool=source, url=url, status=c["status"], cached=True)
                return {**c, "url": url, "cached": True, "json": _j(c["body"])}
        LIMITER.wait(host)
        req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": UA, **(headers or {})})
        status, body = 0, ""
        try:
            opener = urllib.request.build_opener(_NoRedirect) if no_redirect else urllib.request.build_opener()
            with opener.open(req, timeout=timeout) as r:
                status, body = r.status, r.read(max_bytes).decode("utf-8", "replace")
                hdrs = dict(r.headers)
        except urllib.error.HTTPError as e:
            status, hdrs = e.code, dict(e.headers or {})
            try:
                body = e.read(max_bytes).decode("utf-8", "replace")
            except Exception:
                body = ""
        except Exception as e:
            status, body, hdrs = 0, f"ERROR {type(e).__name__}: {e}", {}
        if status == 429:
            LIMITER.cooloff(host, 60)
        self.log(tool=source, url=url, status=status, cached=False)
        out = {"status": status, "body": body, "url": url, "headers": hdrs, "cached": False}
        if status and status < 500 and status != 429 and method == "GET":
            Cache.put(source, key, {"status": status, "body": body, "headers": hdrs})
        out["json"] = _j(body)
        return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _j(body):
    try:
        return json.loads(body)
    except Exception:
        return None


def run_tool(run, tool, argv, cwd=None, timeout=900, env_extra=None, cache_ttl=None, cache_key=None,
             outdir=None):
    """Guarded subprocess. Saves stdout/stderr to raw/<tool>/. Returns (rc, stdout, stderr)."""
    run.guard.check_tool(tool, argv)
    exe = argv[0]
    env = dict(os.environ)
    env["PATH"] = f"{TOOLS_BIN}:{os.path.expanduser('~/.local/bin')}:" + env.get("PATH", "")
    env.update(env_extra or {})
    env.pop("OPENAI_API_KEY", None)
    ck = cache_key or " ".join(argv)
    if cache_ttl and not run.fresh:
        c = Cache.get("tool_" + tool, ck, cache_ttl)
        if c:
            run.log(tool=tool, argv=argv, cached=True)
            if outdir and c.get("files"):
                for rel, txt in c["files"].items():
                    p = Path(outdir) / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(txt)
            return c["rc"], c["stdout"], c["stderr"]
    t0 = time.time()
    try:
        r = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
        rc, so, se = r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        rc, so, se = 124, (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or ""), "TIMEOUT"
    except FileNotFoundError:
        rc, so, se = 127, "", f"{exe} not installed"
    run.log(tool=tool, argv=argv, rc=rc, secs=round(time.time() - t0, 1), cached=False)
    run.raw(tool, f"{slugify(ck)[:40]}.stdout.txt", so)
    if se:
        run.raw(tool, f"{slugify(ck)[:40]}.stderr.txt", se)
    if cache_ttl and rc == 0:
        files = {}
        if outdir and Path(outdir).exists():
            for p in Path(outdir).rglob("*"):
                if p.is_file() and p.stat().st_size < 5_000_000:
                    try:
                        files[str(p.relative_to(outdir))] = p.read_text()
                    except Exception:
                        pass
        Cache.put("tool_" + tool, ck, {"rc": rc, "stdout": so, "stderr": se, "files": files})
    return rc, so, se


def tool_version(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20,
                           env={**os.environ, "PATH": f"{TOOLS_BIN}:{os.path.expanduser('~/.local/bin')}:" + os.environ["PATH"]})
        out = (r.stdout + r.stderr).strip().splitlines()
        return re.sub(r"\x1b\[[0-9;]*m", "", out[-1] if out else "?")[:80]
    except Exception:
        return "?"
