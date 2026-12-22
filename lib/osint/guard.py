"""Guard layer: purpose gate, flag/module denylist, host denylist, email allowlist, redaction."""
import json, re, urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DENY = json.loads((ROOT / "config" / "denylist.json").read_text())


class GuardError(Exception):
    pass


# flags refused per tool (exact match, also matches --flag=value)
DENY_FLAGS = {
    "maigret": {"--ai", "--ai-model", "--cookies-jar-file", "--cloudflare-bypass", "--tor-proxy", "--i2p-proxy",
                "--proxy", "-p", "--web", "--with-domains"},
    "sherlock": {"--nsfw", "--ignore-exclusions", "--proxy", "-p", "--browse", "-b"},
    "blackbird": {"--setup-ai", "-ai", "--ai", "--proxy"},
    "user-scanner": {"--hudson", "--hudson-scan", "--allow-loud", "--cross-scan", "--cross-links", "--cross-emails",
                     "--cross-depth", "--cross-sweep", "-P", "--proxy-file", "-U", "--update"},
    "yt-dlp": {"--cookies", "--cookies-from-browser", "-u", "--username", "-p", "--password", "--netrc", "-n",
               "--netrc-cmd", "--video-password", "--ap-username", "--ap-password", "--ap-mso", "--twofactor", "-2"},
    "theHarvester": {"-c", "--dns-brute", "-n", "--dns-lookup", "-a", "--api-scan", "-t", "--take-over", "--vhost",
                     "--vhost-endpoint", "--vhost-candidate", "--screenshot", "-s", "--shodan", "-p", "--proxies",
                     "-r", "--dns-resolve", "--dns-recursive-depth"},
    "spiderfoot": {"-u", "-t"},
    "amass": {"-brute", "-active", "-aw", "-alts"},
    "dnstwist": {"--banners", "--ssdeep", "--lsh", "--phash", "--screenshots"},
}
EMAIL_FLAGS = {"blackbird": {"-e", "--email", "-ef", "--email-file"},
               "user-scanner": {"-e", "--email", "-ef", "--email-file"}}
REQUIRED = {"maigret": ["--no-recursion", "--no-autoupdate"], "blackbird": ["--no-update"],
            "user-scanner": ["--no-nsfw"], "yt-dlp": []}

# theHarvester: explicit passive, keyless sources only. Never capabilities (all/breaches/people/...).
HARVESTER_OK = {"crtsh", "certspotter", "hackertarget", "rapiddns", "otx", "waybackarchive", "commoncrawl",
                "subdomaincenter", "thc", "urlscan", "virustotal"}
# SpiderFoot: explicit module allowlist. Everything else, including every person/leak module, is refused.
SPIDERFOOT_OK = {"sfp_dnsresolve", "sfp_crt", "sfp_certspotter", "sfp_archiveorg", "sfp_whois", "sfp_hackertarget",
                 "sfp_robtex", "sfp_bgpview", "sfp_threatcrowd", "sfp_dnsdumpster", "sfp_sslcert", "sfp_webserver",
                 "sfp_webframework", "sfp_pageinfo", "sfp_company"}
SPIDERFOOT_NEVER = {"sfp_haveibeenpwned", "sfp_dehashed", "sfp_intelx", "sfp_psbdmp", "sfp_pastebin", "sfp_wikileaks",
                    "sfp_leakix", "sfp_fullcontact", "sfp_clearbit", "sfp_callername", "sfp_phone", "sfp_skymem",
                    "sfp_creditcard"}

FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com",
             "me.com", "proton.me", "protonmail.com", "pm.me", "aol.com", "gmx.com", "gmx.net", "yandex.com",
             "mail.ru", "uol.com.br", "bol.com.br", "terra.com.br", "msn.com", "zoho.com", "tutanota.com"}
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<![\w.])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,3}\)|\d{2,3})[\s.-]\d{4,5}[\s.-]\d{4}(?!\w)")
PII_KEYS = re.compile(r"(cpf|birth|dob|nascimento|faixa_etaria|age_band|home_address|logradouro|phone|telefone|"
                      r"family|spouse|mother|father|nome_mae|endereco)", re.I)


def _flag(a):
    return a.split("=", 1)[0]


class Guard:
    def __init__(self, run, allowlist):
        self.run = run
        self.allow = allowlist
        self.emails = {e.lower() for e in allowlist.get("emails", [])}
        self.hosts = [h.lower() for h in DENY["hosts_always"]]
        self.self_only = [h.lower() for h in DENY["hosts_self_audit_only"]]
        if not (run.purpose or "").strip() or len(run.purpose.strip()) < 8:
            raise GuardError("purpose line required (--purpose)")

    @property
    def self_mode(self):
        return self.run.mode == "self-audit"

    def provisional_email(self, email, why):
        """Self-audit only: commit-author emails in the user's own repos, attributed by name."""
        if not self.self_mode:
            raise GuardError("provisional allowlist is self-audit only")
        self.emails.add(email.lower())
        self.run.log(guard="provisional_email", email_domain=email.split("@")[-1], why=why)

    def check_email(self, email):
        if not self.self_mode:
            raise GuardError(f"email enumeration refused outside self-audit mode")
        if email.lower() not in self.emails:
            raise GuardError("email not on the self-audit allowlist")

    def check_url(self, url):
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        for h in self.hosts:
            if host == h or host.endswith("." + h):
                raise GuardError(f"host on breach/face/broker denylist: {host}")
        for h in self.self_only:
            if host == h or host.endswith("." + h):
                if not self.self_mode:
                    raise GuardError(f"host is self-audit only: {host}")

    def check_tool(self, tool, argv):
        args = argv[1:]
        flags = {_flag(a) for a in args if a.startswith("-")}
        bad = flags & DENY_FLAGS.get(tool, set())
        if bad:
            raise GuardError(f"{tool}: refused flags {sorted(bad)}")
        for f in flags & {"--cookies", "--cookies-from-browser", "--login"}:
            raise GuardError(f"{tool}: cookies/login refused ({f})")
        for r in REQUIRED.get(tool, []):
            if r not in args:
                raise GuardError(f"{tool}: required flag missing {r}")
        if flags & EMAIL_FLAGS.get(tool, set()):
            if not self.self_mode:
                raise GuardError(f"{tool}: email mode refused outside self-audit")
            for i, a in enumerate(args):
                if _flag(a) in EMAIL_FLAGS[tool]:
                    val = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                    if _flag(a) in ("-ef", "--email-file"):
                        raise GuardError(f"{tool}: email files refused; pass allowlisted addresses directly")
                    self.check_email(val)
        if tool == "theHarvester":
            if "-b" not in args and "--source" not in args:
                raise GuardError("theHarvester: -b with explicit sources is required")
            i = args.index("-b") if "-b" in args else args.index("--source")
            srcs = set(args[i + 1].split(","))
            if not srcs <= HARVESTER_OK:
                raise GuardError(f"theHarvester: sources not allowlisted {sorted(srcs - HARVESTER_OK)}")
        if tool == "spiderfoot":
            if "-m" not in args:
                raise GuardError("spiderfoot: -m allowlist is required (use cases refused)")
            mods = set(args[args.index("-m") + 1].split(","))
            if mods & SPIDERFOOT_NEVER or not mods <= SPIDERFOOT_OK:
                raise GuardError(f"spiderfoot: modules not allowlisted {sorted(mods - SPIDERFOOT_OK)}")
            tgt = args[args.index("-s") + 1] if "-s" in args else ""
            if not re.fullmatch(r"([a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(\.\d{1,3}){3}", tgt.lower()):
                raise GuardError("spiderfoot: seed must be a domain or IP, never a name, email or phone")
        if tool == "amass" and ("enum" not in args or "-passive" not in args):
            raise GuardError("amass: passive enum only")
        if tool == "yt-dlp" and "--skip-download" not in args and self.run.type != "media":
            raise GuardError("yt-dlp: metadata only unless the run is a media-verification run")


def redact(obj, keep_org_domains=True):
    """Non-self targets: strip personal emails, phones, national IDs, DOB, home-address style keys.
    Emails are reduced to domain or noreply."""
    if isinstance(obj, dict):
        return {k: ("[redacted]" if PII_KEYS.search(str(k)) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        def em(m):
            dom = m.group(0).split("@")[-1].lower()
            if "noreply" in m.group(0).lower():
                return m.group(0)
            return "[personal email redacted]" if dom in FREE_MAIL else f"[email @{dom}]"
        s = EMAIL_RE.sub(em, obj)
        s = PHONE_RE.sub("[phone redacted]", s)
        s = re.sub(r"\*{2,3}\.\d{3}\.\d{3}-\*{2}", "[national id redacted]", s)
        return s
    return obj
