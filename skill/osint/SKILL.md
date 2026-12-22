---
name: osint
description: Local OSINT / due-diligence pipeline. Use when the user says "look up <X>", "/osint <X>", "check this link/contract/wallet", "who is behind <handle/brand/domain>", "is this a scam", or "self-audit". Runs free local tools through a guard wrapper (public information only), reads logged-in-browser sources in the browser, and writes a sourced report with confidence scores. Self-audit mode shows the user what is publicly exposed about himself.
---

# /osint

Pipeline root: `~/Projects/osint/`. Entry point: `~/Projects/osint/bin/osint-run`. Runs land in `~/Projects/osint/runs/<date>_<type>_<slug>/`. Reports about people stay there; copy one elsewhere only if the user asks.

## Hard rules (the guard enforces most of these; do not work around it)

1. **Public information only.** No breach, leak, stealer-log or combo data about other people. No face recognition (PimEyes, FaceCheck, GeoSpy). No data brokers. Reverse image search only for provenance of a scene, logo or screenshot, never to identify a person.
2. **Never feed cookies, sessions, logins or tokens from the user's browser to any tool.** No `--cookies*`, `--login`, `-u/-p`, no session files. the user's Brave profile is never used by scripts.
3. **Private individuals stay public-professional.** Natural persons who are neither a public persona nor the user: scope is the public-professional footprint only. Home addresses, family, personal phones and emails, date of birth, national ID fragments, age bands are filtered by the report generator and never dug for. Commit emails are reported as domain or noreply only.
4. **Self-audit is the only mode where email modules run**, and only on addresses in `self-audit-allowlist.json` (the guard refuses anything else). In self-audit the owner's own details are reported in full, because "if a script found it, anyone can". Incidental third parties (family, collaborators) are noted as linked, never profiled.
5. **No messages, no posting, no following, no liking**, from any account. Read only.
6. Honest absence: "not found" is never "does not exist". Every report has a "Not found and not checked" section. Never write "safe": the scam-check verdicts are BLOCK / CAUTION / NO RED FLAGS FOUND.
7. Free API keys are optional and live in the macOS Keychain as items named `osint-<service>` (`etherscan`, `urlscan`, `virustotal`, `helius`, `courtlistener`). Never ask the user to paste a key into chat; tell him to run `security add-generic-password -a "$USER" -s osint-etherscan -w` (it prompts). A missing key means the source is skipped with a "needs free key" note.
8. Do not use the `agent-reach` X/LinkedIn/Reddit channels for OSINT (they read browser cookies or a logged-in MCP).

## Step 1: detect the target type

| Input looks like | Type flag | Chain |
|---|---|---|
| a handle, @name, brand, person name, profile URL | `person` (T1) | username sweep (Maigret, Sherlock, Blackbird + canary), GitHub/Bluesky/Telegram/Twitch/YouTube/memory.lol, scoring |
| a domain, company, project | `domain` (T2) | RDAP, DNS, subfinder, amass passive, theHarvester (explicit sources), httpx, Wayback, dnstwist |
| 0x... / Solana address / ENS | `wallet` (T3) | Blockscout, GoPlus, Etherscan (key), Solana RPC |
| a local file, or media URL | `media` (T4) | sha256, ExifTool, ffprobe, reverse-search links |
| a link or contract someone sent | `link` (T5) | unshorten, RDAP age, phishing lists, GoPlus, dnstwist (`--brand`), Wayback; never open it in the user's browser |
| "check me", "self-audit", the user's own handles | `self-audit` (T6) | everything above for the user's allowlist plus git commit identities, gravatar, own-email breach check, EXIF of his site images |

If the type is ambiguous, pick the narrowest chain and say so in one line. Do not ask unless the target could be a private individual.

## Step 2: the purpose line

`osint-run` refuses to start without `--purpose`. If the user did not give one, ask in one short question ("What is this for: sponsor due diligence, scam check, hiring, curiosity?"). Write it verbatim. For a natural person who is not the user, also confirm the scope is public-professional before running. Self-audit purpose: `self-audit requested by the user <date>`.

## Step 3: run it

```
~/Projects/osint/bin/osint-run run --purpose "<purpose>" --type person|domain|wallet|media|link|self-audit --target "<X>" [--handles a,b] [--brand X] [--top 1500] [--fresh] [--skip-heavy]
```

- **One heavy job at a time.** Check `ps` for matte, ffmpeg or Remotion renders first; the username sweeps and user-scanner are the heavy parts (5 to 30 minutes). Run it with `run_in_background` and poll `log.jsonl`.
- No audio, and do not `open` files or windows unless the user asks.
- A guarded single tool call: `osint-run exec --purpose "<p>" [--mode self-audit] -- <tool> <args>`; the guard prints REFUSED with the reason. Do not look for ways around a refusal.
- Per-host rate limits are in `limits.yaml`; the cache is `cache/` (`--fresh` bypasses). Free keys: see rule 7.
- Offline scam lists: `osint-run update-lists` (weekly).
- Not implemented in v0.1: ENS/SNS resolution, company registry calls, waymore bulk URLs, SpiderFoot chains (installed with a strict module allowlist in `lib/osint/guard.py`, use only via `exec`, domain/IP seeds only).

## Step 4: browser steps (done by the assistant in the user's browser)

Each run writes `browser_steps.md`: exact URLs and what to extract for X search and profiles, LinkedIn, Meta Ad Library, Google Ads Transparency, Telegram Web public channels, and a few Instagram public profile views. Scripts never touch these.

- Use whatever browser control you have (in Claude Code: Claude in Chrome), then work through the checklist yourself. With none, give the checklist to the user.
- **Never feed cookies to tools.** Read pages with `get_page_text` / `read_page` only.
- **Human pace, no sweeps:** one page, read, wait 5 to 10 seconds, next. About 25 page loads per run at most. No pagination loops.
- **Remind the user to switch LinkedIn to private browsing mode first** (Me > Settings > Visibility > Profile viewing options > Private mode) before opening any LinkedIn URL, and view only the listed pages.
- **Never open stories, DMs, or anything that marks "seen"** (Instagram stories, X DMs, Telegram chats, LinkedIn messages). No likes, follows, connects, messages.
- **Instagram: a few public profile views only**, never automated, never logged-in scraping.
- Record results: `osint-run add-finding <run_dir> --category exposure|account|info --claim "..." --url ... --confidence HIGH|MEDIUM|"LOW (lead)" --pii-type "..." --severity 1-5 --how "read in browser" --fix "..."`.
- Search-engine steps (any web search) are not browser steps: run the queries in `search_queries.md` if the run wrote one, and record hits the same way.

## Step 5: write the final report

`osint-run report <run_dir>` regenerates `report.md` from `findings.json` after you add findings. Then read it once end to end and fix what is wrong:

1. Purpose and scope, verdict (5 lines max), findings table.
2. **Not found and not checked** with a reason for each (no hit, tool failed, rate-limited, manual only, skipped by guardrail).
3. Conflicts between sources, manual follow-ups with exact URLs, method (tools, versions, cache hits).
4. Confidence per account: score 0 to 100, HIGH needs 70+ and two independent signal families, HTTP-level hits alone are LEAD at most, a canary hit zeroes a site for the run. Never present a LEAD as an identification.
5. Self-audit reports lead with "Personal details exposed" (detail, where, how found, confidence, how to remove), then a ranked fix list, then accounts. Do not paste the personal details into chat, other notes, or memory; reply with counts, the top few exposures by type, and the report path.

Do not `open` the report unless the user asks.

## Self-audit specifics

Config is `~/Projects/osint/self-audit-allowlist.json` (gitignored; handles, emails, domains, known accounts, private seeds used only as search strings, optional sensitive `topics`). Extra self-audit-only checks: commit authors/emails/timezones from the user's public repos (blobless bare mirrors + `.patch` header proof), SSH/GPG keys, GitHub profile fields and linked accounts, JSON-LD and EXIF on his site, RDAP contact data, gravatar, PGP keyserver, own-email breach check (XposedOrNot, free, no key; plus the HIBP URL for the user to type by hand), user-scanner and Blackbird email modules on quiet categories only. Topics listed in the allowlist are checked against free public sources and reported only in the local report section named by the topic.
