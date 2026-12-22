# osint

A local lookup pipeline for people's public accounts, domains, crypto wallets, media files and suspicious links. It runs free tools behind a guard and writes one report with a source and a confidence score for each finding. It works on its own from the terminal, or through an AI assistant that can run commands.

## Setup

You need Python 3.12 or newer, git and [uv](https://docs.astral.sh/uv/). Built on macOS. Linux should mostly work, but it is untested, and the optional API keys only work on macOS.

```bash
git clone <this repo> ~/Projects/osint
cd ~/Projects/osint
./setup.sh
```

The assistant instructions are in `skill/osint/SKILL.md`, and any assistant can read them. In Claude Code, link the folder to get `/osint <target>`:

```bash
mkdir -p ~/.claude/skills && ln -s ~/Projects/osint/skill/osint ~/.claude/skills/osint
```

The skill expects the project at `~/Projects/osint`. Some sources need a logged-in browser. Each run writes them as a checklist, for you or an assistant with browser control.

## Use

```bash
bin/osint-run run --purpose "sponsor due diligence" --type domain --target example.com
bin/osint-run run --purpose "is this wallet flagged" --type wallet --target 0x...
bin/osint-run run --purpose "check my own exposure" --type self-audit
```

Types: `person`, `domain`, `wallet`, `media`, `link`, `self-audit`. Username searches take 5 to 30 minutes. Reports land in `runs/`, which git ignores.

For `self-audit`, copy `self-audit-allowlist.example.json` to `self-audit-allowlist.json` and fill in your own details. Git ignores that file too.

## Rules built in

- Public information only. Breach databases, face recognition and data brokers are blocked.
- Email lookups run only in `self-audit`, and only on your own listed addresses.
- No browser cookies or logins are passed to any tool.
- Every run needs a `--purpose`.
- Personal emails and phone numbers of other people are removed from reports.

A username match is a lead, not proof that two accounts are the same person.

## Limits

- Wallet checks cover balance, activity counts and security flags on Ethereum, plus basic Solana data. They do not trace money between wallets.
- Some checks need a free API key. Add one with `security add-generic-password -a "$USER" -s osint-etherscan -w`. Without it, that source is skipped and the report says so.

## Tools it calls

[Maigret](https://github.com/soxoj/maigret), [Sherlock](https://github.com/sherlock-project/sherlock), [Blackbird](https://github.com/antoniaci/blackbird), [user-scanner](https://github.com/kaifcodec/user-scanner), [theHarvester](https://github.com/laramies/theHarvester), [subfinder](https://github.com/projectdiscovery/subfinder), [dnsx](https://github.com/projectdiscovery/dnsx), [httpx](https://github.com/projectdiscovery/httpx), [Amass](https://github.com/owasp-amass/amass), [dnstwist](https://github.com/elceef/dnstwist), [yt-dlp](https://github.com/yt-dlp/yt-dlp) and [ExifTool](https://exiftool.org). None are bundled here; `setup.sh` downloads them, and each keeps its own license.

## License

MIT, see [LICENSE](LICENSE). It covers the code in this repo, not the tools that `setup.sh` downloads.
