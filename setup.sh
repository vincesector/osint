#!/usr/bin/env bash
# Installs the third-party tools this pipeline calls. Everything lands in uv's tool folder or in ./tools.
set -euo pipefail
cd "$(dirname "$0")"
command -v uv >/dev/null || { echo "Install uv first: https://docs.astral.sh/uv/"; exit 1; }
case "$(uname -s)" in Darwin) OS=macOS; AOS=darwin ;; Linux) OS=linux; AOS=linux ;; *) echo "macOS or Linux only"; exit 1 ;; esac
case "$(uname -m)" in arm64|aarch64) ARCH=arm64 ;; *) ARCH=amd64 ;; esac
if command -v shasum >/dev/null; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }; else sha() { sha256sum "$1" | cut -d' ' -f1; }; fi
mkdir -p tools/bin
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

for t in maigret sherlock-project dnstwist yt-dlp user-scanner; do uv tool install "$t"; done

fetch() { # url-base file checksum-file
  curl -fsSL -o "$TMP/$2" "$1/$2"; curl -fsSL -o "$TMP/$3" "$1/$3"
  grep -F "$2" "$TMP/$3" | grep -qF "$(sha "$TMP/$2")" || { echo "Checksum mismatch: $2"; exit 1; }
}
pd() { fetch "https://github.com/projectdiscovery/$1/releases/download/v$2" "$1_$2_${OS}_${ARCH}.zip" "$1_$2_checksums.txt"
  unzip -oq "$TMP/$1_$2_${OS}_${ARCH}.zip" "$1" -d tools/bin; }
pd subfinder 2.17.0; pd dnsx 1.3.1; pd httpx 1.12.0
A="amass_${AOS}_${ARCH}"; fetch https://github.com/owasp-amass/amass/releases/download/v5.1.3 "$A.tar.gz" amass_checksums.txt
tar -xzf "$TMP/$A.tar.gz" -C "$TMP"; cp "$(find "$TMP" -type f -name amass | head -1)" tools/bin/amass

if [ ! -d tools/blackbird ]; then
  git clone --depth 1 https://github.com/antoniaci/blackbird tools/blackbird
  uv venv --python 3.12 tools/blackbird/.venv
  uv pip install --python tools/blackbird/.venv/bin/python -r tools/blackbird/requirements.txt
fi
if [ ! -f tools/blackbird/data/wmn-data.json ]; then
  mkdir -p tools/blackbird/data
  curl -fsSL -o tools/blackbird/data/wmn-data.json https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json
fi
if [ ! -d tools/theHarvester ]; then
  git clone --depth 1 https://github.com/laramies/theHarvester tools/theHarvester
  (cd tools/theHarvester && uv sync)
fi
command -v exiftool >/dev/null || echo "Optional: install ExifTool for photo and video checks (brew install exiftool, or your package manager)."
bin/osint-run update-lists
echo "Done. Try: bin/osint-run run --purpose \"testing the setup\" --type wallet --target 0x000000000000000000000000000000000000dEaD"
