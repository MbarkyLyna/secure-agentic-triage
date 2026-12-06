#!/usr/bin/env bash
# Executes the README quickstart in mock mode inside a fresh venv. Keep in sync with README.md "Quickstart".
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
python -m venv "$WORK/venv"
# shellcheck disable=SC1091
if [ -f "$WORK/venv/bin/activate" ]; then . "$WORK/venv/bin/activate"; else . "$WORK/venv/Scripts/activate"; fi
pip install -q "$ROOT"
cd "$WORK"
export PYTHONPATH="$ROOT"   # eval/ lives beside src/ in the checkout
triage keygen --out ./key.bin
export TRIAGE_KEY_FILE=./key.bin TRIAGE_DB=./triage.db
triage eval --n 120
triage verify --anchor "anchors/eval-$(date +%F).jsonl"
whoami > ./reveal-allow.txt && chmod 600 ./reveal-allow.txt
export TRIAGE_REVEAL_ALLOWLIST=./reveal-allow.txt
triage reveal --id A0001 --reason "demo"
triage queue --decision page_human --limit 5
echo "quickstart OK"
