#!/usr/bin/env bash
# Rebuild the installable bundles into ./dist
#   dist/pqc-ready.plugin  - the whole plugin (Claude desktop app / Cowork)
#   dist/pqc-ready.skill   - the skill alone (upload as a skill in Claude)
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist
tmp="$(mktemp -d)"
zip -qr "$tmp/pqc-ready.plugin" .claude-plugin skills README.md \
  -x "*.DS_Store" -x "*__pycache__*" -x ".claude-plugin/marketplace.json"
( cd skills && zip -qr "$tmp/pqc-ready.skill" pqc-ready -x "*.DS_Store" -x "*__pycache__*" )
mv -f "$tmp/pqc-ready.plugin" "$tmp/pqc-ready.skill" dist/
rmdir "$tmp"
ls -l dist
