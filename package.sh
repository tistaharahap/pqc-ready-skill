#!/usr/bin/env bash
# Build the installable bundles into ./dist
#   dist/pqc-ready.plugin     the whole plugin. Claude desktop app or claude.ai:
#                             Customize > Plugins > Add > Upload plugin
#   dist/pqc-ready-skill.zip  the skill alone. Claude desktop app or claude.ai:
#                             Customize > Skills > + > Create skill > Upload a skill
# Both are attached to every GitHub release.
set -euo pipefail
cd "$(dirname "$0")"

python3 tools/validate_plugin.py

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Plugin: the archive root holds .claude-plugin/plugin.json, as Upload plugin expects.
zip -qrX "$tmp/pqc-ready.plugin" .claude-plugin skills README.md LICENSE \
  -x "*.DS_Store" -x "*__pycache__*" -x ".claude-plugin/marketplace.json"

# Skill: one folder named after the skill, with SKILL.md inside, as Upload a skill expects.
mkdir -p "$tmp/stage"
cp -R skills/pqc-ready "$tmp/stage/pqc-ready"
cp LICENSE "$tmp/stage/pqc-ready/LICENSE"
( cd "$tmp/stage" && zip -qrX "$tmp/pqc-ready-skill.zip" pqc-ready \
    -x "*.DS_Store" -x "*__pycache__*" )

mkdir -p dist
rm -f dist/pqc-ready.skill
mv -f "$tmp/pqc-ready.plugin" "$tmp/pqc-ready-skill.zip" dist/
( cd dist && sha256sum pqc-ready.plugin pqc-ready-skill.zip > SHA256SUMS 2>/dev/null \
    || shasum -a 256 pqc-ready.plugin pqc-ready-skill.zip > SHA256SUMS )
ls -l dist
