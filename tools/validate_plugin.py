#!/usr/bin/env python3
"""Check that the plugin, marketplace and skill metadata are consistent and
will be accepted by Claude (desktop app, claude.ai, Cowork and Claude Code).

Standard library only.

    python3 tools/validate_plugin.py            # check the working tree
    python3 tools/validate_plugin.py --tag v0.1.0   # also check a release tag

Exit 0 when everything passes, 1 with a list of problems otherwise.
"""

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def load_json(rel, problems):
    path = os.path.join(ROOT, rel)
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        problems.append("%s: cannot read JSON (%s)" % (rel, exc))
        return {}


def frontmatter(text):
    """Return the SKILL.md front matter as a dict of top-level scalar keys."""
    if not text.startswith("---\n"):
        return None
    end = text.find("\n---", 4)
    if end < 0:
        return None
    out = {}
    for line in text[4:end].splitlines():
        m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    return out


def check(tag=None):
    problems = []
    plugin = load_json(".claude-plugin/plugin.json", problems)
    market = load_json(".claude-plugin/marketplace.json", problems)

    name = plugin.get("name", "")
    version = plugin.get("version", "")
    if not NAME.match(name or ""):
        problems.append("plugin.json: name %r must be lowercase kebab-case" % name)
    if not SEMVER.match(version or ""):
        problems.append("plugin.json: version %r is not semantic (X.Y.Z)" % version)
    if not plugin.get("description"):
        problems.append("plugin.json: description is missing")

    entries = [p for p in market.get("plugins", []) if p.get("name") == name]
    if not NAME.match(market.get("name", "")):
        problems.append("marketplace.json: name must be lowercase kebab-case")
    if len(entries) != 1:
        problems.append("marketplace.json: expected exactly one entry named %r" % name)
    else:
        entry = entries[0]
        if entry.get("version") != version:
            problems.append("marketplace.json: version %r does not match plugin.json %r"
                            % (entry.get("version"), version))
        source = entry.get("source")
        if isinstance(source, str) and not source.startswith("./"):
            problems.append("marketplace.json: a relative source must start with ./")

    if os.path.isdir(os.path.join(ROOT, "bin")):
        problems.append("top-level bin/ makes chat and Cowork refuse the plugin")

    skills_dir = os.path.join(ROOT, "skills")
    skills = sorted(d for d in os.listdir(skills_dir)
                    if os.path.isdir(os.path.join(skills_dir, d)))
    if not skills:
        problems.append("skills/: no skill folders found")
    for skill in skills:
        rel = "skills/%s/SKILL.md" % skill
        try:
            with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            problems.append("%s: missing" % rel)
            continue
        fm = frontmatter(text)
        if fm is None:
            problems.append("%s: no YAML front matter" % rel)
            continue
        if fm.get("name") != skill:
            problems.append("%s: name %r must match its folder %r"
                            % (rel, fm.get("name"), skill))
        if not NAME.match(fm.get("name", "")) or len(fm.get("name", "")) > 64:
            problems.append("%s: name must be kebab-case, at most 64 characters" % rel)
        desc = fm.get("description", "")
        if not desc:
            problems.append("%s: description is missing" % rel)
        elif len(desc) > 1024:
            problems.append("%s: description is %d characters (limit 1024)"
                            % (rel, len(desc)))
        if "<" in desc or ">" in desc:
            problems.append("%s: description must not contain angle brackets" % rel)
        for ref in sorted(set(re.findall(r"`((?:references|scripts)/[^`\s]+)`", text))):
            if not os.path.exists(os.path.join(skills_dir, skill, ref)):
                problems.append("%s: refers to %s, which does not exist" % (rel, ref))

    if tag is not None and tag.lstrip("v") != version:
        problems.append("tag %r does not match plugin.json version %r" % (tag, version))

    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tag", help="Release tag to check against plugin.json, e.g. v0.1.0")
    args = ap.parse_args(argv)
    problems = check(args.tag)
    for p in problems:
        print("FAIL: %s" % p)
    if not problems:
        print("OK: plugin, marketplace and skill metadata are consistent")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
